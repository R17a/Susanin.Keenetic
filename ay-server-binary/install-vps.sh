#!/bin/sh
# install-vps.sh — сервер туннеля Susanin.Keenetic.AY для Linux (x86-64).
#
# Язык вывода: русский / English / 简体中文. Выбирается автоматически по
# LANG/LC_ALL, по умолчанию — English. Переопределить: AY_LANG=ru|en|zh.
#   AY_LANG=ru sudo -E sh install-vps.sh
#
# Output language: Russian / English / Simplified Chinese. Detected from
# LANG/LC_ALL, English by default. Override with AY_LANG=ru|en|zh.
#
# 输出语言：俄语 / 英语 / 简体中文。根据 LANG/LC_ALL 自动选择，默认英语。
# 可用 AY_LANG=ru|en|zh 指定。
#
# Платформа: Linux x86-64 (бинарник статический — версия ОС и libc не важны).
# Установщик сам подбирает пакетный менеджер: apt (Debian/Ubuntu), dnf/yum
# (Fedora/Rocky/Alma/CentOS/RHEL), pacman (Arch), zypper (openSUSE),
# apk (Alpine). Для службы нужен systemd; где его нет — ставьте в Docker.
# Диагностика без изменений: sudo sh install-vps.sh --check
#
# Что делает (идемпотентно — повторный запуск безопасен):
#   1. ставит бинарник в /usr/local/sbin;
#   2. создаёт ключ /etc/susanin/tunnel.key (если его ещё нет — НЕ перезаписывает);
#   3. ставит конфиг /etc/susanin/tunnel-server.conf (существующий не трогает);
#   4. включает ip_forward/NAT/MSS/rp_filter через server/tools/vps-setup.sh;
#   5. ставит systemd-юнит, daemon-reload, enable + restart
#      (с --docker — собирает образ из бинарника и запускает контейнер);
#   6. открывает UDP-порт в ufw/firewalld, если они включены;
#   7. печатает ключ и параметры для панели роутера.
#
# Идемпотентно: повторный запуск ничего не ломает и не перезаписывает ключ/конфиг.
# Idempotent: re-running keeps the existing key and config intact.
# 幂等：重复运行不会覆盖已有的密钥和配置。
#
# Установка в Docker (образ собирается на месте из статического бинарника,
# внешний registry не нужен):
#   sudo sh install-vps.sh --docker
# Контейнер работает в сети хоста (--network host) с NET_ADMIN и /dev/net/tun:
# TUN-интерфейс создаётся в сети хоста, NAT/MSS и dnsproxy настраиваются на нём же.
#
# Переопределить туннель: TUN_IP=10.23.0.1/24 TUN_IF=tun10 sudo -E sh install-vps.sh
# AY_KEY_QUIET=1 — не печатать ключ в итоговой сводке (панель сама его сохраняет).
set -eu

# --- язык вывода ------------------------------------------------------------
AY_LANG=${AY_LANG:-}
if [ -z "$AY_LANG" ]; then
    case "${LC_ALL:-${LANG:-}}" in
        ru*|*_RU*) AY_LANG=ru ;;
        zh*|*_CN*|*_Hans*) AY_LANG=zh ;;
        *) AY_LANG=en ;;
    esac
fi
case "$AY_LANG" in ru|zh|en) ;; *) AY_LANG=en ;; esac

# loc РУССКИЙ ENGLISH 中文 — вернуть строку на выбранном языке.
loc() {
    case "$AY_LANG" in
        ru) printf '%s' "$1" ;;
        zh) printf '%s' "$3" ;;
        *)  printf '%s' "$2" ;;
    esac
}

say() { printf '== %s\n' "$(loc "$1" "$2" "$3")"; }
die() { printf 'ERROR: %s\n' "$(loc "$1" "$2" "$3")" >&2; exit 1; }

# --- пакетный менеджер и службы хоста --------------------------------------
# Один и тот же статический бинарник работает на любом Linux x86-64; различаются
# только имена пакетов и способ управления службами.
PM=
PKGS=
detect_pm() {
    for c in apt-get dnf yum pacman zypper apk; do
        if command -v "$c" >/dev/null 2>&1; then
            PM=$c
            break
        fi
    done
    [ -n "${PM:-}" ] || return 1
    case "$PM" in
        apt-get)
            PKGS="iptables iproute2 procps curl tar" ;;
        dnf|yum)
            PKGS="iptables iproute procps-ng curl tar" ;;
        pacman)
            PKGS="iptables iproute2 procps-ng curl tar" ;;
        zypper)
            PKGS="iptables iproute2 procps curl tar" ;;
        apk)
            PKGS="iptables iproute2 procps-ng curl tar" ;;
    esac
    return 0
}
pkg_install() {
    [ -n "${PM:-}" ] || return 1
    case "$PM" in
        apt-get)
            apt-get update -qq || true
            DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@" ;;
        dnf)    dnf install -y "$@" ;;
        yum)    yum install -y "$@" ;;
        pacman) pacman -Sy --noconfirm --needed "$@" ;;
        zypper) zypper --non-interactive install "$@" ;;
        apk)    apk add --no-cache "$@" ;;
        *)      return 1 ;;
    esac
}

# Чем управлять службами: systemd, OpenRC, sysvinit или никак.
SVC=none
detect_svc() {
    if command -v systemctl >/dev/null 2>&1; then
        SVC=systemd
    elif command -v rc-service >/dev/null 2>&1; then
        SVC=openrc
    elif command -v service >/dev/null 2>&1; then
        SVC=sysv
    else
        SVC=none
    fi
}
restart_service() {
    case "$SVC" in
        systemd) systemctl restart "$1" ;;
        openrc)  rc-service "$1" restart ;;
        sysv)    service "$1" restart ;;
        *)       return 1 ;;
    esac
}
enable_service() {
    case "$SVC" in
        systemd) systemctl enable "$1" >/dev/null 2>&1 || true ;;
        openrc)  rc-update add "$1" default >/dev/null 2>&1 || true ;;
        *)       : ;;
    esac
}
service_active() {
    case "$SVC" in
        systemd) systemctl is-active --quiet "$1" ;;
        openrc)  rc-service "$1" status >/dev/null 2>&1 ;;
        sysv)    service "$1" status >/dev/null 2>&1 ;;
        *)       return 1 ;;
    esac
}

usage() {
    cat <<EOF
$(loc "Использование: sudo sh install-vps.sh [--docker] [--check]" \
       "Usage: sudo sh install-vps.sh [--docker] [--check]" \
       "用法：sudo sh install-vps.sh [--docker] [--check]")
$(loc "  --docker — установить службу в контейнер (Docker должен быть уже установлен)" \
       "  --docker — install the service into a container (Docker must be installed)" \
       "  --docker — 将服务安装到容器中（需已安装 Docker）")
$(loc "  --check  — только показать платформу/зависимости, ничего не меняя" \
       "  --check  — print platform/dependencies only, change nothing" \
       "  --check  — 仅显示平台/依赖，不做任何修改")
$(loc "  Системы: Debian/Ubuntu, Fedora/Rocky/Alma/CentOS/RHEL, Arch, openSUSE;" \
       "  Systems: Debian/Ubuntu, Fedora/Rocky/Alma/CentOS/RHEL, Arch, openSUSE;" \
       "  系统：Debian/Ubuntu、Fedora/Rocky/Alma/CentOS/RHEL、Arch、openSUSE；")
$(loc "  без systemd (Alpine и т.п.) — только с --docker" \
       "  without systemd (Alpine etc.) — --docker only" \
       "  无 systemd（Alpine 等）——仅支持 --docker")
$(loc "  Переменные: TUN_IP (10.23.0.1/24), TUN_IF (tun10), PORT (5004), AY_LANG (ru|en|zh)" \
       "  Variables: TUN_IP (10.23.0.1/24), TUN_IF (tun10), PORT (5004), AY_LANG (ru|en|zh)" \
       "  变量：TUN_IP (10.23.0.1/24)、TUN_IF (tun10)、PORT (5004)、AY_LANG (ru|en|zh)")
EOF
}

DOCKER=0
CHECK=0
for arg in "$@"; do
    case "$arg" in
        -h|--help) usage; exit 0 ;;
        --docker) DOCKER=1 ;;
        --check) CHECK=1 ;;
        *) usage >&2
           die "неизвестный параметр: $arg" "unknown option: $arg" "未知参数：$arg" ;;
    esac
done

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ARCH=$(uname -m)
BIN="$DIR/build/susanin-tunnel-server.$ARCH"
KEY=/etc/susanin/tunnel.key
CONF=/etc/susanin/tunnel-server.conf
UNIT=/etc/systemd/system/susanin-tunnel-server.service
CONTAINER=susanin-tunnel-server
DP_VER=v0.87.1
DP_SHA256=30d65af72d0fb8c127e39b23b7dcb77900169ae59eef22703c16395c9f461fe8
TUN_IP=${TUN_IP:-10.23.0.1/24}
TUN_IF=${TUN_IF:-tun10}
PORT=${PORT:-}
DISTRO=$(. /etc/os-release 2>/dev/null || true; printf '%s' "${PRETTY_NAME:-${ID:-Linux}}")

detect_pm || true
detect_svc

# --- --check: диагностика без изменений -------------------------------------
if [ "$CHECK" = 1 ]; then
    echo "distro:   ${DISTRO:-unknown}"
    echo "arch:     $ARCH"
    echo "package:  ${PM:-нет} (${PKGS:-—})"
    echo "init:     $SVC"
    echo "docker:   $(command -v docker >/dev/null 2>&1 && { docker --version 2>/dev/null || echo да; } || echo нет)"
    echo "tun:      $([ -e /dev/net/tun ] && echo да || echo нет)"
    for t in iptables ip sysctl ss curl; do
        printf '%-9s %s\n' "$t:" "$(command -v "$t" >/dev/null 2>&1 && echo да || echo нет)"
    done
    echo "dnsproxy: $([ -x /opt/dnsproxy/dnsproxy ] && /opt/dnsproxy/dnsproxy --version 2>/dev/null | head -n1 || echo нет)"
    echo "binary:   $([ -f "$BIN" ] && echo "есть ($BIN)" || echo "НЕТ ($BIN)")"
    exit 0
fi

[ "$(id -u)" = "0" ] || die "нужен root: sudo sh install-vps.sh" \
    "root is required: sudo sh install-vps.sh" \
    "需要 root 权限：sudo sh install-vps.sh"
if [ "$DOCKER" = 0 ]; then
    [ "$SVC" = systemd ] || die "нужен systemd (systemctl не найден); без systemd используйте --docker" \
        "systemd is required (systemctl not found); use --docker without it" \
        "需要 systemd（未找到 systemctl）；没有 systemd 请使用 --docker"
else
    command -v docker >/dev/null 2>&1 || die "Docker не найден — установите его или снимите --docker" \
        "Docker not found — install it or drop --docker" \
        "未找到 Docker——请安装或去掉 --docker"
    docker info >/dev/null 2>&1 || die "демон Docker не отвечает (docker info)" \
        "the Docker daemon is not responding (docker info)" \
        "Docker 守护进程无响应（docker info）"
    [ -e /dev/net/tun ] || die "нет /dev/net/tun — туннелю негде создавать интерфейс" \
        "/dev/net/tun is missing — the tunnel cannot create its interface" \
        "缺少 /dev/net/tun——隧道无法创建接口"
fi

# --- старая версия: остановить и удалить бинарник/юнит (ключ и конфиг целы) ---
if [ -x /usr/local/sbin/susanin-tunnel-server ]; then
    OLDV=$(/usr/local/sbin/susanin-tunnel-server --version 2>/dev/null | head -n1 || true)
    say "найдена старая версия${OLDV:+: $OLDV} — останавливаю и удаляю" \
        "found an old version${OLDV:+: $OLDV} — stopping and removing" \
        "发现旧版本${OLDV:+：$OLDV}——正在停止并删除"
    systemctl stop susanin-tunnel-server 2>/dev/null || true
    systemctl disable susanin-tunnel-server 2>/dev/null || true
    command -v pkill >/dev/null 2>&1 && pkill -f '/usr/local/sbin/susanin-tunnel-server' 2>/dev/null || true
    rm -f /usr/local/sbin/susanin-tunnel-server
    rm -f /usr/local/sbin/susanin-tunnel-serve   # имя из старых версий установщика
    rm -f "$UNIT"
    systemctl daemon-reload 2>/dev/null || true
fi

# --- зависимости (static-бинарник не требует библиотек) ---------------------
# Нужны iptables/ip/sysctl для NAT, tar и curl/wget — чтобы скачать dnsproxy
# (DNS-резолвер туннеля). Ставим одним пакетным менеджером — каким, зависит
# от дистрибутива.
need_deps=0
for t in iptables ip sysctl tar; do
    command -v "$t" >/dev/null 2>&1 || need_deps=1
done
command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || need_deps=1
if [ "$need_deps" = 1 ]; then
    [ -n "$PM" ] || die "нет пакетного менеджера (apt/dnf/yum/pacman/zypper/apk) — поставьте iptables, iproute2, procps, tar и curl вручную" \
        "no package manager found (apt/dnf/yum/pacman/zypper/apk) — install iptables, iproute2, procps, tar and curl manually" \
        "未找到包管理器（apt/dnf/yum/pacman/zypper/apk）——请手动安装 iptables、iproute2、procps、tar 和 curl"
    say "ставлю зависимости ($PM): $PKGS" \
        "installing dependencies ($PM): $PKGS" \
        "正在安装依赖（$PM）：$PKGS"
    pkg_install $PKGS || die "не удалось поставить зависимости ($PM): $PKGS" \
        "failed to install dependencies ($PM): $PKGS" \
        "无法安装依赖（$PM）：$PKGS"
fi
for t in iptables ip sysctl tar; do
    command -v "$t" >/dev/null 2>&1 || die "не найден $t даже после установки зависимостей" \
        "$t is still missing after installing dependencies" \
        "安装依赖后仍找不到 $t"
done
command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || die \
    "нет curl/wget — нечем скачать dnsproxy" \
    "no curl/wget — cannot download dnsproxy" \
    "没有 curl/wget——无法下载 dnsproxy"

[ -f "$BIN" ] || die "нет бинарника $BIN — распакуйте комплект полностью
(если архитектура VDI не $ARCH, соберите под неё: TNL_TARGET=<arch> ...)" \
    "no binary $BIN — unpack the whole package
(if this machine is not $ARCH, build it for your arch: TNL_TARGET=<arch> ...)" \
    "缺少二进制文件 $BIN——请完整解压安装包
（如果本机架构不是 $ARCH，请为目标架构单独构建：TNL_TARGET=<arch> …）"
[ -x "$BIN" ] || chmod +x "$BIN"

# --- бинарник ---------------------------------------------------------------
say "бинарник: $BIN -> /usr/local/sbin/susanin-tunnel-server" \
    "binary: $BIN -> /usr/local/sbin/susanin-tunnel-server" \
    "二进制文件：$BIN -> /usr/local/sbin/susanin-tunnel-server"
install -d -m 0755 /etc/susanin /usr/local/sbin
install -m 0755 "$BIN" /usr/local/sbin/susanin-tunnel-server

# --- ключ -------------------------------------------------------------------
if [ -s "$KEY" ]; then
    say "ключ уже есть: $KEY (не перезаписываю)" \
        "key already exists: $KEY (not overwriting)" \
        "密钥已存在：$KEY（不覆盖）"
else
    say "создаю ключ: $KEY" "creating key: $KEY" "正在生成密钥：$KEY"
    old_umask=$(umask)
    umask 077
    if ! /usr/local/sbin/susanin-tunnel-server --keygen > "$KEY"; then
        umask "$old_umask"
        rm -f "$KEY"
        die "keygen не сработал" "keygen failed" "keygen 执行失败"
    fi
    umask "$old_umask"
    chmod 0600 "$KEY"
fi
[ -s "$KEY" ] || die "файл ключа пуст: $KEY" "key file is empty: $KEY" "密钥文件为空：$KEY"
chmod 0600 "$KEY"

# --- конфиг -----------------------------------------------------------------
if [ -s "$CONF" ]; then
    say "конфиг уже есть: $CONF (не перезаписываю)" \
        "config already exists: $CONF (not overwriting)" \
        "配置已存在：$CONF（不覆盖）"
    # свежий пример кладём рядом — пригодятся новые ключи после обновления
    install -m 0640 "$DIR/server/config/tunnel-server.conf.example" "$CONF.example" 2>/dev/null || true
else
    say "конфиг: $CONF" "config: $CONF" "配置：$CONF"
    install -m 0640 "$DIR/server/config/tunnel-server.conf.example" "$CONF"
fi

# Туннель берём из конфига, если он там задан: иначе NAT настроится не на ту сеть.
_cfg_ip=$(sed -n 's/^[[:space:]]*tunnel_ip[[:space:]]*=[[:space:]]*//p' "$CONF" 2>/dev/null | tail -n 1)
_cfg_if=$(sed -n 's/^[[:space:]]*tunnel_iface[[:space:]]*=[[:space:]]*//p' "$CONF" 2>/dev/null | tail -n 1)
_cfg_port=$(sed -n 's/^[[:space:]]*tunnel_port[[:space:]]*=[[:space:]]*//p' "$CONF" 2>/dev/null | tail -n 1)
[ -n "$_cfg_ip" ] && TUN_IP=$_cfg_ip
[ -n "$_cfg_if" ] && TUN_IF=$_cfg_if
[ -n "$_cfg_port" ] && PORT=$_cfg_port
TUN_IP=$(printf '%s' "$TUN_IP" | tr -d ' \t\r')
TUN_IF=$(printf '%s' "$TUN_IF" | tr -d ' \t\r')
PORT=$(printf '%s' "$PORT" | tr -d ' \t\r')
[ -n "$PORT" ] || PORT=5004

# В контейнере нет /dev/log: с tunnel_syslog=1 журнал службы терялся бы.
# Переключаем на stderr — его видно через `docker logs`.
if [ "$DOCKER" = 1 ] && grep -qE '^[[:space:]]*tunnel_syslog[[:space:]]*=[[:space:]]*1[[:space:]]*$' "$CONF"; then
    say "Docker: журнал службы — docker logs (tunnel_syslog=0 в конфиге)" \
        "Docker: service log via docker logs (tunnel_syslog=0 in the config)" \
        "Docker：服务日志通过 docker logs 查看（配置中 tunnel_syslog=0）"
    sed 's/^[[:space:]]*tunnel_syslog[[:space:]]*=.*/tunnel_syslog = 0/' "$CONF" > "$CONF.tmp"
    mv "$CONF.tmp" "$CONF"
    chmod 0640 "$CONF"
fi

# --- NAT / forward / MSS / rp_filter ---------------------------------------
say "сеть: NAT и forward для $TUN_IP на $TUN_IF, UDP-порт $PORT" \
    "network: NAT and forward for $TUN_IP on $TUN_IF, UDP port $PORT" \
    "网络：$TUN_IF 上为 $TUN_IP 配置 NAT 和转发，UDP 端口 $PORT"
sh "$DIR/server/tools/vps-setup.sh" "$TUN_IP" "$TUN_IF" "$PORT" || \
    die "vps-setup.sh не отработал" "vps-setup.sh failed" "vps-setup.sh 执行失败"

# --- служба: systemd или контейнер -----------------------------------------
if [ "$DOCKER" = 1 ]; then
    say "контейнер: образ из $BIN, сеть хоста, /dev/net/tun" \
        "container: image from $BIN, host network, /dev/net/tun" \
        "容器：由 $BIN 构建镜像，使用主机网络与 /dev/net/tun"
    BUILD=$(mktemp -d /tmp/susanin-ay-image.XXXXXX)
    install -m 0755 "$BIN" "$BUILD/susanin-tunnel-server"
    cat > "$BUILD/Dockerfile" <<'EOF'
# Образ из одного статического бинарника: внешний registry не нужен.
FROM scratch
COPY susanin-tunnel-server /susanin-tunnel-server
ENTRYPOINT ["/susanin-tunnel-server"]
EOF
    if command -v sha256sum >/dev/null 2>&1; then
        IMG="susanin-ay:$(sha256sum "$BIN" | cut -c1-12)"
    else
        IMG="susanin-ay:latest"
    fi
    docker build --pull=false -t "$IMG" "$BUILD" >/dev/null || {
        rm -rf "$BUILD"
        die "не удалось собрать образ $IMG" "failed to build image $IMG" \
            "无法构建镜像 $IMG"
    }
    rm -rf "$BUILD"
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    # SELinux (Fedora/Rocky/Alma/CentOS) не даёт контейнеру трогать /dev/net/tun
    # и читать /etc/susanin, если метки не настроены: для такого контейнера
    # (сеть хоста, NET_ADMIN) снимаем метку — это штатный приём для сетевых служб.
    SELINUX_OPT=""
    if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ]; then
        SELINUX_OPT="--security-opt label=disable"
        say "SELinux Enforcing: контейнер запускаю с --security-opt label=disable" \
            "SELinux Enforcing: starting the container with --security-opt label=disable" \
            "SELinux Enforcing：容器使用 --security-opt label=disable 启动"
    fi
    if ! docker run -d --name "$CONTAINER" \
            --restart unless-stopped \
            --network host \
            --cap-add NET_ADMIN --cap-add NET_RAW \
            --device /dev/net/tun \
            $SELINUX_OPT \
            -v /etc/susanin:/etc/susanin:ro \
            "$IMG" --config=/etc/susanin/tunnel-server.conf >/dev/null; then
        docker logs --tail 30 "$CONTAINER" 2>/dev/null || true
        die "контейнер не запустился (журнал выше)" \
            "the container failed to start (see the log above)" \
            "容器启动失败（见上方日志）"
    fi
    sleep 1
    if [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || true)" != "true" ]; then
        docker logs --tail 30 "$CONTAINER" 2>/dev/null || true
        die "контейнер не работает (журнал выше)" \
            "the container is not running (see the log above)" \
            "容器未运行（见上方日志）"
    fi
    say "контейнер запущен: $CONTAINER ($IMG)" \
        "container is running: $CONTAINER ($IMG)" \
        "容器已启动：$CONTAINER（$IMG）"
    STATUS_CMD="docker inspect $CONTAINER"
    LOG_CMD="docker logs -f $CONTAINER"
    HUP_CMD="docker kill -s HUP $CONTAINER"
    USR1_CMD="docker kill -s USR1 $CONTAINER"
else
    say "systemd: /etc/systemd/system/susanin-tunnel-server.service" \
        "systemd: /etc/systemd/system/susanin-tunnel-server.service" \
        "systemd：/etc/systemd/system/susanin-tunnel-server.service"
    install -m 0644 "$DIR/server/systemd/susanin-tunnel-server.service" "$UNIT"
    systemctl daemon-reload
    systemctl enable susanin-tunnel-server >/dev/null 2>&1 || true
    if ! systemctl restart susanin-tunnel-server; then
        journalctl -u susanin-tunnel-server -n 30 --no-pager 2>/dev/null || true
        die "служба не запустилась (журнал выше)" \
            "service failed to start (see the journal above)" \
            "服务启动失败（见上方日志）"
    fi
    sleep 1
    if ! systemctl is-active --quiet susanin-tunnel-server; then
        journalctl -u susanin-tunnel-server -n 30 --no-pager 2>/dev/null || true
        die "служба не поднялась (журнал выше)" \
            "service is not running (see the journal above)" \
            "服务未运行（见上方日志）"
    fi
    say "служба запущена" "service is running" "服务已启动"
    STATUS_CMD="systemctl status susanin-tunnel-server"
    LOG_CMD="journalctl -u susanin-tunnel-server -f"
    HUP_CMD="kill -HUP <PID>"
    USR1_CMD="kill -USR1 <PID>"
fi

# --- DNS-резолвер для AY: dnsproxy на 10.23.0.1:53 через tun10 --------------
TUN_ADDR=$(printf '%s' "${TUN_IP%%/*}" | tr -d ' \t\r')
DP_DIR=/opt/dnsproxy
DP_BIN=$DP_DIR/dnsproxy
DP_UNIT=/etc/systemd/system/dnsproxy.service
say "dnsproxy: $TUN_ADDR:53 на $TUN_IF (DoH/DoT + резервные апстримы)" \
    "dnsproxy: $TUN_ADDR:53 on $TUN_IF (DoH/DoT + plain upstreams)" \
    "dnsproxy：$TUN_IF 上的 $TUN_ADDR:53（DoH/DoT + 普通上游）"

if [ ! -x "$DP_BIN" ]; then
    if [ -x "$DIR/build/dnsproxy-linux-amd64" ]; then
        install -d -m 0755 "$DP_DIR"
        install -m 0755 "$DIR/build/dnsproxy-linux-amd64" "$DP_BIN"
    else
        TMPD=$(mktemp -d /tmp/dnsproxy.XXXXXX)
        DP_URL="https://github.com/AdguardTeam/dnsproxy/releases/download/$DP_VER/dnsproxy-linux-amd64-$DP_VER.tar.gz"
        say "скачиваю dnsproxy $DP_VER с GitHub" \
            "downloading dnsproxy $DP_VER from GitHub" \
            "从 GitHub 下载 dnsproxy $DP_VER"
        dp_ok=0
        if command -v curl >/dev/null 2>&1; then
            curl -fsSL -o "$TMPD/dnsproxy.tar.gz" "$DP_URL" && dp_ok=1 || dp_ok=0
        fi
        if [ "$dp_ok" = 0 ] && command -v wget >/dev/null 2>&1; then
            wget -q -O "$TMPD/dnsproxy.tar.gz" "$DP_URL" && dp_ok=1 || dp_ok=0
        fi
        [ "$dp_ok" = 1 ] || { rm -rf "$TMPD"; die "не удалось скачать dnsproxy ($DP_URL)" \
            "failed to download dnsproxy ($DP_URL)" \
            "无法下载 dnsproxy（$DP_URL）"; }
        tar -xzf "$TMPD/dnsproxy.tar.gz" -C "$TMPD" || { rm -rf "$TMPD"; die \
            "не удалось распаковать dnsproxy" "failed to unpack dnsproxy" "无法解压 dnsproxy"; }
        if command -v sha256sum >/dev/null 2>&1 && [ -n "${DP_SHA256:-}" ]; then
            dp_sum=$(sha256sum "$TMPD/linux-amd64/dnsproxy" | awk '{print $1}')
            if [ "$dp_sum" != "$DP_SHA256" ]; then
                rm -rf "$TMPD"
                die "контрольная сумма dnsproxy не совпала" \
                    "dnsproxy checksum mismatch" \
                    "dnsproxy 校验和不匹配"
            fi
        fi
        install -d -m 0755 "$DP_DIR"
        install -m 0755 "$TMPD/linux-amd64/dnsproxy" "$DP_BIN"
        rm -rf "$TMPD"
    fi
fi
[ -x "$DP_BIN" ] || die "нет dnsproxy: $DP_BIN" "no dnsproxy: $DP_BIN" "缺少 dnsproxy：$DP_BIN"

if [ "$SVC" = systemd ]; then
    cat > "$DP_UNIT" <<EOF
[Unit]
Description=dnsproxy — DNS-резолвер туннеля Susanin.Keenetic.AY
Documentation=https://github.com/AdguardTeam/dnsproxy
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=$DP_BIN --listen=$TUN_ADDR --port=53 --upstream=https://dns.google/dns-query --upstream=tls://one.one.one.one --upstream=tls://dns.google --upstream=1.1.1.1:53 --upstream=9.9.9.9:53 --upstream=8.8.8.8:53 --upstream=8.8.4.4:53 --upstream=77.88.8.8:53 --upstream=1.0.0.1:53 --upstream-mode=parallel --bootstrap=1.1.1.1:53 --bootstrap=8.8.8.8:53 --fallback=77.88.8.8:53 --fallback=1.1.1.1:53 --cache --cache-size=4194304 --timeout=3s
Restart=on-failure
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    if systemctl list-unit-files dnsmasq.service 2>/dev/null | grep -q dnsmasq; then
        say "dnsmasq: отключаю (резолвер туннеля теперь dnsproxy)" \
            "dnsmasq: disabling (the tunnel resolver is dnsproxy now)" \
            "dnsmasq：正在停用（隧道解析器现为 dnsproxy）"
        systemctl disable --now dnsmasq >/dev/null 2>&1 || true
    fi
    rm -f /etc/dnsmasq.d/susanin-ay.conf
    systemctl enable dnsproxy >/dev/null 2>&1 || true
    if ! systemctl restart dnsproxy; then
        journalctl -u dnsproxy -n 30 --no-pager 2>/dev/null || true
        die "dnsproxy не запустился (журнал выше)" \
            "dnsproxy failed to start (see the journal above)" \
            "dnsproxy 启动失败（见上方日志）"
    fi
    sleep 2
    if ! systemctl is-active --quiet dnsproxy; then
        journalctl -u dnsproxy -n 30 --no-pager 2>/dev/null || true
        die "dnsproxy не активен (журнал выше)" \
            "dnsproxy is not active (see the journal above)" \
            "dnsproxy 未运行（见上方日志）"
    fi
    if command -v ss >/dev/null 2>&1 && ! ss -lun 2>/dev/null | grep -q "$TUN_ADDR:53"; then
        die "dnsproxy не слушает $TUN_ADDR:53 — проверьте journalctl -u dnsproxy" \
            "dnsproxy is not listening on $TUN_ADDR:53 — check journalctl -u dnsproxy" \
            "dnsproxy 未监听 $TUN_ADDR:53——请检查 journalctl -u dnsproxy"
    fi
    say "DNS туннеля работает: $TUN_ADDR:53 (dnsproxy)" \
        "tunnel DNS is working: $TUN_ADDR:53 (dnsproxy)" \
        "隧道 DNS 工作正常：$TUN_ADDR:53（dnsproxy）"
else
    say "systemd не найден — dnsproxy не настроен автоматически; поднимите резолвер $TUN_ADDR:53 вручную" \
        "systemd not found — dnsproxy was not configured automatically; run a resolver on $TUN_ADDR:53 manually" \
        "未找到 systemd——未自动配置 dnsproxy；请手动在 $TUN_ADDR:53 运行 DNS 解析器"
fi

# --- файрвол: UDP-порт туннеля ---------------------------------------------
# На Ubuntu порт обычно закрыт только security group облака, а на
# Fedora/Rocky/Alma по умолчанию работает firewalld — без открытия порта
# служба поднимется, но клиент не подключится.
FW_OPENED=""
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
    if ufw allow "$PORT"/udp >/dev/null 2>&1; then
        FW_OPENED="ufw"
    fi
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if firewall-cmd --permanent --add-port="$PORT"/udp >/dev/null 2>&1 && \
       firewall-cmd --reload >/dev/null 2>&1; then
        FW_OPENED="${FW_OPENED:+$FW_OPENED, }firewalld"
    fi
fi
if [ -n "$FW_OPENED" ]; then
    say "файрвол: UDP/$PORT открыт ($FW_OPENED)" \
        "firewall: UDP/$PORT opened ($FW_OPENED)" \
        "防火墙：已放行 UDP/$PORT（$FW_OPENED）"
fi

# --- итог -------------------------------------------------------------------
KEYVAL=$(cat "$KEY")
if [ "${AY_KEY_QUIET:-0}" = "1" ]; then
    KEYTXT=$(loc "Ключ (поле «Ключ» в разделе AY):     скрыт — панель сохранила его сама" \
                 "Key (the \"Key\" field in the AY section): hidden — the panel saved it" \
                 "密钥（AY 分区的“密钥”字段）：        已隐藏——面板已保存")
else
    KEYTXT=$(loc "Ключ (поле «Ключ» в разделе AY):     $KEYVAL" \
                 "Key (the \"Key\" field in the AY section): $KEYVAL" \
                 "密钥（AY 分区的“密钥”字段）：        $KEYVAL")
fi
# Адрес для подсказки: источник default-route (eth0), а не docker0, который
# `hostname -I` часто отдаёт первым. Публичный EIP облака отсюда не виден.
ADDR=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9][0-9.]*\).*/\1/p' | head -n 1)
[ -n "${ADDR:-}" ] || ADDR=$(hostname -I 2>/dev/null | awk '{print $1}')
[ -n "${ADDR:-}" ] || ADDR=$(loc "<адрес этого сервера>" "<address of this server>" "本服务器地址")
MPID=$(systemctl show -p MainPID --value susanin-tunnel-server 2>/dev/null || true)
[ -n "${MPID:-}" ] || MPID=$(pgrep -f '/usr/local/sbin/susanin-tunnel-server' 2>/dev/null | head -n 1 || true)
[ -n "${MPID:-}" ] || MPID='<PID>'
HUP_CMD=$(printf '%s' "$HUP_CMD" | sed "s/<PID>/$MPID/")
USR1_CMD=$(printf '%s' "$USR1_CMD" | sed "s/<PID>/$MPID/")

case "$AY_LANG" in
ru)
cat <<EOF

=== Готово ===
Сервер (в панели Susanin.Keenetic): $ADDR
  ^ это адрес машины; если VDI за NAT/EIP — укажите публичный адрес
UDP-порт:                            $PORT
$KEYTXT
Туннель:                             $TUN_IF ($TUN_IP)
DNS туннеля:                         $TUN_ADDR:53 (dnsproxy, DoH/DoT + 1.1.1.1/9.9.9.9)

Проверка и обслуживание:
  $STATUS_CMD
  $LOG_CMD
  $HUP_CMD     # сводка счётчиков и сессий
  $USR1_CMD    # только список сессий

ВАЖНО: ufw/firewalld открыты автоматически; в облаке откройте UDP/$PORT в security group.
Ключ — секрет: не публикуйте его и не пересылайте открытым каналом.
EOF
;;
zh)
cat <<EOF

=== 完成 ===
服务器（填入 Susanin.Keenetic 面板）：$ADDR
  ^ 这是本机地址；如果 VDI 位于 NAT/EIP 之后，请填写公网地址
UDP 端口：                           $PORT
$KEYTXT
隧道：                               $TUN_IF ($TUN_IP)
隧道 DNS：                           $TUN_ADDR:53 (dnsproxy, DoH/DoT + 1.1.1.1/9.9.9.9)

检查与维护：
  $STATUS_CMD
  $LOG_CMD
  $HUP_CMD     # 计数器与会话摘要
  $USR1_CMD    # 仅会话列表

重要：ufw/firewalld 已自动放行；云环境中请在安全组放行 UDP/$PORT。
密钥属于机密：不要公开，也不要通过明文渠道传输。
EOF
;;
*)
cat <<EOF

=== Done ===
Server (in the Susanin.Keenetic panel): $ADDR
  ^ this is the machine address; if the VDI is behind NAT/EIP, use the public one
UDP port:                            $PORT
$KEYTXT
Tunnel:                              $TUN_IF ($TUN_IP)
Tunnel DNS:                          $TUN_ADDR:53 (dnsproxy, DoH/DoT + 1.1.1.1/9.9.9.9)

Checks and maintenance:
  $STATUS_CMD
  $LOG_CMD
  $HUP_CMD     # counters and sessions summary
  $USR1_CMD    # sessions list only

IMPORTANT: ufw/firewalld were opened automatically; open UDP/$PORT in the cloud security group.
The key is a secret: do not publish it or send it over an open channel.
EOF
;;
esac
