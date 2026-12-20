# Susanin AY — server for Linux (x86-64)

**Русский** · [English](#english) · [简体中文](#简体中文)

## Русский

Готовый статический бинарник сервера туннеля и установщик для Linux (x86-64).
Исходных кодов в комплекте нет — только исполняемый файл и скрипты установки.

### Платформа

Бинарник статический и работает на любом Linux x86-64. Установщик сам подбирает
пакетный менеджер: `apt` (Debian/Ubuntu), `dnf`/`yum` (Fedora/Rocky/Alma/
CentOS/RHEL), `pacman` (Arch), `zypper` (openSUSE), `apk` (Alpine); служба
ставится через `systemd`, а на системах без `systemd` — в Docker. Для других
архитектур (arm64 и т.п.) нужна отдельная сборка.

### Состав

- `build/susanin-tunnel-server.x86_64` — статический бинарник (Linux x86-64);
- `install-vps.sh` — установка на VPS/VDI с Linux (Debian/Ubuntu, Fedora/Rocky/Alma/CentOS, Arch, openSUSE; язык вывода: русский,
  английский, упрощённый китайский; выбирается по `LANG`/`LC_ALL`, по умолчанию
  английский, переопределяется `AY_LANG=ru|en|zh`);
- `server/config/tunnel-server.conf.example` — пример конфигурации;
- `server/systemd/susanin-tunnel-server.service` — systemd-юнит;
- `server/tools/vps-setup.sh` — sysctl (в т.ч. UDP-буферы под RTT туннеля)/NAT/MSS/rp_filter (вызывается установщиком);
- `SHA256SUMS` — контрольные суммы.

DNS-резолвер туннеля — [AdGuard dnsproxy](https://github.com/AdguardTeam/dnsproxy)
v0.87.1: установщик скачивает его с GitHub (нужны `curl`/`wget` и `tar`) и
ставит службой `dnsproxy` на `10.23.0.1:53` (DoH/DoT-апстримы + обычные
1.1.1.1/9.9.9.9/8.8.8.8/8.8.4.4/77.88.8.8/1.0.0.1, опрос параллельный).
Старый `dnsmasq` отключается. Без сети бинарник можно положить в
`build/dnsproxy-linux-amd64`.

### Установка

```sh
sha256sum -c SHA256SUMS
sudo sh install-vps.sh            # английский по умолчанию
sudo AY_LANG=ru sh install-vps.sh # русский
sudo AY_LANG=zh sh install-vps.sh # 简体中文
```

Установщик идемпотентен: бинарник кладётся в `/usr/local/sbin`, ключ
`/etc/susanin/tunnel.key` и конфиг `/etc/susanin/tunnel-server.conf` при
повторном запуске не перезаписываются.

После установки:

```sh
systemctl status susanin-tunnel-server
journalctl -u susanin-tunnel-server -n 50 --no-pager
systemctl status dnsproxy
journalctl -u dnsproxy -n 50 --no-pager
```

### Docker

```sh
sudo sh install-vps.sh --docker
```

Образ собирается на самом сервере из статического бинарника (`FROM scratch`),
внешний registry не нужен. Контейнер работает в сети хоста с `NET_ADMIN` и
`/dev/net/tun`, поэтому tun-интерфейс создаётся в сети хоста, а NAT/MSS и
dnsproxy настраиваются на нём же, как при обычной установке. Журнал службы —
`docker logs -f susanin-tunnel-server`; ключ и конфиг остаются в `/etc/susanin`
и переживают переустановку. Docker должен быть установлен заранее
(`docker info` должен отвечать).

### Установка из панели роутера

В разделе «VPN / Egress → Susanin.Keenetic.AY» нажмите «Установить», укажите
`адрес:порт` SSH, пароль root и, если нужно, «Установить в Docker». Роутер сам
передаст этот набор, запустит установщик, прочитает ключ и заполнит
`ay_server`/`ay_port`/`ay_key`, включит `egress_type=ay` и подключится.
Пароль используется только для установки и не сохраняется.

### Параметры для роутера

Установщик печатает ключ и адрес. В панели роутера:

- `ay_server` — публичный адрес VPS;
- `ay_port` — UDP-порт (по умолчанию 5004);
- `ay_key` — содержимое `/etc/susanin/tunnel.key`.

DNS клиентов LAN при `dns_lan=1` и `dns_lan_via=ay` идёт на `10.23.0.1:53`;
серверный `dnsproxy` слушает этот адрес сам.

### Firewall

Откройте UDP-порт туннеля (по умолчанию 5004/udp) на внешнем интерфейсе.
Установщик настраивает NAT/MSS для трафика из `10.23.0.0/24`.

### Проверка

```sh
/usr/local/sbin/susanin-tunnel-server --help
/usr/local/sbin/susanin-tunnel-server --keygen
```

`--keygen` печатает новый ключ; его же нужно прописать в `ay_key` на роутере.

## English

A ready-to-run static tunnel server binary and installer for Linux (x86-64).
No source code is included — only the executable and installation scripts.

### Platform

The binary is static and runs on any Linux x86-64. The installer detects the
package manager: `apt` (Debian/Ubuntu), `dnf`/`yum` (Fedora/Rocky/Alma/CentOS/
RHEL), `pacman` (Arch), `zypper` (openSUSE), `apk` (Alpine); the service runs
under `systemd` or, without systemd, in Docker. Other architectures (arm64 etc.)
need a separate build.

### Contents

- `build/susanin-tunnel-server.x86_64` — static binary (Linux x86-64);
- `install-vps.sh` — installation on a VPS/VDI with Linux (Debian/Ubuntu, Fedora/Rocky/Alma/CentOS, Arch, openSUSE; output language:
  Russian, English, Simplified Chinese; detected from `LANG`/`LC_ALL`, English
  by default, override with `AY_LANG=ru|en|zh`);
- `server/config/tunnel-server.conf.example` — configuration example;
- `server/systemd/susanin-tunnel-server.service` — systemd unit;
- `server/tools/vps-setup.sh` — sysctl (including UDP buffers for the tunnel RTT)/NAT/MSS/rp_filter (called by the installer);
- `SHA256SUMS` — checksums.

The tunnel DNS resolver is [AdGuard dnsproxy](https://github.com/AdguardTeam/dnsproxy)
v0.87.1: the installer downloads it from GitHub (requires `curl`/`wget` and
`tar`) and runs it as the `dnsproxy` service on `10.23.0.1:53` (DoH/DoT
upstreams + plain 1.1.1.1/9.9.9.9/8.8.8.8/8.8.4.4/77.88.8.8/1.0.0.1, parallel
mode). The old `dnsmasq` is disabled. For an offline install put the binary
into `build/dnsproxy-linux-amd64`.

### Install

```sh
sha256sum -c SHA256SUMS
sudo sh install-vps.sh            # English by default
sudo AY_LANG=ru sh install-vps.sh # Russian
sudo AY_LANG=zh sh install-vps.sh # Simplified Chinese
```

The installer is idempotent: the binary goes to `/usr/local/sbin`, while the key
`/etc/susanin/tunnel.key` and the config `/etc/susanin/tunnel-server.conf` are
never overwritten on re-run.

After installation:

```sh
systemctl status susanin-tunnel-server
journalctl -u susanin-tunnel-server -n 50 --no-pager
systemctl status dnsproxy
journalctl -u dnsproxy -n 50 --no-pager
```

### Docker

```sh
sudo sh install-vps.sh --docker
```

The image is built on the server itself from the static binary (`FROM scratch`),
so no external registry is needed. The container runs on the host network with
`NET_ADMIN` and `/dev/net/tun`: the tun interface is created in the host network,
and NAT/MSS and dnsproxy are configured on it exactly like the regular install.
The service log is `docker logs -f susanin-tunnel-server`; the key and config
stay in `/etc/susanin` and survive reinstalls. Docker must be installed in
advance (`docker info` must respond).

### Install from the router panel

In the “VPN / Egress → Susanin.Keenetic.AY” section press “Install”, enter the
SSH `address:port`, the root password and, if needed, “Install in Docker”. The
router uploads this bundle, runs the installer, reads the key and fills
`ay_server`/`ay_port`/`ay_key`, sets `egress_type=ay` and connects. The password
is used only for the installation and is never stored.

### Router parameters

The installer prints the key and the address. In the router panel:

- `ay_server` — public address of the VPS;
- `ay_port` — UDP port (5004 by default);
- `ay_key` — contents of `/etc/susanin/tunnel.key`.

With `dns_lan=1` and `dns_lan_via=ay`, LAN clients resolve through
`10.23.0.1:53`; the server-side `dnsproxy` listens on that address.

### Firewall

Open the tunnel UDP port (5004/udp by default) on the external interface.
The installer sets up NAT/MSS for traffic from `10.23.0.0/24`.

### Check

```sh
/usr/local/sbin/susanin-tunnel-server --help
/usr/local/sbin/susanin-tunnel-server --keygen
```

`--keygen` prints a new key; put the same value into `ay_key` on the router.

## 简体中文

适用于 Linux (x86-64) 的隧道服务器静态二进制文件和安装脚本。
安装包中不包含源代码，只有可执行文件和安装脚本。

### 平台

二进制为静态链接，可在任意 Linux x86-64 上运行。安装脚本会自动识别包管理器：
`apt`（Debian/Ubuntu）、`dnf`/`yum`（Fedora/Rocky/Alma/CentOS/RHEL）、
`pacman`（Arch）、`zypper`（openSUSE）、`apk`（Alpine）；服务使用 `systemd`，
无 systemd 的系统可安装到 Docker。其他架构（arm64 等）需单独构建。

### 内容

- `build/susanin-tunnel-server.x86_64` — 静态二进制文件（Linux x86-64）；
- `install-vps.sh` — 在 Linux 的 VPS/VDI 上安装（Debian/Ubuntu、Fedora/Rocky/Alma/CentOS、Arch、openSUSE；输出语言：俄语、英语、
  简体中文；根据 `LANG`/`LC_ALL` 自动选择，默认英语，可用 `AY_LANG=ru|en|zh`
  指定）；
- `server/config/tunnel-server.conf.example` — 配置示例；
- `server/systemd/susanin-tunnel-server.service` — systemd 服务单元；
- `server/tools/vps-setup.sh` — sysctl（含按隧道 RTT 调整的 UDP 缓冲区）/NAT/MSS/rp_filter（由安装脚本调用）；
- `SHA256SUMS` — 校验和。

隧道的 DNS 解析器是 [AdGuard dnsproxy](https://github.com/AdguardTeam/dnsproxy)
v0.87.1：安装脚本从 GitHub 下载（需要 `curl`/`wget` 和 `tar`），以 `dnsproxy`
服务监听 `10.23.0.1:53`（DoH/DoT 上游 + 普通
1.1.1.1/9.9.9.9/8.8.8.8/8.8.4.4/77.88.8.8/1.0.0.1 并行查询）。旧的
`dnsmasq` 会被停用。离线安装可将二进制文件放到 `build/dnsproxy-linux-amd64`。

### 安装

```sh
sha256sum -c SHA256SUMS
sudo sh install-vps.sh            # 默认英语
sudo AY_LANG=ru sh install-vps.sh # 俄语
sudo AY_LANG=zh sh install-vps.sh # 简体中文
```

安装脚本是幂等的：二进制文件安装到 `/usr/local/sbin`，重复运行时不会覆盖
密钥 `/etc/susanin/tunnel.key` 和配置 `/etc/susanin/tunnel-server.conf`。

安装完成后：

```sh
systemctl status susanin-tunnel-server
journalctl -u susanin-tunnel-server -n 50 --no-pager
systemctl status dnsproxy
journalctl -u dnsproxy -n 50 --no-pager
```

### Docker

```sh
sudo sh install-vps.sh --docker
```

镜像在服务器上由静态二进制文件构建（`FROM scratch`），无需外部 registry。
容器使用主机网络，带 `NET_ADMIN` 和 `/dev/net/tun`：tun 接口创建在主机网络中，
NAT/MSS 和 dnsproxy 也配置在主机上，与普通安装相同。服务日志：
`docker logs -f susanin-tunnel-server`；密钥和配置保存在 `/etc/susanin`，
重装不会覆盖。需要预先安装 Docker（`docker info` 应有响应）。

### 从路由器面板安装

在“VPN / Egress → Susanin.Keenetic.AY”分区点击“安装”，填写 SSH
`地址:端口`、root 密码，必要时勾选“安装到 Docker”。路由器会自行上传此安装包、
运行安装脚本、读取密钥并填写 `ay_server`/`ay_port`/`ay_key`，设置
`egress_type=ay` 并连接。密码仅用于安装，不会保存。

### 路由器参数

安装脚本会输出密钥和地址。在路由器面板中填写：

- `ay_server` — VPS 的公网地址；
- `ay_port` — UDP 端口（默认 5004）；
- `ay_key` — `/etc/susanin/tunnel.key` 的内容。

当 `dns_lan=1` 且 `dns_lan_via=ay` 时，局域网客户端的 DNS 请求走
`10.23.0.1:53`，由服务器端的 `dnsproxy` 响应。

### 防火墙

请在外网接口放行隧道的 UDP 端口（默认 5004/udp）。
安装脚本会为 `10.23.0.0/24` 的流量配置 NAT/MSS。

### 检查

```sh
/usr/local/sbin/susanin-tunnel-server --help
/usr/local/sbin/susanin-tunnel-server --keygen
```

`--keygen` 会输出新密钥；请将同样的值填入路由器的 `ay_key`。
