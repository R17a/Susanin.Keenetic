/* ay_install.c — установка службы AY на удалённый сервер из веб-панели.
 *
 * Почему отдельный процесс: установка идёт минутами (передача набора, apt на
 * сервере), а HTTP-обработчик веб-панели живёт в форкнутом ребёнке и обязан
 * ответить сразу. Поэтому POST /api/ay/install только пишет файл запроса и
 * запускает `susanin-agent ay-install run`; состояние — в var/ay-install.
 *
 * Как ходим на сервер:
 *  - openssh-client на роутере (`ssh`), вход root по паролю;
 *  - пароль передаётся не в argv (его видно в ps), а через SSH_ASKPASS:
 *    файл askpass в каталоге 0700 читает пароль из файла 0600;
 *  - ключ хоста запоминается в known_hosts каталога задачи (TOFU:
 *    StrictHostKeyChecking=accept-new), смена ключа — ошибка;
 *  - набор сервера (ay-server из поставки) уезжает потоком tar | ssh, без scp
 *    (scp в OpenSSH 9+ требует sftp-server на той стороне).
 *
 * После успеха настройки роутера пишутся сами (ay_server/ay_port/ay_key,
 * egress_type=ay, var/ay.desired=1) и агенту уходит SIGHUP.
 */
#define _GNU_SOURCE
#include "ay_install.h"
#include "config.h"
#include "ay_client.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define AYI_BUNDLE     "/opt/susanin/ay-server"
#define AYI_REMOTE_DIR "/tmp/susanin-ay-install"
#define AYI_LOG_MAX_TAIL 4000           /* хвост журнала в JSON панели       */
#define AYI_MSG_MAX   320
#define AYI_PATH_MAX  128
#define AYI_TIMEOUT_SSH    30
#define AYI_TIMEOUT_PROBE  45
#define AYI_TIMEOUT_UPLOAD 300
#define AYI_TIMEOUT_INSTALL 900
#define AYI_TIMEOUT_COLLECT 60

/* Что перевозим на сервер (относительно /opt/susanin/ay-server). Порядок не
 * важен; SHA256SUMS едет вместе с файлами и проверяется на сервере. */
static const struct {
    const char *rel;
} g_bundle[] = {
    { "install-vps.sh" },
    { "SHA256SUMS" },
    { "README-VPS.md" },
    { "build/susanin-tunnel-server.x86_64" },
    { "server/config/tunnel-server.conf.example" },
    { "server/systemd/susanin-tunnel-server.service" },
    { "server/tools/vps-setup.sh" },
};

static char g_dir[96];
static char g_req[AYI_PATH_MAX], g_status[AYI_PATH_MAX], g_log[AYI_PATH_MAX];
static char g_pw[AYI_PATH_MAX], g_ask[AYI_PATH_MAX], g_known[AYI_PATH_MAX];
static char g_coll[AYI_PATH_MAX], g_lock[AYI_PATH_MAX];
static char g_known_opt[AYI_PATH_MAX + 32];

struct ayi_state {
    char state[16];
    char step[24];
    char op[12];
    char message[AYI_MSG_MAX];
    char host[192];
    int ssh_port;
    int port;
    int docker;
    int key_set;
    long pid;
    time_t started;
    time_t finished;
};

/* --- служебное ----------------------------------------------------------- */

static void paths_init(void)
{
    const char *d = getenv("SUSANIN_AY_INSTALL_DIR");
    if (!d || !*d)
        d = AYI_DIR_DEF;
    snprintf(g_dir, sizeof g_dir, "%.90s", d);
    snprintf(g_req, sizeof g_req, "%s/request", g_dir);
    snprintf(g_status, sizeof g_status, "%s/status", g_dir);
    snprintf(g_log, sizeof g_log, "%s/install.log", g_dir);
    snprintf(g_pw, sizeof g_pw, "%s/pw", g_dir);
    snprintf(g_ask, sizeof g_ask, "%s/askpass", g_dir);
    snprintf(g_known, sizeof g_known, "%s/known_hosts", g_dir);
    snprintf(g_coll, sizeof g_coll, "%s/collect.out", g_dir);
    snprintf(g_lock, sizeof g_lock, "%s/lock", g_dir);
    snprintf(g_known_opt, sizeof g_known_opt, "UserKnownHostsFile=%s", g_known);
}

static const char *conf_path(void)
{
    const char *p = getenv("SUSANIN_CONF");
    return p && *p ? p : "/opt/susanin/etc/susanin.conf";
}

static void sleep_ms(int ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

/* Одностройковое значение для файла состояния: без переводов строк. */
static void one_line(char *s)
{
    for (; s && *s; s++)
        if (*s == '\n' || *s == '\r' || *s == '\t')
            *s = ' ';
}

static int mkdir_one(const char *path)
{
    if (mkdir(path, 0700) == 0)
        return 0;
    return errno == EEXIST ? 0 : -1;
}

static int put_file(const char *path, const char *data, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, mode);
    size_t n = strlen(data), off = 0;

    if (fd < 0)
        return -1;
    while (off < n) {
        ssize_t w = write(fd, data + off, n - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    return close(fd) == 0 ? 0 : -1;
}

static int read_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY);
    ssize_t r;

    if (cap == 0)
        return -1;
    if (fd < 0)
        return -1;
    r = read(fd, buf, cap - 1);
    close(fd);
    if (r < 0)
        return -1;
    buf[r] = '\0';
    return (int)r;
}

static int proc_alive(long pid)
{
    if (pid <= 0)
        return 0;
    if (kill((pid_t)pid, 0) == 0)
        return 1;
    return errno == EPERM;
}

/* --- файл состояния ------------------------------------------------------ */

static void state_default(struct ayi_state *st)
{
    memset(st, 0, sizeof *st);
    snprintf(st->state, sizeof st->state, "%s", "idle");
    snprintf(st->op, sizeof st->op, "%s", "install");
    st->ssh_port = 22;
}

static int state_save(struct ayi_state *st)
{
    char tmp[160];
    FILE *f;

    one_line(st->message);
    one_line(st->host);
    snprintf(tmp, sizeof tmp, "%s.tmp", g_status);
    f = fopen(tmp, "w");
    if (!f)
        return -1;
    fprintf(f, "state=%s\nstep=%s\nop=%s\nmessage=%s\nhost=%s\nssh_port=%d\n"
               "port=%d\ndocker=%d\nkey_set=%d\npid=%ld\nstarted=%ld\nfinished=%ld\n",
            st->state, st->step, st->op, st->message, st->host, st->ssh_port,
            st->port, st->docker, st->key_set, st->pid,
            (long)st->started, (long)st->finished);
    if (fflush(f) != 0 || fclose(f) != 0) {
        remove(tmp);
        return -1;
    }
    if (rename(tmp, g_status) != 0) {
        remove(tmp);
        return -1;
    }
    return 0;
}

static void kv_long(const char *line, const char *key, long *out)
{
    size_t k = strlen(key);
    if (!strncmp(line, key, k) && line[k] == '=')
        *out = strtol(line + k + 1, NULL, 10);
}

static void kv_int(const char *line, const char *key, int *out)
{
    long v;
    size_t k = strlen(key);

    if (!strncmp(line, key, k) && line[k] == '=') {
        v = strtol(line + k + 1, NULL, 10);
        *out = (int)v;
    }
}

static void kv_time(const char *line, const char *key, time_t *out)
{
    long v;
    size_t k = strlen(key);

    if (!strncmp(line, key, k) && line[k] == '=') {
        v = strtol(line + k + 1, NULL, 10);
        *out = (time_t)v;
    }
}

static void kv_str(const char *line, const char *key, char *out, size_t n)
{
    size_t k = strlen(key);
    if (!strncmp(line, key, k) && line[k] == '=') {
        snprintf(out, n, "%s", line + k + 1);
        out[strcspn(out, "\r\n")] = '\0';
    }
}

static int state_load(struct ayi_state *st)
{
    FILE *f;
    char line[512];

    state_default(st);
    f = fopen(g_status, "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof line, f)) {
        kv_str(line, "state", st->state, sizeof st->state);
        kv_str(line, "step", st->step, sizeof st->step);
        kv_str(line, "op", st->op, sizeof st->op);
        kv_str(line, "message", st->message, sizeof st->message);
        kv_str(line, "host", st->host, sizeof st->host);
        kv_int(line, "ssh_port", &st->ssh_port);
        kv_int(line, "port", &st->port);
        kv_int(line, "docker", &st->docker);
        kv_int(line, "key_set", &st->key_set);
        kv_long(line, "pid", &st->pid);
        kv_time(line, "started", &st->started);
        kv_time(line, "finished", &st->finished);
    }
    fclose(f);
    return 0;
}

int ayi_job_running(void)
{
    struct ayi_state st;

    paths_init();
    if (state_load(&st) != 0)
        return 0;
    return !strcmp(st.state, "running") && proc_alive(st.pid);
}

/* --- журнал задачи ------------------------------------------------------- */

static void ayl(const char *fmt, ...)
{
    char buf[1024];
    char tbuf[32];
    time_t now = time(NULL);
    struct tm tmv;
    va_list ap;
    int fd, n;

    localtime_r(&now, &tmv);
    strftime(tbuf, sizeof tbuf, "%H:%M:%S", &tmv);
    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    fd = open(g_log, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0)
        return;
    {
        char line[1100];
        int m = snprintf(line, sizeof line, "[%s] %s\n", tbuf, buf);
        if (m > 0) {
            ssize_t w = write(fd, line,
                              (size_t)m < sizeof line ? (size_t)m : sizeof line - 1);
            (void)w;
        }
    }
    close(fd);
}

/* --- разбор адреса ------------------------------------------------------- */

static int host_char_ok(unsigned char c)
{
    return isalnum(c) || c == '.' || c == '-' || c == '_' || c == ':';
}

int ayi_parse_target(const char *s, char *host, size_t hsz, int *port,
                     char *err, size_t esz)
{
    char buf[192];
    size_t len;
    char *h;
    int p = 22;

    if (host && hsz)
        host[0] = '\0';
    if (port)
        *port = 22;
    if (err && esz)
        err[0] = '\0';
    if (!s)
        s = "";
    while (*s == ' ' || *s == '\t')
        s++;
    len = strlen(s);
    while (len && (s[len - 1] == ' ' || s[len - 1] == '\t'))
        len--;
    if (len == 0 || len >= sizeof buf) {
        snprintf(err, esz, "укажите адрес сервера (например 192.0.2.10:22)");
        return -1;
    }
    memcpy(buf, s, len);
    buf[len] = '\0';

    h = buf;
    if (*h == '[') {                       /* [IPv6]:port */
        char *rb = strchr(h, ']');
        if (!rb) {
            snprintf(err, esz, "не закрыта скобка IPv6-адреса");
            return -1;
        }
        *rb = '\0';
        h++;
        if (rb[1] == ':') {
            char *end;
            long v = strtol(rb + 2, &end, 10);
            if (!rb[2] || *end || v < 1 || v > 65535) {
                snprintf(err, esz, "неверный порт SSH");
                return -1;
            }
            p = (int)v;
        } else if (rb[1] != '\0') {
            snprintf(err, esz, "после ] допустим только :порт");
            return -1;
        }
    } else {
        char *colon = strrchr(h, ':');
        if (colon && strchr(h, ':') != colon) {
            snprintf(err, esz, "IPv6-адрес укажите в квадратных скобках: [::1]:22");
            return -1;
        }
        if (colon) {
            char *end;
            long v = strtol(colon + 1, &end, 10);
            if (!colon[1] || *end || v < 1 || v > 65535) {
                snprintf(err, esz, "неверный порт SSH");
                return -1;
            }
            p = (int)v;
            *colon = '\0';
        }
    }

    if (!*h) {
        snprintf(err, esz, "пустой адрес сервера");
        return -1;
    }
    if (*h == '-' || *h == '@') {
        snprintf(err, esz, "адрес сервера не должен начинаться с '%c'", *h);
        return -1;
    }
    {
        size_t i;
        for (i = 0; h[i]; i++) {
            if (!host_char_ok((unsigned char)h[i])) {
                snprintf(err, esz, "недопустимый символ в адресе сервера: '%c'", h[i]);
                return -1;
            }
        }
    }
    if (strlen(h) >= hsz) {
        snprintf(err, esz, "слишком длинный адрес сервера");
        return -1;
    }
    snprintf(host, hsz, "%s", h);
    if (port)
        *port = p;
    return 0;
}

/* Имя хоста без порта и скобок, в нижнем регистре. */
static void host_only(const char *s, char *out, size_t n)
{
    char buf[192];
    char *h, *colon;
    size_t len, i, j = 0;

    if (!n)
        return;
    out[0] = '\0';
    if (!s)
        return;
    while (*s == ' ' || *s == '\t')
        s++;
    len = strlen(s);
    while (len && (s[len - 1] == ' ' || s[len - 1] == '\t'))
        len--;
    if (len >= sizeof buf)
        len = sizeof buf - 1;
    memcpy(buf, s, len);
    buf[len] = '\0';
    h = buf;
    if (*h == '[') {
        char *rb = strchr(h, ']');
        h++;
        if (rb)
            *rb = '\0';
    }
    colon = strrchr(h, ':');
    if (colon && strchr(h, ':') == colon) {
        int digits = colon[1] != '\0';
        char *q;
        for (q = colon + 1; *q; q++)
            if (!isdigit((unsigned char)*q))
                digits = 0;
        if (digits)
            *colon = '\0';
    }
    for (i = 0; h[i] && j + 1 < n; i++)
        out[j++] = (char)tolower((unsigned char)h[i]);
    out[j] = '\0';
}

int ayi_same_server(const char *a, const char *b)
{
    char ha[192], hb[192];

    host_only(a, ha, sizeof ha);
    host_only(b, hb, sizeof hb);
    if (!ha[0] || !hb[0])
        return 0;
    return strcmp(ha, hb) == 0;
}

/* --- запуск процессов ---------------------------------------------------- */

static int proc_run(char *const argv[], int timeout_s, int logfd,
                    int outfd, int infd)
{
    pid_t p;
    int status = 0;
    time_t deadline = time(NULL) + timeout_s;

    p = fork();
    if (p < 0)
        return -1;
    if (p == 0) {
        setpgid(0, 0);
        if (infd >= 0) {
            dup2(infd, 0);
        } else {
            int dn = open("/dev/null", O_RDONLY);
            if (dn >= 0) {
                dup2(dn, 0);
                if (dn > 2)
                    close(dn);
            }
        }
        if (outfd >= 0)
            dup2(outfd, 1);
        else if (logfd >= 0)
            dup2(logfd, 1);
        if (logfd >= 0)
            dup2(logfd, 2);
        execvp(argv[0], argv);
        _exit(127);
    }
    setpgid(p, p);                          /* гонка с ребёнком безвредна */
    for (;;) {
        pid_t r = waitpid(p, &status, WNOHANG);
        if (r == p)
            break;
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (time(NULL) >= deadline) {
            kill(-p, SIGKILL);
            kill(p, SIGKILL);
            (void)waitpid(p, &status, 0);
            return -1;
        }
        sleep_ms(100);
    }
    if (!WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

static int have_prog(const char *name)
{
    const char *path = getenv("PATH");
    char buf[AYI_PATH_MAX + 64];
    const char *p = path && *path ? path : "/usr/sbin:/usr/bin:/sbin:/bin";

    while (*p) {
        const char *e = strchr(p, ':');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        if (len > 0 && len < AYI_PATH_MAX) {
            snprintf(buf, sizeof buf, "%.*s/%s", (int)len, p, name);
            if (access(buf, X_OK) == 0)
                return 1;
        }
        p = e ? e + 1 : p + strlen(p);
    }
    return 0;
}

static void ssh_argv(char *argv[], int *argc, char *portbuf, char *target,
                     const char *host, int port, const char *cmd)
{
    int n = 0;

    snprintf(portbuf, 8, "%d", port);
    snprintf(target, 200, "root@%s", host);
    argv[n++] = (char *)"ssh";
    argv[n++] = (char *)"-F";
    argv[n++] = (char *)"/dev/null";
    argv[n++] = (char *)"-o";
    argv[n++] = (char *)"StrictHostKeyChecking=accept-new";
    argv[n++] = (char *)"-o";
    argv[n++] = g_known_opt;
    argv[n++] = (char *)"-o";
    argv[n++] = (char *)"PubkeyAuthentication=no";
    argv[n++] = (char *)"-o";
    argv[n++] = (char *)"PreferredAuthentications=password,keyboard-interactive";
    argv[n++] = (char *)"-o";
    argv[n++] = (char *)"NumberOfPasswordPrompts=1";
    argv[n++] = (char *)"-o";
    argv[n++] = (char *)"ConnectTimeout=15";
    argv[n++] = (char *)"-o";
    argv[n++] = (char *)"ServerAliveInterval=15";
    argv[n++] = (char *)"-o";
    argv[n++] = (char *)"ServerAliveCountMax=4";
    argv[n++] = (char *)"-o";
    argv[n++] = (char *)"LogLevel=ERROR";
    argv[n++] = (char *)"-p";
    argv[n++] = portbuf;
    argv[n++] = target;
    argv[n++] = (char *)cmd;
    argv[n] = NULL;
    *argc = n;
}

/* ssh с выводом на экран задачи; infd >= 0 — подать ему stdin (поток tar). */
static int ssh_run(const char *host, int port, const char *cmd, int timeout_s,
                   int logfd, int infd)
{
    char *argv[32];
    char portbuf[8], target[200];
    int n;

    ssh_argv(argv, &n, portbuf, target, host, port, cmd);
    return proc_run(argv, timeout_s, logfd, -1, infd);
}

/* ssh с захватом stdout в файл (для проверок и сбора ключа). */
static int ssh_capture(const char *host, int port, const char *cmd, int timeout_s,
                       int logfd, char *out, size_t outsz)
{
    char *argv[32];
    char portbuf[8], target[200];
    int n, fd, rc;

    fd = open(g_coll, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return -1;
    ssh_argv(argv, &n, portbuf, target, host, port, cmd);
    rc = proc_run(argv, timeout_s, logfd, fd, -1);
    close(fd);
    if (rc != 0)
        return rc;
    if (read_file(g_coll, out, outsz) < 0)
        return -1;
    return 0;
}

/* --- проверка «этот сервер уже настроен» --------------------------------- */

/* Имя хоста, разрешённое в IPv4-адреса (до 8). Ошибка/пусто — без адресов. */
static int resolve4(const char *host, char out[][64], int max)
{
    struct addrinfo hints, *res = NULL, *p;
    int n = 0, rc;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    rc = getaddrinfo(host, NULL, &hints, &res);
    if (rc != 0)
        return 0;
    for (p = res; p && n < max; p = p->ai_next) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)p->ai_addr;
        char ip[64];
        if (!sin || !inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof ip))
            continue;
        snprintf(out[n], 64, "%s", ip);
        n++;
    }
    freeaddrinfo(res);
    return n;
}

static int same_resolved(const char *a, const char *b)
{
    char ra[8][64], rb[8][64];
    char ha[192], hb[192];
    int na, nb, i, j;

    host_only(a, ha, sizeof ha);
    host_only(b, hb, sizeof hb);
    if (!ha[0] || !hb[0])
        return 0;
    na = resolve4(ha, ra, 8);
    nb = resolve4(hb, rb, 8);
    for (i = 0; i < na; i++)
        for (j = 0; j < nb; j++)
            if (!strcmp(ra[i], rb[j]))
                return 1;
    return 0;
}

/* --- запрос и запуск ----------------------------------------------------- */

static int load_request(char *host, size_t hsz, int *ssh_port, char *pw, size_t psz,
                        int *docker, char *lang, size_t lsz,
                        char *op, size_t osz, char *err, size_t esz)
{
    FILE *f = fopen(g_req, "r");
    char line[512];
    int got_addr = 0, got_pw = 0;

    if (hsz)
        host[0] = '\0';
    if (psz)
        pw[0] = '\0';
    if (lsz)
        snprintf(lang, lsz, "%s", "ru");
    if (osz)
        snprintf(op, osz, "%s", "install");
    *docker = 0;
    if (!f) {
        snprintf(err, esz, "нет файла запроса установки");
        return -1;
    }
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (!strncmp(line, "addr=", 5)) {
            if (ayi_parse_target(line + 5, host, hsz, ssh_port, err, esz) != 0) {
                fclose(f);
                return -1;
            }
            got_addr = 1;
        } else if (!strncmp(line, "password=", 9)) {
            size_t plen = strlen(line + 9);
            if (plen >= psz) {
                fclose(f);
                snprintf(err, esz, "слишком длинный пароль");
                return -1;
            }
            memcpy(pw, line + 9, plen + 1);
            got_pw = 1;
        } else if (!strncmp(line, "docker=", 7)) {
            *docker = atoi(line + 7) != 0;
        } else if (!strncmp(line, "lang=", 5)) {
            if (!strcmp(line + 5, "en"))
                snprintf(lang, lsz, "%s", "en");
            else if (!strcmp(line + 5, "zh"))
                snprintf(lang, lsz, "%s", "zh");
            else
                snprintf(lang, lsz, "%s", "ru");
        } else if (!strncmp(line, "op=", 3)) {
            const char *opv;
            size_t olen;

            if (!strcmp(line + 3, "install"))
                opv = "install";
            else if (!strcmp(line + 3, "update"))
                opv = "update";
            else if (!strcmp(line + 3, "remove"))
                opv = "remove";
            else {
                fclose(f);
                snprintf(err, esz, "неизвестная операция: %.20s", line + 3);
                return -1;
            }
            olen = strlen(opv);
            if (olen >= osz) {
                fclose(f);
                snprintf(err, esz, "слишком длинная операция");
                return -1;
            }
            memcpy(op, opv, olen + 1);
        }
    }
    fclose(f);
    if (!got_addr) {
        snprintf(err, esz, "в запросе нет адреса сервера");
        return -1;
    }
    if (!got_pw || !pw[0]) {
        snprintf(err, esz, "укажите пароль root");
        return -1;
    }
    if (strlen(pw) > 200) {
        snprintf(err, esz, "слишком длинный пароль");
        return -1;
    }
    return 0;
}

/* Замок задачи: файл с pid. Мёртвый pid — замок устарел, снимаем. */
static int lock_acquire(void)
{
    char buf[64];
    int fd;

    for (int attempt = 0; attempt < 2; attempt++) {
        fd = open(g_lock, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            ssize_t w;
            snprintf(buf, sizeof buf, "%ld\n", (long)getpid());
            w = write(fd, buf, strlen(buf));
            (void)w;
            close(fd);
            return 0;
        }
        if (errno != EEXIST)
            return -1;
        if (read_file(g_lock, buf, sizeof buf) < 0)
            return -1;
        if (proc_alive(strtol(buf, NULL, 10)))
            return -1;                  /* действительно идёт */
        unlink(g_lock);                 /* процесс умер — снимаем */
    }
    return -1;
}

static void lock_release(void)
{
    unlink(g_lock);
}

static void prepare_auth(const char *password, const char *askpass_path)
{
    char script[AYI_PATH_MAX + 64];

    /* Пароль — в файл 0600 рядом с askpass; в argv и журнал он не попадает. */
    snprintf(script, sizeof script, "#!/bin/sh\nexec cat %s\n", g_pw);
    (void)put_file(g_ask, script, 0700);
    (void)put_file(g_pw, password, 0600);
    setenv("SSH_ASKPASS", askpass_path, 1);
    setenv("SSH_ASKPASS_REQUIRE", "force", 1);
    setenv("DISPLAY", ":0", 1);
    unsetenv("SSH_AUTH_SOCK");
    unsetenv("SSH_AGENT_PID");
}

static void cleanup_secrets(void)
{
    unlink(g_pw);
    unlink(g_ask);
}

/* --- применение настроек на роутере -------------------------------------- */

/* Процесс агента — именно `susanin-agent run` (не наш `ay-install run`). */
static int pid_is_agent_run(long pid)
{
    char path[64], buf[512];
    ssize_t r;
    int f;

    snprintf(path, sizeof path, "/proc/%ld/cmdline", pid);
    f = open(path, O_RDONLY);
    if (f < 0)
        return 0;
    r = read(f, buf, sizeof buf - 1);
    close(f);
    if (r <= 0)
        return 0;
    buf[r] = '\0';
    if (!strstr(buf, "susanin-agent"))
        return 0;
    {
        const char *a1 = buf + strlen(buf) + 1;
        if ((size_t)(a1 - buf) >= (size_t)r)
            return 0;
        return !strcmp(a1, "run");
    }
}

static long agent_pid(void)
{
    char buf[64];
    long pid = 0;

    if (read_file("/opt/susanin/var/susanin-agent.pid", buf, sizeof buf) > 0)
        pid = strtol(buf, NULL, 10);
    if (pid > 0 && pid_is_agent_run(pid))
        return pid;
    {
        DIR *d = opendir("/proc");
        struct dirent *e;
        if (!d)
            return 0;
        while ((e = readdir(d)) != NULL) {
            char *end;
            long p = strtol(e->d_name, &end, 10);
            if (*end || p <= 0 || p == (long)getpid())
                continue;
            if (pid_is_agent_run(p)) {
                pid = p;
                break;
            }
        }
        closedir(d);
    }
    return pid;
}

static int write_desired(int on)
{
    FILE *f;
    (void)mkdir("/opt/susanin/var", 0755);
    f = fopen(AY_DESIRED_PATH, "w");
    if (!f)
        return -1;
    fprintf(f, "%d\n", on ? 1 : 0);
    return fclose(f) == 0 ? 0 : -1;
}

static int apply_config(const struct ayi_state *st, const char *key, int tunnel_port,
                        char *err, size_t esz)
{
    const char *conf = conf_path();
    char pbuf[16];
    susanin_config chk;

    snprintf(pbuf, sizeof pbuf, "%d", tunnel_port);
    if (config_file_set(conf, "ay_server", st->host, 1) != 0 ||
        config_file_set(conf, "ay_port", pbuf, 1) != 0 ||
        config_file_set(conf, "ay_key", key, 1) != 0 ||
        config_file_set(conf, "egress_type", "ay", 1) != 0) {
        snprintf(err, esz, "не удалось записать настройки AY в %s", conf);
        return -1;
    }
    if (write_desired(1) != 0) {
        snprintf(err, esz, "не удалось записать var/ay.desired");
        return -1;
    }
    {
        long pid = agent_pid();
        if (pid <= 0) {
            snprintf(err, esz, "агент не запущен — настройки сохранены, "
                               "подключение начнётся после его запуска");
            return -1;
        }
        if (kill((pid_t)pid, SIGHUP) != 0) {
            snprintf(err, esz, "kill(SIGHUP): %s", strerror(errno));
            return -1;
        }
    }
    if (config_load(conf, &chk) == 0) {
        if (strcmp(chk.ay_server, st->host) != 0 || strcmp(chk.ay_key, key) != 0 ||
            strcmp(chk.egress_type, "ay") != 0 || chk.ay_port != tunnel_port) {
            snprintf(err, esz, "конфиг не принял новые значения AY");
            return -1;
        }
    }
    return 0;
}

/* --- шаги установки ------------------------------------------------------ */

static void set_step(struct ayi_state *st, const char *step, const char *msg)
{
    snprintf(st->step, sizeof st->step, "%s", step);
    snprintf(st->message, sizeof st->message, "%s", msg && *msg ? msg : "");
    (void)state_save(st);
}

static int fail(struct ayi_state *st, const char *msg)
{
    snprintf(st->state, sizeof st->state, "%s", "error");
    snprintf(st->message, sizeof st->message, "%s", msg && *msg ? msg : "ошибка");
    st->finished = time(NULL);
    (void)state_save(st);
    ayl("ОШИБКА: %s", st->message);
    return 1;
}

/* Значение вида KEY=... из собранного вывода ssh (до перевода строки). */
static int pick(const char *out, const char *key, char *dst, size_t n)
{
    const char *p = strstr(out, key);
    size_t len;

    if (!p)
        return -1;
    p += strlen(key);
    len = strcspn(p, "\r\n");
    if (len == 0 || len >= n)
        return -1;
    memcpy(dst, p, len);
    dst[len] = '\0';
    return 0;
}

static int host_arch_ok(const char *arch)
{
    return !strcmp(arch, "x86_64") || !strcmp(arch, "amd64");
}

/* Удаление службы AY с сервера и очистка настроек AY на роутере. */
static int do_remove(struct ayi_state *st, const char *password, const char *lang,
                     int logfd)
{
    char host[192], cmdbuf[1024], out[2048];
    int rc;

    (void)lang;
    snprintf(host, sizeof host, "%s", st->host);

    set_step(st, "precheck", "");
    ayl("=== удаление AY с %s:%d ===", host, st->ssh_port);
    if (!have_prog("ssh"))
        return fail(st, "на роутере нет ssh (opkg install openssh-client)");

    set_step(st, "ssh", "");
    ayl("SSH: проверка входа root@%s:%d", host, st->ssh_port);
    prepare_auth(password, g_ask);
    rc = ssh_capture(host, st->ssh_port, "id -u", AYI_TIMEOUT_SSH, logfd, out, sizeof out);
    if (rc != 0) {
        cleanup_secrets();
        return fail(st, "не удалось войти по SSH: проверьте адрес, порт и пароль root");
    }
    {
        char *p = out;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            p++;
        if (strncmp(p, "0", 1) != 0)
            return fail(st, "вход выполнен не под root — удаление невозможно");
    }

    set_step(st, "remove", "");
    ayl("останавливаю и удаляю службу, ключ и конфиг");
    snprintf(cmdbuf, sizeof cmdbuf,
             "systemctl stop susanin-tunnel-server 2>/dev/null || true; "
             "systemctl disable susanin-tunnel-server 2>/dev/null || true; "
             "pkill -f '/usr/local/sbin/susanin-tunnel-server' 2>/dev/null || true; "
             "rm -f /etc/systemd/system/susanin-tunnel-server.service; "
             "systemctl daemon-reload 2>/dev/null || true; "
             "rm -f /usr/local/sbin/susanin-tunnel-server /usr/local/sbin/susanin-tunnel-serve; "
             "rm -f /etc/susanin/tunnel-server.conf /etc/susanin/tunnel.key; "
             "if command -v docker >/dev/null 2>&1; then "
             "docker rm -f susanin-tunnel-server 2>/dev/null || true; "
             "docker images -q susanin-ay 2>/dev/null | xargs -r docker rmi -f 2>/dev/null || true; "
             "fi; true");
    rc = ssh_run(host, st->ssh_port, cmdbuf, AYI_TIMEOUT_INSTALL, logfd, -1);
    if (rc != 0)
        return fail(st, "не удалось удалить службу на сервере — подробности в журнале");

    snprintf(cmdbuf, sizeof cmdbuf,
             "echo AYI_ACTIVE=$(systemctl is-active susanin-tunnel-server 2>/dev/null || true); "
             "echo AYI_BIN=$(if [ -f /usr/local/sbin/susanin-tunnel-server ]; then echo yes; "
             "else echo no; fi); "
             "echo AYI_CONF=$(if [ -f /etc/susanin/tunnel-server.conf ] || "
             "[ -f /etc/susanin/tunnel.key ]; then echo yes; else echo no; fi); "
             "echo AYI_DOCKER=$(if command -v docker >/dev/null 2>&1 && "
             "docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx susanin-tunnel-server; "
             "then echo yes; else echo no; fi)");
    rc = ssh_capture(host, st->ssh_port, cmdbuf, AYI_TIMEOUT_COLLECT, logfd, out, sizeof out);
    if (rc != 0)
        return fail(st, "служба остановлена, но не удалось проверить результат");
    if (strstr(out, "AYI_BIN=yes") != NULL || strstr(out, "AYI_CONF=yes") != NULL ||
        strstr(out, "AYI_DOCKER=yes") != NULL || strstr(out, "AYI_ACTIVE=active") != NULL)
        return fail(st, "на сервере остались файлы или служба — подробности в журнале");

    /* Роутер: выключаем AY, чистим сервер и ключ (ключ больше не действителен). */
    set_step(st, "apply", "");
    if (write_desired(0) != 0)
        return fail(st, "служба удалена, но не удалось записать var/ay.desired");
    {
        const char *conf = conf_path();
        long pid;

        if (config_file_set(conf, "ay_server", "", 1) != 0 ||
            config_file_set(conf, "ay_key", "", 1) != 0)
            return fail(st, "служба удалена, но не удалось очистить настройки AY в конфиге");
        pid = agent_pid();
        if (pid > 0)
            (void)kill((pid_t)pid, SIGHUP);
    }
    st->key_set = 0;
    snprintf(st->state, sizeof st->state, "%s", "ok");
    snprintf(st->step, sizeof st->step, "%s", "done");
    snprintf(st->message, sizeof st->message, "%s",
             "служба удалена, настройки AY на роутере очищены");
    st->finished = time(NULL);
    (void)state_save(st);
    ayl("=== служба удалена: %s ===", host);
    return 0;
}

/* Собственно задача. st уже в состоянии running. */
static int do_install(struct ayi_state *st, const char *password, const char *lang,
                      int logfd)
{
    char host[192], cmdbuf[512], out[2048];
    char arch[32] = "", key[160] = "", portbuf[16] = "", statebuf[32] = "";
    char pm[64] = "";
    char errm[AYI_MSG_MAX];
    int rc, docker = st->docker, tunnel_port = 5004;

    snprintf(host, sizeof host, "%s", st->host);
    snprintf(errm, sizeof errm, "%s", "");

    /* 1. Набор сервера есть на роутере (поставляется в /opt/susanin/ay-server). */
    set_step(st, "precheck", "");
    ayl("=== установка AY на %s:%d (Docker: %s) ===", host, st->ssh_port,
        docker ? "да" : "нет");
    if (access(AYI_BUNDLE "/install-vps.sh", R_OK) != 0 ||
        access(AYI_BUNDLE "/build/susanin-tunnel-server.x86_64", R_OK) != 0)
        return fail(st, "на роутере нет набора сервера AY (/opt/susanin/ay-server) — "
                        "обновите пакет");
    if (!have_prog("ssh"))
        return fail(st, "на роутере нет ssh (opkg install openssh-client)");

    /* 2. Вход по SSH. */
    set_step(st, "ssh", "");
    ayl("SSH: проверка входа root@%s:%d", host, st->ssh_port);
    prepare_auth(password, g_ask);
    rc = ssh_capture(host, st->ssh_port, "id -u", AYI_TIMEOUT_SSH, logfd, out, sizeof out);
    if (rc != 0) {
        cleanup_secrets();
        return fail(st, "не удалось войти по SSH: проверьте адрес, порт и пароль root");
    }
    {
        char *p = out;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            p++;
        if (strncmp(p, "0", 1) != 0)
            return fail(st, "вход выполнен не под root — установка невозможна");
    }

    /* 3. Что за сервер: архитектура, пакетный менеджер, systemd, docker. */
    set_step(st, "probe", "");
    snprintf(cmdbuf, sizeof cmdbuf,
             "echo AYI_ARCH=$(uname -m); "
             "echo AYI_PM=$(command -v apt-get || command -v dnf || command -v yum "
             "|| command -v pacman || command -v zypper || command -v apk); "
             "echo AYI_SYSTEMD=$(command -v systemctl >/dev/null 2>&1 && echo 1 || echo 0); "
             "echo AYI_DOCKER=$(command -v docker >/dev/null 2>&1 && echo 1 || echo 0); "
             "echo AYI_DOCKER_OK=$(docker info >/dev/null 2>&1 && echo 1 || echo 0)");
    rc = ssh_capture(host, st->ssh_port, cmdbuf, AYI_TIMEOUT_PROBE, logfd, out, sizeof out);
    if (rc != 0)
        return fail(st, "не удалось опросить сервер по SSH");
    (void)pick(out, "AYI_ARCH=", arch, sizeof arch);
    if (!host_arch_ok(arch)) {
        snprintf(errm, sizeof errm,
                 "сервер не x86_64 (%s): готовый бинарник AY собран под x86-64",
                 arch[0] ? arch : "архитектура неизвестна");
        return fail(st, errm);
    }
    if (docker) {
        if (strstr(out, "AYI_DOCKER=1") == NULL)
            return fail(st, "Docker не найден на сервере (снимите галочку "
                            "«Установить в Docker» или поставьте Docker)");
        if (strstr(out, "AYI_DOCKER_OK=1") == NULL)
            return fail(st, "Docker установлен, но демон не отвечает (docker info)");
    } else {
        if (pick(out, "AYI_PM=", pm, sizeof pm) != 0)
            return fail(st, "на сервере нет пакетного менеджера "
                            "(apt/dnf/yum/pacman/zypper/apk): установите "
                            "iptables, iproute2, procps, tar и curl вручную");
        if (strstr(out, "AYI_SYSTEMD=1") == NULL)
            return fail(st, "на сервере нет systemd: выберите установку в Docker");
    }

    /* 4. Набор сервера — по файлам через `cat > файл` по ssh.
     * Ни tar, ни scp на роутере не годятся: BusyBox-tar не умеет создавать
     * архив, а scp в OpenSSH 9+ ходит через sftp-server, которого на роутере
     * нет. Зато `cat` есть везде; целостность проверяет sha256sum на сервере
     * (SHA256SUMS из поставки) — установщик не запустится на битом наборе. */
    set_step(st, "upload", "");
    ayl("передаю набор сервера (%s) в %s", AYI_BUNDLE, AYI_REMOTE_DIR);
    snprintf(cmdbuf, sizeof cmdbuf,
             "rm -rf %s && mkdir -p %s/build %s/server/config %s/server/systemd "
             "%s/server/tools",
             AYI_REMOTE_DIR, AYI_REMOTE_DIR, AYI_REMOTE_DIR, AYI_REMOTE_DIR,
             AYI_REMOTE_DIR);
    if (ssh_run(host, st->ssh_port, cmdbuf, AYI_TIMEOUT_SSH, logfd, -1) != 0)
        return fail(st, "не удалось подготовить каталог на сервере");
    {
        size_t i;
        for (i = 0; i < sizeof g_bundle / sizeof g_bundle[0]; i++) {
            char local[256];
            char remote_cmd[512];
            int lfd;

            snprintf(local, sizeof local, "%s/%s", AYI_BUNDLE, g_bundle[i].rel);
            lfd = open(local, O_RDONLY);
            if (lfd < 0) {
                snprintf(errm, sizeof errm, "на роутере нет файла набора: %s",
                         g_bundle[i].rel);
                return fail(st, errm);
            }
            snprintf(remote_cmd, sizeof remote_cmd, "cat > %s/%s",
                     AYI_REMOTE_DIR, g_bundle[i].rel);
            rc = ssh_run(host, st->ssh_port, remote_cmd, AYI_TIMEOUT_UPLOAD, logfd, lfd);
            close(lfd);
            if (rc != 0) {
                snprintf(errm, sizeof errm, "не удалось передать %s (см. журнал)",
                         g_bundle[i].rel);
                return fail(st, errm);
            }
            ayl("передан %s", g_bundle[i].rel);
        }
    }
    snprintf(cmdbuf, sizeof cmdbuf,
             "cd %s && chmod 755 install-vps.sh build/susanin-tunnel-server.x86_64 "
             "server/tools/vps-setup.sh && sha256sum -c SHA256SUMS",
             AYI_REMOTE_DIR);
    if (ssh_run(host, st->ssh_port, cmdbuf, AYI_TIMEOUT_SSH, logfd, -1) != 0)
        return fail(st, "набор на сервере не прошёл проверку sha256sum");
    ayl("набор передан и проверен");

    /* 5. Установка: штатный install-vps.sh (или --docker). */
    set_step(st, "install", "");
    snprintf(cmdbuf, sizeof cmdbuf,
             "cd %s && AY_LANG=%s AY_KEY_QUIET=1 sh ./install-vps.sh%s",
             AYI_REMOTE_DIR, lang, docker ? " --docker" : "");
    ayl("запускаю установщик на сервере: %s", docker ? "install-vps.sh --docker" :
                                                       "install-vps.sh");
    rc = ssh_run(host, st->ssh_port, cmdbuf, AYI_TIMEOUT_INSTALL, logfd, -1);
    if (rc != 0) {
        snprintf(errm, sizeof errm,
                 "установщик на сервере завершился с ошибкой (код %d) — подробности в журнале",
                 rc);
        return fail(st, errm);
    }

    /* 6. Сбор результата: ключ, порт туннеля, жива ли служба. */
    set_step(st, "collect", "");
    ayl("служба установлена, читаю ключ и состояние");
    snprintf(cmdbuf, sizeof cmdbuf,
             "rm -rf %s; "
             "echo AYI_KEY=$(cat /etc/susanin/tunnel.key 2>/dev/null); "
             "echo AYI_PORT=$(sed -n 's/^[[:space:]]*tunnel_port[[:space:]]*=[[:space:]]*//p' "
             "/etc/susanin/tunnel-server.conf 2>/dev/null | tail -n 1); "
             "echo AYI_STATE=$(if command -v docker >/dev/null 2>&1 && "
             "docker inspect -f '{{.State.Running}}' susanin-tunnel-server 2>/dev/null | grep -q true; "
             "then echo running; else systemctl is-active susanin-tunnel-server 2>/dev/null; fi)",
             AYI_REMOTE_DIR);
    rc = ssh_capture(host, st->ssh_port, cmdbuf, AYI_TIMEOUT_COLLECT, logfd, out, sizeof out);
    if (rc != 0)
        return fail(st, "служба установлена, но не удалось прочитать её состояние");
    if (pick(out, "AYI_KEY=", key, sizeof key) != 0 || !key[0])
        return fail(st, "установка прошла, но ключ /etc/susanin/tunnel.key не прочитан");
    if (pick(out, "AYI_PORT=", portbuf, sizeof portbuf) == 0 && portbuf[0]) {
        int v = atoi(portbuf);
        if (v > 0 && v < 65536)
            tunnel_port = v;
    }
    (void)pick(out, "AYI_STATE=", statebuf, sizeof statebuf);
    if (strcmp(statebuf, "running") != 0 && strcmp(statebuf, "active") != 0)
        return fail(st, "служба установлена, но не запущена — проверьте журнал на сервере");
    ayl("ключ получен, порт туннеля %d, служба работает", tunnel_port);

    /* 7. Настройки роутера + «Подключиться». */
    set_step(st, "apply", "");
    st->port = tunnel_port;
    st->key_set = 1;
    if (apply_config(st, key, tunnel_port, errm, sizeof errm) != 0) {
        /* Настройки могли записаться, а агент — не отреагировать: панель
         * должна показать, что именно осталось сделать. */
        return fail(st, errm);
    }
    ayl("настройки применены: ay_server=%s, ay_port=%d, egress_type=ay, SIGHUP агенту",
        host, tunnel_port);

    /* 8. Готово. */
    snprintf(st->state, sizeof st->state, "%s", "ok");
    snprintf(st->step, sizeof st->step, "%s", "done");
    snprintf(st->message, sizeof st->message, "%s",
             "служба установлена, настройки применены — туннель подключается");
    st->finished = time(NULL);
    (void)state_save(st);
    ayl("=== готово: %s, UDP-порт %d ===", host, tunnel_port);
    return 0;
}

/* --- публичные точки входа ----------------------------------------------- */

int ayi_run(void)
{
    struct ayi_state st;
    char host[192] = "", pw[256] = "", lang[8] = "ru", err[AYI_MSG_MAX] = "";
    char op[12] = "install";
    int ssh_port = 22, docker = 0, logfd, rc;

    paths_init();
    state_default(&st);
    signal(SIGCHLD, SIG_DFL);
    umask(077);
    (void)mkdir_one(g_dir);
    chmod(g_dir, 0700);
    (void)state_load(&st);
    /* Пароль от прерванного запуска (перезагрузка роутера) не должен лежать
     * на флешке до следующей установки. */
    unlink(g_pw);
    unlink(g_ask);

    /* Журнал открываем сразу (O_TRUNC|O_APPEND) и уводим в него stdout/stderr:
     * так и наши строки (ayl), и вывод ssh/install-vps.sh пишутся в один файл
     * без затирания начала (общий offset унаследованных fd). */
    logfd = open(g_log, O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0600);
    if (logfd >= 0) {
        dup2(logfd, 1);
        dup2(logfd, 2);
    }

    if (load_request(host, sizeof host, &ssh_port, pw, sizeof pw, &docker,
                     lang, sizeof lang, op, sizeof op, err, sizeof err) != 0) {
        st.pid = (long)getpid();
        st.started = time(NULL);
        st.docker = docker;
        return fail(&st, err);
    }
    unlink(g_req);                          /* в файле был пароль */

    if (lock_acquire() != 0) {
        st.pid = (long)getpid();
        st.started = time(NULL);
        return fail(&st, "установка уже идёт — дождитесь её завершения");
    }

    memset(&st, 0, sizeof st);
    snprintf(st.state, sizeof st.state, "%s", "running");
    snprintf(st.step, sizeof st.step, "%s", "queued");
    snprintf(st.host, sizeof st.host, "%s", host);
    snprintf(st.op, sizeof st.op, "%s", op);
    st.ssh_port = ssh_port;
    st.docker = docker;
    st.pid = (long)getpid();
    st.started = time(NULL);
    (void)state_save(&st);

    if (!strcmp(op, "remove"))
        rc = do_remove(&st, pw, lang, logfd);
    else
        rc = do_install(&st, pw, lang, logfd);

    /* Пароль в памяти больше не нужен: затираем и удаляем файлы. */
    memset(pw, 0, sizeof pw);
    cleanup_secrets();
    unlink(g_coll);
    lock_release();
    if (logfd >= 0)
        close(logfd);
    return rc;
}

int ayi_print_status(void)
{
    char buf[16384];

    paths_init();
    if (ayi_status_json(buf, sizeof buf) != 0) {
        fprintf(stderr, "ay-install: нет файла состояния\n");
        return 1;
    }
    printf("%s\n", buf);
    return 0;
}

int ayi_start(const susanin_config *cfg, const char *addr, const char *password,
              int docker, const char *lang, char *err, size_t esz)
{
    return ayi_start_op(cfg, "install", addr, password, docker, lang, err, esz);
}

int ayi_start_op(const susanin_config *cfg, const char *op, const char *addr,
                 const char *password, int docker, const char *lang,
                 char *err, size_t esz)
{
    char host[192], lg[8];
    char req[1024];
    int ssh_port = 22, fd, is_install;
    pid_t pid;

    paths_init();
    if (err && esz)
        err[0] = '\0';
    if (!cfg)
        return -1;
    if (!op || !*op)
        op = "install";
    if (strcmp(op, "install") && strcmp(op, "update") && strcmp(op, "remove")) {
        snprintf(err, esz, "неизвестная операция: %s", op);
        return -1;
    }
    is_install = !strcmp(op, "install");
    if (ayi_parse_target(addr, host, sizeof host, &ssh_port, err, esz) != 0)
        return -1;
    if (!password || !password[0]) {
        snprintf(err, esz, "укажите пароль root");
        return -1;
    }
    if (strlen(password) > 200) {
        snprintf(err, esz, "слишком длинный пароль");
        return -1;
    }
    if (strchr(password, '\n')) {
        snprintf(err, esz, "в пароле недопустим перевод строки");
        return -1;
    }
    snprintf(lg, sizeof lg, "%s",
             lang && (!strcmp(lang, "en") || !strcmp(lang, "zh")) ? lang : "ru");

    if (is_install && (ayi_same_server(host, cfg->ay_server) ||
        (cfg->ay_server[0] && same_resolved(host, cfg->ay_server)))) {
        snprintf(err, esz, "такой сервер уже настроен — укажите другой адрес");
        return -1;
    }
    if (ayi_job_running()) {
        snprintf(err, esz, "установка уже идёт — дождитесь её завершения");
        return -1;
    }
    if (mkdir_one(g_dir) != 0) {
        snprintf(err, esz, "не удалось создать %s", g_dir);
        return -1;
    }
    chmod(g_dir, 0700);
    unlink(g_lock);
    unlink(g_coll);

    snprintf(req, sizeof req, "op=%s\naddr=%s:%d\ndocker=%d\nlang=%s\npassword=%s\n",
             op, host, ssh_port, docker ? 1 : 0, lg, password);
    fd = open(g_req, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        snprintf(err, esz, "не удалось создать файл запроса");
        return -1;
    }
    {
        size_t left = strlen(req);
        const char *p = req;
        while (left) {
            ssize_t w = write(fd, p, left);
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                close(fd);
                unlink(g_req);
                snprintf(err, esz, "не удалось записать файл запроса");
                return -1;
            }
            p += w;
            left -= (size_t)w;
        }
    }
    close(fd);

    pid = fork();
    if (pid < 0) {
        unlink(g_req);
        snprintf(err, esz, "fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        /* Отдельная сессия: обработчик соединения сейчас завершится, а задача
         * должна дожить до конца (родителем станет init). */
        int lf;
        setsid();
        lf = open(g_log, O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0600);
        if (lf >= 0) {
            dup2(lf, 1);
            dup2(lf, 2);
            if (lf > 2)
                close(lf);
        }
        {
            int dn = open("/dev/null", O_RDONLY);
            if (dn >= 0) {
                dup2(dn, 0);
                if (dn > 2)
                    close(dn);
            }
        }
        execl("/proc/self/exe", "susanin-agent", "ay-install", "run", (char *)NULL);
        _exit(127);
    }

    /* Ответ панели — сразу; состояние прочитает GET /api/ay/install. */
    return 0;
}

/* --- JSON состояния ------------------------------------------------------ */

static void json_str(const char *s, char *out, size_t n)
{
    size_t j = 0;

    if (!n)
        return;
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        const char *rep = NULL;
        char tmp[8];
        if (c == '"')
            rep = "\\\"";
        else if (c == '\\')
            rep = "\\\\";
        else if (c == '\n')
            rep = "\\n";
        else if (c == '\r')
            rep = "\\r";
        else if (c == '\t')
            rep = "\\t";
        else if (c < 0x20) {
            snprintf(tmp, sizeof tmp, "\\u%04x", c);
            rep = tmp;
        }
        if (rep) {
            size_t l = strlen(rep);
            if (j + l + 1 >= n)
                break;
            memcpy(out + j, rep, l);
            j += l;
        } else {
            if (j + 2 >= n)
                break;
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
}

/* Хвост журнала задачи: с начала строки, чтобы не разрезать UTF-8. */
static int log_tail(char *out, size_t n)
{
    int fd = open(g_log, O_RDONLY);
    off_t sz;
    ssize_t r;
    char *buf;

    if (n)
        out[0] = '\0';
    if (fd < 0)
        return -1;
    sz = lseek(fd, 0, SEEK_END);
    if (sz <= 0) {
        close(fd);
        return 0;
    }
    buf = malloc((size_t)AYI_LOG_MAX_TAIL + 1);
    if (!buf) {
        close(fd);
        return -1;
    }
    /* Читаем с начала строки: при большом файле — последние MAX_TAIL байт. */
    if (lseek(fd, sz > AYI_LOG_MAX_TAIL ? sz - AYI_LOG_MAX_TAIL : 0, SEEK_SET) < 0) {
        free(buf);
        close(fd);
        return -1;
    }
    r = read(fd, buf, AYI_LOG_MAX_TAIL);
    close(fd);
    if (r <= 0) {
        free(buf);
        return -1;
    }
    buf[r] = '\0';
    if (sz > AYI_LOG_MAX_TAIL) {
        /* Первая строка почти наверняка обрезана — начинаем со следующей. */
        char *nl = strchr(buf, '\n');
        if (nl)
            memmove(buf, nl + 1, strlen(nl + 1) + 1);
        else
            buf[0] = '\0';
    }
    snprintf(out, n, "%s", buf);
    free(buf);
    return 0;
}

int ayi_status_json(char *buf, size_t cap)
{
    struct ayi_state st;
    char msg[AYI_MSG_MAX], host[192], step[24], state[24], op[12];
    char *esc;
    char *log;
    int running;
    time_t now = time(NULL);
    int n;

    paths_init();
    if (state_load(&st) != 0) {
        n = snprintf(buf, cap, "{\"ok\":true,\"state\":\"idle\",\"running\":0}");
        return n > 0 && (size_t)n < cap ? 0 : -1;
    }
    running = !strcmp(st.state, "running") && proc_alive(st.pid);
    if (!strcmp(st.state, "running") && !running) {
        snprintf(st.state, sizeof st.state, "%s", "error");
        snprintf(st.message, sizeof st.message, "%s",
                 "процесс установки завершился неожиданно — см. журнал");
        st.finished = now;
        (void)state_save(&st);
    }
    snprintf(state, sizeof state, "%s", st.state);
    snprintf(step, sizeof step, "%s", st.step);
    snprintf(op, sizeof op, "%s", st.op);
    snprintf(host, sizeof host, "%s", st.host);
    snprintf(msg, sizeof msg, "%s", st.message);

    esc = malloc(8 * 1024);
    log = malloc(8 * 1024);
    if (!esc || !log) {
        free(esc);
        free(log);
        n = snprintf(buf, cap, "{\"ok\":false,\"error\":\"oom\"}");
        return n > 0 ? 0 : -1;
    }
    json_str(msg, esc, 8 * 1024);
    (void)log_tail(log, 8 * 1024);
    {
        char *logEsc = malloc(12 * 1024);
        if (!logEsc) {
            free(esc);
            free(log);
            n = snprintf(buf, cap, "{\"ok\":false,\"error\":\"oom\"}");
            return n > 0 ? 0 : -1;
        }
        json_str(log, logEsc, 12 * 1024);
        n = snprintf(buf, cap,
                     "{\"ok\":true,\"state\":\"%s\",\"step\":\"%s\",\"op\":\"%s\","
                     "\"message\":\"%s\","
                     "\"host\":\"%s\",\"ssh_port\":%d,\"port\":%d,\"docker\":%d,"
                     "\"key_set\":%d,\"running\":%d,\"pid\":%ld,\"started\":%ld,"
                     "\"finished\":%ld,\"elapsed\":%ld,\"log\":\"%s\"}",
                     state, step, op, esc, host, st.ssh_port, st.port, st.docker,
                     st.key_set, running, st.pid, (long)st.started, (long)st.finished,
                     st.started ? (long)((st.finished ? st.finished : now) - st.started) : 0,
                     logEsc);
        free(logEsc);
    }
    free(esc);
    free(log);
    if (n < 0 || (size_t)n >= cap)
        return -1;
    return 0;
}
