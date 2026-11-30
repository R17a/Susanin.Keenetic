#define _GNU_SOURCE
#include "health.h"
#include "log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifndef SO_MARK
#define SO_MARK 36
#endif
#ifndef SO_BINDTODEVICE
#define SO_BINDTODEVICE 25
#endif

/* Привязать сокет к устройству (для независимой пробы конкретного egress). */
static void bind_dev(int fd, const char *dev)
{
    if (dev && dev[0])
        (void)setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, dev,
                         (socklen_t)(strlen(dev) + 1));
}

static uint16_t csum(const void *data, int len)
{
    const uint16_t *p = data;
    uint32_t sum = 0;
    while (len > 1) { sum += *p++; len -= 2; }
    if (len == 1) sum += *(const uint8_t *)p;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

/* Случайный ICMP Echo ID. Раньше ID был привязан к PID (getpid() & 0xffff):
 * при переиспользовании PID он повторялся, а постоянный ID позволял залипшему
 * NAT-состоянию на промежуточном сервере каскада «узнавать» наши проверки и не
 * отвечать (отчёт тестера: PID 701 => Echo ID 701, ответов нет, помог только
 * рестарт). ID должен быть новым, не связанным с PID и не повторяться. */
/* Echo id для ICMP-проб: seed один раз, дальше xorshift. Раньше /dev/urandom
 * открывался на каждую пробу (~24 open/read/close в минуту) — лишняя нагрузка
 * на роутере с flash/tmpfs. */
static uint16_t probe_echo_id(void)
{
    static uint32_t st;
    static int seeded;

    if (!seeded) {
        int fd = open("/dev/urandom", O_RDONLY);
        if (fd >= 0) {
            if (read(fd, &st, sizeof(st)) != (ssize_t)sizeof(st))
                st = (uint32_t)getpid() ^ (uint32_t)time(NULL);
            close(fd);
        } else {
            st = (uint32_t)getpid() ^ (uint32_t)time(NULL);
        }
        if (!st)
            st = 0x9e3779b9u;
        seeded = 1;
    }
    st ^= st << 13;
    st ^= st >> 17;
    st ^= st << 5;
    return (uint16_t)(st & 0xffff);
}

static int probe_one(const char *dst, const char *src, const char *dev,
                     unsigned long mark)
{
    int fd;
    struct sockaddr_in sin, to;
    struct icmphdr icmp;
    char packet[64];
    char rbuf[512];
    int n;
    uint16_t id = probe_echo_id();
    struct timeval tv;

    fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (fd < 0)
        return -1;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = 0;
    if (inet_pton(AF_INET, src, &sin.sin_addr) != 1) { close(fd); return -1; }

    bind_dev(fd, dev);
    setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
    if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) { close(fd); return -1; }

    memset(&icmp, 0, sizeof(icmp));
    icmp.type = ICMP_ECHO;
    icmp.code = 0;
    icmp.checksum = 0;
    icmp.un.echo.id = htons(id);
    icmp.un.echo.sequence = htons(1);
    memset(packet, 0xa5, sizeof(packet));
    memcpy(packet, &icmp, sizeof(icmp));
    ((struct icmphdr *)packet)->checksum = csum(packet, sizeof(packet));

    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = 0;
    if (inet_pton(AF_INET, dst, &to.sin_addr) != 1) { close(fd); return -1; }

    if (sendto(fd, packet, sizeof(packet), 0, (struct sockaddr *)&to, sizeof(to)) < 0) {
        close(fd); return -1;
    }

    tv.tv_sec = 0;
    tv.tv_usec = 700000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    for (;;) {
        struct iphdr *ip;
        int iplen;
        struct icmphdr *r;
        n = recvfrom(fd, rbuf, sizeof(rbuf), 0, NULL, NULL);
        if (n < 0)
            break;
        ip = (struct iphdr *)rbuf;
        iplen = (int)(ip->ihl * 4);
        if (n < iplen + (int)sizeof(struct icmphdr))
            continue;
        r = (struct icmphdr *)(rbuf + iplen);
        if (r->type == ICMP_ECHOREPLY && ntohs(r->un.echo.id) == id)
            { close(fd); return 1; }
    }
    close(fd);
    return 0;
}

/* Неблокирующий TCP-connect с жёстким сроком. Блокирующий connect() не
 * ограничивается SO_SNDTIMEO: к заблокированному адресу он ждёт SYN-таймауты
 * ядра (~130 с) и на всё это время стопорит главный цикл движка. Пробы же
 * ходят именно в заблокированные адреса, поэтому срок обязан задавать poll(). */
static int tcp_connect_timeout(int fd, const struct sockaddr_in *to, int timeout_ms)
{
    int r, err = 0;
    int flags;
    socklen_t elen = sizeof err;
    struct pollfd pfd;

    flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    r = connect(fd, (const struct sockaddr *)to, sizeof *to);
    if (r == 0)
        return 1;
    if (errno != EINPROGRESS)
        return 0;
    pfd.fd = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    r = poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 1200);
    if (r <= 0)
        return 0;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0)
        return 0;
    return err == 0;
}

/* TCP-проба туннеля: подходит для egress без ICMP (VLESS/XRay через TUN).
 * Успех — установилось TCP-соединение (даже если сервер сразу закрыл). */
static int probe_tcp(const char *dst, int port, const char *src, const char *dev,
                     unsigned long mark)
{
    int fd, r;
    struct sockaddr_in to, sin;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    bind_dev(fd, dev);
    if (src && src[0]) {
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        if (inet_pton(AF_INET, src, &sin.sin_addr) == 1)
            (void)bind(fd, (struct sockaddr *)&sin, sizeof(sin));
    }
    setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, dst, &to.sin_addr) != 1) {
        close(fd);
        return -1;
    }
    r = tcp_connect_timeout(fd, &to, 2000);
    close(fd);
    return r == 1 ? 1 : 0;
}

int health_probe_dev(const susanin_config *c, const char *dev, const char *src,
                     int *ok, int *total)
{
    char buf[512], *save = NULL, *tok;
    char srcbuf[64];
    int o = 0, t = 0;
    const char *psrc = src;
    if (!psrc || !psrc[0]) {
        /* egress_address — список: берём первый адрес. */
        char *comma;
        snprintf(srcbuf, sizeof(srcbuf), "%s", c->egress_address);
        comma = strchr(srcbuf, ',');
        if (comma)
            *comma = '\0';
        psrc = srcbuf;
    }
    int tcp_mode = !strcmp(c->health_mode, "tcp");
    int tcp_port = c->health_tcp_port > 0 ? c->health_tcp_port : CFG_DEF_HEALTH_TCP_PORT;
    if (ok) *ok = 0;
    if (total) *total = 0;
    snprintf(buf, sizeof(buf), "%s", c->health_probe);
    for (tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        int r;
        while (*tok == ' ' || *tok == '\t') tok++;
        if (!*tok)
            continue;
        t++;
        if (tcp_mode)
            r = probe_tcp(tok, tcp_port, psrc, dev, c->mark_test);
        else
            r = probe_one(tok, psrc, dev, c->mark_test);
        if (r > 0) o++;
        else if (r < 0)
            slogf(SL_DEBUG, "health probe to %s failed (%d)", tok, r);
    }
    if (ok) *ok = o;
    if (total) *total = t;
    return 0;
}

int health_probe(const susanin_config *c, const char *src, int *ok, int *total)
{
    return health_probe_dev(c, NULL, src, ok, total);
}

/* Проба апстрима Xray через локальный SOCKS5 (режим tproxy): Xray отвечает
 * успехом только если сам смог подключиться к цели. 1 = ok. */
int health_probe_via_socks(const susanin_config *c, const char *dst, int port,
                           int timeout_ms)
{
    int fd, r;
    struct sockaddr_in sa;
    struct timeval tv;
    unsigned char req[16], rep[32];
    struct in_addr a;

    if (!dst || !dst[0] || port <= 0 || port > 65535)
        return 0;
    if (inet_pton(AF_INET, dst, &a) != 1)
        return 0;
    if (timeout_ms <= 0)
        timeout_ms = 3000;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return 0;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)(c->socks_port > 0 ? c->socks_port : CFG_DEF_SOCKS_PORT));
    if (inet_pton(AF_INET, c->socks_addr[0] ? c->socks_addr : "127.0.0.1",
                  &sa.sin_addr) != 1) {
        close(fd);
        return 0;
    }
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        /* Xray мог ещё биндить порт — короткая пауза и один повтор. */
        usleep(200 * 1000);
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
            close(fd);
            return 0;
        }
    }
    req[0] = 0x05; req[1] = 0x01; req[2] = 0x00;          /* приветствие, no-auth */
    if (send(fd, req, 3, 0) != 3) { close(fd); return 0; }
    if (recv(fd, rep, 2, 0) != 2 || rep[0] != 0x05 || rep[1] != 0x00) {
        close(fd);
        return 0;
    }
    memset(req, 0, sizeof(req));
    req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x01;   /* CONNECT IPv4 */
    memcpy(req + 4, &a.s_addr, 4);
    req[8] = (unsigned char)((port >> 8) & 0xff);
    req[9] = (unsigned char)(port & 0xff);
    if (send(fd, req, 10, 0) != 10) { close(fd); return 0; }
    r = (int)recv(fd, rep, sizeof(rep), 0);
    close(fd);
    if (r < 2 || rep[0] != 0x05)
        return 0;
    return rep[1] == 0x00 ? 1 : 0;
}

/* Страховочная TCP-проба ЧЕРЕЗ egress: ICMP может молчать из-за залипшего
 * NAT-состояния на промежуточном сервере, хотя туннель рабочий. Проверяем
 * TCP-соединение с тем же адресом пробы и той же меткой/интерфейсом. */
int health_probe_tcp_egress(const susanin_config *c, const char *dev,
                            const char *src, int port)
{
    char buf[512], *save = NULL, *tok;
    char srcbuf[64];
    const char *psrc = src;
    if (!psrc || !psrc[0]) {
        char *comma;
        snprintf(srcbuf, sizeof(srcbuf), "%s", c->egress_address);
        comma = strchr(srcbuf, ',');
        if (comma)
            *comma = '\0';
        psrc = srcbuf;
    }
    if (port <= 0)
        port = c->health_tcp_port > 0 ? c->health_tcp_port : CFG_DEF_HEALTH_TCP_PORT;
    snprintf(buf, sizeof(buf), "%s", c->health_probe);
    for (tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        while (*tok == ' ' || *tok == '\t')
            tok++;
        if (!*tok)
            continue;
        if (probe_tcp(tok, port, psrc, dev, c->mark_test) > 0)
            return 1;
    }
    return 0;
}

/* Прямая проба dst:port (без egress/метки — идёт по main, т.е. напрямую).
 * 1 = соединение установилось. Нужна, чтобы не заворачивать адрес в VPN,
 * если прямой путь отвечает. */
int health_probe_tcp_direct(const char *dst, unsigned port, int timeout_ms)
{
    int fd, r;
    struct sockaddr_in to;

    if (!dst || !dst[0] || port == 0 || port > 65535)
        return 0;
    if (timeout_ms <= 0)
        timeout_ms = 1200;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return 0;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, dst, &to.sin_addr) != 1) {
        close(fd);
        return 0;
    }
    r = tcp_connect_timeout(fd, &to, timeout_ms);
    close(fd);
    return r;
}

static void put16(unsigned char *p, unsigned v)
{
    p[0] = (unsigned char)((v >> 8) & 0xff);
    p[1] = (unsigned char)(v & 0xff);
}

static void put24(unsigned char *p, unsigned v)
{
    p[0] = (unsigned char)((v >> 16) & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)(v & 0xff);
}

/* Минимальный TLS 1.2 ClientHello с SNI. Проба не соединение: содержимое
 * (random, session_id) не секрет и не используется повторно. */
int health_tls_hello(unsigned char *b, size_t cap, const char *sni)
{
    size_t sni_len, i, hs_pos, ext_len_pos, p_ext_len, p_list_len, p_name_len;

    if (!b || !sni || !sni[0])
        return 0;
    sni_len = strlen(sni);
    if (sni_len > 200 || cap < 100 + sni_len)
        return 0;

    i = 0;
    b[i++] = 0x16;                       /* handshake record */
    b[i++] = 0x03; b[i++] = 0x01;
    b[i++] = 0; b[i++] = 0;              /* длина записи — в конце */
    hs_pos = i;                          /* тип рукопожатия */
    b[i++] = 0x01;                       /* ClientHello */
    b[i++] = 0; b[i++] = 0; b[i++] = 0;  /* длина рукопожатия — в конце */
    b[i++] = 0x03; b[i++] = 0x03;        /* client_version TLS 1.2 */
    memset(b + i, 0x2a, 32); i += 32;    /* random */
    b[i++] = 0x00;                       /* session_id: пусто */
    b[i++] = 0x00; b[i++] = 0x08;        /* cipher_suites: 4 набора */
    b[i++] = 0xC0; b[i++] = 0x2F;        /* ECDHE_RSA_AES128_GCM */
    b[i++] = 0xCC; b[i++] = 0xA8;        /* ECDHE_RSA_CHACHA20 */
    b[i++] = 0x00; b[i++] = 0x9C;        /* RSA_AES128_GCM */
    b[i++] = 0x00; b[i++] = 0x2F;        /* RSA_AES128_SHA */
    b[i++] = 0x01; b[i++] = 0x00;        /* compression: null */
    ext_len_pos = i;
    b[i++] = 0; b[i++] = 0;              /* extensions len — в конце */

    /* server_name (SNI): именно её режет блокировка по имени */
    b[i++] = 0x00; b[i++] = 0x00;
    p_ext_len = i;
    b[i++] = 0; b[i++] = 0;
    p_list_len = i;
    b[i++] = 0; b[i++] = 0;
    b[i++] = 0x00;                       /* host_name */
    p_name_len = i;
    b[i++] = 0; b[i++] = 0;
    memcpy(b + i, sni, sni_len);
    i += sni_len;
    put16(b + p_name_len, (unsigned)sni_len);
    put16(b + p_list_len, (unsigned)(sni_len + 3));
    put16(b + p_ext_len, (unsigned)(sni_len + 5));

    /* supported_versions (TLS 1.2) */
    b[i++] = 0x00; b[i++] = 0x2b;
    b[i++] = 0x00; b[i++] = 0x03;
    b[i++] = 0x02; b[i++] = 0x03; b[i++] = 0x03;

    put16(b + ext_len_pos, (unsigned)(i - ext_len_pos - 2));
    put24(b + hs_pos + 1, (unsigned)(i - hs_pos - 4));
    put16(b + 3, (unsigned)(i - 5));
    return (int)i;
}

int health_probe_tls_direct(const char *dst, unsigned port, const char *sni,
                            int timeout_ms)
{
    int fd, ok = 0, hl;
    struct sockaddr_in to;
    unsigned char hello[512], resp[8];
    struct pollfd pfd;

    if (!dst || !dst[0] || port == 0 || port > 65535 || !sni || !sni[0])
        return 0;
    if (timeout_ms <= 0)
        timeout_ms = 1500;
    hl = health_tls_hello(hello, sizeof(hello), sni);
    if (hl <= 0)
        return 0;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return 0;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, dst, &to.sin_addr) != 1) {
        close(fd);
        return 0;
    }
    if (!tcp_connect_timeout(fd, &to, timeout_ms)) {
        close(fd);
        return 0;
    }
#ifdef MSG_NOSIGNAL
    if (send(fd, hello, (size_t)hl, MSG_NOSIGNAL) != hl) {
#else
    if (send(fd, hello, (size_t)hl, 0) != hl) {
#endif
        close(fd);
        return 0;                        /* порт принял SYN, но не данные */
    }
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, timeout_ms) > 0) {
        ssize_t n = recv(fd, resp, sizeof(resp), 0);
        /* Ответ сервера — TLS-запись (handshake или alert): путь работает.
         * Молчание/сброс — блокировка по SNI: пин снимать нельзя. */
        if (n >= 1 && resp[0] >= 0x14 && resp[0] <= 0x17)
            ok = 1;
    }
    close(fd);
    return ok;
}
