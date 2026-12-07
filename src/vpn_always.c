#define _GNU_SOURCE
#include "vpn_always.h"
#include "entryparse.h"
#include "backend.h"
#include "cdn.h"
#include "log.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Сколько строк файла vpn_always.txt вообще учитывается. Было 256 — и всё,
 * что ниже лимита, тихо игнорировалось: список из 265 записей работал как
 * список из 256, а хвост (медиа Telegram, CDN-диапазоны X/Fastly) не пиннился
 * вообще и молча уходил напрямую. 512 записей — это +~200 КБ кучи при старте
 * (va_dom ≈ 800 байт), на роутере с 128 МБ RAM это приемлемо. */
#define VA_MAXDOM 512
#define VA_MAXIP  32
#define VA_TRACK  4096
#define VA_LINE   320
#define VA_BUDGET_MS 4000
#define VA_QUERY_MAX_MS 700
#define VA_BACKOFF_S 60
#define VA_PAR 12                /* сколько доменов резолвим параллельно */
/* Кэш пинов и backoff: переживает рестарт — после ребута IP уже в наборах. */
#define VA_CACHE "/opt/susanin/var/vpn_always.cache"

static long long now_ms(void);

typedef struct {
    char name[256];
    char ips[VA_MAXIP][16]; /* последние успешно отресолвленные A-записи */
    int nips;
    int fail_logged;        /* INFO об ошибке уже печатали (не спамим) */
    int fails;              /* подряд неудачных резолвов (backoff) */
    int is_net;             /* строка файла — CIDR (a.b.c.d/n), не домен */
    int wild;               /* *.domain: домен и все поддомены */
    int soft;               /* ?domain: мягкая запись — не пинить, ru_guard не запирает */
    time_t next_try;        /* когда перепроверять домен */
} va_dom;

struct vpn_always {
    va_dom dom[VA_MAXDOM];
    int nd;
    char track[VA_TRACK][16]; /* IP, добавленные нами в ok-наборы */
    unsigned char tmiss[VA_TRACK]; /* сколько refresh'ей IP не в списке */
    int ntrack;
    char tracknet[VA_TRACK][40]; /* CIDR, добавленные в susanin_ok_net */
    unsigned char tmissnet[VA_TRACK];
    int ntracknet;
    long long seen_mtime;
    long long seen_size;
    int seen_exists;
    int warned;
    int dirty;              /* ipset мог быть очищен — передобавить пины */
    int populated;          /* первый проход уже был (не рвать conntrack на старте) */
    long long epoch;        /* номер интервала (now/interval) для hysteresis */
    int cache_loaded;       /* кэш пинов прочитан */
    int cache_saved;        /* кэш пинов записан */
    int cache_warm;         /* держим восстановленные пины до конца первого прохода */
};

/* Последний созданный экземпляр: нужен точечному вопросу «этот адрес под
 * политикой списка?» из движка (аудит пинов). */
static vpn_always *g_va;

/* 1, если ip входит в CIDR a.b.c.d/n. */
static int va_ipv4_in_cidr(const char *ip, const char *cidr)
{
    char buf[40], *slash;
    struct in_addr a, n;
    unsigned long mask, ha, hn;
    int bits;

    if (!ip || !cidr || !cidr[0])
        return 0;
    snprintf(buf, sizeof(buf), "%s", cidr);
    slash = strchr(buf, '/');
    if (!slash)
        return 0;
    *slash = '\0';
    bits = atoi(slash + 1);
    if (bits < 0 || bits > 32)
        return 0;
    if (inet_pton(AF_INET, ip, &a) != 1 || inet_pton(AF_INET, buf, &n) != 1)
        return 0;
    if (bits == 0)
        return 1;
    mask = 0xffffffffUL << (32 - bits);
    ha = (unsigned long)ntohl(a.s_addr);
    hn = (unsigned long)ntohl(n.s_addr);
    return (ha & mask) == (hn & mask);
}

int va_has_pin(const char *ip)
{
    int i;

    if (!g_va || !ip || !ip[0])
        return 0;
    for (i = 0; i < g_va->ntrack; i++)
        if (g_va->track[i][0] && !strcmp(g_va->track[i], ip))
            return 1;
    for (i = 0; i < g_va->ntracknet; i++)
        if (g_va->tracknet[i][0] && va_ipv4_in_cidr(ip, g_va->tracknet[i]))
            return 1;
    return 0;
}

/* Домен есть в списке как жёсткая запись (не ?мягкая, не CIDR). Нужен
 * DNS-форвардеру: адреса из ответа такому домену надо пинить ВСЕ, а не только
 * те, что успел отресолвить сам список. Многоадресные имена (CDN/anycast)
 * отдают разные наборы адресов, и «лишние» уходили напрямую под троттлинг —
 * www.youtube.com отдаёт 8 адресов, а запинен был один. */
int va_domain_listed(const char *name)
{
    int i;

    if (!g_va || !name || !name[0])
        return 0;
    for (i = 0; i < g_va->nd; i++) {
        const va_dom *d = &g_va->dom[i];

        if (d->is_net || d->soft || !d->name[0])
            continue;
        if (!d->wild) {
            if (!strcmp(d->name, name))
                return 1;
            continue;
        }
        /* *.domain: сам домен и всё, что ниже него. */
        if (!strcmp(d->name, name))
            return 1;
        {
            size_t pl = strlen(d->name), nl = strlen(name);

            if (nl > pl && name[nl - pl - 1] == '.' &&
                !strcmp(name + nl - pl, d->name))
                return 1;
        }
    }
    return 0;
}

vpn_always *va_new(void)
{
    vpn_always *v = calloc(1, sizeof(vpn_always));

    if (v)
        g_va = v;
    return v;
}

void va_free(vpn_always *v)
{
    if (v && v == g_va)
        g_va = NULL;
    free(v);
}

void va_mark_dirty(vpn_always *v)
{
    if (v)
        v->dirty = 1;
}

/* ---------------- файл списка ---------------- */

static void trim_line(char *s)
{
    char *p = s + strlen(s);
    while (p > s && (p[-1] == ' ' || p[-1] == '\t' || p[-1] == '\r' ||
                     p[-1] == '\n'))
        *--p = '\0';
}


/* Читает файл, дедуплицирует имена. -1 если файл недоступен. */
static int file_load(const char *path, char names[][256], int wilds[],
                     int softs[], int maxnames)
{
    FILE *fp = fopen(path, "r");
    char line[VA_LINE];
    int n = 0;
    if (!fp)
        return -1;
    while (fgets(line, sizeof(line), fp)) {
        char buf[256];
        int i, wild = 0, soft = 0;
        trim_line(line);
        if (line[0] == '\0' || line[0] == '#')
            continue;
        if (!entry_parse(line, buf, sizeof(buf), &wild, NULL, &soft))
            continue;
        if (n >= maxnames) {
            /* Раньше здесь был просто break: список молча обрезался, и записи из
             * хвоста файла не пиннились никогда — со стороны это выглядело как
             * «домен в списке есть, а трафик всё равно идёт напрямую». */
            int skipped = 0;
            while (fgets(line, sizeof(line), fp)) {
                trim_line(line);
                if (line[0] == '\0' || line[0] == '#')
                    continue;
                skipped++;
            }
            slogf(SL_WARN,
                  "vpn_always: список обрезан — учтено %d записей, ещё %d "
                  "проигнорировано (лимит VA_MAXDOM); важные записи держите "
                  "в начале файла", n, skipped);
            break;
        }
        for (i = 0; i < n; i++)
            if (strcmp(names[i], buf) == 0 && wilds[i] == wild) {
                /* Ключ дедупа — вся смысловая пара: одна и та же зона может
                 * стоять в файле и жёстко, и мягко. Прежний дедуп смотрел
                 * только name+wild, и «побеждала первая строка»: порядок в
                 * файле молча решал, будет ли адрес пиниться. Теперь жёсткая
                 * запись сильнее (она явно требует VPN), вторая игнорируется
                 * с WARN — чтобы оператор увидел конфликт, а не искал его
                 * по трафику. */
                if (softs[i] != soft) {
                    if (!soft && softs[i])
                        softs[i] = 0;    /* новая жёсткая снимает мягкую */
                    slogf(SL_WARN, "vpn_always: \"%s%s%s\" проигнорирована — "
                          "для этой зоны уже есть %s запись%s",
                          soft ? "?" : "", wild ? "*." : "", buf,
                          softs[i] ? "мягкую" : "жёсткую",
                          (!soft && !softs[i]) ? " (переопределяет её)" : "");
                    break;
                }
                break;
            }
        if (i == n) {
            size_t l = strlen(buf) + 1;
            if (l > sizeof(names[n]))
                l = sizeof(names[n]);
            memcpy(names[n], buf, l);
            names[n][sizeof(names[n]) - 1] = '\0';
            wilds[n] = wild;
            softs[n] = soft;
            n++;
        }
    }
    fclose(fp);
    return n;
}

static va_dom *dom_find(vpn_always *v, const char *name, int wild)
{
    int i;
    for (i = 0; i < v->nd; i++)
        if (strcmp(v->dom[i].name, name) == 0 && v->dom[i].wild == wild)
            return &v->dom[i];
    return NULL;
}

/* Согласует список доменов с файлом: новые — next_try=0 (резолвить сразу),
 * удалённые выкидываются вместе с их IP. */
static void doms_reconcile(vpn_always *v, char names[][256], int wilds[],
                           int softs[], int n)
{
    /* VA_MAXDOM × sizeof(va_dom) = 400 КБ при лимите 512 — держим в куче, а не
     * на стеке: на роутере с 128 МБ RAM такой стек ни к чему. */
    va_dom *keep = calloc(VA_MAXDOM, sizeof(*keep));
    int nk = 0, i;
    if (!keep)
        return;                 /* нет памяти — оставляем список как был */
    for (i = 0; i < n && i < VA_MAXDOM; i++) {
        va_dom *old = dom_find(v, names[i], wilds[i]);
        va_dom *d = &keep[nk++];
        if (old && old->wild == wilds[i]) {
            *d = *old;
            /* Флаг мягкости перечитанного файла обязан применяться и к
             * уже живой записи: иначе правка «domain» -> «?domain» в файле
             * не действовала до рестарта демона (IP продолжал резолвиться и
             * пиниться в ok), тогда как dns_sniff со своим кэшем правку уже
             * видел — два модуля одного процесса расходились.
             * Снятие прежних IP-пинов делает шаг «desired» этого же прохода:
             * файл менялся -> v->dirty=1 -> пины, пропавшие из desired,
             * снимаются без гистерезиса. Обратный переход (?domain ->
             * domain) чиним сбросом срока: домен резолвится в ближайшем
             * проходе, а не после чужого next_try. */
            if (d->soft != softs[i]) {
                d->soft = softs[i];
                d->fails = 0;
                d->fail_logged = 0;
                if (d->soft)
                    slogf(SL_INFO, "vpn_always: %s%s — запись стала мягкой: "
                          "не резолвим, пины снимаем",
                          d->wild ? "*." : "", d->name);
                else {
                    d->next_try = 0;
                    slogf(SL_INFO, "vpn_always: %s%s — запись стала жёсткой: "
                          "перерезолвим в ближайшем проходе",
                          d->wild ? "*." : "", d->name);
                }
            }
        } else {
            size_t l;
            memset(d, 0, sizeof(*d));
            l = strlen(names[i]) + 1;
            if (l > sizeof(d->name))
                l = sizeof(d->name);
            memcpy(d->name, names[i], l);
            d->name[sizeof(d->name) - 1] = '\0';
            d->is_net = strchr(d->name, '/') ? 1 : 0;
            d->wild = wilds[i];
            d->soft = softs[i];
            d->next_try = 0;
        }
    }
    memcpy(v->dom, keep, (size_t)nk * sizeof(va_dom));
    v->nd = nk;
    free(keep);
}

/* ---------------- DNS (A-запрос) ---------------- */

static unsigned short dns_id(void)
{
    static unsigned short c = 0;
    if (c == 0)
        c = (unsigned short)(time(NULL) ^ (getpid() << 8));
    c = (unsigned short)(c + 1);
    return c ? c : 1;
}

/* Кодирует имя в DNS-метки. Возвращает длину или -1. */
static int enc_name(unsigned char *dst, size_t cap, const char *name)
{
    size_t o = 0;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0 || l > 63 || o + l + 2 > cap)
            return -1;
        dst[o++] = (unsigned char)l;
        memcpy(dst + o, p, l);
        o += l;
        if (!dot)
            break;
        p = dot + 1;
    }
    if (o + 1 > cap)
        return -1;
    dst[o++] = 0;
    return (int)o;
}

/* Пропускает (возможно, сжатое) DNS-имя. Возвращает позицию сразу ПОСЛЕ
 * представления имени в пакете: для указателя сжатия это +2 от его начала,
 * для обычных меток — после завершающего нуля. -1 при ошибке. */
static int skip_name(const unsigned char *b, size_t n, size_t off)
{
    while (off < n) {
        unsigned char c = b[off];
        if (c == 0)
            return (int)(off + 1);
        if ((c & 0xc0) == 0xc0) {
            if (off + 1 >= n)
                return -1;
            return (int)(off + 2);
        }
        if ((c & 0xc0) != 0 || off + 1u + c > n)
            return -1;
        off += 1u + c;
    }
    return -1;
}

/* Разобрать DNS-ответ: число A-записей (>=0) в ips, либо -1 (ошибка/несовпадение). */
static int parse_a(const unsigned char *r, int rn, unsigned char idh,
                   unsigned char idl, char ips[][16], int max)
{
    unsigned short flags, an;
    int nans = 0, o;
    size_t off;
    if (rn < 12)
        return -1;
    if (r[0] != idh || r[1] != idl || !(r[2] & 0x80))
        return -1;
    flags = (unsigned short)((r[2] << 8) | r[3]);
    an = (unsigned short)((r[6] << 8) | r[7]);
    if ((flags & 0x000f) != 0 || (flags & 0x0200))   /* rcode!=0 / TC */
        return -1;
    o = skip_name(r, (size_t)rn, 12);
    if (o < 0 || (size_t)o + 4 > (size_t)rn)
        return -1;
    off = (size_t)o + 4;
    while (an-- > 0 && nans < max) {
        unsigned short type, rdlen;
        o = skip_name(r, (size_t)rn, off);
        if (o < 0 || (size_t)o + 10 > (size_t)rn)
            return -1;
        off = (size_t)o;
        type = (unsigned short)((r[off] << 8) | r[off + 1]);
        rdlen = (unsigned short)((r[off + 8] << 8) | r[off + 9]);
        off += 10;
        if (off + rdlen > (size_t)rn)
            return -1;
        if (type == 1 && rdlen == 4) {
            snprintf(ips[nans], 16, "%u.%u.%u.%u", r[off], r[off + 1],
                     r[off + 2], r[off + 3]);
            nans++;
        }
        off += rdlen;
    }
    return nans;
}

/*
 * UDP A-запрос к server:53. Возвращает число A-записей (>=0) в ips или -1
 * при ошибке/таймауте/плохом ответе.
 */
static int dns_query_a(const char *server, const char *domain,
                       char ips[][16], int max, int timeout_ms)
{
    unsigned char q[512], r[2048];
    struct sockaddr_in sa;
    struct pollfd pfd;
    unsigned short id;
    int ql, fd = -1, i, ret = -1, rn = 0, matched = 0;

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(53);
    if (inet_pton(AF_INET, server, &sa.sin_addr) != 1)
        return -1;

    id = dns_id();
    q[0] = (unsigned char)(id >> 8);
    q[1] = (unsigned char)(id & 0xff);
    q[2] = 0x01; q[3] = 0x00;          /* RD */
    q[4] = 0; q[5] = 1;                /* QDCOUNT=1 */
    q[6] = 0; q[7] = 0; q[8] = 0; q[9] = 0; q[10] = 0; q[11] = 0;
    ql = 12;
    {
        int l = enc_name(q + ql, sizeof(q) - (size_t)ql, domain);
        if (l < 0)
            return -1;
        ql += l;
    }
    if ((size_t)ql + 4 > sizeof(q))
        return -1;
    q[ql++] = 0; q[ql++] = 1;          /* qtype A */
    q[ql++] = 0; q[ql++] = 1;          /* qclass IN */

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0)
        goto out;
    if (send(fd, q, (size_t)ql, 0) != ql)
        goto out;

    pfd.fd = fd;
    pfd.events = POLLIN;
    for (i = 0; i < 2 && !matched; i++) {
        if (poll(&pfd, 1, timeout_ms) <= 0)
            break;
        rn = (int)recv(fd, r, sizeof(r), 0);
        if (rn < 12)
            continue;
        if (r[0] == q[0] && r[1] == q[1] && (r[2] & 0x80))
            matched = 1;
    }
    if (!matched || rn < 12)
        goto out;
    ret = parse_a(r, rn, q[0], q[1], ips, max);
out:
    if (fd >= 0)
        close(fd);
    return ret;
}

/* Параллельный A-резолв n доменов (UDP, poll): counts[i] = число A-записей
 * (>=0) или -1. Ускоряет первый проход по списку vpn_always. n <= VA_PAR. */
static int dns_query_many(const char *server, char names[][256], int n,
                          char out[][VA_MAXIP][16], int counts[], int timeout_ms)
{
    struct sockaddr_in sa;
    struct pollfd pfds[VA_PAR];
    int fds[VA_PAR], idxs[VA_PAR], i;
    unsigned char idh[VA_PAR], idl[VA_PAR], q[VA_PAR][512];
    long long deadline = now_ms() + (timeout_ms > 0 ? timeout_ms : VA_QUERY_MAX_MS);
    int any = 0;

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(53);
    for (i = 0; i < n; i++) {
        counts[i] = -1;
        fds[i] = -1;
    }
    if (inet_pton(AF_INET, server, &sa.sin_addr) != 1)
        return 0;

    for (i = 0; i < n; i++) {
        int ql, fd;
        unsigned short id = dns_id();
        idh[i] = (unsigned char)(id >> 8);
        idl[i] = (unsigned char)(id & 0xff);
        q[i][0] = idh[i]; q[i][1] = idl[i];
        q[i][2] = 0x01; q[i][3] = 0x00;
        q[i][4] = 0; q[i][5] = 1;
        q[i][6] = 0; q[i][7] = 0; q[i][8] = 0; q[i][9] = 0; q[i][10] = 0; q[i][11] = 0;
        ql = 12;
        {
            int l = enc_name(q[i] + ql, sizeof(q[i]) - (size_t)ql, names[i]);
            if (l < 0)
                continue;
            ql += l;
        }
        if ((size_t)ql + 4 > sizeof(q[i]))
            continue;
        q[i][ql++] = 0; q[i][ql++] = 1;
        q[i][ql++] = 0; q[i][ql++] = 1;
        fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0)
            continue;
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); continue; }
        if (send(fd, q[i], (size_t)ql, 0) != ql) { close(fd); continue; }
        fds[i] = fd;
        any = 1;
    }
    if (!any) {
        for (i = 0; i < n; i++)
            counts[i] = -1;
        return 0;
    }

    while (1) {
        int k = 0, r, j, nact = 0;
        for (i = 0; i < n; i++)
            if (fds[i] >= 0)
                nact++;
        if (nact == 0)
            break;
        {
            long long left = deadline - now_ms();
            if (left <= 0)
                break;
            for (i = 0; i < n; i++) {
                if (fds[i] >= 0) {
                    pfds[k].fd = fds[i];
                    pfds[k].events = POLLIN;
                    pfds[k].revents = 0;
                    idxs[k] = i;
                    k++;
                }
            }
            r = poll(pfds, (nfds_t)k, (int)left);
            if (r <= 0)
                break;
            for (j = 0; j < k; j++) {
                int ii;
                unsigned char rb[2048];
                int rn;
                if (!(pfds[j].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)))
                    continue;
                ii = idxs[j];
                if (pfds[j].revents & POLLIN) {
                    rn = (int)recv(fds[ii], rb, sizeof(rb), 0);
                    if (rn >= 12) {
                        int c = parse_a(rb, rn, idh[ii], idl[ii], out[ii], VA_MAXIP);
                        if (c >= 0)
                            counts[ii] = c;
                    }
                }
                close(fds[ii]);
                fds[ii] = -1;
            }
        }
    }
    for (i = 0; i < n; i++)
        if (fds[i] >= 0) {
            close(fds[i]);
            fds[i] = -1;
        }
    return 0;
}

/* Первый nameserver из /etc/resolv.conf, либо пустая строка. */
static void resolv_server(char *out, size_t n)
{
    FILE *fp = fopen("/etc/resolv.conf", "r");
    char line[300];
    out[0] = '\0';
    if (!fp)
        return;
    while (fgets(line, sizeof(line), fp)) {
        char *p = line, *v;
        struct in_addr a;
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "nameserver", 10) != 0)
            continue;
        p += 10;
        while (*p == ' ' || *p == '\t') p++;
        v = p;
        while (*v && *v != '\n' && *v != ' ' && *v != '\t' && *v != '#') v++;
        *v = '\0';
        if (inet_pton(AF_INET, p, &a) == 1) {
            snprintf(out, n, "%s", p);
            break;
        }
    }
    fclose(fp);
}

int va_dns_query(const char *server, const char *domain, char ips[][16],
                 int max, int timeout_ms)
{
    return dns_query_a(server, domain, ips, max, timeout_ms);
}

/* IPv4-адрес интерфейса (для резолвера-по-умолчанию). */
static int iface_addr(const char *name, char *out, size_t n)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    struct sockaddr_in *sin;
    if (fd < 0)
        return -1;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
    if (ioctl(fd, SIOCGIFADDR, &ifr) != 0) {
        close(fd);
        return -1;
    }
    sin = (struct sockaddr_in *)&ifr.ifr_addr;
    if (inet_ntop(AF_INET, &sin->sin_addr, out, n) == NULL) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

void va_pick_resolver(const susanin_config *cfg, char *out, size_t n)
{
    struct in_addr a;
    if (cfg->vpn_always_dns[0] &&
        inet_pton(AF_INET, cfg->vpn_always_dns, &a) == 1) {
        snprintf(out, n, "%.63s", cfg->vpn_always_dns);
        return;
    }
    /* AY: домены списка надо резолвить ЧЕРЕЗ ТУННЕЛЬ. Через резолвер
     * провайдера заблокированные имена отдают заглушку (0.0.0.0/127.0.0.1)
     * или пустой ответ — такой ответ отвергается как подмена, счётчик
     * failures растёт, пина нет, и домен из списка ходит напрямую (x.com:
     * «dom x.com 3 0» в кэше и ни одного IP в наборах). Туннельный DNS —
     * адрес сервера .1 в той же /24, что и адрес клиента в туннеле. */
    if (!strcmp(cfg->egress_type, "ay") && cfg->ay_tun_ip[0]) {
        char buf[32], *slash;

        snprintf(buf, sizeof(buf), "%s", cfg->ay_tun_ip);
        slash = strchr(buf, '/');
        if (slash)
            *slash = '\0';
        if (inet_pton(AF_INET, buf, &a) == 1) {
            a.s_addr = htonl((ntohl(a.s_addr) & 0xffffff00UL) | 1UL);
            if (inet_ntop(AF_INET, &a, out, n) != NULL)
                return;
        }
    }
    resolv_server(out, n);
    if (!out[0] || strcmp(out, "127.0.0.1") == 0) {
        /* Локальная петля (NDM) или пусто: пробуем адрес LAN-моста —
         * он отвечает надёжнее в ряде сборок. */
        char ifs[256], lan[64];
        char *save = NULL, *tok;
        snprintf(ifs, sizeof(ifs), "%s", cfg->lan_interfaces);
        for (tok = strtok_r(ifs, ",", &save); tok;
             tok = strtok_r(NULL, ",", &save)) {
            while (*tok == ' ' || *tok == '\t')
                tok++;
            if (*tok && iface_addr(tok, lan, sizeof(lan)) == 0) {
                snprintf(out, n, "%s", lan);
                return;
            }
        }
    }
    if (!out[0])
        snprintf(out, n, "%s", "8.8.8.8");
}

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int tracked_has(const vpn_always *v, const char *ip)
{
    int i;
    for (i = 0; i < v->ntrack; i++)
        if (strcmp(v->track[i], ip) == 0)
            return 1;
    return 0;
}

static int tracked_add(vpn_always *v, const char *ip)
{
    if (v->ntrack >= VA_TRACK)
        return -1;
    snprintf(v->track[v->ntrack], 16, "%.15s", ip);
    v->tmiss[v->ntrack] = 0;
    v->ntrack++;
    return 0;
}

static void tracked_remove(vpn_always *v, const char *ip)
{
    int i, w = 0;
    for (i = 0; i < v->ntrack; i++) {
        if (strcmp(v->track[i], ip) == 0)
            continue;
        if (w != i) {
            memcpy(v->track[w], v->track[i], 16);
            v->tmiss[w] = v->tmiss[i];
        }
        w++;
    }
    v->ntrack = w;
}

static int trackednet_has(const vpn_always *v, const char *cidr)
{
    int i;
    for (i = 0; i < v->ntracknet; i++)
        if (strcmp(v->tracknet[i], cidr) == 0)
            return 1;
    return 0;
}

static int trackednet_add(vpn_always *v, const char *cidr)
{
    size_t l;
    if (v->ntracknet >= VA_TRACK)
        return -1;
    l = strlen(cidr) + 1;
    if (l > sizeof(v->tracknet[0]))
        l = sizeof(v->tracknet[0]);
    memcpy(v->tracknet[v->ntracknet], cidr, l);
    v->tracknet[v->ntracknet][sizeof(v->tracknet[0]) - 1] = '\0';
    v->tmissnet[v->ntracknet] = 0;
    v->ntracknet++;
    return 0;
}

static void trackednet_remove(vpn_always *v, const char *cidr)
{
    int i, w = 0;
    for (i = 0; i < v->ntracknet; i++) {
        if (strcmp(v->tracknet[i], cidr) == 0)
            continue;
        if (w != i) {
            memcpy(v->tracknet[w], v->tracknet[i], 40);
            v->tmissnet[w] = v->tmissnet[i];
        }
        w++;
    }
    v->ntracknet = w;
}

/* Прочитать кэш пинов/backoff и сразу добавить IP в наборы (мгновенный
 * «прогрев» после рестарта, не дожидаясь DNS). */
static void cache_load(vpn_always *v, const susanin_config *cfg)
{
    FILE *fp = fopen(VA_CACHE, "r");
    char line[320];
    time_t now = time(NULL);
    v->cache_loaded = 1;
    if (!fp)
        return;
    while (fgets(line, sizeof(line), fp)) {
        char name[256];
        if (!strncmp(line, "ip ", 3)) {
            if (sscanf(line + 3, "%255s", name) == 1 && !tracked_has(v, name)) {
                backend_ok_pin_add(cfg, name, 0);
                tracked_add(v, name);
            }
        } else if (!strncmp(line, "net ", 4)) {
            if (sscanf(line + 4, "%255s", name) == 1 && !trackednet_has(v, name)) {
                backend_net_add(cfg, name, 0);
                trackednet_add(v, name);
            }
        } else if (!strncmp(line, "dom ", 4)) {
            int fails = 0, i;
            long nt = 0;
            if (sscanf(line + 4, "%255s %d %ld", name, &fails, &nt) == 3) {
                for (i = 0; i < v->nd; i++)
                    if (!strcmp(v->dom[i].name, name)) {
                        v->dom[i].fails = fails;
                        if (nt > now && nt - now <= 7200)
                            v->dom[i].next_try = (time_t)nt;
                        break;
                    }
            }
        }
    }
    fclose(fp);
    if (v->ntrack || v->ntracknet)
        slogf(SL_INFO, "vpn_always: cache restored (%d ip + %d net)",
              v->ntrack, v->ntracknet);
}

static void cache_save(vpn_always *v)
{
    FILE *fp = fopen(VA_CACHE, "w");
    int i;
    if (!fp)
        return;
    for (i = 0; i < v->ntrack; i++)
        fprintf(fp, "ip %s\n", v->track[i]);
    for (i = 0; i < v->ntracknet; i++)
        fprintf(fp, "net %s\n", v->tracknet[i]);
    for (i = 0; i < v->nd; i++) {
        if (v->dom[i].is_net)
            continue;
        fprintf(fp, "dom %s %d %ld\n", v->dom[i].name, v->dom[i].fails,
                (long)v->dom[i].next_try);
    }
    fclose(fp);
    v->cache_saved = 1;
}

int va_changed(vpn_always *v, const susanin_config *cfg)
{
    struct stat st;
    int had;
    if (!v)
        return 0;
    had = v->seen_exists;
    if (!cfg->vpn_always_file[0])
        return had ? 1 : 0;         /* путь обнулили — пины надо снять */
    if (stat(cfg->vpn_always_file, &st) != 0)
        return had ? 1 : 0;       /* файл исчез — нужно снять пины */
    if (!had)
        return 1;                 /* файл появился — включить */
    return st.st_mtime != v->seen_mtime || st.st_size != v->seen_size;
}

static int resolve_dom(const char *server, va_dom *d, int timeout)
{
    static const char *sub[] = {
        "www", "api", "cdn", "static", "img", "assets", "s", "i", "m", "g"
    };
    const int NSUB = (int)(sizeof(sub) / sizeof(sub[0]));
    static unsigned rr;
    int n, total = 0, k, probes;
    char tmp[VA_MAXIP][16];
    char probe[300];
    n = dns_query_a(server, d->name, d->ips, VA_MAXIP, timeout);
    if (n > 0)
        total = n;
    /* *.domain — всегда зона; обычный домен без A на apex — возможно, это
     * тоже зона/CDN. r7.4c: пре-резолв словарём частых поддоменов
     * (round-robin, 2 за проход для зон) + случайная wildcard-проба.
     * Случайные имена ловят только зоны с wildcard-DNS, а реальные edges
     * (img./g./api.) резолвятся только словарём — иначе IP не запинен до
     * первого клиентского DNS-ответа и «первый заход висит» (Qwen/Twitch). */
    if (!d->wild && total > 0)
        return total;
    probes = d->wild ? 3 : 2;
    for (k = 0; k < probes && total < VA_MAXIP; k++) {
        int m, j, x, dup;
        if (k < probes - 1) {
            int si = (int)((rr + (unsigned)k) % (unsigned)NSUB);
            snprintf(probe, sizeof(probe), "%s.%s", sub[si], d->name);
        } else {
            snprintf(probe, sizeof(probe), "susanin-%08lx%d.%s",
                     (unsigned long)(time(NULL) ^ (getpid() << 8)), k, d->name);
        }
        m = dns_query_a(server, probe, tmp, VA_MAXIP, timeout);
        for (j = 0; j < m && total < VA_MAXIP; j++) {
            dup = 0;
            for (x = 0; x < total; x++)
                if (strcmp(d->ips[x], tmp[j]) == 0) {
                    dup = 1;
                    break;
                }
            if (!dup) {
                size_t l = strlen(tmp[j]);
                if (l > 15)
                    l = 15;
                memcpy(d->ips[total], tmp[j], l);
                d->ips[total][l] = '\0';
                total++;
            }
        }
    }
    rr += (unsigned)(probes - 1);
    return total;
}

int va_refresh(vpn_always *v, const susanin_config *cfg)
{
    /* Раньше это были массивы на стеке (VA_MAXDOM × 256 Б). При лимите 512 это
     * 131 КБ постоянного стека + 400 КБ в doms_reconcile — на роутере с 128 МБ
     * RAM лишний риск, поэтому буферы живут в куче и только на время чтения
     * файла (см. блок ниже). */
    char server[64];
    struct stat st;
    time_t now = time(NULL);
    int i, ndes = 0, ndesn = 0, added = 0, removed = 0, pending = 0;
    int addn = 0, remn = 0, new_epoch = 0;
    int nfail = 0, nex = 0;
    char exa[3][64] = { "", "", "" };
    long long t0 = now_ms();
    int interval = cfg->vpn_always_interval > 0 ? cfg->vpn_always_interval : CFG_DEF_VPN_LIST_INTERVAL;
    /* Бюджет одного прохода: по умолчанию 250 мс (см. vpn_refresh_budget_ms).
     * Раньше жёсткие 4000 мс держали главный цикл — в это время классификатор
     * не работал и метки не ставились. 0 в конфиге = прежние 4 с. */
    long long budget = (cfg->vpn_refresh_budget_ms > 0)
                           ? (long long)cfg->vpn_refresh_budget_ms
                           : (long long)VA_BUDGET_MS;
    char (*desired)[16];
    char (*desired_net)[40];
    int nofile;

    if (!v)
        return 0;
    /* Пустой vpn_always_file означает то же, что удалённый файл: функция
     * выключена, и уже запиненные адреса обязаны быть сняты. Прежний ранний
     * return оставлял их в susanin_ok_tcp/ok_net с timeout 0, то есть
     * бессрочно: после обнуления пути в конфиге адреса уходили в VPN навсегда. */
    nofile = !cfg->vpn_always_file[0];

    /* Hysteresis считает интервалы, а не вызовы: va_refresh зовётся многократно
     * за один интервал (добор доменов по бюджету времени). */
    {
        long long epoch = (long long)now / interval;
        new_epoch = (epoch != v->epoch);
        if (new_epoch)
            v->epoch = epoch;
    }

    if (nofile || stat(cfg->vpn_always_file, &st) != 0) {
        /* Файла нет — функция выключена. Если раньше был список — снимаем. */
        if (v->seen_exists) {
            v->seen_exists = 0;
            v->nd = 0;
            v->seen_mtime = 0;   /* при возврате файла перечитаем независимо от mtime/size */
            v->seen_size = 0;
            while (v->ntrack > 0) {
                backend_ok_pin_del(cfg, v->track[0]);
                slogf(SL_INFO, "vpn_always: unpin %s (file removed)",
                      v->track[0]);
                tracked_remove(v, v->track[0]);
            }
            while (v->ntracknet > 0) {
                backend_net_del(cfg, v->tracknet[0]);
                slogf(SL_INFO, "vpn_always: unpin %s (file removed)",
                      v->tracknet[0]);
                trackednet_remove(v, v->tracknet[0]);
            }
        } else if (!v->warned) {
            v->warned = 1;
            if (nofile)
                slogf(SL_INFO, "vpn_always: список не задан (функция выключена)");
            else
                slogf(SL_INFO, "vpn_always: %s absent (disabled)",
                      cfg->vpn_always_file);
        }
        return 0;
    }
    v->seen_exists = 1;
    v->warned = 0;
    if (!v->seen_mtime || v->seen_mtime != st.st_mtime ||
        v->seen_size != st.st_size) {
        char (*names)[256] = calloc(VA_MAXDOM, sizeof(*names));
        int *wilds = calloc(VA_MAXDOM, sizeof(*wilds));
        int *softs = calloc(VA_MAXDOM, sizeof(*softs));
        if (names && wilds && softs) {
            int nf = file_load(cfg->vpn_always_file, names, wilds, softs, VA_MAXDOM);
            if (nf >= 0)
                doms_reconcile(v, names, wilds, softs, nf);
        }
        free(names);
        free(wilds);
        free(softs);
        v->seen_mtime = st.st_mtime;
        v->seen_size = st.st_size;
        /* Файл изменился: снимаем устаревшие пины СРАЗУ (dirty обходит
         * гистерезис), а не через несколько интервалов. */
        v->dirty = 1;
    }

    /* Восстановить пины/backoff из кэша (мгновенный «прогрев» после рестарта). */
    if (!v->cache_loaded) {
        cache_load(v, cfg);
        v->cache_warm = 1;
    }

    va_pick_resolver(cfg, server, sizeof(server));

    desired = calloc((size_t)VA_TRACK, sizeof(*desired));
    desired_net = calloc((size_t)VA_TRACK, sizeof(*desired_net));
    if (!desired || !desired_net) {
        free(desired);
        free(desired_net);
        return 0;
    }

    /* 1a) Параллельный резолв «простых» доменов (ускоряет первый проход).
     * Домены без A-записей дообрабатываются ниже (со зондированием поддоменов). */
    {
        char bnames[VA_PAR][256];
        char bips[VA_PAR][VA_MAXIP][16];
        int bidx[VA_PAR], bcnt[VA_PAR];
        int nb = 0, i2;
        for (i = 0; i < v->nd && nb < VA_PAR; i++) {
            va_dom *d = &v->dom[i];
            struct in_addr lit;
            if (d->is_net || d->wild || d->soft || d->next_try > now)
                continue;
            if (inet_pton(AF_INET, d->name, &lit) == 1)
                continue;
            if (strlen(d->name) >= sizeof(bnames[0]))
                continue;
            snprintf(bnames[nb], sizeof(bnames[0]), "%s", d->name);
            bidx[nb] = i;
            nb++;
        }
        if (nb > 0) {
            long long spent = now_ms() - t0;
            if (spent < budget) {
                long left = (long)(budget - spent);
                int to = VA_QUERY_MAX_MS;
                if (left < 300)
                    left = 300;
                if (to > left)
                    to = (int)left;
                dns_query_many(server, bnames, nb, bips, bcnt, to);
                for (i2 = 0; i2 < nb; i2++) {
                    va_dom *d = &v->dom[bidx[i2]];
                    int k;
                    if (bcnt[i2] > 0) {
                        d->nips = bcnt[i2] < VA_MAXIP ? bcnt[i2] : VA_MAXIP;
                        for (k = 0; k < d->nips; k++)
                            snprintf(d->ips[k], 16, "%.15s", bips[i2][k]);
                        d->fail_logged = 0;
                        d->fails = 0;
                        d->next_try = now + interval;
                        if (slog_enabled(SL_DEBUG))
                            for (k = 0; k < d->nips; k++)
                                slogf(SL_DEBUG, "vpn_always: %s -> %s",
                                      d->name, d->ips[k]);
                    }
                }
            }
        }
    }

    /* 1) резолвим домены, чьё время перепроверки наступило (с бюджетом) */
    for (i = 0; i < v->nd; i++) {
        va_dom *d = &v->dom[i];
        int n, k;
        long long spent = now_ms() - t0;
        long left;
        int to;
        if (d->next_try > now || d->soft)
            continue;
        if (d->is_net) {
            /* CIDR — пинится как есть, без DNS */
            d->next_try = now + interval;
            continue;
        }
        {
            struct in_addr lit;
            if (inet_pton(AF_INET, d->name, &lit) == 1) {
                /* строка файла — уже IP: пин без DNS-запроса */
                if (d->nips == 0)
                    slogf(SL_DEBUG, "vpn_always: literal %s", d->name);
                snprintf(d->ips[0], 16, "%.15s", d->name);
                d->nips = 1;
                d->next_try = now + interval;
                continue;
            }
        }
        if (spent >= budget) {
            pending = 1;
            continue;
        }
        left = (long)(budget - spent);
        if (left < 300)
            left = 300;
        to = VA_QUERY_MAX_MS < left ? VA_QUERY_MAX_MS : (int)left;
        n = resolve_dom(server, d, to);
        if (n > 0) {
            if (d->nips == 0) {
                for (k = 0; k < n; k++)
                    slogf(SL_DEBUG, "vpn_always: %s -> %s", d->name,
                          d->ips[k]);
                slogf(SL_DEBUG, "vpn_always: %s resolved to %d ip", d->name,
                      n);
            }
            d->nips = n;
            d->fail_logged = 0;
            d->fails = 0;
            d->next_try = now + interval;
        } else {
            if (d->nips > 0) {
                slogf(SL_DEBUG,
                      "vpn_always: %s resolve failed (keep %d old ip)",
                      d->name, d->nips);
            } else {
                /* нет A-записей: не спамим по каждому домену — одна сводка
                 * в конце прохода; повторяющиеся неудачи реже дёргаем. */
                d->fails++;
                nfail++;
                if (nex < 3)
                    snprintf(exa[nex++], sizeof(exa[0]), "%s", d->name);
            }
            d->next_try = now + (d->fails >= 3 ? 3600 : VA_BACKOFF_S);
        }
    }

    /* 2) желаемый набор = объединение IP доменов + CIDR-строк списка */
    for (i = 0; i < v->nd; i++) {
        int k;
        if (v->dom[i].soft)
            continue;
        if (v->dom[i].is_net) {
            int j;
            for (j = 0; j < ndesn; j++)
                if (strcmp(desired_net[j], v->dom[i].name) == 0)
                    break;
            if (j == ndesn && ndesn < VA_TRACK)
                snprintf(desired_net[ndesn++], 40, "%s", v->dom[i].name);
            continue;
        }
        for (k = 0; k < v->dom[i].nips && ndes < VA_TRACK; k++) {
            int j;
            for (j = 0; j < ndes; j++)
                if (strcmp(desired[j], v->dom[i].ips[k]) == 0)
                    break;
            if (j == ndes)
                snprintf(desired[ndes++], 16, "%s", v->dom[i].ips[k]);
        }
    }

    /* Пока идёт первый проход, держим восстановленные из кэша IP как
     * «желаемые», чтобы не снять их до того, как домены отресолвятся.
     * СЕТИ сюда не входят: они берутся из файла буквально и не требуют
     * резолва — удалённая из списка сеть должна сниматься сразу, иначе
     * записи живут в ipset до ручной чистки (cache_warm их «защищал»). */
    if (v->cache_warm) {
        for (i = 0; i < v->ntrack && ndes < VA_TRACK; i++) {
            int j, dup = 0;
            for (j = 0; j < ndes; j++)
                if (!strcmp(desired[j], v->track[i])) { dup = 1; break; }
            if (!dup)
                snprintf(desired[ndes++], 16, "%s", v->track[i]);
        }
    }

    /* 3) снять пины IP, которых больше нет в списке/в A-записях */
    for (i = 0; i < v->ntrack; ) {
        int j;
        for (j = 0; j < ndes; j++)
            if (strcmp(v->track[i], desired[j]) == 0)
                break;
        if (j == ndes) {
            /* hysteresis: unpin only after 2 consecutive интервала отсутствия
             * (new_epoch — первый вызов в новом интервале обновления списка) */
            if (!v->dirty) {
                if (new_epoch)
                    v->tmiss[i]++;
                if (v->tmiss[i] < 2) {
                    i++;
                    continue;
                }
            }
            backend_ok_pin_del(cfg, v->track[i]);
            slogf(SL_DEBUG, "vpn_always: unpin %s", v->track[i]);
            removed++;
            tracked_remove(v, v->track[i]);
        } else {
            v->tmiss[i] = 0;
            i++;
        }
    }

    /* 3b) снять CIDR, которых больше нет в списке */
    for (i = 0; i < v->ntracknet; ) {
        int j;
        for (j = 0; j < ndesn; j++)
            if (strcmp(v->tracknet[i], desired_net[j]) == 0)
                break;
        if (j == ndesn) {
            if (!v->dirty) {
                if (new_epoch)
                    v->tmissnet[i]++;
                if (v->tmissnet[i] < 2) {
                    i++;
                    continue;
                }
            }
            backend_net_del(cfg, v->tracknet[i]);
            slogf(SL_DEBUG, "vpn_always: unpin %s", v->tracknet[i]);
            remn++;
            trackednet_remove(v, v->tracknet[i]);
        } else {
            v->tmissnet[i] = 0;
            i++;
        }
    }

    /* 4) пины: желаемые адреса/сети ПЕРЕДОБАВЛЯЕМ каждый проход (ipset -exist
       идемпотентен). Так пин само-восстанавливается, если его сняли извне
       (resync_sets/flush/GC) или истёк его TTL. conntrack рвём ТОЛЬКО для
       нового пина, чтобы не дёргать живые соединения каждый интервал. */
    for (i = 0; i < ndes; i++) {
        int known = tracked_has(v, desired[i]);
        if (!known || cfg->pin_reassert) {
            /* pin_reassert=1 (по умолчанию): передобавляем пины каждый проход,
             * само-восстанавливая внешне потерянные (resync/flush/GC/TTL).
             * 0 — добавляем только новые. */
            backend_ok_pin_add(cfg, desired[i], 0);
            /* T4: домен из ALWAYS может обслуживаться CDN, который отдаёт
             * клиенту другой edge-адрес (Cloudflare anycast). Пиним канонический
             * префикс из cdn_ranges_file, чтобы IP клиента тоже попадал в VPN.
             * По умолчанию выключено (уводит в VPN весь префикс). */
            if (cfg->vpn_always_cdn_prefix) {
                char net[64];
                if (cdn_match(cfg, desired[i], net, sizeof(net)))
                    backend_net_add(cfg, net,
                                    cfg->cdn_prefix_ttl > 0 ? cfg->cdn_prefix_ttl : 3600);
            }
        }
        if (!known) {
            tracked_add(v, desired[i]);
            /* Адрес только что переведён в VPN: рвём уже открытые прямые потоки,
             * чтобы клиент переподключился через туннель (не на первом проходе,
             * чтобы не рвать активные соединения при старте демона). */
            if (v->populated)
                backend_ct_flush_ip(desired[i]);
            slogf(SL_DEBUG, "vpn_always: pin %s", desired[i]);
            added++;
        }
    }
    for (i = 0; i < ndesn; i++) {
        int known = trackednet_has(v, desired_net[i]);
        if (!known || cfg->pin_reassert)
            backend_net_add(cfg, desired_net[i], 0);
        if (!known) {
            trackednet_add(v, desired_net[i]);
            slogf(SL_DEBUG, "vpn_always: pin net %s", desired_net[i]);
            addn++;
        }
    }
    v->dirty = 0;
    v->populated = 1;

    /* Кэш пинов/backoff: сохраняем при изменениях и один раз при первом проходе.
     * Пока остаются необработанные домены (pending) — не сбрасываем cache_warm. */
    if (!pending)
        v->cache_warm = 0;
    if (added || removed || addn || remn || nfail || !v->cache_saved)
        cache_save(v);

    if (added || removed || addn || remn)
        slogf(SL_INFO, "vpn_always: +%d/-%d ip, +%d/-%d net, %d domain(s), "
              "now %d ip + %d net pinned",
              added, removed, addn, remn, v->nd, v->ntrack, v->ntracknet);
    else if (slog_enabled(SL_DEBUG))
        slogf(SL_DEBUG, "vpn_always: no changes (%d ip + %d net pinned)",
              v->ntrack, v->ntracknet);

    if (nfail > 0) {
        /* одна сводка вместо строки на каждый домен (и не чаще раза в час,
         * если число не меняется) */
        static int last_nfail = -1;
        static time_t last_tsum = 0;
        if (nfail != last_nfail || now - last_tsum >= 3600) {
            char ex[200];
            int k;
            ex[0] = '\0';
            for (k = 0; k < nex; k++) {
                size_t l = strlen(ex);
                snprintf(ex + l, sizeof(ex) - l, "%s%s", l ? ", " : "", exa[k]);
            }
            slogf(SL_INFO, "vpn_always: %d домен(ов) без A-записей (напр.: %s)",
                  nfail, ex);
            last_nfail = nfail;
            last_tsum = now;
        }
    }

    free(desired);
    free(desired_net);
    return pending;
}

/* Состояние списка для наблюдаемости: refresh сам ничего не печатает, когда
 * меняться нечему, и по логу нельзя было утверждать, что список перечитан
 * (в частности — после явного Reload). */
void va_counts(const vpn_always *v, int *ndom, int *nip, int *nnet)
{
    if (ndom)
        *ndom = v ? v->nd : 0;
    if (nip)
        *nip = v ? v->ntrack : 0;
    if (nnet)
        *nnet = v ? v->ntracknet : 0;
}
