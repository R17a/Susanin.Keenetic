#define _GNU_SOURCE
#include "classifier.h"
#include "backend.h"
#include "cdn.h"
#include "dns_sniff.h"
#include "health.h"
#include "profiles.h"
#include "vpn_always.h"
#include "vpn_never.h"
#include "vpin.h"
#include "log.h"

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int is_udp(const ct_flow *f) { return f->l4proto == 17; }

/* Порты из learn_exclude_ports не участвуют в автообучении (типовой скан-шум
 * на 22/23/445/554 и т.п.): такие потоки пропускаем целиком. */
/* Служебные/прикладные порты, которые не учим и не заворачиваем никогда:
 * 500/4500 — IPsec (IKE/NAT-T); 8567 — UDP-мессенджер Битрикс24 (мобильный).
 * Иначе автообучение уводит IPsec/Битрикс в VPN, и они ломаются. */
static int service_port(unsigned p)
{
    /* 53/853 — DNS/DoT (никогда в VPN: иначе ломается резолв);
     * 500/4500 — IPsec (IKE/NAT-T); 8567 — UDP-мессенджер Битрикс24. */
    return p == 53 || p == 853 || p == 500 || p == 4500 || p == 8567;
}

/* Списки из конфига (learn_exclude_ports, lan_subnets, media_ports) парсятся
 * один раз и кэшируются: копирование строки + strtok на каждый поток в каждом
 * проходе были заметной статьёй расходов на слабом CPU. Кэш сбрасывается при
 * изменении исходной строки (reload конфига).
 *
 * ПОТОКОБЕЗОПАСНОСТЬ: кэши и все g_* модуля меняются только из главного цикла
 * движка (reload и проходы классификатора — один поток). Если появится второй
 * поток, эти массивы нужно переводить на copy-on-write: чтение из другого
 * потока во время перезаписи — UB. */
static unsigned excl_ports[64];
static int excl_n;
static char excl_src[CFG_PATH_MAX];

static int port_excluded(const susanin_config *cfg, unsigned port)
{
    int i;
    if (service_port(port))
        return 1;
    if (!cfg->learn_exclude_ports[0])
        return 0;
    if (strcmp(excl_src, cfg->learn_exclude_ports) != 0) {
        char buf[CFG_PATH_MAX], *save = NULL, *tok;
        snprintf(excl_src, sizeof(excl_src), "%s", cfg->learn_exclude_ports);
        snprintf(buf, sizeof(buf), "%s", cfg->learn_exclude_ports);
        excl_n = 0;
        for (tok = strtok_r(buf, ",", &save); tok && excl_n < 64;
             tok = strtok_r(NULL, ",", &save)) {
            while (*tok == ' ' || *tok == '\t') tok++;
            if (*tok)
                excl_ports[excl_n++] = (unsigned)strtoul(tok, NULL, 10);
        }
    }
    for (i = 0; i < excl_n; i++)
        if (excl_ports[i] == port)
            return 1;
    return 0;
}

static int ip_in_cidr(const char *ip, const char *cidr)
{
    char c[64];
    char *slash;
    struct in_addr a, n;
    uint32_t mask, ah, nh;
    int pre;
    snprintf(c, sizeof(c), "%s", cidr);
    slash = strchr(c, '/');
    if (!slash)
        return 0;
    *slash = '\0';
    pre = atoi(slash + 1);
    /* Опечатка в конфиге ("/33", отрицательный) не должна давать UB-сдвиг. */
    if (pre < 0)
        pre = 0;
    if (pre > 32)
        pre = 32;
    if (inet_pton(AF_INET, ip, &a) != 1 || inet_pton(AF_INET, c, &n) != 1)
        return 0;
    mask = pre == 0 ? 0 : (0xffffffffu << (32 - pre));
    ah = ntohl(a.s_addr);
    nh = ntohl(n.s_addr);
    return (ah & mask) == (nh & mask);
}

/* LAN-подсети парами (net,mask): проверка потока — пара целочисленных
 * операций вместо копирования строки, strtok и двух inet_pton. */
typedef struct { uint32_t net, mask; } cidr4;
static cidr4 lan_c[16];
static int lan_cn;
static char lan_src[CFG_PATH_MAX];

static void lan_cache_sync(const susanin_config *cfg)
{
    char buf[CFG_PATH_MAX], *save = NULL, *tok;
    if (!strcmp(lan_src, cfg->lan_subnets))
        return;
    snprintf(lan_src, sizeof(lan_src), "%s", cfg->lan_subnets);
    snprintf(buf, sizeof(buf), "%s", cfg->lan_subnets);
    lan_cn = 0;
    for (tok = strtok_r(buf, ",", &save); tok && lan_cn < 16;
         tok = strtok_r(NULL, ",", &save)) {
        char *slash;
        uint32_t net;
        int pre;
        while (*tok == ' ') tok++;
        slash = strchr(tok, '/');
        if (!slash)
            continue;
        *slash = '\0';
        pre = atoi(slash + 1);
        if (pre < 0) pre = 0;
        if (pre > 32) pre = 32;
        net = ct_parse4(tok);
        if (!net)
            continue;   /* не IPv4 (и 0.0.0.0 — бессмысленная LAN-подсеть) */
        lan_c[lan_cn].mask = pre == 0 ? 0u : (0xffffffffu << (32 - pre));
        lan_c[lan_cn].net = net & lan_c[lan_cn].mask;
        lan_cn++;
    }
}

static int from_lan4(const susanin_config *cfg, uint32_t src4)
{
    int i;
    if (!src4)
        return 0;   /* не IPv4: строковая версия тоже давала 0 (inet_pton) */
    lan_cache_sync(cfg);
    for (i = 0; i < lan_cn; i++)
        if ((src4 & lan_c[i].mask) == lan_c[i].net)
            return 1;
    return 0;
}

static int is_private_dst(const char *dst, int *is_private)
{
    static const char *priv[] = {
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
        "224.0.0.0/4", "240.0.0.0/4", NULL
    };
    int i;
    (void)is_private;
    for (i = 0; priv[i]; i++)
        if (ip_in_cidr(dst, priv[i]))
            return 1;
    return 0;
}

/* Тот же набор диапазонов, что в строковой is_private_dst, но бинарно:
 * проверка адреса — несколько целочисленных сравнений. a == 0 означает
 * «адрес не IPv4» — не приватный (строковая версия на IPv6 тоже давала 0). */
static const struct { uint32_t net, mask; } priv4[] = {
    { 0x00000000u, 0xff000000u },   /* 0.0.0.0/8 */
    { 0x0a000000u, 0xff000000u },   /* 10.0.0.0/8 */
    { 0x64400000u, 0xffc00000u },   /* 100.64.0.0/10 */
    { 0x7f000000u, 0xff000000u },   /* 127.0.0.0/8 */
    { 0xa9fe0000u, 0xffff0000u },   /* 169.254.0.0/16 */
    { 0xac100000u, 0xfff00000u },   /* 172.16.0.0/12 */
    { 0xc0a80000u, 0xffff0000u },   /* 192.168.0.0/16 */
    { 0xe0000000u, 0xf0000000u },   /* 224.0.0.0/4 (multicast) */
    { 0xf0000000u, 0xf0000000u },   /* 240.0.0.0/4 (reserved) */
};

static int is_private4(uint32_t a)
{
    int i;
    if (!a)
        return 0;
    for (i = 0; i < (int)(sizeof(priv4) / sizeof(priv4[0])); i++)
        if ((a & priv4[i].mask) == priv4[i].net)
            return 1;
    return 0;
}

static int ours(const ct_flow *f, const susanin_config *cfg)
{
    return f->ctmark && ((f->ctmark & cfg->mark_mask) == cfg->mark_test ||
                         (f->ctmark & cfg->mark_mask) == cfg->mark_ok);
}

/* Экспорт чистых фильтров для sweep_direct() (engine.c). */
int clf_service_port(unsigned port) { return service_port(port); }

/* «Помечен в VPN, а REDIRECT его не забрал». REDIRECT/TPROXY применяются к
 * первому пакету; если правила в этот момент не было, conntrack запомнил прямой
 * путь, а метка осталась. В conntrack это видно по reply-порту: у забранного
 * потока это порт Xray (tproxy_port), у ушедшего напрямую — порт сервера
 * (= dport). sweep_direct() такие потоки пропускает (ctmark != 0), а judge
 * считает здоровыми: данные от сервера неотличимы от данных из туннеля.
 * Чистая функция — нужна и аудиту в engine.c, и host-тесту. */
int clf_marked_direct(const susanin_config *cfg, const ct_flow *f)
{
    if (!cfg || !f)
        return 0;
    if (f->l4proto != 6 || !f->has_reply)
        return 0;
    if (!f->ctmark || (f->ctmark & cfg->mark_mask) == 0)
        return 0;
    if (f->dport == 0 || f->r_sport == 0)
        return 0;
    if (f->dport == (unsigned)cfg->tproxy_port)
        return 0;
    return f->r_sport == f->dport;
}
int clf_port_excluded(const susanin_config *cfg, unsigned port)
{
    return port_excluded(cfg, port);
}
int clf_is_private_dst(const char *dst) { return is_private_dst(dst, NULL); }
int clf_ip_in_cidr(const char *ip, const char *cidr) { return ip_in_cidr(ip, cidr); }
int clf_from_lan4(const susanin_config *cfg, uint32_t src4)
{
    return from_lan4(cfg, src4);
}
int clf_is_private4(uint32_t a) { return is_private4(a); }

/* rate cache (two-sample deltas). Цепочечный хэш-индекс: rc_find раньше
 * линейно strcmp'ил до 2048 ключей на каждый активный поток раз в секунду.
 * Индекс поддерживается инкрементально (вставка/вытеснение) и пересобирается
 * после уплотнения в rc_end. Связи — «номер слота + 1», 0 = «нет». */
#define RCAP 2048
#define RCHASH 1024
typedef struct {
    char key[192];
    unsigned long op, rp, ob, rb;
    time_t t;
    int seen;
    int next;
} rslot;
static rslot rc[RCAP];
static int rc_n = 0;
static int rc_head[RCHASH];     /* бакет -> номер слота + 1, 0 = пусто */

static unsigned long rc_hash(const char *s)
{
    unsigned long h = 5381;
    for (; *s; s++)
        h = ((h << 5) + h) ^ (unsigned char)*s;
    return h;
}

static void rc_rechain(void)
{
    int i;
    for (i = 0; i < RCHASH; i++) rc_head[i] = 0;
    for (i = 0; i < rc_n; i++) {
        unsigned b = rc_hash(rc[i].key) % RCHASH;
        rc[i].next = rc_head[b];
        rc_head[b] = i + 1;
    }
}

/* Вынуть слот из цепочки его текущего ключа (перед перезаписью ключа). */
static void rc_unchain(int slot)
{
    unsigned b = rc_hash(rc[slot].key) % RCHASH;
    int prev = 0, cur = rc_head[b];
    while (cur) {
        if (cur - 1 == slot) {
            if (prev)
                rc[prev - 1].next = rc[slot].next;
            else
                rc_head[b] = rc[slot].next;
            return;
        }
        prev = cur;
        cur = rc[cur - 1].next;
    }
}

static void rc_chain(int slot)
{
    unsigned b = rc_hash(rc[slot].key) % RCHASH;
    rc[slot].next = rc_head[b];
    rc_head[b] = slot + 1;
}

static void rc_begin(void)
{
    int i;
    for (i = 0; i < rc_n; i++) rc[i].seen = 0;
}

static void rc_end(void)
{
    int i, w = 0;
    for (i = 0; i < rc_n; i++)
        if (rc[i].seen) rc[w++] = rc[i];
    rc_n = w;
    rc_rechain();   /* слоты переехали — цепочки собираем заново */
}

static rslot *rc_find(const char *key)
{
    int i = rc_head[rc_hash(key) % RCHASH];
    while (i && i <= rc_n) {
        rslot *s = &rc[i - 1];
        if (strcmp(s->key, key) == 0)
            return s;
        i = s->next;
    }
    return NULL;
}

static rslot *rc_store(const char *key, const ct_flow *f, time_t now)
{
    rslot *s;
    int slot;
    if (rc_n >= RCAP) {
        /* Кэш полон: вытесняем одну самую старую запись, а не обнуляем весь
         * кэш (иначе под нагрузкой rate-детект «слепнет» целиком). */
        int i, oldest = 0;
        for (i = 1; i < rc_n; i++)
            if (rc[i].t < rc[oldest].t)
                oldest = i;
        slot = oldest;
        rc_unchain(slot);   /* прежний ключ уходит из индекса */
    } else {
        slot = rc_n++;
    }
    s = &rc[slot];
    snprintf(s->key, sizeof(s->key), "%s", key);
    s->op = f->op; s->rp = f->rp; s->ob = f->ob; s->rb = f->rb;
    s->t = now; s->seen = 1;
    s->next = 0;
    rc_chain(slot);
    return s;
}

static void flow_key(const ct_flow *f, char *buf, size_t n)
{
    snprintf(buf, n, "%s|%s|%u|%s|%u", f->proto, f->src, f->sport, f->dst, f->dport);
}

static unsigned long udelta(unsigned long cur, unsigned long prev)
{
    return cur >= prev ? cur - prev : 0;
}

/* Полные дельты между сэмплами. 1 = есть предыдущий сэмпл. */
static int rate_delta_full(const ct_flow *f, time_t now, unsigned long *dop,
                           unsigned long *drp, unsigned long *dob,
                           unsigned long *drb)
{
    char key[192];
    rslot *s;
    flow_key(f, key, sizeof(key));
    s = rc_find(key);
    if (s) {
        *dop = udelta(f->op, s->op);
        *drp = udelta(f->rp, s->rp);
        *dob = udelta(f->ob, s->ob);
        *drb = udelta(f->rb, s->rb);
        s->op = f->op; s->rp = f->rp; s->ob = f->ob; s->rb = f->rb;
        s->seen = 1; s->t = now;
        return 1;
    }
    rc_store(key, f, now);
    return 0;
}

/* returns 1 if caller should consume origActive/replSilent (has previous sample) */
static int rate_delta(const ct_flow *f, time_t now, int *orig_active, int *repl_silent)
{
    unsigned long dop, drp, dob, drb;
    if (!rate_delta_full(f, now, &dop, &drp, &dob, &drb))
        return 0;
    *orig_active = (dop > 0);
    *repl_silent = (drp == 0);
    return 1;
}

/* Гистерезис снятия из ok: считаем подряд идущие «сбои» по адресу, чтобы не
 * дёргать один и тот же адрес (OK-CHURN) из-за одного наблюдения. */
#define OFCAP 256
struct ofslot { char ip[64]; int udp; int miss; int seen; time_t at; };
static struct ofslot of[OFCAP];
static int of_n;

/* Сводка OK-CHURN: пишем в лог не каждое событие, а раз в ~5 минут. */
static time_t oc_last = 0;
static int oc_cnt = 0;
static char oc_name[80];

static struct ofslot *of_find(const char *ip, int udp)
{
    int i;
    for (i = 0; i < of_n; i++)
        if (of[i].seen && of[i].udp == udp && strcmp(of[i].ip, ip) == 0)
            return &of[i];
    return NULL;
}

static struct ofslot *of_touch(const char *ip, int udp)
{
    struct ofslot *s = of_find(ip, udp);
    if (s) {
        s->miss++;
        s->at = time(NULL);
        return s;
    }
    if (of_n >= OFCAP) {
        /* Вытесняем одну самую старую запись, а не всю таблицу: иначе при
         * переполнении терялась история наблюдений по всем адресам. */
        int k, old = 0;
        for (k = 1; k < of_n; k++)
            if (of[k].at < of[old].at)
                old = k;
        s = &of[old];
    } else {
        s = &of[of_n++];
    }
    snprintf(s->ip, sizeof(s->ip), "%s", ip);
    s->udp = udp;
    s->miss = 1;
    s->seen = 1;
    s->at = time(NULL);
    return s;
}

static void of_forget(const char *ip, int udp)
{
    struct ofslot *s = of_find(ip, udp);
    if (s)
        s->seen = 0;
}

/* Ограничитель «проб»: не более promo_per_min новых переводов в VPN в минуту
 * (0 = без лимита). Защита от лавины ложных заворотов при агрессивном детекте. */
static int promo_ok(const susanin_config *cfg, time_t now)
{
    static time_t win = 0;
    static int cnt = 0;
    if (cfg->promo_per_min <= 0)
        return 1;
    if (!win || now - win >= 60) {
        win = now;
        cnt = 0;
    }
    if (cnt >= cfg->promo_per_min)
        return 0;
    cnt++;
    return 1;
}

/* Неудачу в test-фазе признаём не раньше этого «возраста» записи: за первый RTT
 * клиент отправляет до начального окна без ответа, и на медленном апстриме это
 * дало бы ложный cooldown. Относится к ветке ESTABLISHED (и в tproxy, и в
 * interface-режиме — экспозиция начального окна там одинаковая). */
#define TEST_FAIL_MIN_AGE 3

/* Возраст записи test в секундах (0 — возраст неизвестен: test_ttl=0 или записи
 * нет). Возраст = now − (expire − test_ttl): в фазе test запись не продлевается,
 * повторный promote блокируется candidate_ok(). */
static int test_age(const state_set *st, const susanin_config *cfg,
                    const char *addr, time_t now)
{
    time_t exp;
    if (cfg->test_ttl <= 0)
        return 0;
    exp = state_at(st, addr, now);
    if (exp <= 0)
        return 0;
    return (int)(now - (exp - cfg->test_ttl));
}

/* Бюджет прямых проб: проба блокирует цикл, поэтому не более N в минуту и не
 * более M за календарную секунду (иначе один проход встал бы на 12 с). */
#define DIRECT_PROBE_MS  1200
#define DIRECT_PROBE_MAX 10
#define DIRECT_PROBE_PER_SEC 2
#define DOK_TTL_OK     300   /* «прямой путь отвечает»: не заворачивать, с */
/* Отметки «проба не выполнена» больше нет: отсутствие проверки не может
 * оформляться как её положительный результат (см. sf_note и ветку бюджета).
 * Ранее такая отметка на волне фан-аута ТВ-плеера на десятки хостов в минуту
 * замораживала обучение целиком. */
#define DOK_MAX        256

/* Негативный кэш «прямой путь отвечает»: адрес не заворачиваем и повторно не
 * пробуем. Фиксированная таблица — память не растёт, персист не нужен. */
typedef struct { char ip[64]; time_t until; } dokslot;
static dokslot dok[DOK_MAX];

static int dok_has(const char *ip, time_t now)
{
    int i;
    for (i = 0; i < DOK_MAX; i++)
        if (dok[i].ip[0] && dok[i].until > now && !strcmp(dok[i].ip, ip))
            return 1;
    return 0;
}

static void dok_add(const char *ip, time_t now, int ttl)
{
    int i, slot = -1;
    time_t oldest = 0;
    for (i = 0; i < DOK_MAX; i++) {
        if (!dok[i].ip[0] || dok[i].until <= now) { slot = i; break; }
        if (slot < 0 || dok[i].until < oldest) { oldest = dok[i].until; slot = i; }
    }
    if (slot < 0)
        slot = 0;
    snprintf(dok[slot].ip, sizeof(dok[slot].ip), "%s", ip);
    dok[slot].until = now + ttl;
}

static int direct_probe_budget_ok(time_t now)
{
    static time_t win = 0;
    static int cnt = 0;
    if (!win || now - win >= 60) {
        win = now;
        cnt = 0;
    }
    if (cnt >= DIRECT_PROBE_MAX)
        return 0;
    cnt++;
    return 1;
}

static int direct_probe_sec_ok(time_t now)
{
    static time_t sec = 0;
    static int cnt = 0;
    if (sec != now) {
        sec = now;
        cnt = 0;
    }
    if (cnt >= DIRECT_PROBE_PER_SEC)
        return 0;
    cnt++;
    return 1;
}

/* L1–L6: пороги обучения (learn_strict увеличивает требования). */
static unsigned long lmin_op(const susanin_config *c)
{
    int v = c->learn_min_op > 0 ? c->learn_min_op : 1;
    return (unsigned long)(c->learn_strict ? v * 2 : v);
}

static unsigned long lmin_bytes(const susanin_config *c)
{
    int v = c->learn_min_bytes > 0 ? c->learn_min_bytes : 1;
    return (unsigned long)(c->learn_strict ? v * 2 : v);
}

static unsigned long cmin_bytes(const susanin_config *c)
{
    int v = c->confirm_min_bytes > 0 ? c->confirm_min_bytes : 1;
    return (unsigned long)(c->learn_strict ? v * 2 : v);
}

/* Подтверждения агрегации: префикс уходит в ok_net только после N РАЗНЫХ
 * адресов (aggregate_confirm). Таблица фиксированного размера — память не растёт. */
#define AG_CONF 64
#define AG_HIST 3        /* помним до 3 последних адресов префикса */
#define AG_WINDOW_S 600  /* серия подтверждений живёт 10 минут */
typedef struct { char cidr[64]; char last[AG_HIST][64]; int n; time_t at; } agslot;
static agslot ag[AG_CONF];

/* Вариант с явным порогом для общей таблицы cdn/media (aggregate_confirm). */
static int ag_confirm_n(int want, const char *cidr, const char *addr)
{
    int i, k, free_i = -1, oldest = 0;
    if (want < 1)
        want = 1;
    time_t now = time(NULL);
    for (i = 0; i < AG_CONF; i++) {
        if (ag[i].cidr[0] && !strcmp(ag[i].cidr, cidr)) {
            if (now - ag[i].at > AG_WINDOW_S) {   /* серия остыла — считаем заново */
                ag[i].n = 0;
                for (k = 0; k < AG_HIST; k++)
                    ag[i].last[k][0] = '\0';
            }
            for (k = 0; k < AG_HIST; k++)         /* повтор того же адреса не считаем */
                if (ag[i].last[k][0] && !strcmp(ag[i].last[k], addr)) {
                    ag[i].at = now;
                    return ag[i].n >= want;
                }
            for (k = AG_HIST - 1; k > 0; k--)     /* сдвигаем историю адресов */
                memcpy(ag[i].last[k], ag[i].last[k - 1], sizeof(ag[i].last[k]));
            snprintf(ag[i].last[0], sizeof(ag[i].last[0]), "%s", addr);
            ag[i].n++;
            ag[i].at = now;
            return ag[i].n >= want;
        }
        if (!ag[i].cidr[0] && free_i < 0)
            free_i = i;
        if (ag[i].at < ag[oldest].at)
            oldest = i;
    }
    i = free_i >= 0 ? free_i : oldest;   /* нет свободных — вытесняем самую старую */
    snprintf(ag[i].cidr, sizeof(ag[i].cidr), "%s", cidr);
    for (k = 0; k < AG_HIST; k++)
        ag[i].last[k][0] = '\0';
    snprintf(ag[i].last[0], sizeof(ag[i].last[0]), "%s", addr);
    ag[i].n = 1;
    ag[i].at = now;
    return want <= 1;
}

static int ag_confirm(const susanin_config *cfg, const char *cidr, const char *addr)
{
    return ag_confirm_n(cfg->aggregate_confirm > 1 ? cfg->aggregate_confirm : 1,
                        cidr, addr);
}

/* r4.2 (frozen): отдельная таблица подтверждений. Порог frozen_net_min_ips
 * отличается от aggregate_confirm (cdn/media), а общий счётчик по ключу-cidr
 * давал бы перекрёстное срабатывание: подтверждения CDN/media доводили бы
 * счётчик до чужого (меньшего) порога и сеть агрегировалась бы раньше времени. */
#define FR_CONF 64
#define FR_HIST 3
#define FR_WINDOW_S 600
typedef struct { char cidr[64]; char last[FR_HIST][64]; int n; time_t at; } frslot;
static frslot fr[FR_CONF];

static int fr_confirm_n(int want, const char *cidr, const char *addr)
{
    int i, k, free_i = -1, oldest = 0;
    if (want < 1)
        want = 1;
    time_t now = time(NULL);
    for (i = 0; i < FR_CONF; i++) {
        if (fr[i].cidr[0] && !strcmp(fr[i].cidr, cidr)) {
            if (now - fr[i].at > FR_WINDOW_S) {
                fr[i].n = 0;
                for (k = 0; k < FR_HIST; k++)
                    fr[i].last[k][0] = '\0';
            }
            for (k = 0; k < FR_HIST; k++)
                if (fr[i].last[k][0] && !strcmp(fr[i].last[k], addr)) {
                    fr[i].at = now;
                    return fr[i].n >= want;
                }
            for (k = FR_HIST - 1; k > 0; k--)
                memcpy(fr[i].last[k], fr[i].last[k - 1], sizeof(fr[i].last[k]));
            snprintf(fr[i].last[0], sizeof(fr[i].last[0]), "%s", addr);
            fr[i].n++;
            fr[i].at = now;
            return fr[i].n >= want;
        }
        if (!fr[i].cidr[0] && free_i < 0)
            free_i = i;
        if (fr[i].at < fr[oldest].at)
            oldest = i;
    }
    i = free_i >= 0 ? free_i : oldest;
    snprintf(fr[i].cidr, sizeof(fr[i].cidr), "%s", cidr);
    for (k = 0; k < FR_HIST; k++)
        fr[i].last[k][0] = '\0';
    snprintf(fr[i].last[0], sizeof(fr[i].last[0]), "%s", addr);
    fr[i].n = 1;
    fr[i].at = now;
    return want <= 1;
}

/* r4.2: ТСПУ замораживает не адреса, а целые
 * сети хостингов (Hetzner/OVH/DO/Vultr/M247...). Если N РАЗНЫХ IP одного
 * префикса подтвердились как «нужен VPN» — заморозка сетевая: заносим префикс
 * в susanin_ok_net, новые IP сети уедут в VPN сразу, без проб и бюджета.
 * vpn_never приоритетнее (соседи «напрямую» не уезжают), как в cdn/media. */
static void frozen_net_aggregate(classifier_ctx *ctx, const ct_flow *f)
{
    const susanin_config *cfg = ctx->cfg;
    struct in_addr a, b;
    char ab[INET_ADDRSTRLEN];
    char cidr[64];
    uint32_t ah, mask;
    int pre, want;
    time_t now = time(NULL);
    if (!cfg->frozen_net_enabled)
        return;
    if (backend_set_test(cfg, "susanin_never", f->dst) == 0) {
        slogf(SL_DEBUG, "FROZEN-NET: не агрегирую %s — адрес в vpn_never", f->dst);
        return;
    }
    if (inet_pton(AF_INET, f->dst, &a) != 1)
        return;
    pre = cfg->frozen_net_prefix > 0 ? cfg->frozen_net_prefix : 24;
    if (pre < 8)
        pre = 8;
    if (pre > 32)
        pre = 32;
    ah = ntohl(a.s_addr);
    mask = pre == 0 ? 0 : (0xffffffffu << (32 - pre));
    b.s_addr = htonl(ah & mask);
    if (!inet_ntop(AF_INET, &b, ab, sizeof(ab)))
        return;
    snprintf(cidr, sizeof(cidr), "%s/%d", ab, pre);
    want = cfg->frozen_net_min_ips >= 1 ? cfg->frozen_net_min_ips : 3;
    if (!fr_confirm_n(want, cidr, f->dst)) {
        slogf(SL_DEBUG, "FROZEN-NET: %s копит подтверждения (нужно %d разных IP)",
              cidr, want);
        return;
    }
    if (state_has(&ctx->st->net, cidr, now)) {
        backend_net_add(cfg, cidr, cfg->frozen_net_ttl);
        state_touch(&ctx->st->net, cidr, now, cfg->frozen_net_ttl);
        return;
    }
    backend_net_add(cfg, cidr, cfg->frozen_net_ttl);
    state_touch(&ctx->st->net, cidr, now, cfg->frozen_net_ttl);
    slogf(SL_INFO, "FROZEN-NET: %s -> vpn (%d подтверждений, последний %s, ttl=%ds)",
          cidr, want, f->dst, cfg->frozen_net_ttl);
}

/* Быстрая агрегация на фазе TEST. Отдельная таблица подтверждений (не общая
 * с ag[]): окно и пороги отличаются от frozen/CDN/media, а смешение счётчиков
 * приводило бы к перекрёстному срабатыванию (чужой want достигается раньше). */
#define TN_CONF 64
#define TN_HIST 3        /* помним до 3 последних адресов префикса */
typedef struct { char cidr[64]; char last[TN_HIST][64]; int n; time_t at; } tnslot;
static tnslot tn[TN_CONF];

static int tn_confirm(int want, int win_s, const char *cidr, const char *addr)
{
    int i, k, free_i = -1, oldest = 0;
    time_t now = time(NULL);
    if (want < 1)
        want = 1;
    for (i = 0; i < TN_CONF; i++) {
        if (tn[i].cidr[0] && !strcmp(tn[i].cidr, cidr)) {
            if (now - tn[i].at > win_s) {   /* серия остыла — считаем заново */
                tn[i].n = 0;
                for (k = 0; k < TN_HIST; k++)
                    tn[i].last[k][0] = '\0';
            }
            for (k = 0; k < TN_HIST; k++)   /* повтор того же адреса не считаем */
                if (tn[i].last[k][0] && !strcmp(tn[i].last[k], addr)) {
                    tn[i].at = now;
                    return tn[i].n >= want;
                }
            for (k = TN_HIST - 1; k > 0; k--)     /* сдвигаем историю адресов */
                memcpy(tn[i].last[k], tn[i].last[k - 1], sizeof(tn[i].last[k]));
            snprintf(tn[i].last[0], sizeof(tn[i].last[0]), "%s", addr);
            tn[i].n++;
            tn[i].at = now;
            return tn[i].n >= want;
        }
        if (!tn[i].cidr[0] && free_i < 0)
            free_i = i;
        if (tn[i].at < tn[oldest].at)
            oldest = i;
    }
    i = free_i >= 0 ? free_i : oldest;   /* нет свободных — вытесняем старую */
    snprintf(tn[i].cidr, sizeof(tn[i].cidr), "%s", cidr);
    for (k = 0; k < TN_HIST; k++)
        tn[i].last[k][0] = '\0';
    snprintf(tn[i].last[0], sizeof(tn[i].last[0]), "%s", addr);
    tn[i].n = 1;
    tn[i].at = now;
    return want <= 1;
}

/* Фан-аут источника (плеер/IPTV-плейлист, сайт на целом /24 хостинга) бьёт
 * сразу по десяткам хостов одной сети; при поадресном обучении каждый ждёт
 * собственного CONFIRMED, и плейлист «прокашивается» медленно. Здесь:
 * test_net_min_ips РАЗНЫХ IP одного префикса оказались в test за
 * test_net_window секунд -> префикс пинится в susanin_ok_net на короткий
 * test_net_ttl, и следующие соединения сети идут в VPN с первого пакета.
 * Короткий TTL ограничивает радиус вреда ложного срабатывания; vpn_never и
 * ru-guard для адреса-триггера уже проверены на входе promote_test, а перед
 * самим пином адрес дополнительно проверяется в ipset susanin_never. */
static void test_net_aggregate(classifier_ctx *ctx, const ct_flow *f, time_t now)
{
    const susanin_config *cfg = ctx->cfg;
    struct in_addr b;
    char ab[INET_ADDRSTRLEN];
    char cidr[64];
    uint32_t mask;
    int pre, want, win, ttl;
    if (!cfg->test_net_enabled || !f->dst4)
        return;
    pre = cfg->test_net_prefix > 0 ? cfg->test_net_prefix : 24;
    if (pre < 8)
        pre = 8;
    if (pre > 32)
        pre = 32;
    mask = 0xffffffffu << (32 - pre);
    b.s_addr = htonl(f->dst4 & mask);
    if (!inet_ntop(AF_INET, &b, ab, sizeof(ab)))
        return;
    snprintf(cidr, sizeof(cidr), "%s/%d", ab, pre);
    /* Префикс уже запинен (frozen/CDN/media или более ранний test-net). */
    if (state_has(&ctx->st->net, cidr, now))
        return;
    want = cfg->test_net_min_ips >= 1 ? cfg->test_net_min_ips : 2;
    win = cfg->test_net_window > 0 ? cfg->test_net_window : CFG_DEF_TEST_NET_WINDOW;
    if (!tn_confirm(want, win, cidr, f->dst)) {
        slogf(SL_DEBUG, "TEST-NET: %s копит подтверждения (нужно %d разных IP за %d с)",
              cidr, want, win);
        return;
    }
    /* ipset-проверка (fork) — только в момент агрегации, не на каждый промоушен. */
    if (backend_set_test(cfg, "susanin_never", f->dst) == 0) {
        slogf(SL_DEBUG, "TEST-NET: не агрегирую %s — адрес в vpn_never", f->dst);
        return;
    }
    ttl = cfg->test_net_ttl > 0 ? cfg->test_net_ttl : CFG_DEF_TEST_NET_TTL;
    backend_net_add(cfg, cidr, ttl);
    state_touch(&ctx->st->net, cidr, now, ttl);
    slogf(SL_INFO, "TEST-NET: %s -> vpn (%d IP в test за %d с, последний %s, ttl=%ds)",
          cidr, want, win, f->dst, ttl);
}

/* C1/C4: при подтверждении адреса из CDN-диапазона закрепить ближайший префикс
 * CDN в susanin_ok_net (с TTL) — чтобы следующие edge-и шли в VPN сразу. */
static void cdn_aggregate(classifier_ctx *ctx, const ct_flow *f)
{
    const susanin_config *cfg = ctx->cfg;
    char cidr[64];
    if (!cfg->cdn_prefix_learn)
        return;
    if (!cdn_match(cfg, f->dst, cidr, sizeof(cidr)))
        return;
    /* Не тянем префикс, если сам адрес — из vpn_never (иначе соседи по /24,
     * которые тоже «прямые», уедут в VPN). vpn_never имеет приоритет. */
    if (backend_set_test(cfg, "susanin_never", f->dst) == 0) {
        slogf(SL_DEBUG, "CDN: не агрегирую %s — адрес в vpn_never", f->dst);
        return;
    }
    if (!ag_confirm(cfg, cidr, f->dst)) {
        slogf(SL_DEBUG, "CDN: %s копит подтверждения (нужно %d разных адресов)",
              cidr, cfg->aggregate_confirm);
        return;
    }
    /* Префикс уже изучен: продлеваем TTL и в ipset, и в state (state_touch
     * создаёт запись или продлевает существующую). */
    if (state_has(&ctx->st->net, cidr, time(NULL))) {
        backend_net_add(cfg, cidr, cfg->cdn_prefix_ttl);
        state_touch(&ctx->st->net, cidr, time(NULL), cfg->cdn_prefix_ttl);
        return;
    }
    backend_net_add(cfg, cidr, cfg->cdn_prefix_ttl);
    /* В state — чтобы префикс не терялся при re-provision/fail-open. */
    state_touch(&ctx->st->net, cidr, time(NULL), cfg->cdn_prefix_ttl);
    slogf(SL_INFO, "CDN: %s -> ok (reason=CONFIRMED %s), ttl=%ds",
          cidr, f->dst, cfg->cdn_prefix_ttl);
}

/* M1: media-класс (IPTV/видео). Детект по форме потока и агрегация префикса в
 * susanin_ok_net (VPN): достаточно один раз увидеть крупный асимметричный поток,
 * чтобы последующие шли в VPN с первого пакета (userspace, без FASTNAT). */
static unsigned media_p[32];
static int media_pn;
static char media_src[128];

static int media_port(const susanin_config *cfg, unsigned p)
{
    int i;
    if (!cfg->media_ports[0])
        return 0;
    if (strcmp(media_src, cfg->media_ports) != 0) {
        char buf[128], *save = NULL, *tok;
        snprintf(media_src, sizeof(media_src), "%s", cfg->media_ports);
        snprintf(buf, sizeof(buf), "%s", cfg->media_ports);
        media_pn = 0;
        for (tok = strtok_r(buf, ",", &save); tok && media_pn < 32;
             tok = strtok_r(NULL, ",", &save)) {
            while (*tok == ' ' || *tok == '\t') tok++;
            if (*tok)
                media_p[media_pn++] = (unsigned)strtoul(tok, NULL, 10);
        }
    }
    for (i = 0; i < media_pn; i++)
        if (media_p[i] == p)
            return 1;
    return 0;
}

/* M2: пороги media_min_rate/media_min_age раньше были объявлены и печатались,
 * но в коде НЕ проверялись: «медиа» считалась любая загрузка на портах
 * media_ports с ответом >= media_min_bytes, и два адреса утаскивали в VPN всю
 * /24 (HTML шёл, стили/картинки — нет).
 * Здесь короткая таблица кандидатов: агрегируем только если поток прожил
 * media_min_age секунд и держит скорость не ниже media_min_rate. */
#define MCAP 256
typedef struct {
    char key[192];
    time_t first, last;
    unsigned long rb;
} mslot;
static mslot mc[MCAP];
static int mc_n = 0;

static mslot *mc_find(const char *key)
{
    int i;
    for (i = 0; i < mc_n; i++)
        if (strcmp(mc[i].key, key) == 0)
            return &mc[i];
    return NULL;
}

static mslot *mc_store(const char *key, time_t now, unsigned long rb)
{
    mslot *s;
    if (mc_n >= MCAP) {
        int i, oldest = 0;
        for (i = 1; i < mc_n; i++)
            if (mc[i].last < mc[oldest].last)
                oldest = i;
        s = &mc[oldest];
    } else {
        s = &mc[mc_n++];
    }
    snprintf(s->key, sizeof(s->key), "%s", key);
    s->first = now;
    s->last = now;
    s->rb = rb;
    return s;
}

/* 1 = возраст и скорость подтверждены (можно агрегировать). Пороги выключены —
 * сразу 1 (поведение как до правки). */
static int media_quorum(const susanin_config *cfg, const ct_flow *f, time_t now)
{
    char key[192];
    mslot *s;
    long age, dt;
    unsigned long rate;
    if (cfg->media_min_age <= 0 && cfg->media_min_rate <= 0)
        return 1;
    flow_key(f, key, sizeof(key));
    s = mc_find(key);
    if (s && now - s->last > 300) {
        /* Запись «протухла» (поток не наблюдался >5 мин): возраст и скорость по
         * такому разрыву недостоверны — считаем кандидата заново. */
        s->first = now;
        s->last = now;
        s->rb = f->rb;
        return 0;
    }
    if (!s) {
        mc_store(key, now, f->rb);
        return 0;
    }
    age = (long)(now - s->first);
    dt = (long)(now - s->last);
    if (dt < 1)
        dt = 1;
    rate = udelta(f->rb, s->rb) / (unsigned long)dt;
    s->last = now;
    s->rb = f->rb;
    if (age < (long)cfg->media_min_age)
        return 0;
    if (cfg->media_min_rate > 0 && rate < (unsigned long)cfg->media_min_rate)
        return 0;
    return 1;
}

static void media_aggregate(classifier_ctx *ctx, const ct_flow *f)
{
    const susanin_config *cfg = ctx->cfg;
    struct in_addr a, b;
    char ab[INET_ADDRSTRLEN];
    char cidr[64];
    uint32_t ah, mask;
    int pre;
    if (!cfg->media_enabled)
        return;
    if (!media_port(cfg, f->dport))
        return;
    if (f->rb < (unsigned long)cfg->media_min_bytes)
        return;
    if (f->ob > 0 && f->rb < (unsigned long)cfg->media_ratio * f->ob)
        return;
    /* Пороги «настоящего медиа»: возраст и устойчивая скорость (см. выше). */
    if (!media_quorum(cfg, f, time(NULL))) {
        slogf(SL_DEBUG, "MEDIA: %s ждёт возраст/скорость (age>=%ds, rate>=%d B/s)",
              f->dst, cfg->media_min_age, cfg->media_min_rate);
        return;
    }
    /* vpn_never приоритетнее: иначе адрес из «напрямую» уедет в VPN вместе с
     * соседями по /24 (тот же guard, что в cdn_aggregate()). */
    if (backend_set_test(cfg, "susanin_never", f->dst) == 0) {
        slogf(SL_DEBUG, "MEDIA: не агрегирую %s — адрес в vpn_never", f->dst);
        return;
    }
    if (inet_pton(AF_INET, f->dst, &a) != 1)
        return;
    pre = cfg->media_prefix_max > 0 ? cfg->media_prefix_max : 24;
    if (pre < 8)
        pre = 8;
    if (pre > 32)
        pre = 32;
    ah = ntohl(a.s_addr);
    mask = pre == 0 ? 0 : (0xffffffffu << (32 - pre));
    b.s_addr = htonl(ah & mask);
    if (!inet_ntop(AF_INET, &b, ab, sizeof(ab)))
        return;
    snprintf(cidr, sizeof(cidr), "%s/%d", ab, pre);
    if (!ag_confirm(cfg, cidr, f->dst)) {
        slogf(SL_DEBUG, "MEDIA: %s копит подтверждения", cidr);
        return;
    }
    if (state_has(&ctx->st->net, cidr, time(NULL))) {
        backend_net_add(cfg, cidr, cfg->media_ttl);   /* уже изучен: продлить TTL */
        state_touch(&ctx->st->net, cidr, time(NULL), cfg->media_ttl);
        return;
    }
    backend_net_add(cfg, cidr, cfg->media_ttl);
    state_touch(&ctx->st->net, cidr, time(NULL), cfg->media_ttl);
    slogf(SL_INFO, "MEDIA: %s -> vpn из %s (rb=%lu, ob=%lu)", cidr, f->src,
          (unsigned long)f->rb, (unsigned long)f->ob);
}

/* Порт цели для port-aware режима: при port_aware=0 всегда 0 (обычные наборы
 * hash:ip), при 1 — dport потока (наборы hash:ip,port). */
static int flow_port(const susanin_config *cfg, const ct_flow *f)
{
    return cfg->port_aware ? (int)f->dport : 0;
}

/* Ключ состояния для потока: пара ip:порт в port-aware режиме, иначе адрес.
 * Наборы never/direct/net остаются по адресу — там ключ берётся как f->dst. */
static const char *pair_key(char *buf, size_t n, const susanin_config *cfg,
                            const ct_flow *f)
{
    state_key(buf, n, f->dst, flow_port(cfg, f));
    return buf;
}

/* Счётчик событий обучения за проход: промоушен в test, подтверждение (ok),
 * кулдаун, взятие под наблюдение (watch). Движок читает и обнуляет его через
 * clf_take_events() и держит обычный темп сканирования, пока события есть;
 * при долгом затишье период удваивается (экономия CPU в простое). */
static unsigned g_clf_events;

unsigned clf_take_events(void)
{
    unsigned n = g_clf_events;
    g_clf_events = 0;
    return n;
}

/* Пропуск обучения — это НЕ событие, а отсутствие решения, поэтому в
 * постоянный лог он не пишется вовсе. Прежняя версия давала 30 111 строк за
 * час наблюдения (98 % всего лога, ~85 строк/с непрерывной записи на ext4 на
 * USB-накопителе), и именно эта запись была заметным источником iowait на
 * слабом роутере.
 *
 * Причина, по которой строки считались необходимыми, отменена самой правкой
 * выше: «проба не выполнена: бюджет» и «недавно проверено: прямой жив» были
 * единственным способом увидеть, что адрес не уехал в VPN из-за голодания
 * прямой пробы. Теперь гибель соединений клиента сама по себе достаточное
 * основание завернуть адрес, и голодание бюджета больше не является причиной
 * простоя — то есть цена (постоянная запись на flash) осталась, а польза ушла.
 *
 * Что осталось для диагностики:
 *  - поштучная строка на SL_DEBUG — включается сознательно при разборе;
 *  - `susanin-agent why <ip>`: пересчитывает вердикт по наборам, state и
 *    спискам и объясняет, почему адрес идёт так, без единой строки в логе. */
static const char *const sk_names[] = {
    "недавно проверено: прямой жив",
    "проба не выполнена: бюджет",
    "vpn_never",
    "recently vpn_never",
    "ru-guard"
};
enum { SK_DOK, SK_BUDGET, SK_NEVER, SK_RECENT, SK_RU };
#define SK_N ((int)(sizeof(sk_names) / sizeof(sk_names[0])))

static void skip_note(const char *src, const char *ip, unsigned port,
                      time_t now, int why)
{
    (void)now;
    if (why < 0 || why >= SK_N)
        return;
    slogf(SL_DEBUG, "AUTO-SUSANIN: skip %s -> %s:%u (%s)",
          src, ip, port, sk_names[why]);
}

/* Учёт погибших соединений: сколько РАЗНЫХ СОЕДИНЕНИЙ (src:порт источника)
 * потеряли SYN на один и тот же dst:port внутри synfail_window.
 *
 * Почему соединения, а не «разные LAN-хосты»: ixbt и IPTV-плеер — это ОДИН
 * клиент, который ретраит одно и то же назначение. Требование «разные
 * источники» было бы недостижимо ровно в тех случаях, ради которых механизм
 * и вводится. При этом одно залипшее соединение с бесконечными ретрансмитами
 * — слабое основание, поэтому считаем число различных соединений.
 *
 * Счётчик нужен потому, что решение зависело от прямой пробы, а проба — это
 * connect() с самого роутера, тогда как умирает поток клиента. Проба к тому
 * же ограничена общим бюджетом (10/мин на весь роутер), и при её нехватке
 * прежняя версия записывала адрес в негативный кэш как «прямой жив» — то есть
 * отсутствие проверки оформлялось как проверка с положительным результатом.
 * За час наблюдения на стенде: 12 настоящих проб против 30111 отметок
 * «прямой жив». Лечение отключалось ровно под нагрузкой, когда оно нужно. */
#define SF_SLOTS 128
#define SF_FLOWS CFG_SYNFAIL_QUORUM_MAX
/* src — это ct_flow::src[64], плюс ":" и порт до 10 цифр: 75 с завершающим
 * нулём. Меньший буфер обрезал бы ключ молча, и одно и то же соединение
 * начало бы считаться разными. */
#define SF_FLOWLEN 80
typedef struct {
    char key[64];              /* dst или dst:port (как pair_key) */
    time_t first, last;
    char flow[SF_FLOWS][SF_FLOWLEN]; /* "src:sport" учтённых в окне соединений */
    unsigned nflow;
} sf_slot;
static sf_slot sf_tab[SF_SLOTS];

static sf_slot *sf_slot_get(const char *key)
{
    int i, free_i = -1, oldest = 0;
    for (i = 0; i < SF_SLOTS; i++) {
        if (!sf_tab[i].key[0]) {
            if (free_i < 0)
                free_i = i;
            continue;
        }
        if (!strcmp(sf_tab[i].key, key))
            return &sf_tab[i];
        if (sf_tab[i].last < sf_tab[oldest].last)
            oldest = i;
    }
    if (free_i >= 0)
        return &sf_tab[free_i];
    return &sf_tab[oldest];      /* таблица замкнутая: вытесняем самый старый */
}

/* 1 = quorum набран: можно заворачивать в VPN без прямой пробы.
 *
 * Окно — от первого учтённого события (s->first), и сброс тоже по нему.
 * Прежняя пара условий (сброс по s->last, вердикт по s->first) запирала
 * механизм: при непрерывных гибелях SYN last обновляется каждый проход,
 * сброс не наступает, а now-first растёт, поэтому после первого окна вердикт
 * становился 0 навсегда — то есть ПЕРВЫЙ перевод адреса работал, а повторный
 * (после возврата адреса в direct) уже нет. Замер на стенде: 11 срабатываний
 * в первом окне и 0 дальше.
 *
 * Окно кувыркающееся, а не скользящее: гибели на границе окон попадают в
 * разные, поэтому в худшем случае обнаружение занимает до 2*synfail_window.
 * Скользящее окно потребовало бы хранить момент каждого соединения; при
 * дефолтных 3/120 с лишная точность не окупается лишним кодом и памятью.
 *
 * Вердикт по nflow, а не по накопленному счётчику: nflow ограничен размером
 * кольца и не растёт, когда уже запомненное соединение видно снова. Порог
 * выше SF_FLOWS был бы недостижим как «разных соединений», поэтому он
 * клампится (о клампе говорится при загрузке конфига, а не молча). */
static int sf_note(const susanin_config *cfg, const char *key,
                   const char *flow, time_t now)
{
    sf_slot *s;
    int i, q, win = cfg->synfail_window > 0 ? cfg->synfail_window : CFG_DEF_SYNFAIL_WINDOW;

    if (cfg->synfail_quorum <= 0)
        return 0;                    /* механизм выключен — прежнее поведение */
    q = cfg->synfail_quorum > SF_FLOWS ? SF_FLOWS : cfg->synfail_quorum;

    s = sf_slot_get(key);
    if (!s->key[0] || strcmp(s->key, key) != 0 || now - s->first > win) {
        /* Новый ключ или окно истекло: счёт начинается заново. */
        snprintf(s->key, sizeof(s->key), "%.63s", key);
        s->first = now;
        s->nflow = 0;
    }
    s->last = now;
    for (i = 0; i < (int)s->nflow; i++)
        if (!strcmp(s->flow[i], flow))
            break;                   /* это соединение уже учтено */
    if (i >= (int)s->nflow) {
        if (s->nflow < SF_FLOWS) {
            snprintf(s->flow[s->nflow], sizeof(s->flow[0]), "%.*s",
                     (int)sizeof(s->flow[0]) - 1, flow);
            s->nflow++;
        } else {
            /* Кольцо заполнено: сдвигаем и запоминаем новое. nflow при этом
             * остаётся SF_FLOWS — то есть «не менее SF_FLOWS разных
             * соединений в окне» по-прежнему правда, и quorum (≤ SF_FLOWS)
             * уже заведомо набран. */
            memmove(s->flow[0], s->flow[1],
                    (SF_FLOWS - 1) * sizeof(s->flow[0]));
            snprintf(s->flow[SF_FLOWS - 1], sizeof(s->flow[0]), "%.*s",
                     (int)sizeof(s->flow[0]) - 1, flow);
        }
    }
    return (int)s->nflow >= q;
}

/* Подтверждение stall-сигналов: «рукопожатие прошло, ClientHello отправлен,
 * в ответ — ни байта». Прежде одного такого наблюдения хватало, чтобы увести
 * адрес в чужой выход, но медленный первый байт — нормальная форма антиботов
 * и тяжёлых страниц: такому сайту чужой выход вредит сильнее (403/капча), чем
 * ожидание по прямому пути. Первое наблюдение — только постановка пары под
 * наблюдение (st_watch, тот же ключ и тот же TTL, что у FREEZE/late-stall
 * веток); решение — когда признак пережил stall_confirm окон детектора.
 *
 * Счёт идёт по окнам, а не по пакетам и не по числу параллельных потоков:
 * тот же принцип, что у sf_note для SYN-кворума. Проход опознаётся по метке
 * времени наблюдения (одна секунда — одно окно), иначе разговорчивый клиент
 * с десятью сокетами до одного сайта набрал бы весь кворум за один проход. */
#define SC_SLOTS 128
typedef struct {
    char key[64];              /* dst или dst:port (как pair_key) */
    time_t first, last;
    int n;                     /* различных окон с признаком */
} sc_slot;
static sc_slot sc_tab[SC_SLOTS];
static int sc_live;            /* занятых слотов: пока ноль, проверка на здоровую
                                * передачу в clr_fast ничего не трогает */

static sc_slot *sc_slot_find(const char *key)
{
    int i;
    for (i = 0; i < SC_SLOTS; i++)
        if (sc_tab[i].key[0] && !strcmp(sc_tab[i].key, key))
            return &sc_tab[i];
    return NULL;
}

static sc_slot *sc_slot_get(const char *key)
{
    int i, free_i = -1, oldest = 0;
    for (i = 0; i < SC_SLOTS; i++) {
        if (!sc_tab[i].key[0]) {
            if (free_i < 0)
                free_i = i;
            continue;
        }
        if (!strcmp(sc_tab[i].key, key))
            return &sc_tab[i];
        if (sc_tab[i].last < sc_tab[oldest].last)
            oldest = i;
    }
    if (free_i >= 0) {
        sc_live++;
        return &sc_tab[free_i];
    }
    return &sc_tab[oldest];    /* таблица замкнутая: вытесняем самое старое
                                * наблюдение, счётчик занятых не меняется */
}

static void sc_slot_release(sc_slot *s)
{
    s->key[0] = '\0';
    s->n = 0;
    sc_live--;
}

/* Серия переживает не дольше watch_ttl без нового окна — те же часы, что у
 * самой watch-записи, чтобы счётчик и состояние не противоречили друг
 * другу. watch_ttl=0 в этом месте — действующий default, см. config.h. */
static int sc_window(const susanin_config *cfg)
{
    return cfg->watch_ttl > 0 ? cfg->watch_ttl : CFG_DEF_WATCH_TTL;
}

/* Число различных окон признака для пары (1 =series только начата). */
static int sc_note(const susanin_config *cfg, const char *key, time_t now)
{
    sc_slot *s = sc_slot_get(key);
    int win = sc_window(cfg);

    if (!s->key[0] || strcmp(s->key, key) != 0 || now - s->last > win) {
        /* Новый ключ или серия остыла: счёт начинается заново. */
        snprintf(s->key, sizeof(s->key), "%.63s", key);
        s->first = now;
        s->last = now;
        s->n = 1;
    } else if (now != s->last) {
        /* Новое окно. Та же метка времени — тот же проход: повторные
         * наблюдения пары в одном проходе счёт не накручивают. */
        s->last = now;
        s->n++;
    }
    return s->n;
}

/* Набран ли уже SYN-кворум для назначения — read-only взгляд на sf_tab.
 * Сами stall-наблюдения туда не пишутся: гибели SYN — улика другого сигнала
 * (соединения клиента реально умирают), оформлять тишину как их гибель
 * значит подделывать доказательство. */
static int sf_quorum_seen(const susanin_config *cfg, const char *key, time_t now)
{
    int i, q, win = cfg->synfail_window > 0
                       ? cfg->synfail_window : CFG_DEF_SYNFAIL_WINDOW;

    if (cfg->synfail_quorum <= 0)
        return 0;
    q = cfg->synfail_quorum > SF_FLOWS ? SF_FLOWS : cfg->synfail_quorum;
    for (i = 0; i < SF_SLOTS; i++) {
        if (!sf_tab[i].key[0] || strcmp(sf_tab[i].key, key) != 0)
            continue;
        if (now - sf_tab[i].first > win)
            return 0;               /* окно истекло: прежняя серия не в счёт */
        return (int)sf_tab[i].nflow >= q;
    }
    return 0;
}

/* Ворота промоушена stall-сигналов. Возврат 1 — решение отложено, пара
 * держится (или поставлена) под наблюдением; 0 — промоушен разрешён, и тогда
 * в lb уточнённая лог-причина: «...-CONFIRMED» — решение после всей серии
 * окон, «...+SYN-QUORUM» — кворум погибших соединений снял ожидание.
 * Пустая lb — прежний мгновенный режим (stall_confirm<=1 без свежей отметки
 * «прямой жив»): в логе он неотличим от прежнего поведения, что честно.
 *
 * Свежая отметка dok «прямой путь отвечает» — результат недавней пробы с
 * роутера: пока она жива, одно наблюдение тишины её не перебивает, нужно
 * минимум два окна даже в мгновенном режиме. Гибели SYN на то же назначение
 * — альтернатива: прямой путь сломан по факту, а отметка устарела, та же
 * сила доказательства, что в syn-ветке promote_test. */
static int stall_hold(classifier_ctx *ctx, const char *kf, const char *dst,
                      const char *reason, time_t now, char *lb, size_t lbn)
{
    const susanin_config *cfg = ctx->cfg;
    sc_slot *s;
    int need = cfg->stall_confirm >= 1 ? cfg->stall_confirm : 1;
    int n;

    if (dok_has(dst, now) && need < 2)
        need = 2;

    n = sc_note(cfg, kf, now);
    if (n >= need) {
        if (need > 1)
            snprintf(lb, lbn, "%s-CONFIRMED", reason);
        s = sc_slot_find(kf);
        if (s)
            sc_slot_release(s);   /* серия израсходована */
        return 0;
    }
    if (sf_quorum_seen(cfg, kf, now)) {
        snprintf(lb, lbn, "%s+SYN-QUORUM", reason);
        s = sc_slot_find(kf);
        if (s)
            sc_slot_release(s);
        return 0;
    }
    /* Ожидание следующего окна — не решение и не пропуск с вердиктом,
     * поэтому только DEBUG; событие считаем: движок держит быстрый темп
     * сканирования conntrack, а серия живёт ровно watch_ttl. Watch-запись
     * ставится только здесь: в мгновенном режиме (stall_confirm<=1) решения
     * ждать нечего, и оставленный «на будущее» watch ускорял бы чужие ветки
     * (late-stall) по тому же назначению. */
    state_touch(st_watch(ctx->st, 0), kf, now, sc_window(cfg));
    slogf(SL_DEBUG, "STALL-WATCH: %s — окно %d/%d, решение после всей серии",
          kf, n, need);
    g_clf_events++;
    return 1;
}

/* Здоровая передача снимает stall-наблюдение: ответ пошёл — тишина была
 * переходящей, и серия не должна потом «дозреть» из устаревших окон.
 * Watch-запись общая с FREEZE/late-stall, поэтому трогаем только пары,
 * за которыми действительно числится stall-наблюдение: чужие наблюдения
 * живут свои TTL. */
static void stall_release(classifier_ctx *ctx, const char *kf)
{
    sc_slot *s = sc_slot_find(kf);
    if (!s)
        return;
    sc_slot_release(s);
    state_remove(st_watch(ctx->st, 0), kf);
}

/* Снять серии, которые не обновлялись дольше окна. Без этого занятые слоты
 * копятся до SC_SLOTS (серия истекает, но ключ остаётся), sc_live никогда не
 * возвращается к нулю, и проверка «пока таблица пуста — не трогаем поток»
 * перестаёт экономить: pair_key и перебор всех слотов начинают выполняться на
 * каждом TCP-потоке каждого прохода. */
static void sc_purge(const susanin_config *cfg, time_t now)
{
    int i, win = sc_window(cfg);
    if (!sc_live)
        return;
    for (i = 0; i < SC_SLOTS; i++) {
        if (sc_tab[i].key[0] && now - sc_tab[i].last > (time_t)win)
            sc_slot_release(&sc_tab[i]);
    }
}

/* Память «чёрная дыра»: адрес, от которого не пришло НИ ОДНОГО пакета на два
 * SYN подряд. Мессенджеры и плееры перебирают адреса DC/CDN, и каждый раз
 * начинать с прямого пути — это секунды ожидания на каждую попытку (картинка
 * «висит», клиент повторяет). Помним адрес 30 минут и сразу держим его в VPN:
 * за это время прямой путь либо оживёт, либо адрес снова подтвердит, что он
 * чёрная дыра. Списков это не требует — решение по факту трафика. */
#define BH_SLOTS 128
#define BH_TTL   (30 * 60)
static struct {
    char ip[16];
    time_t until;
} g_bh[BH_SLOTS];

static int bh_has(const char *ip, time_t now)
{
    int i;

    if (!ip || !ip[0])
        return 0;
    for (i = 0; i < BH_SLOTS; i++)
        if (g_bh[i].ip[0] && g_bh[i].until > now && !strcmp(g_bh[i].ip, ip))
            return 1;
    return 0;
}

static void bh_set(const char *ip, time_t now)
{
    int i, free_slot = -1, oldest = 0;

    if (!ip || !ip[0])
        return;
    for (i = 0; i < BH_SLOTS; i++) {
        if (!g_bh[i].ip[0] || g_bh[i].until <= now) {
            free_slot = i;
            break;
        }
        if (g_bh[i].until < g_bh[oldest].until)
            oldest = i;
    }
    if (free_slot < 0)
        free_slot = oldest;
    /* Точность 15 символов — адрес IPv4. Без неё gcc с FORTIFY (x86_64)
     * доказывает возможное переполнение 16-байтного поля копией из char[64]
     * и валит сборку: -Werror=format-truncation. */
    snprintf(g_bh[free_slot].ip, sizeof(g_bh[free_slot].ip), "%.15s", ip);
    g_bh[free_slot].until = now + BH_TTL;
}

static void promote_test(classifier_ctx *ctx, const ct_flow *f, time_t now,
                         const char *stage, const char *reason)
{
    int udp = is_udp(f);
    const susanin_config *cfg = ctx->cfg;
    char kf[64];
    char lb[48];
    pair_key(kf, sizeof(kf), cfg, f);
    int syn = !strcmp(reason, "TCP-SYN");
    const char *logreason = reason;
    /* Адрес СЕЙЧАС в vpn_never — он должен идти напрямую: не учим (иначе
     * vn_refresh/ipset и наш state расходятся, и sweep_direct рвёт его потоки).
     * Учитываем и список vpn_never, и пины DNS-снифинга (st.never). */
    if (vn_has(f->dst) || state_has(&ctx->st->never, f->dst, now)) {
        skip_note(f->src, f->dst, f->dport, now, SK_NEVER);
        return;
    }
    /* Не учим в VPN адрес, недавно бывший в vpn_never: он должен идти напрямую,
     * иначе возможен «прыжок» direct <-> VPN (план п.8.3). Осознанно удалённые
     * из списка записи кулдаун НЕ получают (см. doms_reconcile). */
    if (vn_is_recently_never(f->dst, now)) {
        skip_note(f->src, f->dst, f->dport, now, SK_RECENT);
        return;
    }
    /* r5.2 RU-guard: российские домены в VPN автоматически НЕ заворачиваем.
     * Антифрод банков/маркетплейсов/почтовых сервисов видит чужой выход и
     * рвёт соединение ещё на TCP. ТСПУ внутреннее не блокирует — бенефита от туннеля
     * нет, один вред. Ручной vpn_always сильнее: его пины сюда не приходят.
     * Без dns_sniff домен неизвестен — не мешаем обучению. */
    if (cfg->ru_guard) {
        char rgd[DNS_DOMAIN_MAX];
        rgd[0] = '\0';
        /* Мягкая запись ?domain — исключение: RU-домену нужен VPN-фолбэк,
         * иначе в волну ТСПУ он остаётся без рабочего пути. */
        if (dns_sniff_domain_of(f->dst, rgd, sizeof(rgd)) && rgd[0] &&
            dns_sniff_is_ru_domain(cfg, rgd) &&
            !dns_sniff_is_soft_domain(cfg, rgd)) {
            skip_note(f->src, f->dst, f->dport, now, SK_RU);
            return;
        }
    }
    /* Прямая проба — только для «SYN ушёл без ответа»: там свежий connect
     * информативен. Для DPI-RST/TCP-CLOSE/«тишины» проба бесполезна и вредна:
     * рукопожатие проходит (блокировка по SNI/данным — уже после connect), и мы
     * получили бы ложное «прямо ок», не завернув именно тот трафик, что нужно.
     * Негативный кэш тоже относится только к этому случаю: он не должен
     * запрещать обучение по сигналам SNI (DPI-RST/CLOSE). */
    if (f->l4proto == 6 && f->dport > 0 && syn) {
        char fl[SF_FLOWLEN];
        int evid;
        snprintf(fl, sizeof(fl), "%s:%u", f->src, f->sport);
        evid = sf_note(cfg, kf, fl, now);
        /* Клиент уже переотправил SYN (op >= 2), а ответа нет ни одного (rp == 0):
         * прямой путь для этого адреса — чёрная дыра. Проба с роутера тут ничего
         * не добавляет, зато клиент ждёт её до DIRECT_PROBE_MS и только потом
         * попадает в туннель. Мессенджеры и плееры от этого «подвисают» на
         * старте: соединение висит секунды, клиент успевает повторить попытку.
         * Доказательство клиента сильнее — заворачиваем сразу. */
        /* Ни одного пакета в ответ на два SYN: адрес — чёрная дыра. Запоминаем
         * его на 30 минут (см. g_bh) — дальнейшие промоушены этого адреса
         * пойдут сразу в ok, без фазы пробы и без ожидания прямого пути. */
        if (!evid && f->op >= 2 && f->rp == 0) {
            evid = 1;
            bh_set(f->dst, now);
        }
        if (evid) {
            /* Гибель соединений клиента — более сильное доказательство, чем
             * один connect() с роутера: блокируют трафик клиента, а не наш
             * пробный сокет. Пробу и её бюджет пропускаем целиком. */
            logreason = "TCP-SYN-QUORUM";
        } else {
            if (dok_has(f->dst, now)) {
                skip_note(f->src, f->dst, f->dport, now, SK_DOK);
                return;
            }
            if (!direct_probe_budget_ok(now)) {
                /* Бюджет исчерпан: не заворачиваем — но и НЕ записываем адрес
                 * в негативный кэш. Прежняя версия ставила отметку «прямой
                 * жив» на 30 с без всякой проверки, и следующий проход брал
                 * решение уже из неё: при фан-ауте ТВ и телефонов адрес не
                 * пробовался никогда (за час наблюдения — 12 реальных проб
                 * против 30111 отметок). Защита от перегрузки отключала
                 * лечение ровно под нагрузкой, когда оно нужно. */
                skip_note(f->src, f->dst, f->dport, now, SK_BUDGET);
                return;
            }
            if (!direct_probe_sec_ok(now))
                return;   /* лимит на секунду: решим в следующий проход, не заворачиваем */
            {
                /* «Прямой отвечает» — только если рукопожатие доводится до
                 * ответа сервера: при блокировке по имени SYN проходит, а TLS
                 * рвётся, и голый connect() врал в пользу прямого пути.
                 * Если имя для 443 неизвестно, TLS-пробу не поставить, а
                 * голый TCP — не доказательство: такой адрес оставался на
                 * прямом пути навсегда (страница висит). Считаем путь не
                 * подтверждённым и учим адрес; для прочих портов голый TCP
                 * остаётся допустимой проверкой. */
                char rsni[DNS_DOMAIN_MAX];
                int alive;
                rsni[0] = '\0';
                if (f->dport == 443)
                    (void)dns_sniff_domain_of(f->dst, rsni, sizeof(rsni));
                if (rsni[0])
                    alive = health_probe_tls_direct(f->dst, f->dport, rsni,
                                                    DIRECT_PROBE_MS);
                else if (f->dport == 443)
                    alive = 0;      /* имя неизвестно — не подтверждаем прямой */
                else
                    alive = health_probe_tcp_direct(f->dst, f->dport,
                                                    DIRECT_PROBE_MS);
                if (alive) {
                    dok_add(f->dst, now, DOK_TTL_OK);
                    slogf(SL_INFO, "AUTO-SUSANIN: %s skip %s -> %s:%u (прямой путь отвечает)",
                          stage, f->src, f->dst, f->dport);
                    return;
                }
            }
        }
    }
    /* Подтверждение stall-сигналов: «рукопожатие прошло, ответа нет» — см.
     * stall_hold. Шлюз стоит после never/recently-never/ru_guard (под
     * наблюдение не берём то, что в VPN не поедает никогда) и после
     * syn-ветки: проба и негативный кэш в ней относятся только к «SYN ушёл
     * без ответа», здесь же другое доказательство и другой порядок. Сигналы,
     * опирающиеся на явный сброс (DPI-RST) или не дошедший handshake (QUIC,
     * TCP-SYN/CLOSE), остаются мгновенными: подтверждать в них нечего. */
    if (!strcmp(reason, "DPI-STALL") || !strcmp(reason, "TCP-CLOSE-EMPTY")) {
        lb[0] = '\0';
        if (stall_hold(ctx, kf, f->dst, reason, now, lb, sizeof(lb)))
            return;
        if (lb[0])
            logreason = lb;
    }
    /* D1: снимаем «мягкое прямо» (DIRECT_PREF), иначе RETURN в цепочке не даст
     * адресу уйти в VPN, когда прямой путь снова деградировал. */
    backend_set_del(cfg, "susanin_direct", f->dst);
    state_remove(&ctx->st->direct, f->dst);
    if (!promo_ok(cfg, now))
        return;
    /* Адрес уже в фазе test: он УЖЕ ходит через туннель, а промоушен ниже
     * заканчивается backend_ct_delete() — то есть рвёт соединение клиента.
     * При test_ttl в минуты клиент (мессенджер, плеер) не успевает доработать:
     * каждая новая попытка снова «промоутится» и сбрасывается, соединение
     * живёт секунды. Мёртвый DC при этом так и не подтверждается. Поэтому
     * повторно не промоутим и поток не трогаем — решение уже принято, ждём
     * подтверждения или истечения test_ttl. */
    if (state_has(st_test(ctx->st, udp), kf, now)) {
        skip_note(f->src, f->dst, f->dport, now, SK_RECENT);
        return;
    }
    /* Адрес, недавно показавший себя чёрной дырой, сразу получает
     * подтверждённый пин: фаза пробы для него — только лишние секунды
     * ожидания у клиента (он успевает повторить попытку и сдаться). */
    if (bh_has(f->dst, now)) {
        state_add(st_ok(ctx->st, udp), kf, now, BH_TTL, 0);
        backend_ipset_add_port(cfg, udp, 1, f->dst, flow_port(cfg, f), BH_TTL);
    } else {
        state_add(st_test(ctx->st, udp), kf, now, cfg->test_ttl, 0);
        backend_ipset_add_port(cfg, udp, 0, f->dst, flow_port(cfg, f),
                               cfg->test_ttl);
    }
    state_remove(st_watch(ctx->st, udp), kf);
    g_clf_events++;
    /* r5.3: домен в событии обучения — «почему этот IP уехал» читается из
     * лога без why-разбора (sniffer знает, кому адрес принадлежал). */
    {
        char dm[DNS_DOMAIN_MAX];
        dm[0] = '\0';
        dns_sniff_domain_of(f->dst, dm, sizeof(dm));
        if (dm[0])
            slogf(SL_INFO, "AUTO-SUSANIN: %s %s %s -> %s:%u (%s)",
                  stage, logreason, f->src, f->dst, f->dport, dm);
        else
            slogf(SL_INFO, "AUTO-SUSANIN: %s %s %s -> %s:%u",
                  stage, logreason, f->src, f->dst, f->dport);
    }
    /* Пока адрес копит подтверждения, фан-аут источника бьёт по соседним IP:
     * несколько разных адресов одной сети в test — короткий пин префикса,
     * и следующие соединения сети не ждут собственного CONFIRMED. */
    test_net_aggregate(ctx, f, now);
    backend_ct_delete(f);
}

static int candidate_ok(const classifier_ctx *ctx, const ct_flow *f, time_t now)
{
    int udp = is_udp(f);
    char kf[64];
    pair_key(kf, sizeof(kf), ctx->cfg, f);
    return !state_has(st_ok(ctx->st, udp), kf, now) &&
           !state_has(st_test(ctx->st, udp), kf, now) &&
           !state_has(st_cool(ctx->st, udp), kf, now);
}

void clr_fast(classifier_ctx *ctx, const ct_flow *flows, int n, time_t now)
{
    const susanin_config *cfg = ctx->cfg;
    int i;
    sc_purge(cfg, now);      /* истёкшие серии освобождают слоты (см. sc_purge) */
    for (i = 0; i < n; i++) {
        const ct_flow *f = &flows[i];
        if (f->l4proto != 6 && f->l4proto != 17) continue;
        if (f->ctmark != 0 || ours(f, cfg)) continue;
        if (!from_lan4(cfg, f->src4)) continue;
        if (is_private4(f->dst4)) continue;
        if (port_excluded(cfg, f->dport) || port_excluded(cfg, f->sport)) continue;
        if (!candidate_ok(ctx, f, now)) continue;

        if (f->l4proto == 6) {
            if (strcmp(f->tcp_state, "SYN_SENT") == 0 && f->op >= (unsigned long)cfg->fast_syn_min_op && f->rp == 0)
                promote_test(ctx, f, now, "FAST", "TCP-SYN");
            else if (strcmp(f->tcp_state, "CLOSE") == 0 && f->op >= lmin_op(cfg) &&
                     f->ob >= lmin_bytes(cfg) && f->rp == 0 && f->rb < 128)
                promote_test(ctx, f, now, "FAST", "TCP-CLOSE");
            else if (strcmp(f->tcp_state, "CLOSE") == 0 && f->rp >= 5 &&
                     f->rb >= 2048 && f->rb <= 98304 &&
                     f->ob >= 16384 && f->ob >= 2 * f->rb)
                /* r4.1: ТСПУ-заморозка — соединение живое,
                 * первые ~16-33 КБ (25 пакетов) прошли, дальше поток молча
                 * встал в обе стороны. Клиент захлебнулся ретрансмитами:
                 * sent >= 2x от полученного. Обычный TCP-CLOSE (rb<128) тут
                 * слеп: ответ-то был, просто оборвался на пороге. */
                promote_test(ctx, f, now, "FAST", "TCP-FREEZE");
            else if (f->dport == 443 && f->ob >= lmin_bytes(cfg) && f->rb < 128 &&
                     f->rp <= 1 && strcmp(f->tcp_state, "CLOSE") == 0)
                /* DPI/ТСПУ по SNI: TCP-рукопожатие прошло и отправлен ClientHello
                 * (ob растёт), но ответа нет (rb<128) и соединение сброшено.
                 * Обычные FAST-SYN/FAST-CLOSE это не ловят: SYN-ACK уже был
                 * (rp=1), поэтому срабатывает только этот сигнал. */
                promote_test(ctx, f, now, "FAST", "DPI-RST");
            else if (f->dport == 443 && f->ob >= lmin_bytes(cfg) && f->rb < 128 &&
                     f->rp <= 1 && strcmp(f->tcp_state, "ESTABLISHED") == 0)
                /* Post-handshake «тишина» по SNI: рукопожатие прошло (rp>=1),
                 * ClientHello отправлен (ob растёт), данных нет (rb<128), но
                 * соединение ещё ESTABLISHED (ТСПУ держит тишину). Ловим на FAST,
                 * не дожидаясь SOFT. Решение — не по одному наблюдению:
                 * stall-сигналы подтверждаются серией окон (stall_hold). */
                promote_test(ctx, f, now, "FAST", "DPI-STALL");
            else if (strcmp(f->tcp_state, "CLOSE") == 0 && f->rp >= 1 &&
                     f->rb < 128 && f->ob >= lmin_bytes(cfg) &&
                     f->op >= lmin_op(cfg))
                /* r6: плеер закрывает соединение по
                 * таймауту (~5 с): handshake прошёл, запрос отправлен, ответа
                 * НЕТ. TCP-CLOSE требует rp==0, DPI-RST — только 443; висячие
                 * HTTP-источники на замороженных сетях (порт 80!) не ловились
                 * вообще. Плюс direct-проба (после 0.4.4) помечает такие хосты
                 * «прямой жив» по успешному connect — CLOSE-EMPTY её не
                 * слушает и учит адрес дальше. И здесь решение — после серии
                 * окон подтверждения (stall_hold). */
                promote_test(ctx, f, now, "FAST", "TCP-CLOSE-EMPTY");
        } else if (f->l4proto == 17) {
            if (f->dport == 443 && f->op >= (cfg->learn_strict ? 8UL : 6UL) && f->rp == 0)
                promote_test(ctx, f, now, "FAST", "QUIC");
        }
        /* Снятие stall-наблюдения по здоровой передаче: объём ответа — та же
         * планка, что у judge (confirm_min_bytes). Пока таблица наблюдений
         * пуста, проверка ничего не трогает: pair_key на каждом потоке
         * горячего пути был бы платой за механизм без события. */
        if (f->l4proto == 6 && sc_live && f->rb >= cmin_bytes(cfg)) {
            char ws[64];
            pair_key(ws, sizeof(ws), cfg, f);
            stall_release(ctx, ws);
        }
    }
}

void clr_soft(classifier_ctx *ctx, const ct_flow *flows, int n, time_t now)
{
    const susanin_config *cfg = ctx->cfg;
    int i;
    rc_begin();
    for (i = 0; i < n; i++) {
        const ct_flow *f = &flows[i];
        if (f->l4proto != 6 && f->l4proto != 17) continue;
        if (f->ctmark != 0 || ours(f, cfg)) continue;
        if (!from_lan4(cfg, f->src4)) continue;
        if (is_private4(f->dst4)) continue;
        /* Тот же фильтр, что в clr_fast, и на том же месте. Без него
         * learn_exclude_ports (DoT 853, IPsec 500/4500, скан-шум) действовал
         * только на «быстрые» признаки: поток, дошедший до ESTABLISHED и
         * зависший, всё равно уезжал в test/VPN. Проверка стоит ДО
         * media_aggregate — иначе агрегация /24 успевала пинить префикс по
         * потоку на заведомо исключаемом порту. */
        if (port_excluded(cfg, f->dport) || port_excluded(cfg, f->sport)) continue;

        /* M1: media (IPTV/видео) — детект по форме потока, агрегация в VPN. */
        if ((f->l4proto == 6 && strcmp(f->tcp_state, "ESTABLISHED") == 0) ||
            f->l4proto == 17)
            media_aggregate(ctx, f);

        if (f->l4proto == 6 && strcmp(f->tcp_state, "ESTABLISHED") == 0) {
            if (f->op >= lmin_op(cfg) && f->ob >= lmin_bytes(cfg) &&
                f->rp <= 1 && f->rb < 128) {
                if (candidate_ok(ctx, f, now))
                    promote_test(ctx, f, now, "SOFT", "TCP-STALL");
                continue;
            }
            /* Late-stall для HTTPS: ответы есть, но объём мизерный — троттлинг. */
            if (f->dport == 443 && f->op >= lmin_op(cfg) &&
                f->ob >= lmin_bytes(cfg) && f->rp > 0 && f->rb < 256) {
                if (candidate_ok(ctx, f, now))
                    promote_test(ctx, f, now, "SOFT", "TCP-STALL-443");
                continue;
            }
            if (f->op >= lmin_op(cfg) && f->rp > 0) {
                unsigned long dop, drp, dob, drb;
                if (rate_delta_full(f, now, &dop, &drp, &dob, &drb)) {
                    if (dop > 0 && drp == 0) {
                        /* orig active, reply silent: watch -> late-stall.
                         * Ключ тот же, что у state/pair (ip:порт в port-aware),
                         * иначе снятие watch по паре не находит запись. */
                        char wk0[64];
                        pair_key(wk0, sizeof(wk0), cfg, f);
                        if (!state_has(st_watch(ctx->st, 0), wk0, now)) {
                            if (candidate_ok(ctx, f, now)) {
                                state_add(st_watch(ctx->st, 0), wk0, now, cfg->watch_ttl, 0);
                                g_clf_events++;
                            }
                        } else {
                            time_t at = state_at(st_watch(ctx->st, 0), wk0, now);
                            if (at && (int)(at - now) <= cfg->watch_retry_below) {
                                if (candidate_ok(ctx, f, now)) {
                                    state_remove(st_watch(ctx->st, 0), wk0);
                                    promote_test(ctx, f, now, "SOFT", "TCP-LATE-STALL");
                                }
                            }
                        }
                    } else if (dop > 0 && drp > 0 && drb < 256 &&
                               dob >= lmin_bytes(cfg)) {
                        /* C1: starvation — поток жив, но ответ идёт «по капле»
                         * (ТСПУ шейпит, а не рвёт). Для CDN — немедленный
                         * promote. Для прочих сетей (r4.1, заморозка хостингов) — строгая форма (>=16 КБ отправлено за
                         * окно, <128 байт получено) и подтверждение через watch,
                         * как late-stall: второе окно подряд -> VPN. */
                        char cidr[64];
                        int is_cdn = cdn_match(cfg, f->dst, cidr, sizeof(cidr));
                        if (is_cdn && candidate_ok(ctx, f, now)) {
                            promote_test(ctx, f, now, "SOFT", "CDN-STARVATION");
                        } else if (!is_cdn && drb < 128 && dob >= 16384UL) {
                            char wk2[64];
                            pair_key(wk2, sizeof(wk2), cfg, f);
                            if (!state_has(st_watch(ctx->st, 0), wk2, now)) {
                                if (candidate_ok(ctx, f, now)) {
                                    state_add(st_watch(ctx->st, 0), wk2, now, cfg->watch_ttl, 0);
                                    g_clf_events++;
                                }
                            } else {
                                time_t at = state_at(st_watch(ctx->st, 0), wk2, now);
                                if (at && (int)(at - now) <= cfg->watch_retry_below) {
                                    if (candidate_ok(ctx, f, now)) {
                                        state_remove(st_watch(ctx->st, 0), wk2);
                                        promote_test(ctx, f, now, "SOFT", "TCP-STARVE");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if (f->l4proto == 17) {
            if (!f->has_reply) {
                /* Порог UDP-обучения настраивается (udp_min_op, по умолчанию 3).
                 * Прежние 12 были недостижимы на практике: голосовой хендшейк
                 * (Discord RTC) — это 3 echo-пакета с нового локального порта,
                 * после чего клиент сдаётся и заводит следующий сокет. В итоге
                 * адрес голосового сервера не попадал в susanin_test_udp, поток
                 * шёл напрямую и «маршрут не строился». */
                unsigned long umin = (cfg->udp_min_op > 0)
                                         ? (unsigned long)cfg->udp_min_op
                                         : (unsigned long)CFG_LEGACY_UDP_MIN_OP;
                if (f->dport != 443 && f->dport != 53 && f->dport != 67 &&
                    f->dport != 68 && f->dport != 123 &&
                    !port_excluded(cfg, f->dport) &&
                    f->op >= umin && f->rp == 0) {
                    if (candidate_ok(ctx, f, now))
                        promote_test(ctx, f, now, "SOFT", "UDP");
                }
            } else if (f->dport == 443 && f->op >= 8) {
                int oa, rs;
                if (rate_delta(f, now, &oa, &rs) && oa && rs) {
                    char wk1[64];
                    pair_key(wk1, sizeof(wk1), cfg, f);
                    if (!state_has(st_watch(ctx->st, 1), wk1, now)) {
                        if (candidate_ok(ctx, f, now)) {
                            state_add(st_watch(ctx->st, 1), wk1, now, cfg->watch_ttl, 0);
                            g_clf_events++;
                        }
                    } else {
                        time_t at = state_at(st_watch(ctx->st, 1), wk1, now);
                        if (at && (int)(at - now) <= cfg->watch_retry_below) {
                            if (candidate_ok(ctx, f, now)) {
                                state_remove(st_watch(ctx->st, 1), wk1);
                                promote_test(ctx, f, now, "SOFT", "QUIC-LATE-STALL");
                            }
                        }
                    }
                }
            }
        }
    }
    rc_end();
}

void clr_judge(classifier_ctx *ctx, const ct_flow *flows, int n, time_t now)
{
    const susanin_config *cfg = ctx->cfg;
    int i;
    for (i = 0; i < n; i++) {
        const ct_flow *f = &flows[i];
        int udp;
        int good, failed, healthy = 0;
        char kf[64];
        pair_key(kf, sizeof(kf), cfg, f);
        if (f->l4proto != 6 && f->l4proto != 17) continue;
        if (!from_lan4(cfg, f->src4)) continue;
        udp = is_udp(f);

        if (!ours(f, cfg)) continue;

        if ((f->ctmark & cfg->mark_mask) == cfg->mark_test) {
            int tp = (strcmp(cfg->egress_type, "tproxy") == 0);
            if (!state_has(st_test(ctx->st, udp), kf, now)) continue;
            good = failed = 0;
            if (f->l4proto == 6) {
                /* В tproxy локальный Xray отвечает SYN-ACK/ACK даже когда апстрим
                 * мёртв, поэтому «есть ответы» ничего не доказывает: подтверждаем
                 * только по реальным данным (rb). */
                if (tp) {
                    if (f->rb >= cmin_bytes(cfg)) good = 1;
                } else if (f->rp >= 2 || f->rb >= cmin_bytes(cfg)) {
                    good = 1;
                }
                if (tp) {
                    /* tproxy: Xray отвечает сам, поэтому «нет ответов» (rp == 0)
                     * недостижимо — неудачу определяем по отсутствию реальных
                     * данных при состоявшемся соединении, но не раньше, чем запись
                     * прожила TEST_FAIL_MIN_AGE (см. выше). Возраст ищем по тому же
                     * ключу, что и запись (kf): в port-aware режиме это пара
                     * «ip:порт», и поиск по голому адресу не находил запись —
                     * детект провала test молча не срабатывал. */
                    if (test_age(st_test(ctx->st, udp), cfg, kf, now) >= TEST_FAIL_MIN_AGE &&
                        strcmp(f->tcp_state, "ESTABLISHED") == 0 &&
                        f->op >= lmin_op(cfg) && f->ob >= lmin_bytes(cfg) &&
                        f->rb < 128)
                        failed = 1;
                } else if ((strcmp(f->tcp_state, "SYN_SENT") == 0 && f->op >= 3 &&
                            f->rp == 0) ||
                           (strcmp(f->tcp_state, "ESTABLISHED") == 0 &&
                            test_age(st_test(ctx->st, udp), cfg, kf, now) >= TEST_FAIL_MIN_AGE &&
                            f->op >= lmin_op(cfg) && f->ob >= lmin_bytes(cfg) &&
                            f->rp <= 1 && f->rb < 128)) {
                    /* SYN_SENT без единого ответа — сигнал немедленный (окна данных
                     * ещё нет); ESTABLISHED без реальных данных — только после
                     * TEST_FAIL_MIN_AGE, иначе первое окно TCP даёт ложный cooldown. */
                    failed = 1;
                }
            } else {
                if (f->rp >= 1) good = 1;
                if ((f->dport == 443 && f->op >= lmin_op(cfg) && f->rp == 0) ||
                    (f->dport != 443 && f->op >= lmin_op(cfg) * 2 && f->rp == 0)) failed = 1;
            }
            if (good) {
                state_add(st_ok(ctx->st, udp), kf, now, cfg->ok_ttl, 0);
                state_remove(st_test(ctx->st, udp), kf);
                state_remove(st_watch(ctx->st, udp), kf);
                state_remove(st_cool(ctx->st, udp), kf);
                g_clf_events++;
                backend_ipset_add_port(cfg, udp, 1, f->dst, flow_port(cfg, f), cfg->ok_ttl);
                backend_ipset_del_port(cfg, udp, 0, f->dst, flow_port(cfg, f));
                {
                    char dm2[DNS_DOMAIN_MAX];
                    dm2[0] = '\0';
                    dns_sniff_domain_of(f->dst, dm2, sizeof(dm2));
                    if (dm2[0])
                        slogf(SL_INFO, "AUTO-SUSANIN: CONFIRMED %s -> %s:%u (%s)",
                              f->src, f->dst, f->dport, dm2);
                    else
                        slogf(SL_INFO, "AUTO-SUSANIN: CONFIRMED %s -> %s:%u",
                              f->src, f->dst, f->dport);
                }
                /* P5: адрес выучен автообучением — ставим в очередь проверки,
                 * что через туннель он реально работает (см. vq_tick в engine.c).
                 * Порт и протокол подтверждающего потока нужны самому аудиту:
                 * проба идёт на тот же порт, где адрес показал жизнь (у
                 * IPTV/медиа-сервисов это 8000/1935/554, где 443 может и не
                 * быть). UDP движок очереди отбрасывает сам: TCP-проба про
                 * UDP-поток ничего не знает. */
                {
                    int cyc = vpin_note(f->dst, (unsigned short)f->dport,
                                        f->l4proto == 17, now);
                    if (cyc == VPIN_STICKY_AT)
                        slogf(SL_WARN, "VPIN: %s — возврат на прямой дребезжит, "
                              "пин закрепляю в VPN", f->dst);
                }
                cdn_aggregate(ctx, f);
                frozen_net_aggregate(ctx, f);
                profile_auto_learn(ctx->cfg, f->dst);
            } else if (failed) {
                state_remove(st_test(ctx->st, udp), kf);
                state_remove(st_watch(ctx->st, udp), kf);
                state_add(st_cool(ctx->st, udp), kf, now, cfg->cooldown_ttl, 0);
                g_clf_events++;
                backend_ipset_del_port(cfg, udp, 0, f->dst, flow_port(cfg, f));
                slogf(SL_INFO, "AUTO-SUSANIN: COOLDOWN %s:%u", f->dst, f->dport);
                backend_ct_delete(f);
            }
        } else if ((f->ctmark & cfg->mark_mask) == cfg->mark_ok) {
            int tp = (strcmp(cfg->egress_type, "tproxy") == 0);
            if (!state_has(st_ok(ctx->st, udp), kf, now)) continue;
            healthy = failed = 0;
            if (f->l4proto == 6) {
                /* tproxy: ответы приходят от локального Xray — «здоровым» считаем
                 * только адрес, от которого есть реальные данные. */
                if (tp) {
                    if (f->rb >= 128) healthy = 1;
                } else if (f->rp >= 2 || f->rb >= 128) {
                    healthy = 1;
                }
                /* rp==0 (а не rp<=1): любой ответ означает живой адрес — так
                 * долгоживущие соединения мессенджеров (Telegram/WhatsApp) не
                 * вылетают из ok из-за одного «тихого» среза. */
                if ((strcmp(f->tcp_state, "SYN_SENT") == 0 && f->op >= 4 && f->rp == 0) ||
                    (strcmp(f->tcp_state, "ESTABLISHED") == 0 && f->op >= 15 &&
                     f->ob >= 5000 && f->rp == 0 && f->rb < 128)) failed = 1;
            } else {
                if (f->rp >= 1) healthy = 1;
                if (f->dport == 443 && f->op >= 16 && f->rp == 0) failed = 1;
            }
            if (failed && !healthy) {
                /* Ручной пин vpn_always сильнее автообучения: такой адрес не
                 * эвиктим из ok и не уводим в soft-direct. Иначе политика
                 * «всегда через VPN» отменялась на весь direct_pref_ttl. */
                if (va_has_pin(f->dst) || dns_sniff_ip_pinned_always(f->dst))
                    continue;
                if (cfg->ok_evict_misses > 1) {
                    struct ofslot *os = of_touch(f->dst, udp);
                    if (os->miss < cfg->ok_evict_misses)
                        continue;   /* ещё наблюдаем — из ok не снимаем */
                    os->seen = 0;
                }
                state_remove(st_ok(ctx->st, udp), kf);
                state_remove(st_test(ctx->st, udp), kf);
                state_remove(st_watch(ctx->st, udp), kf);
                state_add(st_cool(ctx->st, udp), kf, now, cfg->cooldown_ok_ttl, 0);
                g_clf_events++;
                backend_ipset_del_port(cfg, udp, 1, f->dst, flow_port(cfg, f));
                /* D1: адрес в VPN (ok) деградирует — пробуем «прямо» (мягкое
                 * «прямо» с TTL). Если и прямой путь плох, обучение вернёт VPN.
                 *
                 * Кроме media_ports: на видеопорту цена ошибки — не «чуть
                 * медленнее», а чёрный экран на весь direct_pref_ttl, и ровно
                 * так и происходило: адрес уже был в ok, а soft-direct выкидывал
                 * его на прямой путь, где SYN режется. Снимается это только
                 * веткой промоушена, до которой при блокированном прямом пути
                 * дело может и не дойти. */
                if (cfg->auto_direct && cfg->direct_pref_ttl > 0 &&
                    !media_port(cfg, f->dport)) {
                    backend_set_add(cfg, "susanin_direct", f->dst, cfg->direct_pref_ttl);
                    state_add(&ctx->st->direct, f->dst, now, cfg->direct_pref_ttl, 0);
                    slogf(SL_INFO, "D1: %s -> soft-direct (%ds)", f->dst,
                          cfg->direct_pref_ttl);
                }
                slogf(SL_DEBUG, "AUTO-SUSANIN: OK-CHURN %s:%u", f->dst, f->dport);
                oc_cnt++;
                snprintf(oc_name, sizeof(oc_name), "%s:%u", f->dst, f->dport);
                if (!oc_last) {
                    oc_last = now;
                } else if (now - oc_last >= 300) {
                    slogf(SL_INFO, "AUTO-SUSANIN: OK-CHURN: %d за ~5 мин (последний %s)",
                          oc_cnt, oc_name);
                    oc_cnt = 0;
                    oc_last = now;
                }
                backend_ct_delete(f);
            } else if (healthy && !failed) {
                of_forget(f->dst, udp);
                time_t at = state_at(st_ok(ctx->st, udp), kf, now);
                if (at && (int)(at - now) <= cfg->ok_refresh_below) {
                    state_add(st_ok(ctx->st, udp), kf, now, cfg->ok_ttl, 1);
                    backend_ipset_add_port(cfg, udp, 1, f->dst, flow_port(cfg, f), cfg->ok_ttl);
                }
            }
        }
    }
}
