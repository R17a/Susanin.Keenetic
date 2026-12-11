#ifndef SUSANIN_BACKEND_H
#define SUSANIN_BACKEND_H

#include "config.h"
#include "conntrack.h"
#include <stddef.h>
#include <time.h>

int backend_provision(const susanin_config *c);
int backend_dns_lan_down(const susanin_config *c);
int backend_dns_lan_up(const susanin_config *c);
int backend_teardown(const susanin_config *c);
int backend_p5_up(const susanin_config *c);
int backend_p5_down(const susanin_config *c);
int backend_ready(const susanin_config *c);

/* Та же проверка, но *unknown = 1, если хотя бы одну проверку выполнить не
 * удалось (занят xtables-lock). Нужен движку: «готово» и «не проверено»
 * раньше давали одно и то же значение 1, и при залёгшем локе пропажу правил
 * нельзя было увидеть вообще — окно fail-open становилось неограниченным. */
int backend_ready_ex(const susanin_config *c, int *unknown);

/* То же, но ещё и имя правила, которое не прошло проверку (why). Нужно, чтобы
 * dp-reprov говорил, что именно пропало, и чтобы движок решал, рвать ли
 * conntrack: пропажа REDIRECT/TPROXY/ip rule оставляет уже помеченные потоки
 * идущими напрямую. */
int backend_ready_why(const susanin_config *c, int *unknown,
                      char *why, size_t whysz);

/* 1, если причина «не готово» относится к классу redirect (REDIRECT/TPROXY/
 * ip rule) — именно тогда помеченный поток уходит мимо туннеля. */
int backend_why_is_redirect(const char *why);

/* iptables не смог взять общий xtables-lock (код 4, «Another app is currently
 * holding the xtables lock»). Это НЕ признак пропавшего правила — проверку надо
 * повторить; вынесено наружу ради host-теста. */
#define BACKEND_XT_LOCK_RC 4
int backend_xt_locked(int rc, const char *out);

/* Отметка о ре-провижене датаплейна (NDM снёс наши правила — агент их вернул).
 * Пишет /opt/susanin/var/dp-reprov ("epoch reason"); читается в status/diagnose. */
void backend_mark_reprov(const char *reason);
int backend_read_reprov(long *when, char *reason, size_t reasonsz);

/* Точка «отдать время» на время ожидания внешнего процесса. Пока цикл ждёт
 * `iptables`/`ipset`/`conntrack` (до 2 с) или провижн (до 60 с), подсистемы,
 * живущие в этом же цикле, обязаны обслуживаться — иначе DNS-форвардер клиентов
 * молчит и клиенты получают SERVFAIL. Колбэк ставит сам форвардер при старте
 * (dns_lan), поэтому backend не зависит от dns_lan при линковке тестов. */
void backend_set_yield_cb(void (*cb)(void));

/* Аудит потоков «помечено в VPN, а REDIRECT не забрал»: путь снимка (в soft —
 * tmpfs) и запись счётчиков для `status`. */
#define FLOWAUDIT_FILE      "/opt/susanin/var/flowaudit.state"
#define FLOWAUDIT_SOFT_FILE "/tmp/susanin-flowaudit.state"
const char *backend_flowaudit_path(const susanin_config *c);
void backend_write_flowaudit(const susanin_config *c, unsigned long marked,
                             unsigned long direct, unsigned long swept);

/* Слушает ли кто-нибудь TCP-порт на локальном адресе (для tproxy — Xray).
 * 1 = слушает (или проверить нельзя), 0 = нет. */
int backend_local_listen(int port);

/* Environment check for the data plane (tools + egress interface). Returns 0
 * or -1 with a reason in err. */
int backend_preflight(const susanin_config *c, char *err, size_t errsz);

/* Failover: switch the VPN table default route to another egress interface. */
int backend_set_egress(const susanin_config *c, const char *iface);
/* Drop conntrack entries carrying the VPN mark (after an egress switch). */
int backend_ct_flush_vpn(const susanin_config *c);
/* Drop conntrack entries to a single IP (after vpn_never pin changes). */
int backend_ct_flush_ip(const char *ip);
int backend_ipset_add(const susanin_config *c, int proto_udp, int phase_ok,
                      const char *ip, int ttl);
int backend_ipset_del(const susanin_config *c, int proto_udp, int phase_ok,
                      const char *ip);

/* Port-aware варианты (этап 3): при c->port_aware=1 и port>0 значение для ipset
 * формируется как "ip,port" (наборы hash:ip,port); иначе — обычный "ip".
 * Старые функции выше — обёртки с port=0 (поведение не меняется). */
int backend_ipset_add_port(const susanin_config *c, int proto_udp, int phase_ok,
                           const char *ip, int port, int ttl);
int backend_ipset_del_port(const susanin_config *c, int proto_udp, int phase_ok,
                           const char *ip, int port);
/* Значение элемента набора для ipset ("ip" или "ip,port"). Чистая функция —
 * вынесена наружу, чтобы её можно было покрыть host-тестом. */
void backend_ipset_value(const susanin_config *c, const char *ip, int port,
                         int proto_udp, char *out, size_t n);

/* Пины ПО АДРЕСУ (vpn_always, dns_sniff, снятие по vpn_never): в обычном режиме
 * это оба ok-набора (tcp/udp), в port-aware — адресный susanin_ok_net, который
 * матчится по dst (адрес целиком, без порта). Так пины продолжают работать,
 * когда ok/test стали парами hash:ip,port. */
int backend_ok_pin_add(const susanin_config *c, const char *ip, int ttl);

/* Свободная память, КБ (MemAvailable из /proc/meminfo; -1 — прочитать не
 * удалось). Нужна предохранителю: тяжёлые операции при нехватке памяти
 * уходят в I/O-шторм и разваливают датаплейн. */
long backend_mem_avail_kb(void);

/* 1 — памяти меньше порога BT_MEM_LOW_KB: тяжёлые операции (пачка ipset,
 * провижн) откладываются до освобождения. */
int backend_mem_low(void);
int backend_ok_pin_del(const susanin_config *c, const char *ip);

/* Наш ли это Xray по командной строке (argv, элементы разделены пробелами):
 * должны присутствовать И "xray", И "run", И путь к нашему конфигу.
 * Строгая проверка нужна, чтобы `vi xray-tproxy.json` или `grep -q <путь>` не
 * считались процессом Xray. Вынесено из engine.c ради host-теста. */
int backend_is_our_xray_cmdline(const char *cmdline);
int backend_ipset_flush(const susanin_config *c);

/* Forced CIDR ranges (vpn_always): hash:net susanin_ok_net, timeout ttl. */
int backend_net_add(const susanin_config *c, const char *cidr, int ttl);
int backend_net_del(const susanin_config *c, const char *cidr);

/* Батч ipset-операций: между begin/end все add/del копятся и применяются одним
 * `ipset restore -exist` (один fork на пачку). Возврат end(): 0 = применено
 * (или нечего применять), иначе код ошибки ipset. */
void backend_batch_begin(void);
/* 1 = батч включён (по умолчанию), 0 = каждая запись отдельным fork (как 0.4.3). */
void backend_batch_enable(int on);
int backend_batch_end(void);

/* Generic named ipset entry ops (e.g. susanin_never). */
int backend_set_add(const susanin_config *c, const char *set, const char *val,
                    int ttl);
int backend_set_del(const susanin_config *c, const char *set, const char *val);
/* 0 = значение присутствует в наборе, !=0 — нет/ошибка. */
int backend_set_test(const susanin_config *c, const char *set, const char *val);
int backend_ct_delete(const ct_flow *f);

#endif
