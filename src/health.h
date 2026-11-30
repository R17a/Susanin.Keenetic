#ifndef SUSANIN_HEALTH_H
#define SUSANIN_HEALTH_H

#include "config.h"

#include <stddef.h>

/* Returns 0 on success. *ok = number of probes that got a reply, *total = sent.
 * src — source address for the probes (tunnel address of the current egress);
 * if NULL/empty, cfg->egress_address is used. */
int health_probe(const susanin_config *c, const char *src, int *ok, int *total);

/* То же, но проба жёстко привязана к интерфейсу (SO_BINDTODEVICE). Нужно для
 * независимой проверки КАЖДОГО egress (master/slave failback): маршрут таблицы
 * 100 указывает на активный egress, поэтому без привязки к устройству проба
 * всегда уходила бы через активный. dev=NULL — обычное поведение. */
int health_probe_dev(const susanin_config *c, const char *dev, const char *src,
                     int *ok, int *total);

/* Прямая TCP-проба dst:port мимо наших правил (по main, без метки):
 * 1 = соединение установилось. */
int health_probe_tcp_direct(const char *dst, unsigned port, int timeout_ms);

/* Собрать минимальный TLS ClientHello с SNI в b; вернуть длину записи
 * (0 — не поместилось). Вынесено отдельно ради теста: проверяем, что
 * структура валидна (заголовки, длины, SNI на месте). */
int health_tls_hello(unsigned char *b, size_t cap, const char *sni);

/* Прямая проба с TLS: соединение + ClientHello с SNI, ответ сервера
 * (TLS-запись). 1 = путь не только принимает SYN, но и доводит рукопожатие
 * до ответа — в отличие от голого connect(), который при блокировке по
 * имени проходит, а данные рвутся. */
int health_probe_tls_direct(const char *dst, unsigned port, const char *sni,
                            int timeout_ms);

/* Страховочная TCP-проба ЧЕРЕЗ egress (dev, src, метка test): нужна, когда ICMP
 * не отвечает, а туннель рабочий (залипшее NAT-состояние на промежуточном
 * сервере каскада по ICMP-ID — отчёт тестера 0.4.0-dev8). 1 = соединение
 * установилось хотя бы с одним адресом из health_probe. */
int health_probe_tcp_egress(const susanin_config *c, const char *dev,
                            const char *src, int port);

/* Проба апстрима Xray через локальный SOCKS5 (режим tproxy): 1 = ok. */
int health_probe_via_socks(const susanin_config *c, const char *dst, int port,
                           int timeout_ms);

#endif
