#ifndef SUSANIN_CONFIG_H
#define SUSANIN_CONFIG_H

/* size_t в сигнатуре config_validate: заголовок обязан быть самодостаточным,
 * иначе включение config.h без заранее подключённого stdio ломает сборку
 * файла, который ничего дурного не делал. */
#include <stddef.h>

#define CFG_MAX_LAN 8
#define CFG_PATH_MAX 256
#define CFG_MAX_EGRESS 4
#define CFG_MAX_PROFILES 4
/* Сколько ключей с отклонённым значением помещается в запись о загрузке.
 * Больше — только счётчик: смысл не в полном списке, а в том, чтобы факт не
 * потерялся. */
#define CFG_MAX_BAD_VALUES 16
/* Верх synfail_quorum: столько различных погибших соединений на одно
 * назначение модуль обучения различает. Порог выше этого значения был бы
 * недостижим как «разных соединений» (вытесненное из кольца соединение при
 * возврате засчиталось бы заново), поэтому он клампится — и об этом говорится
 * при загрузке конфига, а не молча. */
#define CFG_SYNFAIL_QUORUM_MAX 8

/* Значение 0 в этом конфиге означает ТРИ разные вещи, и какое именно —
 * решается не «правилом для нуля», а каждым ключом отдельно:
 *   - выключено (udp_relay, web_enable, dns_sniff, ok_ttl, promo_per_min…);
 *   - «никогда» (soft_state_interval = не сохранять состояние);
 *   - «взять действующий default» (перечислено ниже).
 * Третье раньше было записано литералом в каждом месте потребления, и именно
 * поэтому проверка конфига могла понять 0 превратно. Теперь величина
 * названа здесь, и и код, и проверка ссылаются на одно имя. */
#define CFG_DEF_SYNFAIL_WINDOW      120  /* synfail_window=0 */
#define CFG_DEF_TEST_NET_WINDOW      60  /* test_net_window=0 */
#define CFG_DEF_TEST_NET_TTL        600  /* test_net_ttl=0 */
#define CFG_DEF_DNS_SNIFF_TTL       300  /* dns_sniff_ttl=0 */
#define CFG_DEF_VPN_LIST_INTERVAL   300  /* vpn_always_interval/vpn_never_interval=0 */
#define CFG_DEF_DP_CHECK_INTERVAL    15  /* dp_check_interval=0 */
/* watch_ttl=0 окно серии подтверждения stall-сигналов; иные потребители
 * watch_ttl (late-stall/starvation) трактуют ноль как раньше — запись с
 * нулевым TTL под наблюдением не держится. */
#define CFG_DEF_WATCH_TTL             8  /* watch_ttl=0 в stall-подтверждении */
#define CFG_DEF_HEALTH_TCP_PORT     443  /* health_tcp_port=0 */
#define CFG_DEF_SOCKS_PORT         1080  /* socks_port=0 */
#define CFG_DEF_WEB_PORT           8087  /* web_port=0 */
/* udp_min_op=0 возвращает ПРЕЖНЕЕ жёсткое значение порога UDP (не «выключено»).
 * Названо здесь, потому что место потребления и описание ключа должны
 * ссылаться на одну величину, а не на литерал в теле классификатора. */
#define CFG_LEGACY_UDP_MIN_OP         12
/* P5: 0 в этих ключах означает «взять действующее значение по умолчанию»
 * (обещание выполняется кодом, а не только комментарием): правило
 * `ip rule fwmark 0x0/0x0` матчит ВЕСЬ трафик, а таблица 0 — это «не задано»,
 * поэтому ноль здесь не осмысленная настройка, а опечатка. */
#define CFG_DEF_PROXY_TABLE         110
#define CFG_DEF_PROXY_MARK   0x01000000UL

typedef struct {
    char egress_interface[CFG_PATH_MAX];
    char egress_address[64];
    /* Parsed egress lists (comma-separated config, aligned by index).
     * egress_list[i] — interface, egress_addr[i] — its tunnel address. */
    char egress_list[CFG_MAX_EGRESS][64];
    char egress_addr[CFG_MAX_EGRESS][64];
    int n_egress;
    int egress_failback;           /* 1 = вернуться на приоритетный (Master) egress */
    int egress_failback_debounce;  /* сек стабильного UP до возврата (антидребезг) */
    char lan_interfaces[CFG_PATH_MAX];
    char lan_subnets[CFG_PATH_MAX];
    int routing_table;
    unsigned long mark_test;
    unsigned long mark_ok;
    unsigned long mark_mask;
    int ip_rule_priority_start;
    int fast_interval;
    int soft_interval;
    int judge_interval;
    int health_interval;
    int fast_syn_min_op;
    /* Сколько неотвеченных UDP-пакетов в потоке нужно, чтобы завернуть адрес
     * в VPN. 12 (прежнее жёсткое значение) недостижимо для голосовых
     * хендшейков: Discord шлёт 3 echo с нового порта и сдаётся. */
    int udp_min_op;
    /* Учёт погибших соединений: сколько РАЗНЫХ СОЕДИНЕНИЙ (источник:порт
     * источника) должны потерять SYN на одно и то же назначение внутри
     * synfail_window, чтобы завернуть адрес в VPN без прямой пробы.
     * 0 = механизм выключен (прежнее поведение: решение только по результату
     * connect() с роутера).
     * Нужно потому, что проба ограничена общим бюджетом на весь роутер, и при
     * фан-ауте ТВ/телефонов она не успевается — адрес при этом помечался
     * «прямой жив» без самой проверки. */
    int synfail_quorum;
    int synfail_window;
    int ok_ttl;
    int ok_refresh_below;
    int ok_evict_misses;    /* сколько подряд «сбоев» до снятия из ok (гистерезис) */
    int promo_per_min;      /* лимит новых «проб» (перевод в VPN) в минуту; 0=без лимита */
    int ok_max_entries;     /* bounded GC: per-proto ok-cache limit (0=off) */
    int test_ttl;
    int cooldown_ttl;
    /* 1 = применять ipset-операции пачкой (`ipset restore`), 0 = поштучно. */
    int ipset_batch;
    int cooldown_ok_ttl;
    int watch_ttl;
    int watch_retry_below;
    /* Сколько РАЗНЫХ окон наблюдения stall-сигнал (DPI-STALL/TCP-CLOSE-EMPTY)
     * должен продержаться на одной паре, прежде чем адрес уйдёт в VPN.
     * 1 = прежнее поведение (промот по первому наблюдению); 0 трактуется
     * как 1. Счёт идёт по проходам детектора (разные окна), а не по пакетам
     * одного потока, как SYN-кворум в sf_note. */
    int stall_confirm;
    int health_miss_debounce;
    /* Health-проба туннеля: icmp (по умолчанию) | tcp. TCP нужен для egress,
     * которые не переносят ICMP (VLESS/XRay-туннель через TUN). */
    char health_mode[8];
    int health_tcp_port;    /* порт TCP-пробы (по умолчанию 443) */
    char health_probe[CFG_PATH_MAX];
    char vpn_always_file[CFG_PATH_MAX];
    char vpn_always_dns[CFG_PATH_MAX];
    int vpn_always_interval;
    char vpn_never_file[CFG_PATH_MAX];
    int vpn_never_interval;
    /* Блокировка рекламы/трекеров: имена и адреса, на которые форвардер
     * отвечает NXDOMAIN (см. dns_lan.c). Пусто = выключено. */
    char dns_block_file[CFG_PATH_MAX];
    /* Кому блокировать (CSV адресов LAN). Пусто = всем клиентам. */
    char dns_block_clients[CFG_PATH_MAX];
    /* Сколько миллисекунд за один проход разрешено тратить на DNS-обновление
     * vpn_always/vpn_never. Раньше проход мог занимать до 4 с и всё это время
     * главный цикл не классифицировал потоки (метки не ставились). 0 = 4000. */
    int vpn_refresh_budget_ms;
    char log_level[16];
    char lang[8];            /* ru|en|zh: язык сообщений журнала (см. lang.c) */
    int dns_lan;             /* 1 = отдавать клиентам DNS через туннель */
    char dns_lan_upstream[128]; /* upstream-ы через запятую (IPv4) */
    int dns_lan_fallback;    /* 1 = если туннель не ответил, спросить напрямую */
    int dns_lan_smart;       /* 1 = сначала локальный резолвер, туннель только для подмены */
    /* 1 = форвардер работает в своём потоке со своим опросом сокетов, а не по
     * тику главного цикла. Нужно потому, что обмен DNS-over-TCP через SOCKS
     * состоит из нескольких шагов, и при редком тике (до 1 с) он не успевает
     * уложиться в бюджет запроса. 0 = прежнее поведение (тик движка). */
    int dns_lan_thread;
    /* 1 = если прямой ответ был подменён (127.x/0.0.0.0), а туннель вернул
     * настоящий адрес — запинить этот адрес в susanin_ok_*, чтобы трафик домена
     * шёл через VPN без ручной записи в vpn_always. 0 = не пинить. */
    int dns_lan_pin;
    char xray_loglevel[16]; /* уровень логов Xray (читает xray-egress.sh, не сам агент) */
    char xray_gogc[16];      /* GOGC Xray (память; читает init/xray-egress.sh) */
    char xray_gomemlimit[16];/* GOMEMLIMIT Xray (память) */
    int xray_watchdog;       /* 1 = агент сам поднимает упавший Xray (tproxy) */
    /* Порог свободной памяти (КБ) для запуска Xray агентом: при меньшем значении
     * запуск пропускается — иначе на роутере без swap OOM-killer убивает Xray
     * через секунды после старта. 0 = не проверять (по умолчанию: активный
     * порог на 122 МБ устройствах блокировал подъём — регресс 0.4.6). */
    int xray_min_mem_kb;
    /* Обрезка лога Xray (/opt/susanin/var/xray.log) перед запуском, КБ.
     * 0 = не обрезать. Лог в tmpfs на таком роутере — прямая потеря памяти. */
    int xray_log_max_kb;
    char disk_mode[8];      /* normal | soft: soft = минимум записей на диск */
    int soft_state_interval; /* soft: как часто сохранять состояние (сек; 0=никогда) */
    char learn_exclude_ports[CFG_PATH_MAX]; /* порты, которые не учим (скан-шум) */
    /* Интерфейсы, которые НИКОГДА не берём как egress/LAN (серверные туннели:
     * qWDTT wdtt0/wdttraw0, TUN/TAP и т.п.). Список через запятую. */
    char discover_exclude[CFG_PATH_MAX];
    /* Серверные туннели (qWDTT wdtt0/wdttraw0 и т.п.), которые, наоборот, нужно
     * обрабатывать как LAN: их клиенты должны идти через Susanin (интерфейс +
     * его IPv4-сеть добавляются к lan_interfaces/lan_subnets при discover). */
    char lan_server_interfaces[CFG_PATH_MAX];
    /* Период сверки датаплейна (reconcile), сек. Меньше — быстрее заметим снос
     * правил NDM; для tproxy это и есть «частая проверка правил». 0 = 15 c. */
    int dp_check_interval;
    /* L1–L6: пороги автообучения (защита от ложных заворотов). */
    int learn_min_op;        /* минимум пакетов к адресу до обучения (FAST/SOFT) */
    int learn_min_bytes;     /* минимум байт «от нас» до обучения */
    int confirm_min_bytes;   /* минимум ответных байт для judge->good */
    int learn_strict;        /* 1 = ещё строже (умножает пороги) */
    /* CDN-универсал (C1/C2): диапазоны CDN и агрегация по префиксу. */
    char cdn_ranges_file[CFG_PATH_MAX];
    char cdn_ranges_url[CFG_PATH_MAX];
    int cdn_ranges_interval; /* период авто-обновления, сек (0 = не обновлять) */
    int cdn_prefix_learn;    /* 1 = при CONFIRMED агрегировать префикс CDN в ok_net */
    int cdn_prefix_ttl;      /* TTL агрегированного префикса, сек */
    int cdn_prefix_max;      /* максимальная длина префикса для агрегации (напр. 24) */
    int aggregate_confirm;   /* сколько РАЗНЫХ адресов подтвердить до агрегации (>=1) */
    /* r4: ТСПУ замораживает целые сети хостингов.
     * Наследование вердикта на префикс: N разных CONFIRMED IP сети -> вся
     * сеть в ok_net без дальнейших проб. */
    int frozen_net_enabled;  /* 1 = включено */
    int frozen_net_min_ips;  /* сколько разных IP сети подтвердить (default 3) */
    int frozen_net_prefix;   /* длина префикса наследования (default 24) */
    int frozen_net_ttl;      /* TTL наследованного префикса, сек (default 1 сутки) */
    /* Быстрая агрегация на фазе TEST: фан-аут источника (плеер/IPTV-плейлист,
     * сайт на целом /24 хостинга) бьёт сразу по десяткам хостов — ждать
     * CONFIRMED на каждый адрес долго. N РАЗНЫХ IP одного префикса в test за
     * окно секунд -> префикс коротко пинится в susanin_ok_net, и новые адреса
     * сети уходят в VPN с первого пакета. Короткий TTL ограничивает радиус
     * вреда ложного срабатывания; vpn_never приоритетнее (RETURN раньше ok_net
     * в цепочке). */
    int test_net_enabled;    /* 1 = включено */
    int test_net_min_ips;    /* сколько разных IP префикса нужно в test (default 2) */
    int test_net_prefix;     /* длина префикса, бит 8..32 (default 24) */
    int test_net_window;     /* окно накопления серии, сек (default 60) */
    int test_net_ttl;        /* TTL пина префикса, сек (default 600) */
    /* r5: RU-guard — российские домены не заворачивать в VPN
     * автоматически: антифрод банков/OZON рвёт соединения с иностранного
     * выхода. Ручной vpn_always сильнее. */
    int ru_guard;            /* 1 = включено (нужен dns_sniff=1 или sni_sniff=1) */
    int ru_guard_direct;     /* 1 = RU-домены активно пинятся в susanin_never */
    char ru_guard_tlds[128]; /* список суффиксов через запятую */
    /* r7.1: POSIX-строка пояса для логов (Иркутск: "IST-8").
     * Пусто = системный пояс (на Entware обычно UTC). */
    char tz[64];
    /* C3: политика IPv6 — 1 = блокировать IPv6 из LAN, чтобы весь трафик шёл
     * по IPv4 (иначе IPv6-трафик идёт мимо Susanin и может душиться). */
    int ipv6_block;
    /* MSS/PMTU для туннеля/CDN: строка mss_clamp ("0"=выкл, число байт или
     * "pmtu" = --clamp-mss-to-pmtu). mss_clamp_lan=1 — применять ко всему
     * LAN-forward, иначе только к нашим помеченным (VPN) потокам. */
    char mss_clamp[16];
    int mss_clamp_lan;
    /* QUIC (UDP 443): 1 = запретить из LAN, чтобы приложения шли по TCP.
     * UDP-релей для QUIC ненадёжен (крупные датаграммы/MTU), а TCP через
     * туннель работает стабильно; заодно уходит «зависание» на ожидании QUIC. */
    int quic_block;
    /* Встроенная веб-панель (мини-HTTP в самом агенте, режим `web`).
     * По умолчанию выключена. Слушает ТОЛЬКО LAN-адрес (не 0.0.0.0). */
    int web_enable;
    char web_listen[64];    /* LAN-адрес, напр. 192.168.1.1 */
    int web_port;
    char web_token[64];     /* токен; пусто = вход без пароля (только LAN) */
    /* Тип egress: interface (nwg/wdtt/tun) | tproxy (XRay/REALITY) | ay
     * (закрытый транспорт Susanin.Keenetic.AY). */
    char egress_type[16];
    /* Для egress_type=tproxy: порт локального Xray (dokodemo-door, tproxy). */
    int tproxy_port;
    /* AY: закрытый транспорт. Клиент поднимает свой tun (ay_iface) и держит
     * сессию с сервером (ay_server:ay_port) на ключе ay_key. При
     * egress_type=ay весь VPN-трафик уходит в этот tun; адрес клиента в
     * туннеле (ay_tun_ip) — источник SNAT, по нему сервер находит сессию. */
    char ay_server[128];    /* адрес или имя сервера                    */
    char ay_key[128];       /* PSK: 64 hex или парольная фраза          */
    int ay_port;            /* UDP-порт сервера (по умолчанию 5004)     */
    char ay_iface[16];      /* имя tun-интерфейса клиента (ay0)         */
    char ay_tun_ip[32];     /* адрес клиента в туннеле: 10.23.0.2/24    */
    int ay_mtu;             /* MTU туннеля (1200, не больше 1212)       */
    int ay_keepalive;       /* период keepalive PING, сек (5)           */
    unsigned long ay_mark;  /* fwmark своего UDP-сокета (обход VPN)     */
    /* UDP-релей в демоне (egress через XRay): TPROXY-приём UDP + SOCKS5 UDP
     * ASSOCIATE к локальному Xray-socks. По умолчанию выключен. */
    int udp_relay;
    int udp_relay_port;
    char socks_addr[64];
    int socks_port;
    /* DNS-снифинг (P3/N1): зеркальный захват DNS-ответов LAN (AF_PACKET) для
     * связи домен->IP. По умолчанию выключен; штатный DNS не перехватываем. */
    int dns_sniff;
    int sni_sniff;          /* 1 = домен из TLS ClientHello (не зависит от DNS/DoH);
                             * источник — самоутверждение клиента: пины ограничены
                             * TTL, чужие решения SNI не снимает. По умолчанию 0. */
    int dns_sniff_ttl;      /* TTL записи домен->IP, сек */
    char dns_sniff_iface[64];/* интерфейс захвата; пусто = все lan_interfaces */
    /* T3: заворачивать DNS клиентов серверных VPN (oc+/wdtt+) на резолвер
     * роутера. Нужно, когда клиент шлёт DNS на 8.8.8.8, а сервер не форсирует
     * «весь DNS в туннель» (Android получает NXDOMAIN). 0 = не вмешиваться. */
    int dns_hijack;
    char dns_hijack_target[64]; /* адрес:порт или адрес; пусто = LAN-адрес роутера:53 */
    /* T4: для адресов из vpn_always, попадающих в cdn_ranges_file, пинить
     * канонический CDN-префикс (а не только сам адрес): клиент может получить
     * другой edge того же CDN. 0 = только адрес. */
    int vpn_always_cdn_prefix;
    int pin_reassert;       /* P1: периодически передобавлять пины списков */
    /* N2: kernel-offload — подтверждённые CDN/ok-адреса уводить маршрутом через
     * VPN-интерфейс (быстрее tproxy); требует заданного kernel_egress. */
    int kernel_offload;
    char kernel_egress[64];
    int kernel_offload_max; /* макс. длина префикса для offload-маршрута */
    /* P5: сторонние сервисы на самом роутере (MTProxy/Teleproxy и т.п.).
     * Их исходящий трафик метится по uid владельца процесса и уходит в
     * proxy_egress (обычно nwg*), не пересекаясь с LAN-маршрутизацией.
     * proxy_uid пусто = выключено; proxy_egress пусто = тоже выключено. */
    char proxy_uid[32];
    char proxy_egress[64];
    int proxy_table;            /* таблица для proxy_uid (0 = CFG_DEF_PROXY_TABLE) */
    unsigned long proxy_mark;   /* метка для proxy_uid (0 = CFG_DEF_PROXY_MARK) */
    /* N3: race-пробинг egress — параллельно замерить кандидатов
     * (кандидаты — все интерфейсы из egress_interface). */
    int egress_race;
    /* D1: мягкое «прямо» (DIRECT_PREF). Если адрес ушёл в VPN и там деградирует,
     * временно принудительно направляем его прямо (набор susanin_direct, TTL),
     * а если и прямой путь деградирует — вернём в обучение/VPN. */
    int auto_direct;
    int direct_pref_ttl;    /* TTL «мягкого прямо», сек */
    int vpin_check;         /* аудит пинов автообучения: жив ли путь через туннель */
    int vpin_interval;      /* через сколько секунд проверять выученный пин */
    /* M1: класс media (IPTV/видео). Детект по форме потока (крупный устойчивый
     * ответ), агрегация префикса в susanin_ok_net -> последующие потоки идут в
     * VPN с первого пакета (userspace, без FASTNAT-залипаний). По умолчанию 0. */
    int media_enabled;
    char media_ports[128];  /* порты через запятую, напр. 80,443,554,1935,8080 */
    int media_min_bytes;    /* минимум принятых байт */
    int media_ratio;        /* rb >= ratio*ob */
    int media_min_rate;     /* минимум байт/с (устойчиво) */
    int media_min_age;      /* минимальный возраст потока, сек */
    int media_ttl;          /* TTL media-префикса, сек */
    int media_prefix_max;   /* макс. длина префикса агрегации (напр. 24) */
    /* Профили маршрутизации (P1): статический список -> свой туннель.
     * Задаются повторяющимися ключами profileN_name/_egress/_list/_table/_mark
     * (N = 1..CFG_MAX_PROFILES). Нет ни одного profileN_name — профилей нет,
     * поведение как раньше. */
    int n_profiles;
    char profile_name[CFG_MAX_PROFILES][32];
    char profile_egress[CFG_MAX_PROFILES][64];
    char profile_list[CFG_MAX_PROFILES][CFG_PATH_MAX];
    char profile_geo_url[CFG_MAX_PROFILES][CFG_PATH_MAX]; /* P3: скачиваемый CIDR-список */
    int profile_table[CFG_MAX_PROFILES];
    unsigned long profile_mark[CFG_MAX_PROFILES];
    int profile_auto[CFG_MAX_PROFILES]; /* P2: авто-пин подтверждённых IP, попадающих в диапазон профиля */
    int profile_failover;               /* P2: движок поддерживает default в table профиля на живом egress */
    /* «Профили точности»: одна строка precision=strict|normal|aggressive вместо
     * набора порогов. Пресет задаёт ТОЛЬКО значения по умолчанию — ключи,
     * явно записанные в конфиге, всегда сильнее. Пусто = пресет не используется. */
    char precision[16];
    /* Port-aware identity (экспериментально): решения по паре адрес+порт.
     * 0 = по адресу целиком (обычное поведение). При 1 наборы ok/test —
     * hash:ip,port (элементы "ip,протокол:порт"), состояние хранит ключи
     * "ip:порт", адресные пины уходят в susanin_ok_net. Смена значения требует
     * перезапуска агента; см. TESTBUILD («port_aware — экспериментально»). */
    int port_aware;
    /* W6: проверять на GitHub более новый релиз и показывать «!» в шапке
     * панели. Сеть опрашивается не чаще release_check_interval (сек). */
    int release_check;
    int release_check_interval;
    /* Ключи, значение которых ОТКЛОНЕНО разбором: parse_dur() приводит
     * отрицательное и неразобранное к 0 молча, а для немалого числа ключей 0 —
     * законный сенсор («взять default», «никогда», «выключено»). Значение
     * поля при этом не отличить от намеренного нуля, поэтому оригинал
     * запоминается здесь — в месте, где он ещё виден. */
    int n_bad_values;
    char bad_values[CFG_MAX_BAD_VALUES][48];
    /* Сколько имён не поместилось в bad_values (список ограничен). Отдельно от
     * n_bad_values, чтобы первый не использовался как индекс. */
    int n_bad_dropped;
    /* Ключи, которые агент НЕ распознал (опечатка в имени, устаревший или
     * чужой параметр). Игнорируются молча — без списка это нечем проверить. */
    int n_unknown_keys;
    char unknown_keys[CFG_MAX_BAD_VALUES][48];
    int n_unknown_dropped;
} susanin_config;

void config_set_defaults(susanin_config *c);
int config_load(const char *path, susanin_config *c);
void config_parse_egress(susanin_config *c); /* пересобрать egress_list[] */
/* Имя ключа конфига корректно ([a-z0-9_]) — используется web-панелью. */
int config_key_name_ok(const char *key);
int config_save(const char *path, const susanin_config *c);
void config_print(const susanin_config *c);

/* Точечно обновить ОДИН существующий ключ в файле конфига (не создаёт новых
 * ключей): комментарии и остальные строки сохраняются, запись атомарная
 * (tmp+rename). Возврат 0 — ок; -1 — нет ключа/плохое значение/ошибка. */
int config_file_set(const char *path, const char *key, const char *val, int allow_create);

/* Разбор строки susanin.conf на имя ключа и начало значения. ОБЩИЙ для всех,
 * кто читает файл: агента, панели (`/api/config`), проверки наличия ключа и
 * записи. Разные читатели на разных грамматиках — это и есть способ потерять
 * настройку или, что хуже, показать секрет: строка «web_token = SECRET» для
 * одного читателя ключ, для другого — мусор.
 * 0 = строка является ключом; комментарии/пустые дают -1. Значение возвращено
 * указателем внутрь line — обрезать перевод строки должен вызывающий. */
int config_line_split(const char *line, char *key, size_t kn, char **val);

/* Дописать в файл конфига ключи, которых в нём нет, со значениями по умолчанию
 * из того же места, где они живут (config_save). Существующие строки и
 * комментарии не трогаются, запись атомарная. dry_run=1 — только напечатать.
 * Возвращает число добавленных (напечатанных) ключей, -1 при ошибке.
 * Нужно для обновления: рукописный перечень ключей в update.sh неизбежно
 * отстаёт от кода и со старыми дефолтами.
 * skipped_preset (можно NULL) — сколько ключей пропущено, потому что их
 * задаёт пресет precision: дописать их дефолтом означало бы молча отменить
 * настройку пользователя. */
int config_sync(const char *path, int dry_run, int *skipped_preset);

/* Проверка загруженного конфига на значения, которые код прочтёт иначе, чем
 * задумано (отрицательные пороги в беззнаковом контексте, нулевые периоды,
 * метка вне маски, порт/префикс вне диапазона). Документированные сенсоры
 * (0 = выключено / 0 = никогда) ошибкой не считаются.
 * Возвращает число проблем; в out — по строке на проблему. */
int config_validate(const susanin_config *c, char *out, size_t n);

#endif
