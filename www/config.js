/* Susanin.Keenetic — «Конфигурация агента».
 * Разделы/подписи/группировка по темам (VPN/Egress, LAN, ...) заданы здесь —
 * это UI-разметка, её в конфиге нет. САМИ ЗНАЧЕНИЯ читаются через настоящий
 * API агента: GET /api/config -> {"file":..,"params":{key:value,...},
 * "token_set":bool}. Сохранение — POST /api/config (form-urlencoded), правит
 * только уже существующие в файле ключи; web_token через API не меняется
 * (сервер игнорирует), web_listen не может стать 0.0.0.0. Токен — тот же,
 * что app.js хранит под 'susanin_token' и шлёт заголовком X-Auth-Token. */
(function () {
  'use strict';

  var API_URL = '/api/config';

  var $ = function (id) { return document.getElementById(id); };
  var nav = $('cfgNav');
  var body = $('cfgBody');
  if (!nav || !body) return;

  var confValues = null; /* {key: value, ...} после GET /api/config; null = не прочитан */
  var tokenSet = false;

  function authToken() {
    try { return localStorage.getItem('susanin_token') || ''; } catch (e) { return ''; }
  }

  function authHeaders(extra) {
    var h = extra ? Object.assign({}, extra) : {};
    var t = authToken();
    if (t) h['X-Auth-Token'] = t;
    return h;
  }

  /* Ключа нет в загруженном конфиге — undefined (не строка), чтобы отличать
   * "нет" от легитимно пустого значения ("key="). */
  function fileValue(key) {
    if (confValues && Object.prototype.hasOwnProperty.call(confValues, key)) return confValues[key];
    return undefined;
  }

  /* Перевод строк UI (i18n.js). Нет словаря/ключа — остаётся русский литерал,
   * поэтому разметка ниже по-прежнему читается без языковых файлов. */
  function T(key, fallback, vars) {
    return (window.I18N && window.I18N.t) ? window.I18N.t(key, fallback, vars) : fallback;
  }

  function f(key, label, desc, type, extra) {
    var o = { key: key, label: label, desc: desc || '', type: type || 'text' };
    /* Ключи словаря выводятся из имени параметра конфига: добавляя поле, вы
     * автоматически получаете пару ключей cfg.<key>.label / cfg.<key>.desc —
     * их достаточно дописать в www/lang/*.JSON. */
    o.labelKey = 'cfg.' + key + '.label';
    o.descKey = 'cfg.' + key + '.desc';
    if (extra) for (var k in extra) o[k] = extra[k];
    /* bool — всегда 0/1: такой ключ безопасно создать, если его нет в конфиге. */
    if (o.type === 'bool') o.creatable = true;
    return o;
  }

  var TABS = [
    {
      id: 'status', label: 'Статус', view: 'view-status', groups: []
    },
    {
      id: 'egress', label: 'VPN / Egress',
      groups: [
        { title: 'Тоннель', fields: [
          f('egress_interface', 'Интерфейс(ы) тоннеля', 'через запятую; порядок = приоритет фейловера — перетаскивайте чипы или ← / →', 'text', { kind: 'ifacelist' }),
          f('egress_address', 'Адрес(а) тоннеля', 'по индексу совпадает с интерфейсами (источник для health-проб)', 'text', { kind: 'iplist' }),
          f('egress_type', 'Тип egress', '', 'select', { options: [
            'interface', 'tproxy', { value: 'ay', label: 'AY (Susanin.Keenetic.AY)' }
          ] }),
          f('tproxy_port', 'Порт локального Xray', 'только для egress_type=tproxy', 'number', { kind: 'int' })
        ]},
        /* Закрытый VPN-транспорт: группа в рамке, со своим блоком статуса и
         * кнопкой подключения (см. раздел AY ниже). */
        { title: 'Susanin.Keenetic.AY', ay: true, bordered: true, fields: [
          f('ay_server', 'Сервер (адрес/имя)', 'адрес или имя сервера AY; порт можно указать как host:5004 (по умолчанию 5004)', 'text'),
          f('ay_key', 'Ключ', 'как на сервере; пусто = не менять сохранённый', 'password')
        ]},
        { title: 'UDP-релей (для tproxy/XRay)', fields: [
          f('udp_relay', 'UDP-релей включён', 'нужен только при egress_type=tproxy', 'bool'),
          f('udp_relay_port', 'Порт приёма (TPROXY)', '', 'number', { kind: 'int' }),
          f('socks_addr', 'Адрес Xray SOCKS', '', 'text', { kind: 'ip' }),
          f('socks_port', 'Порт Xray SOCKS', '', 'number', { kind: 'int' })
        ]},
        { title: 'P5: сторонний прокси (MTProxy/Teleproxy)', fields: [
          f('proxy_uid', 'UID/пользователь прокси', 'трафик этого процесса уходит в proxy_egress; пусто = выключено', 'text'),
          f('proxy_egress', 'Интерфейс для прокси', 'например nwg0/nocli0; пусто = выключено', 'text', { kind: 'iface' }),
          f('proxy_table', 'Таблица маршрутизации', 'по умолчанию 110; при down очищается', 'number', { kind: 'int' }),
          f('proxy_mark', 'Метка (hex)', 'не должна пересекаться с mark_ok/mark_test/профилями', 'text')
        ]},
        { title: 'Отказоустойчивость (Master/Slave)', fields: [
          f('egress_failback', 'Возврат на приоритетный VPN', 'первый в egress_interface — основной; после его восстановления трафик возвращается на него', 'bool'),
          f('egress_failback_debounce', 'Пауза до возврата', 'сек; сколько основной должен держаться, прежде чем вернуться', 'text', { kind: 'duration' }),
          f('egress_race', 'Автовыбор быстрейшего VPN', 'замерять отклик и держать трафик на самом быстром', 'bool'),
          f('auto_direct', 'Мягкое «прямо» (авто-возврат)', 'если адрес в VPN деградирует — временно напрямую, потом обратно', 'bool'),
          f('direct_pref_ttl', 'TTL мягкого «прямо»', 'сек', 'text', { kind: 'duration' })
        ]}
      ]
    },
    {
      id: 'lan', label: 'LAN',
      groups: [
        { fields: [
          f('lan_interfaces', 'LAN-интерфейсы', 'через запятую; порядок = приоритет — перетаскивайте чипы или ← / →', 'text', { kind: 'ifacelist' }),
          f('lan_subnets', 'LAN-подсети', 'CIDR через запятую', 'text', { kind: 'cidrlist' }),
          f('lan_server_interfaces', 'Серверные туннели (qWDTT и т.п.)', 'их клиентов тоже обрабатываем как LAN', 'text', { kind: 'ifacelist' }),
          f('discover_exclude', 'Никогда не брать как egress/LAN', 'интерфейсы через запятую', 'text', { kind: 'ifacelist' })
        ]}
      ]
    },
    {
      id: 'routing', label: 'Маршрутизация',
      groups: [
        { fields: [
          f('routing_table', 'Номер таблицы', 'должен быть небольшим (ограничение busybox ip)', 'number', { kind: 'int' }),
          f('mark_test', 'mark_test', 'fwmark, hex', 'text', { kind: 'hex' }),
          f('mark_ok', 'mark_ok', 'fwmark, hex', 'text', { kind: 'hex' }),
          f('mark_mask', 'mark_mask', 'fwmark, hex', 'text', { kind: 'hex' }),
          f('ip_rule_priority_start', 'Приоритет ip rule (старт)', '', 'number', { kind: 'int' })
        ]},
        { title: 'DNS клиентов LAN через туннель', fields: [
          f('dns_lan', 'DNS клиентов через туннель', 'DNAT udp/53 клиентов br0/br1 на форвардер агента: ответы приходят из туннеля, а не с прямого пути, где провайдер их подменяет', 'bool'),
          f('dns_lan_upstream', 'Upstream-ы форвардера', 'через запятую, IPv4: 8.8.8.8,1.1.1.1', 'text'),
          f('dns_lan_fallback', 'Fail-open: спросить напрямую', 'если туннель не ответил — обычный запрос, чтобы не оставить дом без DNS', 'bool'),
          f('dns_lan_smart', 'Сначала локальный резолвер', 'да — локальный ответ быстрее, в туннель уходит только подмена (127.0.0.1/0.0.0.0) или пустой ответ; нет — весь DNS через туннель', 'bool'),
          f('dns_lan_thread', 'Форвардер в своём потоке', 'да — свой опрос сокетов с шагом 50 мс, не зависит от тика движка; нужно там, где тик редкий и обмен через SOCKS не успевает', 'bool'),
          f('dns_lan_pin', 'Пинить адрес при подмене', 'да — если прямой ответ подменён, а туннель вернул настоящий адрес, адрес уходит в VPN без записи в vpn_always; так же запинятся заглушки блокировщиков рекламы', 'bool')
        ]},
        { title: 'Kernel-offload (быстрый путь для CDN)', fields: [
          f('kernel_offload', 'Offload включён', 'адреса из ok_net идут маршрутом через интерфейс, минуя userspace-обработку', 'bool'),
          f('kernel_egress', 'Интерфейс offload', 'например nwg0; пусто = выключено', 'text', { kind: 'iface' }),
          f('kernel_offload_max', 'Макс. длина префикса', 'бит; шире — не агрегировать', 'number', { kind: 'int' })
        ]},
        { title: 'MSS/PMTU (если сайты через VPN зависают)', fields: [
          f('mss_clamp', 'Ограничить размер пакета', '0 = выкл; число байт (напр. 1380) или pmtu', 'text'),
          f('mss_clamp_lan', 'Применять ко всему LAN', 'выкл — только к помеченному VPN-трафику', 'bool')
        ]}
      ]
    },
    {
      id: 'timers', label: 'Таймеры и кэш',
      groups: [
        { title: 'Опрос', fields: [
          f('fast_interval', 'fast_interval', 'сек; «быстрая» фаза детекта', 'text', { kind: 'duration' }),
          f('soft_interval', 'soft_interval', 'сек; «мягкая» фаза (потоки с ответами)', 'text', { kind: 'duration' }),
          f('judge_interval', 'judge_interval', 'сек; фаза подтверждения (judge)', 'text', { kind: 'duration' }),
          f('health_interval', 'health_interval', 'сек; интервал health-проб тоннеля', 'text', { kind: 'duration' }),
          f('dp_check_interval', 'Сверка датаплейна (reconcile)', 'сек; 0 = 15', 'text', { kind: 'duration' }),
          f('fast_syn_min_op', 'SYN без ответа до детекта', 'число SYN; меньше = быстрее, но больше ложных срабатываний', 'number', { kind: 'int' })
        ]},
        { title: 'Кэш (TTL)', fields: [
          f('ok_ttl', 'ok_ttl', 'сек; 0 = никогда не истекает', 'number', { kind: 'int' }),
          f('ok_refresh_below', 'ok_refresh_below', 'ч; обновлять ok-адрес, если до истечения меньше', 'text', { kind: 'duration' }),
          f('ok_max_entries', 'ok_max_entries', 'лимит записей на протокол; 0 = без лимита', 'number', { kind: 'int' }),
          f('promo_per_min', 'promo_per_min', 'лимит новых переводов в VPN в минуту; 0 = без лимита', 'number', { kind: 'int' }),
          f('ok_evict_misses', 'ok_evict_misses', 'сколько подряд сбоев для снятия из ok (1 = сразу)', 'number', { kind: 'int' }),
          f('test_ttl', 'test_ttl', 'мин; TTL «test»-состояния (проба через VPN)', 'text', { kind: 'duration' }),
          f('cooldown_ttl', 'cooldown_ttl', 'мин; «остывание» после снятия из ok', 'text', { kind: 'duration' }),
          f('cooldown_ok_ttl', 'cooldown_ok_ttl', 'сек; «остывание» подтверждённого адреса', 'text', { kind: 'duration' }),
          f('watch_ttl', 'watch_ttl', 'сек; TTL «наблюдения» за подозрительным потоком', 'text', { kind: 'duration' }),
          f('watch_retry_below', 'watch_retry_below', 'сек; мин. время до повторной пробы', 'text', { kind: 'duration' })
        ]}
      ]
    },
    {
      id: 'health', label: 'Health-проверка',
      groups: [
        { fields: [
          f('health_probe', 'Адреса проверки тоннеля', 'через запятую; источник пробы — адрес тоннеля (egress_address)', 'text', { kind: 'iplist' }),
          f('health_miss_debounce', 'Порог «тоннель упал»', 'подряд неудачных проб', 'number', { kind: 'int' }),
          f('health_mode', 'Тип пробы', 'tcp — если тоннель не несёт ICMP (напр. XRay/TUN)', 'select', { options: ['icmp', 'tcp'] }),
          f('health_tcp_port', 'Порт TCP-пробы', 'только для health_mode=tcp', 'number', { kind: 'int' })
        ]}
      ]
    },
    {
      id: 'lists', label: 'Списки VPN',
      groups: [
        { fields: [
          f('vpn_always_interval', 'Период обновления «всегда через VPN»', 'сек', 'text', { kind: 'duration' }),
          f('vpn_always_dns', 'Резолвер для списка', 'пусто = авто (роутер/LAN-мост)', 'text', { kind: 'ip' }),
          f('vpn_never_interval', 'Период обновления «всегда напрямую»', 'сек', 'text', { kind: 'duration' }),
          f('pin_reassert', 'Самолечение пинов списков', 'периодически передобавлять адреса «всегда через VPN» (восстанавливать потерянные)', 'bool')
        ]}
      ],
      note: 'Сами домены/IP редактируются в разделе «Списки маршрутизации» ниже (перетаскиванием). Здесь — только настройки периода/резолвера для этих списков.'
    },
    {
      id: 'learn', label: 'Обучение',
      groups: [
        { fields: [
          f('learn_min_op', 'learn_min_op', 'мин. пакетов к адресу для обучения', 'number', { kind: 'int' }),
          f('learn_min_bytes', 'learn_min_bytes', 'мин. байт «от нас»', 'number', { kind: 'int' }),
          f('confirm_min_bytes', 'confirm_min_bytes', 'мин. ответных байт для подтверждения', 'number', { kind: 'int' }),
          f('learn_strict', 'learn_strict', 'удвоить пороги (ещё строже)', 'bool'),
          f('precision', 'precision', 'пресет порогов: strict | normal | aggressive (пусто = выкл); ключи выше сильнее', 'text'),
          f('port_aware', 'port_aware', 'экспериментально: решения по паре адрес+порт (нужен restart; больше памяти)', 'text'),
          f('learn_exclude_ports', 'Порты без быстрого автообучения', 'через запятую — типовой шум сканов', 'text', { kind: 'intlist' })
        ]}
      ]
    },
    {
      id: 'cdn', label: 'CDN',
      groups: [
        { fields: [
          f('cdn_ranges_url', 'Источник диапазонов CDN', '', 'text'),
          f('cdn_ranges_interval', 'Период обновления', 'секунд; 0 = не обновлять', 'number', { kind: 'int' }),
          f('cdn_prefix_learn', 'Агрегация по префиксу', '', 'bool'),
          f('cdn_prefix_ttl', 'TTL агрегированного префикса', 'секунд', 'number', { kind: 'int' }),
          f('cdn_prefix_max', 'Не агрегировать шире', 'бит маски (/24 по умолчанию)', 'number', { kind: 'int' }),
          f('aggregate_confirm', 'Подтверждений до агрегации', 'сколько разных адресов префикса увидеть (1 = по первому)', 'number', { kind: 'int' })
        ]}
      ]
    },
    {
      id: 'block', label: 'Блокировки',
      groups: [
        { fields: [
          f('ipv6_block', 'Блокировать IPv6 для LAN', 'чтобы клиенты уходили на IPv4', 'bool'),
          f('quic_block', 'Блокировать QUIC (UDP/443)', 'иначе приложения зависают в ожидании QUIC', 'bool')
        ]}
      ]
    },
    {
      id: 'xray', label: 'Туннель и DNS',
      groups: [
        { title: 'Xray (память и watchdog)', fields: [
          f('xray_watchdog', 'Самоподъём упавшего Xray', 'агент сам перезапускает Xray при падении (режим tproxy)', 'bool'),
          f('xray_gogc', 'GOGC (чаще уборка мусора)', 'меньше = агрессивнее; пусто = по умолчанию Go', 'text'),
          f('xray_gomemlimit', 'Лимит памяти', 'мягкий лимит, напр. 64MiB', 'text')
        ]},
        { title: 'DNS-снифинг (домен → IP)', fields: [
          f('dns_sniff', 'Снифинг включён', 'зеркально смотреть DNS-ответы; штатный DNS не трогается', 'bool'),
          f('dns_sniff_ttl', 'TTL записи', 'сек', 'text', { kind: 'duration' }),
          f('dns_sniff_iface', 'Интерфейс захвата', 'пусто = все lan_interfaces', 'text', { kind: 'iface' })
        ]},
        { title: 'DNS клиентов серверных VPN (T3)', fields: [
          f('dns_hijack', 'Заворачивать DNS на роутер', 'только oc+/wdtt+ и lan_server_interfaces; br0/br1 и приватные адреса не трогаются', 'bool'),
          f('dns_hijack_target', 'Адрес резолвера', 'пусто = LAN-адрес роутера:53', 'text')
        ]},
        { title: 'CDN для списка ALWAYS (T4)', fields: [
          f('vpn_always_cdn_prefix', 'Пинить CDN-префикс', 'для адресов из vpn_always, попадающих в cdn_ranges_file (ротация edge-ов)', 'bool')
        ]}
      ],
      note: 'DNS-снифинг помогает точнее заворачивать домены из списков вместе с поддоменами (по умолчанию выключен).'
    },
    {
      id: 'media', label: 'Медиа (IPTV)',
      groups: [
        { fields: [
          f('media_enabled', 'Класс media включён', 'детект IPTV/видео по форме потока и увод серверов в VPN', 'bool'),
          f('media_ports', 'Порты media', 'через запятую: 80,443,554,1935,8080', 'text'),
          f('media_min_bytes', 'Мин. байт ответа', 'напр. 1048576', 'number', { kind: 'int' }),
          f('media_ratio', 'Отношение rb/ob', 'напр. 8', 'number', { kind: 'int' }),
          f('media_min_rate', 'Мин. скорость, Б/с', 'напр. 150000', 'number', { kind: 'int' }),
          f('media_min_age', 'Мин. возраст, сек', 'напр. 12', 'text', { kind: 'duration' }),
          f('media_ttl', 'TTL префикса, сек', 'напр. 21600', 'text', { kind: 'duration' }),
          f('media_prefix_max', 'Макс. префикс', 'напр. 24', 'number', { kind: 'int' })
        ]}
      ],
      note: 'Media-класс (IPTV/видео): увидев крупный асимметричный поток, агент пинит ближайший префикс в VPN — последующие потоки идут через VPN с первого пакета (без FASTNAT-залипаний). По умолчанию выключен.'
    },
    {
      id: 'web', label: 'Диагностика и Web',
      groups: [
        { title: 'Диагностика', fields: [
          f('log_level', 'log_level', '', 'select', { options: ['quiet', 'error', 'warn', 'info', 'debug', 'trace'] }),
          f('xray_loglevel', 'xray_loglevel', 'отдельно от log_level агента', 'select', { options: ['debug', 'info', 'warning', 'none'] }),
          f('disk_mode', 'disk_mode', 'soft — минимум записей на носитель (NAND)', 'select', { options: ['normal', 'soft'] }),
          f('soft_state_interval', 'soft_state_interval', 'ч; 0 = никогда (период сохранения состояния в soft-режиме)', 'text', { kind: 'duration' })
        ]},
        { title: 'Веб-панель', fields: [
          f('web_enable', 'Веб-панель включена', '', 'bool'),
          f('web_listen', 'Адрес (LAN)', 'не 0.0.0.0', 'text', { kind: 'ip', noZero: true }),
          f('web_port', 'Порт', '', 'number', { kind: 'int' }),
          f('web_token', 'Токен доступа', 'пусто = оставить как есть; «Сбросить» — снять токен', 'token'),
          f('release_check', 'Проверять новые релизы', 'показывать «!» у версии, если на GitHub есть более новый релиз', 'bool', { def: '1' }),
          f('release_check_interval', 'Период проверки релизов', 'сек; по умолчанию 12 ч', 'text', { kind: 'duration', def: '43200' })
        ]}
      ]
    },
    {
      /* Профили — подвкладки (Профиль 1…4) внутри раздела: раньше это был
       * один плоский список profile1..4, из-за чего поля профилей путались.
       * id/имена полей НЕ менялись — сохранение в susanin.conf прежнее. */
      id: 'profiles', label: 'Профили',
      subnavLabel: 'Профиль',
      subnavAfterGroup: 'Общие',  /* подвкладки рисуем сразу после этой группы */
      subnav: [1, 2, 3, 4].map(function (n) {
        return { id: 'p' + n, label: 'Профиль ' + n, profile: n };
      }),
      groups: [
        { title: 'Общие', fields: [
          f('profile_failover', 'Держать профиль на рабочем VPN', 'следить, чтобы таблица профиля указывала на первый живой egress из списка', 'bool')
        ]}
      ].concat([1, 2, 3, 4].map(function (n) {
        /* Все четыре профиля одинаковы по смыслу, поэтому подписи/описания
         * берутся из общих ключей cfg.profile.<поле>.*, а не из
         * cfg.profileN_<поле>.* — иначе пришлось бы держать 4 копии перевода. */
        function pf(suffix, label, desc, type, extra) {
          var o = f('profile' + n + '_' + suffix, label, desc, type, extra);
          o.labelKey = 'cfg.profile.' + suffix + '.label';
          o.descKey = 'cfg.profile.' + suffix + '.desc';
          return o;
        }
        return { title: 'Профиль ' + n, profile: n, fields: [
          pf('name', 'Имя', 'a-z, 0-9, _ ; пусто = профиль выключен', 'text', { kind: 'ident', creatable: true }),
          pf('egress', 'Egress (туннель)', 'интерфейсы через запятую; порядок = приоритет — перетаскивайте чипы', 'text', { kind: 'ifacelist', creatable: true }),
          pf('list', 'Файл списка', 'путь, например /opt/susanin/etc/profiles/имя.txt (по строке: домен / IP / CIDR); можно выбрать существующий файл', 'text', { kind: 'path', creatable: true }),
          pf('geo_url', 'Ссылка на список (гео)', 'скачиваемый CIDR-список; кэш в var/profiles/', 'text', { creatable: true }),
          pf('auto', 'Автообучение профиля', 'пополнять профиль новыми адресами из его диапазона', 'bool', { creatable: true }),
          pf('table', 'Таблица маршрутизации', 'пусто = по умолчанию (201…204); занятые таблицы помечены', 'text', { kind: 'table', creatable: true }),
          pf('mark', 'fwmark', 'hex; пусто = по умолчанию; занятые метки помечены', 'text', { kind: 'mark', creatable: true })
        ]};
      })),
      note: 'Профили: свой список доменов/IP на отдельный туннель, со своей меткой и таблицей. ' +
        'Профиль включается при заданном имени; можно задавать и файлом /opt/susanin/etc/profiles.d/<имя>.conf. ' +
        'Применяется после Reload/Restart (sh /opt/susanin/tools/profiles.sh up), списки — profiles.sh refresh.'
    }
  ];

  /* --- валидация ввода по "виду" поля (kind) ------------------------- */

  var KIND_CHARS = {
    int: /[0-9]/,
    ip: /[0-9.]/,
    iplist: /[0-9., ]/,
    hex: /[0-9a-fA-Fx]/,
    duration: /[0-9]/,
    cidrlist: /[0-9./, ]/,
    intlist: /[0-9, ]/,
    ident: /[a-z0-9_]/,
    iface: /[A-Za-z0-9._+-]/,
    ifacelist: /[A-Za-z0-9._+, -]/,
    table: /[0-9]/,
    mark: /[0-9a-fA-Fx]/,
    path: /[A-Za-z0-9._/-]/
  };

  /* «Чиповые» поля: значение рисуется набором чипов с порядком и подсказками,
   * а не одной строкой. Порядок значим (egress_interface = приоритет фейловера,
   * egress_address сопоставляется с интерфейсами ПО ИНДЕКСУ — тоже порядок).
   * iplist/cidrlist — те же чипы: значения подсказываются из subnets[].cidr. */
  var CHIP_KINDS = { ifacelist: 1, iplist: 1, cidrlist: 1 };

  /* Поле одиночное, но с подсказками из /api/choices. */
  var CHOICE_KINDS = { iface: 'ifaces', table: 'tables', mark: 'marks', path: 'paths' };

  function isChipKind(kind) { return !!CHIP_KINDS[kind]; }
  function isChoiceKind(kind) { return !!CHOICE_KINDS[kind]; }

  function filterValue(kind, value) {
    var re = KIND_CHARS[kind];
    if (!re) return value;
    var out = '';
    for (var i = 0; i < value.length; i++) {
      if (re.test(value[i])) out += value[i];
    }
    return out;
  }

  function isValidIPv4(s) {
    var parts = s.split('.');
    if (parts.length !== 4) return false;
    return parts.every(function (p) {
      if (!/^[0-9]{1,3}$/.test(p)) return false;
      var n = +p;
      return n >= 0 && n <= 255;
    });
  }

  /* Адрес без префикса: "10.8.0.2/24" -> "10.8.0.2". */
  function cidrAddress(cidr) {
    var s = String(cidr === null || cidr === undefined ? '' : cidr);
    var i = s.indexOf('/');
    return i < 0 ? s : s.slice(0, i);
  }

  /* Сеть из CIDR — считаем в JS (битовая маска, без внешних библиотек):
   * "10.8.0.2/24" -> "10.8.0.0/24", "192.168.1.1/24" -> "192.168.1.0/24".
   * /31 и /32 не «сети» в обычном смысле (точечные адреса, p2p-линки) —
   * отдаём как есть; мусор -> null. */
  function cidrNetwork(cidr) {
    var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/
      .exec(String(cidr === null || cidr === undefined ? '' : cidr));
    if (!m) return null;
    var o = [+m[1], +m[2], +m[3], +m[4]];
    var pfx = +m[5];
    if (pfx > 32) return null;
    if (o[0] > 255 || o[1] > 255 || o[2] > 255 || o[3] > 255) return null;
    if (pfx >= 31) return o.join('.') + '/' + pfx;
    var ip = ((((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3]) >>> 0);
    var mask = pfx === 0 ? 0 : ((0xffffffff << (32 - pfx)) >>> 0);
    var net = (ip & mask) >>> 0;
    return [(net >>> 24) & 255, (net >>> 16) & 255, (net >>> 8) & 255, net & 255]
      .join('.') + '/' + pfx;
  }

  /* Убрать повторы значений в наборе подсказок (одно значение — один раз). */
  function dedupeItems(items) {
    var seen = {}, out = [];
    items.forEach(function (it) {
      if (!it || !it.value) return;
      var k = String(it.value);
      if (seen[k]) return;
      seen[k] = 1;
      out.push(it);
    });
    return out;
  }

  /* Имя сетевого интерфейса: буквы/цифры/._+- (nwg0, br-lan, ppp1.1, oc+).
   * Плюс нужен для шаблонов Keenetic: `oc+` (клиенты OpenConnect) и `wdtt+`.
   * Раньше `+` не разрешался, и при наличии `oc+` в lan_interfaces сохранение
   * раздела LAN отменялось целиком — «добавляю интерфейсы, сохраняю, а после
   * перезагрузки страницы всё как было» (разбор 2026-11-09). */
  function isIfaceName(s) { return /^[A-Za-z0-9._+-]{1,31}$/.test(s); }

  function isValidFormat(fld, value) {
    if (!value) return true;
    if (fld.noZero && value === '0.0.0.0') return false;
    switch (fld.kind) {
      case 'int': return /^[0-9]+$/.test(value);
      case 'ip': return isValidIPv4(value);
      case 'iplist': return value.split(',').every(function (s) { s = s.trim(); return !!s && isValidIPv4(s); });
      case 'hex': return /^0x[0-9a-fA-F]+$/.test(value);
      case 'duration': return /^[0-9]+$/.test(value);
      case 'cidrlist': return value.split(',').every(function (s) {
        s = s.trim();
        var m = s.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\/(\d{1,2})$/);
        return !!m && isValidIPv4(m[1]) && +m[2] <= 32;
      });
      case 'ident': return /^[a-z0-9_]+$/.test(value);
      case 'intlist': return value.split(',').every(function (s) { s = s.trim(); return /^[0-9]+$/.test(s); });
      case 'iface': return isIfaceName(value);
      /* Список интерфейсов: через запятую, дубликаты допустимы (порядок =
       * приоритет фейловера, поэтому НЕ сортируем и НЕ схлопываем). */
      case 'ifacelist': return value.split(',').every(function (s) { return isIfaceName(s.trim()); });
      case 'table': return /^[0-9]+$/.test(value) && +value >= 1 && +value <= 255;
      case 'mark': return /^0x[0-9a-fA-F]{1,8}$/.test(value);
      case 'path': return value.charAt(0) === '/' && value.indexOf('..') < 0 &&
        /^[A-Za-z0-9._/-]+$/.test(value);
      default: return true;
    }
  }

  function attachValidation(inp, fld) {
    function check() { inp.classList.toggle('invalid', !isValidFormat(fld, inp.value)); }
    inp.addEventListener('input', function () {
      var filtered = fld.kind ? filterValue(fld.kind, inp.value) : inp.value;
      if (filtered !== inp.value) {
        var pos = inp.selectionStart - (inp.value.length - filtered.length);
        inp.value = filtered;
        try { inp.setSelectionRange(pos, pos); } catch (e) {}
      }
      check();
      /* Подсказка «нет в списке известных» обновляется на каждый ввод:
       * предупреждаем, но не блокируем сохранение. */
      setUnknownWarn(fld._warn, fld, inp.value);
    });
    inp.addEventListener('blur', check);
  }

  function toast(msg, ok) {
    var box = $('toast');
    if (!box) return;
    var el = document.createElement('div');
    el.className = 'msg' + (ok === false ? ' err' : '');
    el.textContent = msg;
    box.appendChild(el);
    window.setTimeout(function () { el.remove(); }, 3000);
  }

  /* confValues === null — конфиг вообще не прочитан (запрос упал/401/etc);
   * confValues — объект, но ключа нет — прочитан, просто нет такой строки в
   * файле (новые ключи через API не создаются, поэтому поле недоступно). */
  function missingLabel() {
    return confValues === null ? T('cfg.missing.unread', 'конфиг не прочитан')
                               : T('cfg.missing.absent', 'нет в файле');
  }

  function missingTag() {
    var tag = document.createElement('span');
    tag.className = 'muted';
    tag.style.fontSize = '11px';
    tag.style.marginLeft = '8px';
    tag.textContent = missingLabel();
    return tag;
  }

  /* --- подсказки «известных системе» значений (GET /api/choices) ---
   *
   * Запрос делает app.js один раз при открытии панели; здесь только чтение
   * кэша. Нет данных (старый агент, ошибка, 401) — window.susaninChoices
   * остаётся null, подсказок нет, поля работают как раньше (ручной ввод). */

  function choices() {
    var d = window.susaninChoices;
    return (d && typeof d === 'object') ? d : null;
  }

  /* Известно ли значение системе. Используется ТОЛЬКО для предупреждения:
   * сохранение не блокируется никогда. */
  function isKnownValue(kind, value) {
    var c = choices();
    var v = String(value || '').trim();
    var i;
    if (!c || !v) return true;                 /* нечем сверять — не мешаем */
    if (kind === 'iface' || kind === 'ifacelist') {
      /* Псевдо-кандидат резервного пути через Xray (0.4.0.RC1): не интерфейс
       * системы, поэтому в choices его нет — считаем известным значением. */
      if (v === 'tproxy' || v === 'xray') return true;
      var ifs = c.ifaces || [];
      for (i = 0; i < ifs.length; i++)
        if (ifs[i] && ifs[i].name === v) return true;
      return false;
    }
    if (kind === 'table') {
      var t = c.tables || [];
      for (i = 0; i < t.length; i++)
        if (String(t[i].id) === v) return true;
      return false;
    }
    if (kind === 'mark') {
      var m = c.marks || [];
      for (i = 0; i < m.length; i++)
        if (String(m[i].value).toLowerCase() === v.toLowerCase()) return true;
      var u = c.used_marks || [];
      for (i = 0; i < u.length; i++)
        if (String(u[i]).toLowerCase() === v.toLowerCase()) return true;
      return false;
    }
    if (kind === 'path') {
      var l = c.lists || [];
      for (i = 0; i < l.length; i++)
        if (l[i] && l[i].path === v) return true;
      return false;
    }
    if (kind === 'iplist' || kind === 'cidrlist') {
      /* Подсети с интерфейсов: для iplist сверяем адрес без префикса, для
       * cidrlist — сеть (или сам cidr, если префикс нестандартный). */
      var subs = c.subnets || [];
      for (i = 0; i < subs.length; i++) {
        if (!subs[i] || !subs[i].cidr) continue;
        if (kind === 'iplist') {
          if (cidrAddress(subs[i].cidr) === v) return true;
        } else if (cidrNetwork(subs[i].cidr) === v || String(subs[i].cidr) === v) {
          return true;
        }
      }
      return false;
    }
    return true;
  }

  /* Группы подсказок: набор для iface/ifacelist отличается от набора для path
   * — панель показывает только уместный список. */
  function ifaceGroups() {
    var c = choices();
    if (!c) return [];
    var tun = [], br = [], phys = [];
    (c.ifaces || []).forEach(function (it) {
      if (!it || !it.name) return;
      var opt = { value: it.name, note: it.up ? 'up' : 'down' };
      if (it.kind === 'tunnel') tun.push(opt);
      else if (it.kind === 'bridge') br.push(opt);
      else phys.push(opt);
    });
    var groups = [];
    if (tun.length) groups.push({ label: T('cfg.choices.tunnels', 'Туннели'), items: tun });
    if (br.length) groups.push({ label: T('cfg.choices.bridges', 'Мосты'), items: br });
    if (phys.length) groups.push({ label: T('cfg.choices.physical', 'Физические'), items: phys });
    /* Подсети здесь НЕ предлагаем: имя интерфейса и CIDR — разные вещи.
     * Подсказки из subnets[] живут в iplist/cidrlist (см. subnetChoiceItems). */
    return groups;
  }

  /* Подсказки из подсетей с интерфейсов (subnets[] = {cidr, dev}):
   *   iplist   -> адрес без префикса: 10.8.0.2/24 -> 10.8.0.2 (это адрес
   *               тоннеля, ровно то, что нужно egress_address/health_probe);
   *   cidrlist -> сеть: 192.168.1.1/24 -> 192.168.1.0/24 (/31, /32 как есть).
   * Пояснение — имя интерфейса. Повторы значений убираем. */
  function subnetChoiceItems(kind) {
    var c = choices();
    if (!c) return [];
    var out = [];
    (c.subnets || []).forEach(function (s) {
      if (!s || !s.cidr) return;
      var v;
      if (kind === 'cidrlist') {
        v = cidrNetwork(s.cidr);
      } else {
        v = cidrAddress(s.cidr);
        if (!isValidIPv4(v)) v = null;
      }
      if (!v) return;
      out.push({ value: v, note: s.dev || '' });
    });
    return dedupeItems(out);
  }

  function choiceGroupsFor(kind) {
    var c = choices();
    var groups = [];
    if (!c) return groups;
    if (kind === 'iface' || kind === 'ifacelist') return ifaceGroups();
    if (kind === 'iplist' || kind === 'cidrlist') {
      var items = subnetChoiceItems(kind);
      if (items.length) {
        groups.push({
          label: kind === 'cidrlist' ? T('cfg.choices.subnets', 'Подсети интерфейсов')
                                     : T('cfg.choices.addresses', 'Адреса интерфейсов'),
          items: items
        });
      }
      return groups;
    }
    if (kind === 'table') {
      groups.push({ label: T('cfg.choices.tables', 'Таблицы маршрутизации'),
        items: (c.tables || []).map(function (t) {
          return { value: String(t.id), note: t.used ? T('cfg.choices.used', 'занята')
                                                     : T('cfg.choices.free', 'свободна') };
        }) });
      return groups;
    }
    if (kind === 'mark') {
      if ((c.marks || []).length) {
        groups.push({ label: T('cfg.choices.marks', 'Метки профилей'),
          items: (c.marks || []).map(function (m) {
            return { value: m.value, note: m.used ? T('cfg.choices.used', 'занята')
                                                  : T('cfg.choices.free', 'свободна') };
          }) });
      }
      if ((c.used_marks || []).length) {
        groups.push({ label: T('cfg.choices.usedMarks', 'Уже заданы в конфиге'),
          items: (c.used_marks || []).map(function (v) {
            return { value: v, note: T('cfg.choices.used', 'занята') };
          }) });
      }
      return groups;
    }
    if (kind === 'path') {
      if ((c.lists || []).length) {
        groups.push({ label: T('cfg.choices.files', 'Файлы списков'),
          items: (c.lists || []).map(function (l) {
            return { value: l.path, note: l.name };
          }) });
      }
      if (c.list_dir) groups.push({ label: T('cfg.choices.dir', 'Каталог'),
        items: [{ value: c.list_dir, note: T('cfg.choices.dirNote', 'каталог') }] });
      return groups;
    }
    return groups;
  }

  /* <select> с optgroup'ами. Значение — value, подпись — value + пояснение
   * (up/down, занята/свободна, имя файла). */
  function buildChoiceSelect(groups, opts) {
    opts = opts || {};
    var sel = document.createElement('select');
    sel.className = 'choice-select';
    var empty = document.createElement('option');
    empty.value = '';
    empty.textContent = opts.placeholder || T('cfg.select.ph', '— выбрать известное —');
    sel.appendChild(empty);
    groups.forEach(function (g) {
      var og = document.createElement('optgroup');
      og.label = g.label;
      g.items.forEach(function (it) {
        var o = document.createElement('option');
        o.value = it.value;
        o.textContent = it.note ? it.value + '  (' + it.note + ')' : it.value;
        o.title = o.textContent;
        og.appendChild(o);
      });
      sel.appendChild(og);
    });
    return sel;
  }

  /* Предупреждение «нет в списке известных» — только текст. */
  function unknownWarn() {
    var w = document.createElement('span');
    w.className = 'warn-note';
    w.hidden = true;
    return w;
  }

  function setUnknownWarn(el, fld, value) {
    if (!el) return;
    var v = String(value || '').trim();
    if (!v || isKnownValue(fld.kind, v)) {
      el.hidden = true;
      el.textContent = '';
      return;
    }
    el.hidden = false;
    el.textContent = T('cfg.warn.unknownOne', '«{value}» нет в списке известных — сохранится как есть',
                       { value: v });
  }

  /* Предупреждение для чипового списка: перечисляем неизвестные значения
   * (одним setUnknownWarn их не показать — он рассчитан на одно значение). */
  function setChipWarn(el, unknown) {
    if (!el) return;
    if (!unknown || !unknown.length) {
      el.hidden = true;
      el.textContent = '';
      return;
    }
    var shown = unknown.slice(0, 3).join(', ');
    if (unknown.length > 3)
      shown += T('cfg.warn.more', ' …(ещё {n})', { n: unknown.length - 3 });
    el.hidden = false;
    el.textContent = T('cfg.warn.unknownMany',
      'нет в списке известных: {list} — сохранится как есть', { list: shown });
  }

  /* --- чипы (ifacelist/iplist/cidrlist): порядок значим, есть drag&drop и стрелки --- */

  /* Разбор строки в список значений: порядок и дубликаты сохраняем — для
   * egress_interface порядок = приоритет фейловера. */
  function parseList(v) {
    if (!v) return [];
    return v.split(',').map(function (s) { return s.trim(); }).filter(function (s) { return !!s; });
  }

  function joinList(arr) { return arr.join(', '); }

  /* Чиповый редактор списка. container.value — сохраняемая строка «через
   * запятую» (saveTab читает узел по [data-key]). */
  function chipList(fld, val, container) {
    var values = parseList(val);
    var warn = unknownWarn();
    var chips = document.createElement('div');
    chips.className = 'chips';
    var groups = choiceGroupsFor(fld.kind);

    function move(from, to) {
      if (from < 0 || to < 0 || to >= values.length || from === to) return;
      var v = values.splice(from, 1)[0];
      values.splice(to, 0, v);
      sync();
    }

    function makeChip(v, idx) {
      var chip = document.createElement('span');
      chip.className = 'chip' + (isKnownValue(fld.kind, v) ? '' : ' unknown');
      chip.draggable = true;
      chip.title = v;

      var handle = document.createElement('span');
      handle.className = 'chip-handle';
      handle.textContent = '⋮⋮';
      chip.appendChild(handle);

      var txt = document.createElement('span');
      txt.className = 'chip-val';
      txt.textContent = v;
      chip.appendChild(txt);

      var left = document.createElement('button');
      left.type = 'button';
      left.className = 'btn-icon chip-move';
      left.textContent = '←';
      left.title = T('cfg.chips.up', 'Выше в списке (приоритетнее)');
      left.onclick = function () { move(idx, idx - 1); };
      chip.appendChild(left);

      var right = document.createElement('button');
      right.type = 'button';
      right.className = 'btn-icon chip-move';
      right.textContent = '→';
      right.title = T('cfg.chips.down', 'Ниже в списке');
      right.onclick = function () { move(idx, idx + 1); };
      chip.appendChild(right);

      var del = document.createElement('button');
      del.type = 'button';
      del.className = 'btn-icon chip-del';
      del.textContent = '✕';
      del.title = T('cfg.chips.del', 'Убрать из списка');
      del.onclick = function () { values.splice(idx, 1); sync(); };
      chip.appendChild(del);

      chip.addEventListener('dragstart', function (e) {
        e.dataTransfer.setData('text/plain', String(idx));
        e.dataTransfer.effectAllowed = 'move';
        chip.classList.add('dragging');
      });
      chip.addEventListener('dragend', function () { chip.classList.remove('dragging'); });
      chip.addEventListener('dragover', function (e) {
        e.preventDefault();
        chip.classList.add('drag-over');
      });
      chip.addEventListener('dragleave', function () { chip.classList.remove('drag-over'); });
      chip.addEventListener('drop', function (e) {
        e.preventDefault();
        chip.classList.remove('drag-over');
        var from = parseInt(e.dataTransfer.getData('text/plain'), 10);
        if (isNaN(from) || from === idx) return;
        move(from, from < idx ? idx - 1 : idx);
      });
      return chip;
    }

    function sync() {
      container.value = joinList(values);
      chips.innerHTML = '';
      if (!values.length) {
        var empty = document.createElement('span');
        empty.className = 'chips-empty';
        empty.textContent = T('cfg.chips.empty', 'пусто');
        chips.appendChild(empty);
      }
      values.forEach(function (v, idx) { chips.appendChild(makeChip(v, idx)); });
      var unknown = values.filter(function (v) { return !isKnownValue(fld.kind, v); });
      setChipWarn(warn, unknown);
    }

    container.appendChild(chips);

    var add = document.createElement('div');
    add.className = 'chips-add';
    var sel = buildChoiceSelect(groups, { placeholder: T('cfg.chips.phSelect', '＋ выбрать известный…') });
    sel.disabled = !groups.length;

    if (!groups.length) sel.title = T('cfg.chips.noChoices', 'агент не отдал список известных значений');
    add.appendChild(sel);

    var inp = document.createElement('input');
    inp.type = 'text';
    inp.className = 'chip-input';
    inp.placeholder = T('cfg.chips.phManual', 'или введите вручную…');
    inp.title = T('cfg.chips.manualTip', 'Своё значение сохранится, даже если агент его не знает');
    add.appendChild(inp);

    function addValue(v) {
      v = String(v || '').trim();
      if (!v) return;
      if (!isValidFormat(fld, v)) {
        toast(T('cfg.chips.badValue', '«{value}» не подходит для поля «{label}»',
                { value: v, label: T(fld.labelKey, fld.label) }), false);
        return;
      }
      values.push(v);
      inp.value = '';
      sel.value = '';
      sync();
    }

    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-sm btn-outline';
    btn.textContent = T('cfg.chips.add', '＋ добавить');
    btn.title = T('cfg.chips.addTip', 'Добавить значение в конец (менее приоритетно)');
    btn.onclick = function () { addValue(sel.value || inp.value); };
    add.appendChild(btn);

    inp.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { e.preventDefault(); addValue(inp.value); }
    });
    sel.addEventListener('change', function () {
      if (sel.value) addValue(sel.value);
    });

    container.appendChild(add);
    container.appendChild(warn);
    sync();
    return container;
  }

  /* Одиночное поле + выпадающий список известных значений. Значение в input —
   * это и есть сохраняемое значение (ручной ввод работает как раньше). */
  function attachChoicePicker(inp, fld, warn) {
    var groups = choiceGroupsFor(fld.kind);
    if (!groups.length) return null;
    var sel = buildChoiceSelect(groups, { placeholder: T('cfg.select.picker', '＋ известное значение…') });
    sel.onchange = function () {
      if (!sel.value) return;
      inp.value = sel.value;
      sel.value = '';
      inp.dispatchEvent(new Event('input'));
      setUnknownWarn(warn, fld, inp.value);
      inp.focus();
    };
    return sel;
  }

  function fieldRow(fld) {
    var wrap = document.createElement('div');
    wrap.className = 'cfg-field';

    var lbl = document.createElement('div');
    lbl.className = 'lbl';
    var b = document.createElement('b');
    b.textContent = T(fld.labelKey, fld.label);
    var key = document.createElement('span');
    key.className = 'key';
    key.textContent = fld.key;
    lbl.appendChild(b);
    lbl.appendChild(key);
    wrap.appendChild(lbl);

    if (fld.desc) {
      var d = document.createElement('div');
      d.className = 'desc';
      d.textContent = T(fld.descKey, fld.desc);
      wrap.appendChild(d);
    }

    if (fld.type === 'readonly') {
      var ro = document.createElement('div');
      ro.className = 'desc';
      ro.textContent = tokenSet
        ? T('cfg.token.set', 'токен задан (значение скрыто)')
        : T('cfg.token.unset', 'токен не задан — панель работает только на чтение (изменения запрещены). Задайте токен: susanin-agent config set web_token <секрет>');
      wrap.appendChild(ro);
      return wrap;
    }

    if (fld.type === 'token') {
      /* web_token: значение write-only (GET его не отдаёт). Пустое поле =
       * «не менять»; «Сбросить» = снять токен (сохранить web_token=). */
      var tinp = document.createElement('input');
      tinp.type = 'password';
      tinp.dataset.key = fld.key;
      tinp.autocomplete = 'new-password';
      tinp.placeholder = tokenSet
        ? T('cfg.token.phSet', '(задан — оставьте пустым, чтобы не менять)')
        : T('cfg.token.phEmpty', '(пусто — доступ без пароля)');
      wrap.appendChild(tinp);
      var tclr = document.createElement('button');
      tclr.type = 'button';
      tclr.className = 'btn btn-sm';
      tclr.textContent = T('cfg.token.clear', 'Сбросить');
      tclr.title = T('cfg.token.clearTip', 'Снять токен (сохранить web_token=)');
      tclr.onclick = function () {
        tinp.value = '';
        tinp.dataset.clear = '1';
        toast(T('cfg.token.clearToast', 'Токен будет снят после «Сохранить раздел»'), true);
      };
      wrap.appendChild(tclr);
      return wrap;
    }

    var raw = fileValue(fld.key);
    var present = raw !== undefined;
    var val = present ? raw : '';

    if (fld.type === 'bool') {
      var sw = document.createElement('label');
      sw.className = 'switch';
      var cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = present ? val === '1' : fld.def === '1';
      cb.dataset.key = fld.key;
      /* bool можно безопасно создать: 0/1 всегда валидны. Раньше ключ,
       * которого ещё нет в старом susanin.conf (например release_check),
       * был заблокирован и не реагировал на переключатель. */
      if (!present && !fld.creatable) cb.disabled = true;
      var track = document.createElement('span');
      track.className = 'track';
      var thumb = document.createElement('span');
      thumb.className = 'thumb';
      track.appendChild(thumb);
      sw.appendChild(cb);
      sw.appendChild(track);
      wrap.appendChild(sw);
      if (!present) wrap.appendChild(missingTag());
    } else if (fld.type === 'select') {
      var sel = document.createElement('select');
      sel.dataset.key = fld.key;
      if (!present) {
        var placeholderOpt = document.createElement('option');
        placeholderOpt.value = '';
        placeholderOpt.textContent = T('cfg.select.missing', '— {label} —', { label: missingLabel() });
        placeholderOpt.selected = true;
        placeholderOpt.disabled = true;
        sel.appendChild(placeholderOpt);
        /* Ключа нет — оставляем выбор доступным: при сохранении он будет создан. */
      }
      /* Вариант — строка или {value,label}: в конфиг уходит value, в списке
       * показывается label (AY: значение 'ay', подпись человекочитаемая). */
      var optValues = [];
      (fld.options || []).forEach(function (opt) {
        var ov = (opt && typeof opt === 'object') ? opt.value : opt;
        var ol = (opt && typeof opt === 'object') ? (opt.label || opt.value) : opt;
        optValues.push(ov);
        var o = document.createElement('option');
        o.value = ov;
        o.textContent = ol;
        if (present && ov === val) o.selected = true;
        sel.appendChild(o);
      });
      if (present && optValues.indexOf(val) < 0) {
        var custom = document.createElement('option');
        custom.value = val;
        custom.textContent = T('cfg.select.notInList', '{value} (нет в списке)', { value: val });
        custom.selected = true;
        sel.appendChild(custom);
      }
      wrap.appendChild(sel);
    } else if (isChipKind(fld.kind)) {
      /* ifacelist: набор чипов с порядком (drag&drop и ← / →), кнопка «＋» с
       * известными интерфейсами и ручной ввод. container.value — строка
       * «через запятую», её и читает saveTab (как у обычного input). */
      var box = document.createElement('div');
      box.className = 'chips-box';
      box.dataset.key = fld.key;
      box.value = val;
      chipList(fld, val, box);
      wrap.appendChild(box);
      if (!present) wrap.appendChild(missingTag());
    } else {
      var inp = document.createElement('input');
      inp.type = fld.type === 'password' ? 'password' : (fld.type === 'number' ? 'number' : 'text');
      inp.dataset.key = fld.key;
      if (fld.key === 'ay_key') {
        /* Секрет не отдаётся (ay_key в GET всегда пустой) — значение никогда
         * не подставляем, только подсказываем, задан ли ключ в конфиге. */
        inp.value = '';
        inp.autocomplete = 'new-password';
        inp.placeholder = ayKeySet
          ? T('cfg.ay_key.phSet', '(задан — оставьте пустым, чтобы не менять)')
          : T('cfg.ay_key.phEmpty', '(не задан)');
      } else if (val) inp.value = val;
      else if (!present && fld.def) inp.value = fld.def;
      else inp.placeholder = present
        ? T('cfg.inp.empty', '(пусто)')
        : T('cfg.inp.newHere', 'нет в файле — впишите значение, ключ будет создан');

      if (isChoiceKind(fld.kind)) {
        /* Одиночное поле с подсказками (iface/table/mark/path): значение
         * вводится как раньше, рядом — список известных значений. */
        var row = document.createElement('div');
        row.className = 'choice-row';
        row.appendChild(inp);
        var warn1 = unknownWarn();
        fld._warn = warn1;
        var picker = attachChoicePicker(inp, fld, warn1);
        if (picker) row.appendChild(picker);
        wrap.appendChild(row);
        wrap.appendChild(warn1);
        setUnknownWarn(warn1, fld, val);
      } else {
        wrap.appendChild(inp);
      }
      /* Поле без ключа в файле оставляем доступным: сервер создаст ключ, если
       * значение не пустое (пустые строки в конфиг не дописываем). */
      if (fld.kind || fld.noZero) attachValidation(inp, fld);
      /* ay_key — write-only: его отсутствие в файле уже показано плейсхолдером
       * «(не задан)», отдельная пометка «нет в файле» только мешает. */
      if (!present && fld.key !== 'ay_key') wrap.appendChild(missingTag());
    }

    return wrap;
  }

  function saveTab(tab, bodyEl) {
    var pairs = [];
    var invalidField = null, n = 0;
    var newToken = null, clearToken = false;

    function push(key, val) { pairs.push([key, val]); n++; }

    tab.groups.forEach(function (g) {
      /* Профиль: сохраняем группу, только если задано имя ИЛИ профиль уже есть
       * в файле (иначе пустые блоки profileN_* не создаём). Имя ищем по
       * префиксу группы, а не по позиции поля: состав полей может меняться. */
      var nameKey = null;
      g.fields.forEach(function (fld) {
        if (/^profile[1-9][0-9]*_name$/.test(fld.key)) nameKey = fld.key;
      });
      if (nameKey) {
        var nl = bodyEl.querySelector('[data-key="' + nameKey + '"]');
        var nv = nl ? String(nl.value || '').trim() : '';
        var anyPresent = g.fields.some(function (fld) { return fileValue(fld.key) !== undefined; });
        if (!nv && !anyPresent) return;
      }

      g.fields.forEach(function (fld) {
        var el = bodyEl.querySelector('[data-key="' + fld.key + '"]');
        if (!el) return;
        if (fld.type === 'token') {
          if (el.value) { push(fld.key, el.value); newToken = el.value; }
          else if (el.dataset.clear === '1') { push(fld.key, ''); clearToken = true; }
          return;
        }
        if (fld.type === 'readonly') return;
        if (el.disabled) return;
        if (el.classList && el.classList.contains('invalid')) { invalidField = fld; return; }
        var v = el.type === 'checkbox' ? (el.checked ? '1' : '0')
                                       : String(el.value == null ? '' : el.value);
        /* Чиповый список: строка собирается из чипов, но формат всё равно
         * проверяем — сервер отвергнет мусор, лучше сказать сразу. */
        if (isChipKind(fld.kind) && v && !isValidFormat(fld, v)) { invalidField = fld; return; }
        /* Ключа нет в файле — создаём только с непустым значением. */
        if (fileValue(fld.key) === undefined && v === '') return;
        push(fld.key, v);
      });
    });

    if (invalidField) {
      toast(T('cfg.err.badFormat', 'Проверьте формат поля «{label}»',
              { label: T(invalidField.labelKey, invalidField.label) }), false);
      return;
    }
    if (!n) {
      toast(T('cfg.err.nothing', 'Нечего сохранять — все поля раздела пустые/отсутствуют в файле'), false);
      return;
    }

    var body = new URLSearchParams();
    pairs.forEach(function (p) { body.append(p[0], p[1]); });

    fetch(API_URL, {
      method: 'POST',
      headers: authHeaders({ 'Content-Type': 'application/x-www-form-urlencoded' }),
      body: body.toString()
    }).then(function (r) {
      if (!r.ok) {
        /* 403 = панель в режиме «только чтение» (web_token не задан). */
        if (r.status === 403) {
          throw new Error(T('err.readonly', 'панель только для чтения: задайте токен — ' +
                          'susanin-agent config set web_token <секрет>, затем susanin restart'));
        }
        if (r.status === 401) throw new Error(T('err.token', 'нужен токен (обновите страницу с ?token=…)'));
        return r.text().then(function (t) {
          var msg = (t || '').trim();
          try { var j = JSON.parse(msg); if (j && j.error) msg = j.error; } catch (e) {}
          throw new Error(msg || ('HTTP ' + r.status));
        });
      }
      return r.json();
    }).then(function (r) {
      if (r && r.ok) {
        /* web_token — write-only: после смены запоминаем/снимаем локально,
         * иначе следующий же запрос уйдёт со старым токеном. */
        try {
          if (newToken) localStorage.setItem('susanin_token', newToken);
          else if (clearToken) localStorage.removeItem('susanin_token');
        } catch (e) {}
        if (r.skipped && r.skipped.length) {
          /* Часть ключей сервер не принял — не показываем «Сохранено» молча. */
          toast(T('cfg.save.skipped', 'Сохранено, но не приняты ключи: {keys}',
                  { keys: r.skipped.join(', ') }), false);
        } else {
          toast(T('cfg.save.ok', 'Сохранено, конфиг перечитан агентом (SIGHUP)'), true);
        }
        return loadConfig();
      }
      toast(T('cfg.save.error', 'Ошибка сохранения: {err}',
              { err: (r && r.error) || T('cfg.save.unknown', 'неизвестно') }), false);
    }).catch(function (e) {
      toast(T('cfg.save.error', 'Ошибка сохранения: {err}', { err: e.message }), false);
    });
  }

  /* --- Susanin.Keenetic.AY (закрытый VPN-транспорт) ---------------------
   *
   * Блок рисуется в группе с флагом ay (VPN / Egress → сразу после «Тоннеля»).
   * Статус: GET /api/ay -> state/transport/error; действия: POST /api/ay
   * (state=connect|disconnect). Пока открыта вкладка, статус опрашивается раз
   * в 2 с; таймер снимается при перерисовке панели и смене вкладки
   * (renderPane -> ayStopPoll). Любой fetch заканчивается .catch: без конфига
   * и при 401/403 блок просто остаётся с прочерком, панель не падает. */

  var AY_URL = '/api/ay';
  var AY_POLL_MS = 2000;
  var ayTimer = null;      /* id таймера опроса статуса */
  var aySeq = 0;           /* «поколение» отрисовки: старые ответы не применяем */
  var ayView = null;       /* элементы текущего блока статуса */
  var ayStatus = null;     /* последний ответ GET /api/ay */
  var ayBusy = false;      /* запрос connect/disconnect в полёте */
  var ayBusyAction = '';
  var ayErrText = '';      /* ошибка последнего действия (в блоке под кнопкой) */
  var ayKeySet = false;    /* ay_key_set из GET /api/config */

  function ayTransport(st) { return !!(st && Number(st.transport)); }

  function ayStopPoll() {
    if (ayTimer !== null) { window.clearTimeout(ayTimer); ayTimer = null; }
    aySeq++;               /* ответы ранее запущенных запросов уже не нужны */
    ayView = null;
  }

  function aySchedule() {
    if (!ayView || ayTimer !== null) return;
    ayTimer = window.setTimeout(function () {
      ayTimer = null;
      ayRefresh().then(aySchedule);
    }, AY_POLL_MS);
  }

  function ayStartPoll() {
    if (!ayView) return;
    ayRefresh();
    aySchedule();
  }

  /* Общая обработка неуспешного ответа: 401/403 — понятные подсказки, иначе
   * текст из JSON/тела ответа (как в saveTab). */
  function ayFailResponse(r) {
    if (r.status === 403) {
      return Promise.reject(new Error(T('err.readonly', 'панель только для чтения: задайте токен — ' +
        'susanin-agent config set web_token <секрет>, затем susanin restart')));
    }
    if (r.status === 401) {
      return Promise.reject(new Error(T('err.token', 'нужен токен (обновите страницу с ?token=…)')));
    }
    return r.text().then(function (t) {
      var msg = (t || '').trim();
      try { var j = JSON.parse(msg); if (j && j.error) msg = j.error; } catch (e) {}
      throw new Error(msg || ('HTTP ' + r.status));
    });
  }

  function ayRefresh() {
    var seq = aySeq;
    var view = ayView;
    if (!view) return Promise.resolve();
    return fetch(AY_URL, { cache: 'no-store', headers: authHeaders() }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    }).then(function (st) {
      if (seq !== aySeq || ayView !== view) return;   /* панель перерисована */
      ayApply(st);
    }).catch(function () {
      if (seq !== aySeq || ayView !== view) return;
      if (!ayStatus) ayApply(null);   /* 401/403/сеть: прочерк вместо статуса */
    });
  }

  function ayStateLabel(state) {
    switch (state) {
      case 'connected': return T('cfg.ay.state.connected', 'подключено');
      case 'connecting': return T('cfg.ay.state.connecting', 'подключение…');
      case 'offline': return T('cfg.ay.state.offline', 'нет связи');
      case 'stopped': return T('cfg.ay.state.stopped', 'остановлен');
      case 'disabled': return T('cfg.ay.state.disabled', 'выключен');
    }
    return state || '—';
  }

  /* Цвет точки — как у индикатора SUSANIN: зелёная/жёлтая/красная, серая для
   * остановленного/неизвестного состояния. */
  function ayDotClass(state) {
    if (state === 'connected') return 'dot ok';
    if (state === 'connecting') return 'dot warn';
    if (state === 'offline') return 'dot err';
    return 'dot';
  }

  function ayApply(st) {
    var v = ayView;
    if (!v) return;
    ayStatus = st;
    var state = (st && st.state) ? String(st.state) : '';
    var err = ayErrText || (st && st.error ? String(st.error) : '');

    if (!st) {
      /* Статус ещё не прочитан (или API недоступен) — не врём про транспорт. */
      v.dot.className = 'dot';
      v.stateEl.textContent = '—';
      v.btn.textContent = (ayBusy && ayBusyAction === 'connect')
        ? T('cfg.ay.connecting', 'Подключение…')
        : T('cfg.ay.connect', 'Подключиться');
      v.btn.disabled = ayBusy;
    } else if (!ayTransport(st)) {
      /* Сборка без закрытого транспорта: действие невозможно. */
      v.dot.className = 'dot';
      v.stateEl.textContent = T('cfg.ay.noTransport', 'транспорт не входит в сборку');
      v.btn.textContent = T('cfg.ay.noTransport', 'транспорт не входит в сборку');
      v.btn.disabled = true;
    } else {
      v.dot.className = ayDotClass(state);
      v.stateEl.textContent = ayStateLabel(state);
      if (ayBusy && ayBusyAction === 'connect') {
        v.btn.textContent = T('cfg.ay.connecting', 'Подключение…');
      } else {
        v.btn.textContent = (state === 'connected' || state === 'connecting')
          ? T('cfg.ay.disconnect', 'Отключиться')
          : T('cfg.ay.connect', 'Подключиться');
      }
      v.btn.disabled = ayBusy;
    }

    if (err) {
      v.err.textContent = T('cfg.ay.error', 'ошибка: {err}', { err: err });
      v.err.hidden = false;
    } else {
      v.err.textContent = '';
      v.err.hidden = true;
    }
  }

  /* Разметка блока: подсказка, строка статуса (.dot + текст), кнопка и мелкая
   * строка ошибки. Ссылки на элементы лежат в ayView — их обновляет ayApply;
   * при перерисовке панели ayView сбрасывается (renderPane -> ayStopPoll). */
  function renderAyBlock() {
    var box = document.createElement('div');
    box.className = 'cfg-ay';

    var tip = document.createElement('div');
    tip.className = 'cfg-ay-tip muted';
    tip.textContent = T('cfg.ay.tip',
      'Закрытый VPN-транспорт: адрес сервера и ключ сохраняются при подключении, отдельное «Сохранить раздел» не нужно.');
    box.appendChild(tip);

    var bar = document.createElement('div');
    bar.className = 'cfg-ay-bar';

    var stat = document.createElement('div');
    stat.className = 'cfg-ay-status';
    var dot = document.createElement('span');
    dot.className = 'dot';
    var stateEl = document.createElement('span');
    stateEl.className = 'cfg-ay-state';
    stateEl.textContent = '—';
    stat.appendChild(dot);
    stat.appendChild(stateEl);

    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-sm cfg-ay-btn';
    btn.textContent = T('cfg.ay.connect', 'Подключиться');
    btn.onclick = ayRun;

    bar.appendChild(stat);
    bar.appendChild(btn);

    var err = document.createElement('div');
    err.className = 'cfg-ay-err err';
    err.hidden = true;

    box.appendChild(bar);
    box.appendChild(err);

    ayView = { root: box, dot: dot, stateEl: stateEl, btn: btn, err: err };
    return box;
  }

  /* Поля берём из DOM: ay_server и ay_key — единственные с такими ключами. */
  function ayInputs() {
    var srv = body.querySelector('[data-key="ay_server"]');
    var key = body.querySelector('[data-key="ay_key"]');
    return {
      server: srv ? String(srv.value || '').trim() : '',
      key: key ? String(key.value || '') : '',
      keyEl: key
    };
  }

  function aySetBusy(action) {
    ayBusy = !!action;
    ayBusyAction = action || '';
    ayApply(ayStatus);
  }

  function ayFail(e) {
    ayErrText = (e && e.message) ? e.message : T('err.unknown', 'ошибка');
    ayApply(ayStatus);
    toast(T('cfg.ay.toast.fail', 'Ошибка: {err}', { err: ayErrText }), false);
  }

  function ayPostState(state) {
    var b = new URLSearchParams();
    b.append('state', state);
    return fetch(AY_URL, {
      method: 'POST',
      headers: authHeaders({ 'Content-Type': 'application/x-www-form-urlencoded' }),
      body: b.toString()
    }).then(function (r) {
      if (!r.ok) return ayFailResponse(r);
      return r.json();
    }).then(function (res) {
      if (res && res.ok === false) throw new Error((res && res.error) || T('err.unknown', 'ошибка'));
      return res;
    });
  }

  function aySaveServer(pairs) {
    var b = new URLSearchParams();
    pairs.forEach(function (p) { b.append(p[0], p[1]); });
    return fetch(API_URL, {
      method: 'POST',
      headers: authHeaders({ 'Content-Type': 'application/x-www-form-urlencoded' }),
      body: b.toString()
    }).then(function (r) {
      if (!r.ok) return ayFailResponse(r);
      return r.json();
    }).then(function (res) {
      if (res && res.ok === false) throw new Error((res && res.error) || T('err.unknown', 'ошибка'));
      if (res && res.skipped && res.skipped.length) {
        throw new Error(T('cfg.save.skipped', 'Сохранено, но не приняты ключи: {keys}',
                          { keys: res.skipped.join(', ') }));
      }
      return res;
    });
  }

  function ayConnect() {
    var inp = ayInputs();
    var pairs = [];
    /* Пустые поля не отправляем: пустой ay_key = «не менять сохранённый»,
     * пустой ay_server не должен затирать уже настроенный сервер. */
    if (inp.server) pairs.push(['ay_server', inp.server]);
    if (inp.key) pairs.push(['ay_key', inp.key]);

    ayErrText = '';
    aySetBusy('connect');
    var saved = pairs.length ? aySaveServer(pairs) : Promise.resolve(null);
    saved.then(function () {
      return ayPostState('connect');
    }).then(function () {
      /* Ключ сохранён сервером и больше не отдаётся: чистим поле, чтобы
       * пустое значение означало «не менять». */
      if (inp.key && inp.keyEl) {
        ayKeySet = true;
        inp.keyEl.value = '';
        inp.keyEl.placeholder = T('cfg.ay_key.phSet', '(задан — оставьте пустым, чтобы не менять)');
      }
      toast(T('cfg.ay.toast.connect', 'Подключение запущено'), true);
    }).catch(ayFail).then(function () {
      aySetBusy('');
      ayRefresh();
    });
  }

  function ayDisconnect() {
    ayErrText = '';
    aySetBusy('disconnect');
    ayPostState('disconnect').then(function () {
      toast(T('cfg.ay.toast.disconnect', 'Отключение запущено'), true);
    }).catch(ayFail).then(function () {
      aySetBusy('');
      ayRefresh();
    });
  }

  function ayRun() {
    if (ayBusy) return;
    if (ayStatus && !ayTransport(ayStatus)) return;   /* транспорт не входит в сборку */
    var state = ayStatus && ayStatus.state;
    if (state === 'connected' || state === 'connecting') ayDisconnect();
    else ayConnect();
  }

  /* --- Установка AY на удалённый сервер (кнопка «Установить») ------------
   *
   * POST /api/ay/install запускает на роутере фоновую задачу (SSH на сервер,
   * передача набора, install-vps.sh [--docker], запись настроек и SIGHUP), а
   * панель опрашивает GET /api/ay/install: состояние, шаг, хвост журнала.
   * Пароль живёт только в поле формы до нажатия «Установить»; в журнал и в
   * состояние задачи он не попадает. Ключ сервера в ответе не отдаётся —
   * задача сама пишет его в конфиг, панель показывает только «ключ задан». */

  var AYI_URL = '/api/ay/install';
  var AYI_POLL_MS = 1200;
  var ayiEls = null;
  var ayiTimer = null;
  var ayiPolling = false;
  var ayiT0 = 0;          /* начало нашей задачи: старые статусы игнорируем */
  var ayiFinished = false;
  var ayiOp = 'install';  /* install | update | remove */

  function ayiParts() {
    if (ayiEls) return ayiEls;
    var root = $('ay-install');
    if (!root) return null;
    ayiEls = {
      root: root,
      title: root.querySelector('.modal-head h3'),
      hint: root.querySelector('.ay-install-hint'),
      addr: $('ay-install-addr'),
      pass: $('ay-install-pass'),
      docker: $('ay-install-docker'),
      err: $('ay-install-err'),
      log: $('ay-install-log'),
      status: $('ay-install-status'),
      cancel: $('ay-install-cancel'),
      go: $('ay-install-go'),
      close: $('ay-install-close')
    };
    return ayiEls;
  }

  /* Имя хоста без порта/скобок в нижнем регистре — проверка «тот же сервер». */
  function ayiHost(s) {
    s = String(s == null ? '' : s).trim().toLowerCase();
    var m = s.match(/^\[([^\]]+)\](?::\d+)?$/);
    if (m) return m[1];
    m = s.match(/^([^:]+):\d+$/);
    if (m) return m[1];
    return s;
  }

  function ayiSameServer(a, b) {
    var ha = ayiHost(a), hb = ayiHost(b);
    return !!ha && ha === hb;
  }

  function ayiErr(msg) {
    var e = ayiParts();
    if (!e) return;
    if (msg) { e.err.textContent = msg; e.err.hidden = false; }
    else { e.err.textContent = ''; e.err.hidden = true; }
  }

  function ayiSetFormBusy(on) {
    var e = ayiParts();
    if (!e) return;
    e.addr.disabled = !!on;
    e.pass.disabled = !!on;
    e.docker.disabled = !!on;
    e.go.hidden = !!on;
    e.cancel.textContent = on ? T('cfg.ay.install.close', 'Закрыть')
                              : T('memo.cancel', 'Отмена');
  }

  function ayiShowLog(text) {
    var e = ayiParts();
    if (!e) return;
    if (!text) { e.log.hidden = true; e.log.textContent = ''; return; }
    e.log.hidden = false;
    e.log.textContent = text;
    e.log.scrollTop = e.log.scrollHeight;
  }

  function ayiStepText(step) {
    var map = {
      queued: T('cfg.ay.install.step.queued', 'подготовка…'),
      precheck: T('cfg.ay.install.step.precheck', 'проверка набора на роутере…'),
      ssh: T('cfg.ay.install.step.ssh', 'вход на сервер по SSH…'),
      probe: T('cfg.ay.install.step.probe', 'проверка сервера (архитектура, Docker)…'),
      upload: T('cfg.ay.install.step.upload', 'передача набора на сервер…'),
      install: T('cfg.ay.install.step.install', 'установка на сервере…'),
      remove: T('cfg.ay.install.step.remove', 'удаление на сервере…'),
      collect: T('cfg.ay.install.step.collect', 'чтение ключа и проверка службы…'),
      apply: T('cfg.ay.install.step.apply', 'настройка роутера…'),
      done: T('cfg.ay.install.step.done', 'готово')
    };
    return map[step] || step || '';
  }

  function ayiStopPoll() {
    if (ayiTimer !== null) { window.clearTimeout(ayiTimer); ayiTimer = null; }
    ayiPolling = false;
  }

  function ayiSchedule() {
    if (!ayiPolling) return;
    ayiTimer = window.setTimeout(function () {
      ayiTimer = null;
      ayiPoll().then(ayiSchedule);
    }, AYI_POLL_MS);
  }

  function ayiGet() {
    return fetch(AYI_URL, { cache: 'no-store', headers: authHeaders() }).then(function (r) {
      if (!r.ok) return ayFailResponse(r);
      return r.json();
    });
  }

  function ayiPoll() {
    return ayiGet().then(function (st) {
      if (!st) return;
      if (st.state === 'running' || st.running) {
        ayiSetFormBusy(true);
        ayiErr('');
        ayiParts().status.textContent = ayiStepText(st.step);
        ayiShowLog(st.log || '');
        return;
      }
      if (ayiFinished) return;
      /* Итог предыдущей задачи не наш: started старше нашего запуска. */
      if (st.started && ayiT0 && st.started < ayiT0 - 2) return;
      if (st.state === 'ok') { ayiFinished = true; ayiStopPoll(); ayiOk(st); }
      else if (st.state === 'error') { ayiFinished = true; ayiStopPoll(); ayiFailed(st); }
      else if (st.state === 'idle' && ayiT0 &&
               Math.floor(Date.now() / 1000) - ayiT0 > 20) {
        ayiFinished = true;
        ayiStopPoll();
        ayiFailed({ message: T('cfg.ay.install.noStart',
          'задача установки не запустилась — проверьте журнал веб-панели') });
      }
    }).catch(function (e) {
      /* Сеть/токен: опрос не рвём, показываем текст и пробуем снова. */
      ayiErr(e && e.message ? e.message : T('err.unknown', 'ошибка'));
    });
  }

  function ayiOk(st) {
    var e = ayiParts();
    if (!e) return;
    ayiSetFormBusy(true);
    e.go.hidden = true;
    e.cancel.textContent = T('cfg.ay.install.close', 'Закрыть');
    e.status.textContent = ayiOp === 'remove'
      ? T('cfg.ay.install.ok.remove',
          'Готово: служба удалена с сервера, AY на роутере очищен.')
      : ayiOp === 'update'
        ? T('cfg.ay.install.ok.update',
            'Готово: набор обновлён, служба перезапущена, настройки прежние.')
        : T('cfg.ay.install.ok',
            'Готово: служба установлена, настройки применены. Туннель подключается.');
    ayiShowLog(st.log || '');
    toast(ayiOp === 'remove'
      ? T('cfg.ay.install.okToast.remove', 'AY удалён с сервера')
      : ayiOp === 'update'
        ? T('cfg.ay.install.okToast.update', 'AY обновлён')
        : T('cfg.ay.install.okToast', 'AY установлен и подключён'), true);
    /* Поля AY и статус подключения перечитываем из агента; после перерисовки
     * возвращаемся к разделу AY, чтобы результат был перед глазами. */
    loadConfig().then(function () {
      var g = document.querySelector('.cfg-group--ay');
      if (g && g.scrollIntoView) g.scrollIntoView({ block: 'center' });
    });
  }

  function ayiFailed(st) {
    var e = ayiParts();
    if (!e) return;
    ayiSetFormBusy(false);
    e.go.textContent = T('cfg.ay.install.retry', 'Повторить');
    e.go.hidden = false;
    e.status.textContent = '';
    ayiErr((st && st.message) || (ayiOp === 'remove'
      ? T('cfg.ay.install.fail.remove', 'удаление не удалось')
      : T('cfg.ay.install.fail', 'установка не удалась')));
    ayiShowLog(st && st.log ? st.log : '');
  }

  function ayiOpen(mode) {
    var e = ayiParts();
    if (!e) return;
    ayiOp = (mode === 'update' || mode === 'remove') ? mode : 'install';
    e.root.hidden = false;
    e.pass.value = '';
    e.addr.value = '';
    e.docker.checked = false;
    /* Обновление и удаление относятся к текущему серверу — подставляем его. */
    if (ayiOp !== 'install') {
      e.addr.value = ayiHost(ayInputs().server || String(fileValue('ay_server') || ''));
    }
    if (e.title) {
      e.title.textContent = ayiOp === 'update'
        ? T('cfg.ay.install.title.update', 'Обновление Susanin.Keenetic.AY на сервере')
        : ayiOp === 'remove'
          ? T('cfg.ay.install.title.remove', 'Удаление Susanin.Keenetic.AY с сервера')
          : T('cfg.ay.install.title', 'Установка Susanin.Keenetic.AY на сервер');
    }
    if (e.hint) {
      e.hint.innerHTML = ayiOp === 'update'
        ? T('cfg.ay.install.hint.update.html',
            'Роутер подключится к серверу по SSH и переустановит набор AY: бинарник обновится, служба перезапустится. Ключ и конфиг на сервере сохраняются, настройки роутера не меняются. Пароль нужен только для обновления и не сохраняется.')
        : ayiOp === 'remove'
          ? T('cfg.ay.install.hint.remove.html',
              'Роутер подключится к серверу по SSH, остановит и удалит службу AY, её бинарник, ключ и конфиг. На роутере AY будет отключён, поля «Сервер» и «Ключ» очищены. Пароль нужен только для удаления и в настройках не сохраняется.')
          : T('cfg.ay.install.hint.html',
              'Роутер подключится к серверу по SSH, поставит на него службу AY и сам заполнит раздел «Susanin.Keenetic.AY». Пароль нужен только для установки и в настройках не сохраняется. Сервер — Linux x86-64 (Debian/Ubuntu, Fedora/Rocky/Alma/CentOS, Arch); Docker — если уже установлен.');
    }
    {
      var dlab = e.docker.parentNode;
      if (dlab && dlab.style) dlab.style.display = (ayiOp === 'remove') ? 'none' : '';
    }
    e.go.textContent = ayiOp === 'update'
      ? T('cfg.ay.install.go.update', 'Обновить')
      : ayiOp === 'remove'
        ? T('cfg.ay.install.go.remove', 'Удалить')
        : T('cfg.ay.install.go', 'Установить');
    e.go.hidden = false;
    ayiErr('');
    ayiShowLog('');
    e.status.textContent = '';
    ayiFinished = false;
    ayiT0 = 0;
    ayiSetFormBusy(false);
    /* Задача могла уже идти (запущена из другой вкладки) — показать прогресс. */
    ayiGet().then(function (st) {
      if (st && (st.state === 'running' || st.running)) {
        ayiPolling = true;
        ayiPoll().then(ayiSchedule);
      }
    }).catch(function () { /* статуса нет — просто форма */ });
    e.addr.focus();
  }

  function ayiClose() {
    var e = ayiParts();
    if (e) e.root.hidden = true;
    ayiStopPoll();
    if (e) e.pass.value = '';
  }

  function ayiGo() {
    var e = ayiParts();
    if (!e || ayiPolling) return;
    var addr = e.addr.value.trim();
    var pass = e.pass.value;
    var cur = ayInputs().server;          /* поле «Сервер (адрес/имя)» сейчас */
    var saved = fileValue('ay_server');

    ayiErr('');
    if (!addr) {
      ayiErr(T('cfg.ay.install.needAddr',
        'Укажите адрес сервера и порт SSH (например 192.0.2.10:22)'));
      return;
    }
    if (!pass) {
      ayiErr(T('cfg.ay.install.needPass', 'Укажите пароль root на сервере'));
      return;
    }
    if (ayiOp === 'install' &&
        (ayiSameServer(addr, cur) || ayiSameServer(addr, saved))) {
      ayiErr(T('cfg.ay.install.same',
        'Такой сервер уже настроен в разделе AY — укажите другой адрес.'));
      return;
    }
    if (ayiOp === 'remove' && !window.confirm(T('cfg.ay.install.confirmRemove',
        'Удалить службу AY с сервера? Ключ и конфиг на сервере будут удалены, настройки AY на роутере очищены.'))) {
      return;
    }
    ayiT0 = Math.floor(Date.now() / 1000);
    ayiFinished = false;
    ayiSetFormBusy(true);
    e.status.textContent = T('cfg.ay.install.step.queued', 'подготовка…');
    var b = new URLSearchParams();
    b.append('op', ayiOp);
    b.append('addr', addr);
    b.append('password', pass);
    b.append('docker', e.docker.checked ? '1' : '0');
    b.append('lang', (window.I18N && window.I18N.lang) || 'ru');
    e.pass.value = '';                     /* пароль в DOM больше не держим */
    fetch(AYI_URL, {
      method: 'POST',
      headers: authHeaders({ 'Content-Type': 'application/x-www-form-urlencoded' }),
      body: b.toString()
    }).then(function (r) {
      if (!r.ok) return ayFailResponse(r);
      return r.json();
    }).then(function (res) {
      if (res && res.ok === false)
        throw new Error((res && res.error) || T('err.unknown', 'ошибка'));
      ayiPolling = true;
      ayiPoll().then(ayiSchedule);
    }).catch(function (err) {
      ayiSetFormBusy(false);
      ayiErr(err && err.message ? err.message : T('err.unknown', 'ошибка'));
    });
  }

  (function ayiBind() {
    var e = ayiParts();
    if (!e) return;
    e.go.onclick = ayiGo;
    e.cancel.onclick = ayiClose;
    e.close.onclick = ayiClose;
    e.root.addEventListener('click', function (ev) {
      if (ev.target === e.root) ayiClose();
    });
    e.addr.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') { ev.preventDefault(); ayiGo(); }
    });
    e.pass.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') { ev.preventDefault(); ayiGo(); }
    });
  })();

  function ayInstallOpen(op) { ayiOpen(op); }

  /* Закладка со своим готовым блоком (view): блок живёт в index.html, при
   * смене закладки возвращается в скрытый контейнер, чтобы не потерять обработчики. */
  var statusEl = $('view-status');
  var statusHome = statusEl ? statusEl.parentNode : null;

  /* --- подвкладки внутри раздела (сейчас только «Профили») -------------- */

  var activeSubId = {};   /* id раздела -> id активной подвкладки */

  function isSubGroup(g) { return g && g.profile; }

  /* Профиль «не задан»: нет имени и ни одного ключа profileN_* в файле. */
  function profileUnset(n) {
    var nameKey = 'profile' + n + '_name';
    var nv = fileValue(nameKey);
    if (nv !== undefined && String(nv).trim() !== '') return false;
    var any = false;
    TABS.forEach(function (t) {
      t.groups.forEach(function (g) {
        if (g.profile !== n) return;
        g.fields.forEach(function (fld) { if (fileValue(fld.key) !== undefined) any = true; });
      });
    });
    return !any;
  }

  function ensureSubId(tab) {
    if (!tab.subnav || !tab.subnav.length) return null;
    var known = tab.subnav.some(function (s) { return s.id === activeSubId[tab.id]; });
    if (!known) activeSubId[tab.id] = tab.subnav[0].id;
    return activeSubId[tab.id];
  }

  function renderSubNav(tab) {
    var activeId = ensureSubId(tab);
    var row = document.createElement('div');
    row.className = 'cfg-subnav';
    row.setAttribute('role', 'tablist');
    tab.subnav.forEach(function (s) {
      var unset = !!(s.profile && profileUnset(s.profile));
      var label = s.profile ? T('subnav.profile', 'Профиль {n}', { n: s.profile }) : s.label;
      var b = document.createElement('button');
      b.type = 'button';
      /* Кликабельная закладка: активная заметно выделена (CSS .cfg-subtab.active).
       * Пометку «не задан» делаем приглушённым текстом внутри кнопки, а не
       * частью подписи — чтобы пустой профиль не выглядел «мёртвой» кнопкой. */
      b.className = 'cfg-subtab' + (s.id === activeId ? ' active' : '')
                                  + (unset ? ' unset' : '');
      b.setAttribute('data-subtab', s.id);
      b.setAttribute('role', 'tab');
      b.setAttribute('aria-selected', s.id === activeId ? 'true' : 'false');
      b.title = unset
        ? T('cfg.subnav.unsetTip', 'Профиль {n} не задан — нажмите, чтобы настроить', { n: s.profile })
        : T('cfg.subnav.configure', 'Настроить {label}', { label: label });
      b.textContent = label;
      if (unset) {
        var note = document.createElement('span');
        note.className = 'cfg-subtab-note';
        note.textContent = T('cfg.subnav.unsetNote', 'не задан');
        b.appendChild(note);
      }
      b.onclick = function () {
        if (activeSubId[tab.id] === s.id) return;
        activeSubId[tab.id] = s.id;
        renderPane(tab);   /* перерисовываем блок: только поля этого профиля */
      };
      row.appendChild(b);
    });
    return row;
  }

  /* Подпись группы: ключ выводится из раздела и порядка группы
   * (grp.<tabId>.<index>); группы профилей подписаны отдельным ключом. */
  function groupLabel(tab, g) {
    if (g.profile) return T('grp.profile', 'Профиль {n}', { n: g.profile });
    if (!g.title) return '';
    var idx = tab.groups.indexOf(g);
    return T('grp.' + tab.id + '.' + idx, g.title);
  }

  function renderGroup(g, tab) {
    var group = document.createElement('div');
    group.className = 'cfg-group' + (g.bordered ? ' cfg-group--ay' : '');
    if (g.title) {
      var gt = document.createElement('div');
      gt.className = 'cfg-group-title';
      var gtLabel = document.createElement('span');
      gtLabel.className = 'cfg-group-name';
      gtLabel.textContent = groupLabel(tab, g);
      gt.appendChild(gtLabel);
      /* Рядом с заголовком «Susanin.Keenetic.AY» — кнопка установки службы
       * на удалённый сервер (по SSH, по желанию — в Docker). */
      if (g.ay) {
        /* Все три кнопки — одной группой у правого края заголовка. */
        var ayActs = document.createElement('span');
        ayActs.className = 'cfg-ay-actions';
        var inst = document.createElement('button');
        inst.type = 'button';
        inst.className = 'btn btn-sm btn-outline cfg-ay-install';
        inst.textContent = T('cfg.ay.install', 'Установить');
        inst.title = T('cfg.ay.install.tip',
          'Установить службу AY на удалённый сервер по SSH');
        inst.onclick = function () { ayInstallOpen('install'); };
        ayActs.appendChild(inst);
        /* Сервер уже настроен — рядом доступны обновление набора и удаление
         * службы с сервера (тот же диалог, другой режим). */
        if (String(fileValue('ay_server') || '').trim()) {
          var upd = document.createElement('button');
          upd.type = 'button';
          upd.className = 'btn btn-sm btn-outline cfg-ay-install';
          upd.textContent = T('cfg.ay.install.update', 'Обновить');
          upd.title = T('cfg.ay.install.update.tip',
            'Переустановить набор сервера AY на текущем сервере');
          upd.onclick = function () { ayInstallOpen('update'); };
          ayActs.appendChild(upd);

          var del = document.createElement('button');
          del.type = 'button';
          del.className = 'btn btn-sm btn-outline cfg-ay-install';
          del.textContent = T('cfg.ay.install.remove', 'Удалить');
          del.title = T('cfg.ay.install.remove.tip',
            'Остановить и удалить службу AY на сервере, очистить настройки AY на роутере');
          del.onclick = function () { ayInstallOpen('remove'); };
          ayActs.appendChild(del);
        }
        gt.appendChild(ayActs);
      }
      group.appendChild(gt);
    }
    g.fields.forEach(function (fld) { group.appendChild(fieldRow(fld)); });
    /* Группа закрытого транспорта: после полей — статус, кнопка, ошибка. */
    if (g.ay) group.appendChild(renderAyBlock());
    return group;
  }

  function tabLabel(tab) { return T('tab.' + tab.id + '.label', tab.label); }

  function renderPane(tab) {
    /* Снимаем опрос статуса AY: старый блок сейчас исчезнет вместе с body. */
    ayStopPoll();
    if (statusEl) { statusEl.hidden = true; statusHome.appendChild(statusEl); }
    body.innerHTML = '';

    var head = document.createElement('div');
    head.className = 'cfg-pane-head';

    var title = document.createElement('div');
    title.className = 'cfg-pane-title';
    title.textContent = tabLabel(tab);
    head.appendChild(title);

    if (!confValues) {
      var err = document.createElement('span');
      err.className = 'cfg-pane-note err';
      err.textContent = T('cfg.err.unread', 'не удалось прочитать конфиг');
      head.appendChild(err);
    }

    body.appendChild(head);

    if (tab.view && statusEl) {
      statusEl.hidden = false;
      body.appendChild(statusEl);
      return;
    }

    if (tab.note) {
      var note = document.createElement('div');
      note.className = 'cfg-pane-extra';
      note.textContent = T('tab.' + tab.id + '.note', tab.note);
      body.appendChild(note);
    }

    if (tab.placeholder) {
      var ph = document.createElement('div');
      ph.className = 'cfg-placeholder';
      ph.textContent = T('tab.' + tab.id + '.placeholder', tab.placeholder);
      body.appendChild(ph);
      return;
    }

    if (tab.subnav && tab.subnav.length) {
      var activeId = ensureSubId(tab);
      tab.groups.forEach(function (g) {
        if (isSubGroup(g)) return;
        body.appendChild(renderGroup(g, tab));
        if (tab.subnavAfterGroup && g.title === tab.subnavAfterGroup)
          body.appendChild(renderSubNav(tab));
      });
      var shown = tab.groups.filter(function (g) {
        return isSubGroup(g) && String(g.profile) === activeId.replace(/^p/, '');
      });
      /* Пустой профиль: одна понятная подсказка вместо «мёртвой» формы.
       * Поля НЕ блокируем — профиль можно завести с нуля. */
      var sub = tab.subnav.filter(function (s) { return s.id === activeId; })[0];
      if (sub && sub.profile && profileUnset(sub.profile)) {
        var hint = document.createElement('div');
        hint.className = 'cfg-profile-hint';
        hint.textContent = T('cfg.profile.hint',
          'Профиль {n} не задан — впишите имя, чтобы включить ' +
          '(остальные поля станут активными). Поля ниже можно заполнять уже сейчас.',
          { n: sub.profile });
        body.appendChild(hint);
      }
      shown.forEach(function (g) { body.appendChild(renderGroup(g, tab)); });
    } else {
      tab.groups.forEach(function (g) { body.appendChild(renderGroup(g, tab)); });
    }

    var save = document.createElement('div');
    save.className = 'cfg-save';
    var btn = document.createElement('button');
    btn.className = 'btn btn-outline';
    btn.textContent = T('cfg.save.btn', 'Сохранить раздел');
    btn.title = T('cfg.save.tip', 'POST /api/config — правит только поля, у которых есть значение в файле');
    btn.onclick = function () { saveTab(tab, body); };
    var hint = document.createElement('span');
    hint.className = 'muted';
    hint.style.fontSize = '12px';
    hint.textContent = T('cfg.save.hint', 'сохраняются только поля, присутствующие в текущем конфиге');
    save.appendChild(btn);
    save.appendChild(hint);
    body.appendChild(save);

    takeSnapshot();

    /* На вкладке с блоком AY — опрос статуса раз в 2 с (до перерисовки/смены
     * вкладки; таймер снимает ayStopPoll в начале этого же renderPane). */
    ayStartPoll();
  }

  /* --- «грязная» форма: перед сменой языка предупреждаем о потере ввода --- */

  var baseline = {};

  function fieldValue(el) {
    if (el.type === 'checkbox') return el.checked ? '1' : '0';
    return String(el.value == null ? '' : el.value);
  }

  function takeSnapshot() {
    baseline = {};
    var els = body.querySelectorAll('[data-key]');
    for (var i = 0; i < els.length; i++) {
      baseline[els[i].getAttribute('data-key')] = fieldValue(els[i]);
    }
  }

  function isDirty() {
    var els = body.querySelectorAll('[data-key]');
    for (var i = 0; i < els.length; i++) {
      var k = els[i].getAttribute('data-key');
      if (baseline[k] !== fieldValue(els[i])) return true;
    }
    return false;
  }

  function tabById(id) { return TABS.filter(function (t) { return t.id === id; })[0]; }

  var activeTabId = TABS[0].id;

  function selectTab(id) {
    activeTabId = id;
    Array.prototype.forEach.call(nav.children, function (btn) {
      btn.classList.toggle('active', btn.getAttribute('data-tab') === id);
    });
    var tab = tabById(id);
    if (tab) renderPane(tab);
  }

  TABS.forEach(function (tab, i) {
    var btn = document.createElement('button');
    btn.className = 'cfg-tab' + (i === 0 ? ' active' : '');
    btn.setAttribute('data-tab', tab.id);
    btn.textContent = tabLabel(tab);
    btn.onclick = function () { selectTab(tab.id); };
    nav.appendChild(btn);
  });

  /* Смена языка: переписываем подписи закладок и перерисовываем активную
   * панель (схема остаётся прежней — меняются только строки словаря). */
  function relabel() {
    Array.prototype.forEach.call(nav.children, function (btn) {
      var tab = tabById(btn.getAttribute('data-tab'));
      if (tab) btn.textContent = tabLabel(tab);
    });
    var tab = tabById(activeTabId);
    if (tab) renderPane(tab);
  }

  function loadConfig() {
    return fetch(API_URL, { cache: 'no-store', headers: authHeaders() }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    }).then(function (data) {
      confValues = data.params || {};
      tokenSet = !!data.token_set;
      ayKeySet = !!data.ay_key_set;
    }).catch(function () {
      confValues = null;
      tokenSet = false;
      ayKeySet = false;
    }).then(function () {
      selectTab(activeTabId);
    });
  }

  window.susaninOpenTab = selectTab;

  /* Пользователь сменил язык при несохранённых правках — спрашиваем. Отказ
   * возвращает селектор на прежний язык (см. i18n.set). */
  if (window.I18N) {
    window.I18N.beforeChange = function () {
      if (!isDirty()) return true;
      return window.confirm(T('cfg.confirm.langDirty',
        'В разделе есть несохранённые изменения — они будут потеряны. Переключить язык?'));
    };
  }
  document.addEventListener('susanin:lang', relabel);

  /* --- Предупреждение после обновления: серверную часть AY надо обновить ----
   * В 0.5.10 в пакеты AY добавлена случайная добивка; в сторону клиента она
   * появляется только после переустановки набора на сервере. Окно показываем
   * один раз на версию агента (запоминаем в localStorage), если выбран
   * egress_type=ay. */
  function aySrvWarnClose() {
    var m = $('ay-srvwarn');
    if (!m) return;
    var ver = m.getAttribute('data-ver') || '';
    if (ver) {
      try { localStorage.setItem('susanin_ay_srvwarn', ver); } catch (e) {}
    }
    m.hidden = true;
  }

  function aySrvWarnShow(ver) {
    var m = $('ay-srvwarn');
    if (!m) return;
    m.setAttribute('data-ver', ver || '');
    m.hidden = false;
  }

  function aySrvWarnMaybe() {
    if (!confValues || confValues.egress_type !== 'ay') return;
    if (!$('ay-srvwarn')) return;
    /* Показываем окно, только если сервер реально не подтвердил v2
     * (старая серверная часть). Версию агента для этого не используем. */
    fetch('/api/ay', { cache: 'no-store', headers: authHeaders() })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        if (!d || d.state !== 'connected' || d.v2) return;
        fetch('/api/status', { cache: 'no-store', headers: authHeaders() })
          .then(function (r) { return r.ok ? r.json() : null; })
          .then(function (s) {
            var ver = (s && s.version) || '';
            try {
              if (ver && localStorage.getItem('susanin_ay_srvwarn') === ver) return;
            } catch (e) {}
            aySrvWarnShow(ver);
          })
          .catch(function () { aySrvWarnShow(''); });
      })
      .catch(function () {});
  }

  (function aySrvWarnBind() {
    var m = $('ay-srvwarn');
    if (!m) return;
    var ok = $('ay-srvwarn-ok');
    var x = $('ay-srvwarn-close');
    if (ok) ok.onclick = aySrvWarnClose;
    if (x) x.onclick = aySrvWarnClose;
    m.addEventListener('click', function (ev) {
      if (ev.target === m) aySrvWarnClose();
    });
  })();

  function bootConfig() {
    if (window.location.hash === '#status') selectTab('status');
    loadConfig().then(aySrvWarnMaybe);
  }
  if (window.I18N && window.I18N.ready) window.I18N.ready(bootConfig);
  else bootConfig();

  /* /api/choices приходит асинхронно (запрос делает app.js). Если панель
   * успела отрисоваться раньше — перерисуем активную закладку, чтобы в полях
   * появились подсказки. Ответ пришёл раньше отрисовки — ничего не делаем:
   * поля сразу построятся с подсказками. */
  document.addEventListener('susanin:choices', function () {
    if (confValues) selectTab(activeTabId);
  });
})();
