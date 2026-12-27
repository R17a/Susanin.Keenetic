# Susanin.Keenetic — технические детали

> Техническая часть, вынесенная из [README.md](../README.md): как устроен агент,
> списки доменов, интеграции (OpenConnect, qWDTT, XRay, приоритеты Keenetic),
> профили маршрутизации, веб-панель, установка, CLI, сборка и параметры
> `susanin.conf`.
>
> Краткий обзор проекта, требования и быстрый старт — в [README.md](../README.md).

## Как это устроено (кратко)

- **Смотрим на соединения, а не на содержимое.** Программа читает
  `/proc/net/nf_conntrack` — там видно состояние TCP, сколько пакетов и байт
  ушло и пришло, метки.
- **Правила фильтрации.** Своя цепочка `SUSANIN` в mangle PREROUTING (после
  правил Keenetic). Нужные адреса помечаются через `CONNMARK`/`MARK` и уходят
  в отдельную таблицу маршрутизации (по умолчанию `100`; номер должен быть
  маленьким — busybox `ip` не понимает большие). Адреса хранятся в наборах
  ipset `susanin_{test,ok}_{tcp,udp}`.
- **Таймеры.** Проверки идут по расписанию: FAST 1 с, SOFT 1 с, JUDGE 1 с,
  HEALTH 5 с. «Зависшие» соединения удаляются из conntrack, чтобы клиент
  подключился заново — уже через VPN. Пороги взяты из проекта Susanin.MikroTik.

### Наборы адресов (ipset)

Программа хранит адреса в наборах ipset. Команда `status` показывает, сколько
адресов в каждом наборе (блок «ipset sizes»):

| Набор | Что содержит |
|---|---|
| `susanin_ok_tcp` / `susanin_ok_udp` | подтверждённые адреса — идут через VPN (TCP и UDP/QUIC учатся отдельно) |
| `susanin_test_tcp` / `susanin_test_udp` | адреса, которые сейчас проверяются через VPN |
| `susanin_ok_net` | диапазоны (CIDR) из `vpn_always.txt` |
| `susanin_never` | адреса «всегда напрямую» из `vpn_never.txt` |

Пример: `susanin_ok_tcp = 2682` — столько адресов подтверждено и идёт через VPN.


## Домены, которые всегда через VPN

Для заведомо заблокированных сервисов (например, Claude/Anthropic) обучение не
нужно — их можно указать вручную. Список задаётся файлом
`/opt/susanin/etc/vpn_always.txt` (по одной записи на строку: домен, `*.домен`,
IPv4, CIDR или мягкая запись `?домен`).

Программа сама замечает изменения (перезапуск не нужен): она находит адреса
доменов и добавляет их в наборы `susanin_ok_{tcp,udp}` — все TCP/UDP-соединения
с этими адресами сразу идут через VPN. Мягкие записи (`?домен`) в наборы не
попадают: они работают иначе, см. пункт ниже. Подробности:

- путь по умолчанию — `/opt/susanin/etc/vpn_always.txt` (поле
  `vpn_always_file` в конфиге; если файла нет — функция выключена);
- файл перечитывается каждые `vpn_always_interval` (по умолчанию `300` сек),
  адреса обновляются; правки применяются сразу, без перезапуска;
- убрали домен из файла — его адреса снимутся при следующем обновлении (то, что
  уже подтверждено обучением, останется в обычном кэше);
- поддомен указывается отдельной строкой (`sub.example.com`);
- **`*.example.com`** — домен и поддомены: берутся адреса самого домена и
  «пробного» поддомена. Если у поддомена свой отдельный адрес — его найдёт
  обучение (или добавьте `sub.example.com` отдельной строкой);
- **`?example.com` (и `?*.example.com`) — мягкая запись**: список не резолвит
  такое имя и не ставит пин в VPN, поэтому по умолчанию соединения идут напрямую.
  Дальше решает обычное обучение: если прямой путь деградировал (SYN-потери,
  DPI-RST, stall), агент заворачивает адрес в туннель, а когда прямой путь снова
  живой — снимает. От жёсткой записи отличие ровно в отсутствии предварительного
  пина; от `vpn_never` — в том, что VPN не запрещён. Смысл — направление,
  которое должно идти напрямую, но с VPN-фолбэком на случай блокировки.
  Мягкую запись `ru_guard_direct` не запирает «навсегда» (см. таблицу настроек):
  `.ru`-домену остаётся путь в VPN;
- префикс `?` поддерживает **только** `vpn_always.txt`: в `vpn_never.txt` строка
  с ним не разбирается движком и игнорируется (`diagnose.sh` отмечает её
  отдельно);
- если домен есть и в `vpn_always.txt`, и в `vpn_never.txt` (или зоны
  пересекаются, например `*.keenetic.ru` и `forum.keenetic.ru`), приоритет у
  «напрямую»; в лог пишется предупреждение;
- поддерживается только IPv4 (A-записи); диапазоны (`a.b.c.d/n`) добавляются как
  есть; DNS-сервер берётся из `/etc/resolv.conf` или из поля `vpn_always_dns`;
- готовый список идёт в комплекте (`vpn_always.txt`) и ставится в
  `/opt/susanin/etc/vpn_always.txt` **только если файла ещё нет** — при
  установке и обновлении ваш список **не перезаписывается**, но может
  **дополняться** новыми записями из сборки (merge; существующие не удаляются).
  Дополнение выключается флагом `--keep-lists` (см. «Установка / обновление»).
  Проверить: `sh /opt/susanin/tools/susanin.sh status` покажет домены.

## Домены, которые всегда НАПРЯМУЮ (never VPN)

Обратный список — то, что **никогда** не должно идти через VPN (например, свой
прокси на сервере в РФ). Файл `/opt/susanin/etc/vpn_never.txt` (домен, IP или
CIDR), по умолчанию пустой. Поддерживается **`*.example.com`** — домен и все
поддомены (как в `vpn_always.txt`). Префикс мягкой записи **`?` здесь не
поддерживается**: строку `?example.com` движок не разбирает как запись и
игнорирует — «мягко» имеет смысл только у `vpn_always.txt`. Если домен есть в
обоих списках — приоритет у «напрямую», в лог пишется предупреждение.

Программа находит адреса доменов и кладёт их в набор `susanin_never`. В цепочке
`SUSANIN` для этого набора стоит `RETURN` **до** правил пометки, поэтому такие
адреса не попадают в `ok`/`test` и всегда идут напрямую. Если адрес ошибочно
попал в VPN-кэш — уберите его командой
`sh /opt/susanin/tools/susanin.sh reset <ip|домен>` (синоним — `forget`).

## OpenConnect VPN на том же роутере

Если на роутере работает **OpenConnect-сервер** (ocserv), его клиенты ходят через
интерфейсы `oc0`, `oc1`, … (по одному на клиента), поэтому в конфиг добавляется
шаблон **`oc+`**, а не конкретный `oc0`. Установщик находит сервер и спрашивает:

```
[susanin] OpenConnect server detected. Add its clients (oc+) to routing? [y/N, или флаг --with-oc]:
```

Ответьте `y` (или `yes`), либо передайте `--with-oc`; `discover`/`rescan` дальше
держат `oc+` сами, пока сервер жив. Что делает установщик при согласии:

- добавляет `oc+` **в конец** `lan_interfaces` (порядок важен: первый интерфейс
  используется для DNS-снифинга и резолва `vpn_always`);
- добавляет подсеть клиентов OpenConnect (например, `172.16.5.0/24`) в
  `lan_subnets` (значение берётся из `ipv4-network` в
  `/var/run/ocserv/ocserv.conf` или из адреса интерфейса);
- после этого трафик клиентов (телефон/ноутбук через OpenConnect)
  обрабатывается так же, как трафик LAN: заблокированное идёт через VPN,
  остальное — напрямую; отдельные правила NAT не нужны.

Если на телефоне через OpenConnect «сайты не открываются» и Chrome пишет
`DNS_PROBE_FINISHED_NXDOMAIN` — Android шлёт DNS на `8.8.8.8`, а сервер не
форсирует DNS в туннель. Включите `dns_hijack=1` (DNS клиентов `oc+`/`wdtt+`
уйдёт на резолвер роутера; `br0`/`br1` не затрагиваются) и перезапустите службу.
Правило ставится **заранее** шаблоном `oc+` и работает, когда телефон подключится
позже; при пропаже правил агент вернёт их сам. Адреса из приватных сетей
(10/8, 172.16/12, 192.168/16) не перехватываются, чужие DNAT-правила не трогаются.

## XRay (VLESS-REALITY) как egress для Susanin.Keenetic

Susanin.Keenetic может выносить помеченный трафик в Xray — режим `egress_type=tproxy`
(альтернатива VPN-интерфейсу из «Других подключений»). Логика Susanin.Keenetic та же
(`vpn_always` + автообучение), меняется только egress:

- **TCP:** `nat REDIRECT` помеченных соединений → Xray `dokodemo-door`
  (`followRedirect`) → VLESS/REALITY;
- **UDP:** релей в самом демоне (`TPROXY` приём + SOCKS5 `UDP ASSOCIATE` к
  локальному Xray `socks`, `udp:true`).

Требуется бинарь Xray и конфиг клиента (Xray в поставку не входит —
скачивается отдельно, ~29 МБ):
```sh
# 1) вместе с установкой: любой способ, флаг --with-xray(-tproxy)
sh bootstrap.sh --with-xray --yes                       # tar-архив
wget -qO- https://raw.githubusercontent.com/R17a/Susanin.Keenetic/main/install.sh \
  | sh -s -- --ipk --with-xray-tproxy                    # пакет .ipk
# 2) вручную: xray/xray.<arch> из репозитория -> /opt/sbin/xray, chmod +x,
#    sha256 сверить с xray/SHA256SUMS
cp /opt/susanin/etc/xray-tproxy.json.example /opt/susanin/etc/xray-tproxy.json
```
В `.ipk` есть `xray-egress.sh`, init-скрипт `S93xray-tproxy` и шаблон
`share/xray-tproxy.json.example`; самого бинаря Xray в пакете нет (он большой и
нужен только для этого режима) — установщик скачивает его из репозитория и
проверяет SHA256; сеть недоступна — подскажет, куда положить файл вручную.
Включение/выключение боевого режима (ключи `egress_type=tproxy`, `udp_relay=1`
и т.д. выставляются автоматически):
```sh
sh /opt/susanin/tools/xray-egress.sh enable     # ok/vpn_always -> XRay
sh /opt/susanin/tools/xray-egress.sh restart    # перезапуск только Xray+агента
sh /opt/susanin/tools/xray-egress.sh disable    # обратно в DIRECT
```
TCP/UDP проверяются безопасным тестом одного адреса:
`xray-egress.sh run 1.1.1.1 both` (см. [XRAY.md](XRAY.md)).

> Обычный режим (`egress_type=interface`, VPN из «Других подключений», `nwg*`)
> сохранён и не изменён. XRay и XKeen одновременно использовать не нужно; для
> XRay используйте встроенный tproxy-режим Susanin.Keenetic.
>
> **Резервный путь «интерфейс → Xray» делается штатно, средствами движка:** в
> `egress_interface` добавляется кандидат `tproxy` (например
> `egress_interface=nwg1,tproxy`) — см. таблицу полей конфига ниже. Отдельный
> внешний наблюдатель (`egress-failover.sh`) в поставку **не входит** и не нужен:
> два механизма одновременно конфликтуют. Если очень нужен ручной «аварийный»
> переключатель — он остаётся в репозитории как dev-инструмент.

### Транспорт через CDN (Cloudflare): VLESS + WebSocket + TLS

Когда IP сервера забанен целиком — с домашней линии не отвечает **ни один** порт
(проверка: `curl -o /dev/null -w '%{http_code} connect=%{time_connect}\n' http://IP/`
даёт `000 connect=0.000000`, при живом `https://ya.ru/` → `302`), — прямой
VLESS/REALITY перестаёт работать, и смена порта не помогает. Обход: поставить перед
сервером Cloudflare и ходить на IP Cloudflare, а не на адрес сервера.

```
роутер (VLESS+WS+TLS) -> Cloudflare edge :443 -> origin nginx :443 /ws -> Xray 127.0.0.1:10000
```

Origin-часть (на сервере): Xray слушает только `127.0.0.1:10000` (inbound
`vless` + `network: ws`, `path: /ws`, `decryption: none`), nginx отдельным
`server`-блоком по `server_name` проксирует `/ws` в него с `Upgrade`/`Connection`
и `proxy_read_timeout 3600s`. Корень отдаётся `404`, чтобы не палить сайт.
Режим SSL/TLS в Cloudflare — **Full** (origin-сертификат может быть самоподписанным).

Четыре вещи, без которых схема не работает (проверено на живом инциденте):

1. **`mux` обязателен.** Каждое TCP-соединение из LAN — это отдельный TLS+WS
   хендшейк до края Cloudflare (RTT 150+ мс). Одна страница открывает 30–60
   соединений, и MT7621 (2 ядра) не успевает: часть хендшейков отменяется.
   Признаки: `cat /proc/loadavg` даёт 5–8 на простое, в
   `/opt/susanin/var/xray.log` идёт поток `operation was canceled` и
   `failed to find an available destination`, на ПК висит даже
   `https://ifconfig.me`. Лечение — в outbound добавить
   `"mux": {"enabled": true, "concurrency": 8}`.
   Замер на канале 28 Мбит/с: без mux 14.6 Мбит/с, с mux 19.9 Мбит/с.

2. **Имя CDN-фронта не должно разрешаться в забаненный IP.** Старый A-рекорд
   живёт в кэше до 86400 с (сутки), и Xray уходит на мёртвый адрес
   (`dial tcp <старый IP>:443: i/o timeout`). Надёжнее не править конфиг Xray,
   а прибить имя статической записью Keenetic:
   ```sh
   ndmc -c "ip host vpn.example.dev 104.21.52.16"
   nslookup vpn.example.dev        # должен вернуть адрес Cloudflare
   ```
   Тогда при смене адреса Cloudflare правится одна строка, Xray перезапускать не нужно.

3. **UDP через Cloudflare не проходит** — он проксирует только TCP (HTTP/WS).
   Звонки в Telegram и UDP-релей работать не будут; сообщения и веб — работают.
   `quic_block=1` при этом обязателен, иначе браузер уходит в HTTP/3 мимо туннеля
   и страница висит.

4. **SSH через Cloudflare не проксируется.** Административный доступ к серверу —
   только через консоль провайдера (или VPN). Планировать это заранее: без консоли
   сервер после инцидента не починить.

Диагностика по слоям (сверху вниз, каждая проверка отвечает на свой вопрос):
```sh
# 1) жив ли origin вообще
curl -s -o /dev/null -w '%{http_code}\n' https://vpn.example.dev/     # 404 = блок nginx жив
curl -s -o /dev/null -w '%{http_code}\n' https://vpn.example.dev/ws   # 400 = отвечает Xray
# 2) проходит ли WebSocket (ожидается 101)
curl -s -o /dev/null -w '%{http_code}\n' -H 'Upgrade: websocket' -H 'Connection: Upgrade' \
  -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
  https://vpn.example.dev/ws
# 3) работает ли egress Xray с самого роутера (не зависит от tproxy)
curl -x socks5h://127.0.0.1:1080 -m25 -so /dev/null -w '%{http_code}\n' https://ifconfig.me
# 4) только после (3) поднимать tproxy: susanin start
```
Если `(3)` даёт `000` — проблема в транспорте/сервере, и включать Susanin нельзя:
он честно заворачивает LAN в нерабочий egress, и получается «интернета нет».

## Вместе с qWDTT_Server_Keenetic

qWDTT поднимает серверные туннели `wdtt0`/`wdttraw0` и NAT-ит клиентов сетей
`10.66.66.0/24` / `10.70.66.0/16` «по источнику». Чтобы проекты не мешали друг
другу:

- `wdtt0`/`wdttraw0` не должны попадать в `lan_interfaces`/`lan_subnets` и уж
  тем более в `egress_interface` — они внесены в `discover_exclude` (по
  умолчанию `wdtt0,wdttraw0,tun0,tap0`);
- VPN-подсеть Susanin.Keenetic (`egress_address`) не должна пересекаться с сетями qWDTT
  (пример безопасного набора: Susanin.Keenetic `10.8.1.0/24`, qWDTT `10.66.66.0/24`);
- один решающий механизм на клиента: клиентами qWDTT Susanin.Keenetic не занимается (у
  них свой NAT), а LAN-клиенты идут через Susanin.Keenetic.

`diagnose.sh` обнаруживает qWDTT (интерфейсы, цепочки, хук) и предупреждает о
конфликтах.

### Если клиенты qWDTT должны идти через Susanin.Keenetic

По умолчанию Susanin.Keenetic клиентами qWDTT **не занимается** (это
совместимость, а не интеграция). Если нужно завернуть их в свой egress,
включите штатную поддержку «LAN-серверов»:

```sh
# /opt/susanin/etc/susanin.conf
lan_server_interfaces=wdtt0,wdttraw0
mss_clamp=pmtu          # обязательно: туннель 1280-в-1280 иначе упрётся в PMTU
sh /opt/susanin/tools/susanin.sh rescan    # перенесёт wdtt* в lan_interfaces
sh /opt/susanin/tools/susanin.sh restart
```

Что важно знать:

- это **двойной туннель**: клиент qWDTT → сервер qWDTT → Susanin.Keenetic → VPN.
  Скорость будет ниже, а `mss_clamp` (`pmtu` или `mss_clamp_lan=1`) обязателен —
  без него крупные пакеты не пройдут и страницы будут открываться частично;
- `ipv6_block` и `quic_block` действуют только на интерфейсы из
  `lan_interfaces` — на клиентов qWDTT они не распространяются;
- политики Keenetic (`ip rule` 100–107 с `fwmark 0xffffaXX` → таблицы
  4096/4098/4100/4102) могут перебивать нашу метку — проверьте
  `ip rule show` и `ip route show table 4096` при подключённом клиенте;
- обратно: `lan_server_interfaces=` (пусто) + `rescan` возвращает прежнее
  поведение «не трогаем клиентов qWDTT».

`diagnose.sh` различает эти случаи: если `wdtt*` попали в `lan_interfaces`
именно из-за `lan_server_interfaces`, предупреждения «уберите wdtt*» не будет —
вместо него проверяется `mss_clamp`.

## Профили маршрутизации (экспериментально)

Кроме адаптивного обучения, можно задать **статические профили**: список
(домены / IP / CIDR) принудительно уходит в **свой** туннель, со своими меткой и
таблицей маршрутизации. Это отдельный слой поверх Susanin.Keenetic (своя цепочка
`SUSANIN_PROFILES`, свои метки/таблицы), по умолчанию **выключен**.

Профилей может быть несколько (до `CFG_MAX_PROFILES = 4`). В `susanin.conf` они
задаются повторяющимися ключами с индексом `1..4`: `profile1_*`, `profile2_*`, …
Профиль включается, только если задан `profileN_name`; всё остальное для него —

| Ключ | Смысл | По умолчанию |
|---|---|---|
| `profileN_name` | имя профиля (включает его); `[a-z0-9_]` | — |
| `profileN_egress` | интерфейс(ы) туннеля через запятую; берётся первый живой | — |
| `profileN_list` | файл списка (домены / *.домены / IP / CIDR, по строке; `?домен` не поддерживается) | — |
| `profileN_geo_url` | ссылка на скачиваемый CIDR-список; кэш в `var/profiles/` | — |
| `profileN_auto` | автообучение: подтверждённые адреса из диапазона профиля пинятся в его набор | `0` |
| `profileN_table` | номер таблицы маршрутизации | `201..204` по индексу |
| `profileN_mark` | fwmark профиля | `0x40000000,0x08000000,0x04000000,0x02000000` |

Пример на два профиля (разные списки → разные туннели):
```
profile1_name=cdn
profile1_egress=nwg1
profile1_list=/opt/susanin/etc/profiles/cdn.txt

profile2_name=social
profile2_egress=nwg2
profile2_list=/opt/susanin/etc/profiles/social.txt
```
Файлы списков создаются вручную: `/opt/susanin/etc/profiles/<name>.txt`
(по строке — домен, `*.домен`, IP или CIDR; `#` — комментарий). Домены резолвятся
в IP. Префикс мягкой записи `?` здесь не поддерживается: `tools/profiles.sh`
такую строку отбрасывает и сообщает об этом в выводе (смысл `?домен` — только у
`vpn_always.txt`).

Управление:
```sh
sh /opt/susanin/tools/profiles.sh up       # применить (идемпотентно)
sh /opt/susanin/tools/profiles.sh status   # что поднято (имя, egress, table, mark, записей)
sh /opt/susanin/tools/profiles.sh refresh  # перечитать списки/geo_url, не пересобирая правила
sh /opt/susanin/tools/profiles.sh down     # снять
```
Профиль можно задать и отдельным файлом
`/opt/susanin/etc/profiles.d/<имя>.conf` (те же поля). Если задан
`profile_failover=1`, агент держит таблицу профиля на первом живом туннеле из
списка. Профили поднимаются автоматически при старте демона (`S94susanin`);
если ни одного `profileN_name` нет — ничего не меняется.

Важные детали:
- адрес обрабатывается **первым совпавшим** профилем (правила идут по порядку);
- `profileN_table`/`profileN_mark` можно не задавать — берутся значения по
  умолчанию; задавайте вручную только если они уже заняты;
- список профиля задаётся ключами или файлом; автообучение (`profileN_auto`) и
  фейловер профиля (`profile_failover`) поддерживаются.

Что важно знать (обновлено для 0.4.0):

- **`reload` применяет профили** (с 0.4.0): после правки конфига или сохранения в
  панели достаточно `susanin.sh reload`; `profiles.sh up` остаётся для ручного
  применения;
- **профиль приоритетнее основной схемы** (с 0.4.0): его цепочка стоит первой в
  PREROUTING, в основной цепочке для адресов профиля ставится `RETURN`, а метка
  профиля дублируется в `CONNMARK` — адрес, выученный ранее, уходит в профиль, а
  не в основной туннель;
- **`profileN_mark` по умолчанию разные** у профилей 1–4
  (`0x40000000/0x08000000/0x04000000/0x02000000`), вручную задавать не нужно;
- **туннель профиля с MTU < 1500 требует `mss_clamp`**: ставьте `mss_clamp=pmtu`
  (или число ≤ MTU−40), иначе рукопожатие проходит, а страница «висит»;
- проверка «сработал ли профиль» — счётчик пакетов на правиле метки
  (`iptables -t mangle -vnL SUSANIN_PROFILES`): профиль ставит метку пакета, в
  `/proc/net/nf_conntrack` её не видно;
- для сервисов с ротацией адресов (Google/Gemini/Cloudflare) лучше
  `profileN_geo_url`, чем список доменов: браузер резолвит через DoH и получает
  другие IP, чем `nslookup` на роутере.

Смотрите также «Вместе с qWDTT_Server_Keenetic» и [XRAY.md](XRAY.md).

## Веб-панель (только LAN)

В агенте есть встроенный мини-HTTP-сервер — отдельный процесс `susanin-agent web`,
внешний httpd/lighttpd не нужен. По умолчанию **выключен**.

```sh
# /opt/susanin/etc/susanin.conf
web_enable=1
web_listen=192.168.1.1     # только LAN-адрес роутера, не 0.0.0.0
web_port=8087
web_token=                 # пусто = вход без пароля (доступ только из LAN)
```

```sh
sh /opt/susanin/tools/susanin.sh web restart
# затем в браузере: http://192.168.1.1:8087/
# с токеном:      http://192.168.1.1:8087/?token=ВАШ_ТОКЕН (ставит cookie)
```

Что умеет: статус (egress/health, размеры наборов, профили, память), правка
конфига, списки `vpn_always`/`vpn_never` (drag&drop и Memo-редактор всего файла),
профили, действия Reload/Rescan/Restart/Reset. Если на GitHub есть более новый
релиз, рядом с версией в шапке появляется оранжевый знак «!» с подсказкой
«Есть обновление до версии …»; клик открывает страницу релиза. Проверка идёт не
чаще `release_check_interval` (по умолчанию 12 ч), результат кэшируется в
`/opt/susanin/var/release.state`, отключается ключом `release_check=0`.
Токен сравнивается за постоянное время; `?token=` принимается только для первого
GET; без TLS — при необходимости ставьте панель за своим прокси или не
выставляйте её в недоверенный сегмент.

## Важно: «Приоритеты подключений» Keenetic и Susanin.Keenetic

Keenetic умеет сам направлять устройства и сегменты в VPN (Web →
**«Приоритеты подключений»**). Это **отдельный механизм**: его правила идут с
приоритетом 100–107, а правила Susanin.Keenetic — 2000/2001. Поэтому для клиента,
привязанного к политике Keenetic, весь трафик идёт по решению Keenetic (в VPN
или напрямую — зависит от политики), а списки и обучение Susanin.Keenetic на него
**не действуют**.

Простое правило: **у каждого клиента должен быть один «решающий» механизм.**

- Хотите, чтобы решал Susanin.Keenetic (что через VPN, что напрямую) — у клиента или
  сегмента **не должно быть назначено никакой политики** (оставьте системную
  «по умолчанию»). Это про **любую** политику: названия задаёте вы сами, и
  любая назначенная политика перекрывает Susanin.Keenetic. Например, при политике
  «только напрямую» заблокированный сайт не откроется, и Susanin.Keenetic не сможет
  завернуть его в VPN.
- Хотите «всё и всегда через VPN» — можно назначить политику Keenetic, но тогда
  списки и обучение Susanin.Keenetic для этого клиента не работают.
- Смешивать оба для одного клиента нельзя.

Проверить привязки:

```sh
ndmc -c "show running-config" | grep -i "ip policy"
```
(или Web → «Приоритеты подключений»).

Как понять по conntrack, кто управляет клиентом:
- `mark=2684xxxxx` (`0xffffaXX`) — клиент под политикой Keenetic, Susanin.Keenetic его не
  обрабатывает;
- `mark=0` или `mark=536870912` (`0x20000000`) — работает Susanin.Keenetic (напрямую или
  через VPN).

## Установка / обновление / удаление

### Пакетом Entware `.ipk` (0.4.0+, рекомендуется)

Сначала зависимости: `ca-certificates` + `wget-ssl` нужны, чтобы скачать пакет по
HTTPS (у BusyBox-wget его нет); остальное (`ipset`, `iptables`, `conntrack`)
`opkg` подтянет сам из `Depends` пакета:

```sh
opkg update && opkg install ca-certificates wget-ssl
```

**Способ 1 — установщик сам определит архитектуру и поставит пакет**:

```sh
wget -qO- https://raw.githubusercontent.com/R17a/Susanin.Keenetic/main/install.sh | sh -s -- --ipk
```

> Пакет установщик берёт из последнего релиза (`v0.4.6`) и сверяет SHA256 по
> `SHA256SUMS` из релиза. Ответ `ERROR: unknown arg: --ipk` означает, что взят
> старый скрипт (кэш или ветка до 0.4.0).

Что делает `--ipk`: определяет архитектуру Entware (`opkg print-architecture`,
нормализация `mipsel-3.4` → `mipsel` и т.д.), скачивает
`susanin-keenetic_<версия>_<arch>.ipk` из релиза в `/opt/tmp`, сверяет SHA256 по
`SHA256SUMS` из этого же релиза (не совпало — установка отменяется) и выполняет
`opkg install` (с `--force` — `opkg install --force-reinstall`).
Флаги: `--version v0.4.6` (без него — последний релиз), `--force`
(переустановить), `--yes` (без вопросов), `--arch mipsel|mips|aarch64|armv7|x86_64`
(если автоопределение не сработало), `--with-xray-tproxy` — режим VLESS/REALITY:
скачает Xray в `/opt/sbin/xray`, сверит SHA256 и положит шаблон tproxy-конфига
(см. «XRay как egress»).
С `curl` вместо `wget -qO- … | sh` — `curl -fsSL … | sh -s -- --ipk`.

```sh
# VLESS/REALITY пакетом: Xray в .ipk не входит, установщик скачает его отдельно
wget -qO- https://raw.githubusercontent.com/R17a/Susanin.Keenetic/main/install.sh \
  | sh -s -- --ipk --with-xray-tproxy
```

**Способ 2 — вручную**, если нужен контроль над файлом. Сначала посмотрите
архитектуру Entware и выберите файл:

```sh
opkg print-architecture | awk '{print $2}'
```

| Архитектура Entware | Файл из релиза |
|---|---|
| `mipsel-3.4` (MT7621: Viva, Giga, Ultra и т.п.) | `susanin-keenetic_0.4.6_mipsel-3.4.ipk` |
| `mips-3.4` | `susanin-keenetic_0.4.6_mips-3.4.ipk` |
| `aarch64-3.10` | `susanin-keenetic_0.4.6_aarch64-3.10.ipk` |
| `armv7sf-k3.2` | `susanin-keenetic_0.4.6_armv7sf-k3.2.ipk` |
| `x86-64` | `susanin-keenetic_0.4.6_x86-64.ipk` |

Скачивание, **проверка суммы и только потом установка** (подставьте свой файл из
таблицы; в имени и в URL — одна и та же версия):

```sh
mkdir -p /opt/tmp && cd /opt/tmp
wget -O susanin-keenetic_0.4.6_mipsel-3.4.ipk \
  https://github.com/R17a/Susanin.Keenetic/releases/download/v0.4.6/susanin-keenetic_0.4.6_mipsel-3.4.ipk
wget -O SHA256SUMS \
  https://github.com/R17a/Susanin.Keenetic/releases/download/v0.4.6/SHA256SUMS
sha256sum -c SHA256SUMS 2>/dev/null | grep mipsel-3.4   # ожидаем: ...: OK
opkg install susanin-keenetic_0.4.6_mipsel-3.4.ipk
susanin version && susanin status && susanin diagnose
```

Если `wget` без HTTPS (BusyBox) — вместо `wget -O …` используйте
`curl -fL -o …` с тем же адресом. Для новой версии замените `0.4.6`
(и `v0.4.6` в URL) на её номер.

Пакет ставит демон, скрипты, init-скрипты Entware, веб-панель и документацию в
`/opt/susanin`. Конфиг (`susanin.conf`), списки `vpn_always`/`vpn_never`,
состояние и профили при обновлении **не перезаписываются**; при первой установке
конфиг создаётся из `config.example.conf` — проверьте в нём `egress_interface` и
`lan_interfaces`. Обновление = `opkg install` нового `.ipk`; удаление:

> Если стоит `0.4.0.RC1.Hotfix`, opkg считает `0.4.0` **понижением**
> (`0.4.0` < `0.4.0.RC1.Hotfix`) и откажется ставить. Свежий `install.sh`
> добавляет `--force-downgrade` сам; вручную —
> `opkg install --force-downgrade susanin-keenetic_0.4.0_<arch>.ipk`.
> Альтернатива без opkg: `sh /opt/susanin/tools/susanin.sh update v0.4.0`.

```sh
opkg remove susanin-keenetic      # служба, init и правила снимаются; данные остаются
rm -rf /opt/susanin               # если нужно удалить и конфиг/списки/состояние
```

Сборка пакетов — `devtools/make-ipk.sh` (см. «Сборка»); `.ipk` прикладываются к
релизам рядом с tar-архивами.

### Скриптом (tar-архив)

Сначала поставьте нужные пакеты Entware: сертификаты и `wget-ssl` — чтобы `wget`
скачал релиз по HTTPS (у BusyBox-wget HTTPS нет), и зависимости — `ipset`,
`iptables`, `conntrack`:

```sh
opkg update && opkg install ca-certificates ipset iptables conntrack wget-ssl
```

Установка **одной строкой**: `install.sh` скачает из релиза архив под вашу
архитектуру (`susanin-keenetic-deploy-<arch>.tar.gz`), распакует, автоматически
определит LAN и VPN, затем спросит подтверждение:

```sh
wget -qO- https://raw.githubusercontent.com/R17a/Susanin.Keenetic/main/install.sh | sh
```

Либо поставьте curl и используйте его:
```sh
opkg install curl
curl -fsSL https://raw.githubusercontent.com/R17a/Susanin.Keenetic/main/install.sh | sh
```

Установка идёт с ветки `main` — это стабильная версия; установщик сам скачает
архив последнего стабильного релиза под вашу архитектуру.

Архитектура определяется автоматически по данным Entware
(`/opt/etc/entware_release`, затем фид из `/opt/etc/opkg.conf`, затем
`opkg print-architecture`, затем `uname -m` + endianness ELF-заголовка).
Дополнительные флаги:
`--arch mipsel|mips|aarch64|armv7|x86_64` (задать вручную),
`--version latest|vX.Y.Z`, `--egress <if>`, `--lan <if,if>`,
`--subnets <cidr,cidr>`, `--yes` (без подтверждений), `--force`
(перезаписать `susanin.conf`), `--no-start`, `--prefix <dir>`,
`--keep-lists` (не трогать существующие `vpn_always.txt`/`vpn_never.txt`).

Подтверждения (`[y/N]`) можно либо отвечать вручную (`y` или `yes`), либо
заранее передать `--yes` (`-y`) и не отвечать ни на что.

Установка из распакованного архива (без интернета):
```sh
sh install.sh --yes
```

Старые BusyBox (где `tar` не знает `--exclude`) — установщик `bootstrap.sh`: сам
определит arch/ядро, скачает архив и распакует только бинарник под вашу
архитектуру. Тот же `bootstrap.sh` умеет ставить пакетом (`--ipk`) и добавлять
Xray (`--with-xray`):

```sh
cd /opt/tmp
wget -qO- https://raw.githubusercontent.com/R17a/Susanin.Keenetic/main/bootstrap.sh | sh -s -- --yes
# пакетом:           sh -s -- --yes --ipk
# пакетом + Xray:    sh -s -- --yes --ipk --with-xray
# tar-архив + Xray:  sh -s -- --yes --with-xray
```
По умолчанию берётся **последний релиз** (`--channel stable`), сейчас это
`v0.4.6`; конкретную версию задаёт `--version v0.4.6`. dev-канал отключён —
тестовые архивы больше не публикуются.

Флаги: `--channel stable|dev`, `--version`, `--file`, `--url`, `--check`,
`--dry-run`, `--ipk`, `--with-xray`, `--verify`, `--tmp DIR`; остальные
(`--yes`, `--arch`, `--egress`, `--lan`, `--force`, `--deps`, `--keep-lists`)
передаются в `install.sh`.

Ваши `/opt/susanin/etc/susanin.conf`, `vpn_always.txt` и `vpn_never.txt` при
установке и обновлении **не перезаписываются**, но списки могут **дополняться**
новыми записями из сборки (merge; существующие строки не удаляются). Чтобы
обновление не касалось списков вообще, добавьте флаг `--keep-lists`:

```sh
sh /opt/susanin/tools/susanin.sh update v0.5.12 --keep-lists
sh install.sh --keep-lists          # то же для установки
```

Если на роутере есть **OpenConnect-сервер (ocserv)** и его интерфейс (`oc0`) не
в маршрутизации, установщик спросит (по-английски), добавить ли его:
`OpenConnect server detected (oc0). Add it to Susanin.Keenetic routing? [y/N]`.
Ответьте `y`; при `--yes` добавится сам.

![Susanin.Keenetic installer](images/demo.png)

**Обновление** (конфиг и состояние сохраняются):

```sh
# пакетом (если ставили .ipk):
opkg install /opt/tmp/susanin-keenetic_0.4.6_mipsel-3.4.ipk   # или opkg upgrade при включённом фиде

# скриптом (tar-архив):
sh /opt/susanin/tools/susanin.sh update          # последний релиз (latest)
sh /opt/susanin/tools/susanin.sh update 0.5.12   # конкретная версия; или `susanin update 0.5.12`

# то же, но списки vpn_always.txt / vpn_never.txt не трогать вообще:
sh /opt/susanin/tools/susanin.sh update 0.5.12 --keep-lists
```

> `susanin.sh update` сам определяет установленную версию и архитектуру, скачивает
> deploy-архив из Releases, **сохраняет** `susanin.conf`, списки и `susanin.state`,
> дописывает новые ключи/списки и перезапускает службу. Обновление `.ipk` делает
> `opkg` (данные тоже не перезаписываются).
>
> `--keep-lists` (синоним `--no-lists`) отключает только автодополнение списков:
> `vpn_always.txt` и `vpn_never.txt` остаются ровно такими, какие они есть.
> Бинарь, `tools/`, `www/` и конфиг обновляются как обычно; обратный флаг —
> `--lists` (поведение по умолчанию).

![Susanin.Keenetic uninstall](images/demo2.png)

**Удаление**:

```sh
sh /opt/susanin/tools/susanin.sh uninstall          # остановить и снять правила/автозапуск, конфиг и состояние оставить
sh /opt/susanin/tools/susanin.sh uninstall --purge  # удалить /opt/susanin полностью
```

В релизах публикуются архивы `susanin-keenetic-deploy-<arch>.tar.gz`
(mipsel/mips/aarch64/armv7/x86_64) и `SHA256SUMS`.

Если нужно настроить правила вручную:
```sh
sh /opt/susanin/tools/susanin.sh install    # datapath up + setup
# либо явно:
/opt/susanin/bin/susanin-agent setup --egress nwg0 --lan br0,br1 --table 100
```

**Управление демоном:**

| Действие | Команда |
|---|---|
| Запуск | `sh /opt/susanin/tools/susanin.sh start` |
| Остановка | `sh /opt/susanin/tools/susanin.sh stop` |
| Перезапуск | `sh /opt/susanin/tools/susanin.sh restart` (веб-панель не затрагивается) |
| Веб-панель | `sh /opt/susanin/tools/susanin.sh web {start\|stop\|restart\|status}` |
| Состояние | `sh /opt/susanin/tools/susanin.sh status` (показывает `daemon:` и `web:`) |
| Лог | `sh /opt/susanin/tools/susanin.sh log` |
| Версия | `sh /opt/susanin/tools/susanin.sh version` (то же, что `susanin-agent version`) |
| Снять правила | `sh /opt/susanin/tools/susanin.sh down` |
| Убрать IP/домен из кэша | `sh /opt/susanin/tools/susanin.sh reset <ip|домен>` (синоним `forget`) |
| Обновление | `sh /opt/susanin/tools/susanin.sh update 0.5.12` (без версии — последний релиз); без правки списков — `… update 0.5.12 --keep-lists` |
| Удаление | `sh /opt/susanin/tools/susanin.sh uninstall [--purge]` |
| Добавить IP в VPN вручную | `sh /opt/susanin/tools/susanin.sh add <ip> tcp test` |

## CLI

Короткий диспетчер (симлинк `/opt/bin/susanin`, его ставит установщик):
```sh
susanin version          # точная версия сборки (то же, что susanin-agent version)
susanin status           # состояние службы, правил и таблицы
susanin check            # состояние датаплейна
susanin diagnose         # окружение, правила, списки, рекомендации
susanin report           # полный отчёт в /opt/susanin/var/report.txt
susanin restart | reload | rescan
```

Сам агент (`/opt/susanin/bin/susanin-agent`) — расширенный набор:
```
susanin-agent version
susanin-agent discover
susanin-agent setup [--egress <if>] [--lan <if,...>] [--table <n>]
susanin-agent status
susanin-agent apply [--dry-run]
susanin-agent ct-scan
susanin-agent datapath {up|down|status|flush|add|del}
susanin-agent dnsprobe <домен> [сервер] [порт]   # проверка форвардера dns_lan
susanin-agent run
susanin-agent install | uninstall
```

Отдельно только DNS-часть датаплейна (не трогая tproxy/ipset):
```sh
sh /opt/susanin/tools/datapath.sh dns-lan-up      # правила перехвата DNS клиентов
sh /opt/susanin/tools/datapath.sh dns-lan-down    # снять их (сторож гасится)
sh /opt/susanin/tools/datapath.sh dns-lan-status  # rules=N guard=on|off
```

## Сборка

Кросс-компиляция в MIPS (mipsel, static) — через WSL или Docker:

```sh
# WSL (Debian/Ubuntu):
sudo apt-get install -y gcc-mipsel-linux-gnu make file
sh devtools/wsl-build.sh            # -> build/susanin-agent.mipsel

# Docker:
docker build -f Dockerfile.cross -t susanin-build .
```

## Конфиг (важные поля)

`/opt/susanin/etc/susanin.conf`:

Длительности указываются числом без букв; единица измерения (сек / мин / ч)
написана в описании поля в самом конфиге.

| Поле | Назначение | По умолчанию |
|---|---|---|
| `egress_interface` | VPN-интерфейс(ы); несколько через запятую = фейловер + failback. Можно указать `tproxy` (синоним `xray`) — резервный путь через Xray: проверяется SOCKS-пробой, при переключении датаплейн пересобирается в tproxy-режиме | `nwg0` |
| `egress_type` | `interface` (обычный туннель) или `tproxy` (Xray VLESS+REALITY) | `interface` |
| `egress_address` | адрес(а) туннеля, по порядку с `egress_interface` | `10.8.1.1` |
| `egress_failback` / `egress_failback_debounce` | возврат на приоритетный туннель, когда он снова жив; пауза стабильности, сек | `1` / `30` |
| `lan_interfaces` / `lan_subnets` | LAN, трафик которых анализируем. При OpenConnect-сервере добавьте в конец `oc+` (`discover`/`rescan` держат его сами); серверные туннели qWDTT — в `lan_server_interfaces` | `br0,br1` |
| `routing_table` | номер таблицы (должен быть малым) | `100` |
| `ok_ttl` | срок жизни подтверждённых адресов, сек; `0` = бессрочно (не рекомендуется: наборы растут) | `21600` (6 ч) |
| `fast_syn_min_op` | сколько SYN без ответа нужно для срабатывания | `2` (`1` = быстрее) |
| `udp_min_op` | сколько неотвеченных UDP-пакетов в потоке нужно для заворота адреса в VPN. Голосовые хендшейки (Discord) дают 3 пакета с нового порта — при большом значении адрес не успевает выучиться | `3` (`0` = прежние `12`) |
| `ipset_batch` | применять ipset-операции пачкой (`ipset restore`): `1` — один fork на пачку, `0` — поштучно (поведение 0.4.3) | `1` |
| `learn_exclude_ports` | порты, где отключено быстрое обучение (сетевой шум) | `22,23,53,135,137,138,139,445,554,…` |
| `health_probe` / `health_interval` | адреса проверки туннеля и период, сек | `1.1.1.1,8.8.8.8` / `5` |
| `vpn_always_file` | файл «всегда через VPN» (нет файла = выключено) | `/opt/susanin/etc/vpn_always.txt` |
| `vpn_always_interval` | как часто перечитывать и обновлять список, сек | `300` |
| `vpn_always_dns` | DNS-сервер для списка (пусто = LAN-адрес роутера/из resolv.conf) | (пусто) |
| `vpn_always_cdn_prefix` | пинить CDN-префикс для адресов из ALWAYS (ротация edge-ов у Cloudflare); 0 = только сам адрес | `0` |
| `vpn_never_file` | файл «всегда напрямую» (нет файла = выключено) | `/opt/susanin/etc/vpn_never.txt` |
| `vpn_never_interval` | как часто перечитывать и обновлять список, сек | `300` |
| `vpn_refresh_budget_ms` | бюджет DNS-обновления списков за один проход, мс. Пока идёт refresh, главный цикл не классифицирует потоки; короткие проходы = быстрая реакция на голос/UDP. `0` = прежние 4000 | `250` |
| `ok_max_entries` | предел числа записей кэша на протокол (0 = без предела) | `4096` |
| `ok_evict_misses` | сколько подряд «сбоев» до снятия адреса из `ok` (гистерезис; 1 = сразу) | `3` |
| `dns_sniff` / `dns_sniff_iface` | зеркальный захват DNS (домен → IP); пусто = все LAN-интерфейсы. Мост захватывается через свои порты (`/sys/class/net/<br>/brif`): ответы роутера клиенту уходят портом, и сокет на самом `br*` их не видит. Сводка (`status`, `why`) печатает шаги `frames/udp53/queries/answers/parse_fail/stored`; в `disk_mode=soft` снимок сводки пишется в tmpfs | `0` / (пусто) |
| `dns_lan` | DNS клиентов LAN через туннель: `1` = DNAT udp/53 на локальный форвардер (5399); путь — SOCKS-Xray (DNS-over-TCP: UDP в `vless`+`vision` не проходит) при `egress_type=tproxy` или интерфейс туннеля при `egress_type=interface`; `0` = выключено. Правила ставятся только когда порт держит сам агент, и снимаются сторожем (`tools/dnslan-guard.sh`), если он перестал: смерть агента не оставляет LAN без DNS | `0` |
| `dns_lan_upstream` | upstream-ы форвардера через запятую (IPv4, порт 53) | `9.9.9.9` |
| `dns_lan_smart` | `1` = сначала локальный резолвер (быстро), в туннель — только если ответ пуст или подменён (`127.0.0.1`); `0` = всё через туннель | `1` |
| `dns_lan_fallback` | `1` = туннель не ответил — спросить напрямую (fail-open), `0` = отдать пусто | `1` |
| `lang` | язык сообщений журнала: `ru` | `en` | `zh`. Словари — `lang/slog.json` (RU/EN/ZH), из них собирается `src/lang_catalog.c`; переключение языка в панели передаёт `lang` агенту, поэтому файл и новые строки лога пишутся на выбранном языке. Без перевода строка остаётся русской | `ru` |
| `frozen_net_enabled` | наследование вердикта по сети (r4): N разных IP /24 подтверждены в VPN → весь префикс идёт в VPN без проб; `vpn_never` приоритетнее | `1` |
| `frozen_net_min_ips` / `frozen_net_prefix` / `frozen_net_ttl` | сколько IP сети подтвердить / длина префикса наследования / TTL префикса, сек | `3` / `24` / `86400` |
| `test_net_enabled` | быстрая агрегация на фазе TEST: N разных IP одного префикса в `test` за окно секунд → префикс коротко пинится в `susanin_ok_net` (фан-аут источника идёт в VPN сразу, не дожидаясь CONFIRMED на каждый адрес); `vpn_never` приоритетнее | `1` |
| `test_net_min_ips` / `test_net_prefix` / `test_net_window` / `test_net_ttl` | сколько IP в test / длина префикса / окно накопления серии, сек / TTL пина префикса, сек | `2` / `24` / `60` / `600` |
| `ru_guard` / `ru_guard_direct` / `ru_guard_tlds` | автообучение не заворачивает в VPN домены из списка суффиксов (антифрод банков/маркетплейсов режет чужой выход); `ru_guard_direct=1` активно держит их напрямую (пин в never, снятие чужого VPN-пина с общего IP); жёсткая запись `vpn_always` сильнее — адрес пинится в VPN; мягкая запись `?домен` guard'ом не запирается (она и не пинится заранее), так что `.ru`-домену остаётся VPN-фолбэк; нужен источник доменов — `dns_sniff=1` или `sni_sniff=1` (без имени домена guard слеп и молча не мешает обучению) | `1` / `1` / `.ru,.su,.рф,.xn--p1ai,.moscow,.xn--80adxhks,.tatar,.xn--80asehdb` |
| `udp_relay` / `udp_relay_port` | SOCKS-UDP-релей: QUIC/DNS (UDP 443 и др.) через туннель; слушает `127.0.0.1:port` | `0` / `1081` |
| `xray_min_mem_kb` | не поднимать Xray, если свободно меньше, КБ; `0` = выключено (порог 12288 на 122 МБ-роутерах блокировал подъём — регрессия 0.4.6) | `0` |
| `dns_hijack` / `dns_hijack_target` | DNAT 53 для клиентов серверных VPN (`oc+`/`wdtt+`); `br0`/`br1` не трогаются; цель пусто = LAN-адрес роутера | `0` / (пусто) |
| `ipv6_block` | блокировать IPv6 из LAN, чтобы клиенты шли по IPv4 под Susanin | `1` |
| `quic_block` | запретить QUIC (UDP 443) из LAN — приложения идут по TCP через туннель | `1` |
| `mss_clamp` / `mss_clamp_lan` | MSS-кламп: `0` / число / `pmtu`; `1` — на весь LAN-forward | `0` / `0` |
| `disk_mode` | `normal` (лог/состояние/бэкапы) или `soft` (минимум записей) | `normal` |
| `soft_state_interval` | как часто сохранять состояние в `soft`, ч (0 = никогда) | `12` |
| `web_enable` / `web_listen` / `web_port` | встроенная веб-панель: включить, LAN-адрес, порт | `0` / `192.168.1.1` / `8087` |
| `web_token` | токен панели; пусто = вход без пароля (только LAN) | (пусто) |
| `release_check` / `release_check_interval` | проверять новые релизы на GitHub и показывать «!»; период, сек (0 = не проверять) | `1` / `43200` |
| `xray_loglevel` | уровень логов Xray (`debug`/`info`/`warning`/`none`) | `warning` |

Про `learn_exclude_ports`: для этих портов отключено только **быстрое**
обучение — детект «одиночный запрос без ответа» (так выглядит сетевой шум и
сканирования), поэтому они не пополняют кэш. Потоки с ответами, которые затем
тормозят, по-прежнему обучаются. На маршрутизацию это не влияет: обрабатываются
все порты, а адреса из `vpn_always.txt` / `vpn_never.txt` и уже выученные идут
как обычно. Если заблокированный сервис работает на таком порту — добавьте его
домен/IP в `vpn_always.txt` (список не зависит от порта) или уберите порт из
`learn_exclude_ports`.

### Несколько VPN-подключений (фейловер)

Если указать несколько интерфейсов (например, `egress_interface=nwg0,nwg1`,
адреса — по порядку), программа проверяет активный туннель и при обрыве
переключает VPN-таблицу на следующий живой, разрывая соединения с VPN-меткой —
чтобы клиент подключился через живой туннель. Когда живых не осталось — всё
идёт напрямую. Источник для проверок берётся из соответствующего
`egress_address`.

### Режим `disk_mode` (сколько писать на носитель)

- `normal` — обычный режим (по умолчанию при установке на USB/флешку): ведётся
  лог-файл, состояние сохраняется раз в 5 минут, делаются бэкапы.
- `soft` — режим экономии (установщик включает его при установке во внутреннюю
  память роутера): лог-файл не ведётся, бэкапы не создаются, а состояние
  сохраняется раз в `soft_state_interval` (по умолчанию 12 часов) и при штатной
  остановке агента.

### Диагностика

Если что-то работает не так — запустите скрипт диагностики: он проверит окружение,
настройки, правила и списки, а в конце выдаст **рекомендации**:

```sh
sh /opt/susanin/tools/diagnose.sh
```

Если проблема накопительная («через сутки становится хуже», «растёт память») —
запустите суточный прогон с метриками и приложите лог:

```sh
sh /opt/susanin/tools/soak.sh &          # интервал 60 c, файл var/soak.log
tail -f /opt/susanin/var/soak.log        # Ctrl-C -> сводка с ростом КБ/ч
```

Что выявляет:

- нет `susanin-agent` или пакетов `iptables`/`ipset`/`conntrack`/`ip` — правила
  не создаются вообще;
- `egress_interface` указывает на отсутствующий VPN-интерфейс (подключение
  удалили или переименовали);
- нет цепочки `SUSANIN`, `ip rule` или `default` в таблице VPN — трафик идёт
  мимо туннеля;
- клиенты привязаны к «Приоритетам подключений» Keenetic (видны правила
  `fwmark 0xffffaXX`) — таких клиентов Susanin.Keenetic не обрабатывает;
- наборы `susanin_ok_*` пусты — автообучение не работает;
- в списках: домены без A на apex (для CDN нужны поддомены или `*.domain`),
  неразрешимые имена, конфликты `always`/`never`;
- пустой `vpn_always_dns` (резолвер из системы) — риск подмены DNS.

Для отправки полного отчёта (логи, состояние) используйте
`sh /opt/susanin/tools/report.sh`.
