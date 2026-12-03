# Командная строка: `ostp`

Относится к OSTP 0.5.0.

`ostp` — один бинарник. Без подкоманды запускает конфиг (клиент, сервер или relay). `ostp --version`, `ostp --help`, `ostp <команда> --help`.

Общий флаг: `--config ПУТЬ` (`-c`), по умолчанию `/etc/ostp/config.json` на Unix, `config.json` в текущей папке на Windows. Есть у каждой команды; `global`, можно до или после подкоманды.

Работа с файлом конфига везде, где применимо: JSON с комментариями `//` и `/* */`; запись атомарна (temp + rename); на Unix файл создаётся читаемым только root; предыдущая копия — `config.json.bak`; файл `<config>.lock` сериализует запись; `--dry-run`, где есть, печатает без записи.

**Root.** Чтение клиентского конфига и запуск клиента не требуют root. Серверу нужен root (или право занять порт); `ostp setup`, `ostp init` (запись в `/etc/ostp`), `ostp start/stop/restart`, `ostp uninstall`, `ostp overnet install`, `ostp warp register`, `ostp cert issue`, `ostp panel`, `ostp dns`, `ostp sub`, `ostp key`, `ostp manage`, `ostp log privacy` требуют root или запись в папку конфига; `ostp update` перезапускает установщик, которому нужен root; `systemctl` может спросить пароль через polkit.

**Сервис.** На Linux `ostp setup` пишет `/etc/systemd/system/ostp.service` (`/lib/systemd/system/ostp.service` считается установленным), `systemctl enable --now ostp`. Юнит запускает `ostp --config <путь>`, `Restart=always`. `ostp start/stop/restart/status` требуют юнит. На Windows и macOS сервиса нет; `start/stop/restart` падают, `status` об этом говорит. Команда, правящая серверный конфиг, применяет изменения рестартом *работающего* сервиса; остановленный остаётся остановленным; `--no-restart`, где есть, пропускает; `ostp manage` рестартует тихо и проверяет, что поднялось; с `--no-restart` ничего не рестартуется.

## Без подкоманды

`ostp` читает `--config`, затем:

- **mode server** — валидация как `ostp check`, потом сервер (`ostp-server`); hot reload `access_keys` и `server_info` каждые 5 с; печатает `[ostp] Starting server on ...`. На сервере `ostp links` печатает ссылки, а не запускает; см. ниже.
- **mode client** — клиент: локальный SOCKS5/HTTP на `socks5_bind` (по умолчанию `127.0.0.1:1088`); с `tun.enable` — TUN. `[ostp] TUN interface is up...`, когда TUN поднят. Ctrl+C останавливает.
- **mode relay** — узел relay (см. `server-config.md`, режим relay).
- файл конфига не найден — ошибка с подсказкой `ostp setup`, `ostp init`, `--config`.

## Команды

### Без подкоманды

Запуск конфига. См. выше.

### `ostp setup`

Мастер вопросов. Клиент (импорт по ссылке, локальный прокси, TUN, kill switch, mux, DNS, исключения) или сервер (адрес, число ключей, генерация, outbound, панель, ...); на Linux регистрирует systemd, на Windows регистрирует сервис; `--init client|server|relay|4` выбирает режим без вопроса; `--force` заменяет существующий конфиг без вопроса; перед заменой делается датированная копия. Пишет `config_version`, `mode`. После сервера предлагает `ostp cert issue`. Root где пишет системные файлы. Меняет `config.json`. Ничего не рестартует.

Флаги:

| Флаг | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `--init <mode>` `-i` | `client\|server\|relay\|4` | спрашивает | Предвыбор режима; `4` = relay на Linux; на Windows только клиент/сервер. |
| `--force` | флаг | выкл | Заменить существующий конфиг без вопроса. |

Пример:

```bash
sudo ostp setup --init server --force
```

### `ostp init <mode>`

Пишет шаблон `config.json`, ничего не спрашивает. `mode` = `client`, `server`, `relay`. Создаёт родительские папки. Генерирует ключ доступа; server-режим генерирует `protocol.server_key`, случайный `sub_id`, случайный `tls.ws_path`, случайный `subscription.path`, секцию `warp` (выкл), печатает ссылку; `config_version: 6`. Существующий файл не трогается; `--force` заменяет (датированная копия `config.json.N.bak`). Только `init`, в отличие от `setup`, требует `mode`. Root, если нужен путь. Ничего не рестартует.

| Флаг | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `--force` | флаг | выкл | Заменить существующий конфиг. |

```bash
sudo ostp init server --config /etc/ostp/config.json
ostp init client --config ./config.json
ostp init relay --force
```

### `ostp check`

Проверяет `config.json`; печатает `Config OK`, сводку (сервер: listen, ключи, overnet, warp, предупреждения outbound, проверки TLS/подписки, `protocol`; клиент: сервер, начало ключа, режим; relay: listen + upstreams + `upstream_api_url is ignored`). Ничего не запускает, не пишет, не проверяет свободные порты и доступность сервера. Ненулевой код при `config parse error`.

```bash
ostp check --config /etc/ostp/config.json
```

### `ostp links [qr]`

Только сервер. Печатает `ostp://`-ссылки для каждого пользователя `access_keys`: TLS-ссылка при `tls`+`domain`, UDP-ссылка; `pk=` при `protocol.server_key`; `SUB`-URL подписки при `subscription`. Ничего не меняет, не рестартует. Нечего печатать без ключа. Сначала валидация `ostp check`.

| Аргумент | Что делает |
|---|---|
| `qr` | QR по одному пользователю за раз; интерактивно. |
| `--all` | С `qr`: код на каждую ссылку, не только лучшую. |

```bash
ostp links
ostp links qr --all
```

### `ostp connect <url> [--room NAME --nick NAME]`

Собирает клиентский конфиг из одной ссылки `ostp://`, сохраняет в `--config` (в интерактивном режиме спрашивает куда: `prompt_client_options` задаёт вопросы про TUN и mux на терминале; без терминала не спрашивает), больше ничего не спрашивает. Проверяет `pk`. Печатает путь. На сервере ничего не меняется. Затем запускайте `ostp`. (`ostp connect` это `Connect { url, rooms, nick }`.)

`--room NAME` входит в эту комнату сервера после подключения: приватная сеть с остальными участниками комнаты (см. [client.md](client.md#комнаты)). Нужны режим TUN (вопрос `prompt_client_options`) и `--nick NAME` — отображаемое имя, которое видят остальные (от 1 до 24 букв, цифр, пробелов, `-`, `_`); вход без имени отклоняется. Пароль комнаты кладите в переменную окружения `OSTP_ROOM_PASSWORD` (не в командную строку). Без `--room` ни в какую комнату не входит. Вход, список участников и адреса печатаются строками `[ostp] Room ...`. У клиента нет локального канала управления, поэтому список и создание комнат делают приложения; запущенный `ostp` входит в то, что названо этими флагами.

```bash
ostp connect 'ostp://KEY@vpn.example.com:443?type=uot&tls=1&path=/secret&pk=…'
ostp connect 'ostp://KEY@vpn.example.com:443?pk=…' --room factorio --nick Alice
OSTP_ROOM_PASSWORD='пароль комнаты' ostp connect 'ostp://KEY@vpn.example.com:443?pk=…' --room "Game Night" --nick Alice
```

### `ostp import <url>`

`ostp://`-ссылка или `https://…` подписка. Для ссылки как `connect`. Для подписки: забирает (id устройства шлётся, только если `send_hwid` уже `true`; `existing_send_hwid`), выбирает профиль, пишет `server`, `access_key`, `server_pk`, `carrier`, `tun.dns`, `exclude`, `send_hwid`; `mode=client`. `http://`-подписка не забирается (только https). Сервер не меняется.

```bash
ostp import 'ostp://KEY@vpn.example.com:50000?type=udp&pk=…'
ostp import 'https://vpn.example.com/sub/<token>'
```

### `ostp proxy-env` / `ostp proxy-env-clear`

Печатает строки для shell; `eval $(ostp proxy-env)`. `proxy-env`: `export http_proxy`, `https_proxy`, `all_proxy` = `socks5://127.0.0.1:ПОРТ`, `ПОРТ` = порт `socks5_bind` клиентского конфига, по умолчанию **1080**, если `socks5_bind` нет (клиент сам слушает 1088 по умолчанию; задавай `socks5_bind` явно). `proxy-env-clear`: `unset` этих трёх. Ничего не меняет.

```bash
eval $(ostp proxy-env)
eval $(ostp proxy-env-clear)
```

### `ostp uninstall [--yes] [--purge]`

Останавливает сервис, `disable`, удаляет юнит, удаляет бинарник. Конфиг, сертификаты, ключи, `warp.json` остаются без `--purge`. Спрашивает `[y/N]` на терминале; без терминала нужен `--yes`. `--yes` пропускает вопрос. Root. Печатает, что удалил. У `ostp manage` нет `uninstall`; это.

| Флаг | Что делает |
|---|---|
| `--yes` | Не спрашивать; нужен без терминала. |
| `--purge` | Также удалить `config.json`, `certs`, ключи, `warp.json`, `devices.json`, `logs`, `ostp.log`. |

```bash
sudo ostp uninstall --yes
sudo ostp uninstall --yes --purge
```

### `ostp update [-b stable|beta|alpha] [-v VERSION]`

Перезапускает скрипт установки, ставит другой релиз. `-b`/`--branch`, по умолчанию `stable`. `-v`/`--version`, точно `0.5.0`, `0.5.0-beta.1`. Нужна сеть; скрипт проверяет SHA-256 от GitHub; при отказе ничего не ставит. `config.json` не меняет. Root. Скрипт сам рестартует сервис, где есть юнит. Флага пропуска нет.

```bash
sudo ostp update
sudo ostp update -b beta
sudo ostp update -v 0.5.0
```

### `ostp migrate [--dry-run]`

Поднимает `config_version` до `6`, применяет шаги схемы, чистит `null`, удаляет мёртвые ключи (`tun.wintun_path`, `tun.ipv4_address`, `transport.wss`, `transport.stealth_sni`, `junk_pc`, `junk_ps`, `tcp_fragmentation`, `frag_chunk`, `frag_sleep`, relay `upstream_api_url`/`upstream_api_token`/`sync_interval_secs`, ...), печатает `Removed`/`Added`/`Changed`, неизвестные ключи с подсказками, валидирует; `nothing was written`, если результат не соответствует схеме. Никогда не автоматически. `--dry-run` печатает без записи. Бэкап перед записью (`config.json.bak`). Ничего не рестартует. Клиент, сервер и relay.

```bash
ostp migrate --dry-run
ostp migrate
```

### `ostp hash-password [password]` (алиас `hp`)

Печатает хеш для `api.password_hash`. Пароль аргументом (оседает в истории shell; не надо) или спрашивается без эха на терминале, или одна строка из stdin. `pbkdf2-sha256$300000$<salt hex>$<hash hex>`. Конфиг не меняется; рестарта нет. `ostp panel passwd` записывает за тебя.

```bash
ostp hash-password            # спрашивает, без эха
ostp panel passwd             # спрашивает дважды, без эха, пишет конфиг
```

### `ostp gk` (скрыта; алиас `ostp generate-key`)

Старое имя `ostp key gen`. Те же флаги. См. `ostp key gen`.

### `ostp key` …

Только сервер. `ostp key` без действия — статус (публичный ключ, `pk`, legacy on/off, число ключей доступа); `protocol.server_key` не печатает. Бэкап `config.json.bak` на каждую запись; `config.json.lock`. Работающий сервис рестартует после правок без `--no-restart`; изменения ключей доступа и так подхватываются (hot reload).

`--json` тут нет; см. `ostp manage`.

#### `ostp key gen [--format hex|base64] [-n N] [--add]`

Печатает N новых ключей доступа, ничего не меняет (и бэкапа не делает!), без `--add`. `--add` дописывает `{"access_key": key, "sub_id": случайные 32 hex}` в `access_keys` (нужен серверный конфиг; `mode=server`; бэкап `config.json.bak`; запись; hot reload за секунды; рестарт не нужен). Читает конфиг *до* печати чего-либо. Root с `--add`. `--format hex` (32 байта, 64 hex, по умолчанию) или `base64`; N по умолчанию 1. (`ostp key gen` заменяет старый `ostp gk`.)

```bash
ostp key gen
ostp key gen --format base64 -n 3
sudo ostp key gen --add
```

#### `ostp key server [new [--yes] [--no-restart]]`

Без `new`: печатает публичный ключ (43-символьный base64url); ошибка без ключа. `new`: генерирует новый X25519-ключ сервера, пишет `protocol.server_key`, печатает публичный. Замена существующего требует `--yes`; **все ссылки и подписки со старым ключом перестают работать, их надо выдать заново**. `accept_v5` не трогает. Без `new` ничего. `protocol` создаётся. Root; пишет `config.json`; рестарт без `--no-restart`. `server_key` не печатается.

```bash
ostp key server
sudo ostp key server new
sudo ostp key server new --yes
```

#### `ostp key legacy on|off [--no-restart]`

Задаёт `protocol.accept_v5`: `on` принимать v5-клиентов (старше 0.5.0, ссылки без `pk`); `off` отказывать. `off` падает без ключа сервера. Root; пишет; рестарт без `--no-restart`.

```bash
sudo ostp key legacy off
```

### `ostp cert` …

Только сервер. Let's Encrypt, ACME HTTP-01, горячая перезагрузка сертификата, `--no-restart`. Пишет `domain`, `tls`, `certs/<domain>/{fullchain.pem,privkey.pem}` рядом с конфигом, состояние ACME, `config.json.bak`; переписывает OSTP-управляемый сайт веб-сервера, если `frontend` не builtin; печатает ссылки. Root. `ostp cert renew`; `ostp cert status` ничего не меняет. В `status` рестарта нет.

#### `ostp cert issue [флаги]`

Задаёт `domain`, `tls.enabled`, `frontend`, `ws_path`, `cert`, `public_port`, `acme`, выпускает сертификат Let's Encrypt; ставит конфиг nginx/apache/caddy при `--frontend`; рестарт. Интерактив без `--yes`; проверка DNS предупреждает (не падает). `--agree-tos` принять соглашение; иначе спрашивает. `frontend` `auto` (по умолчанию; находит установленный веб-сервер, спрашивает, или builtin), `builtin`, `nginx`, `apache`, `caddy`. `cert`: `acme`, `manual` (`--cert-path`+`--key-path`, требуют друг друга), `none`. Без `ws_path` генерирует случайный; существующий сохраняется. `public_port` 443. `reload_command`. Печатает `Share links`, `SUB`, `Panel`. Нужна сеть; `staging` не доверяется.

| Флаг | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `--domain` | имя | спрашивает | Должно резолвиться сюда. |
| `--email` | строка | спрашивает/пусто | Контакт Let's Encrypt. |
| `--staging` | флаг | выкл | Staging CA. |
| `--agree-tos` | флаг | выкл | Принять соглашение без вопроса. |
| `--frontend` | auto\|builtin\|nginx\|apache\|caddy | `auto` | Кто слушает 443. |
| `--cert-path` | путь | — | Свой сертификат (нужен `--key-path`); `cert=manual`. |
| `--key-path` | путь | — | Нужен `--cert-path`. |
| `-y`, `--yes` | флаг | выкл | Отвечать «да» везде. |
| `--no-restart` | флаг | выкл | Не рестартовать сервис. |

```bash
sudo ostp cert issue --domain vpn.example.com --email ops@example.com --agree-tos --yes
sudo ostp cert issue --domain vpn.example.com --frontend nginx
```

#### `ostp cert status`

Домен, frontend, `ws_path`, источник сертификата, путь, issuer, names, дней осталось, срок обновления, `tls.cert = none`, стоит ли сайт веб-сервера, потом самопроверки (`Checks:`): OSTP отвечает на upgrade `127.0.0.1:port`, TLS `:public_port` пробрасывает `ws_path`, подписка по TLS, когда включена. Ничего не меняет.

#### `ostp cert renew [--force]`

Перевыпуск, когда пора (`acme.renew_days_before`), только `cert=acme`. `--force` — даже если не пора. Сервис подхватывает файлы в течение минуты; рестарта нет. Root; блокировка; при отказе прежний сертификат остаётся. Нужна сеть.

### `ostp sub` …

Только сервер. `subscription`. Правки проверяются, бэкап `config.json.bak`, рестарт работающего сервиса без `--no-restart`. Блокировка. `ostp check`. `sub enable`/`set` печатают сниппет для ручного сайта, если управляемый сайт не пробрасывает префикс; `--vhost` переписывает OSTP-управляемый сайт. Случайный `subscription.path` при первом включении, если путь не задан. Ссылки `https://<domain>[:port]<path>/<token>`, токен = `sub_id` или старый хеш. `sub urls`. 

#### `ostp sub status`

Вкл/выкл, путь, имя, интервал, виды ссылок, требования (домен, HTTPS, веб-сервер пробрасывает префикс), подсказка про неизвестный токен, `URLs: ostp sub urls`. Ничего не меняет.

#### `ostp sub enable [флаги]` / `ostp sub set [флаги]`

`enable`: `subscription.enabled=true`; `set`: меняет без переключения; `set` требует хотя бы один флаг. `SubOpts`. Root; пишет; рестарт.

| Флаг | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `--path` | строка | `/sub` или случайный при первом включении | Префикс URL. |
| `--name` | строка | домен | Заголовок в приложениях. |
| `--interval` | HOURS | `12` | `update_interval_hours`, зажато 1..=720. |
| `--include` | `tls,udp` | `tls,udp` | Виды ссылок через запятую. |
| `--vhost` | флаг | выкл | Переписать OSTP-управляемый сайт. |
| `--no-restart` | флаг | выкл | |

#### `ostp sub disable [--no-restart]`

`enabled=false`, настройки сохраняются. Root; пишет; рестарт.

#### `ostp sub urls [user]`

`https://<domain><path>/<token>` для каждого пользователя или одного по номеру (как `ostp links`), имени, ключу. Требует включённую подписку. Ничего не меняет.

### `ostp panel` …

Только сервер. `api`. Бэкап `config.json.bak`. Рестарт работающего сервиса без `--no-restart`. Блокировка. **Пароль никогда не аргумент**: без эха с терминала (дважды), или одна строка из stdin; ≥8 символов. Root. Секретный `api.webpath`; `api.username`; `api.password_hash`; `api.token`. `--vhost` переписывает OSTP-управляемый сайт для `/<webpath>/`. `--no-restart`.

#### `ostp panel status`

Вкл/выкл, bind, путь, вход, API-токен, предупреждения (нет секретного пути, нет входа, `0.0.0.0`, legacy SHA-256, ...), как открыть (локально, SSH `ssh -L`, через OSTP `10.1.0.1`, по HTTPS), `Panel` на HTTPS. Ничего не меняет.

#### `ostp panel enable [--bind] [--webpath] [--user] [--vhost] [--no-restart]`

`api.enabled=true`; заполняет `bind` (`127.0.0.1:9090`); **случайный `webpath`**, если нет; `username` (спрашивает, `admin`, или `admin` в pipe); **задаёт `password_hash`** (спрашивает; или одна строка из stdin); требует пароль (`ostp panel passwd`, если не задан); пустая первая строка в pipe оставляет старый. `--bind`, `--webpath`, `--user`. Root; пишет; рестарт.

```bash
sudo ostp panel enable
sudo ostp panel enable --webpath mySecret123
```

#### `ostp panel disable [--no-restart]`

`api.enabled=false`, настройки сохраняются. Root; пишет; рестарт.

#### `ostp panel set [--bind X] [--webpath W] [--user U] [--vhost] [--no-restart]`

Меняет без переключения; хотя бы один. `--bind` `ip:port`. `--webpath` один сегмент `[A-Za-z0-9._~-]`. Root; пишет; рестарт.

#### `ostp panel passwd [--user NAME] [--no-restart]`

`New password:` дважды без эха (или одна строка из stdin), ≥8 символов; пишет `api.password_hash`; `--user` переименовывает вход. Сессии входа заканчиваются на рестарте. Root; пишет; рестарт. (Комментарий `ostp init` про «SHA256 hash» указывает сюда; на выходе PBKDF2.)

#### `ostp panel token [--new] [--clear] [--no-restart]`

Без флага: показывает `api.token`, `Authorization: Bearer <token>`. `--new`: новый случайный 32-байтовый hex. `--clear`: убрать токен (только вход панели). Конфликтуют. Root для изменений; пишет; рестарт. Без флага рестарта нет.

```bash
sudo ostp panel token --new
```

### `ostp dns` …

Только сервер. Фильтрующий резолвер. Каждая правка в `dns`, `DnsSettings::validate`, бэкап, рестарт без `--no-restart`; `Saved`. `status`. `update`. Root. Клиенты резолвят через него, когда `enabled` и они шлют порт-53 на сервер. `--no-restart` у каждой меняющей подкоманды. (`ostp manage dns` печатает настройки read-only.)

#### `ostp dns status`

Вкл/выкл, `intercept_all_port53`, upstreams + mode, режим блокировки + TTL, источники с числом правил, rewrites, сервисы, safe search, кому отвечает, DoH/DoT блокирован, `Some lists are missing or out of date`, `Turn on`. Ничего не меняет.

#### `ostp dns enable [--no-restart]`

`enabled=true`. Блок-лист `AdGuard DNS filter`, если пусто. 

#### `ostp dns disable [--intercept-only] [--no-restart]`

`enabled=false`. `--intercept-only`: продолжать отвечать на порт-53 без фильтрации (`intercept_all_port53=true`).

#### `ostp dns upstream …`

`list`, `add <upstream>`, `remove <upstream>`, `mode fallback|parallel`. `add` парсит `Upstream::parse`, добавляет если нет. `remove` требует существующий. `[--no-restart]`.

Upstream: `https://host/dns-query`, `tls://host`, `tcp://ip:53`, `udp://ip:53`, голый IP.

#### `ostp dns list …`

`show`, `presets`, `add <list|preset-id|url> [--name N] [--allow]`, `remove <list>`, `enable <list>`, `disable <list>`. `add`: id пресета (adguard, adaway, stevenblack, oisd-small, hagezi-light) или `http(s)://` URL; `--allow` — в `allowlists`. `remove`/`enable`/`disable` по номеру (как `show`, с 1), имени или URL; сначала block, потом allow. `[--no-restart]`.

#### `ostp dns block <domain>`, `ostp dns allow <domain>`

Добавляет `||domain^`, соответственно `@@||domain^`, в `user_rules`, убирает противоположное. `[--no-restart]`. Домен с точкой.

#### `ostp dns rule list|add|remove`

`list`, `add <rule>`, `remove <rule>`. Синтаксис adblock/hosts; `add` отвергает неприменимые. `[--no-restart]`.

#### `ostp dns rewrite list|add <domain> <answer>|remove <domain>`

Локальные имена. `answer` IPv4, IPv6 или имя (CNAME); `*.lan`. `add` сначала убирает точную пару. `remove` по домену. `[--no-restart]`. `10.1.0.1` = сам сервер через туннель.

#### `ostp dns service list|block <id>|unblock <id>`

Сервисы (TikTok, Facebook, …). `block` в `blocked_services`. `[--no-restart]`. `ostp dns service list`. 

#### `ostp dns safesearch on|off`, `ostp dns takeover on|off`, `ostp dns doh-bypass on|off`, `ostp dns mode nxdomain|null_ip|refused`, `ostp dns update`

`safesearch`, `takeover`, `doh-bypass`, `mode`, `update` `[--no-restart]`. `takeover` = `intercept_all_port53`; `doh-bypass` только при включённом takeover. `update` качает включённые списки сейчас (неудачные оставляют прежнюю копию). 

#### `ostp dns test <domain>`

Офлайн-объяснение из скачанных списков: исход, правило, источник. Ничего не меняет, рестарта нет. 

### `ostp overnet` …

Только сервер. `overnet`. `[--no-restart]` у меняющих подкоманд. Блокировка. Бэкап. `overnet` — отдельная программа; `install` (только Unix) запускает её установщик от root (`curl ... | bash`), создаёт `overnet-gateway.service`. `enable`, `exit`, `disable`. Root для `install`. 

#### `ostp overnet status`

Секция вкл/выкл, `.ov`, exit, `gateway`, есть ли бинарник `overnet` + сервис `overnet-gateway`, отвечает ли шлюз. Ничего не меняет. 

#### `ostp overnet install`

Запускает установщик overnet (роль gateway). Только Unix. Не трогает конфиг OSTP. Потом `ostp overnet enable`. 

#### `ostp overnet enable [--gateway IP:PORT] [--no-restart]`

`enabled=true`, `entry=true`, `gateway` (по умолчанию `127.0.0.1:9150`); если было выключено, `exit=false`. Предупреждает, если никто не отвечает. `.ov` раздаётся. Пишет; рестарт. 

#### `ostp overnet disable [--no-restart]`

`entry=false`; `enabled=exit`. `.ov` выкл; exit остаётся. Пишет; рестарт. 

#### `ostp overnet exit on|off [--listen IP:PORT] [--no-restart]`

`exit`; `exit_listen` (по умолчанию `127.0.0.1:9151`, только loopback); `enabled=entry||exit`. Печатает `overnet relay --exit socks5://...`. Пишет; рестарт. 

### `ostp rooms` …

Только сервер. Секция `rooms` и комнаты, созданные пользователями (см. [server.md](server.md#комнаты-приватная-сеть-между-пользователями)). Без перезапуска: каждое изменение проверяется, записывается под блокировкой конфига с резервной копией, и запущенный сервер сам применяет его в течение 5 секунд. Участник — `name` или `sub_id` ровно одного пользователя из `access_keys`. Пока не добавлена комната или не выполнено `ostp rooms users on`, ничего нет.

#### `ostp rooms [list]`

Все комнаты: владельца (порты или «all ports», пароль, в списке или скрытая, участники с адресами — считаются из конфига, поэтому работает и при остановленном сервере), созданные пользователями, в том числе скрытые (имя, участники, в списке ли, часов простоя; читаются из `rooms.json`), разрешены ли комнаты пользователей и кто забанен. Предупреждает об участниках, которые не называют пользователя.

#### `ostp rooms add NAME [--port udp/34197 …] [--member USER …] [--password] [--listed]`

Создаёт комнату владельца. Без `--port` проходит всё (любые протоколы и порты, ICMP тоже); `--port` принимает `udp/N`, `tcp/N`, `icmp`, можно повторять. `--password` спрашивает пароль (не показывается; не меньше 8 символов), по которому войдёт любой клиент с действующим ключом, наравне с `--member`; записывается только соленый хэш. `--listed` показывает комнату в списке у каждого пользователя.

#### `ostp rooms remove NAME`

Удаляет комнату владельца; её участники, которые в ней сейчас, получают уведомление и выходят.

#### `ostp rooms delete NAME`

Удаляет комнату, созданную пользователем; участников предупреждают. Запущенный сервер делает это в течение секунд (запрос остаётся в `rooms-requests.jsonl` рядом с конфигом).

#### `ostp rooms member add ROOM USER` / `ostp rooms member remove ROOM USER`

Разрешает пользователю входить в комнату без пароля / убирает его (участник, который в комнате, получает уведомление и выходит).

#### `ostp rooms ports ROOM [PORT…]`

Заменяет фильтр портов комнаты; без портов проходит всё.

#### `ostp rooms password ROOM [--remove]`

Задаёт пароль комнаты владельца (спрашивается, не показывается) или убирает его.

#### `ostp rooms listed ROOM on|off`

Показывает комнату в списке у каждого пользователя или нет.

#### `ostp rooms users on|off`

Разрешает пользователям создавать комнаты (и входить в них по паролю) или запрещает. Выключение удаляет комнаты пользователей, предупредив участников.

#### `ostp rooms ban USER` / `ostp rooms unban USER`

`rooms.banned`: пользователь ничего не может с комнатами (ни список, ни вход, ни создание), приложения не показывают ему кнопку «Комнаты», а если он в комнате, то выводится из неё при следующей перезагрузке, и остальные видят, что он вышел. `list` показывает баны.

#### `ostp rooms subnet A.B.C.D/P`

Меняет сеть комнат (по умолчанию `10.88.0.0/16`); участники получают новые адреса.

### `ostp warp` …

Только сервер (не собрано на MIPS: `this build of ostp has no WARP`). `warp` + `outbound`. `warp.json` рядом с конфигом (0600, ключи; `saved_outbound`; не в `config.json`, `config.json.bak`). Бэкап `config.json.bak`. Валидация. Рестарт без `--no-restart`. Один раз нужна сеть к Cloudflare. `--no-restart`. 

#### `ostp warp register --accept-terms`

Создаёт бесплатное устройство WARP в Cloudflare: пара ключей делается локально, публичная половина уходит, `warp.json`. Без `--accept-terms` печатает, что будет, и ничего не меняет. Условия Cloudflare WARP. Остальные команды требуют регистрации. Секция `warp` не меняется. Рестарта нет. Дважды нельзя. 

#### `ostp warp license <key> [--no-restart]`

Привязать ключ WARP+. Нужна регистрация. `warp.json`. Рестарт, если `warp.enabled`. 

#### `ostp warp enable --all | --rules [--no-restart]`

Нужен один из `--all`/`--rules`. `warp.enabled=true`, `mode`, переписывает `outbound` (сохраняет прежний `outbound` в `warp.json` один раз; `--rules` требует правило `outbound` с action proxy; `--all` всё, без прямого выхода). Пишет; валидирует; рестарт. Нужен `ostp warp register`. 

#### `ostp warp disable [--no-restart]`

`warp.enabled=false`, возвращает `outbound` из `warp.json` (или убирает); заметка, если секцию потом правили. Пишет; рестарт. 

#### `ostp warp status`

Регистрация, mode, `listen`, endpoint, `outbound` смотрит на WARP, состояние туннеля (`tunnel`, `last handshake`, байты, соединения, потери UDP, `seen outside`), предупреждения. Ничего не меняет. 

#### `ostp warp test`

Нужны регистрация + включено + сервер работает. TCP `https://www.cloudflare.com/cdn-cgi/trace` (`warp=on`) и UDP DNS через прокси; ненулевой код при отказе. Ничего не меняет. 

#### `ostp warp reset [--yes]`

Забыть устройство (`warp.json` удаляется). Спрашивает `[y/N]`. `--yes`. Требует выключенного. Устройство остаётся в Cloudflare. Рестарта нет. 

### `ostp manage` …

Только сервер. `ostp manage [--json] <действие>`. `--json` — global на `manage`. **Текст на терминале, иначе JSON**; `wants_json`: JSON при `--json` или когда stdout не терминал (приложения гонят по SSH без терминала). Что меняется на диске: правки `config.json` атомарны с бэкапом `config.json.bak`, блокировка, валидация; счётчики трафика читаются живьём; `devices.json`; тихий рестарт сервиса; `manage` не печатает секреты. Конфиги relay/client отвергаются. 

#### `ostp manage install [--port N] [--host H] [--user NAME]`

Первая установка: серверный конфиг, ключи, запуск сервиса. `--port` по умолчанию `50000`; `--host` за NAT; `--user` имя первого пользователя, по умолчанию `me`. На уже настроенном сервере только убеждается, что сервис работает. Root. Пишет. 

#### `ostp manage status`

Сервис, система, TLS, подписка, панель. Ничего не меняет. 

#### `ostp manage users`

Пользователи со ссылками и трафиком. Ничего не меняет. 

#### `ostp manage user-add <name> [--key K] [--limit-bytes N] [--devices N] [--expires WHEN]`

Добавить пользователя. `--key` свой ключ доступа, 8–128 символов; иначе случайный; случайный `sub_id`. `--limit-bytes` (0=нет); `--devices` (0=нет лимита); `--expires` `YYYY-MM-DD` | `<N>d` | `never`. Пишет; hot reload. Печатает ссылки. 

#### `ostp manage user-set <user> [--name N] [--limit-bytes N] [--devices N] [--expires WHEN] [--new-sub-id]`

Меняет одной записью; `user` = номер (как `ostp links`) / имя / ключ. Пропущенное остаётся; `0` убирает лимит; `--expires never` убирает срок; `--new-sub-id` новый случайный `sub_id` (старый URL подписки перестаёт работать; `access_key` не меняется, `ostp://`-ссылки (ключ + `pk`) работают). Пишет. 

#### `ostp manage user-remove <user>`

Удалить. Пишет. `user` номер/имя/ключ. 

#### `ostp manage user-rename <user> <name>`

Переименовать. Пишет. 

#### `ostp manage user-limit <user> --devices N`

Лимит устройств (0 убирает). Пишет. 

#### `ostp manage sub-ids [--assign-missing]`

Пользователи со старым токеном подписки (хеш ключа доступа). `--assign-missing` даёт каждому случайный `sub_id`; **текущие ссылки подписки перестают работать; выдать заново `ostp sub urls`**. Пишет. 

#### `ostp manage user-devices <user>`

Устройства, забиравшие подписку (`devices.json`). Не пишет. 

#### `ostp manage dns`

DNS read-only (`dns.*`). 

#### `ostp manage server-info [--name N] [--location L] [--contact C] [--about TEXT | --about-file FILE]`

Задаёт `server_info`. Пропущенное остаётся; пустая строка убирает; `--about` конфликтует с `--about-file`. `about` Markdown ≤8 KiB. Пишет. Hot reload. 

#### `ostp manage logs [-n N]`

Последние `N` строк лога сервиса (по умолчанию 200). Ничего не меняет. 

#### `ostp manage restart`

Рестарт сервиса. 

### `ostp changelog` (алиас `ostp cl`)

Что изменилось, встроено в бинарник. По умолчанию установленная версия; `--all` все версии; `-n/--last N` N последних (конфликт `--all`); `--version X` одна версия (`0.4.6` = все `0.4.6-beta.*`; конфликт); `--lang en|ru` (по умолчанию система). Ничего не меняет. 

```bash
ostp changelog
ostp cl --all --lang ru
```

### `ostp start`, `ostp stop`, `ostp restart`, `ostp status`

Только Linux, зарегистрированный юнит. `start` (ничего если уже работает; ждёт 3 с; при выходе печатает лог и падает), `stop`, `restart`, `status` (путь конфига, состояние, автозапуск, перезапуски, строки лога; путь лога + хвост, если не зарегистрировано). Нужен systemd + root для systemctl. Конфиг не меняется. `restart` помечает рестарт для клиентов (`RESTART_MARKER`, reconnect). Windows/macOS: `start/stop/restart` падают; `status` печатает, что сервиса нет. 

```bash
sudo ostp start
sudo ostp stop
sudo ostp restart
ostp status
```

### `ostp log [-n N] [-f] [log privacy ...]`

Показать лог. `-n/--lines` по умолчанию **50**. `-f/--follow`. Linux с юнитом: `journalctl -u ostp`. Иначе `ostp.log`. Ничего не меняет. Root, если нужно. 

#### `ostp log privacy [strict|normal|debug] [--no-restart]`

Сервер. Без режима печатает текущий + объяснение. Задаёт `log.privacy` (`strict`, `normal`, `debug`; проверка; создаёт `log`; `debug` остаётся, но перекрыт; бэкап; рестарт без `--no-restart`; подсказка про `debug:true`). `log privacy` без аргумента — чтение. 

```bash
ostp log -n 100 -f
sudo ostp log privacy strict
```

### `ostp migrate` — см. выше.

## Вывод

Текст обычным текстом; JSON в `ostp manage` — машинный интерфейс. `--help` везде. `-c/--config`. `--version`. `-h/--help`.
