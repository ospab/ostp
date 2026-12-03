# Конфигурация сервера

Относится к OSTP 0.5.0.

Здесь перечислены все поля `config.json` сервера. Один и тот же файл читает демон `ostp`, команды `ostp manage`, веб-панель и `ostp check`. OSTP-сервер — бинарник `ostp` в серверном режиме.

## Где лежит файл

- `ostp` принимает `--config ПУТЬ`. Без него путь `/etc/ostp/config.json` на Linux, macOS, FreeBSD и других Unix, и `config.json` в текущей папке на Windows. `ostp init server` создаёт этот файл.
- Формат JSON. Разрешены комментарии `//` и `/* ... */`. Неизвестные ключи игнорируются; ключ с неверным типом или значением заставляет `ostp check` и `ostp` завершиться ошибкой.
- `mode` равно `"server"`. Задаёт серверную форму конфига. Другие значения: `"client"` и `"relay"` (см. [Режим relay](#режим-relay)).
- `config_version` — целое число, версия схемы файла. Текущая версия `6`. Файл без неё загружается как старый. Сам ничего не обновляется; `ostp migrate` переписывает файл, `ostp migrate --dry-run` показывает, что изменится.

`ostp check` проверяет файл и печатает сводку. Сервер перечитывает часть файла на лету (см. [Что вступает в силу без перезапуска](#что-вступает-в-силу-без-перезапуска)).

## Что сервер читает при старте

Всё ниже читается один раз при старте, кроме полей из [Что вступает в силу без перезапуска](#что-вступает-в-силу-без-перезапуска).

## Полный пример

Серверный конфиг со всеми секциями. Пропущенные поля берут значения по умолчанию, перечисленные у каждого поля. Секреты — примеры, замените.

```json
{
  // OSTP Server Configuration
  "mode": "server",
  "config_version": 6,

  "listen": ["0.0.0.0:50000", "[::]:50000"],
  "bind_ip": null,

  // Ключи доступа. `access_key` — секрет.
  "access_keys": [
    {
      "access_key": "3f8a… (64 шестнадцатеричных символа от `ostp key gen` или `ostp init`)",
      "name": "alice",
      "limit_bytes": null,
      "max_devices": null,
      "expires_at": null,
      "sub_id": "0123456789abcdef0123456789abcdef"
    }
  ],

  "debug": false,
  "log": { "privacy": "normal" },

  "outbound": {
    "enabled": false,
    "protocol": "socks5",
    "address": "127.0.0.1",
    "port": 9050,
    "username": "",
    "password": "",
    "default_action": "proxy",
    "rules": [
      {
        "domain_suffix": [".onion"],
        "ip_cidr": [],
        "protocol": null,
        "action": "proxy",
        "send_from": null
      }
    ]
  },

  "api": {
    "enabled": false,
    "bind": "127.0.0.1:9090",
    "token": "",
    "webpath": "",
    "username": "",
    "password_hash": ""
  },

  "fallback": {
    "enabled": false,
    "listen": "0.0.0.0:443",
    "target": "127.0.0.1:8080"
  },

  "transport": null,

  "domain": "vpn.example.com",

  "tls": {
    "enabled": false,
    "frontend": "builtin",
    "ws_path": "/Xk3pQ9aZr2m8fV0aW3q",
    "cert": "acme",
    "cert_path": null,
    "key_path": null,
    "acme": {
      "email": "ops@example.com",
      "staging": false,
      "directory": null,
      "responder": "127.0.0.1:50080",
      "renew_days_before": null
    },
    "https_listen": ["0.0.0.0:443"],
    "http_listen": ["0.0.0.0:80"],
    "public_port": 443,
    "reload_command": null
  },

  "subscription": {
    "enabled": false,
    "path": "/sub",
    "name": null,
    "update_interval_hours": 12,
    "include": ["tls", "udp"]
  },

  "dns": {
    "enabled": false,
    "intercept_all_port53": false,
    "upstreams": ["https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"],
    "upstream_mode": "fallback",
    "cache_size": 10000,
    "cache_min_ttl": 60,
    "cache_max_ttl": 86400,
    "blocking_mode": "nxdomain",
    "blocked_ttl": 300,
    "lists": [
      { "name": "AdGuard DNS filter", "url": "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", "enabled": true }
    ],
    "allowlists": [],
    "update_interval_hours": 24,
    "user_rules": [],
    "rewrites": [],
    "safe_search": false,
    "block_doh_bypass": true,
    "blocked_services": [],
    "query_log_size": 1000
  },

  "overnet": {
    "enabled": false,
    "entry": true,
    "gateway": "127.0.0.1:9150",
    "exit": false,
    "exit_listen": "127.0.0.1:9151"
  },

  "warp": {
    "enabled": false,
    "mode": "rules",
    "listen": "127.0.0.1:40000",
    "endpoint": ""
  },

  "local_access": false,

  "protocol": {
    "server_key": "… (43 символа base64url; секрет)",
    "accept_v5": true
  },

  "server_info": {
    "name": "Example VPN",
    "location": "Frankfurt",
    "contact": "ops@example.com",
    "about": "Markdown-текст о сервере."
  }
}
```

## Поля верхнего уровня

| Поле | Тип | По умолчанию | Что делает и когда менять |
|---|---|---|---|
| `mode` | `"server"` | обязательно | Выбирает серверную форму конфига. |
| `listen` | строка или массив строк | обязательно | Адреса, на которых сервер слушает: `host:port`. `"0.0.0.0:50000"`, `"[::]:50000"`, `["0.0.0.0:50000", "[::]:50000"]`. На одном порту — UDP и TCP (UoT); TLS — адрес `tls.https_listen`. Первый элемент идёт в ссылки, если не задан `domain`. Менять, когда нужен другой порт или семейство адресов; перезапуск. `ostp check` падает на кривом адресе. |
| `bind_ip` | строка (IP-адрес) или `null` | `null` | Адрес-источник для соединений, которые сервер открывает наружу. На машине с несколькими адресами задаёт выходной адрес. `outbound.rules[].send_from` перекрывает для подходящего трафика. Не проверяется `ostp check`; несуществующий адрес роняет исходящие соединения. |
| `access_keys` | массив | обязательно, минимум один элемент | Пользователи. См. [access_keys](#access_keys). |
| `debug` | boolean или `null` | `null` (= `false`) | Старый переключатель. `true` — писать всё (то же, что `log.privacy = "debug"`). Явный `log.privacy` сильнее. `ostp log privacy debug`. |
| `log` | объект или `null` | `null` | `{ "privacy": ... }`. См. [log](#log). |
| `outbound` | объект или `null` | `null` (ничего не идёт через прокси; соединения выходят напрямую) | Прокси для собственного исходящего трафика сервера. См. [outbound](#outbound). |
| `api` | объект или `null` | `null` | Веб-панель и management API. См. [api](#api). |
| `fallback` | объект или `null` | `null` | Кому отвечает не-OSTP трафик. См. [fallback](#fallback). |
| `transport` | объект или `null` | `null` | Читается ради совместимости, потом игнорируется. В серверном режиме никто его не читает. Настройки транспорта сервера нет; см. `tls` и `protocol`. |
| `domain` | строка или `null` | `null` | Публичное имя домена без схемы, порта, пути и пробелов, с точкой; метки из букв, цифр, `-`; `ostp check` отвергает остальное. Попадает в ссылки, используется для сертификата (`tls.cert = "acme"`), как хост подписки и `http` Host. Пустая строка = не задано. |
| `tls` | объект или `null` | `null` | HTTPS-транспорт (OSTP поверх TLS на 443). См. [tls](#tls). |
| `subscription` | объект или `null` | `null` | Ссылки подписки на пользователя. См. [subscription](#subscription). |
| `dns` | объект или `null` | `null` | Фильтрующий DNS для клиентов. См. [dns](#dns). |
| `overnet` | объект или `null` | `null` | Сайты `.ov` через локальный процесс overnet. См. [overnet](#overnet). |
| `warp` | объект или `null` | `null` | Cloudflare WARP как выход сервера. См. [warp](#warp). |
| `local_access` | boolean | `false` | `true`: клиенты могут ходить ещё и к собственным сервисам этой машины (кроме панели и DNS) и к сетям за ней. `false`: только интернет. Cloud metadata всегда закрыт. Включать, когда нужен роутер или LAN; перезапуск. |
| `protocol` | объект или `null` | `null` | Протокол на проводе. См. [protocol](#protocol). |
| `server_info` | объект или `null` | `null` | Информация оператора для клиентов. См. [server_info](#server_info). Читается `ostp-server` прямо из JSON; `ostp check` её не проверяет. |
| `config_version` | целое число или `null` | `null` | Версия схемы. Сейчас `6`. Используется `ostp migrate`. |

## access_keys

Массив; `ostp check` падает, если он пуст. Элемент — либо:

- строка `"access_key"`, либо
- объект с `access_key` (непустая строка, обязательно, секрет; сгенерированные ключи — 32 случайных байта, 64 шестнадцатеричных символа), и необязательными:
  - `name` — имя для панели и `ostp manage`, по умолчанию `null`;
  - `limit_bytes` — лимит трафика в байтах на этот ключ, `null` = без лимита. Считается исходящий+входящий, переносится через перезапуск;
  - `max_devices` — сколько устройств подписка может обслуживать одновременно по этому ключу (по HWID), `null` = без лимита. Имеет смысл с `subscription.enabled`;
  - `expires_at` — Unix-время в секундах (UTC); после него ключ не работает; `null` = никогда. Команды `ostp manage` принимают `YYYY-MM-DD`, `<N>d`, `never`;
  - `sub_id` — токен в ссылке подписки, 32 строчных hex-символа; `null` = старый токен, хеш `access_key`. `ostp check` отвергает другую форму `sub_id` и `sub_id`, указанный у двух пользователей. `ostp manage user-set <user> --new-sub-id`. `sub_id` попадает в URL подписки, `access_key` — никогда.

Повторяющийся ключ — один пользователь. `access_key` перечитывается на лету. Трафик ключа, который исчез из файла, забывается.

## log

| Поле | Тип | По умолчанию | Что делает и когда менять |
|---|---|---|---|
| `privacy` | `"strict"` \| `"normal"` \| `"debug"` | `"normal"` | Что могут писать строки лога. См. ниже. `ostp log privacy [strict\|normal\|debug]`. |

- `normal`: в логе нет направлений (хосты, порты, SNI, DNS-имена, relay-цели); адреса клиентов усекаются до `/24` (IPv4) или `/48` (IPv6); тексты ошибок сводятся к виду ошибки.
- `strict`: как `normal`, плюс адрес клиента превращается в метку `peer-XXXXXXXX`, HMAC-SHA256 на случайной соли, создаваемой заново каждые сутки UTC и хранимой только в памяти. Один клиент — одна метка за сутки; связать два дня нельзя.
- `debug`: всё целиком, как старый `debug: true`. Только по запросу. `debug: true` без `log.privacy` = `debug`.

## outbound

Необязательный объект; при `null` соединения выходят сервером напрямую (с учётом `bind_ip`). `enabled: false` — мимо прокси. `enabled: true` — маршрутизация по `rules` и `default_action`.

| Поле | Тип | По умолчанию | Что делает и когда менять |
|---|---|---|---|
| `enabled` | boolean | обязательно внутри секции | `false` = мимо прокси. |
| `protocol` | строка | обязательно | `"socks5"` или `"http"`, регистр не важен. `http` — upstream HTTP CONNECT. Неизвестная строка не отправляет трафик напрямую молча; соединение падает. |
| `address` | строка | обязательно | Хост upstream-прокси. |
| `port` | целое 0–65535 | обязательно | Порт upstream-прокси. |
| `username` | строка | `""` | Имя SOCKS5. Пусто = без аутентификации. Только для `socks5`. |
| `password` | строка | `""` | Пароль SOCKS5. |
| `rules` | массив | `[]` | Упорядоченные правила. Первое подошедшее побеждает. Правило с пустыми `domain_suffix` и `ip_cidr` подходит всему. |
| `default_action` | строка или `null` | `null` = `"proxy"` | `"proxy"`, `"direct"`, `"block"`. Неизвестное = `"proxy"`. При `enabled` без `default_action` `ostp check` печатает предупреждение: всё, что не подошло правилом, идёт через прокси. |

Правило:

| Поле | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `domain_suffix` | массив строк | `[]` | Суффиксы доменов; `.onion` подходит `x.onion`. Сверяется с именем, и с именем, известным для адреса. |
| `ip_cidr` | массив строк | `[]` | Сети (`10.0.0.0/8`, `2001:db8::/32`, простые адреса). |
| `protocol` | строка или `null` | `null` | `"tcp"` или `"udp"`, регистр не важен; `null`/`""` = оба. |
| `action` | `"proxy"` \| `"direct"` \| `"block"` | `"proxy"`; неизвестное = `"proxy"` | `direct` = выйти напрямую; `block` = отказать. |
| `send_from` | строка (IP) или `null` | `null` = `bind_ip` | Адрес-источник только для этого правила. Для `proxy`, `direct`. |

## api

Веб-панель + REST management API, по умолчанию выключено. При `tls.frontend = "builtin"` панель также раздаётся на HTTPS-сайте под `webpath`, страницы панели проксируются на `bind`.

| Поле | Тип | По умолчанию | Что делает и когда менять |
|---|---|---|---|
| `enabled` | boolean или `null` | `null` (= `false`) | `ostp panel enable`. |
| `bind` | строка или `null` | `"127.0.0.1:9090"` | Куда API слушает. `0.0.0.0` открывает наружу; тогда `webpath`, `token`, `username`/`password_hash`. `ostp panel set --bind`. |
| `token` | строка или `null` | `null` (= `""`) | Статический API-токен. `ostp panel token`. Отдельно от `access_keys`. |
| `webpath` | строка или `null` | `null` (= `""`, панель на `/panel`) | Секретный префикс URL. `ostp panel set --webpath`. Без секретного `webpath` панель не раздаётся на HTTPS-сайте. |
| `username` | строка или `null` | `null` (= `""`) | Логин панели. `ostp panel passwd`. |
| `password_hash` | строка или `null` | `null` (= `""`) | Хеш пароля панели. `pbkdf2-sha256$<iterations>$<salt hex>$<hash hex>`, 300 000 итераций; создаёт `ostp panel passwd` или `ostp hash-password`. Голый SHA-256 hex длиной 64 из версий до 0.4.7 принимается при входе. |

## fallback

Антизондирование. Каждый TCP-слушатель (`listen`, `tls.https_listen`, `tls.http_listen`, `fallback.listen`) смотрит на первые байты. Всё, что не OSTP-клиент, не OSTP HTTP-upgrade, не запрос подписки, не запрос панели, считается обычным веб-сервером: при `fallback.enabled` HTTP и TLS сплайсится на `target`, иначе возвращается простой 404. Об OSTP ничего не говорится.

| Поле | Тип | По умолчанию | Что делает и когда менять |
|---|---|---|---|
| `enabled` | boolean или `null` | `null` (= `false`) | `fallback` добавляет `listen` как ещё один сниффинг-слушатель и сплайсит не-OSTP на `target`. |
| `listen` | строка или `null` | `"0.0.0.0:443"` | Дополнительный TCP-адрес. `ostp check` не проверяет коллизии; неудачный bind останавливает сервер. |
| `target` | строка или `null` | `"127.0.0.1:8080"` | `host:port` настоящего веб-сервера (nginx, caddy, что угодно). Таймаут connect 8 с; простой 120 с. |

## tls

HTTPS-транспорт: настоящий TLS на настоящем домене, терминируется самим OSTP (`builtin`) или локальным веб-сервером (`nginx`, `apache`, `caddy`), который пробрасывает секретный `ws_path`. Читается только при `enabled: true`. `ostp check` проверяет. `ostp cert issue` всё настраивает (`cert` по умолчанию `acme`).

| Поле | Тип | По умолчанию | Что делает и когда менять |
|---|---|---|---|
| `enabled` | boolean или `null` | `null` (= `false`) | Независимо от `fallback`. |
| `frontend` | `"builtin"` \| `"nginx"` \| `"apache"` \| `"caddy"` | `"builtin"` | `builtin`: OSTP слушает `https_listen`/`http_listen`. Иначе веб-сервер на 443 пробрасывает `ws_path` на TCP `listen` сервера, отдаёт `/.well-known/acme-challenge` (для `cert = "acme"` при не-caddy frontend) на `acme.responder`, а остальное — на `fallback.target`. |
| `ws_path` | строка | обязательно при `enabled` | Секретный HTTP-upgrade путь. Начинается с `/`, минимум 8 символов после, без `?`, `#`, пробела; не под `/.well-known/`; не под `/<api.webpath>`; без пересечения с `subscription.path`. У клиента `carrier.ws_path` должен совпадать. При `frontend = "builtin"` `ostp` не кладёт его в ссылки, но сервер всё равно требует. |
| `cert` | `"acme"` \| `"manual"` \| `"none"` | `"acme"` | `acme`: Let's Encrypt. `manual`: `cert_path`+`key_path`. `none`: сертификат не ставит OSTP (caddy сам; `frontend = "caddy"` форсирует `none`). |
| `cert_path` | строка или `null` | `<config_dir>/certs/<domain>/fullchain.pem` | PEM-цепочка, `manual`. `<config_dir>` — папка `config.json`. |
| `key_path` | строка или `null` | `<config_dir>/certs/<domain>/privkey.pem` | PEM-ключ, `manual`. `cert = "manual"` требует оба. |
| `acme` | объект или `null` | `null` | Let's Encrypt. При `cert = "acme"` нужен `domain`. |
| `acme.email` | строка или `null` | `null` | Email аккаунта. |
| `acme.staging` | boolean или `null` | `null` (= `false`) | Staging-окружение Let's Encrypt. |
| `acme.directory` | строка или `null` | `null` | Другой URL ACME-каталога. |
| `acme.responder` | строка или `null` | `"127.0.0.1:50080"` | Локальный HTTP-01 responder, на который web-server frontend пробрасывает `/.well-known/acme-challenge`. |
| `acme.renew_days_before` | целое число или `null` | `null` | Обновлять за N дней до истечения. |
| `https_listen` | строка или массив строк или `null` | `["0.0.0.0:443"]` | Только `builtin`: адреса TLS. |
| `http_listen` | строка или массив строк или `null` | `["0.0.0.0:80"]` | Только `builtin`: обычный HTTP-слушатель (ACME-challenges, тот же сниффинг). |
| `public_port` | целое 0–65535 или `null` | `443` | Порт в ссылках и подписках. Когда спереди прокси на другом порту. |
| `reload_command` | строка или `null` | `null` | Команда после обновления сертификата (web-server frontend подхватит новые файлы). |

## subscription

Персональный HTTPS-URL `https://<domain>[:port]<path>/<token>` с текущими ссылками пользователя; клиенты следуют за изменениями сервера без новой ссылки. Только по TLS-транспорту, только `GET`, токен не ходит по plain HTTP. Нужны `tls.enabled`, `domain`, рабочий сертификат; иначе `ostp check` падает / подписка выключена.

| Поле | Тип | По умолчанию | Что делает и когда менять |
|---|---|---|---|
| `enabled` | boolean или `null` | `null` (= `false`) | `ostp sub enable`. |
| `path` | строка или `null` | `"/sub"` | Префикс URL. Начинается с `/`, длина ≥ 2, только буквы, цифры, `/`, `-`, `_`, `.`, `~`, без `//`, не под `/.well-known`, без пересечения с `tls.ws_path` и `/<api.webpath>`. |
| `name` | строка или `null` | `null` = `domain`, иначе `"OSTP"` | Заголовок в приложениях. |
| `update_interval_hours` | целое число или `null` | `null` (= `12`) | Рекомендуемый интервал перезапроса, зажат 1..=720. |
| `include` | массив строк или `null` | `null` = `["tls", "udp"]` | Какие ссылки отдавать: `"tls"`, `"udp"`. `ostp check` отвергает другие значения и пустой список. |

## dns

Фильтрующий резолвер. Секция читается, когда `dns` присутствует; `dns.enabled` `false` всё равно пересылает порт-53 нефильтрованно (чтобы они не уходили с адреса сервера). Тип — `ostp_dns::DnsSettings`. `ostp dns ...` редактирует. `ostp check` проверяет upstreams, rewrites, `blocked_services`, `cache_min_ttl ≤ cache_max_ttl`, `upstreams` непусто при `enabled`. Не требует перезапуска (см. перечитывание).

Обслуживает только то, что клиенты шлют внутри туннеля; из интернета недоступно. Клиенты должны резолвить через него: `tun.dns`, `dnsall` в ссылке, или `dns` с `dnsall=true`.

| Поле | Тип | По умолчанию | Что делает и когда менять |
|---|---|---|---|
| `enabled` | boolean | `false` | Фильтрация включена. |
| `intercept_all_port53` | boolean | `false` | Отвечать на любой порт-53 запрос в туннеле, какому бы резолверу он ни шёл, а не только к самому серверу. С `enabled` ещё `block_doh_bypass`. Отнимает у пользователей выбор резолвера; объявлена в ссылках (`dnsall`). |
| `upstreams` | массив строк | `["https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"]` | `"https://host/dns-query"` (DoH), `"tls://host"` (DoT), `"tcp://ip:53"`, `"udp://ip:53"`, голый IP. Непусто при `enabled`. |
| `upstream_mode` | `"fallback"` \| `"parallel"` | `"fallback"` | `fallback`: по очереди, следующий при отказе. `parallel`: все сразу, побеждает первый ответ. |
| `cache_size` | целое число | `10000` | Размер кеша; `0` выключает. |
| `cache_min_ttl` | целое число (секунды) | `60` | Нижняя граница TTL кеша. |
| `cache_max_ttl` | целое число (секунды) | `86400` | Верхняя граница; ≥ `cache_min_ttl`. |
| `blocking_mode` | `"nxdomain"` \| `"null_ip"` \| `"refused"` | `"nxdomain"` | Ответ на заблокированное: имя не существует / `0.0.0.0`+`::` / REFUSED. |
| `blocked_ttl` | целое число (секунды) | `300` | TTL заблокированных ответов. |
| `lists` | массив `{name, url, enabled}` | один включённый `AdGuard DNS filter` | Списки блокировок, синтаксис adblock или hosts. `enabled` `true`. `ostp dns list`. |
| `allowlists` | массив `{name, url, enabled}` | `[]` | Имена из них никогда не блокируются. |
| `update_interval_hours` | целое число | `24` | Интервал перезакачки списков. |
| `user_rules` | массив строк | `[]` | `"||ads.example^"`, `"@@||good.example^"`, `"0.0.0.0 bad.example"`, `"1.2.3.4 host.lan"`. |
| `rewrites` | массив `{domain, answer}` | `[]` | `domain` `x.org`, `*.x.org`; `answer` IPv4/IPv6 или имя (CNAME). |
| `safe_search` | boolean | `false` | Принудительный safe search на Google, YouTube, Bing, DuckDuckGo, Яндекс. |
| `block_doh_bypass` | boolean | `true` | Мешать браузерам обходить этот резолвер своим DoH. Только вместе с `intercept_all_port53`. |
| `blocked_services` | массив строк | `[]` | id сервисов (`ostp dns service list`). |
| `query_log_size` | целое число | `1000` | Сколько последних запросов держать для панели. |

Старые имена из версий до 0.4.6 ещё читаются и складываются в новые: `doh_upstream`, `adblock_urls`, `custom_domains`, `local_port` (`local_port` отбрасывается). Обратно не пишутся.

## overnet

Сайты `.ov` для клиентов этого сервера (entry) и исходящий clearnet-трафик локального узла overnet (exit). Сам overnet — отдельный процесс (github.com/ospab/overnet), говорит с OSTP через локальный SOCKS5; `ostp overnet install`. Протокол OSTP не меняется. `ostp check` проверяет `gateway`, `exit_listen`. Без `overnet` имена `.ov` отклоняются, не утекают. Перезапуск; hot reload не покрывает.

| Поле | Тип | По умолчанию | Что делает и когда менять |
|---|---|---|---|
| `enabled` | boolean | `false` | Секция активна. |
| `entry` | boolean | `true` | Клиенты достают `.ov` через этот сервер; `.ov` не идёт в DNS upstreams и в интернет. |
| `gateway` | строка (ip:port) | `"127.0.0.1:9150"` | SOCKS5-адрес локального overnet-шлюза. |
| `exit` | boolean | `false` | SOCKS5-слушатель на loopback для clearnet-трафика локального узла (тот же маршрут, что у клиентского трафика: outbound, `bind_ip`, DNS-фильтрация). Выключено: exit отвечает за то, что из него выходит. |
| `exit_listen` | строка (ip:port, только loopback) | `"127.0.0.1:9151"` | Без аутентификации, поэтому только loopback; `ostp check` отвергает не-loopback. |

## warp

Cloudflare WARP как выход сервера: OSTP запускает внутри процесса WireGuard-клиент к Cloudflare и ходит через локальный SOCKS5, затем направляет `outbound` на него. Регистрация (`ostp warp register --accept-terms`) пишет `warp.json` рядом с `config.json`; секция ниже говорит, что использовать. Перезапуск.

| Поле | Тип | По умолчанию | Что делает и когда менять |
|---|---|---|---|
| `enabled` | boolean | `false` | `ostp warp enable`. |
| `mode` | `"all"` \| `"rules"` | `"rules"` | `all`: всё, что сервер открывает наружу, идёт через WARP (outbound переписывается: socks5 на `listen`, `default_action = "proxy"`, без правил). `rules`: через WARP идёт только то, что `outbound`-правила направляют на прокси (прокси заменяется на `listen`, `default_action = "direct"`). Неизвестное значение отвергается. |
| `listen` | строка (ip:port, только loopback) | `"127.0.0.1:40000"` | Локальный SOCKS5 без пароля; только loopback; фиксированный порт. |
| `endpoint` | строка | `""` | `host:port` точки Cloudflare вместо полученной при регистрации; пусто = как в регистрации. |

## rooms

Приватные UDP-сети между выбранными пользователями этого сервера: двое друзей и игра, которую один из них держит на своём компьютере. Выключено, пока не указана ни одна комната: без секции у сервера нет комнат, и сеть комнат для него обычный адрес. Никакой порт не открывается, всё идёт внутри уже существующих туннелей. Секция перечитывается вместе с конфигом каждые 5 секунд (горячая перезагрузка), `ostp check` её проверяет. Как это работает: [server.md](server.md#комнаты-приватная-udp-сеть-между-пользователями); править можно `ostp rooms`.

| Поле | Тип | По умолчанию | Что делает и когда менять |
|---|---|---|---|
| `subnet` | строка | `"10.88.0.0/16"` | Сеть комнат, `a.b.c.d/p`, p от 8 до 24, внутри частного диапазона (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10), без 10.1.0.1 (собственный адрес сервера в туннеле). Каждый участник получает в ней один адрес. Пока есть комнаты, ни одно соединение клиента не может уйти с этого сервера на адрес из неё, при любом `local_access`. Меняйте, только если она пересекается с сетью, которой пользуются участники. |
| `list` | массив комнат | `[]` | Комнаты. Пусто или нет поля: комнат нет. |

Комната:

| Поле | Тип | По умолчанию | Что делает и когда менять |
|---|---|---|---|
| `name` | строка | обязательно | От 1 до 64 букв, цифр, `-`, `_`, `.`; уникально. Это клиент указывает, чтобы войти (`rooms` в его конфиге, `--room`). |
| `members` | массив строк | `[]` | Кто может войти: `name` или `sub_id` пользователя из `access_keys`. Запись, которой не соответствует ни один пользователь или соответствует несколько, пропускается с предупреждением в журнале. Остальные видят участника по имени пользователя (`sub_id` никогда). |
| `ports` | массив строк | обязательно, минимум один | Что может ходить между участниками, в виде `udp/34197`; не больше 16. `tcp/...` отклоняется: в этой версии только UDP. Датаграмма на любой другой порт отбрасывается. |

```jsonc
"rooms": {
  "subnet": "10.88.0.0/16",
  "list": [
    { "name": "factorio", "members": ["alice", "bob"], "ports": ["udp/34197"] }
  ]
}
```

Адрес участника — хэш имени комнаты и записи как она написана, поэтому он не меняется при перезапусках и при изменении других комнат и участников (две записи, попавшие на один адрес, различаются по порядку имён: поздняя берёт следующий свободный).

## protocol

Протокол на проводе. `protocol.server_key` читается при старте; изменение требует перезапуска. Секции нет: только v5, как в 0.4.x. `ostp check` проверяет `server_key`. `ostp key server`, `ostp key server new`, `ostp key legacy` правят; `ostp key status` печатает `pk`. Не пишется в лог; `Debug` скрывает.

| Поле | Тип | По умолчанию | Что делает и когда менять |
|---|---|---|---|
| `server_key` | строка или `null` | `null` | Статический X25519-ключ сервера, base64url, 43 символа. Секрет, как `access_keys`. С ним сервер говорит протоколом v6 (Noise NKpsk0); публичная половина идёт в ссылки как `pk=`. Без него — только v5. |
| `accept_v5` | boolean | `true` | Продолжать принимать клиентов v5 (старше 0.5.0, ссылки без `pk`) рядом с v6. Игнорируется без `server_key`. `ostp key legacy off`. Планируется убрать в 0.6. |

Сервер без `server_key` принимает v5. Клиент v6 никогда не откатывается на v5. Один порт, одни `access_keys`.

## server_info

Информация оператора для клиентов, только внутри туннеля (`ServerInfo`), до аутентифицированной сессии недоступно. Все поля необязательны; `null` = ничего. Однострочные поля обрезаются пробелами, управляющие символы удаляются, обрезаются до 128 символов; пусто = не задано. `about` — Markdown, до 8192 байт, переносы строк сохраняются, управляющие символы кроме табуляции/перевода строки удаляются. Неизвестные ключи игнорируются; кривая секция игнорируется. Перечитывается на лету.

| Поле | Тип | По умолчанию |
|---|---|---|
| `name` | строка или `null` | `null` |
| `location` | строка или `null` | `null` |
| `contact` | строка или `null` | `null` |
| `about` | строка или `null` | `null` |

## Что вступает в силу без перезапуска

Сервер перечитывает `config.json` каждые 5 секунд. Только если `mode` = `"server"` и JSON разбирается, он применяет:

- `access_keys` (все поля; ключи, удалённые из файла, перестают работать; счётчики трафика удалённых ключей отбрасываются; лимиты обновляются);
- `server_info`;
- `rooms` (участники, которых в списке больше нет, получают сообщение и выходят из комнаты, остальные видят изменение).

Всё остальное — `listen`, `bind_ip`, `debug`/`log`, `outbound`, `api`, `fallback`, `tls`, `subscription`, `dns`, `overnet`, `warp`, `local_access`, `protocol`, `domain`, `config_version` — читается при старте; менять и перезапускать. Команды `ostp manage ...` и `ostp panel` правят файл под блокировкой и атомарно; изменения `access_keys` действуют на запущенном сервере за 5 секунд, остальное требует `ostp restart`.

## Режим relay

`mode = "relay"`, `ostp init relay`. Узел relay перед OSTP-сервером. Клиенты указывают relay; relay пересылает каждый байт на фиксированный upstream OSTP-сервер неизменным. `Клиент -> relay -> целевой сервер`.

**Relay ничего не проверяет.** Relay не принимает решений по безопасности: без ключей доступа, без проверки handshake, ничего не разбирает и не переписывает. Сессии аутентифицирует целевой сервер end-to-end (Noise с PSK, выведенным из `access_key`); всё неверное он отбрасывает. Relay не хранит ключей. Он пересылает только на один фиксированный upstream и возвращает ответы только отправителю, поэтому не рефлектор; усиление равно 1. `access_key`, `protocol`, `tls`, `dns`, `outbound`, `api`, `fallback`, `subscription`, `warp`, `overnet`, `local_access`, `server_info` в режиме relay не читаются.

Relay всё же ограничивает расход ресурсов: не более 4096 одновременных UDP-сессий и 4096 TCP-соединений; новые сессии допускаются 200/с с пиком 200; простаивающая UDP-сессия освобождается через 120 с; таймаут resolve upstream 5 с (UDP) / таймаут connect 8 с (TCP).

**UDP.** Один upstream-сокет на клиентский `host:port`; датаграммы клиента пересылаются дословно; ответы upstream возвращаются только этому клиенту. Сессия по адресу клиента. Тот же порт, что TCP.

**TCP.** Каждое входящее TCP-соединение сплайсится байт в байт на `upstream_tcp`, `TCP_NODELAY` с обеих сторон, без разбора. Так проходят обычный UoT и TLS-on-TCP неизменными (relay не видит внутри TLS; его терминирует TLS-слушатель цели).

**Без hot reload.** Конфиг читается при старте. Приватность лога `log.privacy`, `debug` — legacy.

```json
{
  "mode": "relay",
  "config_version": 6,
  "listen": "0.0.0.0:50000",
  "upstream_tcp": "TARGET_SERVER_IP:50000",
  "upstream_udp": "TARGET_SERVER_IP:50000",
  "debug": false,
  "log": { "privacy": "normal" }
}
```

| Поле | Тип | По умолчанию | Что делает |
|---|---|---|---|
| `listen` | строка или массив строк | обязательно | UDP + TCP адреса. |
| `upstream_tcp` | строка | обязательно, непусто | Следующий hop `host:port` для UoT/TCP. |
| `upstream_udp` | строка | обязательно, непусто | Следующий hop `host:port` для UDP. |
| `upstream_api_url` | строка | `""` | Читается, игнорируется; `ostp check` предлагает удалить. |
| `upstream_api_token` | строка | `""` | Читается, игнорируется. |
| `sync_interval_secs` | целое число | `0` | Читается, игнорируется. |
| `debug` | boolean или `null` | `null` | `log.privacy = "debug"`, если `log.privacy` не задан. |
| `log` | объект или `null` | `null` | `privacy`. |
| `config_version` | целое число или `null` | `null` | Версия схемы. |

## Какие файлы где лежат

Рядом с `config.json`: `warp.json`, `devices.json`, `<name>.json.bak`, `<name>.json.7.bak`, `<config>.lock`, `<config>.<pid>.xxxxxxxx.tmp`, `certs/<domain>/{fullchain.pem,privkey.pem}`, состояние ACME, `logs`. См. `tls.cert_path`. `protocol.server_key` лежит внутри `config.json`, читается только root.
