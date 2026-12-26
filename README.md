# bb на своём домене: вход по сертификату устройства

Открывайте bb, работающий на вашем Маке, с телефона и других устройств по своему адресу, например `https://bb.example.com`. Войти можно только с устройства, которому вы выдали сертификат (mTLS). VPS лишь пересылает зашифрованный поток: TLS, проверка устройства и сам bb остаются на Маке.

Это замена bb connect: там соединение расшифровывается на сервере getbb.app, здесь — только на вашем Маке.

## Как устроено

```mermaid
flowchart LR
  D["Телефон или ноутбук<br/>с сертификатом устройства"] -->|"HTTPS, порт 443"| V["VPS<br/>выбор по имени сайта, лимиты"]
  V -->|"тот же зашифрованный поток<br/>внутри SSH-туннеля"| M["Мак<br/>TLS и проверка устройства"]
  M --> B["bb"]
```

- **VPS** принимает соединения на 443 и по имени сайта (SNI) передаёт их в SSH-туннель к Маку, ничего не расшифровывая. Чужие имена, соединения без TLS и слишком частые попытки он отбрасывает. На порту 80 пропускает к Маку проверки Let's Encrypt, остальное перенаправляет на https.
- **Мак** сам держит туннель: это исходящее SSH-соединение, открывать порты на Маке и роутере не нужно. Туннель обходит VPN и сам восстанавливается после обрывов, см. [«Стабильность»](#стабильность). HAProxy на Маке завершает TLS сертификатом Let's Encrypt и требует сертификат устройства от вашего центра сертификации. Он сверяет список отзыва и при каждом запросе проверяет отпечаток устройства по списку разрешённых. Служебные пути bb (`/internal`, `/install`) закрыты. Certbot на Маке продлевает сертификат сайта сам.
- **Устройство** — браузер с установленным файлом `.p12`. Сайт проверяется обычными доверенными центрами телефона, ставить свой корневой сертификат не нужно.

## От кого защищает

| Кто | Что может |
|---|---|
| Посторонний в интернете | ничего: без сертификата устройства соединение рвётся ещё при установке TLS, до bb не доходит ни байта |
| Тот, у кого оказался ваш телефон | то же, что и вы, пока устройство не отозвано. `./ca.sh revoke` и `./setup-mac.sh reload` закрывают новые соединения сразу, открытые — за 15 секунд |
| Захвативший VPS или его провайдер | видеть адреса и время соединений, оборвать связь, выпустить свой сертификат на домен и показать поддельную страницу. Читать трафик и попасть в настоящий bb не может: ключ сайта и проверка устройств есть только на Маке. Поддельную страницу закрывает CAA-запись, см. [ниже](#caa-запись) |

Центр сертификации ограничен вашим доменом: даже его ключом нельзя подписать сертификат для другого сайта. Ключ центра зашифрован паролем и не покидает Мак.

## Что нужно

- Мак с приложением bb, [Homebrew](https://brew.sh) и Node.js (`brew install node`). Сценарий сам поставит через Homebrew `haproxy`, `openssl@3` и `certbot`; certbot подтянет свежий Python из Homebrew. Для `check.sh` нужен `brew install curl`: встроенный curl macOS не умеет предъявлять сертификат устройства.
- VPS с Debian 12/13 или Ubuntu 22.04/24.04/26.04: вход root или пользователем с sudo по SSH, порты 80 и 443 свободны и открыты в панели провайдера. Хватит самого дешёвого тарифа.
- Домен или поддомен с A-записью на IPv4 этого VPS. AAAA-записи быть не должно.
- Мак включён, не спит и в сети.

## Быстрый старт с агентом

Откройте папку репозитория в агенте (bb, Claude Code, Codex) и напишите: «Настрой доступ к bb по AGENTS.md». Агент спросит домен, адрес VPS и список устройств. От вас понадобится:

1. Создать A-запись домена на IP VPS.
2. Один раз ввести в Терминале пароль центра сертификации: он хранится в Связке ключей, агент его не видит.
3. Установить на телефон файл `.p12`. Пароль к нему лежит рядом, в `p12-password.txt`.

## Вручную

```sh
# Мак: центр сертификации, устройство и ключ туннеля
./ca.sh init bb.example.com       # спросит новый пароль ключа центра
./ca.sh issue iphone              # файлы в ~/.bb-selfhost-mtls/ca/devices/iphone/
./setup-mac.sh key                # открытый ключ туннеля для VPS

# VPS (root)
scp setup-vps.sh root@203.0.113.10:
ssh root@203.0.113.10 'bash setup-vps.sh install --domain bb.example.com --pubkey "ssh-ed25519 AAAA… bb-selfhost-mtls"'

# Мак: туннель, сертификат сайта, HAProxy и адрес в настройках bb
./setup-mac.sh install --domain bb.example.com --vps bbrelay@203.0.113.10
./check.sh --url https://bb.example.com \
  --cert ~/.bb-selfhost-mtls/ca/devices/iphone/cert.pem --key ~/.bb-selfhost-mtls/ca/devices/iphone/key.pem
```

`check.sh` должен закончить строкой `All checks passed.`

`setup-mac.sh install` печатает отпечаток ключа VPS, к которому подключился туннель. Сверьте его с выводом `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` на VPS.

`setup-vps.sh install --ssh-keys-only` заодно выключает вход на VPS по паролю. Сценарий откажется, если у root или пользователя sudo нет SSH-ключа или если sshd этот запрет не применит (например, в `sshd_config` нет `Include` для `sshd_config.d`).

bb и его треды при установке не перезапускаются: `setup-mac.sh` меняет в bb только `BB_APP_URL`, и bb применяет его на ходу.

## Устройства

Папка `~/.bb-selfhost-mtls` скрыта, файл в Finder открывает команда `open -R ~/.bb-selfhost-mtls/ca/devices/iphone/iphone.p12`.

- **iPhone, iPad.** В Finder щёлкните `iphone.p12` правой кнопкой → «Поделиться» → AirDrop. На телефоне: «Настройки» → «Профиль загружен» → «Установить», код телефона, затем пароль из `p12-password.txt`. Откройте адрес в Safari, если спросит — выберите сертификат. «Поделиться» → «На экран „Домой“».
- **Android.** Перенесите `.p12` на телефон. «Настройки» → «Безопасность» → «Шифрование и учётные данные» → «Установить сертификат» → «Сертификат пользователя VPN и приложений». При первом входе Chrome предложит выбрать сертификат.
- **Другой Мак.** Двойной щелчок по `.p12` → «Связка ключей» → «Вход», пароль из `p12-password.txt`. Safari и Chrome спросят сертификат при первом входе.

У каждого устройства свой сертификат, чтобы отзывать их по отдельности. Сертификат действует 825 дней, сроки показывает `./ca.sh list`.

## Обслуживание

| Задача | Как |
|---|---|
| Добавить устройство | `./ca.sh issue <имя> && ./setup-mac.sh reload` |
| Отозвать устройство | `./ca.sh revoke <имя> && ./setup-mac.sh reload` |
| Состояние | `./setup-mac.sh status`: службы, доступен ли Мак по вашему адресу, сертификат, устройства; на VPS от root `bash setup-vps.sh status` (или через `sudo`) |
| Сертификат сайта | продлевается сам, проверка дважды в сутки; вручную `./setup-mac.sh renew` |
| Обновить сценарии | `git pull`, затем `./setup-mac.sh install`: прежние параметры сохраняются |
| Сменить ключ туннеля | удалить `~/.bb-selfhost-mtls/ssh/tunnel_ed25519*`, `./setup-mac.sh key`, на VPS `setup-vps.sh install` с новым ключом, на Маке `./setup-mac.sh install` |
| VPS переустановлен | удалить его строку из `~/.bb-selfhost-mtls/ssh/known_hosts`, повторить установку на VPS и на Маке, сверить отпечаток |
| Выключить | на Маке `./setup-mac.sh uninstall`, на VPS от root `bash setup-vps.sh uninstall`. Центр сертификации и ключи остаются в `~/.bb-selfhost-mtls`; на VPS остаются fail2ban, автоматические обновления и запрет входа по паролю, если его включали |
| Отключить bb connect | `bb plugin disable connect`, если облачный доступ больше не нужен |

Где что лежит. На Маке: всё в `~/.bb-selfhost-mtls/` (центр сертификации, ключ туннеля, сертификат сайта, конфигурация HAProxy, журналы в `logs/`), службы launchd `local.bb-selfhost-mtls.tunnel`, `.haproxy` и `.renew`. На VPS: `/etc/haproxy/haproxy.cfg` (прежний сохраняется рядом с суффиксом `.before-bb-selfhost-mtls`), пользователь `bbrelay`, блок между `# >>> bb-selfhost-mtls >>>` и `# <<< bb-selfhost-mtls <<<` в `/etc/ssh/sshd_config` (копия до изменений — `sshd_config.before-bb-selfhost-mtls`), `/etc/ssh/sshd_config.d/00-bb-selfhost-mtls-keys-only.conf` при `--ssh-keys-only`, `/etc/fail2ban/jail.d/bb-selfhost-mtls-sshd.local`, `/etc/apt/apt.conf.d/20auto-upgrades`, `/etc/bb-selfhost-mtls.conf`.

Лимиты. VPS отбрасывает соединения сверх 30 новых за 10 секунд или 32 одновременных с одного адреса, а от всех вместе — сверх 60 за 10 секунд или 64 одновременных. Мак принимает до 15 новых соединений в секунду и 96 одновременных. Открытой вкладке bb хватает одного-двух соединений.

## Стабильность

Туннель восстанавливается сам: у каждого шага соединения есть предел времени, а после обрыва launchd запускает его заново.

| Что случилось | Что происходит | Вход снова работает |
|---|---|---|
| Мак уснул и проснулся | VPS после минуты тишины закрывает прежнее соединение и освобождает порт, проснувшийся Мак сразу подключается заново | через несколько секунд после пробуждения |
| Связь пропала молча, например сменился Wi-Fi | Мак и VPS замечают это за минуту, Мак подключается заново | примерно через минуту |
| VPS принимает соединение и молчит | Мак ждёт ответа 10 секунд и пробует снова | в пределах 20 секунд после того, как VPS ответит |

**VPN на Маке.** Туннель идёт мимо него, напрямую через Wi-Fi или кабель. VPN рвёт соединения, пока Мак спит, и часть теряет: в замере через него пропали 2 запроса из 10, напрямую ни одного, и ответ приходил вчетверо быстрее. Если напрямую VPS не отвечает, туннель идёт обычной дорогой, через VPN. Выбранный путь виден в журнале:

```sh
grep connecting ~/.bb-selfhost-mtls/logs/tunnel.log | tail -n 1   # directly through en0 — мимо VPN
```

Интернет-провайдер видит при этом SSH-соединение с вашим VPS, но не его содержимое.

**Сон.** Спящий Мак недоступен. `bb keep-awake enable` включает встроенное дополнение bb: пока bb запущен, Мак не засыпает сам, в том числе от батареи, и она садится быстрее. Если достаточно работы от сети: «Системные настройки» → «Аккумулятор» → «Параметры» → «Не переходить в режим сна автоматически при питании от сети, когда дисплей выключен», или `sudo pmset -c sleep 0`. С закрытой крышкой Мак без внешнего монитора уснёт в любом случае.

**Проверка.** `./setup-mac.sh status` заходит на ваш адрес через интернет и сверяет сертификат. `https://bb.example.com reaches this Mac` — путь до Мака работает целиком. `does NOT reach this Mac` — войти снаружи сейчас нельзя, даже если все службы `running`; код завершения тогда не ноль.

## Если не работает

| Признак | Причина | Что делать |
|---|---|---|
| `setup-vps.sh`: `port 80 is taken` или `HAProxy already serves something` | на VPS уже есть веб-сервер | раздел [«Если на VPS уже есть сайты»](#если-на-vps-уже-есть-сайты) |
| `setup-mac.sh`: `the SSH tunnel … does not stay up`, в журнале `Permission denied (publickey)` | VPS не знает ключ туннеля | повторить `setup-vps.sh install` с выводом `./setup-mac.sh key` |
| то же, в журнале `REMOTE HOST IDENTIFICATION HAS CHANGED` | VPS переустановлен или подменён | сверить отпечаток на VPS, удалить его строку из `~/.bb-selfhost-mtls/ssh/known_hosts` |
| то же, в журнале `Connection refused` или `timed out` | неверный адрес или порт SSH | проверить `--vps` и `--ssh-port` |
| certbot: `Timeout during connect`, `Connection refused` | порт 80 закрыт в панели провайдера, A-запись не на VPS или есть AAAA | открыть 80 и 443, проверить `dig +short A` и `dig +short AAAA` |
| certbot: `too many certificates` или `too many failed authorizations` | лимит Let's Encrypt после многих попыток | подождать; для опытов `ACME_SERVER=https://acme-staging-v02.api.letsencrypt.org/directory`, потом удалить `~/.bb-selfhost-mtls/acme` и повторить `install` без `ACME_SERVER` |
| `check.sh`: везде `000` | DNS, закрытый порт, Мак спит, или сработал лимит после частых проверок | `dig`, `./setup-mac.sh status`; подождать 10 секунд |
| `check.sh`: `000` то в одной строке, то в другой | VPN на Маке теряет соединения самой проверки | проверить мимо VPN: добавить в конец команды `-- --interface en0 --resolve bb.example.com:443:203.0.113.10`; имя `en0` — из строки `directly through …` в `tunnel.log` |
| `setup-mac.sh status`: службы `running`, но `does NOT reach this Mac` | туннель ещё поднимается или домен ведёт не на этот VPS | повторить через минуту; затем `dig`, конец `~/.bb-selfhost-mtls/logs/tunnel.log`, на VPS `bash setup-vps.sh status` |
| в `tunnel.log` `remote port forwarding failed` | порт на VPS ещё держит прежнее соединение или заняла другая программа | первое проходит за минуту; второе покажет на VPS `ss -ltnp 'sport = :43480'` |
| `check.sh`: устройство получает `403` | устройство выпущено, но не внесено в список | `./setup-mac.sh reload` |
| `403 forbidden_host` или `forbidden_origin` | в bb другой `BB_APP_URL` | `./setup-mac.sh install` |
| `502` или `503` | bb не запущен или слушает другой порт | запустить bb; порт задаёт `--bb-port` |
| в журналах launchd `Operation not permitted` | данные в «Рабочем столе», «Документах», «Загрузках» или облачной папке, куда службам macOS доступа нет | держать данные в `~/.bb-selfhost-mtls` |

Журналы: `~/.bb-selfhost-mtls/logs/`, `~/.bb-selfhost-mtls/acme/logs/letsencrypt.log`; на VPS `journalctl -u haproxy -u ssh`.

## Ограничения

- Мак должен быть включён, в сети и не спать. Как не дать ему уснуть — в разделе [«Стабильность»](#стабильность).
- Уведомления приходят, только пока вкладка bb открыта.
- Приложение bb для телефона так не подключится: оно работает через getbb.app. Пользуйтесь браузером и ярлыком на экране «Домой».
- Один Мак на один VPS и домен.
- Только IPv4.

## Если на VPS уже есть сайты

Обычная установка откажется: ей нужны свободные 80 и 443. Варианты:

1. **Отдельный VPS.** Самый простой путь.
2. **Общий VPS.** `./setup-vps.sh install --tunnel-only …` настроит пользователя туннеля, sshd, fail2ban и обновления, а HAProxy не поставит. Дальше на 80 и 443 ставится HAProxy, который отдаёт домен bb в туннель, а остальное — вашему веб-серверу. Веб-сервер переезжает на `127.0.0.1:8443` и `127.0.0.1:8080` и получает адреса посетителей по PROXY-протоколу. Образец `/etc/haproxy/haproxy.cfg` (замените `bb.example.com` и порты, если меняли `--port`):

```haproxy
global
    chroot /var/lib/haproxy
    user haproxy
    group haproxy
    maxconn 4096

defaults
    timeout connect 4s
    timeout client 1d
    timeout server 1d

frontend tls
    mode tcp
    bind :443
    tcp-request inspect-delay 5s
    tcp-request content reject unless { req.ssl_hello_type 1 }
    tcp-request content track-sc0 src table bb_rates if { req.ssl_sni -i bb.example.com }
    tcp-request content reject if { req.ssl_sni -i bb.example.com } { sc0_conn_rate gt 30 }
    use_backend bb if { req.ssl_sni -i bb.example.com }
    default_backend sites

frontend http
    mode http
    bind :80
    timeout client 10s
    timeout http-request 10s
    use_backend bb_acme if { hdr(host),field(1,:) -i bb.example.com } { path_beg /.well-known/acme-challenge/ }
    default_backend sites_http

backend bb_rates
    stick-table type ip size 32k expire 30s store conn_rate(10s)

backend bb
    mode tcp
    server tunnel 127.0.0.1:43480

backend bb_acme
    mode http
    timeout server 30s
    server certbot 127.0.0.1:43481

backend sites
    mode tcp
    server web 127.0.0.1:8443 send-proxy-v2

backend sites_http
    mode http
    timeout server 30s
    server web 127.0.0.1:8080 send-proxy-v2
```

Для nginx в каждом `server` замените `listen 80` и `listen 443 ssl` на:

```nginx
listen 127.0.0.1:8080 proxy_protocol;
listen 127.0.0.1:8443 ssl proxy_protocol;
set_real_ip_from 127.0.0.1;
real_ip_header proxy_protocol;
```

Для Caddy то же делают глобальные параметры `http_port 8080`, `https_port 8443`, `default_bind 127.0.0.1` и `servers { listener_wrappers { proxy_protocol { allow 127.0.0.1/32 } tls } }`.

## CAA-запись

CAA-запись разрешает выпуск сертификатов для домена только ACME-аккаунту вашего Мака. Тогда захвативший VPS не получит сертификат на ваш домен и не покажет устройствам поддельную страницу. После установки узнайте адрес аккаунта:

```sh
grep -ho '"uri": *"[^"]*"' ~/.bb-selfhost-mtls/acme/config/accounts/acme-v02.api.letsencrypt.org/directory/*/regr.json
```

И добавьте у регистратора запись для домена bb:

```text
bb.example.com.  CAA  0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456789; validationmethods=http-01"
```

Если удалить `~/.bb-selfhost-mtls/acme`, certbot заведёт новый аккаунт: обновите запись до повторной установки.

## Файлы

| Файл | Где запускать | Что делает |
|---|---|---|
| `ca.sh` | Мак | центр сертификации устройств: создание, выпуск, отзыв, список |
| `setup-mac.sh` | Мак | туннель, HAProxy, сертификат сайта, `BB_APP_URL` в bb; службы launchd |
| `setup-vps.sh` | VPS, root | HAProxy на 80 и 443, пользователь туннеля, sshd, fail2ban, автоматические обновления |
| `check.sh` | Мак или другой компьютер | проверка снаружи: чужих не пускает, устройство проходит, служебные пути закрыты |
| `AGENTS.md` | — | порядок настройки для агента |

Подробности параметров — в начале каждого сценария, их же печатает запуск без аргументов.
