# Runbook P3 — файловый обмен: Samba, WebDAV и selective export (g9s-devbox)

Операторский runbook фазы P3 **для локального варианта поставки (`standalone`)**:
два sibling-сервиса рядом с прежним `devbox`, selective export `home/` и
`workspaces/`, единый численный владелец файлов, host-side подготовка и
двухстадийный preflight — всё выполняется на самом узле командами `docker
compose`. Поставка через панель governetics (Path A, вариант `panel`) без захода
на хост — отдельный [runbook Path A](path-a-panel.md); правила содержимого
конфигов (§6, §7) и клиентские пробы (§9) общие для обоих способов. Базовые
SSH-ключи, первый host-key и клиентская настройка OpenSSH описаны в
[runbook P1](p1-local-core.md), desktop VS Code — в
[runbook P2](p2-vscode-agents.md). Приёмочные статусы и незакрытые пробы —
[validation report P3](../validation/p3-file-exchange.md).

Репозиторий публичный. Все адреса, имена и пути ниже — примеры или
плейсхолдеры. Реальные credentials, внешние адреса, пути к приватным ключам и
значения `.env` в документы, терминальный вывод и VCS не переносить.

## 1. Что даёт P3 и чего не даёт

P3 добавляет к контейнеру `devbox` два независимых контейнера-соседа (sibling).
Новых контейнеров два; третий пункт ниже описывает уже существующий сервис:

- `samba` (`crazymax/samba:4.23.8`) — SMB-шара `devbox`, публикация
  `DEVBOX_SMB_BIND:445`;
- `sftpgo` (`drakkan/sftpgo:v2.7.6`) — WebDAV на контейнерном `:10080`,
  публикация `DEVBOX_WEBDAV_BIND:DEVBOX_WEBDAV_PORT`;
- OpenSSH SFTP (без нового контейнера): доступ под пользователем `dev` остаётся
  fallback на SSH endpoint P1 (`10.0.0.100:2222` в примере). SFTPD самого SFTPGo выключен, отдельного
  SFTP-порта SFTPGo нет.

Оба сервиса видят только:

| Host source | Container target | Назначение |
|---|---|---|
| `$DEVBOX_HOST_PATH/home` | `/export/home` | пользовательский home |
| `$DEVBOX_HOST_PATH/workspaces` | `/export/workspaces` | рабочие проекты |

`system/` и `services/` **не экспортируются**. База SFTPGo (пользователи и
allowlist), passdb Samba и оба конфига живут вне `/export`, в отдельных host-bind
каталогах. Host-ключей SFTPGo в P3 нет: его SFTPD выключен.
OpenSSH SFTP по-прежнему не даёт `dev` читать `system/` и `services/`.

**Границы и принятые риски:**

- Экспортируемый `home/` содержит agent credentials и auth-state. Сетевой export
  такого home — **принятый риск single-operator контура**, не безопасная
  многопользовательская граница. Per-person ownership и audit на диске нет.
- SMB encryption не настроен. SMB использовать только в доверенной LAN/VPN;
  открытый интернет не является поддерживаемым сценарием. Network discovery и
  работу через NAT P3 не обещает.
- WebDAV — plain HTTP с Basic-credentials. При привязке к LAN-адресу адрес,
  логин и пароль идут по сети в открытом виде. В сети, которой не доверяешь,
  оставь `DEVBOX_WEBDAV_BIND=127.0.0.1` и работай через SSH LocalForward (§7.2).
- P3V/VPN sidecar здесь не добавляется. Постоянный public WebDAV, edge/DNS и
  измеренный production source для allowlist — P5. `proxy_allowed` (настройка
  SFTPGo: каким прокси доверять заголовок с адресом клиента) не является списком
  доступа и не заменяет native allowlist.
- Removal/redeploy, backup/restore и destructive migration — P6. Persistence
  переживает restart/recreate с тем же host root, но **persistence ≠ backup**.
- In-flight процессы и клиентские сессии при restart/recreate прерываются.
- Первая установка двухфазная: сначала `devbox` создаёт identity marker, затем
  host-prep создаёт service-каталоги (§4).

## 2. Prerequisites и рабочие переменные

Нужны Linux-узел, Docker Engine с Compose, root/sudo для host-prep и preflight,
`python3` ≥ 3.9, host-side `jq`, `setpriv`, `curl`; pinned Samba image поставляет
`yq` для source-config readback. `sudo -n` в примерах предполагает право запускать
`docker` через sudo без запроса пароля; если sudo запрашивает пароль, убери `-n`. На macOS/Docker Desktop допустимы render и
статические пробы, но ownership/preflight приёмкой не считаются.

Команды ниже выполняются из корня дерева продукта на узле. Проект и endpoint'ы
подставь свои; пример проекта не является обязательным именем:

```bash
cd <PRODUCT_TREE>
export PROJECT=g9s-devbox
export COMPOSE_FILE="$PWD/deploy/compose.yml"
export ENV_FILE="$PWD/.env"
export DOCKER="sudo -n docker"
```

Для краткости далее используется shell-функция текущей сессии:

```bash
dc() {
  $DOCKER compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" -p "$PROJECT" "$@"
}
```

Если открыт новый shell, повтори exports, функцию `dc` и загрузку `.env` (§3) —
иначе host-prep получит пустые `--path/--uid/--gid`. Команды
`sudo … p3-uid-preflight.sh` функцию не используют, но им нужны `PWD`,
`DEVBOX_HOST_PATH` и `PROJECT` — без `PROJECT` preflight уйдёт в проект Compose
по умолчанию и не найдёт контейнеры.

## 3. Canonical compose и `.env`

`deploy/compose.model.yml` — единственный hand-maintained источник. Из него
генератор материализует четыре варианта — два без VPN и два с VPN
([runbook P3V](p3v-vpn.md)). Здесь речь о первых двух: `deploy/compose.yml`
(`standalone` — этот локальный способ установки) и `deploy/compose.panel.yml`
(`panel` — шаблон поставки через панель, [runbook Path A](path-a-panel.md)).
Расходятся они только
внешней доставкой конфигурации: здесь `samba.yml` и `bootstrap.json`
bind-mount'ятся из `$DEVBOX_HOST_PATH/services/<svc>/config`, там их доставляет
панель. В обоих файловые сервисы читают конфиги по одному внутриконтейнерному
пути `/etc/g9s/files/<key>`. Вручную generated файлы не править; `with-vpn` в P3
не материализуется.

```bash
# Create only if absent; noclobber also protects against a concurrent create.
if [ ! -e .env ] && [ ! -L .env ]; then
  (umask 077; set -C; cat .env.example > .env) || exit 1
fi
[ -f .env ] && [ ! -L .env ] || exit 1
chmod 0600 .env || exit 1
"${EDITOR:-vi}" .env || exit 1

python3 deploy/render.py standalone --write
python3 deploy/render.py --check
dc config >/dev/null
```

Ожидание render-check: по строке вида `OK /<абсолютный путь>/deploy/…  sha256=…`
на каждый из двух generated файлов (`compose.yml` и `compose.panel.yml`).
`DIFFERS`, `MISSING` или
`RenderError` — стоп: generated файл восстанавливается render'ом из модели, а
не ручной правкой.

Все ключи `.env.example` обязательны. Подстановки `${KEY:?…}` делают пустой или
отсутствующий ключ ошибкой `config/up`; не заполнять их фиктивными значениями.
P3 добавляет три обязательных ключа:

- `DEVBOX_SMB_BIND` — host-адрес SMB, порт фиксирован `445`;
- `DEVBOX_WEBDAV_BIND` и `DEVBOX_WEBDAV_PORT` — host endpoint WebDAV.

Три существующих ключа получают новых consumers в sibling-сервисах, их смысл
тот же, что в P1:

- `DEVBOX_HOST_PATH` — отдельный абсолютный путь на Linux-узле, вне checkout;
  не используй `/` или каталог другого проекта. Для существующего проекта укажи
  его прежний путь. `DEVBOX_UID` и `DEVBOX_GID` — численные ID владельца файлов
  в `home/` и `workspaces/`, а не ID учётки администратора SFTPGo. На чистом
  дереве marker ещё нет: выбери их один раз — как правило, uid/gid своей учётной
  записи на узле; отдельный host-аккаунт с таким id не нужен (проверено на
  `1000:1000` и `2000:2000`). Первый старт `devbox` запишет их в marker, после
  чего числа в `.env` менять нельзя.

Привязывай SMB только к адресу доверенного интерфейса узла, а не ко всем
интерфейсам (`0.0.0.0`/`::`). Если WebDAV нужен только через SSH, оставь
`DEVBOX_WEBDAV_BIND=127.0.0.1` и выбери свободный локальный порт. Не добавляй
правила проброса с внешнего интерфейса: P3 не публикует WebDAV в интернет.

Для host-prep загрузить только самостоятельно созданный доверенный `.env`, не
печатая его значения:

```bash
set -a
. ./.env || { set +a; exit 1; }
set +a
```

`DEVBOX_UID`/`DEVBOX_GID` должны совпадать с уже существующим marker. Смена
чисел в `.env` — не миграция identity. Все uid/gid записываются каноническим
десятичным числом: `1000`, не `01000`.

## 4. Первая установка local: две фазы

Для существующего healthy P1/P2 с marker начни с шага 3: `up -d devbox` для
создания marker повторять не нужно. Для чистого дерева порядок обязателен.

### Шаг 1 — host-prep без marker

```bash
sudo bash scripts/host-prep.sh \
  --path "$DEVBOX_HOST_PATH" --uid "$DEVBOX_UID" --gid "$DEVBOX_GID"
```

На чистом дереве существующие `home/`, `workspaces/`, `system/`, `services/`
должны быть пусты. Скрипт создаёт/проверяет только пять top-roots:

| Путь | Owner | Mode |
|---|---|---|
| `$DEVBOX_HOST_PATH` | `root:root` | `0755` |
| `home/`, `workspaces/` | `DEVBOX_UID:DEVBOX_GID` | `0750` |
| `system/`, `services/` | `root:root` | `0700` |

Он не создаёт marker и завершается подсказкой двухфазной установки. Не запускай
siblings на этом шаге: first boot `devbox` требует пустой `services/`.

### Шаг 2 — первый старт только `devbox`

```bash
dc build devbox                 # local image; при уже собранном образе можно пропустить
dc up -d devbox
dc ps devbox
```

Первый entrypoint создаёт root-owned `system/identity` (`schema=1`, `uid`,
`gid`), сеет host-key и запускает `sshd`. Дождись `healthy`; marker создаёт
только `devbox`, не host-prep и не siblings.

### Шаг 3 — host-prep с marker: derived-каталоги

Повтори ту же команду:

```bash
sudo bash scripts/host-prep.sh \
  --path "$DEVBOX_HOST_PATH" --uid "$DEVBOX_UID" --gid "$DEVBOX_GID"
```

Теперь создаются шесть derived-каталогов:

| Путь под `services/` | Owner | Mode |
|---|---|---|
| `sftpgo/`, `sftpgo/config/` | `DEVBOX_UID:DEVBOX_GID` | `0750` |
| `sftpgo/state/` | `DEVBOX_UID:DEVBOX_GID` | `0700` |
| `samba/`, `samba/config/`, `samba/state/` | `root:root` | `0700` |

Host-prep проверяет writability `home/`, `workspaces/` и SFTPGo state под
произвольным численным UID:GID, а также невозможность этого UID traverse
`services/`. Существующий derived-каталог с неверным type/owner/mode или symlink
не исправляется молча — это отказ.

**На этом прогоне ожидаем `P3 NOT READY` и exit 1**, потому что operator-owned
конфигов ещё нет. Это не разрешение запускать file-сервисы.

### Шаг 4 — установить два конфига

Сначала измерь подсеть allowlist по §7.1: она нужна уже в этом шаге. Затем
скопируй примеры и замени **все** password placeholders и примерную подсеть. Не вставляй `${DEVBOX_UID}` в YAML/JSON: preflight должен
видеть литеральные канонические числа.

```bash
sudo install -o root -g root -m 0600 \
  deploy/samba.example.yml \
  "$DEVBOX_HOST_PATH/services/samba/config/samba.yml"

sudo install -o "$DEVBOX_UID" -g "$DEVBOX_GID" -m 0640 \
  deploy/sftpgo-bootstrap.example.json \
  "$DEVBOX_HOST_PATH/services/sftpgo/config/bootstrap.json"

sudoedit "$DEVBOX_HOST_PATH/services/samba/config/samba.yml"
sudoedit "$DEVBOX_HOST_PATH/services/sftpgo/config/bootstrap.json"

# После любого редактирования восстановить точный owner/mode:
sudo chown root:root "$DEVBOX_HOST_PATH/services/samba/config/samba.yml"
sudo chmod 0600 "$DEVBOX_HOST_PATH/services/samba/config/samba.yml"
sudo chown "$DEVBOX_UID:$DEVBOX_GID" \
  "$DEVBOX_HOST_PATH/services/sftpgo/config/bootstrap.json"
sudo chmod 0640 "$DEVBOX_HOST_PATH/services/sftpgo/config/bootstrap.json"
```

Подробный контракт файлов — §6 и §7. Пароли Samba не должны содержать `$`:
образ пропускает YAML через `envsubst`.

### Шаг 5 — host-prep READY

```bash
sudo bash scripts/host-prep.sh \
  --path "$DEVBOX_HOST_PATH" --uid "$DEVBOX_UID" --gid "$DEVBOX_GID"
```

Ожидание: оба файла `READY`, writability/isolation probes успешны, финальная
строка `done. P3 prepared and ready`, exit 0. Содержимое конфигов host-prep не
читает и не печатает.

### Шаг 6 — pre-up preflight до запуска writers

`scripts/p3-uid-preflight.sh` — инструмент **локального варианта**: он читает
marker и конфиги на хосте и исполняет Compose/Docker через host-канал. В Path A
он не исполняется — там инварианты держат entrypoint'ы контейнеров и зависимость
от health `devbox` ([runbook Path A](path-a-panel.md) §10).

```bash
sudo DOCKER="sudo -n docker" bash scripts/p3-uid-preflight.sh pre-up \
  --compose "$PWD/deploy/compose.yml" --env-file "$PWD/.env" \
  --project "$PROJECT" --host-path "$DEVBOX_HOST_PATH"
```

Только `RESULT: PASS` и exit 0 разрешают переход. `RESULT: FAIL` останавливает
операторскую цепочку **до** `up`.

### Шаг 7 — запустить все три сервиса и сразу проверить post-start

```bash
dc up -d
dc ps
```

`up -d` создаёт все три сервиса, но `sftpgo` и `samba` стартуют только после
того, как `devbox` стал здоровым (`depends_on` с условием `service_healthy`):
entrypoint `devbox` сверяет marker с `DEVBOX_UID`/`DEVBOX_GID`, и лишь затем
запускаются file-сервисы, чьи entrypoint'ы сверяют конфиг с той же парой. Цена:
контейнер file-сервиса ждёт здорового `devbox` в состоянии `created` (SMB/WebDAV
недоступны не меньше интервала healthcheck — 30 с); нездоровый `devbox` удерживает
их запуск, и `up` завершается отказом `dependency failed to start`. Подробно —
[runbook Path A](path-a-panel.md) §6.5. Двухфазную установку выше это
не отменяет — на шаге 2 по-прежнему поднимается только `devbox`.

Проверяй `dc ps` до двух минут. Переходи дальше, только если все три сервиса
`running` и их healthcheck показывает `healthy`. Если сервис вышел, зациклился
на рестартах, стал `unhealthy` или всё ещё не готов по истечении двух минут,
останови процедуру и разбери отказ по таблице §12; не принимай установку.
После `healthy` без откладывания выполни:

```bash
sudo DOCKER="sudo -n docker" bash scripts/p3-uid-preflight.sh post-start \
  --compose "$PWD/deploy/compose.yml" --env-file "$PWD/.env" \
  --project "$PROJECT" --host-path "$DEVBOX_HOST_PATH"
```

Ожидание `RESULT: PASS`. Положительный сигнал загрузки SFTPGo bootstrap ищется
в логе текущего старта; не откладывай проверку до ротации лога (§12).

`post-start PASS` проверяет конфигурацию и identity работающих сервисов, но не
заменяет клиентские пробы. Установка принята только после того, как пробы §9
(чтение, запись, переименование, удаление через SMB, WebDAV и SFTP) прошли.

## 5. Поставка через governetics Path A

Порядок §4 — локальный вариант. Поставка через панель — второй способ,
самостоятельный runbook: [Path A](path-a-panel.md). Там шаблон — generated
`deploy/compose.panel.yml`, значения ключей и оба конфига задаются в панели,
оператор на хост по SSH не заходит, host-side preflight не исполняется, а
перевод существующего ручного стека выполняется одним Deploy. `deploy/compose.yml`
шаблоном панели не является; порядок §4 (host-prep, pre-up, `up -d`,
post-start) к Path A не переносится.

## 6. Samba native config

Файл: `$DEVBOX_HOST_PATH/services/samba/config/samba.yml`, regular non-symlink,
`root:root 0600`. Отправная точка — `deploy/samba.example.yml`.

### 6.1 Обязательная структура

- `auth` — непустой список mappings; у каждой записи должны быть `user`,
  `group`, `uid`, `gid`, а также пароль через `password` или `password_file`.
- Служебная запись `devbox` имеет ровно `DEVBOX_UID:DEVBOX_GID` и ту же группу,
  которая указана в `force group`. Она владеет записанными файлами и намеренно
  отсутствует в `validusers`.
- Отдельная запись оператора имеет собственные uid/gid/group и используется для
  входа SMB. В примере это `operator`, не реальный аккаунт.
- `global` обязан содержать ровно по одной непустой строке `force user = devbox`
  и `force group = devbox`, а также `fruit:nfs_aces = no`.
- `share` — ровно один mapping, например `name: devbox`, с `path: /export`,
  `readonly: "no"`, **`guestok: "no"`** и непустым **`validusers`**.
  `/export` содержит только `home` и `workspaces`; вторая шара не разрешена.

**Identity сверяется на старте контейнера.** В `global` ровно одна строка
`force user` и одна `force group`. Запись `auth`, названная в `force user`, —
единственная с этим именем и несёт uid/gid, равные `DEVBOX_UID`/`DEVBOX_GID`;
запись, предоставляющая группу `force group`, — единственная с этим `group` и
несёт gid, равный `DEVBOX_GID`. Нарушение — отказ entrypoint до старта сервиса
(exit 1), в обоих вариантах поставки; в локальном варианстве pre-up отказывает
ещё раньше.

Не меняй поле `group` на пустое: образ создаёт Linux group именно под этим
именем. Пропущенные YAML-поля могут превращаться образом в строку `null`.

### 6.2 Маски и symlink-политика

Маски задаёт pin-образ, symlink-параметры — литералы compose; post-start preflight
локального варианта требует те же значения effective:

| Параметр | Обязательное значение |
|---|---|
| `create mask`, `force create mode` | `0664` |
| `directory mask`, `force directory mode` | `0775` |
| `fruit:nfs_aces` | `no` |
| `wide links` | `No` |
| `follow symlinks` | `Yes` |
| `allow insecure wide links` | `No` |

Внутренние symlink в пределах `/export` работают; absolute/relative escapes в
`/etc`, `system/`, Samba/SFTPGo state должны отклоняться. Не «чинить» это через
`wide links=yes`.

В `global` запрещены override `wide links`, `follow symlinks`,
`allow insecure wide links`, `unix extensions`, `smb3 unix extensions`.
В share `options` дополнительно запрещены `path`, `force user`, `force group` и
те же symlink-параметры. `path` задаётся только полем шары и ровно `/export`;
`force user/group` — только в `global`. Файл — один YAML-документ: второй
документ отклоняется (образ рендерит каждый). Проверки регистронезависимы и
устойчивы к пробелам и табам между словами имени параметра; пробел внутри
слова перед сопоставлением не удаляется — запись `fru it:nfs_aces = yes`
проходит проверку, а Samba читает её как `fruit:nfs_aces` (умышленная
конструкция, предел §14). Такие override дают fail-loud отказ
entrypoint/preflight.

**Ownership-граница.** Однородные маски и `fruit:nfs_aces = no` держат
UNIX-права при работе Finder; их override запрещён на старте контейнера:

- `fruit:nfs_aces = no` стоит в `global` ровно одной строкой; иных
  `fruit:`-параметров нет ни в `global`, ни в share `options`;
- в `global` и в share `options` запрещены override масок создания (`create
  mask`/`create mode`, `directory mask`/`mode`, `security mask`, `force create
  mode`, `force directory mode`, `force directory security mode`, `force
  security mode`, `directory security mask`), параметров наследования ACL
  (`inherit owner`/`permissions`/`acls`, `map acl inherit`, `nt acl support`,
  `store dos attributes`), `vfs objects` и `admin users`;
- `admin users` не задаётся ни в `global`, ни в share `options`, поле шары
  `adminusers` пусто; `$` и перевод строки не встречаются ни в одном значении
  или ключе файла (образ подставляет переменные окружения и пишет каждую
  строку отдельной строкой `smb.conf`).

Маски остаются значениями pin-образа (`0664`/`0775`); нарушение — отказ
entrypoint до старта сервиса, в обоих вариантах поставки. Полный allow-list
остальных параметров пока отсутствует; это названный предел §14.

**Имена записей `auth`.** `user` и `group` должны быть новыми для образа.
Имя, которое в образе уже есть (`root`, `users`, `nobody`, `nogroup`), образ не
пересоздаёт — заявленный `uid`/`gid` не применится, и files станут
принадлежать другой identity, хотя проверка старта пройдёт. Флаги образа
(`recycle`, `timemachine`) держи выключенными: `recycle: "yes"` подменяет
`vfs objects` шары.

### 6.3 WARN-путь — не безопасный production preset

По решению оператора отсутствующий/пустой пароль без `password_file`,
`guestok != "no"` или пустой `validusers` дают громкие `WARNING`, но **не
блокируют старт**. Это допущение для локальной VM, не рекомендация для
secrets-bearing home.

Последствия реальные, не декларативные:

- guest-конфиг с пустым `validusers` может позволить anonymous/unknown user
  реально листать шару;
- отсутствующий `password` без `password_file` образ может превратить в
  литеральный пароль `null`;
- preflight может выдать WARN + PASS: PASS означает согласованность identity и
  mounts, не безопасность guest-конфигурации.

Для рабочей установки обязательны `guestok: "no"`, непустой `validusers` и
сильные уникальные пароли.

### 6.4 Password rotation и identity change

Пароли применяются при каждом старте. Ротация пароля: правка файла →
`dc restart samba` → немедленно post-start preflight.

**uid/gid/group применяются только при recreate.** Restart/plain start того же
контейнера сохраняет прежнюю `/etc/passwd` identity, хотя лог образа может снова
печатать `Creating user …`. Для смены identity:

```bash
dc up -d --force-recreate samba
# сразу:
sudo DOCKER="sudo -n docker" bash scripts/p3-uid-preflight.sh post-start \
  --compose "$PWD/deploy/compose.yml" --env-file "$PWD/.env" \
  --project "$PROJECT" --host-path "$DEVBOX_HOST_PATH"
```

Если marker не совпадает с новыми uid/gid, правкой `samba.yml` миграцию не
выполнить: нужна отдельная явная миграция владельцев, вне P3. Записи `auth` при
этом обязаны нести uid/gid, равные `DEVBOX_UID`/`DEVBOX_GID` (§6.1): запись с
другими числами отклоняется — pre-up, а в обоих вариантах и entrypoint на старте.

## 7. SFTPGo bootstrap, WebDAV и allowlist

Файл: `$DEVBOX_HOST_PATH/services/sftpgo/config/bootstrap.json`, regular
non-symlink, `DEVBOX_UID:DEVBOX_GID 0640`. Отправная точка —
`deploy/sftpgo-bootstrap.example.json`.

### 7.1 Разрешённая форма

- Top-level секции только `admins`, `users`, `ip_lists`, `version`.
- Не менее одного admin; у admins/users задаются credentials файла, не env.
- Для каждого пользователя `home_dir` ровно **`/export`**, без завершающего `/`
  и без подкаталога. Не добавляй `virtual_folders` или `filesystem`.
- **Group mappings запрещены как часть export-границы.** Не добавляй
  `users[].groups`: допустимы только absent, `null` или `[]`, а безопасный
  пример — вообще без этого поля. Primary-группа SFTPGo может подменить
  `home_dir`/filesystem, а primary/secondary mappings — добавить virtual
  folders, включая ссылки на DB-only группы, переживающие restart. Не создавай
  такие группы/mappings и через REST: P3 поддерживает REST для описанного
  отзыва, не обходной групповой контур.
- `permissions` — object с единственным ключом `/` и списком string rights.
  Не добавляй права `create_symlinks`, `chmod`, `chown` или `*`; не создавай
  отдельные permission keys для подпутей. Пример содержит достаточный набор
  `list/download/upload/overwrite/delete/rename/create_dirs`.
- `ip_lists` — непустой список mappings; каждая запись имеет `type: 1`
  (это allow-list; `2` было бы deny-list), `mode: 1` (доступ разрешён; `2` —
  запрещён) и конкретный **string** `ipornet`; `protocols: 0` означает все
  протоколы (иначе сумма: 1 SSH, 2 FTP, 4 WebDAV, 8 HTTP). Одиночный адрес без `/` допустим. Любой prefix length **0**
  запрещён семантически, независимо от адреса и написания: `0.0.0.0/0`,
  `::/0`, `0:0:0:0:0:0:0:0/0`, `192.0.2.1/0`, `2001:db8::/0` — FAIL. После
  upstream masking каждая такая сеть становится whole-family wildcard.
  Non-string или malformed `ipornet` — тоже FAIL. IPv4-mapped запись в любом написании
  (`::ffff:0:0/96`, `::ffff:10.0.0.0/104`) — FAIL: SFTPGo нормализует её в сеть
  IPv4 (`0.0.0.0/0`), то есть правило нулевой длины префикса иначе обходится.
- Ключи объекта — строчной латиницей, цифрами и подчёркиванием, как в примере
  (`users`, не `Users`): декодер SFTPGo регистронезависим, а проверка — точная.
  Файл — UTF-8 без byte-order mark (jq его пропускает, загрузчик SFTPGo — нет).

  Эти правила в локальном варианте проверяет pre-up, а в обоих вариантах
  держит entrypoint `sftpgo`: структурно неверный или нарушающий export-границу
  `bootstrap.json` завершает контейнер с exit 1 до старта сервиса. Диагностика
  называет только категорию и индекс записи, не содержимое файла.
- Сохрани `127.0.0.1/32` для loopback health access. Примерная
  `172.19.0.0/16` — **не универсальное значение**: замени её на измеренную
  подсеть internal admin/user path. Для стандартного local project подсеть
  можно посмотреть после первого `devbox` старта:

  ```bash
  $DOCKER network inspect "${PROJECT}_default" \
    --format '{{range .IPAM.Config}}{{.Subnet}}{{println}}{{end}}'
  ```

  Если имя сети отличается, сначала посмотри networks фактического `devbox`;
  не угадывай диапазон. Без host-доступа тот же адрес и префикс видны из
  SSH-входа в `devbox` (`ip -4 addr show`) — [runbook Path A](path-a-panel.md)
  §4.2. Source внешнего public edge не измеряется в P3 — это P5.

При включённом allowlist пустой список запрещает всех, включая health. Не-listed
WebDAV source получает `503` до auth, REST — `403`; `401` означает, что источник
дошёл до auth, но credentials отсутствуют/неверны.

### 7.2 Сетевые слушатели

- SFTPD SFTPGo выключен (`:0`).
- WebDAV слушает `:10080`; только этот listener имеет host publication.
- HTTPD/WebAdmin/REST слушает `:8080` на compose network **без host
  publication**. WebClient выключен.
- Defender и native global allowlist включены. Публикации admin endpoint нет.

С клиентской машины internal-only admin channel доступен через SSH
LocalForward в `devbox`:

```bash
ssh -N -L <LOCAL_ADMIN_PORT>:sftpgo:8080 g9s-devbox
```

WebDAV user-path тем же способом:

```bash
ssh -N -L <LOCAL_DAV_PORT>:sftpgo:10080 g9s-devbox
```

Тогда URL соответственно `http://127.0.0.1:<LOCAL_ADMIN_PORT>` и
`http://127.0.0.1:<LOCAL_DAV_PORT>/`. Пароли передавать через operator-owned
`0600` credential/netrc файл, не аргументом командной строки.

### 7.3 Merge-only: выдача, ротация и отзыв

`SFTPGO_LOADDATA_MODE=0` означает **add/update при каждом старте**, не
reconcile:

- файл добавляет новые и обновляет существующие `admins`, `users`, `ip_lists`;
- запись, существующая только в DB, переживает restart и recreate;
- удаление строки из файла само по себе ничего не удаляет из DB;
- allowlist-запись, удалённую через REST, но оставленную в файле, следующий
  старт вернёт.

Поэтому отзыв пользователя или allowlist entry — строго четырёхчастная
процедура: **REST DELETE и проверка `404` по internal channel → удалить объект
из bootstrap.json → restart → повторно проверить `404`**. Если удаляется запись
allowlist, заранее убедись, что канал администратора продолжит работать через
другую разрешённую запись; иначе не начинай отзыв из этого канала.

Пример команд на клиенте с `curl` и `jq`, при открытом admin LocalForward:

- `ADMIN_NETRC` — локальный файл оператора с режимом `0600` и форматом
  `machine 127.0.0.1 login <BOOTSTRAP_ADMIN_USERNAME> password <BOOTSTRAP_ADMIN_PASSWORD>`.
  Возьми данные из секции `admins`, а не учётку WebDAV. Создай файл редактором,
  не передавая пароль в командной строке.
- Успешное получение токена подтверждает, что admin-канал доступен.
- Блоки DELETE для пользователя и для записи allowlist независимы: выполни
  тот, который нужен.
- При ошибке любой команды или при GET с кодом, отличным от `404`,
  остановись и не редактируй bootstrap. Token и пароли не печатать.

```bash
export BASE='http://127.0.0.1:<LOCAL_ADMIN_PORT>'
export ADMIN_NETRC='<OPERATOR_ADMIN_NETRC_0600>'

TOKEN=$(curl -fsS --netrc-file "$ADMIN_NETRC" "$BASE/api/v2/token" \
  | jq -er '.access_token')

# Пользователь: DELETE и немедленный readback (ожидание после DELETE — 404).
curl -fsS -o /dev/null -X DELETE \
  -H "Authorization: Bearer $TOKEN" \
  "$BASE/api/v2/users/<USERNAME>"
curl -sS -o /dev/null -w '%{http_code}\n' \
  -H "Authorization: Bearer $TOKEN" \
  "$BASE/api/v2/users/<USERNAME>"

# Allowlist: аналогичный DELETE; <IP_OR_NET> URL-encoded, например slash = %2F.
curl -fsS -o /dev/null -X DELETE \
  -H "Authorization: Bearer $TOKEN" \
  "$BASE/api/v2/iplists/1/<IP_OR_NET>"
curl -sS -o /dev/null -w '%{http_code}\n' \
  -H "Authorization: Bearer $TOKEN" \
  "$BASE/api/v2/iplists/1/<IP_OR_NET>"
unset TOKEN
```

Удали соответствующий объект из `bootstrap.json` через `sudoedit`, восстанови
owner/mode, затем на узле:

```bash
dc restart sftpgo
sudo DOCKER="sudo -n docker" bash scripts/p3-uid-preflight.sh post-start \
  --compose "$PWD/deploy/compose.yml" --env-file "$PWD/.env" \
  --project "$PROJECT" --host-path "$DEVBOX_HOST_PATH"
```

После restart получи новый token тем же непечатающим способом и повтори GET:
ожидание `404` для удалённого user/list entry. Для пользователя отрицательная
WebDAV-проба должна получить `401`. Если post-start обнаружил ошибку загрузки,
writer `sftpgo` будет остановлен; сначала исправь файл, затем start/recreate и
readback. Не считай удаление завершённым до readback после restart.

## 8. Точный mount-контракт

Preflight требует не «похожий» набор mounts, а точное равенство
source↔target↔type↔mode в rendered Compose и в фактическом `docker inspect`.

| Service | Ровно эти mounts |
|---|---|
| `devbox` | `$DEVBOX_HOST_PATH` → `/var/lib/devbox`, bind rw; других mounts нет |
| `samba` | `services/samba/config` → `/etc/g9s/files`, bind **ro**; `services/samba/state` → `/data`, bind rw; `home` → `/export/home`, bind rw; `workspaces` → `/export/workspaces`, bind rw |
| `sftpgo` | `services/sftpgo/config` → `/etc/g9s/files`, bind **ro**; `services/sftpgo/state` → `/var/lib/sftpgo`, bind rw; `home` → `/export/home`, bind rw; `workspaces` → `/export/workspaces`, bind rw |

Внутриконтейнерный путь конфига у обоих сервисов один — `/etc/g9s/files/<key>`;
сервисы различаются именем, а не target. Таблица — whitelist локального
варианта; в Path A каталог `/etc/g9s/files` дописывает шаблону панель, и этот
preflight не исполняется.

Все sources находятся под rendered devbox root. Дополнительный bind `system/`,
подмена `/export/home` на service state, named/anonymous volume и `docker.sock`
не допускаются: missing, extra, duplicate, non-bind, changed source и ro/rw
drift — отклонения.

- В post-start подтверждённое отклонение останавливает только соответствующий
  writer.
- Контейнер writer отсутствует или не определяется однозначно (нет контейнера,
  несколько ID, отказ `compose ps`): известное расхождение в rendered Compose
  остаётся `FAIL`, блокировка не заявляется.
- Контейнер запущен, а его фактические mounts прочитать нельзя: подтверждённое
  расхождение rendered Compose всё равно останавливает этот writer.
- Rendered mount-set не читается: фактические mounts всё равно проверяются при
  доступном runtime.
- Недоверенный общий root или marker — общий отказ без попытки stop.
- Каналы чтения внутри одного writer независимы: отказ `getent`, `id`,
  `inspect` или чтения лога, как и пустой ответ, даёт `NOT PROVEN` только для
  значений этого канала, а подтверждённое расхождение из другого канала
  по-прежнему останавливает этот writer. Устраняй причину `NOT PROVEN` и
  повторяй post-start до `PASS`.

`--host-path` — только cross-check. Если он отличается от root, извлечённого из
rendered devbox bind, результат FAIL «two different roots». Noncanonical
rendered devbox mount set — тоже FAIL без stop, но фактический mount set всё
равно сверяется полностью: совпадающий extra/non-bind/rw drift в rendered и
actual не даёт молчаливого PASS. Devbox root/mount drift и form-ошибки сами по
себе никого не останавливают; `devbox` preflight не останавливает никогда.

## 9. Export-граница и владельцы

- SMB URL примера: `smb://10.0.0.100/devbox`; login — operator account из
  `samba.yml`. Внутри должны быть только `home` и `workspaces`.
- WebDAV root имеет `/home/` и `/workspaces/`; PROPFIND/PUT/GET/DELETE должны
  работать только с авторизованным пользователем и разрешённым source.
- OpenSSH SFTP: `sftp g9s-devbox`, пути `/var/lib/devbox/home` и
  `/var/lib/devbox/workspaces`; `system/` и `services/` отклоняются.
- Все три протокола создают файлы с numeric owner `DEVBOX_UID:DEVBOX_GID`.
  Samba использует `force user/group`; SFTPGo работает как numeric `user`;
  OpenSSH работает как `dev`.

**Названный предел — режимы создания различаются:** SMB файлы/каталоги —
`0664/0775`; WebDAV и OpenSSH SFTP — `0644/0755` по umask. Одинаковый owner не
означает одинаковый mode. Не выравнивай это через опасные `chmod/chown` права
SFTPGo или Samba mask override.

Для штатной клиентской проверки создай три разных временных файла с
безобидным содержимым. Загрузи каждый через свой протокол в `workspaces/`
под уникальным именем, скачай обратно и сравни с оригиналом. Для SMB и
OpenSSH SFTP также проверь переименование и повторное скачивание. Для
WebDAV проверь `PROPFIND` (ожидается `207`), затем `PUT` и `GET` по URL
`/workspaces/<WEBDAV_TEST_FILE>`. Запрос без credentials к тому же WebDAV URL
из разрешённого источника должен вернуть `401`; запрос из источника вне
allowlist отклоняется до аутентификации (`503`).

Команды клиентов (credential-файлы — локальные, режим `0600`; значения в
командную строку не подставлять):

```bash
# SMB: файл вида "username = <SMB_USER>\npassword = <SMB_PASSWORD>", 0600
smbclient //<DEVBOX_SMB_BIND>/devbox -m SMB3 -A <SMB_AUTH_FILE> -c 'ls'

# WebDAV через LocalForward из §7.2; netrc вида
# "machine 127.0.0.1 login <WEBDAV_USER> password <WEBDAV_PASSWORD>", 0600
curl --netrc-file <WEBDAV_NETRC> -X PROPFIND -H "Depth: 1" http://127.0.0.1:<LOCAL_DAV_PORT>/
curl --netrc-file <WEBDAV_NETRC> -T <LOCAL_FILE> http://127.0.0.1:<LOCAL_DAV_PORT>/workspaces/<WEBDAV_TEST_FILE>
curl --netrc-file <WEBDAV_NETRC> -o <DOWNLOADED_FILE> http://127.0.0.1:<LOCAL_DAV_PORT>/workspaces/<WEBDAV_TEST_FILE>
curl --netrc-file <WEBDAV_NETRC> -X DELETE http://127.0.0.1:<LOCAL_DAV_PORT>/workspaces/<WEBDAV_TEST_FILE>
# без credentials из разрешённого источника — ожидается 401
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:<LOCAL_DAV_PORT>/

# OpenSSH SFTP — как в P1
sftp g9s-devbox
```

**Finder (macOS), кратко.** Убедись, что в `samba.yml` задан твой собственный
пароль учётки `operator`: если конфиг был сгенерирован вслепую, сначала
ротируй пароль по §6.4 (значения паролей в терминал и протоколы не выводить).
Затем ⌘K → `smb://<DEVBOX_SMB_BIND>/devbox` → «Подключиться» →
«Зарегистрированный пользователь», имя `operator`, этот пароль. Finder сохранит
пароль в Keychain. В шаре должны быть только `home` и `workspaces`;
создай, переименуй и удали тестовый файл; каталогов `system` и `services` быть
не должно. Закончи извлечением тома.

Проверку «источник вне allowlist → `503`» выполняй запросом к опубликованному
`DEVBOX_WEBDAV_BIND:DEVBOX_WEBDAV_PORT` с машины, чей адрес не входит в
`ip_lists`. Через SSH LocalForward запрос приходит из контейнера `devbox`, и
SFTPGo видит адрес `devbox` в compose-сети — эта подсеть должна быть в
`ip_lists` (измерение — §7.1). Не используй рабочие файлы или
секреты как тестовые данные.

Проверь владельца на узле, пока файлы ещё существуют (для переименованных
файлов укажи новые имена):

```bash
sudo stat -c '%u:%g %a %n' \
  "$DEVBOX_HOST_PATH/workspaces/<SMB_TEST_FILE>" \
  "$DEVBOX_HOST_PATH/workspaces/<WEBDAV_TEST_FILE>" \
  "$DEVBOX_HOST_PATH/workspaces/<SFTP_TEST_FILE>"
```

Сверь `uid:gid` каждого файла с `DEVBOX_UID:DEVBOX_GID`. После сверки удали
только три созданных тестовых файла через соответствующие клиенты и убедись,
что их больше нет в листинге. Для WebDAV после успешного DELETE повторный GET
по тому же URL должен вернуть `404`.

## 10. Restart, recreate и persistence

| Изменение | Операция | Обязательный readback |
|---|---|---|
| Samba password | `dc restart samba` | post-start + SMB login/list |
| Samba uid/gid/group | `dc up -d --force-recreate samba` | post-start + numeric identity |
| SFTPGo add/update из файла | `dc restart sftpgo` | post-start + REST/WebDAV readback |
| SFTPGo revoke | REST DELETE + файл + `dc restart sftpgo` | post-start + 404/401 после restart |
| `.env` ports/binds или compose model | `dc up -d` / целевой `--force-recreate` | ps, mounts, ports, post-start |
| SSH authorized keys | процедура P1: recreate `devbox` | P1 positive/negative battery |

Restart сохраняет container ID; recreate обязан дать новый ID. После каждого
restart/recreate siblings сразу запускай post-start. Не используй plain restart
как способ применить новый env: env контейнера фиксируется при создании.

Persistent state находится в host-bind дереве:

- SFTPGo: DB с users и allowlist — `services/sftpgo/state/` (host-ключей в P3 нет — SFTPD выключен);
- Samba: passdb и secrets — `services/samba/state/`;
- пользовательские файлы — `home/`, `workspaces/`;
- VS Code Server, extensions, agent CLI/auth state — в `home/`.

Container writable layer persistent state не является: Samba `smb.conf` и OS
identity пересобираются по правилам образа. `/tmp` контейнера recreate не
переживает. `down` не удаляет host root, но полное removal/redeploy и backup
остаются P6; `down -v` процедурой P3 не является.

Для приёмочного цикла сначала закрой активные SMB/WebDAV/SSH/VS Code сессии,
сними согласованные before-манифесты вне контейнера, выполни один restart-цикл,
затем отдельный recreate-цикл и сравни after. Манифест — два отсортированных
списка по `home/` и `workspaces/`: тип/путь/владелец/права/размер каждого
объекта и контрольные суммы файлов, без печати содержимого (`home/` доступна
только владельцу и root, поэтому нужен `sudo`):

```bash
( cd "$DEVBOX_HOST_PATH" && sudo find home workspaces -xdev -printf '%y %P %U:%G %m %s\n' | sort ) > <MANIFEST>.layout
( cd "$DEVBOX_HOST_PATH" && sudo find home workspaces -xdev -type f -exec sha256sum {} + | sort ) > <MANIFEST>.content
```

Не объединяй два цикла в один before/after. В live отдельно подтверди reconnect VS Code и сохранность
home/workspaces; TEST persistence не заменяет этот шаг.

## 11. Наблюдение, healthcheck и limits

```bash
dc ps
dc logs --tail=100 samba
dc logs --tail=100 sftpgo
$DOCKER inspect --format '{{.Name}} {{.State.Status}} {{.RestartCount}}' '<CONTAINER_NAME>'
```

Не выводи полный env или config values. `docker inspect` выбирать только нужные
поля; preflight уже скрывает rendered JSON, bootstrap, inspect и log content.

| Service | Healthcheck доказывает | CPU / memory / PIDs upper bounds |
|---|---|---|
| `devbox` | sshd config/listener и state roots; не VS Code/LLM | per-node `.env` |
| `sftpgo` | `sftpgo ping` / health endpoint; не полный WebDAV write path | `1.0 / 256m / 128` |
| `samba` | живой SMB listener; guest `ACCESS_DENIED` в healthcheck может быть healthy | `1.0 / 512m / 256` |

У всех сервисов `restart: unless-stopped`, `stop_grace_period: 30s`, json-file
rotation `10m × 3`. Limits — upper bounds, не reservations. Real-env RSS
замеры — в validation report; короткая передача не доказывает пиковый RSS.
Healthcheck и `RESULT: PASS` не заменяют реальные protocol probes.

## 12. Типовые отказы и диагностика

| Наблюдение | Значение | Действие |
|---|---|---|
| `DEVBOX_… is not set`, `config/up` rc 1 | Обязательный key пуст/отсутствует; `${KEY:?}` сработал | Исправить `.env`; не заводить default в compose |
| `bind source path does not exist` | Host path не подготовлен; daemon его не создаёт | Остановиться, host-prep, повторить; не создавать вручную частичное дерево |
| Bind mount отказывает на хосте с SELinux (enforcing) | Метки контекста не дают контейнеру читать host-bind | Не отключать SELinux вслепую; задать контекст для `$DEVBOX_HOST_PATH` по документации хоста. SELinux-хост в real-env P3 не проверялся |
| `P3 NOT READY`, host-prep rc 1 | Derived dirs готовы, но отсутствует operator config | Положить оба файла с точным owner/mode; повторить host-prep |
| marker schema/uid/gid mismatch | Дерево принадлежит другой identity | Не менять marker или `.env` вслепую; нужна явная migration/adoption вне P3 |
| `01000` / `1e3` / padded uid | Form-FAIL: запись не canonical decimal | Записать `1000`; это не writer mismatch и не повод останавливать writers |
| `two different roots` | `--host-path`/env и rendered devbox bind разошлись | Использовать один effective root; pre-up FAIL, post-start devbox drift никого не останавливает |
| `RESULT: FAIL — writer blocked: samba` | Подтверждён source/effective/mount mismatch Samba | Сохранить вывод, исправить причину; identity — recreate; затем pre-up/post-start |
| `RESULT: FAIL — writer blocked: sftpgo` | Numeric/mount mismatch или лог `unable to load initial data` | Исправить user/mount/bootstrap; start/recreate и немедленный readback |
| `RESULT: FAIL — writer block NOT PROVEN: …` | Mismatch найден, но `compose stop` сам не подтверждён | Проверить фактическое состояние writer; не сообщать блокировку как успех |
| `RESULT: NOT PROVEN — services: …` | Container/readback/log signal отсутствует или неисправен | Не засчитывать PASS; восстановить readback и повторить |
| Samba `invalid Samba config`, exit 1/restart-loop | Missing/unparsable/no-auth/no-share/не `/export`/запрещённый override/identity или ownership-граница нарушены | Восстановить валидный файл и recreate; частично применённая шара не допустима |
| SFTPGo missing/unreadable bootstrap, exit 1 | Product entrypoint fail-loud | Восстановить regular readable файл и owner/mode |
| SFTPGo `invalid SFTPGo bootstrap`, exit 1 | Структура или export-граница нарушены; сообщение называет категорию и индекс записи | Исправить файл по §7.1 и restart/recreate; pre-up в локальном варианте должен был отказать раньше |
| SFTPGo broken: структурно верен, но не загрузился; процесс healthy | Upstream отклонил загрузку по своей причине, только логирует и продолжает на старой DB | Pre-up такой случай не видит; post-start по ошибке в логе блокирует writer. Не полагаться на container exit — named limit 9 |
| WebDAV `503`, REST `403` без auth prompt | Source не в allowlist | Проверить фактический source и конкретные `ip_lists`; не добавлять `/0` |
| WebDAV `401` | Source достиг auth, credentials пусты/неверны | Проверить operator credential file; это не allowlist negative |
| Anonymous SMB листает шару | WARN-only guest/null-password preset реально небезопасен | Немедленно вернуть `guestok: "no"`, непустой `validusers`, нормальные пароли; restart/recreate и auth-negative probes |
| Нет строки `data loaded from file` | Сигнал мог уйти из `10m×3` rotation или loaddata снят | Восстановить canonical config; запускай post-start сразу после start/restart/recreate. При необходимости recreate `sftpgo` и сразу проверь; NOT PROVEN не превращать в PASS |

Правило замены в сообщениях preflight не зависит от locale: каждый
управляющий байт (0x01–0x1F, 0x7F) заменяется видимым `?`, остальной текст
проходит как есть. Значение, которое в текущем locale узла не считается
печатаемым, показывается как `<unprintable>`. Сообщение ограничено 2048
символами. Вывод самих инструментов (`compose stop`) preflight не
переписывает.

Для любого отказа сохранить точный `RESULT`, stderr и rc. Не «дочищать»
NOT PROVEN ручными предположениями и не отключать preflight.

## 13. Secrets hygiene

- Значения паролей, tokens, private keys и содержимое credential files не
  печатать. Не использовать `echo "$TOKEN"`, `env`, полный `docker inspect` или
  `cat` конфигов в протоколах.
- (Только для тестовой валидации; не шаг установки.) TEST credentials
  генерируются вслепую на узле: скрипт генерации пишет сразу в целевые файлы, выводит только owner/mode/stat; клиентские credential files —
  временные `0600` вне VCS. TEST и финальные credentials не смешивать.
- Финальные credentials создаёт и хранит оператор. Агент/исполнитель получает
  только факт готовности файлов и non-secret readback, не значения.
- `.env` не коммитить: `.gitignore` содержит `.env`, `.env.*` с исключением
  `.env.example`, а также `secrets/`. `.dockerignore` исключает `.env`,
  `secrets/`, `deploy/`, docs/tests и metadata из build context.
- **`.gitignore` не содержит общего правила для любых `samba.yml` и
  `bootstrap.json`.** Поэтому рабочие файлы держать только в
  `$DEVBOX_HOST_PATH/services/…` **вне checkout** либо в предусмотренном
  gitignored secret-контуре. Не копировать заполненные файлы в `deploy/` или
  корень репозитория; перед commit всё равно проверить `git status`. В Path A
  заполненные файлы — невидимые файлы проекта в панели, их исходные значения
  держатся в том же предусмотренном secret-контуре
  ([runbook Path A](path-a-panel.md) §4.3).
- Public docs и примеры содержат только placeholders. Примерные пароли заменить
  до preflight; не использовать один TEST secret в live.

## 14. Названные пределы P3

1. **Named limit 9 — верный bootstrap, который не загрузился.**
   Entrypoint проверяет читаемость, структуру и export-границу `bootstrap.json`
   и отказывает на старте; но файл, который структурно верен, а загрузку
   отклонил сам upstream, на старте не отличить — SFTPGo только логирует
   ошибку и продолжает работать на прежней DB. Такой случай ловится только по
   журналу после старта: здесь — post-start по success/failure-сигналу, в
   Path A — никак ([runbook Path A](path-a-panel.md) §10).
2. **Named limit 10 — deny-list Samba parameters.** Известные boundary/identity
   overrides, маски создания, наследование ACL, `vfs objects` и `fruit:`-параметры
   запрещены, но unknown опасные параметры (`root preexec`, `include`,
   `panic action` и др.) полным allow-list не отвергаются.
   Конфиг пишет только доверенный оператор.
3. **Named limit 11 — positive log signal.** Ротация или снятый
   `SFTPGO_LOADDATA_FROM` даёт NOT PROVEN; запускать post-start сразу после
   старта/recreate, не считать отсутствие сигнала успехом.
4. **Разные create modes:** SMB `0664/0775`, WebDAV/OpenSSH SFTP `0644/0755`;
   единый только numeric owner.
5. **Secrets-bearing home и WARN-preset:** принятый риск; anonymous WARN-конфиг
   небезопасен. Per-person ownership/audit нет.
6. **Merge-only bootstrap:** add/update, не reconcile; DB-only записи
   переживают restart/recreate, revoke требует REST и удаления из файла.
7. **Samba identity только recreate:** лог `Creating user …` не доказывает
   применение uid/gid при restart.
8. **SMB без настроенного encryption:** только доверенная LAN/VPN; discovery и
   NAT traversal не обещаются.
9. **Persistence ≠ backup; in-flight не сохраняется.** Removal/redeploy и
   backup/restore — P6.
10. **P5/P3V вне контура:** public edge, measured public source, production
    allowlist и VPN sidecar не добавлены.
11. **Path A — отдельный способ с собственным runbook.** Host-side preflight —
    инструмент локального варианта и в Path A не исполняется. Пределы Path A
    (нет чтения effective-значений и сверки фактических mounts, ошибка загрузки
    bootstrap видна только в журнале, список SSH-ключей — до двух, host-дерево
    для свежего узла готовится вне панели) — [runbook Path A](path-a-panel.md) §10.
12. **Зависимость от health `devbox`.** `sftpgo` и `samba` не стартуют, пока
    `devbox` не стал здоров (в обоих вариантах); нездоровый `devbox` удерживает
    SMB/WebDAV, и применение — `up` или Deploy панели — завершается отказом.
    Работающие контейнеры file-сервисов пересозданием `devbox` не затрагиваются.
    После перезапуска узла порядок старта по restart policy не гарантируется —
    сама identity при этом не меняется.
13. **Пределы проверок старта** (общие для обоих вариантов): пробел внутри
    слова имени параметра перед сопоставлением не удаляется; identity сверяется с заявленными
    uid/gid, а не с эффективными (существующее в образе имя образ не
    пересоздаёт); флаги образа проверками не читаются; запреты — перечисленные
    семейства, не разрешительный список; формы, которые загрузчик SFTPGo
    отвергает, а проверка пропускает, оставляют сервис на прежней базе.
    Host-side preflight (`pre-up`) повторяет проверки контейнера лишь
    частично: отказы, добавленные после ревью Path A (byte-order mark,
    IPv4-mapped запись, иное написание ключей), держит только entrypoint —
    preflight может сообщить `export boundary verified` для файла, который
    контейнер затем отклонит.
