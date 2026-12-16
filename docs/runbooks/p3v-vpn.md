# Runbook P3V — transparent policy routing и VPN sidecar'ы (g9s-devbox)

Операторский runbook фазы P3V **для локального варианта поставки (`standalone`
→ `with-vpn`, файл `deploy/compose.vpn.yml`)**: отдельный `router` на mihomo TUN,
одноразовый `route-init`, internal `vpn-transit` и по одному sidecar'у `vpn-<profile>`
на сеть. Решение — [D-004](../architecture/decisions/D-004-transparent-policy-routing-vpn-sidecar.md)
с поправками оператора (Amendment A-1…A-6 — текст принят 2026-12-15, в ADR вносится
отдельной командой). Приёмочные статусы и незакрытые пробы —
[validation report P3V](../validation/p3v-vpn.md). Поставка варианта с VPN через панель
(`deploy/compose.vpn.panel.yml`) — P5: файл материализован и принят `compose config`,
но его доставка не доказана и в этом runbook не описана ([runbook Path A](path-a-panel.md)
описывает только установку без VPN).

Репозиторий публичный. Все имена профилей (`corp1`, `corp2`, `egress`, `dummy`), адреса,
домены и пути ниже — плейсхолдеры или диапазоны примеров. Реальные credentials, адреса
корпоративных сетей, учётные записи и пути клиентского контура в документы, терминальный
вывод и VCS не переносить.

## 0. Статус: что доказано, а что нет

**Код P3V реализован (2026-12-15/16, этап A), прошёл fix-round по итогам двух
код-ревью (волна 2, оба NEEDS REWORK) — и остаётся только кодом.** Ни один шаг этой
процедуры ещё не исполнен целиком на испытательном стенде и на рабочем узле. Держится
оно так:

- статическими пробами на macOS (полный прогон набора `tests/test_p3v.py`, 7 модулей:
  2044 PASS, 0 FAIL, 14 NOT PROVEN с поимёнными причинами, 379 мутаций отвергнуты;
  перечень «не доказано» сверен с проверенным списком, как в CI; локальный скан
  секретов теми же шаблонами, что шаг публикации, — чист);
- исполнением в **настоящих контейнерах linux/arm64** из построенных образов того, что
  не зависит от узла: запись in place поверх bind-mount `resolv.conf`/`hosts` (rename
  даёт `EBUSY` — найдено пробой и исправлено), readback kill-switch на настоящем
  nftables, загрузка материала сертификатов настоящим OpenVPN, таймаут подключения
  end-to-end, валидация полного набора до запуска драйвера; readback SSH-правила и
  разбор `nft -j` на настоящих листингах тех же версий, что в образах; сборка и smoke
  образов под **linux/arm64**;
- регрессией наборов P1–P3 на macOS после обоих fix-round (0 отказов; 16 `NOT PROVEN`
  P3 — те же пробы `host-prep`, исполнимые только на Linux под root);
- ревью — три волны: дизайн (два прохода) и код (два прохода) — NEEDS REWORK;
  контрольная (контрольное ревью первого fix-round — NEEDS REWORK, проход по
  декларации — APPROVE WITH CHANGES). Оба fix-round внесены; четвёртое ревью — на
  решении оператора.

**Не доказано и доказывается только исполнением:** реальные маршруты в netns и TUN на
ядре узла (контейнер с точечным `NET_ADMIN` поднимает TUN и загружает nftables с
`ct`/mark); forwarded-пакет уходит в TUN; путь DNS через туннель; демон допускает
`sysctls` роутера и связку `network_mode: service:devbox` с `cap_add`; барьер и парная
процедура на реальном netns; драйвер как PID контейнера sidecar; реальное подключение
к любой сети; OTP; восстановление после перезагрузки; сборка linux/amd64.
Полный перечень с причинами — [validation report P3V](../validation/p3v-vpn.md).

До зелёного стенда (этап B плана) включать `with-vpn` на рабочей установке нельзя.
Рабочая установка продолжает работать в варианте без VPN: в контейнере `devbox`
изменился только entrypoint — стартовый барьер, который без флага
`DEVBOX_RUNTIME_ROUTE_BARRIER=1` пишет одну строку и возвращается; байты
`deploy/compose.yml` и `deploy/compose.panel.yml` прежние.

**Метки шагов.** У каждой команды ниже стоит ярус, на котором она исполнена к дате
среза:

| Метка | Значение |
|---|---|
| `[macOS]` | исполнено на macOS (Docker Desktop, Compose v5.8.1, Python 3.9.6); Linux- и root-части — на тестовых двойниках, если не сказано иное |
| `[arm64]` | сборка и smoke образа linux/arm64 на macOS; пробы в настоящем контейнере построенного образа (изолированное netns контейнера на Mac — не узел) |
| `[стенд]` | **не доказано** — первый прогон на испытательном стенде (§13) |
| `[узел]` | **не доказано** — первый прогон на рабочем узле, только по отдельной санкции оператора |

## 1. Что даёт P3V и чего не даёт

### 1.1 Состав

В варианте `with-vpn` к трём сервисам без VPN добавляются четыре рода контейнеров —
все из отдельных образов на общем base, в образ `devbox` не зашит ни один VPN-компонент:

| Сервис | Образ | Сети | Роль |
|---|---|---|---|
| `router` | `ghcr.io/governetics/g9s-devbox-vpn-router` | project `default`, `vpn-transit` (static IP), `proxy-<id>` | mihomo TUN, DNS `:53` на transit-адресе, **вся политика**: какое имя или адрес идёт в какой туннель. Читает каталог манифестов всего набора (одно read-only монтирование) |
| `route-init` | `…-vpn-route-init` | netns `devbox` (`network_mode: service:devbox`) | одноразовый: default route через роутер, SSH return path, запись readiness; выходит |
| `vpn-<id>` | `…-vpn-openvpn`, `…-vpn-cpyvpn`, `…-vpn-dummy` (только стенд) | internal `proxy-<id>`, non-internal `egress-<id>` | sidecar: драйвер туннеля + front (SOCKS5, слушает только в proxy-сети) + kill-switch. Перед запуском драйвера валидирует **весь** набор манифестов (тот же каталог, что у роутера) и дескриптор своего профиля. **Решений не принимает** — только предохранители |
| `devbox` | тот же образ, что без VPN, + стартовый барьер | `default`, `vpn-transit`; `dns:` = адрес роутера | клиент: весь исходящий трафик уходит на роутер |

Ни один VPN-сервис не публикует порт на узле. `cap_drop: [ALL]` + точечный
`NET_ADMIN` (+ `NET_BIND_SERVICE` у роутера), `/dev/net/tun`, `no-new-privileges`;
`--privileged` нигде.

### 1.2 Поток

1. **Исходящий трафик `devbox`** → default route на transit-адрес роутера → TUN
   роутера → правило (сверху вниз): DNS-пакеты клиента обслуживает только DNS-модуль
   роутера (`fake-ip`); UDP REJECT; служебные DIRECT-исключения; `exceptions`;
   точные и суффиксные домены; CIDR `no-resolve`; финальный `MATCH,DIRECT`.
2. **Матч** → единственный upstream профиля — его sidecar по `proxy-<id>` (SOCKS5,
   имя передаётся доменом) → front → туннель → `egress-<id>`. Fallback в DIRECT или в
   другой профиль запрещён: профиль упал — matched-поток видимо падает.
3. **Без матча** → DIRECT из netns роутера через project `default`.
4. **DNS**: embedded-резолвер `devbox` (`127.0.0.11`) продолжает отвечать имена
   соседних сервисов, но его единственный внешний upstream — роутер; второго
   (резолвер узла) нет. Имена профилей получают fake-ip; имена из `exceptions` —
   реальный адрес прямым путём.
5. **Входящие SSH**: ответ `sshd` на принятую сессию помечается conntrack-меткой и
   возвращается через сохранённый gateway узла, минуя роутер. Samba живёт в своём
   netns и не затрагивается.

### 1.3 Барьер

Entrypoint `devbox` в варианте с VPN **не запускает `sshd`**, пока не выполнено:
запись readiness от `route-init` с identity **этого** netns, state `enabled` и
**написанная после старта этого контейнера** (ядро выдаёт номер освободившегося netns
следующему: запись прежнего пространства имён с тем же номером готовностью не считается),
и собственный readback маршрутизирующей половины (IPv4 default через роутер; нет IPv6
default; правило fwmark; немаркированный и маркированный маршруты; обратный фильтр пути
`rp_filter` устройства исходного шлюза не строгий — см. §14; DNS-проба через
embedded-резолвер). Всё, кроме такого `enabled`, опрашивается до
таймаута (`DEVBOX_RUNTIME_ROUTE_BARRIER_TIMEOUT`, по умолчанию 180 с); единственное
немедленное падение — `failed` в этом netns. Таймаут = контейнер падает до `sshd`,
`restart: unless-stopped` повторяет. nft-половину SSH return path барьер прочитать не
может (у `devbox` нет `NET_ADMIN`) — она удостоверена хешем, который записал сам
`route-init`; полное доказательство — реальный Remote-SSH/SFTP reconnect (M19). Хеш
сравним с листингом **только в пределах жизни таблицы**: таблица пересоздаётся (её
handle растёт) тем же прогоном `enable`, который пишет readiness; независимо
сохранённый хеш после пересоздания таблицы ни с чем не сравнивать.

### 1.4 Чего P3V не даёт

- **Не per-process граница.** Весь исходящий трафик `devbox` проходит политику
  независимо от процесса; per-tool opt-in не появляется (L6).
- **Data-plane — только TCP.** UDP клиента отклоняется; исключения — DNS-модуль
  роутера и точечный pinhole к VPN-серверу. DoH/DoT на 443 не перехватывается.
- **Hitless reload не обещается.** Recreate роутера разрывает текущие DIRECT/VPN-сессии
  (L1). Recreate `devbox` останавливает in-flight работу.
- **Правильность политики держится только роутером.** Sidecar не перепроверяет его
  решения: роутер отправил не туда — туннель это понесёт. Держится отрицательными
  пробами (L8, §15).
- **Успешная удалённая auth не обещается** и валидатором не проверяется (L7).

## 2. Предпосылки

| Что | Требование | Чем проверяется / что видно при отказе |
|---|---|---|
| Санкция | Включение `with-vpn` на рабочем узле — отдельная санкция оператора на сетевые изменения; реальное подключение к каждой сети — своя санкция | — |
| Узел | Linux, `/dev/net/tun`, nftables и conntrack в ядре (в частности возможность автозагрузки `nft_ct` из netns контейнера), Docker Engine + Compose v2; Docker доступен через `sudo` | Проверяется самими контейнерами при старте: `router-entrypoint: FATAL: capability-probe: …` — первый отказ, если ядро или демон не даёт нужного `[стенд]` |
| Python узла | `python3` ≥ 3.9 + пакеты дистрибутива `python3-yaml`, `python3-jsonschema` (версии — `deploy/vpn/requirements.txt`). Нужны валидатору, **парной процедуре** (она начинается с валидации набора — шаг 0) и, значит, **юниту восстановления после перезагрузки** | `validate.py: startup error: …` с кодом 2, если библиотеки нет; `paired-recreate: precondition: python3 not found …` или `validate-set: startup error` — код 3, ничего не запущено |
| Клон репозитория на узле | Нужен сам `host-prep.sh`, `deploy/vpn/{bundle.py,paired-recreate.sh,systemd/}`, compose-файлы и библиотека `image/vpn/vpnlib` (её использует парная процедура); абсолютный путь без пробелов и shell-символов (он вписывается в systemd-юнит) | `host-prep: FATAL: path … must be absolute and consist of A-Za-z0-9_./- only` |
| Образы | Шесть образов `g9s-devbox-vpn-{base,router,route-init,openvpn,cpyvpn,dummy}`; в релизе публикуются пять — dummy предназначен только стенду (в CI собирается и smoke-ится, но не публикуется). До публикации в GHCR — локальная сборка на узле: `bash scripts/vpn-build-images.sh --platform linux/amd64` (тег `local`); публикация — выпускной тег, решение оператора | `[arm64]` все шесть собраны и smoke-иты из исправленного кода; `[узел]` сборка amd64. `vpn-build-images: FATAL: <step>: <detail>` останавливает на первом сбое |
| Образ `devbox` | Собран **из этой ветки**: барьер в entrypoint, `python3` и `iproute2` в образе. В локальном варианте compose собирает его сам (`build:`) | **Опасность:** образ без барьера молча игнорирует `DEVBOX_RUNTIME_ROUTE_BARRIER=1` — `sshd` стартует без барьера. Единственный признак — отсутствие строки `route barrier: passed` в журнале `devbox` (§6). Защита (pin digest образа либо маркер барьера в healthcheck) — на решении оператора; до него фиксируйте образ по digest |
| Рабочая установка | Существует и работает в варианте без VPN (identity marker на месте: `host-prep --with-vpn` создаёт дерево VPN только при существующем marker) | `host-prep: top roots prepared for the first devbox boot …` — тогда сначала двухфазная установка P3 ([runbook P3](p3-file-exchange.md) §4) |
| Credentials checkpoint | Файлы профилей подготовлены оператором в своём хранилище (вне VCS и вне репозитория): манифест профиля, конфиг драйвера, файл auth (ровно две непустые строки — логин и пароль). Доступ агента — по правилам хранилища, значения не читаются и не переносятся | `bundle.py` печатает только вердикт — `FORMAT` (3), если файл не той формы; содержимое не печатается никогда |
| Одна сессия на учётку | Если сервер сети держит одну сессию на учётную запись (так ведут себя оба рабочих профиля) — **локальная VPN-сессия на рабочей станции оператора погашена до включения**. Два подключения одной учёткой выбивают друг друга | При нарушении: реальное подключение обрывается, состояние sidecar'а — `connecting` с повторными canary; в логах драйвера — обрыв сессии |
| `vpn-otp` | Для профиля с OTP: `sudo install -o root -g root -m 0755 scripts/vpn-otp /usr/local/sbin/vpn-otp` | `vpn-otp: command not found` |

## 3. Четыре compose-варианта из одной модели

`deploy/compose.model.yml` — единственный hand-maintained источник. Из него
генерируются **четыре** файла — две топологии по двум способам доставки:

| Топология \ доставка | локально (`.env` оператора) | панель (Path A) |
|---|---|---|
| без VPN | `deploy/compose.yml` (`standalone`) | `deploy/compose.panel.yml` (`panel`) |
| с VPN | `deploy/compose.vpn.yml` (`with-vpn`) | `deploy/compose.vpn.panel.yml` (`with-vpn-panel`) |

Файлы с VPN отличаются от файлов без VPN ровно добавленным: у `devbox` — `dns:`,
членство в `vpn-transit`, зависимость от здорового `router` и флаг барьера; плюс
сервисы `router`, `route-init`, `vpn-<id>` и сети. Байты двух файлов без VPN прежние
(`[macOS]`: `render.py --check` — четыре `OK`). Варианты с VPN проходят
`docker compose config` (`[macOS]`).

Никакой из четырёх файлов не редактируется вручную. Части, зависящие от набора
профилей, — семь сгенерированных регионов модели (`R1c, R1k, R2, R3n, R3e, R4, R5`,
между маркерами `# g9s-generated-begin/end`), пишет только `profiles.py`:

```bash
python3 deploy/vpn/validate.py --print-descriptors          # набор манифестов; [macOS]
python3 deploy/vpn/profiles.py --check                      # регионы ↔ набор: 7×OK; [macOS]
python3 deploy/render.py --check                            # 4 файла ↔ модель: 4×OK; [macOS]
python3 deploy/render.py --list                             # имена четырёх вариантов
```

`--check` обеих утилит обязательно выполнять перед каждым `up`: `DIFFERS <регион>` или
`DIFFERS <файл>` — compose отстаёт от набора профилей, запускать нельзя.

Ключи варианта с VPN (в `.env` локальной установки; в панели — переменные проекта):

- `VPN_TRANSIT_SUBNET`, `VPN_ROUTER_TRANSIT_IP` — internal-сеть между `devbox` и
  роутером и static-адрес роутера в ней (единственный DNS upstream `devbox` и next hop
  его default route). Подсеть — вне пула Docker и вне LAN узла;
- `VPN_ROUTER_IMAGE`, `VPN_ROUTE_INIT_IMAGE`, `VPN_<ID>_IMAGE` — по одному ключу на
  профиль активного набора (id с дефисом даёт `_` в имени ключа); значение —
  опубликованная ссылка с digest либо локальный тег `local`.

Все ключи обязательные (`${KEY:?…}`): пустое значение роняет `config`/`up` до старта.

## 4. Набор профилей и bundle на узле

### 4.1 Откуда что берётся

- **Манифест профиля** — один YAML на профиль (форма v1, строгая схема
  `deploy/vpn/manifest-v1.schema.json`): драйвер, `routes`/`exceptions`, DNS,
  `tunnel_all_allowed`, слушатель, canary, тайминги, limits. В репозитории лежит
  **публичный плейсхолдер-набор** `deploy/vpn/profiles/{corp1,corp2}.yaml` и
  неактивные примеры `deploy/vpn/examples/{dummy,egress}.yaml`. На узле манифесты
  лежат **отдельно от credentials** — одним root-only каталогом
  `services/vpn/manifests/<id>.yaml`, который монтируется read-only каждому
  потребителю (роутеру и каждому sidecar'у) одним и тем же монтированием; до `up` там
  должен лежать весь набор.
- **Дескриптор профиля** — хеш структурных полей (id, драйвер, имя TUN, сети,
  слушатель, limits). В compose дескриптор набора (`G9S_SET_DESCRIPTOR`) есть только
  у роутера; у каждого sidecar'а — только дескриптор его профиля
  (`G9S_PROFILE_DESCRIPTOR`): так рост набора не меняет определение существующих
  sidecar'ов и не пересоздаёт их. Роутер сверяет набор с дескриптором набора, sidecar —
  свой профиль со своим дескриптором; расхождение — отказ до старта (`descriptor-drift`).
  **Правило оператора:** реальный манифест повторяет структурные поля плейсхолдера;
  реальные домены, адреса, CIDR, canary и адрес VPN-сервера в дескриптор не входят и в
  репозиторий не попадают. Если структурное поле всё же меняется — compose
  перегенерируется из вашего набора (`profiles.py --profiles-dir <каталог> --write`,
  затем `render.py with-vpn --write` и `render.py with-vpn-panel --write`), и этот файл
  в VCS не коммитится.
- **Валидация всего набора до любого туннеля** (D-004 (ж)): один и тот же каталог
  манифестов смонтирован read-only и роутеру, и каждому sidecar'у; каждый sidecar перед
  запуском драйвера валидирует **весь** набор как набор (пересечения профилей,
  cross-profile exceptions и прочие правила) — невалидный набор или отсутствие своего
  профиля в нём: `init-failed` с причиной `manifest-set`, драйвер не запускается.
  Парная процедура (§5 шаг 11) делает то же на хосте до `up`.
- **Конфиг драйвера и файл auth** — файлы оператора, только слепым переносом (ниже).
  Для профиля OpenVPN адаптер **отказывает**, если в конфиге есть директивы
  `up`/`down`/`route-up`/`route-pre-down`/`script-security`/`plugin`/`learn-address`/
  `ipchange`: чужой скрипт мог бы ставить маршруты. Маршруты — только из манифеста.

### 4.2 Раскладка на узле (`$DEVBOX_HOST_PATH/services/vpn/`)

| Путь | Владелец | Права | Кто пишет |
|---|---|---|---|
| `services/vpn/` | root:root | 0700 | `host-prep --with-vpn` |
| `services/vpn/route-init/original-default.json` | root:root | 0600 | `route-init enable` (один раз на netns) |
| `services/vpn/route-init/readiness.json` | root:root | 0644 | `route-init`; читает барьер `devbox` |
| `services/vpn/manifests/<id>.yaml` | root:root | 0600 (каталог 0700) | слепой перенос, слот `manifest`; читают роутер и **все** sidecar'ы (read-only) |
| `services/vpn/<id>/driver/<файлы>` | root:root | 0600 (каталог 0700) | слепой перенос, слоты `driver-config`, `auth`; читает только свой sidecar (read-only) |

Каталоги — только эти имена: под `services/vpn/` допустимы `route-init`, `manifests`
и каталоги названных профилей; в `manifests/` — только `<id>.yaml` профилей, переданных
в `--vpn-profile`; под `services/vpn/<id>/` — только `driver/`. Всё прочее — «unknown
state», отказ до любого изменения. Отсутствие `manifests/<id>.yaml` — `NOT READY`
(повторить `host-prep` после переноса), отсутствие двух файлов route-init — норма до
первого `enable`. Bundle лежит вне удаляемого project dir, переживает removal/redeploy
и **не экспортируется** через SMB/WebDAV (`services/` вне export). Named volumes не
используются.

### 4.3 Слепой перенос — `bundle.py`

`bundle.py push` на рабочей станции читает файл как байты, считает хеш и передаёт байты
в stdin команды `ssh -T <alias> sudo -n python3 -I <клон>/deploy/vpn/bundle.py receive …`
кадром `sha256\n<длина>\n<байты>`. Сторона узла проверяет дерево раскладки (ничего не
создаёт), пишет временный файл `0600`, сверяет хеш того, что дошло до диска, и
переименовывает на место. Значение никогда не становится текстом: печатаются только
вердикт и код выхода — не хеш и не содержимое.

```bash
# <P> — клон на узле; <HP> — $DEVBOX_HOST_PATH; <src> — файл в хранилище оператора
python3 deploy/vpn/bundle.py push --node <ssh-alias> --repo-on-node <P> --host-path <HP> \
    --profile corp1 --slot manifest     --source <src>/corp1.yaml
python3 deploy/vpn/bundle.py push --node <ssh-alias> --repo-on-node <P> --host-path <HP> \
    --profile corp1 --slot driver-config --name corp1.ovpn --source <src>/corp1.ovpn
python3 deploy/vpn/bundle.py push --node <ssh-alias> --repo-on-node <P> --host-path <HP> \
    --profile corp1 --slot auth         --source <src>/auth
```

| Вердикт (одна строка) | Код | Значение |
|---|---|---|
| `MATCH` | 0 | записан новый файл |
| `UNCHANGED` | 0 | на месте уже эти байты |
| `ROTATED` | 0 | заменён другой файл — только с `--rotate` (§8) |
| `MISMATCH` | 2 | хеш кадра не сошёлся с байтами — транспорт, повторить |
| `FORMAT` | 3 | байты не той формы для слота (пусто, NUL, auth — не ровно две непустые строки) |
| `REFUSE exists` | 4 | на месте другой файл, а `--rotate` не задан |
| `ERROR <why>` | 1 | раскладка, кадр, назначение, транспорт |

`--name` обязателен только для `driver-config` (голое имя файла, которое манифест
называет в `driver.config`); слот `manifest` всегда пишет `manifests/<id>.yaml`. До
`up` в `manifests/` должен лежать **весь** набор — роутер и каждый sidecar читают
каталог целиком. Ярус: `[macOS]` — логика обеих сторон исполнена на тестовом дереве;
положительная проверка владельца `root:root` и реальный путь через `ssh`/`sudo` —
`[узел]`.

## 5. Включение: переход `standalone` → `with-vpn`

Плановая остановка: шаг 11 пересоздаёт `devbox` — in-flight работа и SSH-сессии
обрываются, home/workspaces сохраняются. Выполняется из **host shell узла** (не из
терминала внутри `devbox`). Ниже `<C>` — клон репозитория на узле, `<HP>` —
`$DEVBOX_HOST_PATH`, `<PRJ>` — имя compose-проекта установки (по умолчанию `g9s-devbox`).

1. **Снимок портов до.** `sudo bash scripts/vpn-port-baseline.sh snapshot --out /root/vpn-ports.before`
   — множество `(протокол, адрес, порт)` слушателей узла. `[macOS]`
2. **Образы.** Если образы не опубликованы: `bash scripts/vpn-build-images.sh --platform linux/amd64`
   → последняя строка `OK: 6 image(s) built, 6 smoke-tested`. `[arm64]`; `[узел]` для amd64.
3. **`.env` установки:** добавить ключи §3 (`VPN_TRANSIT_SUBNET`, `VPN_ROUTER_TRANSIT_IP`,
   `VPN_*_IMAGE` — до публикации тег `:local`).
4. **Перенести bundle** (§4.3): сначала манифесты **всех** профилей (слот `manifest`
   → `manifests/<id>.yaml`), затем для каждого профиля — `driver-config` и `auth`.
   Ожидается `MATCH`.
5. **Подготовить дерево и вооружить восстановление:**

   ```bash
   sudo bash scripts/host-prep.sh --path <HP> --uid <UID> --gid <GID> \
        --with-vpn --vpn-profile corp1 --vpn-profile corp2 \
        --compose-dir <C> --env-file <C>/.env --project <PRJ>
   ```

   Ожидается `with-vpn: bundle tree ready for profile(s): corp1 corp2. Next: …`.
   `P3 NOT READY` — какого-то `manifests/<id>.yaml` нет (это ожидаемо, если `host-prep`
   запущен до переноса: вернитесь к шагу 4 и повторите той же командой).
   `--compose-dir/--env-file` обязательны на боевом узле: без них `host-prep`
   пишет `WARN paired-recreate unit NOT installed … automatic recovery after a node
   reboot is not armed` и после перезагрузки `devbox` не поднимется сам (§12).
   `[macOS]` — все отказы на тестовом дереве; `[узел]` — реальное дерево под root.
6. **Валидация набора с проверкой bundle** (на узле, из корня клона `<C>`;
   positive-проверка владельца требует root):

   ```bash
   sudo python3 deploy/vpn/validate.py --profiles-dir <HP>/services/vpn/manifests \
        --bundle-root <HP>/services/vpn \
        --transit-subnet <VPN_TRANSIT_SUBNET> --direct-prefix <подсеть project default> \
        --direct-prefix <LAN узла> --print-descriptors
   ```

   Ожидается `bundle: checked credential and driver-config files of 2 profile(s) …`,
   `OK 2 profile(s): corp1 corp2` и дескрипторы, совпадающие со строками
   `G9S_SET_DESCRIPTOR` / `G9S_PROFILE_DESCRIPTOR` в `deploy/compose.vpn.yml`.
   `REJECTED n profile(s), m violation(s)` — набор невалиден, каждая строка
   `<id>: <код> <пояснение>`; ничего не активируется. `--direct-prefix` — прямые
   подсети (роутер отказывает с `route-shadowed`, если canonical-маршрут профиля
   затенён прямой подсетью вне явного `exceptions`). `[macOS]` — без `--bundle-root`;
   `[узел]` — с ним.
7. **Дрейф:** `python3 deploy/vpn/profiles.py --check` (7×`OK`) и
   `python3 deploy/render.py --check` (4×`OK`). `[macOS]`
8. **`docker compose --env-file .env -f deploy/compose.vpn.yml config`** — rc 0. `[macOS]`
9. **Запустить роутер:** `docker compose --env-file .env -f deploy/compose.vpn.yml up -d router`,
   дождаться `healthy` (`… ps router`). Журналы: `docker compose … logs router` — строки
   `router-entrypoint:` и `router-boot: manifest-source:`. `[стенд]`
10. **Записать identity `devbox` до:** `docker inspect --format '{{.Id}} {{.NetworkSettings.SandboxKey}}' <контейнер devbox>`
    — понадобится для проверки «добавление профиля не трогает `devbox`» (§7).
11. **Парная процедура** — recreate `devbox` вместе с новым прогоном `route-init`:

    ```bash
    sudo bash deploy/vpn/paired-recreate.sh --compose-dir <C> --env-file <C>/.env \
        --project <PRJ> [--compose-file deploy/compose.vpn.yml]
    ```

    Шаг 0 — валидация **всего набора** из `<HP>/services/vpn/manifests` на хосте (тот же
    валидатор; нужны `python3` с PyYAML и `jsonschema` на узле): невалидный набор или
    невозможность проверки — код 3 PRECONDITION, ничего не запущено. Затем
    `up -d --force-recreate devbox route-init` → ожидание health `devbox` (там барьер
    до `sshd`) → `run --rm --no-deps route-init readback`. Успех — последняя строка
    `RESULT OK`. Коды: 2 USAGE, 3 PRECONDITION, 10 UP_FAILED, 20 HEALTH_TIMEOUT,
    21 HEALTH_UNHEALTHY, 30 READBACK_FAILED (§14). `[macOS]` — на тестовом двойнике
    docker; `[стенд]`.
12. **Запустить остальное:** `docker compose --env-file .env -f deploy/compose.vpn.yml up -d`
    — sidecar'ы (и файловые сервисы, если не работали). Sidecar'ы не зависят друг от
    друга: профиль без OTP сам проходит `connecting → up`; профиль с OTP встаёт в
    `awaiting-otp` — подключение отдельно (§9). `[стенд]`
13. **Проверить** по §6 и снять порты после: `sudo bash scripts/vpn-port-baseline.sh compare --baseline /root/vpn-ports.before`
    → `SAME`. Любой `DIFFERS` — улика, которую нужно объяснить, а не игнорировать.

## 6. Проверка после включения

| Что | Команда | Ожидание |
|---|---|---|
| Барьер пройден | `docker compose … logs devbox \| grep 'route barrier'` | `route barrier: passed (default via <router> dev <transit>; fwmark rule 100 present; marked return via <gateway> …; reverse-path filter <0|2> on <dev>; nft table attested by route-init sha256 …; dns …)`. **Нет строки — `sshd` стартовал без барьера (образ без него), вариант с VPN на таком образе не использовать** |
| Readback маршрутов | `docker compose … run --rm --no-deps route-init readback` | JSON с `ok: true` и шестью проверками: `default`, `ipv6`, `fwmark`, `marked_route`, `nft`, `dns` |
| Состояние route-init | `docker compose … run --rm --no-deps route-init status` | readiness `enabled` для текущего netns; `failed[]` пуст; rc 0 |
| Роутер | `docker compose … ps router`; `docker exec <router> ip rule`; `docker exec <router> nft list ruleset` | `healthy`; правило `pref 8990` (fwmark → main) и правила sing-tun `9000–9010`; таблица `inet g9s_router` с `policy drop` в `forward` и `input` и счётчиком `reject` на попытках утечки |
| Счётчики роутера | API на loopback роутера `127.0.0.1:9090`, секрет — `/run/g9s-mihomo/api-secret` (`0600`, новый при каждом старте): эндпоинты `/rules`, `/proxies`, `/connections` | `/connections` перечисляет текущие соединения с цепочкой «правило → outbound»: matched-соединение несёт имя профиля, unmatched — `DIRECT`. Формат ответа закреплённого коммита сверяется на стенде — `[стенд]` |
| Sidecar | `docker compose … ps vpn-corp1 vpn-corp2`; `docker exec <vpn-id> cat /run/g9s-vpn/state.json` | без OTP — `healthy`, `"state": "up"`; с OTP до ввода — `unhealthy`, `"state": "awaiting-otp"` (это норма, не отказ) |
| Маршруты `devbox` | `docker exec <devbox> ip rule`; `docker exec <devbox> ip route show table 5348` | правило `100: from all fwmark 0x5348 lookup 5348`; немаркированный маршрут — через роутер |
| Политика с позиции клиента | из SSH-сессии `dev`: запрос к имени/адресу внутри canonical-набора профиля и к имени вне его | matched — идёт через туннель (соединение в `/connections` с именем профиля), unmatched — DIRECT; IP-литерал внутри `routes.cidrs` уходит в туннель, внутри `exceptions.cidrs` — DIRECT |
| Порты узла | `vpn-port-baseline.sh compare` | `SAME` — новых host-published портов нет |

DNS-пробы выполняйте на узле и в контейнерах: если на рабочей станции, с которой
проверяют, работает TUN-прокси с fake-IP, ответы «DNS недоступен» с неё ненадёжны.
Отсутствие запросов к резолверу узла (эффективный upstream = роутер, а не литерал
`resolv.conf`) доказывается только счётчиками DNS-модуля роутера и ловлей на узле —
на стенде (M17).

## 7. Добавление профиля

Меняются только манифест, его sidecar и сети, и `router`; **`devbox` и существующие
sidecar'ы не пересоздаются** (их определения в compose байт-в-байт равны в наборах из
двух и трёх профилей — закреплено пином с мутацией, `[macOS]`; container ID и netns
`devbox` до/после совпадают — сверьте с записью шага 10 §5). Рост набора = новый файл
в `manifests/` + генератор + `up`.

1. Новый манифест — по форме §4.1; вне VCS.
2. `host-prep --with-vpn --vpn-profile <все id, включая новый> …` — тот же набор
   аргументов, что в §5 шаг 5, плюс новый id. Список должен быть полным: имя в
   `manifests/` или каталог профиля, не названный в `--vpn-profile`, для `host-prep` —
   «unknown state». До переноса манифеста ответ — `NOT READY`.
3. `bundle.py push` трёх слотов нового профиля (манифест — в `manifests/`).
4. В клоне: положить манифест в каталог набора, `validate.py --profiles-dir … --bundle-root …`,
   в `.env` — ключ `VPN_<ID>_IMAGE`; `profiles.py --write` → `render.py with-vpn --write`
   → `render.py with-vpn-panel --write`; затем оба `--check`.
5. `docker compose … up -d router` — роутер пересоздаётся (новый дескриптор набора):
   текущие DIRECT/VPN-сессии разрываются (L1), `devbox` и существующие sidecar'ы
   остаются как были.
6. `docker compose … up -d` — новый `vpn-<id>` стартует, валидирует весь набор и
   запускается; для OTP-профиля — §9. Повторная валидация существующих sidecar'ов не
   нужна: новый туннель проверен при своём старте, набор — роутером при пересоздании.
7. `vpn-port-baseline.sh compare` → `SAME`; проверить существующие профили
   (`up` не изменился).

`[стенд]` — сценарий роста (M14/M18, профиль C) на стенде.

**Именованный предел Path A.** Всё сказанное выше — про локальную поставку
(`deploy/compose.vpn.yml`). В `with-vpn-panel` добавление профиля меняет набор файловых
ключей, доставляемых **существующим** sidecar (файлы `vpn-manifest-<id>` получают
нового потребителя), то есть их эффективная конфигурация меняется; пересоздаёт ли их
панель — **не доказано** (P5). Предел закреплён пином `test_panel_delivery_limit`;
измерение на P5 либо изменение доставки манифестов в Path A (каталог хоста вместо
файлов проекта — Amendment к D-004 (ж)) — решение оператора.

## 7a. Откат по этапам (staged rollback — вручную)

Код удерживает **видимость сбоя** на каждом этапе apply (именованные отказы
`paired-recreate.sh`, `init-failed` sidecar'а, readiness `failed` у `route-init`), но
**не восстанавливает** прежний набор автоматически: `paired-recreate.sh` ничего не
откатывает. До решения оператора о форме отката (ручная процедура — рекомендация
менеджера; автоматический откат сетевых изменений — новый компонент со своими рисками)
откат выполняется вручную. Форма отката — открытое решение оператора; формулировка
D-004 (к) зависит от него.

**Неудачное добавление профиля (рост набора)** — возвращение в обратном порядке, с
одной оговоркой о связке дескрипторов:

| Этап apply | Что было сделано | Что возвращать | Чем подтвердить |
|---|---|---|---|
| 5. Парная процедура | выполнялась только если `devbox` пересоздавался (для роста не обязательна) | при пересоздании — снова §10 с прежним compose | `route-init readback` ok; `route barrier: passed` |
| 4. Sidecar | запущен `vpn-<new>` | остановить и убрать **только его**: `docker compose … stop vpn-<new>`, затем `… rm -f vpn-<new>` | существующие `vpn-<id>` в `up`; port compare `SAME` |
| 3. Роутер + 2. генератор | `profiles.py --write`, `render.py … --write`, новый ключ `VPN_<ID>_IMAGE`; роутер пересоздан с новым дескриптором набора | вернуть прежние `deploy/compose.model.yml` и два compose-файла (перегенерировать из прежнего набора или восстановить из своей копии — коммита ещё нет), убрать ключ; затем `docker compose … up -d router` с прежним compose | `profiles.py --check` 7×OK, `render.py --check` 4×OK; `ps router` healthy; `G9S_SET_DESCRIPTOR` прежний |
| 1. Набор профилей | новый файл в `manifests/`, `--vpn-profile` расширен | **последним**: убрать файл нового профиля из `manifests/` и каталог `<id>/driver/` (руками — `host-prep` не удаляет), `host-prep` с прежним набором `--vpn-profile` | `validate.py --profiles-dir … --bundle-root …` — OK прежнего набора; `host-prep` READY |

Оговорка о дескрипторах: пока роутер не пересоздан с прежним compose, его
`G9S_SET_DESCRIPTOR` рассчитан на расширенный набор; перезапуск роутера (crash,
recreate) с уже усечённым каталогом `manifests/` дал бы `descriptor-drift` и отказ до
старта mihomo. Поэтому файл манифеста убирается **после** возврата compose и
пересоздания роутера. Существующие sidecar'ы не пересоздавать: их собственные
дескрипторы не менялись.

**Другие случаи.** Неудачное первое включение (`standalone → with-vpn`) — §11
(`route-init disable` → немедленный возврат к `compose.yml` → снять юнит). Неудачная
ротация credentials — вернуть прежний файл тем же слепым переносом (`bundle.py push …
--rotate` → `ROTATED`) и recreate только этого sidecar'а (§8). Откат после удаления
профиля — повторение §7 для возвращаемого профиля.

**Сценарий стенда S-M14-05** (искусственный сбой на каждом apply-этапе и
восстановление прежнего effective manifest без DIRECT-fallback) — **не написан и не
исполнялся**; процедура выше не доказана исполнением.

## 8. Ротация credentials

Ротация = новый файл + слепой перенос + recreate **только** этого sidecar'а; другие
профили и `devbox` не пересоздаются, hot reload не обещается.

```bash
python3 deploy/vpn/bundle.py push … --profile corp1 --slot auth --source <новый auth> --rotate
#   ожидается ROTATED (4 REFUSE exists — забыт --rotate; 3 FORMAT — файл не той формы)
docker compose --env-file .env -f deploy/compose.vpn.yml up -d --force-recreate vpn-corp1
```

После recreate профиль с OTP снова запросит код (§9). Прежний файл удаляется из
хранилища по его правилам. Значения не появляются ни в argv, ни в env, ни в журнале:
логин драйвера читается из cred-файла внутри процесса sidecar, пароль — путём к файлу
в tmpfs. Проверка на стенде — чтение `/proc/<pid>/cmdline` и `/proc/<pid>/environ`
всех процессов sidecar (M20): `[стенд]`. `[macOS]` — `ps -o command` в тесте.

## 9. Подключение профиля с OTP — `vpn-otp`

Только **оператор**, только из **отдельного host shell** (`ssh -t` на узел или
терминал вне `devbox`): внутри `devbox` нет ни Docker socket, ни CLI, ни копии
helper'а. Код вводит человек; агент код не вводит и код в контекст агента не попадает.

```bash
ssh -t <узел>
sudo vpn-otp corp2 [--project <PRJ>] [--connect-timeout 180]
#   "OTP: " на stderr, эхо выключено; ввести код; клавиша Enter
```

Что делает helper: находит ровно один running-контейнер `vpn-corp2` по Compose-меткам
(сервис + проект); если состояние уже `up` — сразу `CONNECTED`; ставит lock на
`<profile>`; создаёт собственный PTY-relay для `docker attach` (attach отказывает
не-TTY stdin), пересылает подсказки драйвера на терминал — поток предварительно
очищается от строки кода с учётом границ кусков, поэтому даже драйвер, печатающий
код, не выводит его на экран, — через секунду пишет код на master-сторону и через
~30 с закрывает её; опрашивает состояние каждые 2 с до `--connect-timeout`; сразу
после отправки и в конце сканирует журнал контейнера на строку кода (журнал не
печатается). Обещание здесь — **детектирование**: утечка кода в журнал обнаруживается
точным log-scan со статусом `OTP_IN_LOGS`; гарантии «код отсутствует в журнале» нет.

| Вердикт | Код | Действие |
|---|---|---|
| `CONNECTED` | 0 | профиль `up`; проверить по §6 |
| `NOT_READY` | 2 | драйвер не довёл туннель до `up` за таймаут (отказ auth, нет сети до сервера, canary не прошла) — смотреть `docker logs vpn-corp2` и `state.json` (`reason`) |
| `OTP_IN_LOGS` | 3 | **код попал в журнал контейнера** — попытка сорвана (на экране его не было: relay вычищает код из потока); считать код скомпрометированным по правилам сети и повторить только после истечения срока его действия |
| `NOT_RUNNING` | 4 | контейнера `vpn-<profile>` в проекте нет (не запущен или другое имя проекта — `--project`) |
| `ERROR` | 1 | два контейнера с одним сервисом, `docker ps/logs` отказали, пустая строка кода, чужой lock |

Код живёт только в памяти процесса: не в argv, env, файле, history. Автономного
re-auth нет: по истечении сессии сервером sidecar возвращается в `awaiting-otp`, и
подключение повторяет оператор. `[macOS]` — PTY-relay и статусы на тестовом двойнике
docker; `[стенд]` — реальный драйвер под PTY.

## 10. Парный recreate `devbox` — ручная команда

**Любой** recreate `devbox` (обновление образа, смена затрагивающих его ключей `.env`,
перенос) в варианте с VPN — только парной процедурой, никогда solo: новый netns
пуст, `route-init` одноразовый (`restart: no`) сам не повторится, и барьер не
выпустит `sshd`. Solo recreate проявляется как цикл перезапусков `devbox` со строкой
`route barrier: timed out … paired recreate required` в журнале.

Команда — та же, что в §5 шаг 11:

```bash
sudo bash deploy/vpn/paired-recreate.sh --compose-dir <C> --env-file <C>/.env --project <PRJ>
```

Идемпотентна и безопасна к повтору (enable для того же netns не перезаписывает
`original-default.json`), но каждый повтор снова пересоздаёт `devbox` — с той же
ценой остановки. Начинается с валидации всего набора манифестов на хосте (шаг 0 —
как в §5 шаг 11): невалидный набор или невозможность проверки — код 3, ничего не
запущено. Ничего не откатывает: отказ любого шага оставляет систему в состоянии «как
остановились»; диагностика — §14, восстановление прежнего набора — вручную по §7a.
`[macOS]` на двойнике; `[стенд]`.

## 11. Отключение и возврат к `standalone`

`route-init disable` в текущем netns **без немедленного перехода** оставляет у
`devbox` resolver = роутер — named limit L3: делать переход сразу после disable.
Плановая остановка: шаг 2 пересоздаёт `devbox`.

1. `docker compose --env-file .env -f deploy/compose.vpn.yml run --rm --no-deps route-init disable`
   — только при совпадающей netns identity и совпадающей записи original-default:
   восстанавливает ровно записанный default, снимает SSH return path, readiness →
   `disabled`. Чужой/stale/неизвестный state — отказ без маршрутной догадки
   (`stale-readiness`, `original-mismatch`). `[стенд]`
2. Немедленно: `docker compose --env-file .env -f deploy/compose.yml up -d --force-recreate devbox`
   — тот же проект, файл без VPN: новый контейнер получает прежние DNS/default route,
   строка `route barrier: off` в журнале.
3. Остановить и убрать VPN-сервисы **поимённо** (не `down` — он удалит контейнеры
   всего проекта, включая `devbox` и файловые сервисы):
   `docker compose --env-file .env -f deploy/compose.vpn.yml stop router vpn-corp1 vpn-corp2`
   и `… rm -f router route-init vpn-corp1 vpn-corp2`.
4. Снять восстановление при загрузке: `sudo bash scripts/host-prep.sh --path <HP> --uid <UID> --gid <GID> --vpn-revoke-paired --project <PRJ>`
   → `ok disabled g9s-devbox-paired-<PRJ>.service` (файл юнита остаётся на месте;
   удаляется вручную при выводе узла). `[macOS]` на двойнике `systemctl`.
5. `vpn-port-baseline.sh compare` → `SAME`; вход по SSH и файловые сервисы — как в
   варианте без VPN.

Bundle `services/vpn/` **не удаляется** (`host-prep` ничего не удаляет): он переживает
переход и включается снова повторением §5. Вывод bundle при выводе узла из контура —
ручное удаление root-only каталога по решению оператора. Санкционированный
removal/redeploy — P6.

## 12. После перезагрузки узла

Что происходит без человека: `restart: unless-stopped` поднимает роутер, `devbox` и
sidecar'ы; `devbox` получает **новый** netns; readiness прежнего netns для барьера —
`stale`, `route-init` сам не повторяется — барьер ждал бы до таймаута. Поэтому при
загрузке systemd-юнит выполняет ровно команду §10:

- `/etc/systemd/system/g9s-devbox-paired-<PRJ>.service` — `Type=oneshot`,
  `RemainAfterExit=yes`, `After=docker.service`; `ExecStart` — `paired-recreate.sh`
  с аргументами, вписанными `host-prep`; `TimeoutStartSec = health-timeout + 120 с`.
  Один юнит на compose-проект: стенд и рабочая установка на одном узле не конфликтуют.
  Юнит запускает ту же процедуру, что и вручную, включая шаг 0: **на узле при
  загрузке должен быть `python3` с PyYAML и `jsonschema`** (пакеты дистрибутива —
  предпосылка §2) и весь набор в `manifests/`; иначе юнит завершится кодом 3 и `devbox`
  останется в цикле барьера.
- Ставит и включает его `host-prep --with-vpn` при заданных `--compose-dir/--env-file`
  (только когда всё готово — `READY`); снимает `--vpn-revoke-paired`. Шаблон —
  `deploy/vpn/systemd/g9s-devbox-paired.service`; вручную не ставить: невставленный
  плейсхолдер — юнит, который не стартует.

**Проверить, что восстановление вооружено** (до первой перезагрузки):

```bash
systemctl is-enabled g9s-devbox-paired-<PRJ>.service      # enabled
systemctl status g9s-devbox-paired-<PRJ>.service           # loaded, inactive (dead) до первой загрузки
```

**После перезагрузки:** `systemctl status g9s-devbox-paired-<PRJ>.service` —
`Active: active (exited)`, в журнале (`journalctl -u …`) — `paired-recreate: RESULT OK`;
затем §6 (барьер пройден, readback ok, sidecar'ы в `up`; профиль с OTP — снова
`awaiting-otp`, код вводит оператор). Если юнит не ставился (WARN в §5 шаг 5) — после
перезагрузки `devbox` не станет healthy: выполнить §10 вручную, затем вооружить.

Юнит ничего не откатывает и при отказе оставляет `devbox` в цикле барьера — код
выхода юнита в `systemctl status` называет шаг (§14). `[macOS]` — рендер юнита,
`enable`/`disable` на двойнике `systemctl`; `[стенд]` — имитация перезагрузки
(перезапуск демона Docker на изолированном контуре); **настоящая перезагрузка узла —
отдельная санкция**, не доказана.

## 13. Испытательный стенд

Стенд — одноразовая копия стека с dummy-драйвером на том же узле, где работает
живой `devbox`, его не трогающая: свой compose-проект (`-p g9s-p3v-stand`), своё
host-дерево, свои подсети (верх резерва `100.100.0.0/16`: transit `100.100.200.0/24`,
профили `100.100.20x/21x`; маршруты `10.254.x.0/24` — если рабочий набор дорастёт до
них, стенд переносится), **ноль опубликованных портов**. Файлы — `tests/stand/p3v/`
(тестовая обвязка, не deployment-вариант): профили A/B/C с `kind: dummy`,
`compose.stand.yml` (сбрасывает `ports` трёх публикующих сервисов через `!reset`),
`env.stand.example`. Раскладка на стенде — продуктовая: `services/vpn/manifests/<id>.yaml`
(набор, который монтируется каждому потребителю) и `services/vpn/<id>/driver/` (у
dummy-профиля его нет). Dummy-образ (`g9s-devbox-vpn-dummy`) предназначен только стенду
и в релизе не публикуется (в CI собирается и smoke-ится без push; локально строится
скриптом).

Dummy-драйвер поднимает устройство `g9sdummy0` с адресами из манифеста и локальные
responder'ы (DNS, canary): «разрыв туннеля» = снятие адресов. Реальный туннель ради
стенда не поднимается.

```bash
# из корня временного клона на узле; имена — из tests/stand/p3v/README.md
sudo scripts/host-prep.sh --path /var/lib/g9s-devbox-stand --uid 1000 --gid 1000      # первый boot stand-devbox
# … marker появился; затем:
sudo scripts/host-prep.sh --path /var/lib/g9s-devbox-stand --uid 1000 --gid 1000 \
     --with-vpn --vpn-profile corp1 --vpn-profile corp2 --project g9s-p3v-stand   # NOT READY, пока манифесты не доставлены
cp -R tests/stand/p3v/profiles/. deploy/vpn/profiles/
python3 deploy/vpn/profiles.py --write && python3 deploy/render.py with-vpn --write
python3 deploy/vpn/validate.py --profiles-dir deploy/vpn/profiles --transit-subnet 100.100.200.0/24
for p in corp1 corp2; do
  python3 deploy/vpn/bundle.py push --node <узел стенда> --repo-on-node <клон стенда на узле> \
    --host-path /var/lib/g9s-devbox-stand --profile $p --slot manifest --source deploy/vpn/profiles/$p.yaml   # MATCH
done
sudo scripts/host-prep.sh --path /var/lib/g9s-devbox-stand --uid 1000 --gid 1000 \
     --with-vpn --vpn-profile corp1 --vpn-profile corp2 --project g9s-p3v-stand   # READY
docker compose -p g9s-p3v-stand --env-file tests/stand/p3v/.env.stand \
  -f deploy/compose.vpn.yml -f tests/stand/p3v/compose.stand.yml config   # ноль опубликованных портов — улика
```

На стенде доказываются M14–M19 плана (переходы вариантов, матрица route-init и
барьера, FORWARD/DIRECT/matched-no-fallback, DNS, kill-switch и изоляция A/B, SSH
return path) и изоляция credential-поверхности M20. После зелёного dummy в стенд
подставляется реальный `corp1` — до касания живого `devbox`. Сценарии стенда ещё не
написаны и не исполнены: **`[стенд]` — весь раздел**. `docker compose config` стенда
с нулём портов — `[macOS]`.

## 14. Неполадки — по именованным отказам

Общее правило: сохранить точную строку отказа и код выхода; не «дочищать» NOT PROVEN
предположениями; каждый отказ ниже виден в журнале, stderr или статусе — молчаливых
пропусков в реализации нет.

**host-prep** (`host-prep: FATAL: …`, rc 1; usage — rc 2)

| Строка | Значение | Действие |
|---|---|---|
| `--with-vpn requires at least one --vpn-profile <id>` | пустой набор | назвать хотя бы один профиль |
| `--vpn-profile '<id>' must match ^[a-z][a-z0-9-]{1,31}$ and must not be the reserved name 'route-init'` | недопустимый id | id из манифеста |
| `unknown state: an entry … under …/services/vpn` (или `… manifest set`) | лишнее имя в bundle: в `manifests/` — файл профиля, не переданного в `--vpn-profile`, или не `<id>.yaml`; под `services/vpn/` — лишний каталог | передать полный набор `--vpn-profile`; лишнее убрать руками (host-prep ничего не удаляет) |
| `P3 NOT READY` + `deliver every missing file with bundle.py push` | нет `manifests/<id>.yaml` профиля или конфигов P3 | §4.3, повторить той же командой |
| `WARN paired-recreate unit NOT installed …` | юнит не ставился — нет `--compose-dir/--env-file` | на боевом узле повторить с обоими |
| `paired-recreate script is missing` / `unit template is missing` / `systemd is not running` | входы юнита отсутствуют | клон на узле полный; systemd есть; отказ до любого изменения |

**bundle.py**: `ERROR …/services/vpn/<id> is missing (receive never creates anything; host-prep --with-vpn prepares the tree)` — дерево не подготовлено (§5 шаг 5); `ERROR receive must run as root` — `sudo -n` не настроен на alias; `FORMAT` / `REFUSE exists` / `MISMATCH` — §4.3.

**validate.py**: `REJECTED n profile(s), m violation(s)` — набор невалиден целиком (коды `V0xx` с пояснением; ничего не активируется); `bundle: NOT CHECKED (…)` — не задан `--bundle-root`, файлы creds не проверялись (не зелень); rc 2 — ошибка запуска (нет `jsonschema` и т. п.).

**profiles.py / render.py**: `DIFFERS <регион>` / `DIFFERS <файл>` — compose отстаёт от набора или модели: `profiles.py --write`, затем `render.py <вариант> --write`; rc 2 у `profiles.py` — набор невалиден, ничего не сгенерировано.

**compose**: `VPN_<…>_IMAGE is not set` — пустой ключ `.env`; `dependency failed to start` — роутер не стал healthy (смотреть его журнал); `bind source path does not exist` — файла bundle нет (compose не создаёт источники).

**Роутер** (`docker compose … logs router`; после любого отказа mihomo не стартует, FORWARD остаётся `policy drop`):

| Строка | Значение |
|---|---|
| `router-entrypoint: FATAL: forward-drop: …` | не загрузилась статическая таблица FORWARD default-deny (самое первое действие) |
| `router-entrypoint: FATAL: capability-probe: …` | контейнер не может создать TUN или загрузить nft-таблицу с `ct mark set` — ядро/демон/`/dev/net/tun` |
| `router-boot: FATAL: <router-ip \| descriptor-input \| addresses \| manifest-source \| manifest-set \| manifest-setup \| route-shadowed \| descriptor-drift \| render \| config-test \| escape-rule[-readback] \| firewall-apply \| firewall-readback \| ip_forward-disabled \| ip_forward-unreadable \| run-dir>` | этап старта: адрес роутера, дескриптор набора, манифесты (`manifest-source`), затенение canonical-маршрута прямой подсетью, дрейф дескриптора, конфиг, правило 8990, полная таблица, readback `ip_forward` |
| `router-healthcheck: FAIL <probe>` | `tun`, `ip-rule`, `table-2022`, `firewall`, `ip-forward`, `dns-fake`, `dns-sibling` |

Два известных слепых места: `mihomo -t` не ловит опечатку в имени ключа конфига
(держится текстовым пином ключей в тестах); отказ бинда DNS-модуля mihomo только
логирует — видит healthcheck (`dns-fake`/`dns-sibling`). Мёртвый upstream embedded DNS
healthcheck не ловит — доказывается DIRECT-positive на стенде.

Обратный фильтр пути: ядро проверяет каждый входящий пакет по маршруту обратно к источнику и берёт
более строгое из значений `all` и устройства; строгий (`1`) с момента переключения default через
роутер отбрасывает каждый SSH-пакет, пришедший на устройство исходного шлюза из-за пределов его
подсети. Значение устройства фиксируется при его создании, а `/proc/sys` внутри контейнера доступен
только на чтение — поэтому варианты с VPN несут на `devbox` один ключ `sysctls`
(`net.ipv4.conf.default.rp_filter: "2"`; движок применяет его до появления первого устройства).
`enable` перед переключением default читает эффективное значение: строгое — отказ
`rp-filter-strict` (вариант без этого ключа); `off` и `loose` проходят. `route-init` ничего не пишет.

**route-init** (`route-init: FATAL: <код>: <деталь>`, rc 1; usage rc 2): `capability-probe`, `default-ambiguous` (неоднозначный прежний default — ничего не меняется), `transit-unreachable`, `rp-filter-unknown` (значение `rp_filter` не читается или не 0/1/2 — никогда «не строгий»), `rp-filter-strict` (устройство исходного шлюза родилось с строгим фильтром — варианта без ключа `sysctls` на `devbox`; **до** переключения default), `router-ip-missing|invalid`, `rule-conflict` (чужое правило на pref 100 — не удаляется), `ssh-rule-failed`, `default-route-failed`, `state-*`, `netns-identity`, `tool-unavailable`, `nft-failed`, `ipv6-default-present`, `readback-<check>`; для disable — `stale-readiness`, `original-mismatch`, `unknown-state`, `disable-failed`. Отказ с шага записи original-записи попадает в `readiness.json` как `failed` с кодом.

**Барьер `devbox`** (`docker compose … logs devbox`, контейнер падает до `sshd` и перезапускается):

| Строка | Действие |
|---|---|
| `route barrier: timed out after 180s waiting for … (last observed: absent \| stale \| disabled); paired recreate required` | readiness нет / чужого netns / выключен — выполнить §10 |
| `route barrier: route-init failed in this netns (reason: …); paired recreate required` | `route-init` уже прошёл здесь и отказал — причина в его журнале; после исправления §10 |
| `route barrier: readiness record rejected` / `… unexpected line from the readiness parser` | запись не строгой формы — не ждать, а разбираться с файлом |
| `route barrier: default route is '…', expected 'default via <router> dev <transit>'` и прочие readback-отказы | маршрутизирующая половина не та, что записана |
| `route barrier: the reverse-path filter is strict on <dev> (…)` / `… is unknown (…)` | входящий SSH на устройстве исходного шлюза отбрасывается ядром, как только default уходит через роутер (найдено на стенде: узел с `rp_filter=1`, терминал оператора закрыт, on-link сессии целы). пространство имён `devbox` родилось с строгим фильтром: шаблон варианта с VPN не несёт ключа `sysctls` (`net.ipv4.conf.default.rp_filter: "2"`), либо его уже сменили вручную; `sshd` не стартует, терминал не закрывается молча |

Наблюдение стенда (2026-12-16), не в ADR: один раз отказ `route-init: FATAL: rp-filter-strict` пришёлся на
первый старт после пересоздания, а повторный старт (политика перезапуска — новое пространство имён) прошёл с
тем же шаблоном; предположительно движок применил ключ позже создания устройств. В 52 стартах той же
конфигурации через Compose на двух узлах не повторилось. Отказ повторяется на каждом старте — шаблон без ключа.

**paired-recreate.sh** (`paired-recreate: FATAL: …`): 3 PRECONDITION — до `up`: нет docker CLI/файлов, нет `python3` или библиотек на узле, каталога `manifests/` нет, набор невалиден или не проверен (строки `validate-set: <id>: <код> …` / `validate-set: REJECTED n profile(s), m violation(s)` на stderr), в `.env` нет `VPN_TRANSIT_SUBNET`; 10 UP_FAILED (compose; ничего не откачено), 20 HEALTH_TIMEOUT, 21 HEALTH_UNHEALTHY (барьер или sshd отказали — `docker logs <devbox>`), 30 READBACK_FAILED (`devbox` работает, состояние политики **не доказано**).

**Sidecar** (`docker exec <vpn-id> cat /run/g9s-vpn/state.json`; `vpn-healthcheck` печатает `state <s>: <reason>`): `awaiting-otp` — ждёт код (§9); `connecting` с `routes-unexpected` — фактические маршруты через туннель разошлись с манифестом (для OpenVPN: локальные `route`/`redirect-gateway` в конфиге, чужие pushed-опции), front не поднимается; `connecting` дольше `timings.connect_timeout` без первого подтверждённого connect (профиль без OTP) — драйвер завершён, supervisor вышел с ошибкой, причина `connect-timeout` (контейнер перезапустится и повторит попытку); `connecting` с `canary-failed` — `canary_retries` подряд неудачных canary через front, front погашен, сессии разорваны; `init-failed` — отказ инициализации, всегда с причиной в `state.json`: `profile-env` (нет `G9S_PROFILE`), `vpnlib` (библиотека/схема), `manifest-set` (набор невалиден или своего профиля в нём нет — в журнале строки нарушений), `descriptor-drift` (дескриптор своего профиля не совпал с compose — перегенерировать compose), `front-port-mismatch`, `proxy-address-missing`, `egress-address-missing` (адреса манифеста не назначены на интерфейсы контейнера), `kill-switch`, `managed-file` (`resolv.conf`/`hosts`), `pinhole-route`, `driver-prepare` (производный конфиг; для OpenVPN — материал сертификатов не разрешается из каталога профиля), `driver-start`; контейнер вышел — драйвер упал, `restart: unless-stopped` инициализирует заново. Kill-switch: всё через `egress-<id>`, кроме pinhole к VPN-серверу и туннеля, — `reject` (счётчик `inet g9s_ks`).

**vpn-otp**: `NOT_RUNNING` — прежде всего проверьте `--project` (по умолчанию `g9s-devbox`); `ERROR … lock` — второй запуск при живом первом; `OTP_IN_LOGS` — §9.

## 15. Названные пределы P3V и цена Amendment A-1

1. **L1 — hitless reload не обещается.** Recreate роутера разрывает текущие DIRECT/VPN-сессии.
2. **L2 — Compose apply не транзакционен.** Частичный apply виден как отказ; staged recreate, readback и откат по этому runbook.
3. **L3 — disable без немедленного перехода** оставляет resolver = роутер.
4. **L4 — Path A с VPN — P5.** Passthrough привилегированных атрибутов, static IP и общего netns через панель, приоритет panel/local, статус one-shot и видимость `awaiting-otp` на gate P3V не доказаны.
5. **L5 — санкционированный removal/redeploy с VPN — P6.**
6. **L6 — Source-ACL авторизует роутер/контейнер, не процесс.** Per-process rules границей безопасности не становятся.
7. **L7 — успешная удалённая auth не обещается** и валидатором не проверяется.
8. **L8 — цена Amendment A-1:** sidecar — адаптер без решений; правильность политики держится **только роутером**. Роутер отправил не туда (исключение, чужой профиль) — туннель это понесёт, если сетевой уровень (L3) туда ведёт. Держится отрицательными пробами роутера (matched не уходит DIRECT при упавшем sidecar; изоляция A/B по счётчикам и ловле) и предохранителями sidecar (kill-switch, маршруты только из манифеста, front только в `up` после canary, отказы UDP ASSOCIATE и BIND — свойства слушателя).
9. **L9 — порядок `ip_forward`.** В непривилегированном контейнере `/proc/sys` read-only; forwarding включается namespaced-sysctl при создании роутера, а не после загрузки правил. При **первом** включении окна нет по построению (транзитный трафик появляется только после `route-init`, которому нужен healthy router). При crash/recreate **уже работающего** роутера между подъёмом интерфейсов и первым действием процесса остаётся окно; FORWARD default-deny — первое действие entrypoint; окно измеряется на стенде ловлей на egress (не менее 10 циклов crash/recreate/reload) и докладывается как измеренный результат — `[стенд]`. Предел не заменяет пакетные негативные пробы переходов.
10. **Именованный предел Path A (L4):** в `with-vpn-panel` добавление профиля меняет набор файловых ключей, доставляемых существующим sidecar; пересоздаёт ли их панель — не доказано (P5). «Рост не трогает соседей» доказан только для локальной поставки (§7).
11. **Staged rollback — вручную:** код делает сбой каждого apply-этапа видимым, но прежний набор не восстанавливает; откат — процедура §7a. Форма отката (ручная процедура или механизм) — открытое решение оператора; сценарий стенда S-M14-05 не исполнен.
12. **DNS-кодек:** секция вопроса ответа пропускается, не сверяется (корреляция — по id запроса); указатели сжатия — только назад, с границей датаграммы и лимитом прыжков; усечённый ответ (бит TC) отвергается.
13. **Старые наборы P1–P3 не удерживают число вызовов раскладки VPN в `host-prep.sh`** (их таблицы матчат только литерал `$ROOT/…`, вызовы P3V написаны через `$dir/…`); раскладку VPN держит набор P3V.

## 16. Secrets hygiene

- Значения паролей, логинов, OTP и содержимое cred-файлов не печатать: без `cat`
  конфигов, `env`, полного `docker inspect`. `bundle.py` и валидатор их не читают в
  вывод; `host-prep` — не читает вовсе.
- Credentials — только файлами вне образа и VCS, слепым переносом в root-only bundle;
  в контейнер — read-only и только своему sidecar'у. Не через env, argv, панель или
  контекст агента.
- Манифест профиля — не секрет, но несёт реальные домены и адреса сети: в
  репозитории — только плейсхолдеры; реальный набор — вне VCS.
- OTP вводит только оператор из host shell; код не попадает в args/env/file/history/
  отчёт/контекст агента; `OTP_IN_LOGS` — инцидент.
- Перед commit — `git status` и secret scan; `.env`, `secrets/`, `*.ovpn` — gitignored.
- Скан истории git до push: в этой ветке коммита с P3V ещё нет, поэтому скан
  выполняется перед первым push (локальный скан рабочего дерева теми же шаблонами,
  что шаг публикации, чист — [validation report P3V](../validation/p3v-vpn.md)).
