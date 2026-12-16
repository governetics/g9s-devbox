# CHANGELOG — семантический лог архитектуры g9s-devbox

Записи — сверху, новые первыми. Одно изменение — одна запись; фазовые статусы живут в [implementation-plan](../project/implementation-plan.md).

## 2026-12-16 — P3V, этап A-2: код приведён к решениям оператора — постоянный `route-init`, управление и OTP через роутер, поставка Path A файлами панели (impl-сессия 261215-02)

**Session:** та же impl-сессия. Реализация Amendment'ов A-5…A-11 к D-004 и парных поправок к D-001…D-003 по дизайну, прошедшему свою волну ревью (дельты RB-A2-01…09 протокола сессии). Стенд на узле (этап B) и real-env не начаты: ниже — что сделано и что доказано статически и сборками.

### Added

- **Клиент `g9s-vpn`** в образе `devbox` ([`image/vpn-client/g9s-vpn`](../../image/vpn-client/g9s-vpn), стандартная библиотека): `status`, `connect`, `stop`, `logs`; код — только видимым вводом на терминале и только в теле одного запроса; вердикт — последняя строка stdout, коды выхода 0–5; адрес и порт роутера — из `/etc/g9s-devbox/vpn.conf`.
- **Точка управления роутера** — `image/vpn/router/router_ctl.py`: процесс в контейнере роутера, слушает транзитный адрес (порт `9900`), принимает только `devbox`, после сброса прав — `uid 65534` без возможностей (читается обратно); няня в entrypoint; правило nft на порт управления; проба `control` в healthcheck.
- **Супервизор sidecar** — `image/vpn/sidecar/supervisor.py`, `image/vpn/sidecar/pty_driver.py`: эндпоинт в сети профиля, принимает только роутер; команды — через очередь в главный цикл; лимит частоты попыток; профиль с OTP ждёт команды; терминал драйвера — PTY супервизора, код отправляется после подтверждённого промпта адаптера; `last-exit.json`; материализация каталога драйвера из файлов панели; журнал через `redact`.
- **Хранитель** — `route_init.py keep`: START → WAIT_ROUTER → ENABLE → KEEP; сиротство — один критерий (в пространстве владельца остался только `lo`), выход с кодом 3 под restart policy; `route-init` — постоянный сервис с healthcheck `status`.
- **Поставка Path A**: файловые ключи `vpn-manifest-<id>`, `vpn-driver-<id>-config`, `vpn-cred-<id>-<slot>`; загрузчик [`deploy/vpn/panel-push.py`](../../deploy/vpn/panel-push.py) — один запрос на вызов, токен из файла, TLS по корню доверия, печать только вердиктов.
- **Стенд двух поставок** — [`tests/stand/p3v/`](../../tests/stand/p3v/README.md): 23 сценария ★реестра, помощник API панели, терминал ввода кода, модуль проб `h_stand`.
- **Сборка**: `DOCKER` в `scripts/vpn-build-images.sh` — командная строка (docker через sudo на узле); smoke новых файлов образов; в workflow — шаг smoke клиента в собранном образе `devbox`.

### Changed

- `deploy/compose.model.yml`: `route-init` — `keep`, `restart: unless-stopped`, healthcheck, bind `/state` (`create_host_path: true` — единственное исключение, только в `with-vpn-panel`); `devbox` в вариантах с VPN получает `DEVBOX_RUNTIME_ROUTER_IP`; роутер — `cap_add: [NET_ADMIN, NET_BIND_SERVICE, SETUID, SETGID]`; sidecar'ы без `stdin_open`/`tty`, в панели — без `volumes`.
- `image/entrypoint.sh`: `vpn.conf` материализуется после прохождения барьера; текст отказа барьера не отсылает к командам на узле.
- Валидатор манифеста: `CONTROL_PORT`; отказы V043 (canary на точке управления), V044 (порт слушателя `9900`), V151 (`otp: true` для dummy и cpyvpn).
- `scripts/host-prep.sh`: опции юнита сняты (usage, exit 2); `services/vpn` и каталог состояния — `0700` при владельце `0:0`. `deploy/vpn/paired-recreate.sh` — без `--unit-config`.

### Removed

- `scripts/vpn-otp` (Amendment A-11), `deploy/vpn/systemd/` (Amendment A-5).

### Known limits

- Стенд и real-env не начаты: настоящее ядро узла с этой сборкой, TUN, реальные драйверы и настоящая панель с вариантом `with-vpn-panel` не доказаны. На узле измерены поведение Compose, движка и панели на одноразовых проектах и собраны образы linux/amd64; исполнением на узле найден и исправлен дефект dummy-драйвера (HTTP-ответчик оставался доступен после `disconnect`).
- Набор P3V на рабочей станции: 3325 PASS · 0 FAIL · 15 NOT PROVEN · 602 мутации отвергнуты; NOT PROVEN — Linux-сеть и TUN, драйверы в образах, владелец `root`, сборка amd64 и образ `devbox` amd64, запуск workflow — с причинами в `tests/p3v/not-proven-allowlist.txt`. Регрессия P1–P3 на базовых числах (P3: 16 NOT PROVEN `HostPrepBehavior`).
- Документация (runbook P3V, отчёт валидации, architecture, README, B-001) местами описывает прежний механизм; приводится к Amendment'ам пакетом документации этапа A-2.
- Маршрут реестра образов и обновление одного драйвера через реестр доказываются при первой публикации.

## 2026-12-16 — решения оператора по находкам реализации этапа A-2: Amendment'ы A-10…A-12 к D-004 (impl-сессия 261215-02)

**Session:** та же impl-сессия. Оператор 2026-12-16 согласился с тремя сведениями менеджера по находкам этапа A-2: возможностей пункта (д) не хватает процессу управления; host helper `vpn-otp` больше не доходит до драйвера; место видимого отказа без credentials. Запись — дописыванием в конец файла ADR; тела ADR не менялись.

### Changed

- [D-004](decisions/D-004-transparent-policy-routing-vpn-sidecar.md) — дописаны Amendment'ы:
  - **A-10 (2026-12-16)** — роутер дополнительно получает `SETUID` и `SETGID` — единственно для сброса прав процессом управления (Amendment A-7 (7), п. 5): без них переход прав ядро запрещает, процесс управления не открывает слушатель. Обе возможности покидают процесс вместе с переходом.
  - **A-11 (2026-12-16)** — заменяет Amendment A-7 (9): host helper `vpn-otp` снимается и удаляется из репозитория — его механизм (ретрансляция в `stdin` контейнера командами Docker) не доходит до драйвера ни в одной поставке; ввод кода во всех поставках и на стенде — команда `g9s-vpn connect <profile>` в `devbox`.
  - **A-12 (2026-12-16)** — уточняет Amendment A-8 (4): отсутствующее значение обязательного ключа панель называет до применения (`422 required_missing` с именами ключей); пустое или негодное значение даёт `init-failed` на строке проекта. Отказ видимый в обоих случаях.
- [decisions-log](decisions/decisions-log.md): строка D-004 — перечень amendment'ов дополнен (A-10…A-12).

### Known limits

- A-10 и A-12 доказываются на стенде (★`S-M20-C4`, ★`S-M20-R1`, ★`S-M20-P2`); стенд не начат.
- Документация (runbook P3V, отчёт валидации, architecture, README, B-001) местами ещё описывает прежний механизм, включая `vpn-otp`; приводится к Amendment'ам пакетом документации этапа A-2.

## 2026-12-16 — решения оператора по P3V внесены в ADR: Amendment'ы A-1…A-9 к D-004, A-3 к D-002, A-4 к D-001, A-3 к D-003 (impl-сессия 261215-02)

**Session:** та же impl-сессия. Решения оператора 2026-12-15 (Amendment A-1, C-1…C-3) и 2026-12-16 (постоянный `route-init`; credentials файлами панели; управление и OTP через роутер; ручной откат; приёмка Path A на стенде; четыре материализованных варианта; парные поправки к D-001/D-003) внесены в ADR Amendment-секциями в конец файлов; тела ADR не правились. Попутно приведены в соответствие [decisions-log](decisions/decisions-log.md), строки P3V и VPN handoff [implementation-plan](../project/implementation-plan.md) и вводный абзац раздела VPN в [architecture](architecture.md). Код этапа A (`1be2c02`) новые решения пока не реализует — расхождение названо в Known limits; реализация — следующий этап.

### Changed

- [D-004](decisions/D-004-transparent-policy-routing-vpn-sidecar.md) — в конец файла дописаны перечень и Amendment'ы A-1…A-9:
  - **A-1 (2026-12-15)** — sidecar есть адаптер без решений: вся политика маршрутизации живёт в роутере; у sidecar'а остаются предохранители (kill-switch egress, маршруты только из манифеста, слушатель только в `up`, резолв имён профиля по туннелю, отказы UDP ASSOCIATE и SOCKS BIND).
  - **A-2 (2026-12-15, C-1)** — стартовый барьер читает маршрутизирующую половину SSH return path; nft-часть удостоверена хешем от `route-init`; полное доказательство — реальный Remote-SSH/SFTP reconnect.
  - **A-3 (2026-12-15, C-2)** — `ip_forward` задаётся namespaced-sysctl при создании роутера, FORWARD default-deny — первым действием entrypoint роутера; остаточное окно при crash/recreate — названный предел, измеряется ловлей.
  - **A-4 (2026-12-15, C-3)** — определение «denied-no-DNS»: DNS-пакеты клиента обслуживает только DNS-модуль роутера, имена `exceptions` резолвятся напрямую без запросов к DNS профиля, списка запретных имён нет.
  - **A-5 (2026-12-16)** — `route-init` — постоянный сервис с healthcheck (готовность маршрутов текущего netns); восстановление пары `devbox`/`route-init` — внутри compose (restart policy, выход и возврат хранителя при подмене сетевого пространства), без systemd-юнита и host-инструментов на узле. Основание — измерения на узле 2026-12-16 на одноразовых compose-проектах: перезапуск владельца осиротевает соседа, перезапуск демона возвращает владельца и соседа в одно новое пространство, завершившийся одноразовый сервис после возврата движка не запускается.
  - **A-6 (2026-12-16)** — credentials — двумя каналами по варианту доставки: в Path A — невидимые файлы проекта панели (первичная загрузка — агент вслепую через API панели, повторная после «Снять с узла» — оператор), в `standalone` — host-bundle слепым переносом со сверкой хеша; манифесты в Path A — только файлами панели, двух источников с приоритетом panel-файла нет.
  - **A-7 (2026-12-16)** — управление профилями и ввод OTP — через единственную точку управления на роутере из терминала `devbox`; профиль с OTP после старта и после перезагрузки узла ждёт команды и сам к серверу не обращается; `vpn-otp` из host shell — только `standalone` и стенды; `awaiting-otp` остаётся unhealthy, решение о смене — по стенду на этапе D.
  - **A-8 (2026-12-16)** — откат ручной (прежний effective manifest возвращает оператор по runbook; система не уходит в DIRECT); предела «старый образ» нет — посыл снят, защита не строится; приёмка Path A с VPN доказывается на стенде этой фазы, включение на рабочей установке — отдельная санкция; после «Снять с узла» credentials загружает оператор заново.
  - **A-9 (2026-12-16)** — четыре материализованных варианта из одной модели: `standalone`, `panel`, `with-vpn`, `with-vpn-panel` (две оси — VPN × доставка).
- [D-002](decisions/D-002-sostoyanie-i-postavka.md), Amendment A-3 (2026-12-16) — VPN в Path A: исключение одноразового `route-init` из long-running-политики снято, credentials файлами панели, раскладка манифестов, судьба настроек строки при снятии с узла.
- [D-001](decisions/D-001-runtime-devbox.md), Amendment A-4, и [D-003](decisions/D-003-failovyi-obmen.md), Amendment A-3 (2026-12-16) — парные поправки: `route-init` — постоянный сервис в том же netns, что `devbox`, без общего PID namespace; прежние формулировки A-3 (2) и A-1 (2) читаются с их поправкой.
- [implementation-plan](../project/implementation-plan.md): строки P3V («Целевой Tech Stack», «Реализуется», Prerequisites, «Порядок», «Обязательные проверки», Gate, «Сделано», «Не доказано / за оператором»), сводная приёмочная матрица M14–M18 и M20 (SSH и M19 — без правки), VPN handoff P5 и P6; в «Сделано» — запись об измерениях на узле; строка «за оператором» о защите от неверного образа снята.
- [architecture](architecture.md): в начало раздела VPN добавлен абзац о внесённых amendment'ах и расхождении кода этапа A с ними; прежние подразделы раздела не переписывались.

### Known limits

- Код этапа A (`1be2c02`) реализует прежний механизм в трёх местах: `route-init` одноразовый, восстановление при загрузке — systemd-юнит и `paired-recreate.sh` на узле (Amendment A-5 к D-004); `vpn-otp` — командами Docker с узла, драйвер OTP-профиля стартует при старте контейнера (Amendment A-7); в Path A — два источника манифестов с приоритетом panel-файла и credentials только host-bundle (Amendment A-6, A-8). Реализация — следующий этап.
- Стенд (этап B) не начат, кроме измерений на узле (одноразовые compose-проекты из контейнеров образа-помощника); реальная пара `devbox`/`route-init`, реальная тройка с роутером и барьером и настоящая перезагрузка узла не измерены.

## 2026-12-16 — P3V, второй fix-round (контрольная волна): равенство всей nft-таблицы в readback, предел Path A, ручной staged rollback (impl-сессия 261215-02)

**Session:** та же impl-сессия. Контрольная волна: контрольное ревью первого fix-round — NEEDS REWORK (K1–K6), проход по декларации — APPROVE WITH CHANGES (A16 — на решение оператора; мелкое 1–3), находка менеджера по скану секретов (M-1). Решения — менеджер, правки — авторы пакетов C, D, A2. Итог: полный прогон набора P3V — 2044 PASS / 0 FAIL / 14 NOT PROVEN, 379 мутаций отвергнуты, перечень «не доказано» сверен с CI-перечнем (`unexpected=0`); все шесть образов пересобраны linux/arm64; регрессия P1–P3 без отказов; локальный скан секретов теми же шаблонами, что шаг публикации, — чист. Четвёртое ревью — на решении оператора; скан истории git до push не выполнялся (коммита ещё нет). Подробности — [validation report P3V](../validation/p3v-vpn.md) §7–§10.

### Changed

- `route-init`: readback SSH return сравнивает **всю** разобранную таблицу с установленной — порядок правил включён, `handle` нет; таблица с позднейшей отменой метки (`meta mark set 0`) отвергается. Неизвестная форма ответа `nft -j list tables` — отказ `nft-failed`, а не «таблиц нет».
- DNS-кодек и встроенный фрагмент барьера выровнены: указатели сжатия — только назад, с границей датаграммы и лимитом прыжков; перекрёстный корпус расширен (self-loop, указатель за пределами датаграммы).
- Sidecar: ошибка листинга или `stat` каталога манифестов — `init-failed` `manifest-set` с причиной (отсутствовать может только незамонтированный источник; молчаливого сокращения набора до panel-файлов нет); kernel-owned маршруты распознаются по паре полей `proto kernel`.
- **Именованный предел Path A** (K3): в `with-vpn-panel` добавление профиля меняет набор файловых ключей, доставляемых существующим sidecar; пересоздаёт ли их панель — не доказано (P5). Закреплён пином `test_panel_delivery_limit`; «рост не трогает соседей» доказан только для локальной поставки.
- **Staged rollback (A16):** сценарии S-M14-05 (сбой на каждом apply-этапе и восстановление) и S-M14-03 (runtime port scan) названы в отчёте (M14); процедура отката по этапам описана в runbook §7a. Код по-прежнему удерживает только видимость сбоя; форма отката (ручная процедура или механизм) — открытое решение оператора.
- A13 сужена до детектирования: утечка OTP обнаруживается точным log-scan со статусом `OTP_IN_LOGS`; negative-проба «из `devbox` нет Docker socket/CLI-канала» названа в M20 (S-M20-01).
- README: строка-указатель на именованные пределы (включая «клиентский data-plane — только TCP»).
- Скан секретов: шаблон гигиенической проверки в тесте задан регулярным выражением, не совпадающим с регулярным выражением workflow (ранее шаг публикации был бы красным).

### Known limits

- Не доказано до стенда и real-env: всё, что требует реального netns, TUN и туннеля на узле; amd64; запуск workflow; настоящая перезагрузка; сценарий S-M14-05 не исполнен.
- Скан истории git до push не выполнялся (коммита с P3V ещё нет).
- Старые наборы P1–P3 не удерживают число вызовов раскладки VPN в `host-prep.sh` (матчат литерал `$ROOT/…`; вызовы P3V — через `$dir/…`); раскладку VPN держит набор P3V.

## 2026-12-16 — P3V, fix-round волны 2: раскладка `manifests/`, валидация набора до драйвера, настоящие листинги (impl-сессия 261215-02)

**Session:** та же impl-сессия. Два код-ревью (волна 2, оба NEEDS REWORK) → fix-round FR-1…FR-15: решения — менеджер, правки — авторы пакетов. Отказы ревью, исправления и чем каждое удержано — [validation report P3V](../validation/p3v-vpn.md) §7–§8. Итог на срезе первого fix-round: 1977 PASS / 0 FAIL / 14 NOT PROVEN; финальные числа — в записи выше.

**BREAKING (хост-раскладка, до первого включения):** манифесты профилей лежат отдельно от credentials — `$DEVBOX_HOST_PATH/services/vpn/manifests/<id>.yaml` (root:root, каталог 0700, файлы 0600); под `services/vpn/<id>/` остаётся только `driver/`. Один каталог монтируется read-only и роутеру, и каждому sidecar'у (`/etc/g9s/vpn/profiles`); в panel-варианте `/etc/g9s/files/vpn-manifest-<id>` получают роутер и все sidecar'ы (panel-файл приоритетнее локального). `bundle.py push --slot manifest` пишет `manifests/<id>.yaml`; до `up` в `manifests/` нужен весь набор.

### Changed

- Compose-контракт ревизии 2: у sidecar нет дескриптора набора (только дескриптор своего профиля), поэтому добавление профиля пересоздаёт только `router`; в наборах из двух и трёх профилей определения `devbox`, файловых сервисов, `route-init` и существующих sidecar байт-в-байт равны (пин с мутацией). Регион модели R3v удалён — семь регионов.
- Валидация **всего** набора до запуска любого туннеля: каждый sidecar валидирует набор до драйвера (невалидный набор или отсутствие своего профиля — `init-failed`/`manifest-set`; чужой дескриптор — `descriptor-drift`); `paired-recreate.sh` начинается с валидации набора на хосте (код 3 без `up`). Следствие: на узле нужны `python3` с PyYAML и `jsonschema` — в том числе для юнита восстановления после перезагрузки.
- Sidecar: `timings.connect_timeout` исполняется — ограничивает ожидание первого подтверждённого connect (не состояние `awaiting-otp`); по истечении драйвер завершён, supervisor выходит с ошибкой (`connect-timeout`). Производный конфиг OpenVPN запускается с `--cd` каталога профиля — материал сертификатов разрешается оттуда, иначе отказ. `resolv.conf`/`hosts` пишутся in place (атомарный rename поверх bind-mount даёт `EBUSY`). Любой init-отказ пишется в `state.json` с причиной.
- `route-init`: readback SSH return сравнивает значения, а не написание (nftables печатает метку `0x00005348`); листинг `nft -j` разбирается структурно, неизвестная форма — `nft-failed`; fixtures — настоящие листинги nftables 1.1.3 и iproute2 6.15.0. Хеш nft-таблицы в readiness сравним только в пределах жизни таблицы (handle растёт при пересоздании; readiness пишет тот же прогон).
- `vpn-otp`: relay вычищает строку кода из потока драйвера до терминала (с учётом границ кусков) — код не попадает на экран даже если драйвер его печатает; `OTP_IN_LOGS` при этом сохраняется.
- Dummy — только стенд: образы `openvpn`/`cpyvpn` без dummy-адаптера; dummy-образ в релизе не публикуется (в CI собирается и smoke-ится без push). Гейт CI: раннер набора получил `--not-proven-allowlist`; шаг набора в обоих job сверяет «не доказано» с перечнем `tests/p3v/not-proven-allowlist.txt` (15 записей с комментарием «почему здесь не исполняется; где доказывается») — код выхода 3 проходит только при полном вхождении, иначе шаг падает до сборки.
- Один DNS-кодек `image/vpn/vpnlib/dnsprobe.py` (stdlib): route-init, router-healthcheck и supervisor переведены на него; встроенный фрагмент барьера в entrypoint `devbox` — единственная копия вне модуля, выровнан (усечённый ответ с битом TC отвергается тем же текстом) и держится перекрёстным тестом на общем корпусе ответов.
- Гигиена: `env.stand.example` (прежнее имя игнорировалось git); README стенда без ссылки на документ сессии; мёртвый цикл в `host-prep.sh` убран; пуля о барьере в header-contract `image/entrypoint.sh`.

### Known limits

- Исполнено в настоящих контейнерах linux/arm64 (запись in place, readback kill-switch на nftables 1.1.3, материал OpenVPN, `connect_timeout`, валидация набора до драйвера), но **не на узле**: реальные маршруты в netns, TUN, DNS через туннель, драйвер как PID контейнера, ядро 7.0 (`nft_ct`), linux/amd64 — стенд и real-env.
- Образ `devbox` без барьера молча игнорирует `DEVBOX_RUNTIME_ROUTE_BARRIER=1`; защита (pin digest либо маркер барьера в healthcheck) — на решении оператора.
- Именованные пределы fix-round: DNS-кодек пропускает секцию вопроса ответа, не сверяя её (корреляция — по id запроса); старые наборы P1–P3 не удерживают число вызовов раскладки VPN в `host-prep.sh` (их таблицы матчат только литерал `$ROOT/…`, вызовы P3V написаны через `$dir/…`) — раскладку VPN держит набор P3V.

## 2026-12-16 — P3V, этап A: transparent policy routing и VPN sidecar'ы — код реализован, runtime не доказан (impl-сессия 261215-02)

**Session:** impl `261215-02-p3v-transparent-vpn` (дом проекта в workbench), ветка `p3v-vpn-sidecar`. Решения оператора 2026-12-15: Amendment A-1 к [D-004](decisions/D-004-transparent-policy-routing-vpn-sidecar.md) (д) — sidecar есть адаптер без решений, вся политика в роутере; C-1 — барьер читает маршрутизирующую половину SSH return rule, nft-часть удостоверена хешем от `route-init`; C-2 — `ip_forward` через namespaced-sysctl при создании роутера, FORWARD default-deny первым действием entrypoint, остаточное окно при crash/recreate — названный предел L9; C-3 — определение «denied-no-DNS» (DNS-пакеты клиента обслуживает только DNS-модуль роутера; имена `exceptions` резолвятся напрямую; списка запретных имён нет); C-4 — парная процедура автоматизируется при загрузке узла; указание «не изобретать велосипед» — готовые модули (PyYAML, `jsonschema`, mihomo в режиме `direct` как front, systemd). Текст Amendment'ов A-1…A-6 принят и вносится в D-004 отдельной командой оператора; вместе с ними редактируются две строки приёмки в плане (P3V «Sidecar'ы», M18). Доказательства — [validation report P3V](../validation/p3v-vpn.md); процедуры — [runbook P3V](../runbooks/p3v-vpn.md).

**Статус:** на момент этапа A — доказано только статическими пробами на macOS (набор P3V: 0 FAIL, 14 NOT PROVEN с поимёнными причинами), сборкой и smoke образов linux/arm64 и регрессией P1–P3 без отказов; актуальные числа и доказательства fix-round — в записи выше и в отчёте. Испытательный стенд (этап B) и real-env corp1/corp2 (этапы C/D) не начаты; рабочая установка работает без VPN; вариант с VPN на ней не включён.

### Added

- Canonical compose model → **четыре** варианта: две топологии по двум способам доставки — [deploy/compose.vpn.yml](../../deploy/compose.vpn.yml) (`with-vpn`) и [deploy/compose.vpn.panel.yml](../../deploy/compose.vpn.panel.yml) (`with-vpn-panel`) добавились к прежним `standalone`/`panel`. Профильные части модели (сети, binds манифестов, ключи `VPN_<ID>_IMAGE`, дескрипторы) — восемь сгенерированных регионов, пишет только `deploy/vpn/profiles.py`. В варианте с VPN `devbox` получает `dns:` = адрес роутера, членство в internal `vpn-transit`, зависимость от здорового `router` и флаг барьера; добавляются `router`, one-shot `route-init` и по одному `vpn-<profile>`; ни один не публикает порт. Байты двух файлов без VPN не изменились.
- Сервисы: `router` (mihomo TUN; вся политика генерируется из манифестов при старте; первым действием — FORWARD default-deny; отказ — именованная строка до старта mihomo), `route-init` (`network_mode: service:devbox`, `NET_ADMIN` без TUN; default route, SSH return path, readiness; `enable|disable|status|readback`), `vpn-<profile>` (драйвер + front + kill-switch, без правил; supervisor с состояниями `awaiting-otp → connecting → up`, canary через туннель и через front; front — тот же mihomo в режиме `direct`); в `image/entrypoint.sh` — стартовый барьер до `sshd` (только с `DEVBOX_RUNTIME_ROUTE_BARRIER=1`).
- Образы на общем base: `g9s-devbox-vpn-{base,router,route-init,openvpn,cpyvpn,dummy}`; `scripts/vpn-build-images.sh` собирает и smoke-ит каждый; workflow — job `vpn-images` и шаг набора P3V до сборки в обоих job.
- Хост-инструменты: `scripts/host-prep.sh --with-vpn` (дерево `services/vpn/`, юнит парной процедуры), `deploy/vpn/bundle.py` (слепой перенос, только вердикт), `deploy/vpn/validate.py` (набор манифестов + bundle), `deploy/vpn/paired-recreate.sh` + systemd-юнит `g9s-devbox-paired-<project>.service` (восстановление после перезагрузки), `scripts/vpn-otp` (host-only PTY-relay), `scripts/vpn-port-baseline.sh`; манифест профиля — YAML со строгой схемой (`deploy/vpn/manifest-v1.schema.json`), в репозитории — плейсхолдеры `corp1`/`corp2` и примеры `dummy`/`egress`.
- Тесты: `tests/test_p3v.py` с семью модулями по пакетам (`tests/p3v/`), файлы стенда `tests/stand/p3v/`.
- Документы: [runbook P3V](../runbooks/p3v-vpn.md), [validation report P3V](../validation/p3v-vpn.md), секция VPN в [architecture](architecture.md).

### Changed

- `deploy/render.py`: директива `#@ variant` допускает список имён (блок принадлежит нескольким вариантам, вложенность по-прежнему запрещена); `--check` сверяет четыре файла.
- `tests/test_p3.py`: пины контракта «два варианта» приведены к контракту четырёх (+495/−148); 29 новых mutation control.
- `.env.example` — ключи варианта с VPN; `.dockerignore` — единственное пере-открытие (`deploy/vpn/manifest-v1.schema.json` в контекст сборки).

### Known limits

- **Не доказано до стенда и real-env:** всё runtime — контейнер с точечным `NET_ADMIN` поднимает TUN и nft-набор с `ct`/mark на ядре узла; барьер и парная процедура на реальных `ip`/`nft`; forwarded-пакет уходит в TUN; embedded DNS `devbox` ходит только на роутер; kill-switch, supervisor и драйверы в образах; OTP; восстановление после перезагрузки; сборка linux/amd64; публикация образов. 14 `NOT PROVEN` набора P3V — поимённо в отчёте.
- L1–L9 — [runbook P3V](../runbooks/p3v-vpn.md) §15; цена Amendment A-1: правильность политики держится только роутером.
- Поставка варианта с VPN через панель — P5; removal/redeploy — P6.
- Шапка canonical model несёт устаревшее предложение «Two variants are materialized from this model»: правка изменила бы байты двух файлов без VPN и отложена до следующего функционального изменения этих файлов.

## 2026-12-15 — WebDAV через g9s-edge на рабочей установке; образ `v0.2.0` (workspace baseline); раскладка `workspaces` (impl-сессия 261215-01)

**Session:** impl `261215-01` (дом проекта в workbench). Решения оператора 2026-12-15: единое имя узла (SSH — через проброс роутера, HTTPS терминируется на edge и идёт на порт WebDAV узла), две учётные записи WebDAV, `jq` и `python3` через образ и выпуск `v0.2.0`, выпускной тег разрешён. Доказательства — [validation report WebDAV через edge](../validation/webdav-edge.md).

### Changed

- Образ: в базовый слой добавлены `jq 1.7.1-6+deb13u4` и `python3 3.13.5-1` — workspace baseline, общий рантайм обвязки рабочих мест. Это не агентское ПО: Amendment A-2 не затронут; версионные toolchain проектов в образ по-прежнему не входят. Пины внесены в `PACKAGE_PINS` набора P1 (два новых mutation control), smoke-шаг workflow публикации сверяет десять пакетов. Публикация `v0.2.0` и перевод рабочей установки — за выпускным тегом.
- WebDAV на рабочей установке — через g9s-edge: bind на LAN-адрес узла, allow-list SFTPGo дополнен измеренным адресом edge, Configure/Deploy через панель ([runbook Path A](../runbooks/path-a-panel.md) §6.8).

### Added

- Runbook раскладки `workspaces/`: карта (зоны по контурам доступа, `_scratch/`), девять правил, правила файлового обмена через SMB/WebDAV ([workspaces-layout](../runbooks/workspaces-layout.md)).
- Вторая учётная запись WebDAV на рабочей установке — по одной на устройство.

### Known limits

- Lockout recovery и положительный контроль не-edge источника при выключенном allow-list не доказаны; фильтрация путей на edge — настройка g9s-edge, не продукта; вход Finder с сохранёнными учётными данными — за оператором. Подробности — validation report.

## 2026-12-08 — первый выпуск образа `v0.1.0` и перевод рабочей установки через панель (impl-сессия 261207-01)

**Session:** продолжение impl `261207-01-path-a-panel-delivery`. Тег `v0.1.0` — решение оператора 2026-12-07; публикация и перевод выполнены 2026-12-08 без захода на хост. Доказательства — [validation report Path A](../validation/path-a-panel.md).

### Changed

- Опубликован образ `ghcr.io/governetics/g9s-devbox:v0.1.0` (коммит `dc55361`, digest — в отчёте валидации): workflow публикации исполнен на GitHub — secret scan, сборка, smoke-проверка, push; пакет создан открытым, анонимный доступ к манифесту подтверждён. Перед тегом прошёл прогон без публикации (`workflow_dispatch`, `push=false`).
- Рабочая установка переведена на поставку через панель: проект `g9s-devbox` создан, назначен на узел, настроен (14 переменных, включая оба ключа оператора, и два невидимых файла конфигурации со сгенерированными вслепую паролями) и развёрнут — `converged`, `sftpgo`/`samba`/`devbox` `running`/`healthy`. Манифест `home`+`workspaces` идентичен до и после; другие проекты узла не тронуты.
- Пароли файловых сервисов ротированы: действующие значения — доставленные панелью файлы (рабочие копии — вне VCS); прежние config-файлы в host-дереве никем не монтируются.
- Проверено с клиентских позиций: SSH battery 9/9; SMB (список шар, export-граница, round trip, владелец `1000:1000`); WebDAV и REST через SSH-туннель. Не доказано: LAN-скан портов (нет корректной позиции), вход по второму ключу оператора, Finder, Reapply/Recreate/ротация через Restart.

### Added (по ревью, до коммита)

- Проверки старта ужесточены: Samba — отказ второму YAML-документу, `$` и переводу строки в любом значении или ключе; SFTPGo — byte-order mark, ключи вне строчной латиницы, IPv4-mapped записи allow-list во всех написаниях (проверка по группам адреса).
- Вариант `panel` несёт второй SSH-ключ: необязательный `DEVBOX_AUTHORIZED_KEYS_2`, соединяемый с первым переводом строки (образ не менялся).
- Workflow: значения передаются в шаги через `env:`; тег публикует только в форме `vX.Y.Z`.

### Known limits

- Пределы самих проверок старта и прочие пределы Path A — [runbook Path A](../runbooks/path-a-panel.md) §10 и отчёт валидации; набор тестов после правок не прогонялся на Linux (NOT PROVEN 16 — host-prep, скрипт не менялся).

## 2026-12-07 — Path A: поставка через панель — модель, проверки, workflow публикации (impl-сессия 261207-01)

**Session:** impl `261207-01-path-a-panel-delivery` (дом проекта в workbench). Решение оператора 2026-12-07: работать с узлом через панель и не ходить на хост по SSH — в том числе чтобы задавать пароли Samba. Контракт — Amendment A-2 к [D-002](decisions/D-002-sostoyanie-i-postavka.md) (конфигурация как файлы проекта; варианты `standalone`/`panel`) и к [D-003](decisions/D-003-failovyi-obmen.md) (кто держит инварианты preflight в Path A). Процедуры — [runbook Path A](../runbooks/path-a-panel.md); перевод рабочего проекта через панель — [validation report Path A](../validation/path-a-panel.md).

**BREAKING:** `deploy/compose.yml` больше не шаблон Path A — это generated-вариант `standalone` локальной установки. Поставка через панель идёт отдельным generated-вариантом `panel` — [deploy/compose.panel.yml](../../deploy/compose.panel.yml). Миграция: локальная установка не меняется (`.env`, host-дерево, host-prep и preflight как прежде); для панели — вставить `deploy/compose.panel.yml` в `compose_template` проекта, задать 13 обязательных переменных (12 прежних плюс `DEVBOX_IMAGE`), при втором SSH-ключе — необязательную `DEVBOX_AUTHORIZED_KEYS_2`, и два файла проекта (`samba.yml`, `bootstrap.json`); host-side preflight `scripts/p3-uid-preflight.sh` в Path A не исполняется. Второй сдвиг, общий для обоих вариантов: `sftpgo` и `samba` стартуют только после здорового `devbox` (`depends_on`). Зависимость держит только старт file-сервисов: контейнер, который создаётся или пересоздаётся, ждёт здорового `devbox` (SMB/WebDAV недоступны не меньше интервала healthcheck — 30 с), работающие контейнеры file-сервисов пересозданием `devbox` не затрагиваются; если `devbox` не стал здоровым, применение завершается отказом Compose `dependency failed to start`.

### Added

- Вариант `panel` canonical compose model → [deploy/compose.panel.yml](../../deploy/compose.panel.yml): образ `devbox` — `${DEVBOX_IMAGE:?…}` (ссылка на публикуемый образ с digest; `build:` нет), config-binds не объявляются — панель дописывает `env_file` и read-only `/etc/g9s/files` потребителям. `x-g9s-config`: 13 обязательных переменных, необязательная `DEVBOX_AUTHORIZED_KEYS_2` — второй SSH-ключ: значение панели — одна строка, поэтому шаблон соединяет первый и второй ключ переводом строки, образ не менялся — и два файла (`samba.yml` — потребитель `samba`, `0600`; `bootstrap.json` — потребитель `sftpgo`, `0644`; оба невидимые). `python3 deploy/render.py panel` печатает шаблон, `--check` сверяет оба варианта с моделью.
- Расширены внутриконтейнерные проверки entrypoint'ов (общие для обоих вариантов; отказ — exit 1 до старта сервиса, диагностика называет класс нарушения, категорию или индекс записи, не содержимое файла): Samba — identity (ровно один `force user` и один `force group` в global, имя параметра сравнивается без учёта регистра; uid/gid названных ими записей `auth` равны `DEVBOX_UID`/`DEVBOX_GID`) и ownership-граница (ровно одна `fruit:nfs_aces = no`, иных `fruit:`-параметров нет; запрещены override масок создания, наследования ACL, `vfs objects` и `admin users`, поле `adminusers` пусто, `$` и перевод строки не встречаются ни в одном значении или ключе файла) — в дополнение к прежним структурным проверкам, запретам override и отказу второго YAML-документа; SFTPGo — jq-гейт структуры `bootstrap.json` и export-границы (`home_dir` ровно `/export`, без virtual folders, filesystem-override и group mapping, без прав `create_symlinks`/`chmod`/`chown`/`*`, без сетей с длиной префикса 0 и IPv4-mapped адресов, файл без byte-order mark, ключи объекта — строчная латиница, цифры и подчёркивание) — в дополнение к читаемости и export-каталогам. Проверки исполнены на pin-образах с положительным контролем: валидные конфиги проходят, мутант каждой категории отклоняется с exit 1.
- `depends_on: devbox (service_healthy)` у `sftpgo` и `samba` в обоих вариантах: цепочка marker → `DEVBOX_UID`/`DEVBOX_GID` → конфиг закрывается до старта file-сервисов.
- Публикация образа — [release-image.yml](../../.github/workflows/release-image.yml): linux/amd64 из `image/Dockerfile`; тег версии `vX.Y.Z` публикует `ghcr.io/governetics/g9s-devbox` (плюс `sha-<7>`), предвыпускной тег и ручной запуск по умолчанию ничего не публикуют. Порядок неизменен: secret scan дерева → сборка → smoke-проверка pin-пакетов и entrypoint'ов → push → digest в сводке запуска. Тег любого иного вида, кроме чистого `vX.Y.Z`, только собирает и smoke-ит. Ручной запуск с `push=true` и явной версией публикует предвыпускную версию `vX.Y.Z-N` — так образ проверяют в реальном окружении до выпускного тега. Первый выпуск — `v0.1.0` (решение оператора 2026-12-07).
- Операторский документ: [runbook Path A](../runbooks/path-a-panel.md) — проект в панели, настройка, Deploy, операции, перевод ручного стека, проверка без host-доступа, пределы.

### Changed

- [compose.model.yml](../../deploy/compose.model.yml), [render.py](../../deploy/render.py): модель материализует два варианта по оси доставки — `standalone` → `deploy/compose.yml`, `panel` → `deploy/compose.panel.yml`; расходятся образом `devbox`, config-binds и доставкой второго SSH-ключа (только `panel`). Сервис `devbox` варианта `standalone` совпадает с P2-baseline по всем полям, кроме ссылки на образ.
- [runbook P3](../runbooks/p3-file-exchange.md): помечен как runbook локального варианта; прежний раздел «тот же порядок через Path A» заменён указателем; внутриконтейнерные пути конфигов — `/etc/g9s/files/<key>`; добавлены проверки identity/ownership-границы, зависимость от health `devbox` и обновлённые named limits.
- [README](../../README.md), [architecture](architecture.md), [implementation-plan](../project/implementation-plan.md): два способа поставки, публикуемый образ, Path A; в P5 отмечена сделанная часть.
- Набор тестов P3 и `scripts/p3-uid-preflight.sh` приведены к двухвариантной модели; preflight объявлен инструментом варианта `standalone`.

### Known limits

- Пределы Path A: без host-канала не исполняются чтение effective-значений Samba и сверка фактических mounts (их держат шаблон и entrypoint'ы); ошибка загрузки структурно верного bootstrap видна только в журнале — панель показывает лишь health; значение переменной — одна строка (список SSH-ключей — до двух: обязательный первый и необязательный второй; третий — открытый вопрос); host-дерево для свежего узла готовится заранее тем, у кого есть host-доступ; Finder-проверка SMB — за оператором.
- Образ, уже имеющийся на узле, допустим как значение `DEVBOX_IMAGE` для отката, но выпускным каналом не является; маршрут реестра панели для пространства имён проекта не настроен — поэтому шаблон задаёт образ через placeholder целиком, узел скачивает его сам.
- Пакет образа при первой публикации создаётся закрытым; открытым его переводит владелец организации вручную — API смены видимости нет.
- Запреты в конфиге Samba — перечисленные семейства, не разрешительный список: параметры вне перечня проходят, в том числе исполняющие команды (`root preexec`, `include`, `panic action`).
- Пределы самих проверок старта: пробел внутри слова имени параметра перед сопоставлением не удаляется (`fru it:nfs_aces` проходит проверку, Samba читает его как `fruit:nfs_aces`); identity сверяется с заявленными uid/gid, а не с эффективными (существующее в образе имя образ не пересоздаёт); флаги образа (`recycle`) проверками не читаются; YAML-алиас и комментарий в строке параметра дают ложный отказ; формы, которые загрузчик SFTPGo отвергает, а проверка пропускает, оставляют сервис на прежней базе.
- Прежние config-файлы в host-дереве после перевода никем не монтируются, но остаются на месте (для `dev` недоступны); удалить их может только тот, у кого есть host-доступ.

## 2026-12-07 — P3: файловый обмен local (impl-сессия 261204-01)

**Session:** impl `261204-01-p3-file-exchange` (дом проекта в workbench). P3 реализован, проверен на тестовом стенде Linux-узла и переведён в live 2026-12-07 по санкции оператора. Gate P3 по Finder/desktop-шагам — за оператором, не засчитан. [validation report](../validation/p3-file-exchange.md) и [runbook оператора](../runbooks/p3-file-exchange.md). Контракт файлового обмена — [D-003](decisions/D-003-failovyi-obmen.md); ADR в сессии не редактировались: уточнение «identity Samba применяется только при recreate» зафиксировано в runbook, примере конфигурации и отчёте, amendment — отдельное решение оператора.

**BREAKING:** операторский вход `deploy/compose.yml` — три новых обязательных ключа (`DEVBOX_SMB_BIND`, `DEVBOX_WEBDAV_BIND`, `DEVBOX_WEBDAV_PORT`) и запрет ручной правки generated-файла; миграция: дополнить `.env` (без ключей `config`/`up` отказывают) и пройти установку по runbook P3, compose менять только через генератор.

### Added

- Canonical compose model [deploy/compose.model.yml](../../deploy/compose.model.yml) и генератор [deploy/render.py](../../deploy/render.py): единственный hand-maintained источник → generated `deploy/compose.yml` (вариант `standalone`); `render.py --check` обнаруживает ручную правку; `with-vpn` до P3V не материализуется. Effective config сервиса `devbox` не изменился — per-service compose hash совпал с P2 и на live-переходе, контейнер `devbox` не пересоздан.
- Sibling-сервисы `samba` (`crazymax/samba:4.23.8`) и `sftpgo` (`drakkan/sftpgo:v2.7.6`) рядом с `devbox`: export — только `home/` и `workspaces/` (`/export/home`, `/export/workspaces`), `system/` и `services/` не экспортируются; service state — только host-bind под `DEVBOX_HOST_PATH/services/`, named volumes нет. SMB публикуется на `DEVBOX_SMB_BIND:445`, WebDAV — на `DEVBOX_WEBDAV_BIND:DEVBOX_WEBDAV_PORT` → контейнерный 10080; WebAdmin/REST — internal 8080 без публикации; SFTPD SFTPGo выключен, OpenSSH SFTP остаётся fallback под `dev`.
- Примеры конфигов оператора: [samba.example.yml](../../deploy/samba.example.yml) и [sftpgo-bootstrap.example.json](../../deploy/sftpgo-bootstrap.example.json).
- Двухступенчатый host-side preflight [p3-uid-preflight.sh](../../scripts/p3-uid-preflight.sh) (`pre-up`/`post-start`): marker ↔ source/effective identity, точный mount whitelist (rendered compose и фактические mounts), границы bootstrap; подтверждённый mismatch останавливает только соответствующий writer, `NOT PROVEN` ≠ `PASS`.
- Тесты: [tests/test_p3.py](../../tests/test_p3.py) — 102 теста / 308 rejected mutation control, 155 сценариев preflight с test-double docker, 54 поведенческих мутанта (Linux-прогон rc=0, NOT PROVEN=0).
- Операторские документы: [runbook P3](../runbooks/p3-file-exchange.md) и [validation report P3](../validation/p3-file-exchange.md).

### Changed

- [host-prep](../../scripts/host-prep.sh): P3-часть — при существующем marker создаёт шесть derived-каталогов file-сервисов с owners/modes и проверяет writability/isolation под произвольным численным UID:GID; отсутствующий конфиг оператора — `NOT READY`; первая установка стала двухфазной.
- [.env.example](../../.env.example): три новых обязательных ключа P3; [compose](../../deploy/compose.yml) — теперь generated-файл с тремя сервисами.
- [tests/test_p1.py](../../tests/test_p1.py) (25 тестов / 116 rejected mutation control) и [tests/test_p2.py](../../tests/test_p2.py) (37/84): compose-пины адаптированы к трём сервисам без ослабления инвариантов.
- [README](../../README.md), [vision](vision.md), [architecture](architecture.md), [implementation-plan](../project/implementation-plan.md): P3 описан как реализованное as-is с оговорками; нереализованная цель — P4–P6 и P3V.

### Known limits

- Credentials live-инсталляции сгенерированы вслепую: оператору установить собственные (runbook §6.4, §7.3) до использования Finder/WebDAV.
- За оператором, не засчитано: Finder/macOS GUI-проверка SMB (macOS-клиент аутентифицируется, перечисляет и монтирует шару; операции с файлами из процесса агента блокирует локальная защита macOS для сетевых томов), reconnect VS Code после recreate, второй авторизованный SSH-ключ (P1 battery на live — одним ключом). P2 probe внутри live devbox — 5 PASS / 0 FAIL / 3 NOT PROVEN (`code` CLI появится после первого Remote-SSH подключения).
- Все writers создают файлы от `DEVBOX_UID:DEVBOX_GID` (проверено на `1000:1000` и `2000:2000`), но режимы создания различаются: SMB `0664/0775`, WebDAV и OpenSSH SFTP `0644/0755`.
- Samba: uid/gid/group применяются только при recreate; конфигурация guest/null-password даёт WARN, а не отказ. SFTPGo: bootstrap merge-only (отзыв — REST + удаление из файла + restart + readback); читаемый, но структурно битый bootstrap отвергается только host-side pre-up. `wide links=no` + `follow symlinks=yes` — удерживаемый инвариант preflight.
- Сетевой export включает secrets-bearing home — принятый single-operator риск; SMB encryption не настроен; persistence ≠ backup.
- Не выполнялись: governetics Path A (Configure/Deploy/Reapply) в real-env; полный повтор refusal-сценариев host-prep на финальной ревизии; негативы preflight на втором тестовом стенде. Постоянный WebDAV через g9s-edge — P5; removal/redeploy и backup — P6.

## 2026-12-04 — P3V: transparent policy routing и VPN sidecar'ы (design-сессия 261203-01)

**Session:** design `261203-01-vpn-sidecar` (дом проекта в workbench). Направление и ADR ратифицированы оператором 2026-12-04; реализация не начата — фаза P3V. Принятая модель: весь исходящий трафик `devbox` в варианте `with-vpn` проходит через отдельный `router` (mihomo TUN) с default DIRECT; объявленные назначения идут в per-network sidecar'ы (нейтральные профили corp1/corp2/egress); входящие SSH/SMB не заворачиваются в VPN.

### Added

- [D-004](decisions/D-004-transparent-policy-routing-vpn-sidecar.md): transparent policy routing — `router` + internal `vpn-transit` + one-shot `route-init`, per-network sidecar'ы с default-REJECT/kill-switch, fake-ip DNS policy, conntrack SSH return path, два deployment-варианта (`standalone`/`with-vpn`) из одного canonical source, host-only `vpn-otp`, обязательная приёмка.
- [implementation-plan](../project/implementation-plan.md): новая фаза P3V (после P3) и строки приёмки M14–M20.
- [B-001](../project/B-001-vpn-sidecar-socks5.md): Resolution со ссылкой на D-004.

### Changed

- [decisions-log](decisions/decisions-log.md): строка D-004; amendments D-001 A-3, D-002 A-1, D-003 A-1.
- [D-001](decisions/D-001-runtime-devbox.md): Amendment A-3 — siblings, DNS/default/SSH-return и startup barrier без TUN/NET_ADMIN/mihomo в `devbox`.
- [D-002](decisions/D-002-sostoyanie-i-postavka.md): Amendment A-1 — canonical compose variants, VPN state, one-shot `restart:no` только для `route-init`.
- [D-003](decisions/D-003-failovyi-obmen.md): Amendment A-1 — network matrix `default`/`vpn-transit`/`proxy-*`/`egress-*`.
- [B-001](../project/B-001-vpn-sidecar-socks5.md): реальные имена сетей заменены нейтральными идентификаторами corp1/corp2.
- [README](../../README.md), [vision](vision.md), [architecture](architecture.md): P3V как принятая цель без обещания реализации.

## 2026-12-03 — P2: desktop VS Code и самообновляющиеся агентские инструменты (impl-сессия 261117-02)

**Session:** impl `261117-02-p2-vscode-agents` (дом проекта в workbench). Gate P2 подтверждён оператором 2026-12-03; [validation report](../validation/p2-vscode-agents.md) и [runbook оператора](../runbooks/p2-vscode-agents.md). Контракт развёрнут решением оператора 2026-12-01 — **Amendment A-2** к [D-001](decisions/D-001-runtime-devbox.md) («всё агентское ПО обновляется само»); прежний Amendment A-1 (pinned manifest + convergence runner + `autoUpdate=off`) выведен из продукта и сохранён как историческая запись.

**BREAKING:** поверхность agent-инструментов — pinned-слой снят; миграция: пересборка образа + recreate переводит контейнер на новый контракт, после чего extensions/CLI обновляются сами и точные версии контрактом не являются.

### Added

- Desktop Remote-SSH контур: client-managed VS Code Server в persistent home (`~/.vscode-server`, переживает restart/recreate); extensions `anthropic.claude-code`/`sst-dev.opencode` ставит сам Remote-SSH при подключении (`remote.SSH.defaultExtensions`) и обновляет Marketplace; версии не закреплены.
- One-time install standalone CLI в persistent home: OpenCode v2.4.3 (`~/.opencode/bin`) с явной PATH-проводкой (`~/.bashrc`/`~/.profile`) и `update: "auto"`; standalone Claude Code — осознанный отказ (установщик недоступен с адреса узла по региональному признаку; candidate — backlog `B-001`).
- Entrypoint'ы образа: read-only [probe](../../scripts/p2-remote-probe.sh) `devbox-remote-probe` (identity, отсутствие блокировщиков обновлений, presence CLI, `code` CLI; без LLM) и bounded-write [git smoke](../../scripts/p2-git-smoke.sh) `devbox-git-smoke` (один fresh workspace, local-only git init/commit, no deletes).
- Операторские документы: [runbook P2](../runbooks/p2-vscode-agents.md) и [validation report P2](../validation/p2-vscode-agents.md); backlog-пункт [B-001](../project/B-001-vpn-sidecar-socks5.md) (sidecar VPN + SOCKS5).

### Changed

- [D-001](decisions/D-001-runtime-devbox.md): Amendment A-2 заменяет пункты (в)/(г) — extensions client-managed и самообновляемые, standalone CLI в home; A-1 помечен superseded (историческая запись); строка индекса решений обновлена.
- Образ `g9s-devbox:p2-local` (`sha256:e4c8a848…7323`, 311 МБ): слой P1 без изменений + два entrypoint'а; agent CLI, extension-манифест, runner и блокировщики обновлений в образе отсутствуют.
- Критерий портов V14 уточнён оператором 2026-12-03: по контейнеру devbox (порты других контейнеров узла вне предмета проекта; скан узла сохранён как point-in-time наблюдение).
- README/vision/as-is/план приведены к контракту A-2; P2 → DONE (gate 2026-12-03).

### Removed

- Pinned-слой прежнего контракта A-1: `config/vscode-extensions.list`, `scripts/p2-converge-vscode.sh`, `image/claude-code-managed-settings.json`, `image/opencode.json`, env-гейт `OPENCODE_DISABLE_AUTOUPDATE` (включая `SetEnv` в sshd_config) — продукт не блокирует обновления agent-инструментов.

### Fixed

- Переносимость negative-control теста (`test_git_absent_is_fail`): явный sandbox PATH вместо опоры на состав `/bin` (usrmerge `/bin` → `/usr/bin` на Ubuntu) — suite зелёный на macOS и Linux-узле.
- Исторически (ранняя итерация P2): env-гейт из Dockerfile `ENV` не доходил до SSH-сессий — исправлялся документированным `SetEnv` в sshd_config; затем снят вместе с прежним контрактом (см. Removed).

### Limits

- Версии extensions/CLI — движущаяся цель; product-level rollback для них отсутствует (откат образа не трогает persistent home).
- Событие обновления VS Code Server не наблюдалось (V13 `не доказано`); обновления требуют egress, доступность вендорских endpoint'ов зависит от региона исходящего адреса узла.
- Доступ извне LAN — с 2026-12-03 прямой внешний SSH-порт (проброс на маршрутизаторе выполнил оператор; значения — вне репозитория); jump остаётся запасным вариантом и для аккаунта узла.

## 2026-11-17 — P1: local core и SSH/SFTP (impl-сессия 261117-01)

**Session:** impl `261117-01-p1-local-core` (дом проекта в workbench). Приёмка runtime V01–V18 — «доказано» на Linux-узле; [validation report](../validation/p1-local-core.md) и [runbook оператора](../runbooks/p1-local-core.md).

### Added

- Образ `g9s-devbox:p1-local` ([Dockerfile](../../image/Dockerfile)): pinned `debian:13-slim` по digest, точные package pins (openssh, tini, git, curl, ca-certificates, iproute2, libstdc++6), `tini -g` PID 1; без агентов/VS Code/file-сервисов.
- Runtime-контракт P1: root-bootstrap [entrypoint](../../image/entrypoint.sh) (валидация env до мутаций, state-machine known/empty/unknown, fail-before-sshd, symlink-гварды, fail-closed find), [sshd_config](../../image/sshd_config) (publickey-only `dev`, root/password/kbd-interactive denied, `internal-sftp`), [healthcheck](../../image/healthcheck.sh) (`sshd -t` + listener + state roots + читаемость центрального списка как `dev`).
- Persistent layout и identity: один bind `DEVBOX_HOST_PATH` с `home/workspaces/system/services` и owners/modes; root-owned marker `system/identity` (schema 1, численные UID/GID); seed-only host key `system/ssh/ssh_host_ed25519_key`.
- Центральный authorized_keys как **ephemeral runtime-список** `/etc/ssh/devbox/authorized_keys` (root:root 0755/0644): env — authority, атомарная перематериализация на каждом старте; central-only (без AuthorizedKeysCommand и home-канала) сохранён.
- [compose](../../deploy/compose.yml): один сервис `devbox`, `${KEY:?…}` на всех входах, `DEVBOX_RUNTIME_*`-мэппинг, единственный опубликованный endpoint SSH, `restart: unless-stopped`, limits CPU 6.0 / memory 6656m / pids 1024, логи 10m × 3, stop grace 30s.
- Скрипты: идемпотентный [host-prep](../../scripts/host-prep.sh) и клиентская проба [p1-client-probe](../../scripts/p1-client-probe.sh) (включая `--expect-denied`); static suite [tests/test_p1.py](../../tests/test_p1.py) — 24 теста / 81 rejected mutation control.
- Операторские документы: [runbook P1](../runbooks/p1-local-core.md) и [validation report P1](../validation/p1-local-core.md); честный статус и quickstart в [README](../../README.md).

### Changed

- [implementation-plan](../project/implementation-plan.md): P1 → DONE (2026-11-17); ротация ключей переформулирована как recreate с positive/negative readback (plain `restart` не перечитывает `.env`).
- [vision](vision.md): центральный authorized_keys убран из persistent-состава `system/` — описан как ephemeral runtime-список с env-authority; host keys/marker в `system/` сохранены.
- [architecture](architecture.md): as-is переписан с «реализация отсутствует» на фактический P1-контур (компоненты, сеть, потоки, validation status).

### Fixed

- **Auth-path RCA:** центральный список на прежнем runtime-пути `/var/lib/devbox/system/authorized_keys` (root 0600 под `system/` 0700) делал sshd молчаливо отвергающим каждый pubkey-login — OpenSSH читает AuthorizedKeysFile под identity целевого пользователя (`temporarily_use_uid`), недоступной в `system/`. Решение оператора (вариант A): перенос в `/etc/ssh/devbox/authorized_keys` без смены central-only/env-authority контракта; подтверждён реальными login-пробами обоих ключей и password-fixture negative control.
- `/run/sshd`: guarded idempotent create (plain `restart` того же контейнера больше не падает на уже существующем каталоге) с сохранением fail-closed проверок.

## 2026-11-17 — архитектура MVP g9s-devbox

### Added

- [D-001](decisions/D-001-runtime-devbox.md): Debian 13 slim, `tini + sshd`, client-owned VS Code Server, pinned extensions/CLI и native on-demand Claude Code/OpenCode.
- [D-002](decisions/D-002-sostoyanie-i-postavka.md): единый persistent host-root, UID/GID/state-schema identity, central-only authorized_keys, один local/Path A compose и public GitHub/GHCR delivery.
- [D-003](decisions/D-003-failovyi-obmen.md): sibling SFTPGo/Samba, OpenSSH SFTP fallback, постоянный WebDAV через HTTPS g9s-edge, Samba 445 и selective home/workspaces export.
- Целевая [vision](vision.md) и честный [as-is](architecture.md): реализация ещё отсутствует.
- Вертикальный [implementation-plan](../project/implementation-plan.md) с владельцами real-env действий, operator inputs и матрицей M1–M13.
- Защитные контракты: edge-only SFTPGo allowlist, Samba `wide links=no` при сохранении внутренних symlinks, host-side Samba UID/GID preflight, export negative probes и tree+history secret scan перед public release.

### Changed

- Исходный SFTP-only контур расширен решением оператора до первоклассного файлового обмена через OpenSSH SFTP, WebDAV и SMB.
- Сетевой export включает secrets-bearing home по явному решению оператора, но исключает `system/` и `services/`.

### Removed

- Named volumes как допустимый носитель состояния, которое обязано переживать Path A removal.
- Preinstalled VS Code Server, недокументированный pre-connect extension preload и второй независимый SSH authorized_keys trust-channel как варианты реализации.
