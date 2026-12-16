# D-002. Persistent state, SSH identity и поставка local/Path A (2026-11-16)

## Контекст

Workspace, пользовательский home, VS Code/agent state, SSH identity и file-service state должны переживать restart, recreate и removal/redeploy с тем же host-path. Path A удаляет named volumes через `down -v --remove-orphans`, поэтому они непригодны для переживаемого состояния devbox.

Один и тот же compose-шаблон обязан работать с local `.env` и через governetics `x-g9s-config` без второй редакции. Панель пропускает пустые обязательные значения через completeness; подстановка обязана завершаться `${KEY:?…}`. Writable user parents не должны позволять заменить SSH host keys или service/system state. Настройка UID/GID не должна превращать redeploy в рекурсивный обход дерева. Собственному образу нужен воспроизводимый registry-канал.

## Решение

**(а) Единый host root.** Обязательный `DEVBOX_HOST_PATH` монтируется в `devbox` как `/var/lib/devbox`. Раскладка: `home/`, `workspaces/`, `system/`, `services/`.

Идемпотентный host-prep — версионированный скрипт/runbook продукта, вызываемый до `compose up` оператором либо агентом с явно выданным host/root доступом; это не скрытый compose service. Он создаёт root и производные каталоги с явными владельцами и правами. Все bind-mounts используют длинный синтаксис и `create_host_path:false`; отсутствующие источники не создаются молча. `devbox` получает один root mount; sibling file services получают только выбранные производные binds по D-003. Named volumes для persistent state не объявляются.

**(б) Назначение областей.** `home/` — фактический `$HOME` пользователя `dev`, включая весь `.vscode-server`, `.claude`, `.claude.json`, `.config/opencode`, `.local/share/opencode` и прочее пользовательское состояние. `workspaces/` содержит рабочие проекты.

`system/` — root-only SSH host keys, identity/state-schema marker и runtime SSH trust metadata. `services/` — host-bind состояние SFTPGo/Samba; пользовательские сетевые export'ы туда не входят.

Root mount, `system/` и parent `services/` не принадлежат `dev`. Для `dev` запрещены read, write и traverse `system/`; restrictive permissions проверяются host-prep и negative probes. Сервисные контейнеры получают собственные child binds независимо от пользовательского traversal через общий root.

**(в) UID/GID и marker.** `DEVBOX_UID:DEVBOX_GID` настраиваются при первичной пустой инициализации и фиксируются root-owned marker'ом. Marker также несёт версию state schema; first boot отличается от recreate, restore и неизвестного непустого дерева.

На пустом first boot разрешены только non-recursive операции над подготовленными roots. Redeploy с теми же значениями проверяет marker, владельцев и writability, но не обходит дерево рекурсивно. Смена UID/GID, неизвестная schema, непустой state без marker или потерянные host keys вызывают fail-before-sshd. Adoption/UID migration — отдельная явная операция с отчётом; молчаливый recursive `chown` запрещён.

**(г) SSH identity и единый trust-channel.** Host keys живут в `system/` и создаются только на первичной инициализации. При существующем marker их отсутствие является потерей identity и останавливает запуск, а не вызывает генерацию новых ключей.

Публичные ключи доступа поступают через обязательный `DEVBOX_AUTHORIZED_KEYS` из local `.env`/Path A `envs`. Entrypoint валидирует каждую строку, создаёт root-owned файл и атомарно заменяет центральный authorized_keys при каждом старте. Пустое или негодное значение останавливает запуск до открытия SSH.

`sshd` использует только этот центральный список. Пользовательский `~/.ssh/authorized_keys` и host-file под `DEVBOX_HOST_PATH` не являются вторыми trust-channel: иначе сохранённый в home ключ мог бы пережить отзыв в панели и остаться неучтённым.

Добавление/отзыв ключа выполняется изменением `DEVBOX_AUTHORIZED_KEYS` и описанным restart/recreate; hot reload не обещается. Multiline и Path A configure → recreate подлежат real-env проверке. Публичные ключи не являются приватными credentials, но comments не должны содержать секреты.

**(д) Единый local/Path A шаблон.** Один compose содержит `devbox`, `sftpgo` и `samba`; расходятся только значения ключей и внешняя доставка конфигурации. У каждого объявленного ключа есть consumer; обязательные подстановки используют `${KEY:?…}`.

Маппинг ключей на имена окружения образов выполняется через `environment:`, где требуется, без затенения panel `env_file`. Операторские binds сохраняются; ручное дублирование panel-owned delivery channels не вводится. Пустые/отсутствующие обязательные значения и несуществующие host-path дают deploy-failed/ненулевой старт с причиной в логе.

**(е) Поставка образа.** Исходный репозиторий продукта — публичный `github.com/governetics/g9s-devbox`; образ публикуется в публичный GHCR. Каждый выпуск — immutable versioned image; Path A переписывает выбранную ссылку на digest. Обновление является явной сменой версии/дайджеста с последующим smoke, а не неявным `latest`.

До первого public push и каждого последующего release-акта обязателен secret scan рабочего дерева и git-истории. Найденный credential — инцидент с сигналом оператору, а не молчаливая чистка. `docker save/load` и on-node build не являются Path A-каналом без отдельного доказательства совместимости. Создание remote, публикация и deploy не выполняются design-сессией.

**(ж) Эксплуатация.** Каждый compose service получает healthcheck, `restart: unless-stopped`, JSON-file rotation и явные CPU/memory/PIDs limits. Health `devbox` проверяет конфигурацию/listener SSH и обязательные state roots, но не VS Code, authenticated login или LLM.

`unhealthy` сам по себе не запускает restart; `converged` не равен пользовательской работоспособности. Restart/recreate останавливает процессы и in-flight работу; stop grace не обещает дождаться завершения задач. Persistence не является backup: потеря host disk и application-inconsistent live copy не покрываются решением.

## Отвергнутые альтернативы

- **Named volumes** — несовместимы с требованием пережить штатное Path A removal.
- **Весь root прямо в `$HOME`** — смешивает пользовательский и SSH/service trust state и допускает замену через writable parent.
- **Обязательные nested mounts для каждого tool-state** — увеличивают host-prep и риск скрыть данные; полный home даёт более широкий persist без частного списка файлов.
- **Молчаливый recursive `chown`** — недетерминирован по времени и маскирует restore/UID ошибки.
- **Host-file или user-home authorized_keys как второй канал** — создаёт независимый, плохо отзываемый trust-channel.
- **Два шаблона для local и Path A** — создают двойную книгу топологии.
- **Registry-less save/load или on-node build** — не имеют доказанного digest/Path A контракта.
- **Mutable latest/auto-update image** — исключают воспроизводимость и проверенный upgrade.

## Последствия

Реализация получает одну state ownership matrix и явный host-prep контракт. Приёмка включает local fail-loud, real Path A deploy, restart/recreate и санкционированный removal/redeploy на тестовых данных.

Negative probes доказывают невозможность пользователя заменить `system/`, пройти через parent `services/`, получить лишние binds или использовать неучтённый user-home authorized_keys. Runtime-скан с клиентской позиции проверяет, что достижимы только согласованные поверхности; compose inspect без него не засчитывается.

План назначает владельца deploy/probe/removal и автора отчёта приёмки. Backup/restore проектируется отдельно для home, workspaces, SSH identity и service state. Смена state schema — явное release-событие; rollback после необратимой миграции не обещается.

SSH host-key persistence сохраняет known_hosts identity. Публичный GHCR снимает image pull-secret, но не другие секреты проекта. Ни один runtime/removal пункт не засчитывается по одному чтению шаблона или статусу `converged`.

## Открытое

- Конкретный перечень compose keys, bind/port names, log limits, CPU/memory/PIDs values и stop grace.
- Multiline/несколько SSH public keys и реальное Path A configure → recreate для `DEVBOX_AUTHORIZED_KEYS`.
- Центральный authorized_keys path, права и negative probe независимого user-home trust-channel.
- Host-prep: владельцы/modes root и производных каталогов, включая restrictive traversal `system/` и `services/`.
- Пустой first boot, restore непустого state, adoption, смена UID/GID и потеря host keys.
- Формат marker/state schema и процедуры будущих миграций/rollback.
- Local `compose config`, отсутствующие/пустые значения и host-path на целевой версии Compose.
- Первый immutable image, digest-pin и реальный governetics deploy после отдельных санкций.
- Санкционированный destructive removal/redeploy.
- Backup/restore и application-consistent копия SQLite/service state.
- Реальные ресурсы узла и рабочая нагрузка для численных limits.

## Pre-conditions

- Оператор выделяет `DEVBOX_HOST_PATH` вне named volumes; host-prep до первого `up` выполняет оператор либо агент с явно выданным host/root доступом.
- Поведение Path A соответствует подтверждённым контрактам подстановки, consumer, digest-pin и removal.
- D-001 определяет runtime-потребителей home/UID/SSH trust; D-003 — selective binds и service-state consumers.
- Публичные repository/GHCR и права публикации доступны к моменту отдельного release-акта.
- Разрушающие испытания и реальные LLM credentials имеют самостоятельные санкции.

## Cross-refs

- [D-001](D-001-runtime-devbox.md) — runtime и client/agent state.
- [D-003](D-003-failovyi-obmen.md) — selective export и host-bind состояние файловых сервисов.
- [g9s-mediapump D-002](https://github.com/ancientGlider/g9s-mediapump/blob/8ed7822693d21e087d54e5e78e147448614b6a85/docs/architecture/decisions/D-002-integratsiya-governetics.md) — Path A, fail-loud binds, health и removal.
- [g9s-llm-gate D-002](https://github.com/governetics/g9s-llm-gate/blob/8b3be2833be07f4fa24300a43050eff9f6ddb890/docs/architecture/decisions/D-002-kontrakt-governetics.md) — единый local/Path A шаблон и environment mapping.
- [g9s-edge D-001](https://github.com/governetics/g9s-edge/blob/be12e113a618a0ac10e4ecf2212c54fe5e49d1d4/docs/architecture/decisions/D-001-goveredge-scope.md) — owned custom image и registry publication.
- [g9s-mediapump compose](https://github.com/ancientGlider/g9s-mediapump/blob/8ed7822693d21e087d54e5e78e147448614b6a85/deploy/compose.yml) — long binds, restart, health и log rotation.

## Amendment A-1 — canonical compose variants и VPN state (2026-12-04)

Амендмент фиксирует последствия [D-004](D-004-transparent-policy-routing-vpn-sidecar.md).

### (1) Один canonical source — два deployment-варианта

Пункт (д) уточняется: вместо одного всегда растущего compose-шаблона canonical model (сервисы, ключи, binds, health, limits) одна, а генерируются два deployment-варианта — `standalone` (без VPN-блоков, прежние Docker DNS/default route) и `with-vpn` (плюс `router`, `route-init`, `vpn-transit`, `vpn-<profile>`; `devbox` получает external DNS upstream=router). Это **не** две редакции local/Path A: каждая из них работает с local `.env` и через governetics Path A, второй шаблон не редактируется вручную, generator/readback доказывает совпадение базовых блоков. Переходы между вариантами — planned recreate `devbox` из-за `dns:`; добавление VPN profiles внутри `with-vpn` не требует recreate `devbox`. Compose `profiles` как enable/disable-механизм не используются.

### (2) Host root и VPN state

Раскладка (а) дополняется: `services/vpn/<id>/` — root-only bundle профиля (manifest copy, driver config, credentials), `services/vpn/route-init/` — nonsecret original-default record и netns identity. Host-prep создаёт их до `up` с явными владельцами/правами; bind-mounts длинным синтаксисом с `create_host_path: false`; named volumes по-прежнему запрещены. Bundle лежит вне удаляемого Path A project dir, не экспортируется через SMB/WebDAV (D-003) и переживает removal/redeploy с тем же host-path. Весь rootfs `devbox` bind не вводится: образ остаётся immutable, производные mihomo-конфиги регенерируются из манифестов.

### (3) Образы и restart

Пункт (е) распространяется на новые образы: router и per-driver sidecar images собираются вне узла, публикуются immutable versioned + digest. Пункт (ж) получает единственное исключение: one-shot `route-init` имеет `restart: no` и завершается успешно; его readiness доказывается route readback, а не long-running healthcheck. OTP supervisor и остальные long-running сервисы сохраняют `unless-stopped`.

### (4) Credentials

Пункт (г) о trust-channel SSH не меняется. VPN credentials и driver config поступают только read-only файлами из secrets-контура дома (ready-файлы, `INDEX.md`, агент не читает значения) через blind-copy/hash в bundle; не через env/argv/image/panel/agent context. Ротация = новый файл + доставка + recreate только соответствующего sidecar; hot reload не обещается.

### Cross-refs

- [D-004](D-004-transparent-policy-routing-vpn-sidecar.md) — приёмка variants, delivery, persistence и route-init matrix.
- [D-001, Amendment A-3](D-001-runtime-devbox.md) — DNS/default/startup barrier `devbox`.
- [D-003, Amendment A-1](D-003-failovyi-obmen.md) — network matrix.

## Amendment A-2 — поставка через панель: конфигурация как файлы проекта (2026-12-07)

Амендмент фиксирует решение оператора от 2026-12-07: работать с узлом через панель и не ходить на хост по SSH — в том числе чтобы задавать пароли Samba; конфигурация файловых сервисов доставляется панелью, как в референсном mediapump. Уточняет пункты (а), (д), (е) и Amendment A-1 (1). Пункт (г) о единственном SSH trust-channel, правило (е) о secret scan и Amendment A-1 (4) о VPN credentials не меняются: последний говорит о другом классе credentials.

### (1) Один canonical model — два варианта по оси доставки

Пункт (д) и A-1 (1) уточняются: генератор материализует из одной модели пару `standalone` → `deploy/compose.yml` (локальная установка и тестовые стенды: `.env` оператора, конфиги из host-дерева) и `panel` → `deploy/compose.panel.yml` (шаблон Path A для поля `compose_template` проекта). Расходятся они доставкой конфигурации: config-binds из `DEVBOX_HOST_PATH/services/<svc>/config` объявлены лишь в `standalone`, ссылка на образ `devbox` — в (3), список SSH-ключей — в (2). В обоих вариантах файловые сервисы читают конфигурацию по одному внутриконтейнерному пути `/etc/g9s/files/<key>`; общие блоки входят в оба варианта по построению (строки без директивы варианта общие), а `render.py --check` сверяет каждый материализованный файл с моделью байт в байт. Отвергнутая альтернатива тела «два шаблона для local и Path A» читается узко: отвергалась двойная книга ручных редакций, а не второй генерируемый файл.

Ось доставки ортогональна оси VPN из A-1 (1): вариант `with-vpn` до P3V не материализуется, поэтому реализованная сегодня пара разведена по доставке, а `panel` — это Path A без VPN-блоков. Утверждение A-1 (1), что каждый вариант работает и с local `.env`, и через Path A, для этой пары заменяется: Path A доставляется только через `panel`.

### (2) Что доставляет панель

В Path A операторские конфиги — невидимые файлы проекта (`x-g9s-config.files`): `samba.yml` (потребитель `samba`, `mode: "0600"`) и `bootstrap.json` (потребитель `sftpgo`, `mode: "0644"`). Панель кладёт файл в закрытый (только для root) каталог `files/` проекта на узле и монтирует его read-only в `/etc/g9s/files` только потребителю; содержимое буквальное, значение невидимого ключа хранится зашифрованно и API не возвращается — это свойство API, а не защита файла от того, кто уже внутри контейнера или на узле. Пароли агент генерирует вслепую (не читает), размещает в secrets-контуре проекта вне VCS и загружает в панель через её API. В host-дереве в Path A остаются только state (`system/`, `services/*/state`) и export (`home/`, `workspaces/`); `DEVBOX_UID`/`DEVBOX_GID` получают потребителя `samba` для сверки identity внутри контейнера ([D-003, Amendment A-2](D-003-failovyi-obmen.md)). Список SSH-ключей продолжается необязательным ключом `DEVBOX_AUTHORIZED_KEYS_2`: значение переменной панели — одна строка, поэтому шаблон `panel` соединяет первый (обязательный) и второй ключ переводом строки; entrypoint и канал доверия (г) не меняются, список — до двух ключей. Ротация = новое значение файла плюс restart/recreate через панель: запись уходит живому контейнеру, но сервис применяет её только при следующем старте, а повторное применение без force неизменённый контейнер не пересоздаёт. Механика панели согласуется с A-1: сервисы за `profiles:` она не запускает (devbox их не использует), one-shot `restart: no` с успешным выходом считает завершённым по замыслу, `depends_on` передаётся.

### (3) Образ в Path A — уточнение (е)

В `panel` образ задан whole-value placeholder'ом `${DEVBOX_IMAGE:?…}`, а ключ `DEVBOX_IMAGE` объявлен обязательным — completeness панели не даёт развернуть проект без его значения. Для маршрутизации образов панели placeholder opaque, поэтому digest-пин вносит само значение ключа, а не переписывание ссылки на deploy, как пишет (е). Это переходная форма: литеральный образ без маршрута реестра панель публикует с терминальным отказом, а маршрут для namespace проекта пока не настроен; с его появлением шаблон возвращается к литеральной ссылке и переписыванию на digest. Первый образ публикуется в GHCR сразу — тем же release-актом оператора с secret scan, какого требует (е); держатели скана — шаг в workflow публикации перед push и скан дерева агентом до коммита. Пакет при первой публикации создаётся закрытым, а узел скачивает образ по значению ключа сам, поэтому до первого Deploy владелец организации переводит пакет в открытый вид вручную — API смены видимости нет. Образ, уже имеющийся на узле, допустим как откат: значением ключа становится локальная ссылка; выпускным каналом и доказательством digest-контракта это не является.

### (4) Host-prep в Path A — уточнение (а)

host-prep остаётся host-side шагом до первого запуска: панель не создаёт каталоги-источники bind-mount'ов и не выставляет их владельцев. На текущем узле дерево уже подготовлено (live-переход P3 выполнен 2026-12-07), поэтому перевод рабочего проекта на `panel` не требует ни host-prep, ни захода на хост. Для свежей установки в Path A подготовка дерева без host-доступа не решена — см. «Открытое». Запрет named volumes сохраняется: снятие проекта с узла панель выполняет как `down -v`.

### Отвергнутые альтернативы

- **Оставить host-дерево с конфигами и ходить по SSH для host-prep, preflight и паролей** — сохраняет действующий двухступенчатый preflight, но держит ручной канал конфигурации вне панели и требует host/root-доступа у агента; отвергнуто решением оператора 2026-12-07.
- **Init-сервис в compose для подготовки host-дерева** — закрыл бы свежую установку без host-доступа, но это привилегированный compose-сервис с записью в host root, что противоречит (а) («не скрытый compose service»); отложено в «Открытое», по существу не отвергнуто.

### Последствия

- Рабочая инсталляция переводится на `panel` одной операцией; `standalone` остаётся контуром локальной установки и тестовых стендов.
- `scripts/p3-uid-preflight.sh` — инструмент `standalone`; инварианты Path A перераспределены, их пределы названы в [D-003, Amendment A-2](D-003-failovyi-obmen.md).
- Пароли файловых сервисов в Path A больше не доставляются через host-дерево; прежние config-файлы текущего узла после перехода никем не монтируются и остаются на месте, недоступные для `dev` (каталог `services/` — root, `0700`).
- Runbook P3 описывает вариант `standalone` и указывает на Path A; as-is обзор и отдельный [runbook Path A](../../runbooks/path-a-panel.md) обновлены вместе с этим амендментом.

### Открытое

- Подготовка host-дерева для свежей установки в Path A; кандидат — one-shot init-сервис, требует решения по (а).
- Вариант-матрица при появлении VPN-оси (P3V): число и имена вариантов; [D-004](D-004-transparent-policy-routing-vpn-sidecar.md) (ж) исходит из одного шаблона с приоритетом панельного файла над локальной копией, а не из разведения по доставке.
- Маршрут реестра для namespace проекта и возврат к литеральной ссылке с переписыванием на digest.
- Приёмка Path A в real-env: Configure и Deploy выполнены 2026-12-08 — рабочая установка переведена через панель (`converged`, клиентские пробы SMB и WebDAV с доставленными файлами прошли); Reapply, Recreate и ротация файла через Restart в real-env не выполнялись.
- Судьба прежних config-файлов в host-дереве текущего узла: после перевода их никто не монтирует, но удалить их может только тот, у кого есть host-доступ.
- Третий и последующие SSH-ключи в Path A: список ограничен двумя ключами — расширение ключей или изменение entrypoint (соответствующий пункт «Открытого» тела сохраняется).

### Cross-refs

- [D-003, Amendment A-2](D-003-failovyi-obmen.md) — кто держит инварианты preflight в Path A.
- [D-004](D-004-transparent-policy-routing-vpn-sidecar.md) — ось VPN-вариантов и поставка manifest через панель.
- Референс доставки `samba.yml` файлом проекта — compose-шаблон проекта `g9s-mediapump` в панели (репозиторий закрыт, публичной ссылки нет).
- [validation report P3](../../validation/p3-file-exchange.md) — live-переход и пределы Path A.

## Amendment A-3 — VPN в Path A: постоянный `route-init` и credentials файлами панели (2026-12-16)

Амендмент фиксирует решения оператора от 2026-12-16 ([D-004, Amendment A-5…A-9](D-004-transparent-policy-routing-vpn-sidecar.md))
и уточняет Amendment A-1 (1)–(4) и Amendment A-2 (2), (4).

### (1) Пункт A-1 (3) — исключение для `route-init` снимается

«Пункт (ж) получает единственное исключение: one-shot `route-init` имеет `restart: no` и
завершается успешно» заменяется: исключения нет — `route-init` имеет `restart:
unless-stopped` и healthcheck (готовность маршрутов текущего netns), как остальные
long-running сервисы. Пункт (ж) снова без исключений; health по-прежнему не
отождествляется с работоспособностью приложения.

### (2) Пункт A-1 (4) — канал credentials по варианту доставки

«VPN credentials и driver config поступают только read-only файлами из secrets-контура
дома … через blind-copy/hash в bundle; не через env/argv/image/panel/agent context»
уточняется. Источник — хранилище credentials оператора; канал зависит от варианта
доставки: `standalone` — host-bundle слепым переносом со сверкой хеша; Path A —
невидимые файлы проекта (`x-g9s-config.files`, `visibility: invisible`), каждый только
своему sidecar'у, read-only. Значения credentials в контекст агента не попадают ни на
каком шаге: слепой перенос читает байты и сверяет хеш, не интерпретируя содержимое. Как
значения попадают в панель **при первой поставке** — решено оператором 2026-12-16: агент
загружает их вслепую через API панели, как Amendment A-2 (2) делает для паролей файловых
сервисов (загрузчик читает байты из хранилища оператора и передаёт их в панель, не
интерпретируя и не печатая; значения в контекст агента не попадают;
[D-004, Amendment A-6](D-004-transparent-policy-routing-vpn-sidecar.md) (2)); для реальной
установки — после отдельной санкции на включение. Повторная загрузка после «Снять с
узла» расходится с первичной — её выполняет оператор
([D-004, Amendment A-8](D-004-transparent-policy-routing-vpn-sidecar.md) (4)).
Запрет env/argv/image/agent context сохраняется в обоих
вариантах; «panel» выходит из запрета только для Path A. Утверждение вводного абзаца
Amendment A-2, что Amendment A-1 (4) «говорит о другом классе credentials» и не меняется,
заменяется настоящим пунктом: класс тот же, канал — как у конфигов файловых сервисов.
Ротация (A-1 (4)): «новый файл + доставка + recreate только соответствующего sidecar» —
в Path A «доставка» означает новое значение файла панели и перезапуск sidecar'а
средствами панели ([D-004, Amendment A-6](D-004-transparent-policy-routing-vpn-sidecar.md) (10)).

### (3) Пункт A-1 (2) — раскладка `services/vpn/<id>/`

«root-only bundle профиля (manifest copy, driver config, credentials)» уточняется:
манифесты лежат отдельно от credentials — одним каталогом
`services/vpn/manifests/<id>.yaml`, который монтируется роутеру и каждому sidecar'у
([D-004, Amendment A-6](D-004-transparent-policy-routing-vpn-sidecar.md) (4)); под
`services/vpn/<id>/` — только `driver/`. В Path A bundle нет вовсе (2); «переживает
removal/redeploy с тем же host-path» относится к `standalone`.

### (4) Пункт A-2 (4) — host-prep в Path A при VPN

host-prep остаётся host-side шагом до первого запуска. Для варианта с VPN: манифесты,
конфиг драйвера и credentials в host-дереве не живут (2), поэтому `--with-vpn` в Path A
не требуется. Каталог состояния `route-init` — если реализация хранит состояние в
host-дереве — должен существовать к моменту старта сервиса **без `host-prep`**; способ
называет реализация и доказывает пробой на стенде. Утверждение (2) Amendment A-2 («В
host-дереве в Path A остаются только state … и export …») дополняется: состояние
`route-init` относится к state.

### (5) Пункт A-2 (2) — судьба настроек строки

Дополняется: «Снять с узла» удаляет настройки строки — переменные и файлы проекта,
включая VPN credentials; повторное развёртывание требует повторной загрузки оператором
([D-004, Amendment A-8](D-004-transparent-policy-routing-vpn-sidecar.md) (4)).

### (6) Пункт A-1 (1) — два варианта по оси VPN читаются вместе с A-2 (1)

То, что «canonical model (сервисы, ключи, binds, health, limits) одна, а генерируются
два deployment-варианта», — это ось VPN; Amendment A-2 (1) ввёл перпендикулярную ось доставки
(`standalone` → `deploy/compose.yml`, `panel` → `deploy/compose.panel.yml`). Оба пункта
читаются вместе: модель одна, осей две, материализуются четыре compose-файла —
`standalone`, `panel`, `with-vpn`, `with-vpn-panel` — по
[D-004, Amendment A-9](D-004-transparent-policy-routing-vpn-sidecar.md). Утверждение
A-1 (1) «каждая из них работает с local `.env` и через governetics Path A» и его замена в
A-2 (1) («Path A доставляется только через `panel`») читаются так: каждый вариант
доставляется файлом своей оси доставки — с local `.env` (`standalone`, `with-vpn`) либо
через панель (`panel`, `with-vpn-panel`). Утверждение A-1 (1) «второй шаблон не
редактируется вручную» читается как «ни один из генерируемых файлов не редактируется
вручную».

### Cross-refs

- [D-004, Amendment A-5…A-9](D-004-transparent-policy-routing-vpn-sidecar.md) — механизм
  восстановления, доставка, управление, persistence, вариант-матрица.
- [D-003, Amendment A-3](D-003-failovyi-obmen.md) — общий netns `devbox` и `route-init`
  без общего PID namespace.
