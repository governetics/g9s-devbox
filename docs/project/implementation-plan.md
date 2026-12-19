# Implementation Plan — g9s-devbox MVP

Текущее состояние реализации по фазам — дом фазовых статусов и прогресса. История изменений — [CHANGELOG](../architecture/CHANGELOG.md); as-is — [architecture](../architecture/architecture.md); целевая архитектура — [vision](../architecture/vision.md).

## Стадия проекта

`exploration` — установлена 2026-11-13. Архитектура ратифицирована; P1 local core реализован и проверен (2026-11-17), P2 реализован и принят (gate подтверждён оператором 2026-12-03), P3 реализован, проверен на тестовом стенде Linux-узла и переведён в live 2026-12-07 (Finder GUI-проверка SMB — за оператором, не засчитана), P4 и P6 не начаты; P3V — этап A-2 реализован 2026-12-16; стенд двух поставок закрыт по последним журналам; real-env исполнен 2026-12-17 решением оператора: рабочая установка переведена на вариант с VPN, оба настоящих профиля доказаны; не доказанное и решения за оператором — в разделе P3V ([validation report P3V](../validation/p3v-vpn.md)); из P5 сделана часть (2026-12-07/08) — workflow публикации образа и способ поставки через панель (`panel`): образ `v0.1.0` опубликован, рабочая установка переведена через панель ([validation report Path A](../validation/path-a-panel.md)). Стадия не является основанием ослаблять названные свойства или приёмку.

## Целевой Tech Stack

- Debian 13 slim, OpenSSH server, `tini`, git.
- Desktop VS Code + Remote-SSH; client-managed VS Code Server.
- Claude Code и OpenCode: standalone CLI в persistent home с автообновлением самого инструмента; remote VS Code extensions ставит desktop client при подключении и обновляет Marketplace — точные версии контрактом не являются (Amendment A-2 к D-001, 2026-12-01).
- SFTPGo WebDAV + `crazymax/samba` как sibling compose services.
- Docker Compose: canonical model → материализованные варианты `standalone` (local `.env`) и `panel` (governetics Path A; D-002, Amendment A-2); с P3V тем же генератором материализуются ещё два — `with-vpn` и `with-vpn-panel`; две оси — VPN × доставка (D-004, Amendment A-9; D-002, Amendment A-1).
- P3V (этап A-2 реализован 2026-12-16; стенд закрыт; real-env на рабочей установке исполнен 2026-12-17): mihomo TUN `router`; **постоянный** `route-init` (`keep`, `restart: unless-stopped`, healthcheck `status`), сам ждущий роутер и возвращающийся после подмены netns; per-network VPN sidecar'ы с точкой управления и PTY супервизора; клиент `g9s-vpn` в `devbox`; Path A — манифесты/driver config/credentials файлами панели, `standalone` — host-bundle; драйверы openvpn/cpyvpn, dummy только стенд; YAML + strict JSON Schema; четыре compose-варианта из одной модели.
- Публичный GitHub repository `github.com/governetics/g9s-devbox`; публичный GHCR image, immutable versions и digest-pin.

Конкретные версии, ресурсы и сетевые значения не выбираются этим документом вслепую; они утверждаются на соответствующих фазах.

## Инварианты реализации

1. Ратифицированные [D-001](../architecture/decisions/D-001-runtime-devbox.md), [D-002](../architecture/decisions/D-002-sostoyanie-i-postavka.md), [D-003](../architecture/decisions/D-003-failovyi-obmen.md), [D-004](../architecture/decisions/D-004-transparent-policy-routing-vpn-sidecar.md) не меняются молча. Расхождение — `NEEDS_USER_DECISION`.
2. Один vertical slice за фазу; docs-before-commit. Коммит — только после отдельной операторской санкции.
3. Текстовые пины шаблона называются текстовыми и не заменяют runtime/real-env проверки.
4. `converged`, `healthy` и наличие процесса не засчитываются как пользовательская работоспособность.
5. LLM credentials/запросы, public publish, deploy, security mutation и destructive removal требуют самостоятельных чекпойнтов.
6. Секреты не попадают в код, документы, логи или git-историю. Найденный credential — инцидент, не молчаливая чистка.
7. Каждое real-env действие имеет владельца; непройденное — `отказ` либо `не доказано`, никогда молчаливая зелень.

## Фазы

| Фаза | Vertical slice | Статус | Дата |
|---|---|---|---|
| P0 | Архитектура, ADR и приёмочная матрица | DONE | 2026-11-17 |
| P1 | Local core: host-prep, SSH/SFTP, persistent identity, fail-loud baseline | DONE | 2026-11-17 |
| P2 | Desktop VS Code, агентское ПО и git — контракт A-2: всё агентское ПО обновляется само | DONE | 2026-12-03 |
| P3 | Local SFTPGo/Samba, selective export и файловая persistence | LIVE 2026-12-07; gate открыт: Finder GUI — за оператором (не засчитан) | 2026-12-07 |
| P3V | Transparent policy routing и per-network VPN sidecar'ы (D-004) | IN PROGRESS — этап A-2 реализован 2026-12-16 (набор: 3533 PASS / 0 FAIL / 15 NOT PROVEN / 645 мутаций; на узле от root — 3554 / 0 / 15 / 642; P1–P3 без отказов); стенд двух поставок: реестр сценариев исполнен на обоих узлах (21 итоговых PASS на первом узле — поставка панелью; 9 на втором — локальная поставка; FAIL на первом узле не осталось — ложный FAIL S-M20-C2 пачки M10 был дефектом cleanup стенда, в M11 PASS 28/28; NOT PROVEN — шаги другой поставки; поимённо — отчёт §0.3); перезапуск демона и настоящая перезагрузка локальной поставки доказаны журналом и уликами; real-env на рабочей установке исполнен 2026-12-17 (решение оператора): оба настоящих профиля `up` одновременно, вход с кодом — до `up`, истечение сессии и повторный вход с новым кодом наблюдались 2026-12-18; не доказано в real-env — повторное подключение профиля cpyvpn после перезапуска, имена его DNS; gate M14–M20 открыт; срок сессии в `status` и после `connect` (B-011) реализован и доказан в real-env 2026-12-18 — полный набор 3698 PASS / 0 FAIL / 15 NOT PROVEN / 673 мутаций, ревью W17 APPROVE, рабочий проект переведён полным переводом на предвыпускные образы `v0.3.2-5`; выпускной тег `v0.3.2` и перевод на его digest'ы — за оператором ([validation report P3V](../validation/p3v-vpn.md)) | — |
| P4 | Agent lifecycle и реальные LLM после credentials checkpoint | TODO | — |
| P5 | Public image, governetics и постоянный WebDAV через edge | IN PROGRESS — сделано 2026-12-07/08: публикация образа (`v0.1.0`) и Path A для devbox (рабочая установка переведена через панель); 2026-12-15: WebDAV через g9s-edge на рабочей установке (клиентские пробы через публичное имя); образ `v0.2.0` опубликован (тег поставил оператор 2026-12-15) и работает на установке в составе образов `v0.3.x` — версии пакетов в контейнере равны пинам (WE-11 → PASS, 2026-12-19); открыты: lockout recovery и положительный контроль allowlist state machine, выделенный узел | — |
| P6 | Санкционированный removal/redeploy, backup/restore и финальная приёмка | TODO | — |

---

## P0 — архитектура и план

**Выход:** D-001…D-003, vision, as-is, README/CHANGELOG, настоящий план и impl-промпт в design-сессии.

**Gate:** независимые свободное/фокусированное ревью и property-pass; операторская ратификация. Код и compose не реализуются.

## P1 — local core и SSH/SFTP

**Prerequisites до Dockerfile:** оператор называет среду исполнения, `DEVBOX_HOST_PATH`, UID/GID и передаёт минимум два публичных SSH key для ротации через gitignored `.env` либо иной явно выданный secure channel. Конкретные base/tool pins и численные limits согласуются до завершения P1.

Unix ownership/mode/traversal gates засчитываются только на выбранном Linux-хосте с Docker Compose. macOS/Docker Desktop допускается для build и статических compose tests, но не доказывает host-prep ownership; если P1 идёт на macOS, эти строки остаются `не доказано` до Linux real-env. Host-prep выполняет оператор либо агент с явно выданным host/root доступом.

**Реализуется:** базовый образ и runtime `devbox`; host-prep; раскладка `home/workspaces/system/services`; UID/GID marker; central-only authorized_keys; seed-only host keys; fail-before-sshd. На P1 общий `deploy/compose.yml` содержит только `devbox`; P3 добавляет `sftpgo`/`samba` в тот же файл, без второй редакции local/Path A.

Базовый health P1 — `sshd` config/listener/banner и required state roots; не VS Code/LLM. Также задаются `restart: unless-stopped`, JSON-file rotation и явные CPU/memory/PID limits; значения согласуются, не остаются unlimited по умолчанию. Добавляются текстовые и runtime probes.

**Обязательные проверки:**

- `compose config` для валидного local `.env`; отсутствующие/пустые обязательные ключи отказывают громко.
- Несуществующий host-path не создаётся daemon'ом; пустой `${KEY:?…}` останавливает `up`.
- Host-prep идемпотентен; неверные modes/owners и неизвестный непустой state видимы.
- Первый запуск создаёт identity; recreate с тем же root сохраняет host-key fingerprint и marker.
- Несколько authorized keys; добавление и отзыв через **recreate** (`up -d --force-recreate` — plain `restart` не перечитывает `.env` и сохраняет прежний env), с положительным readback новым ключом и отрицательным — отозванным; user-home authorized_keys не создаёт второй канал.
- Реальный SSH/SFTP login от `dev`; root/password login отклонены; SFTP put/get/rename.
- SFTP read `system/` → denied; `docker.sock` и host-home secrets отсутствуют.
- Runtime client-side scan подтверждает только предусмотренные на фазе поверхности.

**Gate P1:** local CLI probes и отчёт агента; docs обновлены; оператор разрешает коммит отдельной командой.

## P2 — реальный desktop VS Code и агентские инструменты

**Реализовано (контракт Amendment A-2 к D-001, 2026-12-01 — «всё агентское ПО обновляется само»; gate подтверждён оператором 2026-12-03):** client-managed VS Code Server в persistent home без preload; extensions ставит desktop client при подключении (`remote.SSH.defaultExtensions`) и обновляет Marketplace — в продукте нет манифеста, runner'а и блокировщиков обновлений; standalone CLI — one-time установка официальным установщиком в persistent home (OpenCode установлен; standalone Claude Code — осознанный отказ: установщик недоступен с адреса узла по региональному признаку, backlog `B-001`); git smoke. Образ — ядро P1 + read-only probe + bounded-write git smoke.

**Операционная матрица:**

| Поверхность | Операция и улика |
|---|---|
| Desktop Remote-SSH | Реальное подключение; remote terminal `id`; workspace open; remote server/extensions |
| Extensions | Автоустановка при подключении (`remote.SSH.defaultExtensions`); readback `code --list-extensions --show-versions`; версии не закреплены и контрактом не являются |
| Git | Clone/public repo или local init, file write, commit; private push — отдельный credentials checkpoint |
| Claude Code | Extension выполняется remote (bundled CLI); standalone в образе отсутствует — one-time install в home заблокирован регионом узла (осознанный отказ, `B-001`); без реального LLM до P4 |
| OpenCode | One-time install в home (`~/.opencode/bin`), extension находит CLI через PATH; без реального LLM до P4 |
| Persistence | Restart/recreate: server, extensions, settings, user-home CLI и workspace сохранены; смена версии (автообновление) — recorded event, не расхождение |

**Особые пробы:** baseline kernel/glibc/libstdc++; автоустановка extensions при reconnect; события автообновления (local и remote); one-time install standalone CLI; read-only probe (`devbox-remote-probe`); client-managed server update; rollback image не считается rollback server. **Критерий портов — по контейнеру devbox** (решение оператора 2026-12-03): контейнер публикует ровно один порт; порты других контейнеров узла вне предмета проекта.

**Gate P2:** desktop-шаги исполняет агент там, где они исполнимы документированными средствами, GUI-only шаги — оператор (решение оператора 2026-12-01); каждая улика называет фактического исполнителя (агент / desktop client по команде агента / оператор); агент подтверждает remote CLI/state и записывает отчёт. Невыполненный шаг = `не доказано`. Gate подтверждён оператором 2026-12-03.

## P3 — файловый обмен local

**Реализуется:** sibling `sftpgo` и `samba`; только home/workspaces export; host-bind service state; arbitrary UID/GID; Samba fail-loud config; OpenSSH SFTP fallback; SFTPGo SFTP off; local WebDAV и SMB probes.

**Обязательные проверки:**

- Finder и другой реальный SMB client: mount/read/write/rename/delete; server-side numeric owner одинаков во всех протоколах.
- OpenSSH SFTP работает в dev permissions; SMB/WebDAV ограничены выбранным export.
- Mount audit + direct/traversal probes: `system/` и `services/` не экспортируются.
- Samba `wide links=no`, `follow symlinks=yes`; internal symlink работает.
- Source и effective Samba UID/GID + numeric service identity сверяются с root-owned marker host-side/deploy preflight; mismatch блокирует writer. `system/` в Samba не монтируется.
- SFTPGo arbitrary UID на пустом и восстановленном state; symlink target вне root отклоняется.
- Samba missing/broken config, отсутствующие export/state paths и пустые keys отказывают громко.
- Restart/recreate сохраняет SFTPGo DB/host keys и Samba passdb/state; named volumes нет.

**Security mutation — только на подготовленных тестовых данных и после operator checkpoint:**

1. Effective `wide links=no` readback → restart/reconnect → safe probes.
2. `yes` → restart/readback/reconnect → absolute/relative escape-positive.
3. Восстановить `no` → restart/readback/reconnect → safe probes повторно.
4. Сохранить улики обеих сторон и финальный effective `no`; иначе фаза не зелёная.

**Gate P3:** operator подтверждает Finder/desktop шаги и mutation checkpoint; агент оформляет ownership/export/persistence отчёт.

**Итог (2026-12-07, impl-сессия `261204-01`):**

- **Выполнено:** sibling `sftpgo` и `samba` из одного canonical compose model (`deploy/compose.model.yml` → `deploy/render.py` → generated `deploy/compose.yml`; effective config `devbox` не изменился); export только `home/` + `workspaces/`; host-bind service state; произвольный численный UID/GID (проверено на `1000:1000` и `2000:2000`); Samba fail-loud; OpenSSH SFTP fallback; SFTPD SFTPGo off; двухступенчатый host-side preflight (mismatch останавливает только соответствующий writer); security mutation `wide links` — по санкции оператора (symlink-выходы читаются при `yes`, отклонены после возврата `no`); restart и recreate — манифест `home`+`workspaces` без изменений; наборы P1/P2/P3 — 25/116, 37/84, 102/308 (Linux rc=0, NOT PROVEN=0); одиннадцать fix-round'ов (F1–F11); последние четыре независимых ревью (F8–F11) — APPROVE WITH CHANGES без критичных. Доказательства — на тестовом стенде Linux-узла и на рабочем проекте (live-переход: `up -d` не пересоздал `devbox`, P1 battery 9/9, сторонние контейнеры узла не изменились) — [validation report P3](../validation/p3-file-exchange.md).
- **За оператором, не засчитано:** Finder/macOS GUI-проверка SMB (mount/read/write/rename/delete; macOS-клиент аутентифицируется, перечисляет и монтирует шару — файловые операции из процесса агента блокирует локальная защита macOS); reconnect VS Code после recreate; второй авторизованный SSH-ключ (P1 battery на live выполнена одним); собственные credentials Samba/SFTPGo для live-инсталляции (сгенерированы вслепую — ротировать по runbook §6.4/§7.3 до Finder/WebDAV); `code` CLI (P2 probe на live: 5 PASS / 0 FAIL / 3 NOT PROVEN). Host-ключей SFTPGo в P3 нет (SFTPD выключен) — соответствующая часть строки persistence неприменима.
- **Не доказано полностью:** полный повтор всех refusal-сценариев host-prep на финальной ревизии отдельно не записан (V04); реальные негативы preflight, mount audit и export-границы — на одном тестовом стенде, на втором (UID/GID `2000:2000`) — только штатный прогон; финальный secret scan дерева, истории и улик перед коммитом выполнен.
- **Ожидает решения оператора:** amendment к D-003 (ж) — uid/gid/group Samba применяются только при recreate (зафиксировано в runbook, примере и отчёте; ADR не редактировался).

**За пределами фазы:** governetics Path A (Configure/Deploy/Reapply) в real-env; постоянный WebDAV через g9s-edge — P5; removal/redeploy и backup/restore — P6 (persistence ≠ backup); P3V. Named limits — [validation report P3](../validation/p3-file-exchange.md) и [runbook P3](../runbooks/p3-file-exchange.md) §14. Поставка того же контура через панель без захода на хост описана отдельным [runbook Path A](../runbooks/path-a-panel.md) (Amendment A-2 к D-002/D-003, 2026-12-07).

## P3V — transparent policy routing и VPN sidecar'ы

**Решение:** [D-004](../architecture/decisions/D-004-transparent-policy-routing-vpn-sidecar.md) (ратифицировано оператором 2026-12-04; Amendment'ы A-1…A-18). **Реализуется:** canonical compose model + четыре варианта `standalone`/`panel`/`with-vpn`/`with-vpn-panel`; `router` (mihomo TUN и точка управления), постоянный `route-init` (`keep`, healthcheck), internal `vpn-transit`, `vpn-<profile>`; YAML-манифесты + strict JSON Schema + validator; для `standalone` — host-prep `services/vpn/` и слепой bundle, для Path A — файлы проекта панели и `panel-push.py`; клиент `g9s-vpn` в `devbox`, управление и ввод OTP через роутер; тесты, стенд двух поставок и отчёты.

**Статус (2026-12-17):** этап A-2 **реализован**; стенд двух поставок на настоящих узлах **закрыт** по последним журналам (FAIL нет); **real-env исполнен** на рабочей установке — решением оператора установка переведена на вариант с VPN, оба настоящих профиля (OpenVPN `tap` и cpyvpn с кодом) доказаны пробами ([validation report P3V](../validation/p3v-vpn.md) §0.6). Блоки «Сделано» и «Не доказано / за оператором» — в конце раздела. Доказательства — [validation report P3V](../validation/p3v-vpn.md), процедуры — [runbook P3V](../runbooks/p3v-vpn.md). Строки «Обязательных проверок» и M14–M20 ниже сохраняют ратифицированную приёмку; статусы не превращают частичные PASS стенда в закрытый gate.

**Prerequisites:** P3 принят и слит (compose-файл редактируется последовательно); Linux-узел с `/dev/net/tun`, namespaced `ip_forward`, nftables/conntrack и совместимым Compose; router/sidecar images доступны как immutable artifacts (local sandbox может собирать локально); оператор предоставляет canonical manifests, credentials и canary targets: в Path A — невидимыми файлами проекта панели (первичная загрузка — агент вслепую через API панели), в `standalone` — host-bundle слепым переносом. Реальные VPN-подключения, сетевые изменения и destructive removal/redeploy — только по отдельным санкциям.

**Порядок:** (1) испытательный стенд — отдельный compose-проект (локальная поставка) и отдельный проект в панели (Path A) на выделенных стендовых узлах (одном или двух), с dummy-драйвером и simulated corporate network/canary; поставка Path A с VPN доказывается здесь; (2) real-env corp1 после credentials checkpoint; (3) real-env corp2 с OTP после отдельного checkpoint; (4) одновременная работа corp1+corp2; (5) ротация credentials, restart/recreate, secret scan; (6) опционально named `egress` и частный Anthropic test — отдельной санкцией. Включение `with-vpn` на рабочей установке — отдельная санкция оператора после зелёного стенда.

**Обязательные проверки:**

- **Variants:** `standalone`/`with-vpn` генерируются из одного canonical source, базовые блоки/ключи совпадают (generator/readback); переходы — planned recreate с paired `route-init` и DNS readback; добавление profile C не меняет container ID/netns `devbox`.
- **Startup barrier и route-init matrix:** до `sshd` readback маршрутизирующей половины — default route, fwmark-правило и маршруты SSH return path, DNS-проба через embedded-резолвер; nft-часть удостоверена хешем от `route-init`; полное доказательство SSH return path — реальный reconnect (M19); timeout = fail-before-sshd/unhealthy; enable×2 идемпотентен; каждый recreate `devbox` сопровождается новым прогоном постоянного `route-init` (внутри compose); перезапуск `devbox` кнопкой панели, `compose restart` или политикой после падения пара переживает без человека (стенд: S-M15-B2); восстановление после перезагрузки узла — без host-инструментов (стенд: S-M15-B1); disable по netns identity восстанавливает ровно сохранённый default; stale/unknown state = fail-loud.
- **Router:** FORWARD default-deny на non-TUN interfaces — первым действием entrypoint; `ip_forward` — namespaced-sysctl при создании роутера, остаточное окно при crash/recreate измеряется ловлей (предел L9); packet-negative controls на start/crash/recreate/reload; DIRECT-positive; matched-no-fallback; router down не даёт direct-fallback; same-static-IP recreate без recreate `devbox`.
- **DNS:** fake-ip + filter consistency по generator/readback; denied-no-DNS (определение — Amendment A-4 к D-004); router DNS module down и sidecar/upstream DNS down раздельно; multi-A/AAAA/TTL/CDN change; fake-mapping recovery.
- **Sidecar'ы** (адаптер без решений): kill-switch на route-loss/driver-crash/reconnect; маршруты только из манифеста (расхождение — вне `up`); listener lifecycle/canary; A↔B isolation; A down/restarting ⇒ B и unmatched DIRECT продолжают работать; UDP/BIND-off — свойства слушателя; split-вне-CIDR fail-closed — маршрутизацией и egress deny.
- **SSH:** реальный Remote-SSH/SFTP reconnect через conntrack return path; исходящий сокет с совпадающим портом не получает исключение; Samba не затрагивается.
- **OTP:** код вводит только оператор, интерактивно, из терминала `devbox` — через точку управления роутера; профиль с OTP после старта и после перезагрузки узла ждёт команды и сам к серверу не обращается; код не попадает в argv/env/файлы/журналы/контекст агента (точный log-scan — контроль, обнаружение — инцидент); SMS/detach/reattach/expiry; из `devbox` нет Docker socket/CLI-канала; агент OTP не вводит. `vpn-otp` снят Amendment A-11 и не является операторским путём ни в одной поставке.
- **Delivery и persistence:** Path A — манифесты, конфиг драйвера и credentials файлами проекта панели, файл credentials только своему sidecar'у, локальной копии манифеста и приоритета источников нет; `standalone` — host-bundle слепым переносом; missing/malformed refs — fail-loud до запуска драйвера; rotation не recreate другие profiles; в `standalone` removal/redeploy сохраняет bundle/SSH identity; в Path A «Снять с узла» удаляет настройки строки (credentials загружает оператор заново), SSH identity и host-дерево сохраняются; secret scan чист.
- **Config negatives и host ports:** unknown fields, malformed routes, пересечения, listener conflicts; runtime port scan до/после enable и после profile C против **pre-P3V per-service baseline** (прежние SSH, SMB/TCP445, WebDAV backend; router/route-init/sidecar'ы не добавляют портов).
- **Rollback:** искусственный сбой на каждом staged apply-этапе виден; система не уходит в DIRECT; прежний effective manifest возвращает оператор по runbook (панелью — в Path A, файлами — в `standalone`).

**Credentials и OTP checkpoints:** credentials/driver config авторизует оператор в своём хранилище credentials; доставка: Path A — невидимыми файлами панели (первичная загрузка — агент вслепую через API панели, после снятия с узла — оператор), `standalone` — слепой перенос со сверкой хеша, значения в контекст агента не попадают; corp2 OTP вводит только оператор из терминала `devbox` через роутер; реальные VPN-подключения — по отдельной санкции на каждую сеть.

**Gate P3V:** зелёный стенд (локальная поставка и Path A — отдельные проекты на выделенных стендовых узлах, одном или двух) + per-network real-env отчёты + доказанная одновременная работа corp1+corp2 + operator acceptance. Опциональный `egress`/Anthropic — отдельная санкция. Выпускной тег этим планом не разрешается. Граница: снятие/повторное развёртывание Path A — на стенде в P3V; включение `with-vpn` на рабочей установке — P5 по отдельной санкции оператора, как и в действующем плане; production `with-vpn` removal/redeploy — P6 по отдельной санкции; на gate P3V не засчитываются.

**Сделано (2026-12-15/16, этапы A и A-2):**

- Canonical compose model → четыре варианта из одного источника: `standalone`, `panel`, `with-vpn`, `with-vpn-panel`; профильные части модели генерируются из набора манифестов; байты двух файлов без VPN прежние; `--check` генератора и генератора регионов ловят дрейф. — [доказано статически, macOS]
- Сервисы A-2: `router` (политика, FORWARD default-deny, точка управления `9900` с uid/gid 65534 и CapEff 0), **постоянный `route-init`** (`keep`, `restart: unless-stopped`, healthcheck `status`, ожидание роутера, readback каждые 30 с, возврат после сиротства), sidecar'ы без решений (kill-switch, supervisor, PTY, очередь команд, front) и барьер `devbox` с materialization `vpn.conf`. Клиент `g9s-vpn` входит в образ `devbox`; `vpn-otp` и host-юнит удалены. В `standalone` манифесты/driver входы — host-bundle; в Path A — только файлы панели, а состояние `route-init` создаёт движок при старте. Оба члена transit-сети имеют статические адреса (`VPN_ROUTER_TRANSIT_IP`, `VPN_DEVBOX_TRANSIT_IP`), иначе возврат демона давал коллизию адреса роутера. — [код + набор; S-M14-P1/S-M20-C3 PASS]
- Шесть VPN-образов на общем base (публикуются пять, dummy только стенд), сборка/smoke и workflow с гейтом набора. Host-инструменты A-2: `host-prep --with-vpn` только для `standalone`, `bundle.py`, `panel-push.py`, валидатор, `paired-recreate.sh` без `--unit-config`, снимок портов. Опции прежнего юнита из host-prep удалены. Стенд нашёл четырнадцать дефектов (`mode tun`, `link_setup`, повторный front, симлинки манифестов, листинг nftables, свежесть readiness, `rp_filter`, PATH драйвера, `g9s-dummy-ctl`, динамический transit-адрес `devbox`, затирание причины поздним `disconnect`, `enable` в осиротевшем пространстве до проверки сиротства, буферизация итоговых строк хранителя, `original-lost` при удалённых записях состояния); исправления внесены с пробами и мутациями, A-13 внесён в D-004. `VPN_DEVBOX_TRANSIT_IP` — факт кода; A-16 внесён 2026-12-17 (решение оператора). — [набор + настоящие узлы]
- **История этапа A:** fix-round волны 2 (два код-ревью NEEDS REWORK, FR-1…FR-15): запись in place поверх bind-mount, readback по значениям и структурный разбор `nft -j`, настоящие листинги как fixtures, `--cd` OpenVPN, `connect_timeout`, валидация набора до драйвера, relay OTP без кода на экране, dummy вне боевых образов. В настоящих контейнерах linux/arm64 доказано: `EBUSY` rename'а и работа in-place записи; readback kill-switch на nftables 1.1.3; материал сертификатов настоящего OpenVPN; таймаут подключения end-to-end; валидация полного набора до драйвера; readback SSH-правила и `nft -j` на настоящих листингах; батч «удалить и создать ту же таблицу» одним вызовом. — [контейнеры arm64]
- **История этапа A:** первый fix-round завершён: один DNS-кодек `vpnlib/dnsprobe.py` (route-init, router-healthcheck, supervisor; фрагмент барьера — единственная копия вне модуля, перекрёстный тест); все шесть образов пересобраны из исправленного кода linux/arm64.
- **История этапа A:** второй fix-round (контрольная волна: контрольное ревью NEEDS REWORK, проход по декларации APPROVE WITH CHANGES): readback SSH return — равенство всей разобранной nft-таблицы (таблица с позднейшей отменой метки отвергается; неизвестная форма `nft -j` — `nft-failed`); фрагмент барьера выровнен с DNS-кодеком (указатели сжатия — только назад, граница датаграммы, лимит прыжков); ошибки листинга/`stat` каталога манифестов — именованный `init-failed`; kernel-owned маршруты — по `proto kernel`; пин именованного предела Path A `test_panel_delivery_limit`; сценарии S-M14-05 и S-M14-03 названы в отчёте, ручной откат по этапам описан в runbook §7a; локальный скан секретов чист.
- Набор тестов P3V A-2 (десять модулей), полный прогон после исправлений стенда: **3533 PASS / 0 FAIL / 15 NOT PROVEN / 645 отвергнутых мутаций**, allowlist 26 записей, unexpected 0 (`A2-INT-suite-full-18.log`); тот же набор на узле от root — **3554 / 0 / 15 / 642** (`stand-acer/27b-node-suite-root.log`, две дополнительные записи «не доказано» для запуска от root); регрессия P1 — 145 мутаций, P2 — 84, P3 — 0 отказов / 16 NOT PROVEN / 642. Журналы `A2-INT-p{1,2,3}-stand-fixes-13.log`. — [рабочая станция + узел]
- Измерено на узле (2026-12-16, одноразовый compose-проект из трёх контейнеров; Docker 29.10.2, Compose v5.8.1 и v5.5.0 — результаты одинаковы, healthcheck измерен только с v5.8.1): `up -d` при изменении владельца пересоздаёт и соседа по `network_mode: service:`; перезапуск владельца (`docker restart`, `compose restart`, падение процесса с перезапуском политикой) осиротевает соседа в старом пространстве (running, только loopback), `up -d` без изменений его не трогает, healthcheck по линку даёт `unhealthy` к 10 с после перезапуска владельца и между 3-й и 15-й секундой после падения (около 6 с — расчётный минимум), перезапуск соседа возвращает его в текущее пространство за секунды; завершившийся одноразовый сервис перезапускается каждым `up -d`. После перезапуска демона (`systemctl restart docker`, с разрешения оператора, 31,8 с) движок запустил владельца, затем соседа в ту же секунду, без неудачных попыток, в одном новом пространстве (healthcheck соседа — healthy через 2 с); завершившийся одноразовый сервис снова не запускался; рабочая установка стала healthy через 8 с после возврата демона. Перезапуск демона для реальной тройки с роутером и барьером измерен на стенде (журнал с момента старта демона — ноль перезапусков `devbox` до `sshd`, сценарий `S-M15-B1` локальной поставки); настоящая перезагрузка узла измерена для локальной поставки (`stand-acer/25-reboot.log`: ssh через 55 с, `devbox` здоров через 65 с), для поставки панелью — не доказана. — [узел, одноразовый проект + стенд]
- **Стенд двух поставок:** реестр сценариев исполнен на обоих узлах. Первый узел (проект панели) — 21 итоговый PASS (поставка VPN панелью, барьер, SSH с VPN, ввод кода с настоящего терминала, рост набора, аварийный возврат, staged rollback, `original-lost`, снятие/возврат и свежие деревья, изоляция credentials, removal/redeploy матрица, одна попытка OTP с двух терминалов). Второй узел (локальная поставка) — стек поднялся по README с первого старта, 9 итоговых PASS (включая S-M14-05, S-M15-B6/B7 и контрольные C-сценарии); NOT PROVEN — панельные шаги B1/B2/C1 (исполнены на первом узле) и B4. Это не real-env; поимённая таблица — [validation report P3V](../validation/p3v-vpn.md) §0.3. — [настоящие узлы]
- Runbook оператора, отчёт валидации, as-is, README, vision, backlog и план обновлены; Amendment'ы A-1…A-13 к D-004 и связанные поправки D-001…D-003 внесены; A-14…A-18 внесены 2026-12-17 (решение оператора).
- **Real-env (2026-12-17, решение оператора):** рабочая установка переведена на вариант `with-vpn` (поставка панелью) с двумя настоящими профилями — OpenVPN `tap` и cpyvpn с кодом; доказано пробами изнутри `devbox`: оба туннеля `up` одновременно, цели каждого профиля, прямой путь; вход с кодом на настоящем шлюзе — до `up`. Настоящим окружением найдены и исправлены №15 (шлюз сегмента `tap` — поле манифеста) и №16 (три зазора: собственные запросы драйвера через роутер — Amendment A-18; ответ слушателя в kill-switch; вопрос второго фактора присылает шлюз); обновление одного сервиса — сменой одного ключа строки. Что не доказано в real-env — ниже и в отчёте §0.5. — [рабочая установка]

**Не доказано / за оператором:**

- **Стенд (этап B): реестр сценариев исполнен, стенд не приёмка:** FAIL на первом узле не осталось (ложный FAIL S-M20-C2 пачки M10 — дефект cleanup стенда; в M11 PASS 28/28); NOT PROVEN — шаги другой поставки и соло-шаги вне панели (`S-M15-B2`, панельные шаги B1/C1, `S-M15-B4`). Перезапуск демона и настоящая перезагрузка локальной поставки доказаны журналом и `stand-acer/25-reboot.log` (повтор на финальных образах — `25b-reboot.log`, 17/17); настоящая перезагрузка поставки панелью — за санкцией (`S-M15-B5`, не исполнен). Поимённая таблица — [validation report P3V](../validation/p3v-vpn.md) §0.3; частичные `STEP ok` и наличие сценария не являются зеленью.
- **Real-env (этапы C и D) исполнен 2026-12-17** на рабочей установке; истечение сессии cpyvpn наблюдалось 2026-12-18 — ровно в объявленный шлюзом срок, с возвратом в `awaiting-otp` и новым входом по новому коду; не доказано в real-env: detach/reattach, fail-closed и повторное подключение профиля cpyvpn после перезапуска сайдкара или перезагрузки узла (каждое стоит одноразового кода; для профиля OpenVPN то же доказано на стенде того же узла), имена его DNS, другие вторые факторы.
- **Этап E** — ротация, restart/recreate, secret scan, removal/redeploy на тестовых данных — не начат.
- **Amendment'ы A-14…A-18 внесены в ADR 2026-12-17** (решение оператора).
- Именованные пределы и кандидаты: KEEP не перечитывает `rp_filter` (B-004); Path A требует базовой подготовки свежего дерева, устранение требует посервисного применения агентом панели вне продукта (B-005); имена интерфейсов меняются, процедуры обязаны читать устройство из записи (B-006); откат ручной (A-8).
- Secret/public-hygiene scan дерева, истории и новых улик остаётся обязательным release-gate перед каждым новым push/publish; результаты прежнего скана не покрывают последующие изменения.
- Образы публикаций `v0.3.0`, `v0.3.1` и предвыпускных `v0.3.2-1…-3` доставлены на узел из реестра и закреплены по digest; обновление одного сервиса через реестр исполнено 2026-12-17 (перевод одного сервиса). Рабочая установка несёт образы предвыпускных публикаций; выпускной тег `v0.3.2` и перевод на его digest'ы — решение оператора (окно и новый код для профиля cpyvpn). Настоящая перезагрузка узла — отдельная санкция; host-юнита восстановления нет.
- Рабочая установка работает на варианте `with-vpn` с 2026-12-17 (решение оператора); каждое действие на ней — отдельная санкция.

## P4 — lifecycle и реальные LLM

**До credentials checkpoint:** только локальные process/session проверки без реальных LLM-запросов.

**Lifecycle-протокол:** до запуска каждая строка фиксирует режим агента (interactive/background), событие (IDE close, SSH disconnect, reconnect, cold start, restart/recreate), ожидаемое поведение, наблюдаемые оси (PID/process tree, turn/session state, output/log, reconnect/resume), критерий зелёного и путь улики. Запрещено подменять ожидание удобным постфактум объяснением.

**Матрица:** Claude Code extension/terminal/`--bg`; OpenCode extension/TUI/native service × IDE close, SSH disconnect/reconnect, cold start, restart/recreate. Отдельно проверяются сохранение auth/session history и отсутствие обещания automatic resume.

**После отдельного credentials checkpoint:** оператор предоставляет credentials безопасным каналом; выполняются реальные Claude Code/OpenCode задачи с tools/streaming и файловыми изменениями. Credentials не попадают в VCS/логи. Использование g9s-llm-gate — конфигурационная опция, не обязательная зависимость.

**Gate P4:** каждая строка имеет улику и честный исход; реальные LLM без checkpoint не выполняются.

## P5 — public image, governetics и edge

**Реализуется/выполняется:** публичный repository/GHCR release path; immutable image; canonical model → варианты `standalone`/`panel` (сделано) и `with-vpn`/`with-vpn-panel` (P3V); выделенный узел; реальный deploy; WebDAV FQDN/DNS/route через g9s-edge; persistent global SFTPGo allowlist.

**Сделано (2026-12-07/08, impl-сессия `261207-01`):** workflow публикации [release-image](../../.github/workflows/release-image.yml) — собирает `image/Dockerfile` (linux/amd64), smoke-ит и по тегу версии публикует `ghcr.io/governetics/g9s-devbox` (шаги исполнения проверены локально и на GitHub; первый выпуск `v0.1.0` опубликован 2026-12-08 — тег по решению оператора 2026-12-07); поставка через панель для devbox — вариант `panel` canonical model ([deploy/compose.panel.yml](../../deploy/compose.panel.yml)), внутриконтейнерные проверки конфигов file-сервисов и их зависимость от health `devbox` (Amendment A-2 к [D-002](../architecture/decisions/D-002-sostoyanie-i-postavka.md) и [D-003](../architecture/decisions/D-003-failovyi-obmen.md)), [runbook Path A](../runbooks/path-a-panel.md). проект `g9s-devbox` развёрнут через панель, рабочая установка переведена без захода на хост ([validation report Path A](../validation/path-a-panel.md)). **Осталось:** выделенный узел; lockout recovery и положительный контроль не-edge источника allowlist state machine (шаги 2 и 6 ниже); итоговый real-env отчёт фазы и operator acceptance.

**Сделано (2026-12-15, impl-сессия `261215-01`):** WebDAV через g9s-edge на рабочей установке — bind на LAN-адрес узла, allow-list с измеренным адресом edge, Configure/Deploy через панель, клиентские пробы через публичное имя: `401` без учётных данных, `207` обеими учётными записями, round-trip записи, `503` до auth для источника вне edge ([runbook Path A](../runbooks/path-a-panel.md) §6.8, [validation report](../validation/webdav-edge.md)). Маршрут на стороне edge — настройка g9s-edge. Образ `v0.2.0` (workspace baseline: `jq`, `python3`) проверен локально в настоящем контейнере (документированная установка, вход по SSH), опубликован 2026-12-15 (тег поставил оператор, выпускной прогон завершён успехом) и работает на рабочей установке в составе образов `v0.3.x` — версии пакетов в контейнере равны пинам (2026-12-19, WE-11 → PASS). Раскладка `workspaces/` — [runbook](../runbooks/workspaces-layout.md).

**Pre-public gate:** secret scan рабочего дерева и git-истории; найденное — инцидент. Первый public push, image publish и deploy требуют отдельных операторских санкций.

**WebDAV allowlist state machine:**

1. Setup-only `allowlist_status=0` на тестовых данных без public route — не зелень.
2. Non-edge positive control достигает HTTP auth.
3. Entries через loopback/admin + readback: measured edge source, loopback health, internal admin sources.
4. Enable `allowlist_status=1` + readback.
5. Non-edge отказ до auth + edge-positive HTTPS/WebDAV read/write.
6. Lockout recovery только operator maintenance: public route off, явный `allowlist_status=0` + restart, repair/readback, re-enable и обе пробы. До завершения — `не доказано`.

**Remote acceptance:** реальный desktop Remote-SSH; CLI/extensions/git; OpenSSH SFTP; Finder/SMB; WebDAV через public HTTPS; client IP/defender; health/restart/log/resources; runtime scan непредусмотренных портов. `converged` сам по себе не засчитывается.

**VPN handoff из P3V ([D-004](../architecture/decisions/D-004-transparent-policy-routing-vpn-sidecar.md)):** Поставка Path A с VPN — передача панелью привилегированных атрибутов, static IP и общего netns; доставка файлами панели; healthcheck постоянного `route-init`; видимость ожидания OTP; immutable per-driver images — доказывается на стенде в P3V (Amendment A-8 к D-004). В P5 остаётся включение `with-vpn` на рабочей установке через панель — после зелёного стенда и отдельной санкции оператора; владелец — оператор либо агент с явно выданным доступом к панели.

**Gate P5:** real-env отчёт и operator acceptance. Выпускной тег этим планом не разрешён.

## P6 — removal/redeploy, backup/restore и финал

**Destructive checkpoint:** removal/redeploy только на заранее подготовленных тестовых данных и после отдельной операторской санкции.

**Матрица до/после:** workspace hashes; VS Code Server/extensions/settings; Claude/OpenCode auth/session state; central SSH access и host-key fingerprints; UID/state marker; SFTPGo DB/host keys/users; Samba passdb/state; numeric ownership; отсутствие named volumes и непредусмотренных портов.

**Backup/restore:** отдельно проверить home, workspaces, SSH identity, SFTPGo DB и Samba state. Live SQLite copy не называется consistent без доказанного application-consistent метода. Restore и rollback после state-schema migration не обещаются без испытания.

**VPN handoff из P3V (P6):** Санкционированный `with-vpn` removal/redeploy на рабочей установке. `standalone`: pre/post matrix включает `services/vpn/<id>/` bundle, `services/vpn/route-init/` state, SSH identity и регенерацию router/sidecar конфигов из манифестов; project-dir copies удаляются, host bundle сохраняется. Path A: «Снять с узла» и повторное развёртывание — SSH identity и host-дерево сохраняются, настройки строки (манифесты, конфиг драйвера, credentials) удаляются панелью и загружаются оператором заново. При сбое система не уходит в DIRECT; откат — ручной (Amendment A-8 к D-004). Отдельная санкция на destructive removal/redeploy.

**Финальный выход:** обновлённые README/as-is/CHANGELOG/план, operator runbooks, validation-отчёт, явные named limits и неподтверждённые пункты. Релиз/тег — отдельный деплой-протокол и решение оператора.

---

## Владельцы real-env действий

| Действие | Исполнитель | Санкция / выход |
|---|---|---|
| Local compose config/up/down CLI, inspect, local SSH/SFTP probes | агент | команды и логи в отчёте |
| Host-prep и Unix ownership/mode gates | оператор либо агент с явно выданным Linux host/root доступом | idempotent run + modes/owners evidence |
| Desktop VS Code connect/extensions | агент проходит исполнимое документированными средствами; GUI-only шаги — оператор (решение оператора 2026-12-01) | улики называют фактического исполнителя (агент / desktop client по команде агента / оператор); readback в integrated terminal |
| Lifecycle-матрица P4: desktop events, agent process/session observations и улики | оператор выполняет GUI/disconnect; агент фиксирует process/session/output и отчёт | предзаданные per-row критерии; без оператора GUI = не доказано |
| Finder/другой desktop SMB client | оператор | агент фиксирует результат и server-side owner |
| WebDAV external client | оператор либо агент с явно предоставленным test credential | HTTPS/route/auth/read-write улики |
| g9s-edge route/DNS | оператор | внешний operator-act до remote acceptance |
| Public repository/package creation и первый publish | оператор; агент только после явной санкции | public repo/GHCR, digest |
| Governetics Configure/Deploy/Reapply | оператор; агент при наличии явно выданного доступа | real-env report |
| Реальные LLM credentials и запросы | оператор на отдельном checkpoint | smoke без секретов в логах/VCS |
| Samba wide-links security mutation | оператор санкционирует на тестовых данных; агент/оператор выполняет по runbook | обе стороны + восстановленный `no` |
| Removal/redeploy | оператор выполняет после отдельной санкции | pre/post hashes/state matrix |
| Runtime reachability и non-edge WebDAV controls | агент с выданным доступом либо оператор с клиентской позиции | positive/negative улики |
| Secret scan дерева и git-истории | агент; operator review первого public push | scan output; credential = инцидент |
| Mount audit и symlink canary | агент server-side + оператор SMB client | mount/effective-config/client logs |
| Host-side Samba UID/GID ↔ marker | агент локально (вариант `standalone`, host-side preflight); в Path A host-side канала нет — инвариант держат entrypoint'ы контейнеров и зависимость file-сервисов от health `devbox` | source/effective readback; mismatch блокирует writer (в Path A — отказ на старте) |
| P3V route-init/router/DNS/SSH return/FORWARD probes | агент с явно выданным host-доступом; оператор санкционирует сетевые изменения | route/resolver/FORWARD readback + packet/log evidence |
| P3V corp2 OTP | оператор вводит OTP командой `g9s-vpn connect corp2` из терминала `devbox` — через точку управления роутера (Amendment A-7, A-11 к D-004); агент проверяет readiness/log-scan, не вводит код | статусы `CONNECTED`/`NOT_READY`/`OTP_IN_LOGS`/`NOT_RUNNING`/`ERROR`; OTP не в логах/контексте |
| P3V VPN credentials и manifests | оператор — автор файлов в своём хранилище; `standalone` — агент blind-copy/hash `MATCH`; Path A — первичная загрузка агентом вслепую через `panel-push.py`/API, повторная после снятия — оператором | значения не читаются и не печатаются; rotation не recreate другие профили |
| P3V with-vpn removal/redeploy | оператор санкционирует; агент/оператор выполняет по runbook | pre/post persistence matrix; project-dir copies удалены, host bundle сохранён |
| Отчёт приёмки | агент; оператор подтверждает GUI/credentials/destructive строки | отказ/не доказано не превращается в зелень |

## Что потребуется от оператора

**Пункты 1–3 являются prerequisites до старта P1/Dockerfile**, а не отложенными пожеланиями. Публичные SSH keys передаются через gitignored `.env` или отдельно согласованный secure channel; остальные inputs нужны к своим фазам.

1. Выделенный Linux-хост: архитектура, kernel, Docker/Compose versions, ресурсы, свободный TCP/445 и LAN/VPN reachability; решение, где выполняется P1.
2. `DEVBOX_HOST_PATH`, желаемые UID/GID и host-prep/root доступ для первичной подготовки.
3. Публичные SSH keys в `DEVBOX_AUTHORIZED_KEYS`; при необходимости безопасная ротация.
4. Desktop VS Code + Remote-SSH и выполнение GUI/post-connect шагов.
5. Согласование численных CPU/memory/PID/log/stop limits и base-image pin после измерений (согласование пинов версий CLI/extensions снято — Amendment A-2 к D-001, 2026-12-01: точные версии контрактом не являются).
6. SFTPGo admin/user credentials, Samba credentials, WebDAV FQDN/backend/proxy parameters — через panel/gitignored secret channel, не в VCS.
7. Настройка g9s-edge route/DNS и разрешение на реальные WebDAV проверки.
8. Создание/доступ к public GitHub repo и GHCR; отдельные санкции на push/publish/deploy.
9. Доступ к governetics и выполнение Configure/Deploy/Reapply либо явно выданные права агенту.
10. Реальные LLM credentials и разрешение запросов только на отдельном checkpoint.
11. Отдельные санкции на Samba security mutation и destructive removal/redeploy на подготовленных тестовых данных.
12. Решение о backup location/credentials перед P6.
13. Для P3V: canonical manifests, credentials refs и canary targets для corp1/corp2/egress; host-prep root-доступ для `services/vpn/` только в `standalone`; для Path A — базовое host-дерево/marker, доступ к панели и файлы для слепой загрузки.
14. Для P3V: ввод corp2 OTP командой `g9s-vpn connect corp2` из терминала `devbox` (Amendment A-7, A-11 к D-004); параллельная сессия той же учётной записи остановлена.
15. Для P3V: отдельные санкции на реальные VPN-подключения, сетевые изменения и with-vpn removal/redeploy.

## Сводная приёмочная матрица MVP

| ID | Сценарий | Фаза | Доказательство |
|---|---|---|---|
| M1 | Local up; пустой/несуществующий host-path fail-loud | P1 | compose/runtime logs; отсутствие созданного источника |
| M2 | Desktop Remote-SSH; remote server/extensions | P2/P5 | operator GUI + remote version/process/state |
| M3 | Git, Claude Code, OpenCode; LLM только после checkpoint | P2/P4/P5 | local/remote smoke и реальные задачи |
| M4 | IDE close/reopen, SSH disconnect/reconnect во время агента | P4 | предзаданная lifecycle-строка и улика |
| M5 | OpenSSH SFTP read/write | P1/P5 | put/get/rename + permissions |
| M6 | Restart/recreate без потери workspace/settings/auth/service state | P1–P3/P5 | state matrix и fingerprints |
| M7 | Governetics deploy и реальная работоспособность | P5 | real-env acceptance, не только converged |
| M8 | Removal/redeploy с тем же host-path | P6 | санкционированная pre/post матрица |
| M9 | Non-root agents, no docker.sock/host-home secrets/VCS secrets/unexpected ports | P1/P5 | inspect + client scan + tree/history secret scan |
| M10 | Постоянный WebDAV через HTTPS edge и edge-only backend | P5 | HTTPS read/write + allowlist state machine |
| M11 | SMB на 445 через Finder/другие клиенты | P3/P5 | реальные client operations и owner checks |
| M12 | Export home/workspaces, no system/services; единый UID/GID | P3/P5 | mount/negative/symlink/UID probes |
| M13 | Public repo/image без секретов | P5 | tree+history scan до push/release |
| M14 | `standalone`/`with-vpn` из одного canonical source; переходы — planned recreate | P3V | generator/readback; paired route-init + DNS readback; `devbox` ID/netns при growth (в Path A — именованный предел, стенд S-M14-G1); откат вручную (S-M14-05) |
| M15 | Startup barrier и route-init matrix без DIRECT-окна | P3V | fail-before-sshd; enable×2; paired recreate (постоянный `route-init`, внутри compose); перезапуск `devbox` — без человека; восстановление после перезагрузки узла без host-инструментов; disable по netns identity; stale/unknown fail-loud |
| M16 | Router FORWARD fail-closed, default DIRECT, matched-no-fallback, router down no-direct | P3V | transition packet-negative controls; DIRECT-positive; same-IP recreate без recreate `devbox`; остаточное окно при crash/recreate — измеряется ловлей (предел L9) |
| M17 | DNS fake-ip+filter consistency и отсутствие DNS-leak | P3V | denied-no-DNS (определение — Amendment A-4 к D-004); router vs upstream DNS-down; multi-A/AAAA/TTL/CDN; fake recovery |
| M18 | Sidecar без решений (Amendment A-1): kill-switch, изоляция A/B и A down ⇒ B/DIRECT продолжают работать | P3V | A↔B denial; UDP/BIND-off; split-вне-CIDR; listener/session teardown |
| M19 | SSH return path и Samba не затронуты | P3V | Remote-SSH/SFTP reconnect; same-port outgoing negative; Samba control |
| M20 | OTP — только оператор, из терминала `devbox` через роутер; профиль с OTP ждёт команды; код не в argv/env/файлах/журналах | P3V | вердикты пункта (з) D-004; no Docker socket из `devbox`; credentials файлами (панель в Path A, bundle в `standalone`), повторная загрузка после снятия — оператором; rotation/removal/secret scan |

Неотмеченная строка не считается работающей по аналогии. Для каждой фазы отчёт различает `доказано`, `отказ` и `не доказано`.
