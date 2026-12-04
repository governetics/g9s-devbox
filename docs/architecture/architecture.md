# Architecture — as-is

Текущее состояние системы (as-is). Целевое состояние (to-be) — [vision.md](vision.md); история изменений — [CHANGELOG.md](CHANGELOG.md); индекс решений — [decisions-log.md](decisions/decisions-log.md).

Этот файл — **as-is source of truth**: описывает систему как она есть сейчас, без сессионных нарративов и фазовых статусов (их дом — `../project/implementation-plan.md` и CHANGELOG).

---

## Обзор

На 2026-12-03 реализованы и real-env проверены **P1 local core** (2026-11-17, сессия impl `261117-01`) и **P2 desktop VS Code и агентские инструменты** (gate подтверждён оператором 2026-12-03, сессия impl `261117-02`) — фазы [implementation-plan](../project/implementation-plan.md).

P1: один контейнер `devbox` с `tini` + sshd, host-prep, persistent state/identity, central-only authorized_keys, SSH/SFTP под непривилегированным `dev`, fail-loud baseline; приёмка V01–V18 — «доказано» на Linux-узле, отчёт — [validation report P1](../validation/p1-local-core.md).

P2 (контракт Amendment A-2 к [D-001](decisions/D-001-runtime-devbox.md), 2026-12-01 — «всё агентское ПО обновляется само»): desktop VS Code подключается через Remote-SSH; VS Code Server client-managed — ставит и обновляет desktop client при подключении, весь `~/.vscode-server` в persistent home и переживает restart/recreate; extensions `anthropic.claude-code`/`sst-dev.opencode` ставит сам Remote-SSH при подключении (`remote.SSH.defaultExtensions`) и обновляет Marketplace, версии не закреплены; standalone CLI в образе отсутствует — OpenCode установлен one-time официальным установщиком в persistent home (`~/.opencode/bin`, автообновление `update: "auto"`), standalone `claude` отсутствует (установщик недоступен с адреса узла по региональному признаку — осознанное решение оператора, backlog `B-001`); приёмка — [validation report P2](../validation/p2-vscode-agents.md), процедуры — [runbook P2](../runbooks/p2-vscode-agents.md).

Не реализовано (P3–P6 и P3V pending): SFTPGo/Samba/WebDAV/SMB, реальные LLM-задачи (P4), governetics Path A, публичный образ, removal/redeploy, backup; transparent policy routing и VPN sidecar'ы (P3V). Sibling-сервисы `sftpgo` и `samba` не реализованы и не запущены; `g9s-edge` не подключён. Репозиторий опубликован (`https://github.com/governetics/g9s-devbox.git`; P1 запушен, публикация P2 — отдельная команда оператора), как и publish/deploy. Доступ извне LAN — с 2026-12-03 прямой внешний SSH-порт: роутер пробрасывает `<публичный адрес>:<внешний порт> → 10.0.0.100:2222` (проброс на уровне сети, вне compose — контракт узла не менялся; значения — в доверенном конфиге оператора, в репозиторий не пишутся; keyscan вернул закреплённый ключ хоста, вход под `dev` проверен — улика `94` сессии `261117-02`); jump остаётся для аккаунта узла (host-пользователь — из доверенного конфига оператора) и LAN-адресов.

Решения зафиксированы в [D-001](decisions/D-001-runtime-devbox.md), [D-002](decisions/D-002-sostoyanie-i-postavka.md), [D-003](decisions/D-003-failovyi-obmen.md). [D-004](decisions/D-004-transparent-policy-routing-vpn-sidecar.md) (2026-12-04) зафиксирован как принятое, но **не реализованное** решение: transparent policy routing (`router` + `vpn-transit` + one-shot `route-init`), per-network VPN sidecar'ы и два deployment-варианта (`standalone`/`with-vpn`) из одного canonical source; в runtime этих компонентов нет, реализация — фаза P3V.

## Компоненты

Все компоненты ниже существуют в репозитории и работают в runtime P1/P2.

| Компонент | Файл | Что делает фактически |
|---|---|---|
| Образ `g9s-devbox:p2-local` | `image/Dockerfile` | Local build (не опубликован); текущий `sha256:e4c8a848…7323`, 311 МБ. Слой P1 без изменений: base `debian:13-slim` по digest `sha256:a72b…b6b2`; pins: openssh server/client `1:10.0p1-7+deb13u4`, tini `0.19.0-3+b8`, git `1:2.47.3-0+deb13u1`, curl `8.14.1-2+deb13u7`, ca-certificates `20250419+deb13u1`, iproute2 `6.15.0-1`, libstdc++6 `14.2.0-19`. ENTRYPOINT `tini -g` → root bootstrap; два entrypoint-скрипта — `devbox-remote-probe` (read-only) и `devbox-git-smoke` (bounded-write). Без agent CLI, extension-манифеста, runner'а, блокировщиков обновлений, VS Code Server, SFTPGo/Samba и supervisor |
| Entrypoint | `image/entrypoint.sh` | Root bootstrap: валидация env (численные UID/GID, каждая строка ключей — валидный OpenSSH public key, `#`-строки отклонены) **до любых мутаций state**; state-machine marker/empty-first-boot/unknown (fail-before-sshd); материализация центрального authorized_keys; пользователь `dev` (пароль `*`, bash); `/run/sshd`; `exec sshd -D -e`. Без recursive chown/chmod, ничего не удаляет |
| sshd | `image/sshd_config` | Port 22 внутри контейнера; `AuthenticationMethods publickey`, `PermitRootLogin no`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `AllowUsers dev`; единственный `AuthorizedKeysFile /etc/ssh/devbox/authorized_keys` (абсолютный, без `%h/%u`, без `AuthorizedKeysCommand`); HostKey только из `system/ssh`; `internal-sftp` на том же endpoint; TCP/agent forwarding включены (используются Remote-SSH); LogLevel VERBOSE в stderr |
| Healthcheck | `image/healthcheck.sh` | `sshd -t`, реальный listener `:22`, обязательные state roots, центральный список непуст и читаем **как `dev`**. Не доказывает login/VS Code/LLM |
| host-prep | `scripts/host-prep.sh` | Идемпотентная подготовка host-root от root: пять верхних корней с owners/modes (таблица ниже), не-рекурсивные правки, symlink/unknown-state отказы, ничего не удаляет, marker не создаёт |
| Compose | `deploy/compose.yml` | Один сервис `devbox`; все ключи через `${KEY:?…}` (пустое значение роняет config/up); runtime env под именами `DEVBOX_RUNTIME_*` (не затеняют panel env_file); healthcheck 30s/5s/3/15s; `restart: unless-stopped`; `stop_grace_period 30s`; limits `cpus 6.0` / `memory 6656m` / `pids 1024`; логи json-file 10m × 3 |
| Клиентская проба | `scripts/p1-client-probe.sh` | 9 проверок с клиентской позиции (login как `dev`, SFTP round-trip, root/password denial, `system/` denial, отсутствие `docker.sock`/host-home), режим `--expect-denied` для отозванных ключей |
| Read-only probe P2 | `scripts/p2-remote-probe.sh` → `/usr/local/bin/devbox-remote-probe` | Identity (`dev`, HOME), `git --version`, отсутствие блокировщиков обновлений (2 managed/system-файла + 3 env-гейта), presence `opencode` (отсутствие → NOT_PROVEN) и `claude` (ABSENT — норма), `code` CLI; итог PASS/FAIL/NOT_PROVEN; строго read-only, без LLM |
| Git smoke | `scripts/p2-git-smoke.sh` → `/usr/local/bin/devbox-git-smoke` | Bounded-write: один fresh workspace в `/var/lib/devbox/workspaces`, repo-local test identity, `git init`/commit + readback HEAD; no remotes/credentials/push/deletes; от root отказывается |
| Тесты | `tests/test_p1.py` | Static/textual suite: 24 теста, 81 rejected mutation control (Linux-прогон); текстовые пины называются текстовыми |
| Тесты P2 | `tests/test_p2.py` | Static/behavioral suite контракта A-2: 37 тестов, 84 rejected mutation control (macOS + Linux-узел); negative controls на явном sandbox PATH |

## Сеть и поверхности

Наружу опубликован ровно один endpoint: `DEVBOX_SSH_BIND:DEVBOX_SSH_PORT` → контейнерный 22; на первом узле `10.0.0.100:2222`. Доказательный клиентский scan с LAN jump-позиции (65535 портов): P1-скан 2026-11-18 видел только host SSH `22` и devbox SSH `2222`; повторный скан 2026-12-02 дополнительно показал порт `4000` другого контейнера того же узла (LLM-шлюз оператора — вне предмета продукта; критерий портов — по контейнеру devbox, решение оператора 2026-12-03; внутри devbox слушатели — только loopback/unix и sshd). Named volumes отсутствуют; смонтирован ровно один bind — `DEVBOX_HOST_PATH` (`create_host_path: false`) в `/var/lib/devbox`; `docker.sock` и host-home не монтируются.

**Целевая, не реализованная модель ([D-004](decisions/D-004-transparent-policy-routing-vpn-sidecar.md), P3V):** в deployment-варианте `with-vpn` весь исходящий трафик `devbox` направляется через отдельный `router` (mihomo TUN) по internal `vpn-transit`; default DIRECT, объявленные назначения — в `vpn-<profile>` sidecar'ы (каждый со своим netns, internal `proxy-<profile>` и non-internal `egress-<profile>`). Router и sidecar listeners не публикуются на host; новых host-published портов нет. Входящие SSH/SMB не заворачиваются в VPN; conntrack-исключение возвращает ответы SSH через прежний gateway, Samba не затрагивается.

## Persistent layout и identity

Один host-root (на первом узле `/var/lib/devbox`), раскладка и owners/modes:

| Путь | Владелец | Права | Содержимое |
|---|---|---|---|
| `$DEVBOX_HOST_PATH` | root:root | 0755 | общий корень (trust boundary, проверяется на каждом старте) |
| `home/` | UID:GID | 0750 | `$HOME` пользователя `dev` |
| `workspaces/` | UID:GID | 0750 | рабочие проекты |
| `system/` | root:root | 0700 | marker identity + SSH host keys; `dev` не может read/traverse (проверяется на каждом старте) |
| `services/` | root:root | 0700 | пусто в P1 (зарезервировано под sibling-сервисы P3) |

- **Marker** `system/identity`: root:root 0600, `schema=1`, численные `uid`/`gid`; создаётся entrypoint'ом на first boot, фиксирует UID/GID (mismatch — отказ, миграция — явная операция).
- **Host key** `system/ssh/ssh_host_ed25519_key` (+ pub): сеется один раз (seed-only); при живом marker потеря/порча ключа — отказ, regenerate нет; `.pub` может быть перезаписан из приватного. Fingerprint переживает restart/recreate (`29-restart-recreate-persistence.log`).
- **Центральный authorized_keys — runtime, не persistent state.** `/etc/ssh/devbox/authorized_keys`: root:root 0644, parent root:root 0755, ephemeral-слой контейнера. Authority — env `DEVBOX_AUTHORIZED_KEYS`; каждый старт атомарно перематериализует список; recreate применяет новый env, plain `restart` — нет. Путь выбран runtime-RCA (см. ниже): OpenSSH читает AuthorizedKeysFile под identity целевого пользователя, а `system/` 0700 для `dev` недоступен.

## Потоки данных

1. **Operator → gitignored `.env` → compose**: значения оператора (host path, UID/GID, публичные ключи, bind/port, limits) подставляются `${KEY:?…}`; отсутствующее/пустое значение роняет `config`/`up` до старта daemon'а.
2. **Operator/root → host-prep → host-root**: создание/проверка пяти верхних корней; entrypoint затем валидирует то же дерево на каждом старте (fail-loud, включая unknown nonempty, лишний top-level entry, symlink-гварды, find-отказы).
3. **compose → entrypoint → sshd**: build образа, `up`, root bootstrap (валидация env → state machine → центральный список → пользователь `dev`) → foreground `sshd -D -e`.
4. **SSH/SFTP client → `10.0.0.100:2222` → `dev` → home/workspaces**: key-only login как `dev`; shell и internal-sftp на одном endpoint; put/get/rename доказаны byte-identical round-trip'ом; `system/`/`services/` недоступны.
5. **Runtime state → healthcheck → Docker health**: `sshd -t` + listener + roots + читаемость центрального списка как `dev`; `healthy` ≠ user login.
6. **Ротация**: правка `.env` + `up -d --force-recreate` → перематериализация центрального списка; отозванный ключ и home-bypass проверяются отрицательными пробами (`30`–`36`).

## Validation status

Runtime-приёмка P1 (2026-11-17, Linux-узел): **V01–V18 — доказано** — статические/build/compose-пробы, идемпотентность host-prep, identity/state machine (UID/GID/schema/lost-key/unknown/find-отказы), реальные SSH/SFTP positive/negative пробы обоими ключами, password-fixture negative control, restart/recreate persistence, revoke/re-add через recreate, client port scan, финальное состояние. Полная матрица с уликами — [validation report P1](../validation/p1-local-core.md).

Runtime-приёмка P2 (2026-12-01/02, gate подтверждён оператором 2026-12-03): **доказано** — V01, V02R, V03, V04, V05R, V07R (local + remote, remote — одно событие с ручным триггером), V09R (с оговоркой), V10, V11 (restart — на образе прежнего контракта), V12R, V14 (по контейнеру devbox, критерий уточнён оператором), V15, V16, V17; **отказ** — V08R (осознанный: без standalone `claude`, regional block); **не доказано** — V13 (server update event). Полная матрица с уликами — [validation report P2](../validation/p2-vscode-agents.md).

Не доказано (P3–P6): LLM-задачи (P4), Path A, файловые сервисы, публичный образ, removal/redeploy, backup. Persistence ≠ backup; продолжение in-flight процессов через restart/recreate не обещается; защита от tamper со стороны host-root не заявляется.

## Auth-path RCA (кратко)

Первоначальный runtime-путь списка `/var/lib/devbox/system/authorized_keys` (root 0600, `system/` 0700) давал живой sshd, отвергающий каждый pubkey-login: OpenSSH открывает AuthorizedKeysFile под `temporarily_use_uid(dev)` (`19-auth-debug-server.log`), а `dev` не может traverse `system/`. Решение оператора (вариант A): список перенесён в ephemeral `/etc/ssh/devbox` (root:root 0755/0644) — уточнение пути материализации, не смена central-only/env-authority решения D-002; `system/` остаётся root-only контрактом. Подробность — runbook §4 и validation report.
