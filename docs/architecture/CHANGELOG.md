# CHANGELOG — семантический лог архитектуры g9s-devbox

Записи — сверху, новые первыми. Одно изменение — одна запись; фазовые статусы живут в [implementation-plan](../project/implementation-plan.md).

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
