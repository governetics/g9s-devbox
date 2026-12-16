# g9s-devbox

Контейнерная среда удалённой разработки под управлением governetics (контур управления: его панель получает compose-шаблон проекта, доставляет объявленные envs/files и запускает compose на узле — Path A, Configure/Deploy/Reapply; см. [vision](docs/architecture/vision.md)). Целевой контур: официальный desktop VS Code через Remote-SSH, Claude Code и OpenCode на удалённой стороне, постоянные workspace/state и файловый обмен через OpenSSH SFTP, HTTPS WebDAV и SMB.

## Статус

**P1 local core реализован и проверен на Linux-узле (2026-11-17).** Работают и доказаны real-env пробами: один контейнер `devbox` (`tini` + sshd), host-prep, persistent state/identity, central-only authorized_keys, seed-only host keys, SSH/SFTP под непривилегированным `dev`. Итог приёмки — V01–V18 «доказано» в [validation report](docs/validation/p1-local-core.md).

**P2 реализован и принят: приёмка фазы (gate) подтверждена оператором 2026-12-03.** Desktop VS Code через Remote-SSH; VS Code Server — client-managed (ставится и обновляется desktop-клиентом при подключении, а не образом) в persistent home; extensions (`anthropic.claude-code`, `sst-dev.opencode`) ставит сам Remote-SSH при подключении (`remote.SSH.defaultExtensions`) и обновляет Marketplace; standalone CLI — one-time установка официальным установщиком в persistent home (OpenCode установлен; standalone Claude Code необязателен — установщик недоступен с адреса узла по региональному признаку); образ = ядро P1 + два встроенных диагностических скрипта: read-only probe (только читает состояние) и bounded-write git smoke (создаёт тестовый git-репозиторий в workspaces). Базовая система не самообновляется — образ и системные пакеты обновляются только пересборкой (runbook P2 §4). Отчёт — [validation report P2](docs/validation/p2-vscode-agents.md), процедуры — [runbook P2](docs/runbooks/p2-vscode-agents.md).

**P3 реализован, проверен на тестовом стенде Linux-узла и переведён в live 2026-12-07.** Рядом с `devbox` работают два sibling-сервиса из одного canonical compose model: `samba` (SMB, одна шара `/export`) и `sftpgo` (WebDAV). Экспортируются только `home/` и `workspaces/`; `system/` и `services/` — нет. SFTP остаётся у OpenSSH — SFTP-контур SFTPGo включаться не будет. Host-side preflight локального варианта сверяет identity и mounts с root-owned marker и останавливает только расходящийся writer. Доказано real-env: SMB/WebDAV/OpenSSH SFTP (CLI-клиенты), export-граница, allowlist, произвольный численный UID/GID, restart/recreate persistence, security mutation `wide links`; на live-переходе `devbox` не пересоздан (его effective config не изменился). Finder GUI-проверка SMB — за оператором, не засчитана; reconnect VS Code после recreate — тоже за оператором. Отчёт — [validation report P3](docs/validation/p3-file-exchange.md), процедуры — [runbook P3](docs/runbooks/p3-file-exchange.md).

**Два способа поставки (2026-12-07).** Тот же контур ставится из одной canonical compose model двумя способами — это ось доставки, не ось топологии: каждому способу соответствуют файл без VPN и файл с VPN (см. [«Варианты с VPN»](#варианты-с-vpn-p3v)). **Через панель governetics (Path A):** панель получает compose-шаблон, доставляет переменные и оба конфига файловых сервисов с паролями и сама запускает Compose на узле — оператор на хост по SSH не заходит; рабочая установка переведена через панель 2026-12-08, без захода на хост; доказательства и пределы — [validation report Path A](docs/validation/path-a-panel.md). **Локально (`standalone`):** `docker compose` на узле с `.env` оператора, host-подготовкой и host-side preflight. Образ `devbox` для панели публикуется CI в GHCR (`ghcr.io/governetics/g9s-devbox`, тег версии `vX.Y.Z`; первый выпуск — `v0.1.0`, 2026-12-08) и закрепляется в настройках проекта ссылкой с digest. Процедуры — [runbook Path A](docs/runbooks/path-a-panel.md).

**Остальное pending, не обещано:** реальные LLM-задачи (P4); постоянный WebDAV через g9s-edge, выделенный узел и persistent global allowlist (P5); removal/redeploy и backup (P6). Их упоминания в этом README и в [vision](docs/architecture/vision.md) — цель, а не текущая функциональность.

**P3V — код реализован (2026-12-16, этап A) и исправлен по итогам трёх волн ревью (два fix-round); испытательный стенд и real-env не доказаны:** transparent policy routing и per-network VPN sidecar'ы по [D-004](docs/architecture/decisions/D-004-transparent-policy-routing-vpn-sidecar.md) написаны, прошли fix-round и удержаны статическими пробами, пробами в настоящих контейнерах linux/arm64, сборкой образов и регрессией P1–P3; ни одно свойство, требующее реального netns и туннеля на узле, ещё не исполнено на стенде и на рабочем узле, поэтому на рабочей установке вариант с VPN не включён — раздел [«Варианты с VPN»](#варианты-с-vpn-p3v) ниже.

Репозиторий опубликован: `https://github.com/governetics/g9s-devbox.git`; фазы P1–P3 — в этом репозитории; образ `devbox` публикуется workflow в GHCR (`v0.1.0`), рабочая установка переведена через панель ([validation report Path A](docs/validation/path-a-panel.md)).

## Варианты с VPN (P3V)

**Что это.** В варианте `with-vpn` весь исходящий трафик `devbox` уходит на отдельный `router` (mihomo TUN): unmatched — DIRECT, объявления по домену или CIDR — в per-network sidecar `vpn-<profile>` (нейтральные профили corp1/corp2, опциональный egress; свой netns, свой туннель, свой front). Правила живут только в роутере и генерируются из манифестов; sidecar решений не принимает. Единственный внешний DNS upstream `devbox` — роутер. Входящие SSH/SMB не заворачиваются в VPN (conntrack-исключение возвращает ответы SSH через прежний gateway). `sshd` в `devbox` не стартует, пока одноразовый `route-init` не переставил default route и стартовый барьер не прочитал её обратно. Манифесты профилей лежат на узле одним root-only каталогом, смонтированным и роутеру, и каждому sidecar'у: весь набор валидируется до запуска любого туннеля, а добавление профиля пересоздаёт только роутер.

**Четыре compose-варианта из одной модели** — две топологии по двум способам доставки:

| Топология \ доставка | локально (`.env` оператора) | панель (Path A) |
|---|---|---|
| без VPN | `deploy/compose.yml` (`standalone`) | `deploy/compose.panel.yml` (`panel`) |
| с VPN | `deploy/compose.vpn.yml` (`with-vpn`) | `deploy/compose.vpn.panel.yml` (`with-vpn-panel`) |

Ни один из четырёх файлов не редактируется вручную: `deploy/render.py` материализует их из `deploy/compose.model.yml`, профильные части модели генерирует `deploy/vpn/profiles.py`; `--check` обеих утилит ловит дрейф. Байты двух файлов без VPN не изменились.

**Образы** — шесть отдельных на общем base, в образ `devbox` не зашит ни один VPN-компонент (только стартовый барьер в entrypoint): `ghcr.io/governetics/g9s-devbox-vpn-{base,router,route-init,openvpn,cpyvpn,dummy}`; dummy предназначен только испытательному стенду и в релизе не публикуется. До публикации — локальная сборка `scripts/vpn-build-images.sh`.

**Статус (2026-12-16, этап A, после двух fix-round по трём волнам ревью).** Доказано: статические пробы набора P3V на macOS (полный прогон: 2044 PASS / 0 FAIL / 14 NOT PROVEN с поимёнными причинами, 379 мутаций отвергнуты; перечень «не доказано» сверен с проверенным списком, как в CI; локальный скан секретов чист), пробы в настоящих контейнерах linux/arm64 из построенных образов (запись in place поверх bind-mount, readback kill-switch на настоящем nftables, материал сертификатов настоящего OpenVPN, таймаут подключения, валидация полного набора до драйвера), сборка и smoke образов linux/arm64, регрессия P1–P3 без отказов. **Не доказано:** всё, что требует реального netns, TUN и туннеля на узле — барьер на настоящих маршрутах, маршрутизация, DNS через туннель, kill-switch на ядре узла, OTP, восстановление после перезагрузки узла, сборка linux/amd64. Включать `with-vpn` на рабочей установке до зелёного испытательного стенда нельзя. Процедуры — [runbook P3V](docs/runbooks/p3v-vpn.md); граница доказанного — [validation report P3V](docs/validation/p3v-vpn.md); решение и принятые поправки — [D-004](docs/architecture/decisions/D-004-transparent-policy-routing-vpn-sidecar.md). Поставка варианта с VPN через панель — P5.

**Именованные пределы** — [runbook P3V](docs/runbooks/p3v-vpn.md) §15 и §7a: без hitless reload; compose apply не транзакционен; откат — ручная процедура; Source-ACL авторизует контейнер, а не процесс; удалённая auth не обещается; правильность политики держится только роутером; клиентский data-plane — только TCP (UDP отклоняется, кроме DNS-модуля роутера и точечного pinhole к VPN-серверу); остаточное окно FORWARD при crash/recreate роутера измеряется на стенде; в поставке через панель рост набора меняет файловые ключи существующих sidecar'ов (не доказано, P5).

## Быстрый старт (P1, local CLI)

Это локальный вариант (`standalone`): команды выполняются на самом узле. Ставите через панель governetics — следуйте вместо этого [runbook Path A](docs/runbooks/path-a-panel.md).

Краткая версия; полная процедура, отказные ветки, ротация ключей и переносимость — в [operator runbook](docs/runbooks/p1-local-core.md).

```
cp .env.example .env   # заполнить: host path, UID/GID, публичные SSH-ключи, bind/port, limits + три обязательных ключа P3 (SMB/WebDAV bind и порт WebDAV)
set -a; . ./.env; set +a   # trusted loader: экспортировать СВОЙ только что заполненный .env (подробнее — runbook §2.1)
sudo bash scripts/host-prep.sh --path "$DEVBOX_HOST_PATH" --uid "$DEVBOX_UID" --gid "$DEVBOX_GID"   # создаёт и проверяет пять верхних корней host-дерева (идемпотентно, ничего не удаляет) — runbook P1 §3
docker compose --env-file .env -f deploy/compose.yml up -d --build devbox
ssh -p "$DEVBOX_SSH_PORT" "dev@$DEVBOX_SSH_BIND"    # DEVBOX_SSH_BIND — адрес узла, где публикуется SSH-порт devbox (из LAN подключаются напрямую); в примере .env — 10.0.0.100:2222; key-only; SFTP — тем же endpoint
```

Ротация ключей = правка `.env` + `up -d --force-recreate devbox` (plain `restart` не перечитывает `.env`); доверенная поверхность — только центральный список; файл входа в домашнем каталоге не даёт доступа — sshd читает только центральный список, `AuthorizedKeysCommand` не используется (второй канал входа отключён).

Файловый обмен P3 (`samba`, `sftpgo`) в этот quickstart не входит: sibling-сервисы уже объявлены в `deploy/compose.yml` (локальный вариант; шаблон панели — `deploy/compose.panel.yml`) и требуют двухфазной установки по [runbook P3](docs/runbooks/p3-file-exchange.md); для одного ядра выполните ту же команду `up` с именем сервиса `devbox`.

## Как открыть окно VS Code с подключением к devbox (предпосылки и открытие)

Предпосылки:

- **Сервер:** развёртки из быстрого старта (P1) достаточно — дополнительных серверных шагов для VS Code не нужно: VS Code Server и extensions ставит сам desktop-клиент при подключении; в образе их нет.
- **Клиент:** extension **Remote - SSH** (`ms-vscode-remote.remote-ssh`) и алиас в `~/.ssh/config`. Доступ извне — напрямую по проброшенному оператором внешнему порту публичного адреса узла (на этом инстансе значения заданы в конфигурации оператора и в репозиторий не публикуются; без jump; из LAN тот же публичный порт работает — hairpin, то есть доступ к внешнему адресу и из самой LAN). Минимальный блок (плейсхолдеры — из доверенного конфига оператора; правило общее: внешний порт ≠ 22, ключ хоста закреплять только после сверки fingerprint):

  ```sshconfig
  Host g9s-devbox
      HostName <публичный адрес>
      Port <внешний порт>        # не 22
      User dev
      IdentityFile <путь к ключу>
      IdentitiesOnly yes
      StrictHostKeyChecking yes
  ```

- **Значения плейсхолдеров:** адрес, внешний порт и путь к ключу выдаёт оператор инстанса тому, кто подключается; для этого инстанса они записаны в SSH-конфигурации оператора (не публикуются).
- **Проброс на маршрутизаторе:** доступ извне предполагает, что на маршрутизаторе перед узлом уже выполнен проброс внешнего порта (≠ 22) на `DEVBOX_SSH_BIND:DEVBOX_SSH_PORT` узла — процедура и проверки описаны в [runbook P2 §1.3](docs/runbooks/p2-vscode-agents.md); выполняет тот, кто администрирует маршрутизатор.
- **Связка ключей:** `IdentityFile` на клиенте должен соответствовать одному из публичных ключей, записанных в `DEVBOX_AUTHORIZED_KEYS` (`.env` локального варианта либо настройки проекта в панели).

- Запись ключа хоста в `~/.ssh/known_hosts` (fingerprint `SHA256:e1eLio7qLntnO75+XJa8gBj2zPHzUXTEutRmA8/gtwU` — сверять до первого входа), user settings (`remote.SSH.defaultExtensions`, `remote.SSH.remotePlatform`) и запасной вариант через jump — [runbook P2 §1.3](docs/runbooks/p2-vscode-agents.md).

Открытие. Терминальный путь (документированная опция; на macOS команда `code` доступна после `Shell Command: Install 'code' command in PATH` в Command Palette):

```
code --new-window --remote ssh-remote+g9s-devbox /var/lib/devbox/workspaces
```

GUI-путь: Command Palette → `Remote-SSH: Connect to Host...` → `g9s-devbox`, затем открыть папку `/var/lib/devbox/workspaces`.

Работать нужно в окне **одного репозитория** — `/var/lib/devbox/workspaces/<зона>/<репозиторий>`, а не в корне `workspaces/` (корень — только чтобы посмотреть раскладку). Карта каталогов и правила, по которым она не превращается в свалку, — [runbook раскладки `workspaces/`](docs/runbooks/workspaces-layout.md).

## Целевые возможности

- **Сделано (P1/P2):** один основной `devbox` runtime с непривилегированным пользователем и client-managed VS Code Server.
- **Сделано (P2):** агентское ПО обновляется само (Amendment A-2 к D-001, 2026-12-01): extensions ставит desktop-клиент Remote-SSH при подключении (`remote.SSH.defaultExtensions`) и обновляет Marketplace; standalone CLI Claude Code/OpenCode — one-time установка официальным установщиком в persistent home, дальше обновляется самим инструментом (standalone Claude Code необязателен — установщик недоступен с адреса узла по региональному признаку, см. статус P2); системный образ несёт только ядро P1 плюс два встроенных диагностических скрипта (без agent CLI, манифестов и блокировщиков обновлений).
- **Сделано (P1):** host bind-mount состояние, переживающее recreate; переживание removal/redeploy с тем же host-path — цель (P6, не реализовано).
- **Сделано (P3):** общий сетевой export `home/` + `workspaces/` с единым численным UID/GID — sibling SFTPGo (WebDAV) и Samba (SMB) рядом с `devbox`; `system/` и `services/` не экспортируются; SFTP остаётся у OpenSSH — SFTP-контур SFTPGo включаться не будет. Единый владелец не означает единых режимов создания файлов: SMB `0664/0775`, WebDAV и OpenSSH SFTP `0644/0755`.
- **Цель (P5, не реализовано):** постоянный WebDAV через g9s-edge (существующий внешний reverse proxy: терминирует public HTTPS и маршрутизирует WebDAV — [vision](docs/architecture/vision.md)) с edge-only backend allowlist.
- **Сделано в коде, не доказано в runtime (P3V, этап A — 2026-12-16):** transparent policy routing исходящего трафика `devbox` через отдельный `router` с default DIRECT и per-network VPN sidecar'ами (corp1/corp2/egress); без новых host-published портов; входящие SSH/SMB не затрагиваются; четыре compose-варианта из одного canonical source ([D-004](docs/architecture/decisions/D-004-transparent-policy-routing-vpn-sidecar.md)). Испытательный стенд и real-env — впереди; рабочая установка работает без VPN.
- **Цель (за пределами P3, не реализовано):** Samba на стандартном TCP/445 на отдельном хосте.

**Важно:** сетевой export включает secrets-bearing home, включая agent credentials и auth-state. Это осознанно принятый single-operator риск; служебные SSH/service state в export не входят.

## Документация

- [Текущее состояние as-is](docs/architecture/architecture.md)
- [Целевая архитектура](docs/architecture/vision.md)
- [План реализации и приёмочная матрица](docs/project/implementation-plan.md)
- [Runbook оператора P1](docs/runbooks/p1-local-core.md)
- [Validation report P1](docs/validation/p1-local-core.md)
- [Runbook оператора P2](docs/runbooks/p2-vscode-agents.md)
- [Validation report P2](docs/validation/p2-vscode-agents.md)
- [Runbook оператора P3](docs/runbooks/p3-file-exchange.md)
- [Validation report P3](docs/validation/p3-file-exchange.md)
- [Runbook Path A — поставка через панель governetics](docs/runbooks/path-a-panel.md) · [Validation report Path A](docs/validation/path-a-panel.md)
- [Runbook P3V — transparent policy routing и VPN sidecar'ы](docs/runbooks/p3v-vpn.md) · [Validation report P3V](docs/validation/p3v-vpn.md)
- [Runbook — раскладка `workspaces/`: карта рабочего места](docs/runbooks/workspaces-layout.md)
- [Validation report — WebDAV через g9s-edge](docs/validation/webdav-edge.md)
- ADR:
  - [D-001 — runtime и жизненный цикл](docs/architecture/decisions/D-001-runtime-devbox.md)
  - [D-002 — persistent state и поставка](docs/architecture/decisions/D-002-sostoyanie-i-postavka.md)
  - [D-003 — файловый обмен](docs/architecture/decisions/D-003-failovyi-obmen.md)
  - [D-004 — transparent policy routing и VPN sidecar'ы](docs/architecture/decisions/D-004-transparent-policy-routing-vpn-sidecar.md)
- [Индекс решений](docs/architecture/decisions/decisions-log.md)
- [Архитектурный CHANGELOG](docs/architecture/CHANGELOG.md)
- [Backlog](docs/project/backlog.md)

## Границы MVP

Не входят Microsoft Tunnel/Azure Relay, code-server, browser IDE, собственный UI, публичные SFTPGo WebClient/WebAdmin, второй SFTP-контур SFTPGo и мультитенантная изоляция. Restart/recreate сохраняет данные, но не обещает продолжение in-flight задач. Persistence не заменяет backup; защита от произвольного tamper со стороны host-root не заявляется.
