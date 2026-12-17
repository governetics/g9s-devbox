# g9s-devbox — целевая архитектура MVP

**Статус:** ратифицированная to-be архитектура. Реализован и проверен P1 local core (2026-11-17); P2 реализован и принят (gate 2026-12-03); P3 реализован, проверен на тестовом стенде и переведён в live (2026-12-07); P4–P6 — цель этого документа; P3V — этап A-2 реализован (2026-12-16), стенд закрыт, real-env исполнен на рабочей установке (2026-12-17; [validation report P3V](../validation/p3v-vpn.md)); текущее фактическое состояние — [architecture.md](architecture.md). Детали и отвергнутые альтернативы — [D-001](decisions/D-001-runtime-devbox.md), [D-002](decisions/D-002-sostoyanie-i-postavka.md), [D-003](decisions/D-003-failovyi-obmen.md), [D-004](decisions/D-004-transparent-policy-routing-vpn-sidecar.md).

## Назначение

Однопользовательская контейнерная среда удалённой разработки под управлением governetics. Основной доступ — официальный desktop VS Code через Remote-SSH по LAN/VPN. Claude Code и OpenCode выполняются на удалённой стороне. Workspace, пользовательское состояние и идентичность сервисов переживают recreate и снятие проекта с узла при повторном deploy с тем же host-path.

## Внешние платформы и термины

- **Governetics Path A** — панель получает compose-шаблон операторского проекта, доставляет объявленные `envs`/files, переписывает image на digest (для образов с маршрутом; ссылка devbox задаётся ключом с digest — D-002, Amendment A-2) и запускает compose на узле. Снятие проекта выполняет `down -v --remove-orphans`; bind-path на хосте не является named volume. Конкретный configure/recreate и removal контракт подтверждается real-env.
- **g9s-edge** — существующий внешний reverse proxy: терминирует public HTTPS и маршрутизирует WebDAV на backend `адрес:порт`. Его размещение, source IP и forwarded-header настройка — operator inputs, а не предположение devbox.
- **g9s-mediapump** — соседний действующий продукт, чей SFTPGo/Samba config использован как проверенный референс. Его работоспособность не заменяет приёмку devbox.
- **Host-prep** — версионированный скрипт/runbook этого продукта, запускаемый до `up` оператором либо агентом с явно выданным host/root доступом; не фоновый сервис.

## Целевая топология

```text
Desktop VS Code ──SSH──► devbox ──► VS Code Server / Claude Code / OpenCode / git
                           │
SFTP client ───────SSH/SFTP┘
                           │
Browser/client ─HTTPS─► g9s-edge ─HTTP─► sftpgo WebDAV
                           │
Finder/Explorer ─SMB 445─► samba
                           │
             Общий host root: home + workspaces + system + services

[with-vpn variant, P3V — код A-2 реализован, стенд закрыт, real-env исполнен 2026-12-17; as-is — architecture.md, раздел «VPN»]
devbox ──vpn-transit (static IP у обоих участников)──► router (mihomo TUN) ──► DIRECT (default)
                              ├── vpn-corp1 ──► corp1
                              └── vpn-corp2 ──► corp2
```

Три sibling-сервиса не делят PID namespace. SFTPGo и Samba не устанавливаются внутрь `devbox`; их сбой не меняет модель `tini + sshd` основной среды.

## Компоненты

| Компонент | Ответственность | Кто владеет lifecycle/version |
|---|---|---|
| `devbox` | SSH/SFTP, shells, git, VS Code remote runtime, агенты; в VPN-варианте — клиент `g9s-vpn` и стартовый барьер | `tini` + sshd; system image несёт только ядро — agent CLI в образ не входит (Amendment A-2 к D-001, 2026-12-01) |
| VS Code Server | Remote extension host и remote tooling | Desktop VS Code устанавливает/обновляет |
| Extensions | Claude Code/OpenCode VS Code integrations | Desktop client (Remote-SSH) ставит при подключении и обновляет Marketplace; версии не закреплены (Amendment A-2 к D-001, 2026-12-01) |
| Claude Code | Interactive CLI/extension и длительные `--bg` tasks | Native supervisor для background |
| OpenCode | Interactive CLI/extension и native per-user service | Native on-demand service |
| `sftpgo` | Постоянный WebDAV; virtual users и service state | Отдельный compose service |
| `samba` | Нативная SMB-шара `/export` | Отдельный compose service, TCP/445 |
| `router` (P3V) | Transparent policy routing egress `devbox`; default DIRECT | Отдельный compose service, mihomo TUN; static IP на `vpn-transit` |
| `route-init` (P3V) | Постоянный хранитель default route/SSH return path/readiness `devbox`; сам ждёт роутер и возвращается после подмены netns | `network_mode: service:devbox`, `NET_ADMIN`, `restart: unless-stopped`, команда `keep`, healthcheck `status` |
| `vpn-<profile>` (P3V) | Один туннель и один listener на сеть (corp1/corp2/egress) | Per-driver immutable image; default-REJECT, kill-switch, own egress |
| `g9s-edge` | Public HTTPS и маршрутизация WebDAV | Внешний существующий проект |

## Persistent state

Единый обязательный `DEVBOX_HOST_PATH` монтируется в devbox как `/var/lib/devbox`.

| Область | Содержимое | Сетевой export |
|---|---|---|
| `home/` | Полный `$HOME`: VS Code Server/extensions/settings, Claude/OpenCode config/state/auth | Да, осознанно secrets-bearing |
| `workspaces/` | Рабочие проекты | Да |
| `system/` | SSH host keys, UID/state-schema marker | Нет |
| `services/` | SFTPGo DB (users, allowlist) и Samba passdb/state. P3V `standalone`: `services/vpn/manifests/`, `<id>/driver/` и `route-init/` state; Path A: манифесты/config/credentials живут файлами панели, в host-дереве остаётся только `services/vpn/route-init/` state | Нет |

Samba получает только `home/` и `workspaces/` как `/export/home` и `/export/workspaces`; единая шара публикует `/export`. SFTPGo получает аналогично ограниченные binds. OpenSSH SFTP не ограничен этим export-контуром и действует в рамках Unix permissions `dev`; для `dev` read/write/traverse `system/` запрещены и проверяются отдельной пробой.

Named volumes для переживаемого состояния не используются. Версионированный host-prep вызывается оператором либо агентом с host/root доступом и создаёт производные каталоги до `up` в `standalone`; `create_host_path:false` и `${KEY:?…}` делают ошибки конфигурации громкими. В Path A манифесты и credentials доставляет панель без host-prep `--with-vpn`; единственное исключение `create_host_path:true` — bind состояния `route-init`, каталог которого создаёт движок при старте контейнера. Свежая установка начинается базовым вариантом без VPN.

## Identity и права

- Агенты и пользовательские процессы работают под настраиваемым `DEVBOX_UID:DEVBOX_GID`.
- UID/GID фиксируются root-owned marker при первичной инициализации; смена требует явной миграции.
- SFTPGo использует arbitrary numeric user; Samba — numeric uid/gid + force user/group.
- Host-side/deploy preflight сверяет source и effective Samba identity с marker без монтирования `system/` в Samba.
- Центральный root-owned authorized_keys — единственный SSH login trust-channel; user-home и host-file не создают независимого доступа. Список — **runtime-материализация, не persistent state**: authority — env `DEVBOX_AUTHORIZED_KEYS`, каждый старт атомарно пересоздаёт файл в `/etc/ssh/devbox/authorized_keys` (root:root 0755/0644, ephemeral-слой контейнера, читаемый `dev` — OpenSSH читает его под identity целевого пользователя); в persistent-дереве он не хранится. Agent forwarding лишь использует локальный agent внутри уже аутентифицированной SSH-сессии.
- LLM login выполняется внутри devbox; auth-state сохраняется в home. Git/LLM secrets не записываются в VCS.

## Сетевые поверхности

| Поверхность | Публичный путь | Ограничения |
|---|---|---|
| Remote-SSH + OpenSSH SFTP | Настраиваемый host bind/port → devbox SSH | Key-only, непривилегированный `dev` |
| WebDAV | Client HTTPS → g9s-edge → HTTP backend | SFTPGo global allowlist: edge + loopback + internal admin sources; non-edge denied |
| SMB | LAN/VPN → TCP/445 | Одна шара `/export`; `wide links=no`, `follow symlinks=yes` — внутренние ссылки работают, escape запрещён |
| SFTPGo SFTP | Не публикуется | Выключен |
| SFTPGo WebClient | Не используется | Не входит в контракт MVP |
| SFTPGo WebAdmin/REST | Не публикуются на host | Internal-only bootstrap/rotation через loopback или SSH LocalForward |
| OpenCode web/API | Не публикуется на host | Native user-local socket/listener допускается; public port запрещён |
| Router и VPN sidecar listeners (P3V) | Не публикуются на host | Router слушает только `devbox` на internal `vpn-transit`; sidecar — только router на internal `proxy-<profile>`; sidecar egress — kill-switch |

Backend edge → SFTPGo остаётся HTTP — это названный внутренний hop. Доступ к home через SMB/WebDAV означает доступ к agent credentials и другим секретам пользователя; риск принят для single-operator контура.

## Обновления и жизненный цикл

- Системный образ несёт только ядро (слой P1 + entrypoint'ы probe/git smoke) и обновляется пересборкой; agent CLI в образ не входит (Amendment A-2 к D-001, 2026-12-01).
- Standalone CLI живут в persistent home: one-time установка официальным установщиком, дальше обновляет сам инструмент; rollback image не откатывает home (Amendment A-2 к D-001, 2026-12-01).
- VS Code Server обновляется desktop-клиентом независимо; rollback image не откатывает server.
- Extensions ставит desktop-клиент при подключении (`remote.SSH.defaultExtensions`) и обновляет Marketplace; версии не закреплены (Amendment A-2 к D-001, 2026-12-01).
- Интерактивные turn/terminal при IDE close и SSH disconnect не имеют априорной гарантии продолжения.
- Restart/recreate сохраняет данные, но останавливает процессы и in-flight работу.
- Persistence не равна backup; host disk loss и live inconsistent SQLite copy не покрываются MVP-конструкцией.

## Non-goals MVP

- Microsoft Tunnel, Azure Relay, code-server, browser IDE и собственный UI.
- SFTPGo WebClient/WebAdmin как публичные поверхности; второй SFTPGo SFTP-контур.
- WebDAV/Samba внутри основного devbox-контейнера.
- Мультитенантная изоляция и per-person Unix ownership на общем export.
- Автоматическое продолжение in-flight задач через restart/recreate.
- Автоматический backup/DR без отдельной реализации и проверки.
- Публикация непредусмотренных портов, `docker.sock` и секреты host home.
- DinD; mihomo/TUN внутри `devbox`; host `docker.sock` в `devbox`.
- Собственный VPN UI или mihomo dashboard как второй источник конфигурации; compose `profiles` как enable/disable-механизм.
- Transparent policy как per-process authorization boundary: policy выбирает назначение, а не процесс.

## Доказательство

Целевая архитектура не считается работоспособной по документу или `converged`. Вертикальные фазы, владельцы real-env действий, credentials и обязательные local/remote/removal испытания — [implementation-plan.md](../project/implementation-plan.md).
