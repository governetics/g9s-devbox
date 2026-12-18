# g9s-devbox

Контейнерная среда удалённой разработки под управлением governetics (контур управления: его панель получает compose-шаблон проекта, доставляет объявленные envs/files и запускает compose на узле — Path A, Configure/Deploy/Reapply; см. [vision](docs/architecture/vision.md)). Целевой контур: официальный desktop VS Code через Remote-SSH, Claude Code и OpenCode на удалённой стороне, постоянные workspace/state и файловый обмен через OpenSSH SFTP, HTTPS WebDAV и SMB.

## Статус

**P1 local core реализован и проверен на Linux-узле (2026-11-17).** Работают и доказаны real-env пробами: один контейнер `devbox` (`tini` + sshd), host-prep, persistent state/identity, central-only authorized_keys, seed-only host keys, SSH/SFTP под непривилегированным `dev`. Итог приёмки — V01–V18 «доказано» в [validation report](docs/validation/p1-local-core.md).

**P2 реализован и принят: приёмка фазы (gate) подтверждена оператором 2026-12-03.** Desktop VS Code через Remote-SSH; VS Code Server — client-managed (ставится и обновляется desktop-клиентом при подключении, а не образом) в persistent home; extensions (`anthropic.claude-code`, `sst-dev.opencode`) ставит сам Remote-SSH при подключении (`remote.SSH.defaultExtensions`) и обновляет Marketplace; standalone CLI — one-time установка официальным установщиком в persistent home (OpenCode установлен; standalone Claude Code необязателен — установщик недоступен с адреса узла по региональному признаку); образ = ядро P1 + два встроенных диагностических скрипта: read-only probe (только читает состояние) и bounded-write git smoke (создаёт тестовый git-репозиторий в workspaces). Базовая система не самообновляется — образ и системные пакеты обновляются только пересборкой (runbook P2 §4). Отчёт — [validation report P2](docs/validation/p2-vscode-agents.md), процедуры — [runbook P2](docs/runbooks/p2-vscode-agents.md).

**P3 реализован, проверен на тестовом стенде Linux-узла и переведён в live 2026-12-07.** Рядом с `devbox` работают два sibling-сервиса из одного canonical compose model: `samba` (SMB, одна шара `/export`) и `sftpgo` (WebDAV). Экспортируются только `home/` и `workspaces/`; `system/` и `services/` — нет. SFTP остаётся у OpenSSH — SFTP-контур SFTPGo включаться не будет. Host-side preflight локального варианта сверяет identity и mounts с root-owned marker и останавливает только расходящийся writer. Доказано real-env: SMB/WebDAV/OpenSSH SFTP (CLI-клиенты), export-граница, allowlist, произвольный численный UID/GID, restart/recreate persistence, security mutation `wide links`; на live-переходе `devbox` не пересоздан (его effective config не изменился). Finder GUI-проверка SMB — за оператором, не засчитана; reconnect VS Code после recreate — тоже за оператором. Отчёт — [validation report P3](docs/validation/p3-file-exchange.md), процедуры — [runbook P3](docs/runbooks/p3-file-exchange.md).

**Два способа поставки (2026-12-07).** Тот же контур ставится из одной canonical compose model двумя способами — это ось доставки, не ось топологии: каждому способу соответствуют файл без VPN и файл с VPN (см. [«Варианты с VPN»](#варианты-с-vpn-p3v)). **Через панель governetics (Path A):** панель получает compose-шаблон, доставляет переменные и оба конфига файловых сервисов с паролями и сама запускает Compose на узле — оператор на хост по SSH не заходит; рабочая установка переведена через панель 2026-12-08, без захода на хост; доказательства и пределы — [validation report Path A](docs/validation/path-a-panel.md). **Локально (`standalone`):** `docker compose` на узле с `.env` оператора, host-подготовкой и host-side preflight. Образ `devbox` для панели публикуется CI в GHCR (`ghcr.io/governetics/g9s-devbox`, тег версии `vX.Y.Z`; первый выпуск — `v0.1.0`, 2026-12-08) и закрепляется в настройках проекта ссылкой с digest. Процедуры — [runbook Path A](docs/runbooks/path-a-panel.md).

**Остальное pending, не обещано:** реальные LLM-задачи (P4); выделенный узел и lockout recovery/положительный контроль persistent global allowlist (P5); removal/redeploy и backup (P6). Постоянный WebDAV через g9s-edge уже доставлен на рабочей установке 2026-12-15. Их упоминания в этом README и в [vision](docs/architecture/vision.md) — цель, а не текущая функциональность, если статус явно не говорит обратное.

**P3V — этап A-2 реализован 2026-12-16; стенд двух поставок закрыт по последним журналам; real-env исполнен 2026-12-17:** постоянный `route-init`, поставка Path A файлами панели, управление через роутер и клиент `g9s-vpn` реализованы по Amendment'ам A-5…A-18. Стенд нашёл четырнадцать дефектов, настоящее окружение — ещё два (№15, №16), все исправлены с пробами и мутациями. Реестр сценариев стенда исполнен на обоих узлах: 21 итоговых PASS на первом узле (поставка панелью) и 9 на втором (локальная поставка); FAIL на первом узле не осталось (ложный FAIL S-M20-C2 пачки M10 был дефектом cleanup самого стенда — в M11 PASS 28/28), NOT PROVEN — шаги другой поставки и соло-шаги вне панели. Поимённая таблица — [validation report](docs/validation/p3v-vpn.md) §0.3. Решением оператора рабочая установка переведена на вариант с VPN: оба настоящих профиля (OpenVPN `tap` и cpyvpn с кодом) доказаны пробами — [validation report](docs/validation/p3v-vpn.md) §0.6; раздел [«Варианты с VPN»](#варианты-с-vpn-p3v).

Репозиторий опубликован: `https://github.com/governetics/g9s-devbox.git`; фазы P1–P3 — в этом репозитории; образ `devbox` публикуется workflow в GHCR (`v0.1.0`), рабочая установка переведена через панель ([validation report Path A](docs/validation/path-a-panel.md)).

## Варианты с VPN (P3V)

**Что это.** В вариантах с VPN весь исходящий трафик `devbox` уходит на отдельный `router` (mihomo TUN): unmatched — DIRECT, объявления по домену или CIDR — в per-network sidecar `vpn-<profile>`. Правила живут только в роутере; sidecar решений не принимает. Единственный внешний DNS upstream `devbox` — роутер; оба члена transit-сети имеют статические адреса (`VPN_ROUTER_TRANSIT_IP`, `VPN_DEVBOX_TRANSIT_IP`), чтобы возврат демона не создавал коллизию адреса роутера. Входящие SSH/SMB не заворачиваются в VPN: conntrack возвращает ответы SSH через прежний gateway, а `rp_filter` устройства исходного шлюза задаётся нестрогим при создании netns и проверяется `route-init` и барьером. **Постоянный** `route-init` переставляет default route, пишет readiness, следит за ним и сам возвращается после перезапуска `devbox`; `sshd` не стартует до свежего readback. Весь набор валидируется до запуска любого туннеля. Оператор управляет профилями и вводит код командой `g9s-vpn` из SSH-сессии `devbox`; в локальной установке допустим `docker exec -it` с той же командой.

**Четыре compose-варианта из одной модели** — две топологии по двум способам доставки:

| Топология \ доставка | локально (`.env` оператора) | панель (Path A) |
|---|---|---|
| без VPN | `deploy/compose.yml` (`standalone`) | `deploy/compose.panel.yml` (`panel`) |
| с VPN | `deploy/compose.vpn.yml` (`with-vpn`) | `deploy/compose.vpn.panel.yml` (`with-vpn-panel`) |

Ни один из четырёх файлов не редактируется вручную: `deploy/render.py` материализует их из `deploy/compose.model.yml`, профильные части модели генерирует `deploy/vpn/profiles.py`; `--check` обеих утилит ловит дрейф. Байты двух файлов без VPN не изменились. В `standalone` манифесты и входы драйвера переносятся вслепую в root-only host-bundle (`bundle.py`); в Path A их доставляют файлы проекта панели (`vpn-manifest-*`, `vpn-driver-*`, `vpn-cred-*`) через форму или `panel-push.py`. Состояние `route-init` в Path A создаёт движок при старте сервиса; host-юнита восстановления нет.

**Образы** — шесть отдельных VPN-образов на общем base: `ghcr.io/governetics/g9s-devbox-vpn-{base,router,route-init,openvpn,cpyvpn,dummy}`; dummy предназначен только стенду и в релизе не публикуется. В образ `devbox` добавлены стартовый барьер и клиент `/usr/local/bin/g9s-vpn`, но не VPN-драйверы/mihomo. До публикации — локальная сборка `scripts/vpn-build-images.sh`.

**Статус (2026-12-17, этап A-2; стенд закрыт, real-env исполнен).** Полный набор на рабочей станции после исправлений стенда (`A2-INT-suite-full-18.log`): **3533 PASS / 0 FAIL / 15 NOT PROVEN / 645 отвергнутых мутаций**; тот же набор на узле от root — **3554 / 0 / 15 / 642** (`stand-acer/27b-node-suite-root.log`); P1 — 145 мутаций, P2 — 84, P3 — 0 отказов / 16 NOT PROVEN / 642 (`A2-INT-p{1,2,3}-stand-fixes-13.log`). Стенд двух поставок закрыт по последним журналам; поимённый срез — [validation report](docs/validation/p3v-vpn.md) §0.3. На первом узле (проект панели) итоговые PASS: S-M14-05/06/G1/P1/P2, S-M15-B1/B3/B7/P1, S-M20-C1, C2–C8, P1, P2, R1, R2 (поставка VPN панелью, барьер/readback на настоящем netns, SSH с VPN, ввод кода через настоящий терминал, рост набора, аварийный возврат, staged rollback, `original-lost`, свежие деревья, изоляция credentials, одна попытка OTP с двух терминалов). На втором узле (локальная поставка) стек поднялся по README с первого старта, шесть readback истинны; PASS: S-M14-05, S-M15-B6, S-M15-B7, S-M20-C2–C5, C7, C8; NOT PROVEN — панельные шаги S-M15-B1/B2, S-M20-C1 (исполнены на первом узле) и S-M15-B4. Перезапуск демона доказан: имитация перезагрузки через панель — S-M20-C1 PASS 8/8; настоящая перезагрузка узла доказана для локальной поставки дважды, на финальных образах (`stand-acer/25-reboot.log` и повтор `25b-reboot.log`, 17 PASS / 0 FAIL: ssh через 55 с, `devbox` здоров через 65/66 с, хранитель — тот же контейнер, `starting sshd` один раз). Стенд нашёл четырнадцать дефектов, включая свежесть readiness, строгий `rp_filter`, поиск программы драйвера в PATH, статический адрес `devbox` в transit-сети, затирание причины поздним `disconnect`, ложный `failed` при сиротстве, буферизацию строк результата хранителя и `original-lost` — отказ при удалённых записях состояния, который больше не трогает маршруты и не рвёт SSH; все исправлены с пробами. **Не доказано:** сценарии без последнего RESULT PASS (текущие NOT PROVEN названы в отчёте), настоящая перезагрузка узла для поставки панелью; для настоящего профиля cpyvpn — истечение сессии, detach/reattach, fail-closed и повторное подключение после перезапуска сайдкара или перезагрузки узла, имена его DNS. Real-env рабочей установки исполнен 2026-12-17 решением оператора: оба настоящих профиля `up` одновременно, вход с кодом — до `up` ([validation report](docs/validation/p3v-vpn.md) §0.6). Процедуры — [runbook P3V](docs/runbooks/p3v-vpn.md); граница доказанного — [validation report P3V](docs/validation/p3v-vpn.md); решения — [D-004, Amendment'ы A-1…A-18](docs/architecture/decisions/D-004-transparent-policy-routing-vpn-sidecar.md).

**Именованные пределы** — [runbook P3V](docs/runbooks/p3v-vpn.md) §15 и §7a: без hitless reload; compose apply не транзакционен; откат ручной; Source-ACL авторизует контейнер, не процесс; удалённая auth не обещается; правильность политики держится только роутером; клиентский data-plane только TCP; Path A не доставляет отдельные/двоичные файлы драйвера и не показывает журналы контейнеров; VPN-вариант не первым на девственном дереве; маршрут реестра доказывается после публикации; хранитель не перечитывает `rp_filter` в KEEP; для cpyvpn `otp: true` означает второй фактор — Dynamic ID либо вопрос шлюза, называющий OTP; текст неузнанного вопроса в журнал не попадает.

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

## Переезд репозитория на devbox

Рабочая копия репозитория переезжает с локальной машины разработчика на devbox копией каталога как есть — история, ветви, stash, рабочие деревья, неотслеженные файлы. Процедура для агентов — скилл [`repo-migration`](.agents/skills/repo-migration/SKILL.md): инвентарь исходника, предполёт цели, копия `rsync` через shell на узле, сверка, перепривязка рабочих деревьев, доступ к git-хосту, переход рабочей копии; по решению оператора — материалы сессий Claude Code. До явного «Го» оператора скилл ничего не записывает. Предпосылки: shell на узле с `rsync` и пользователем, чей uid совпадает с владельцем `workspaces/`; SSH-алиас devbox.

Как дать скилл агенту в своей среде (каталог `.agents/skills/` — по [открытой спецификации скиллов](https://agentskills.io/specification)):

- среды, читающие `.agents/skills/` (OpenCode, Codex CLI, Cursor, Gemini CLI, GitHub Copilot и другие — по их документации на 2026-12-17), находят скилл сами, когда агент работает в клоне этого репозитория; чтобы пользоваться им из другого репозитория, поставьте скилл пользователю — копией или симлинком в `~/.agents/skills/repo-migration`;
- Claude Code читает только `.claude/skills/`, и в репозитории лежит симлинк `.claude/skills/repo-migration` на пакет — в клоне репозитория Claude Code находит скилл сам (команда `/repo-migration`); если симлинк недоступен (архив GitHub, файловая система без поддержки симлинков), укажите агенту путь к файлу (`@.agents/skills/repo-migration/SKILL.md`);
- в остальных средах — дайте агенту прочитать `SKILL.md`.

Границы скилла: репозиторий перевозится только через shell на узле (иной путь не сделан); LFS, подмодули и частичные клоны только обнаруживаются, их перенос — отдельное решение; сессии переносятся только у Claude Code.

## Целевые возможности

- **Сделано (P1/P2):** один основной `devbox` runtime с непривилегированным пользователем и client-managed VS Code Server.
- **Сделано (P2):** агентское ПО обновляется само (Amendment A-2 к D-001, 2026-12-01): extensions ставит desktop-клиент Remote-SSH при подключении (`remote.SSH.defaultExtensions`) и обновляет Marketplace; standalone CLI Claude Code/OpenCode — one-time установка официальным установщиком в persistent home, дальше обновляется самим инструментом (standalone Claude Code необязателен — установщик недоступен с адреса узла по региональному признаку, см. статус P2); системный образ несёт только ядро P1 плюс два встроенных диагностических скрипта (без agent CLI, манифестов и блокировщиков обновлений).
- **Сделано (P1):** host bind-mount состояние, переживающее recreate; переживание removal/redeploy с тем же host-path — цель (P6, не реализовано).
- **Сделано (P3):** общий сетевой export `home/` + `workspaces/` с единым численным UID/GID — sibling SFTPGo (WebDAV) и Samba (SMB) рядом с `devbox`; `system/` и `services/` не экспортируются; SFTP остаётся у OpenSSH — SFTP-контур SFTPGo включаться не будет. Единый владелец не означает единых режимов создания файлов: SMB `0664/0775`, WebDAV и OpenSSH SFTP `0644/0755`.
- **Сделано (P5, 2026-12-15):** постоянный WebDAV через g9s-edge с edge-only backend allowlist на рабочей установке; lockout recovery и положительный контроль выключенного allowlist остаются открытыми пробами ([validation report](docs/validation/webdav-edge.md)).
- **Реализовано в коде A-2, доказано на стенде и в real-env (P3V — 2026-12-17):** transparent policy routing исходящего трафика `devbox` через отдельный `router` с default DIRECT и per-network VPN sidecar'ами; постоянный `route-init`; управление `g9s-vpn`; поставка локально и файлами панели; четыре compose-варианта из одного canonical source ([D-004](docs/architecture/decisions/D-004-transparent-policy-routing-vpn-sidecar.md)). Стенд двух поставок закрыт; решением оператора рабочая установка работает на варианте с VPN с двумя настоящими профилями ([validation report](docs/validation/p3v-vpn.md) §0.6).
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
- [Скилл для агентов — переезд репозитория на devbox](.agents/skills/repo-migration/SKILL.md)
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
