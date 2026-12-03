# Validation report — P2 desktop VS Code и агентские инструменты (g9s-devbox)

**Даты:** 2026-12-01 – 2026-12-02 · **Gate:** 2026-12-03 · **Фаза:** P2,
переработка контракта (P2-R)
([implementation-plan](../project/implementation-plan.md)) · **Сессия:** impl
`261117-02-p2-vscode-agents` (дом проекта в workbench) ·
**Итог: P2=DONE — gate подтверждён оператором 2026-12-03.** Контракт
переработан решением оператора 2026-12-01 («всё
агентское ПО обновляется само»): pinned-слой (манифест, runner, update-off,
блокировщики) выведен из продукта по Amendment A-2 к
[D-001](../architecture/decisions/D-001-runtime-devbox.md); финальный образ
собран, recreate выполнен, V12R/V05R доказаны. Отказ один, назван
честно: **V08R** — regional block установщика Claude Code (осознанное
оператором решение — без standalone `claude`). **V14 — доказано** по
контейнеру devbox: критерий уточнён оператором 2026-12-03 (проект
планировался под governetics, критерий по портам относится к контейнеру
devbox; порты других контейнеров узла вне предмета проекта), факты скана
узла сохранены ниже как point-in-time наблюдение.
**V13 — не доказано** (server update event не наблюдался).

Отчёт для операторов. Коды итогов: `доказано` — критерий выполнен, улика
сохранена; `не доказано` — предмет пробы не выполнен; `отказ` — проверка
исполнена, критерий нарушен (V08R). Ссылки на улики — имена файлов в
`evidence/` каталога сессии `261117-02-p2-vscode-agents`; процедуры —
[runbook P2](../runbooks/p2-vscode-agents.md). **Отчёт не разрешает
commit/push/deploy/публикацию** — отдельные санкции оператора.

## Контекст переработки (2026-12-01/02)

- Решение оператора: «Я хочу чтобы у меня всё самостоятельно обновлялось,
  как и сейчас»; довод — при выключенном автообновлении доступ к новым
  функциям фактически теряется, оператора техподдержки нет, ручное
  обновление выполняться не будет. Разворот решения 2026-11-18 (pins +
  `autoUpdate=off`, Amendment A-1); форма переработки одобрена («Согласен,
  го»). **Прежний pinned-контракт снят решением оператора, а не дефектом** —
  его приёмка была реально выполнена; историческая запись — раздел ниже.
- Решение по standalone Claude Code (2026-12-01, после отказа V08R):
  **вариант A — без standalone `claude`** (extension несёт собственный
  bundled CLI); candidate на будущее — backlog `B-001` (sidecar с
  VPN-клиентом и SOCKS5). Осознанный отказ по внешней причине.
- Amendment A-2 к D-001 — контрактный документ переработки; применён
  2026-12-01.

## Среда и разделение владельцев (фактические исполнители)

- **Узел:** `g9s-devbox` (`10.0.0.100`), Ubuntu 24.04 x86_64, kernel
  `6.8.0-149-generic`; host fingerprint
  `SHA256:e1eLio7qLntnO75+XJa8gBj2zPHzUXTEutRmA8/gtwU`. **Маршрут доступа:**
  с 2026-12-03 — напрямую через внешний порт (оператор пробросил
  `<публичный адрес>:<внешний порт> → 10.0.0.100:2222` на роутере; адрес и
  порт — в доверенном конфиге оператора, в репозиторий не пишутся;
  compose-контракт узла не менялся — keyscan вернул закреплённый ключ, вход
  под `dev` проверен: `94`); более ранние улики (2026-11-18 – 2026-12-02)
  получены через jump (алиас `g9s-devbox-jump`; адрес и аккаунт — в
  доверенном конфиге оператора).
- **Desktop:** macOS `26.6.2`, VS Code `1.139.0` (commit `2242ebbb…`),
  arm64, Remote-SSH `0.128.0` — установлены и настроены агентом по явному
  решению оператора 2026-12-01 (`55`).
- **Разделение владельцев (по решению оператора 2026-12-01 — агент проходит
  desktop-шаги сам, кроме GUI-only; исполнитель каждой улики назван
  фактически):**
  - **агент** — узел и host CLI (build, recreate-цикл и манифесты `80`,
    SSH-пробы, port-scan `86`, attribution/runtime `87`, audits `88`,
    P1 battery `84`/`85`), desktop-подготовка, открытие remote window
    документированной CLI-опцией (`56`, `81`), чтение output desktop-клиента;
  - **desktop client по команде агента** — connect/reconnect, download и
    целостность VS Code Server, автоустановка extensions при reconnect
    (`81`), local/remote автообновления (`74`, `83`);
  - **оператор** — вставка команд в integrated terminal (`58`, `65`, `82`),
    uninstall обоих extensions и закрытие окна перед recreate (`80`),
    GUI-only наблюдения и эксперимент V07R (включение Auto Update в UI,
    `83`), `Open opencode` (`83`), свидетельства реального использования
    (см. ниже).
- Историческая база 2026-11-18 (влияет на строки V10 и историческую запись):
  access blocker `28b` — resolved (`37`); RCA env-гейта `38` → fix-round 2
  (`SetEnv` в `image/sshd_config`) закрыт дискриминирующе (`41`, fix review
  `45`) — обе записи historical: на новом контракте env-гейт выведен из
  продукта.

## Образ

- **Финальный (Amendment A-2):** `g9s-devbox:p2-local` =
  `sha256:e4c8a848814c21f25af7e6b3b07b95cc1b14cdb5ae7ee84adb6432218ebd7323`,
  311 238 817 байт, сборка 2026-12-01T13:23:12Z (`77`); probe в образе —
  sha256 `d505a302…`. Промежуточная сборка `f55d84ba…` (`73`) заменена
  fix-round'ом кода (строка `code-cli` probe, переносимость тестов).
- **Тесты финального кода:** локально после fix-round'а — `76`; на узле —
  `77`: **P2 тогда КРАСНЫЙ** из-за непереносимого теста
  `test_git_absent_is_fail` (usrmerge `/bin` → `/usr/bin` на узле); после
  переноса теста на явный sandbox PATH — **оба контура зелёные** (`78`,
  macOS и узел): P1 24/24 + 81 rejected controls, P2 37/37 + 84. Промежуточный
  красный прогон `77` сохранён как улика — не скрыт.
- **Running:** recreated container `35185eb916df…` (был `d3ec357bcc5d…`) на
  финальном образе, healthy, restartCount 0 (`80`); один bind
  `/var/lib/devbox`, один published port `10.0.0.100:2222 → 22`.

## Матрица — честный статус

| ID | Ожидание / зелёный критерий | Улики (исполнитель) | Статус |
|---|---|---|---|
| V01 | P1 regression на новом образе: identity/SSH/state/limits/health сохранены, P1 suite зелёная | `78` (агент: P1 suite 24/24 + 81 на macOS и узле, оба контура зелёные после portability-fix); `84`/`85` (агент: реальная P1 client battery на пересозданном контейнере — 9/9, Mac-ключ и второй центральный ключ через изолированный конфиг) | **доказано** |
| V02R | Содержимое образа: нет standalone CLI, update-off конфигов/env-гейтов, манифеста/runner'а, server preload; entrypoint'ы на месте | `73`/`77` (агент: in-image проверки обеих сборок — нет CLI/блокировщиков/манифеста/runner'а, entrypoints на месте, sshd без `SetEnv`/`AcceptEnv`/`PermitUserEnvironment`); `80` (агент: in-container recreated — системных CLI и блокировщиков нет, `/tmp` пуст, user-home установки пережили) | **доказано** |
| V03 | Desktop Remote-SSH connect, workspace `/var/lib/devbox/workspaces` открыт, integrated terminal `id=dev` | `56` (окно открыто **агентом** документированной опцией `code --new-window --remote ssh-remote+g9s-devbox /var/lib/devbox/workspaces`; connect и auth исполнил **desktop client**; fingerprint `…gtwU`); `58` (терминал: вставка — **оператор**; prompt `dev@d3ec357bcc5d`); переподтверждено на финальном образе: `81` (**агент** открыл window50; **desktop client** reconnect), `82` (**оператор**, readback в integrated terminal 2026-12-02T08:50:05Z: `id=dev`) | **доказано 2026-12-01/02** — переподтверждено на финальном образе |
| V04 | VS Code Server client-managed в persistent home; product preinstall отсутствует | `56` (server скачан **самим узлом по команде desktop client'а**, `didLocalDownload=0`; целостность проверена клиентом; установка в `/var/lib/devbox/home/.vscode-server`); `57` (агент: 8871 файлов под `dev`, слушатели loopback/unix); переподтверждено на финальном образе: `81` (`Found existing installation`, server из persistent home, без новой загрузки); `80` (манифесты server-дерева до/после recreate — diff пустой) | **доказано 2026-12-01/02** — переподтверждено на финальном образе |
| V05R | Автоустановка extensions при подключении: после uninstall обоих reconnect с настроенным `remote.SSH.defaultExtensions` ставит оба без ручных шагов, версии не закреплены (`pinned: false`) | `80` (**оператор**: uninstall обоих в integrated terminal, «successfully uninstalled», пустой список; закрытие окна 13:32:35Z); `81` (**desktop client**: reconnect 13:40:39Z — `Extensions to install: anthropic.claude-code, sst-dev.opencode`; 13:40:45Z оба установлены Remote-SSH без ручного шага; readback pinned-флагов `70-desktop-readback.sh` — `"pinned":true` × 0) | **доказано 2026-12-01** |
| V07R | `extensions.autoUpdate` включён (default) и автообновление активно — local и remote | **local** — `74` (desktop client **сам** обновил локальный extension через **~30 с** после возврата настройки в default: 12:14:46Z → 12:15:16Z, каталог обновлённого extension). **remote** — `82`/`83`: **оператор** выполнил документированный откат (`code --install-extension anthropic.claude-code@2.1.326 --force` → `2.1.326`, `pinned:true`), включил в Extensions view галочку Auto Update → **desktop client сам обновил** до `2.1.334` (каталог 2026-12-02T09:02:05Z), `pinned:false`; renderer-лог window50 11:58:43, 12:02:15–16 local. Итог: событие автообновления remote extension **наблюдено** — одно событие; триггер — ручное включение Auto Update оператором в UI | **доказано** (local + remote; remote — одно событие с ручным триггером) |
| V08R | Standalone `claude`: one-time install в persistent home, PATH, discovery, автообновление | `67`/`67b` (**агент**, plain SSH под `dev`: установщик с исходящего адреса узла → **HTTP 302 `https://claude.com/app-unavailable-in-region`**; с другого egress тот же URL отдаёт скрипт — региональный редирект; ничего не установлено, home не изменён) | **отказ** на этапе установки (regional block) — по внешней причине, **осознанный оператором**: решение 2026-12-01 — вариант A, без standalone `claude` (extension несёт собственный bundled CLI); candidate — backlog `B-001` (sidecar с VPN-клиентом и SOCKS5). В отчёте не переворачивается в зелень |
| V09R | Standalone `opencode`: one-time install в home, PATH, extension запускает именно его, update check не `skipped: disabled`, native service | `68`/`69` (**агент**: install `~/.opencode/bin/opencode` v2.4.3 rc 0; PATH-проводка `~/.bashrc`+`~/.profile`; `{"update":"auto"}`); `82` (**оператор**, integrated terminal: PATH содержит оба user-каталога — каждый дважды, VS Code env-resolution плюс `~/.bashrc`, безвредно; `opencode` → user copy v2.4.3; probe `pass=8 fail=0 not_proven=0`, `RESULT: PASS` rc 0); `83` (**оператор**: `Open opencode` → TUI `cli starting` 08:54:31.902Z; сервис `opencode serve --service` из **user copy** (pid 41770, listener `127.0.0.1:49374`, `OPENCODE_DISABLE_AUTOUPDATE` unset); лог: `background service starting reason=missing`, `update check current=2.4.3 latest=2.4.3` → `update check done action=up-to-date` — проверка обновлений реально выполняется, не «skipped: disabled») | **доказано** — с честной оговоркой: установка более новой версии не наблюдалась, потому что установленная версия актуальна (up-to-date) |
| V10 | Local git init/write/commit; test-local identity; no private push | `24` (агент: workspace `devbox-git-smoke-GBcOQi`, HEAD `d355e7d3f6f337d389b535239055d480a18ff9be`, local-only); файлы пережили recreate — workspaces-манифест diff пустой (`80`) | **доказано 2026-11-18** |
| V11 | Restart: server/extensions/CLI/workspace сохранены; container ID тот же | `62` (агент: offline-манифесты до/после — оба diff пустые; container `d3ec357bcc5d` тот же); `64` (**desktop client**: reconnect — `Found existing installation`, server из сохранённого дерева); `65` (терминал: вставка — **оператор**; probe 10/0/0) | **доказано 2026-12-01** — на образе прежнего контракта; на финальном образе restart отдельно не повторялся: recreate — более сильная операция и доказана (`80`) |
| V12R | Recreate на новом образе: новый container ID, offline-манифесты home/workspaces/user-tools до/после пустые по diff, home-CLI пережили | `80` (манифесты — агент, хранение на машине агента; **оператор** — uninstall и закрытие окна 13:32:35Z). Честно: первый before-снимок 13:33:01Z взят при ещё живом дереве server'а — **не offline, не засчитан** (дерево завершилось ~5 мин; остался один idle CLI agent-host). Offline before 13:39:12Z / after 13:40:02Z: server 7575 файлов / 2 581 948 209 байт (`6167b88b…91f94`), workspaces 31 (`a054a4c5…ae53`), user-home tools 5 файлов (`ee029349…ee01`) — **все три diff пустые**; recreate 13:39:39Z rc 0 → container `35185eb916df…`, healthy, restartCount 0; `/tmp` пуст; user-home установки и `~/.claude/settings.json` пережили; probe до reconnect `5/0/3`, `RESULT: NOT_PROVEN` rc 2 — ровно предзадано | **доказано 2026-12-01** |
| V13 | Client-managed server update event зафиксирован; image rollback ≠ server rollback | — (server update event не наблюдался: commit `2242ebbb…` неизменен на протяжении фазы); семантика зафиксирована прозой runbook §7.5 | **не доказано** |
| V14 | Контейнер devbox публикует ровно один порт; лишних открытых поверхностей контейнера нет. Порты, открытые в других контейнерах того же узла, вне предмета проекта — критерий уточнён оператором 2026-12-03: проект планировался под governetics, критерий по портам относится к контейнеру devbox; оператор вправе ставить на узел другие контейнеры | **По контейнеру:** `87` (агент) — devbox публикует ровно один порт `10.0.0.100:2222 → 22`; `80`/`87` (агент) — внутри контейнера слушатели только loopback/unix и sshd (`0.0.0.0:22`); `86` (агент) — SSH-порт `2222` доступен с LAN/jump-позиции. **Point-in-time наблюдение** полного TCP-скана узла (`86`, агент, 65535 портов с jump, 2026-12-02T09:11Z): открыты **22, 2222, 4000**; `87` (агент, атрибуция): 4000 → контейнер `llm-gate-litellm-1` (compose project `llm-gate`, создан 2026-11-25) — контур LLM-шлюза оператора на том же узле, вне предмета проекта; дальнейшее исследование не ведётся | **доказано** (критерий уточнён оператором 2026-12-03: по контейнеру devbox) |
| V15 | P1 health честен; CPU/memory/PID/log limits применены; pressure отсутствует либо видима | `87` (агент, runtime inspect recreated container): CPU `6000000000`, memory `6979321856`, PIDs `1024`, restart `unless-stopped`, stop timeout 30, json-file `10m×3`, not privileged, один bind, один published port; memory.current 2 282 196 992, pids 126, OOM 0; PID 1 = `tini -g`; слушатели внутри — loopback и `0.0.0.0:22` | **доказано** |
| V16 | Нет LLM/Git credentials/tokens в VCS/logs; `.env` ignored | `88` (агент, secrets/log audit финального состояния): **0 реальных находок** (срабатывания — только плейсхолдеры `.env.example`, фейковые ключи тестов, публичный ключ хоста в `known_hosts`); `.env` ignored; `secrets/` ignored, tracked 0. Дополнение честности: агент убрал из улики `87` строки публичного ключа, попавшие туда при выводе имён env (публичный ключ не секрет, но относится к gitignored `.env`) | **доказано** |
| V17 | Финальный рабочий desktop path, extensions+CLI на месте, git workspace, clean report | Сводка финального состояния (2026-12-02): container `35185eb916df…` на финальном образе `e4c8a848…`, healthy (`80`, агент); extensions auto-installed, не закреплены — `anthropic.claude-code@2.1.334`, `sst-dev.opencode@1.0.0` (`82`/`83`, desktop client + оператор); `opencode` — user copy v2.4.3, `claude` ABSENT (осознанный отказ V08R), probe `8/0/0 PASS` (`82`, оператор); workspace/git-smoke на месте — workspaces diff пустой (`80`, агент); P1 battery 9/9 обоими ключами (`84`/`85`, агент); аудиты — `88` PASS | **доказано** — сводка финального состояния с исключениями: V13 `не доказано`, V08R осознанный отказ |

**PARTIAL-green отсутствует:** все строки названы по фактическим уликам;
отказ V08R и единственный не-доказанный предмет (V13) не
перевёрнуты в зелень; remote-событие V07R зафиксировано как одно событие с
ручным триггером, не как «фоновое самообновление работает».

## Свидетельства оператора о реальном использовании (вне приёмки агентом)

Приводятся как **свидетельства с пометкой** — агент их не проверял и в
приёмку не засчитывает:

- TUI OpenCode показал связь с моделью (оператор, 2026-12-02).
- Панель Claude Code через роутер `http://10.0.0.100:4000` «работает, и
  очень быстро» — практическое наблюдение, что CLI принимает base URL с
  plain `http://` (документацией формально не подтверждено — см. runbook §5).

## Историческая запись: прежний pinned-контракт (снят 2026-12-01)

Контракт «pins + `autoUpdate=off` + manifest + runner» (Amendment A-1,
одобрен оператором 2026-11-18) был **реально доказан**, затем снят решением
оператора 2026-12-01 как осознанный разворот, не дефект:

- **2026-11-18 (агент):** build с exact pins и checksum layers (`40`; P1
  24/24 + 81, P2 39/39 + 63 controls); pre-desktop probe exact versions
  (`41`: 8 PASS / 0 FAIL / 3 `code-*` NOT_PROVEN; `claude doctor` rc 0 —
  `16`); git smoke (`24`).
- **2026-12-01:** convergence V05 (`58`: install `2.1.326`/`1.0.0`,
  идемпотентный повтор, `--verify-only` CONVERGED; терминал — вставка
  оператора); negative controls V06 (`58`/`65`: `@latest` FAIL rc 1 до
  любого `code`-вызова; `999.999.999` FAIL без мутаций); V07 GUI readback
  (**оператор**: Settings User `autoUpdate`=Off, обе cards без per-extension
  opt-in); pinned-механика (`65` + readback-скрипт `70-desktop-readback.sh`,
  читающий внутренние метаданные client-managed server'а только для
  валидации — продуктовая поверхность его не читает: в `extensions.json` у
  обоих `pinned:true` — следствие установки с `@version`; при включённом с
  12:14:46Z auto-update pinned-версии **не обновились** — предзаданное
  ожидание выполнено; повторный вызов
  `code --install-extension <id> --force` без версии тоже сохранил
  `pinned: true` — CLI-установка в VS Code 1.139 закрепляет всегда);
  runtime update-off readback (`60`: `update check skipped reason=disabled`).
- **Снятие:** решение оператора 2026-12-01; пины держали два замка (global
  off + `pinned:true`); задокументированный путь открепления — right-click →
  Auto Update (research `66`).
  Amendment A-1 → историческая запись; заменяется применённым Amendment
  A-2 (2026-12-01).

Исторический FAIL (`38`, env-гейт) закрыт fix-round 2 до переработки; на
новом контракте отказ один — V08R (осознанный), выше.

## Named limits (P2, переработанный контракт)

- **Версии — движущаяся цель:** точные версии extensions и CLI не контракт;
  обновление вендора может изменить поведение без изменения продукта.
- **Нет product-level rollback для extensions/CLI:** откат образа не трогает
  persistent home; ручные рычаги — Install Another Version (закрепляет),
  `code --install-extension <id>@<version> --force` (закрепляет),
  переустановка установщиком.
- **Remote-событие автообновления:** наблюдено одно событие (2026-12-02,
  `83`) — в управляемом эксперименте с ручным триггером (оператор включил
  Auto Update в UI); самопроизвольное фоновое обновление remote extension не
  наблюдалось. Server update event — не наблюдался (V13 `не доказано`).
- **Обновления требуют исходящего egress** до endpoint'ов вендоров;
  доступность зависит от региона исходящего адреса узла — измерено:
  установщик Claude Code → HTTP 302 `app-unavailable-in-region` (`67` +
  `67b`), обход региональных ограничений не выполняется; решение оператора —
  без standalone `claude` (backlog `B-001`). Открытые порты: критерий V14 —
  по контейнеру devbox (уточнение оператора 2026-12-03); полный TCP-скан
  узла 2026-12-02 (22, 2222, 4000; 4000 — другой контейнер, вне предмета
  проекта) сохранён как point-in-time наблюдение в строке V14.
- In-flight работа не переживает restart/recreate; persistence ≠ backup
  (P6).
- LLM-запросы (реальные) — вне приёмки P2; свидетельства оператора об
  использовании роутера/TUI — вне приёмки агентом (см. выше); P3–P6
  поверхности вне P2.
- Green-маркеры инструментов (`RESULT: PASS`, `healthy`) — не приёмка фазы;
  отчёт не разрешает commit/push/deploy/публикацию (отдельные команды
  оператора); **P2=DONE заявляется: gate подтверждён оператором
  2026-12-03**.
