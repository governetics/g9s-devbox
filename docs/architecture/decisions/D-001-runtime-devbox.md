# D-001. Runtime devbox: client-owned VS Code и native-агенты (2026-11-16)

## Контекст

Devbox предоставляет desktop VS Code Remote-SSH, удалённые расширения и standalone CLI Claude Code/OpenCode, git и OpenSSH SFTP. Пользовательские процессы непривилегированны; `docker.sock`, секреты домашнего каталога хоста, code-server, Microsoft Tunnel/Azure Relay и собственный UI исключены.

VS Code официально отдаёт установку и обновление Remote-SSH Server desktop-клиенту. Alpine/musl не поддерживается; kernel, glibc и libstdc++ являются входными требованиями. Claude Code и OpenCode уже имеют native background modes, поэтому отдельный application supervisor не является отправной необходимостью.

Этот ADR фиксирует runtime контейнера `devbox`. Постоянные пути, SSH trust и поставка закрепляются в [D-002](D-002-sostoyanie-i-postavka.md); файловые sibling-сервисы — в [D-003](D-003-failovyi-obmen.md).

## Решение

**(а) Базовый образ и PID 1.** Используется pinned Debian 13 slim с OpenSSH server, `tini`, git и необходимыми пользовательскими инструментами. При сборке и на узле проверяются kernel ≥4.18, glibc ≥2.28, libstdc++ ≥3.4.25 и остальные документированные prerequisites.

`tini` — PID 1; root-bootstrap проверяет state/identity и затем запускает `sshd -D -e`. `systemd`, s6 и собственный service manager в `devbox` не вводятся. Root требуется bootstrap и SSH privilege separation; login-shells, VS Code Server и агенты выполняются под `DEVBOX_UID:DEVBOX_GID`.

**(б) VS Code Server.** Образ не содержит предустановленный Remote-SSH Server. Desktop VS Code устанавливает и обновляет server при подключении. Persist-единицей является весь `~/.vscode-server` в persistent home. Пустой каталог до первого подключения — нормальное состояние, а не ошибка healthcheck.

Recreate сохраняет server/state, но не запрещает клиенту обновить server при следующем подключении. Откат системного образа поэтому не означает откат client-managed VS Code Server.

**(в) Extensions.** Продукт несёт версионированный manifest с `anthropic.claude-code` и `sst-dev.opencode`. Каждая запись фиксируется как `publisher.id@version`; конкретные версии — вход реализации.

Convergence выполняется после первого Remote-SSH-подключения через documented remote `code` CLI в integrated terminal. Operator-visible runner применяет manifest и сверяет `--list-extensions --show-versions`. `extensions.autoUpdate` отключается, чтобы background update не отменял пины; проверка наличия обновлений может оставаться включённой.

До первого подключения наличие server и extensions не обещается. Pre-connect заполнение внутренних каталогов server и недокументированные CLI paths продуктовым контрактом не являются.

**(г) Standalone CLI.** Официальные пакеты Claude Code и OpenCode устанавливаются в system image с явно закреплёнными версиями. Документированные auto-update механизмы отключаются; обновление означает смену пина, новый immutable image и smoke.

Claude extension содержит собственный bundled CLI и не обязан помещать `claude` в PATH. Версии bundled и standalone Claude CLI по возможности выравниваются, без недокументированного требования равенства. OpenCode extension и standalone CLI версионируются независимо.

**(д) Жизненный цикл агентов.** Claude Code использует native `claude --bg`; OpenCode — per-user native background service/`opencode service`. Always-on `opencode serve` под container supervisor не запускается. Отсутствие idle background service не является контейнерной деградацией. Native user-local socket/listener допускается, если он нужен выбранной версии OpenCode; новые host-published listeners и порты для OpenCode web/API не создаются. Cold start и фактические listener/socket endpoints проверяются real-env.

**(е) Credentials.** Основной пользовательский путь — интерактивный login в integrated terminal внутри devbox; SSH на физический сервер не требуется. Auth-state сохраняется в persistent home; env/token-каналы остаются опцией unattended-режима.

Git credentials в образ не встраиваются. SSH agent forwarding допускается только как осознанный opt-in к доверенному devbox; он позволяет уже аутентифицированной сессии использовать локальный agent и не является вторым authorized_keys login-каналом. Реальные LLM-запросы в приёмке выполняются только после отдельного credentials-чекпойнта.

**(ж) Названные пределы.** SSH disconnect, закрытие окна VS Code и reconnect не имеют априорной гарантии сохранения terminal, extension host или активного turn. Restart/recreate сохраняет файлы, но останавливает процессы и in-flight работу; native background mode не является durable job queue.

При выбранном `tini` ordered application shutdown и чистый SQLite close OpenCode на каждом stop не гарантируются. Container health не доказывает VS Code readiness, authenticated login, extension convergence или работоспособность LLM.

## Отвергнутые альтернативы

- **Ubuntu 24.04 LTS** — технически жизнеспособна, но оператор выбрал Debian; это не отбраковка Ubuntu по дефекту.
- **Alpine/musl** — исключена официальной поддержкой Remote-SSH.
- **Preinstall VS Code Server** — противоречит client-owned установке/обновлению и создаёт быстро устаревающий слой.
- **Preload внутренних extension/server каталогов** — зависит от недокументированного формата и не заменяет post-connect CLI.
- **Boot-blocking extension sync** — зависел бы от server/CLI, который появляется только после client connection.
- **s6 + always-on OpenCode** — даёт ordered shutdown, но добавляет второй lifecycle, listeners и тесты без ратифицированной always-on потребности.
- **Unpinned/latest CLI** — делает recreate недетерминированным и отделяет проверенный образ от исполняемой версии.

## Последствия

CLI принадлежат образу; VS Code Server, extensions и auth-state — persistent home. Manifest extensions становится версионированным артефактом продукта, а его применение — видимым post-connect шагом.

Приёмка включает реальный desktop Remote-SSH, integrated terminal, git, standalone CLI и post-connect version smoke. Lifecycle-матрица покрывает IDE close, SSH disconnect/reconnect, cold start native services, restart и recreate.

До прогона каждая строка lifecycle-матрицы фиксирует ожидаемое поведение, наблюдаемые оси (процесс жив, состояние turn, сохранённый вывод, reconnect/resume), критерий зелёного и форму улики. Зелёный означает соответствие заранее заданному критерию, не обязательное продолжение задачи. «Прервано и документировано» может быть корректным исходом.

План назначает владельца каждой real-env пробы и автора отчёта. Отказы native background services могут быть видны пользователю CLI раньше, чем панели. Никакие runtime-свойства не считаются доказанными design-сессией.

## Открытое

- Конкретные пины базового образа, standalone Claude Code/OpenCode и обоих VS Code extensions.
- Форма manifest и operator-visible post-connect runner без опоры на недокументированные server paths.
- Baseline kernel/glibc/libstdc++ на реальном узле и в собранном образе.
- Cold start/autostart native Claude/OpenCode services после recreate и reconnect.
- OpenCode extension binary discovery и совместимость отдельно версионируемых extension/CLI.
- Судьба активного turn при SSH disconnect, IDE close, restart и host reboot по протоколу выше.
- Сочетание `id@version`, `extensions.autoUpdate:false` и последующей явной смены пина.
- Client-managed VS Code Server update при recreate и rollback системного образа.
- Credentials smoke и реальные LLM-запросы — после отдельной санкции.
- Численные resource limits и stop grace закрепляются через D-002 после измерений.

## Pre-conditions

- D-002 обеспечивает persistent home, неизменный UID/GID, SSH trust и единый local/Path A image contract.
- Desktop VS Code достигает опубликованного SSH-порта по LAN/VPN.
- Узел и образ проходят документированный Linux baseline.
- Оператор предоставляет версии extensions/CLI и credentials на соответствующих чекпойнтах.
- Публикация/выбор конкретного image version отделены от design-сессии.

## Cross-refs

- [D-002](D-002-sostoyanie-i-postavka.md) — persistent state, SSH identity, registry и compose-эксплуатация.
- [D-003](D-003-failovyi-obmen.md) — OpenSSH SFTP fallback и sibling file services.
- [VS Code Linux requirements](https://github.com/microsoft/vscode-docs/blob/0cc882e924eaf8239013fea1d6840be4179cfdb0/docs/remote/linux.md#L44).
- [VS Code Remote-SSH lifecycle/FAQ](https://github.com/microsoft/vscode-docs/blob/0cc882e924eaf8239013fea1d6840be4179cfdb0/docs/remote/faq.md#L48-L52).
- [VS Code extension CLI](https://github.com/microsoft/vscode-docs/blob/0cc882e924eaf8239013fea1d6840be4179cfdb0/docs/configure/command-line.md#L90-L96).
- [Claude Code background sessions](https://code.claude.com/docs/en/agent-view); [OpenCode CLI](https://opencode.ai/docs/cli/).

## Amendment A-1 — P2 source-backed remote contract (2026-11-18)

**Superseded by Amendment A-2 (2026-12-01):** пункты (1)–(3) и пункт (4) в части pins/convergence (остальное сохранено A-2 (4)) ниже перестали быть продуктовым контрактом; текст сохранён без изменений как датированная историческая запись с реальными real-env результатами.

Амендмент фиксирует санкционированный оператором минимальный source-backed contract P2-реализации пинов и post-connect convergence. Развилка «source-backed drift vs strict docs-only» решена оператором 2026-11-18: strict docs-only отклонён — он устраняет повторяемый operator-visible convergence и negative controls. Буквальные формулировки пункта (в) «documented remote `code` CLI» и полностью documented update-off контракт по current docs заменяются комбинацией documented-поверхности, official source evidence и обязательных real-env проб. Фундаментальные решения D-001 не пересматриваются (см. (4)).

### (1) Remote extension CLI

Documented контракт — общий `code` CLI: `--install-extension publisher.id@version`, `--list-extensions --show-versions`, `--force` при downgrade. Remote-специфичное поведение — `code` CLI внутри remote integrated terminal управляет remote extensions — документированным vscode-docs контрактом не является и не именуется: оно фиксируется как source-backed (remote terminal получает `VSCODE_IPC_HOOK_CLI` и CLI forwarding server; server-side handlers `install-extension`/`list-extensions`/`update-extensions`; Cross-refs) и требует обязательной real-env пробы operator+agent до признания доказанным; отсутствие remote CLI в пробе = NOT_PROVEN, не успех. Перекрёстная улика — Extensions UI (группировка расширений по месту установки). Запрет внутренних путей и preload'а сохраняется.

### (2) `extensions.autoUpdate`

Current значение — `"off"` (default `"on"`; legacy `false` мигрирует), scope APPLICATION, desktop User settings; применяется оператором через Settings editor в подключённом remote window — отдельный remote override APPLICATION-scope настройки невозможен. Official source подтверждает управление remote extensions из этой desktop-настройки (remote management server входит в installed set; единый auto-update loop; решение об update читает client configuration); прямого statement в vscode-docs нет — docs-контрактом не именуется. Pin держится тройным readback: Settings UI `off`; обе remote extension cards без per-extension auto-update opt-in (per-extension opt-in обходит общий `off` — через него pin нарушается); exact-версии манифеста после restart/reconnect. CLI readback effective setting не документирован и не изобретается. Persistence после restart не доказывает отсутствие будущих обновлений и negative-test'ом не называется. Устаревшая форма `false` из troubleshooting-доки новым product contract не создаётся; открытый пункт D-001 о сочетании с `extensions.autoUpdate:false` закрыт в пользу current-семантики.

### (3) OpenCode: update-off для pinned `2.3.0`

Documented managed config — `/etc/opencode/opencode.json` с `{"update":"disable"}` (documented system directory; managed settings загружаются последними). Updater при этом читает policy отдельно только из `OPENCODE_CONFIG_DIR ?? ~/.config/opencode` — не из `/etc/opencode` напрямую — поэтому image ENV `OPENCODE_DISABLE_AUTOUPDATE=1` входит как явно названный supplemental gate: unconditional updater skip подтверждён official source тега `v2.3.0`, current-docs documented не является; при любом будущем bump пина gate пере-верифицируется по новому тегу плюс runtime readback. Гейт имеет два runtime-канала: Docker image ENV для `docker exec` и documented `SetEnv OPENCODE_DISABLE_AUTOUPDATE=1` в `sshd_config` для SSH/Remote-SSH login sessions и integrated terminals — image ENV alone до SSH user session не доходит. `AcceptEnv` и `PermitUserEnvironment` не включаются, чтобы клиентский SendEnv/`~/.ssh/environment` не подменял gate. `OPENCODE_CONFIG_DIR` намеренно не ставится: он подменил бы user-global `~/.config/opencode`; persistent auth/state `~/.local/share/opencode` и пользовательский config по D-002 сохраняются без смены consumer. Update = смена пина + новый immutable image + smoke (пункт (г)). Readback: `opencode --version` под `dev` и подтверждение update-disable до extension/TUI-пробы; TUI без login может выполнять update-metadata/catalog HTTP, LLM-запросы и credentials исключены.

### (4) Сохраняется без изменений

- Standalone pins: конкретные версии — вход реализации, не тело ADR; auto-update off; update = pin + image + smoke.
- Client-managed VS Code Server lifecycle и persist `~/.vscode-server` (пункт (б)).
- Bundled/standalone CLI equality не требуется; extension и standalone версионируются независимо.
- Boot/health не зависят от server/extensions/LLM; convergence post-connect и не boot-blocking.
- Запрет preload внутренних каталогов и недокументированных CLI paths; [D-002](D-002-sostoyanie-i-postavka.md) и [D-003](D-003-failovyi-obmen.md) не затрагиваются.

### Открытое

Все названные real-env пробы (remote CLI, autoUpdate triple readback, update-disable readback, version persistence) — обязательные validation-предметы P2; до их прогона перечисленные поведения — design-level контракты, не runtime-доказательства.

### Cross-refs

VS Code, official source:

- [remoteTerminalChannel.ts#L266](https://github.com/microsoft/vscode/blob/06a2bc84d0555f4c7ebd176809673e61fa49c6ff/src/vs/server/node/remoteTerminalChannel.ts#L266) — `VSCODE_IPC_HOOK_CLI` и CLI forwarding server.
- [server.cli.ts#L70](https://github.com/microsoft/vscode/blob/36e8c0289a5f29eae15a933263220d9895302ff6/src/vs/server/node/server.cli.ts#L70) — server handlers `install-extension`/`list-extensions`/`update-extensions`.
- [extensionsWorkbenchService.ts#L1137](https://github.com/microsoft/vscode/blob/0b29fac4db82c16c6e2dfd151692c1645b27031c/src/vs/workbench/contrib/extensions/browser/extensionsWorkbenchService.ts#L1137) — remote management server в installed set; [L2468](https://github.com/microsoft/vscode/blob/0b29fac4db82c16c6e2dfd151692c1645b27031c/src/vs/workbench/contrib/extensions/browser/extensionsWorkbenchService.ts#L2468) — решение об auto-update читает client configuration.
- [extensions.contribution.ts#L138](https://github.com/microsoft/vscode/blob/a389cd7c5195662c3e3998d4ba10604ff5cdaa70/src/vs/workbench/contrib/extensions/browser/extensions.contribution.ts#L138) — значения `"on"`/`"off"`, APPLICATION scope; миграция legacy `false` — [L2149](https://github.com/microsoft/vscode/blob/a389cd7c5195662c3e3998d4ba10604ff5cdaa70/src/vs/workbench/contrib/extensions/browser/extensions.contribution.ts#L2149).
- [extensionManagementCLI.ts#L321](https://github.com/microsoft/vscode/blob/a6e49120535ba3e92fb6f538f5bf0fb6516861ba/src/vs/platform/extensionManagement/common/extensionManagementCLI.ts#L321) — `--force` при downgrade.

VS Code, docs:

- [settings.md#L46](https://github.com/microsoft/vscode-docs/blob/449410e/docs/configure/settings.md#L46) и [ssh.md#L267](https://github.com/microsoft/vscode-docs/blob/449410e/docs/remote/ssh.md#L267) — APPLICATION scope не переопределяется remote-настройкой.
- [extension-marketplace.md#L151](https://github.com/microsoft/vscode-docs/blob/449410e/docs/configure/extensions/extension-marketplace.md#L151) — Settings editor / Disable Auto Update command.
- [command-line.md#L90](https://github.com/microsoft/vscode-docs/blob/449410e/docs/configure/command-line.md#L90) — documented CLI surface.

OpenCode `v2.3.0`:

- [docs/config](https://opencode.ai/docs/config/) — `/etc/opencode`, `update:"disable"`.
- [discovery.ts](https://github.com/anomalyco/opencode/blob/v2.3.0/packages/core/src/config/discovery.ts) — system directory; [config.ts](https://github.com/anomalyco/opencode/blob/v2.3.0/packages/core/src/config.ts) — managed settings загружаются последними.
- [updater.ts](https://github.com/anomalyco/opencode/blob/v2.3.0/packages/cli/src/services/updater.ts) — policy из `OPENCODE_CONFIG_DIR ?? ~/.config/opencode`; `OPENCODE_DISABLE_AUTOUPDATE=1` — unconditional skip.

## Amendment A-2 — self-updating agent tooling (2026-12-01)

Амендмент фиксирует решение оператора от 2026-12-01: агентское ПО devbox обновляется само, без обслуживания человеком. Довод оператора: при выключенном автообновлении доступ к новым функциям фактически теряется — службы техподдержки нет, а сам пользователь образ не пересобирает («работает — незачем трогать»). Контракт pinned-фиксации — версионированный манифест, operator-visible post-connect convergence runner, pinned standalone CLI, `extensions.autoUpdate` off (пункты (в), (г), Amendment A-1) — снимается с продукта не из-за дефекта: real-env A-1 состоялся (remote CLI, convergence, negative controls, update-off readbacks). Смена цели: воспроизводимость фиксации уступает самообновляемости. Extensions ставит Remote-SSH при подключении; standalone CLI ставится один раз официальным установщиком в persistent home и далее обновляется штатным механизмом самого инструмента. Пункты A-1 (1)–(3) перестают быть продуктовым контрактом; A-1 остаётся датированной исторической записью с реальными результатами. Пункты «Открытого» основного тела о конкретных пинах extensions/CLI, форме manifest/runner'а и сочетании `id@version` + `extensions.autoUpdate:false` закрыты настоящим амендментом; утверждения «Последствий» тела о принадлежности CLI образу и о манифесте как версионированном артефакте продукта заменяются A-2 (2); списки тела не правятся.

### (1) Extensions — client-managed и самообновляемые

Продукт не несёт ни манифеста, ни runner'а, ни пинов. Desktop-клиент: `extensions.autoUpdate` остаётся в default (`"on"`); настройка уровня приложения, remote-override невозможен — установлено A-1; этого достаточно, поскольку auto-update loop покрывает и remote extensions (Cross-refs). `remote.SSH.defaultExtensions` (настройка desktop-клиента) перечисляет `anthropic.claude-code` и `sst-dev.opencode`: Remote-SSH устанавливает перечисленное при подключении, если extension отсутствует, передавая голый ID в server CLI без версии — свежая копия не закрепляется (`pinned: false`); сам этот механизм уже установленную копию не обновляет — обновление доставляет auto-update, чем контракт и держится. Pinned-состояние (`id@version`, VSIX) продуктом не создаётся. Явно принятое следствие: точные версии extensions не являются контрактом продукта; результаты любой приёмки — point-in-time.

### (2) Standalone CLI — one-time установка в persistent home

Standalone `claude` и `opencode` в системный образ не входят. One-time установка внутри devbox официальными установщиками от имени `dev`, файлы — в persistent home ([D-002](D-002-sostoyanie-i-postavka.md)). Claude Code — native installer: launcher `~/.local/bin/claude` (symlink в `~/.local/share/claude/versions/`), фоновое автообновление включено по умолчанию; установщик PATH сам не правит. Измерено 2026-12-01 (улики 67/67b): с исходящего адреса узла установщик недоступен — `https://claude.ai/install.sh` отвечает HTTP 302 → `https://claude.com/app-unavailable-in-region`; с другого egress тот же URL отдаёт скрипт; установка не состоялась, home не изменился. Пока оператор не определит маршрут исходящего трафика, standalone `claude` — необязательный шаг: extension `anthropic.claude-code` несёт собственный bundled CLI и от standalone не зависит (без standalone отсутствует лишь команда `claude` в terminal); обход регионального ограничения продуктом не описывается и не выполняется. OpenCode — installer: binary в `~/.opencode/bin`, PATH добавляется в первый существующий shell-файл; фоновая автоустановка включается только пользовательской конфигурацией `update: "auto"` (default `notify` — уведомление без установки): продукт не поставляет ни блокирующую, ни включающую конфигурацию — включение `auto` есть часть one-time настройки пользователя. Продукт не поставляет конфигураций, блокирующих обновления: отсутствие `DISABLE_AUTOUPDATER`/`DISABLE_UPDATES`, `OPENCODE_DISABLE_AUTOUPDATE` (env и `sshd_config`) — часть контракта. Bundled CLI extension'а `anthropic.claude-code` остаётся частью extension и версионируется вместе с ним; extension `sst-dev.opencode` CLI не содержит и запускает `opencode` через shell PATH — standalone установка есть его prerequisite. Откат версии CLI — документированный ручной рычаг самого инструмента, не свойство продукта.

### (3) Probe приёмки (read-only)

Проба read-only, набор проверок закрытый: identity — пользователь ровно `dev`, не root, `HOME` ровно `/var/lib/devbox/home`; `git --version`; update-blockers — env-гейты `OPENCODE_DISABLE_AUTOUPDATE`, `DISABLE_AUTOUPDATER`, `DISABLE_UPDATES` (`FAIL` при значении `1`/`true`; иное значение отказом не считается) и system-файлы `/etc/claude-code/managed-settings.json`, `/etc/opencode/opencode.json` (`FAIL` при существовании); наличие `opencode`/`claude` в PATH проверяется одинаково — только `<bin> --version` (`PASS` при rc 0 и непустом выводе; `FAIL` при падении и при rc 0 с пустым выводом), точная версия контрактом не является; семантика отсутствия разная: нет `opencode` → `NOT_PROVEN` (CLI нужен extension'у `sst-dev.opencode` — discovery через shell PATH не доказать; one-time install pending — ожидаемое состояние свежего devbox, не отказ приёмки), нет `claude` → информационная строка, не отказ и не `NOT_PROVEN`: standalone `claude` необязателен по (2), extension несёт собственный bundled CLI, а необязательный инструмент не должен делать итог пробы «не доказано» на исправной системе; наличие `code` CLI (remote CLI сервера) — отсутствие даёт три `NOT_PROVEN`-строки `code-*`, наличие — PASS-строки `code-cli`, `code-version`, `code-extensions` (проверки `--version` и `--list-extensions --show-versions`); команды идут под timeout 30 с. Probe не проверяет desktop-override `extensions.autoUpdate` (настройка клиентского приложения, на devbox не наблюдаема — клиентская часть контракта (1)) и pinned-состояние extensions (внутренние метаданные client-managed server'а; продукт их не читает по принципу «без недокументированных путей») — оба остаются в «Открытом» (статус перехода живого инстанса). Событие автообновления проба не воспроизводит и не ждёт (см. «Открытое»).

### (4) Сохраняется без изменений

- VS Code Server не preload'ится: клиент ставит и обновляет server при подключении (пункт (б)).
- Boot/health не зависят от client-managed компонентов: server, extensions, standalone CLI и работоспособность LLM.
- Непривилегированность пользовательских процессов — включая one-time установку CLI и фоновые updater'ы, выполняемые от имени `dev`.
- Численные resource limits и stop grace — через [D-002](D-002-sostoyanie-i-postavka.md).
- Продукт не добавляет always-on сервис; per-user native service OpenCode допускается как раньше (пункт (д)).
- Агент не выполняет LLM-запросов в приёмке; credentials-чекпойнт (пункт (е)) сохраняется.
- Дополнительные binds и порты не вводятся.

### Отвергнутые альтернативы

- **Прежний контракт — пины + auto-update off** — воспроизводим и проверяем (real-env A-1 состоялся), но замораживает функциональность: без обслуживателя доступ к новым возможностям теряется; отклонён решением оператора 2026-12-01.
- **Auto-update on + манифест как якорь + терпимый runner** — runner не может «применить» версию поверх self-update, не борясь с ним; расхождение с манифестом делает исход runner'а неоднозначным (штатное автообновление или поломка?), а восстановление соответствия всё равно требует ручного шага — обслуживаемость возвращается тем же решением, которое отменяется.
- **Системная установка CLI + включённый updater** — updater не может заменить принадлежащий root путь от имени `dev`; apt-установка Claude Code системным upgrade-циклом не автообновляется. Итог — слой, мёртвый до пересборки образа, либо root-привилегии в рантайме.

### Последствия

- Версии extensions и CLI — движущаяся цель: ни одна приёмка не фиксирует версию как контракт; воспроизводимость окружения снижена осознанно.
- Product-level rollback для extensions/CLI отсутствует: откат системного образа не трогает persistent home, где живут extension-state и CLI-установки; откат версии — ручной документированный рычаг инструмента.
- Самообновление требует исходящего доступа к update-endpoint'ам инструментов (VS Code Marketplace, update-серверы Claude Code и OpenCode); зависимость не теоретическая — измерена 2026-12-01 (улики 67/67b): native installer Claude Code с исходящего адреса узла получил HTTP 302 → `https://claude.com/app-unavailable-in-region` (с другого egress тот же URL отдаёт скрипт), установка не состоялась. Без доступа версии замораживаются de facto, вне продуктового контракта.
- Обновление инструмента способно изменить поведение без какого-либо изменения в продукте; различить «сломал образ» и «сломал update» по продуктовому артефакту нельзя.
- PATH-проводка user-home установок (`~/.local/bin`, `~/.opencode/bin`) — вопрос документации и home, не образа: свежий home не содержит скелетных shell-файлов; измерено 2026-12-01 — установщик OpenCode на таком home PATH не меняет (править нечего), установщик Claude Code PATH не правит; проводка (`~/.bashrc`, `~/.profile`) выполняется явно как шаг one-time install.

### Открытое

- Самопроизвольное фоновое автообновление remote extension не наблюдалось. Одно remote-событие зафиксировано 2026-12-02 в управляемом эксперименте с ручным триггером: документированный откат точной версией через CLI (закрепляет extension) и включение Auto Update оператором в UI — клиент сам обновил `anthropic.claude-code` в persistent home с 2.1.326 до 2.1.334 и снял закрепление (улики 82, 83).
- Agent Host (экспериментальная функция Remote-SSH) включён по default; влияние на lifecycle remote extensions/server не изучалось.
- PATH-проводка есть шаг one-time install, не образ: в home нет скелетных shell-файлов (`~/.profile`, `~/.bashrc`), измерено 2026-12-01; конкретный состав файлов называет документация установки.
- Standalone `claude`: решение по egress — за оператором (собственный маршрут исходящего трафика либо работа без standalone — extension самодостаточен); обход регионального ограничения продуктом не описывается и не выполняется.
- Каденс пересборки образа для системных пакетов (OpenSSH, tini, git) не определён: системный слой больше не несёт агентского ПО, но его обновления остаются ручными.
- Размещение LLM-credentials на devbox — решение и действие оператора, вне контракта продукта.
- Переход живого инстанса с эпохи A-1 (статус 2026-12-01): desktop-override `extensions.autoUpdate` снят (default возвращён), `remote.SSH.defaultExtensions` задан; оба remote extensions пока `pinned: true` — установлены по A-1 с точной версией, повторный CLI-вызов без версии pin сохранил; план — uninstall обоих → reconnect → свежая установка через `remote.SSH.defaultExtensions` без закрепления. User-level `update: "auto"` в persistent home задан, но до recreate старый образ продолжает подмешивать update-off policy (`/etc/opencode/opencode.json`, `OPENCODE_DISABLE_AUTOUPDATE`).

### Cross-refs

VS Code, official source:

- [extensionManagementService.ts#L1084-L1092](https://github.com/microsoft/vscode/blob/2242ebbb54efeeb0129e08e919e7e8d43033cd83/src/vs/platform/extensionManagement/node/extensionManagementService.ts#L1084-L1092) — правило `pinned`: свежая установка по голому ID не закрепляется; `@version` и VSIX закрепляют; существующий `pinned` сохраняется.
- [extensionManagementCLI.ts#L88-L100](https://github.com/microsoft/vscode/blob/2242ebbb54efeeb0129e08e919e7e8d43033cd83/src/vs/platform/extensionManagement/common/extensionManagementCLI.ts#L88-L100), [L242-L245](https://github.com/microsoft/vscode/blob/2242ebbb54efeeb0129e08e919e7e8d43033cd83/src/vs/platform/extensionManagement/common/extensionManagementCLI.ts#L242-L245) — `installGivenVersion`; [L180-L203](https://github.com/microsoft/vscode/blob/2242ebbb54efeeb0129e08e919e7e8d43033cd83/src/vs/platform/extensionManagement/common/extensionManagementCLI.ts#L180-L203) — уже установленный без `--force` CLI-командой не обновляется.
- [extensionsWorkbenchService.ts#L2468](https://github.com/microsoft/vscode/blob/0b29fac4db82c16c6e2dfd151692c1645b27031c/src/vs/workbench/contrib/extensions/browser/extensionsWorkbenchService.ts#L2468) — решение об auto-update читает client configuration; покрытие remote extensions — A-1 (source-backed).

VS Code, docs:

- [ssh.md#L181-L190](https://github.com/microsoft/vscode-docs/blob/8012cbd1f5704f82f0c4916839efcad26abe2468/docs/remote/ssh.md#L181-L190) — `remote.SSH.defaultExtensions` («Always installed»).
- [extension-marketplace.md#L100-L114](https://github.com/microsoft/vscode-docs/blob/8012cbd1f5704f82f0c4916839efcad26abe2468/docs/configure/extensions/extension-marketplace.md#L100-L114) — VSIX-установка отключает auto update по умолчанию (правило pinned); [L147-L159](https://github.com/microsoft/vscode-docs/blob/8012cbd1f5704f82f0c4916839efcad26abe2468/docs/configure/extensions/extension-marketplace.md#L147-L159) — снятие закрепления в UI.

Claude Code, docs:

- [Setup → Install](https://code.claude.com/docs/en/setup#install-claude-code) — native installer, фоновое автообновление; [Setup → Auto-updates](https://code.claude.com/docs/en/setup#auto-updates); [Setup → Disable auto-updates](https://code.claude.com/docs/en/setup#disable-auto-updates).
- [Troubleshoot → Verify your PATH](https://code.claude.com/docs/en/troubleshoot-install#verify-your-path) — установщик PATH не правит.

OpenCode:

- [config.mdx#L165-L178](https://github.com/anomalyco/opencode/blob/2c17863be2f7034f7c728e12666b49884c70c040/services/site/src/docs/content/config.mdx#L165-L178) — `update: "disable" | "notify" | "auto"`, default `notify`.
- [install#L69-L70](https://github.com/anomalyco/opencode/blob/2c17863be2f7034f7c728e12666b49884c70c040/install#L69-L70) — `INSTALL_DIR=$HOME/.opencode/bin`; [L404-L497](https://github.com/anomalyco/opencode/blob/2c17863be2f7034f7c728e12666b49884c70c040/install#L404-L497) — PATH в первый существующий shell-файл.
- [updater.ts#L695-L704](https://github.com/anomalyco/opencode/blob/2c17863be2f7034f7c728e12666b49884c70c040/packages/cli/src/services/updater.ts#L695-L704) — автоустановка обновлений только при `update: "auto"`.

## Amendment A-3 — transparent policy routing siblings (2026-12-04)

Амендмент фиксирует последствия [D-004](D-004-transparent-policy-routing-vpn-sidecar.md) для runtime-контейнера `devbox`.

### (1) Что не меняется

`tini` остаётся PID 1, `sshd` — foreground-процессом после root-bootstrap; пользовательские процессы выполняются под `DEVBOX_UID:DEVBOX_GID`. Контейнер `devbox` не получает TUN, `NET_ADMIN`, mihomo, Docker socket, новых binds и новых host-published портов. Standalone `claude` по-прежнему не обязателен; one-time standalone `opencode` остаётся prerequisite его extension; self-update extensions/CLI (Amendment A-2) не блокируется.

### (2) Что добавляется рядом, не внутри

В deployment-варианте `with-vpn` рядом с `devbox` появляются отдельные sibling-сервисы `router`, `route-init` и `vpn-<profile>` ([D-004](D-004-transparent-policy-routing-vpn-sidecar.md)). One-shot `route-init` с `network_mode: service:devbox` — единственный компонент, изменяющий default route `devbox`; он завершается и не оставляет постоянного привилегированного процесса в `devbox`.

### (3) DNS, default route и startup barrier

В `with-vpn` Docker embedded resolver `devbox` сохраняется, но его единственный external upstream — static IP router на `vpn-transit`; второго host-fallback нет. Default route `devbox` ведёт к router. Root-bootstrap до запуска `sshd` ограниченно ждёт readback default route, effective DNS upstream и SSH return rule; timeout = fail-before-sshd/unhealthy. Входящие SSH/SMB не заворачиваются в VPN: conntrack-исключение возвращает ответы принятых SSH-сессий через прежний gateway; Samba не затрагивается.

### (4) Ратификационные развилки

Оператор подтвердил 2026-12-04: направление transparent policy routing, startup barrier fail-before-sshd и conntrack SSH return path. Per-tool opt-in не является обязательным контрактом; default DIRECT сохраняет split routing. Named `egress` — опциональный profile, не глобальный proxy и не отмена исключения Microsoft Tunnel/Azure Relay.

### Cross-refs

- [D-004](D-004-transparent-policy-routing-vpn-sidecar.md) — топология, политика, приёмка.
- [D-002, Amendment A-1](D-002-sostoyanie-i-postavka.md) — canonical compose variants и VPN state.
- [D-003, Amendment A-1](D-003-failovyi-obmen.md) — network matrix.

## Amendment A-4 — постоянный `route-init` рядом с `devbox` (2026-12-16)

Амендмент фиксирует решение оператора от 2026-12-16 (постоянный `route-init`; «Внеси»)
и заменяет формулировку Amendment A-3 (2) об одноразовом `route-init`.

### (1) Что заменяется в A-3 (2)

«One-shot `route-init` с `network_mode: service:devbox` — единственный компонент,
изменяющий default route `devbox`; он завершается и не оставляет постоянного
привилегированного процесса в `devbox`» читается так: `route-init` остаётся единственным
компонентом, изменяющим default route `devbox`, и становится постоянным сервисом —
отдельный контейнер в том же netns `devbox` (`network_mode: service:devbox`),
`cap_drop: [ALL]`, точечный `NET_ADMIN`, без TUN, `no-new-privileges`,
`restart: unless-stopped`, healthcheck ([D-004, Amendment A-5](D-004-transparent-policy-routing-vpn-sidecar.md)).

### (2) Что не меняется

Внутри контейнера `devbox` привилегий по-прежнему нет: `tini` — PID 1, пользовательские
процессы — под `DEVBOX_UID:DEVBOX_GID`, без TUN, `NET_ADMIN`, mihomo, Docker socket,
новых binds и новых host-published портов (A-3 (1)). Общий PID namespace не появляется:
контейнеры `devbox` и `route-init` разделяют только сетевое пространство. Утверждение
«не оставляет постоянного привилегированного процесса в `devbox`» сохраняется в своём
предмете: постоянный процесс с точечным `NET_ADMIN` есть — но в соседнем контейнере, не
внутри контейнера `devbox`.

### (3) Что остаётся за A-3

Пункты A-3 (1), (3) и (4) не меняются; (3) о барьере читается с поправкой
[D-004, Amendment A-2](D-004-transparent-policy-routing-vpn-sidecar.md).

### Cross-refs

- [D-004, Amendment A-5](D-004-transparent-policy-routing-vpn-sidecar.md) — механизм,
  измерения на узле, требования к хранителю.
- [D-003, Amendment A-3](D-003-failovyi-obmen.md) — общее сетевое пространство без
  общего PID namespace.
- [D-002, Amendment A-3](D-002-sostoyanie-i-postavka.md) — снятие исключения из
  long-running-политики.
