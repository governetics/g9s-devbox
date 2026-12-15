# Runbook P2 — desktop VS Code и агентские инструменты (g9s-devbox)

Операторский runbook фазы P2: desktop Remote-SSH connect с client-managed
VS Code Server, автоустановка extensions при подключении, one-time установка
standalone CLI в persistent home, probes без LLM, git smoke и процедуры
restart/recreate с offline-readback. База узла (`.env`, host-prep, compose,
ключи, ротация) — [runbook P1](p1-local-core.md); здесь P1-процедуры не
повторяются. **Минимум, требуемый из P1 до начала:** healthy база узла
(host-prep и compose-дерево подготовлены), gitignored `.env` с ключами на
узле, минимум два SSH-ключа в `DEVBOX_AUTHORIZED_KEYS` — процедуры только в
P1 runbook.

Легенда обозначений: числа в backticks (`56`, `67`…) — файлы `evidence/NN-…`
каталога impl-сессии `261117-02-p2-vscode-agents` в доме проекта workbench,
справочные улики, для исполнения не обязательны; коды `V…` — строки матрицы
[validation report P2](../validation/p2-vscode-agents.md).

Контракт фазы (переработан решением оператора 2026-12-01):
**всё агентское ПО обновляется само, без обслуживания человеком.** Основание:
при выключенном автообновлении доступ к новым функциям фактически теряется —
оператора техподдержки нет, ручное обновление выполняться не будет.
Контрактные документы: [D-001](../architecture/decisions/D-001-runtime-devbox.md)
с **Amendment A-2** (самообновляющееся агентское ПО; прежний Amendment A-1 —
pinned manifest + convergence runner + `autoUpdate=off` — выведен из продукта
и сохранён как историческая запись) и
[D-002](../architecture/decisions/D-002-sostoyanie-i-postavka.md) (persistent
state). Продукт не несёт extension-манифеста, convergence runner'а и
блокировщиков обновлений; **точные версии extensions и CLI контрактом не
являются**. Приёмочные статусы —
[validation report P2](../validation/p2-vscode-agents.md).

Порядок фазы: **шаг 0 — определить режим контейнера и при состояниях (а)/(б)
выполнить переход на образ P2 (§1.2, §7.0)** → prerequisites и desktop setup
(§1) → первый connect и автоустановка extensions (§2) → one-time install
standalone CLI (§3) → кто и что обновляет (§4) → LLM-роутер и credentials
(§5, необязательный) → probes и git smoke (§6) → restart/recreate readback
(§7; приёмочные циклы §7.3/§7.4) → troubleshooting/recovery (§8) →
сеть/безопасность/пределы (§9).

Честные пределы P2 (не обещается):

- **Реальные LLM — вне приёмки P2.** LLM-роутер и credentials настраиваются
  на devbox (§5), но ни один шаг приёмки не делает login, не вводит
  credentials и не отправляет задач агентам; модельные запросы — отдельная
  проверка после P2.
- **Версии — движущаяся цель.** Обновления выполняют desktop client и
  вендоры; поведение продукта может измениться без изменения самого продукта
  (§9).
- **In-flight работа не сохраняется** (наследуется из P1): restart/recreate
  останавливает процессы; client-managed server update и автообновление
  extensions/CLI — не потеря state.
- **Persistence ≠ backup** (backup/restore — P6); пустые строки приёмки
  остаются `не доказано`.

## 1. Prerequisites, образ P2 и desktop setup

### 1.1 Что должно быть (наследие P1)

Один healthy `devbox` на узле из нового P2-образа `g9s-devbox:p2-local`
(build/recreate — сторона узла: агент сессии или оператор, §7.0; ID образа
текущей сборки фиксируется в validation report), host-prep выполнен,
минимум два ключа в
`DEVBOX_AUTHORIZED_KEYS`, endpoint `10.0.0.100:2222` доступен. P2 **не
меняет** сеть и ресурсы: наружу один endpoint, CPU `6.0`, memory `6656m`,
PIDs `1024`, логи `10m×3`, stop grace `30s`; новых host ports, binds, compose
env keys нет — P2-слой живёт в image, не в compose.

> С P3 (2026-12-07) у проекта появляются ещё endpoint'ы SMB и WebDAV; текущая поверхность описана в [runbook P3](p3-file-exchange.md). В командах без имени сервиса (`build`, `up -d`, `restart`, `up -d --force-recreate`) с P3 указывай `devbox`, если речь только о нём.

### 1.2 Образ P2 (целевой состав)

Образ = слой P1 + **два entrypoint'а — read-only probe + bounded-write git
smoke**:

- `/usr/local/bin/devbox-remote-probe` (§6.1) — строго read-only;
- `/usr/local/bin/devbox-git-smoke` (§6.4) — bounded-write: создаёт один
  fresh workspace и делает `git init`/commit внутри него, больше ничего не
  пишет.

С `v0.2.0` в базовом слое есть **workspace baseline** — `jq` и `python3`
(системные пакеты Debian с точными пинами, как остальные пакеты слоя). Это
общий рантайм обвязки рабочих мест: хуки разбирают JSON инструментов через
`jq`, часть измерений идёт через `python3`. Они не агентское ПО — Amendment
A-2 не затронут; без них обвязка не падает, а работает запасным грубым
разбором. Дискриминатор состава: `command -v jq python3` — в `v0.2.0` есть
оба, в `v0.1.0` нет ни одного.

В образе **нет**: standalone `claude`/`opencode`; extension-манифеста;
`devbox-vscode-converge`; update-off конфигов
(`/etc/claude-code/managed-settings.json`, `/etc/opencode/opencode.json`);
env-гейта `OPENCODE_DISABLE_AUTOUPDATE` (включая `SetEnv` в `sshd_config`);
VS Code Server и его preload (preload — предварительная укладка server'а или
extensions в образ; в этом продукте она отсутствует); версионных toolchain
проектов (Node.js, JDK, Maven) — они остаются вне образа и заводятся отдельным
решением под рабочее место. Entrypoint'ы
root-owned; probe — строго read-only, git smoke — bounded-write (§6.4).

**Определить режим текущего контейнера** — один проверочный набор в
integrated terminal (вторая команда — только если probe есть):

```bash
ls /usr/local/bin/devbox-remote-probe /usr/local/bin/devbox-vscode-converge 2>&1
/usr/local/bin/devbox-remote-probe | grep '^update-blockers:'
```

| Наблюдение | Состояние | Действие |
|---|---|---|
| нет ни probe, ни converge | **(а) чистый P1** | переход на образ P2 — §7.0 (build + recreate) |
| есть оба (`devbox-remote-probe` + `devbox-vscode-converge`); в выводе probe — PASS-строки `claude-managed-settings` / `opencode-managed-config` / `opencode-autoupdate-env` | **(б) образ прежнего контракта (P2 первой редакции)** — переходный период §3 | переход на образ P2 — §7.0 |
| probe есть, converge нет, `update-blockers: PASS` | **(в) новый образ** | работать по этому runbook |

Дискриминаторы прежнего контракта: наличие `/usr/local/bin/devbox-vscode-converge`
и трёх старых PASS-строк probe — в образе прежнего контракта стоит **старый
probe**, строки `update-blockers` в нём нет, и FAIL по блокировщикам он не
даёт никогда: старый probe проверяет, что блокировщики **на месте**
(pre-connect: `pass=8 fail=0 not_proven=3`, `RESULT: NOT_PROVEN`, rc 2;
после connect: `pass=10 fail=0 not_proven=0`, `RESULT: PASS`, rc 0 —
улики `62`, `65`).

Дополнительный (не обязательный) способ на узле — сверка ID:
`sudo -n docker inspect --format '{{.Image}}' <container>` против
[validation report](../validation/p2-vscode-agents.md). Исполнитель
node-проверок — любой с host-доступом к узлу (тот же принцип, что §7).

### 1.3 Desktop оператора

- VS Code с official **Remote - SSH** extension
  (`ms-vscode-remote.remote-ssh`). Референсная конфигурация этой фазы
  (**измерена 2026-12-01, не требование**): macOS `26.6.2`, VS Code `1.139.0`
  (commit `2242ebbb…`), arm64, Remote-SSH `0.128.0` — оператор подтверждает
  фактические значения на момент прогона.
- VS Code **user settings** (Settings UI или документированный
  `settings.json`; файл правится как штатная настройка клиента):

  ```json
  "remote.SSH.remotePlatform": { "g9s-devbox": "linux" },
  "remote.SSH.defaultExtensions": ["anthropic.claude-code", "sst-dev.opencode"]
  ```

  - `remote.SSH.remotePlatform` — иначе клиент запросит платформу при первом
    connect.
  - `remote.SSH.defaultExtensions` — список **«Always installed»**: Remote-SSH
    ставит перечисленные extensions на SSH-хост при подключении, если их там
    нет. Настройка действует на **все** SSH-хосты этого desktop-клиента — у
    оператора он один. Голые ID, **без** `@version` (§2.2, §8).
- **`extensions.autoUpdate` не выключать** — остаётся default (включён) для
  всего desktop-клиента. Никаких per-extension Auto Update opt-out создавать
  не нужно; обратное — закрепление версии (§8) — делается только осознанно.
- Readback настроек: Settings UI; та же строка видна в **Remote - SSH**
  output подключённого окна (`remote.SSH.defaultExtensions = […]`).
- **Known hosts / host keys** — до первого connect ключ devbox должен быть в
  `~/.ssh/known_hosts`. Процедура (на desktop-машине). **Основной путь —
  keyscan по внешнему порту** (плейсхолдеры — из доверенного конфига
  оператора, в репозиторий не пишутся; общее правило: внешний порт ≠ 22,
  ключ закреплять только после сверки fingerprint):
  1. Снять живой fingerprint по проброшенному порту и сверить:
     ```bash
     ssh-keyscan -T 10 -p <внешний порт> -t ed25519 <публичный адрес> 2>/dev/null | ssh-keygen -lf -
     ```
     Ожидание: fingerprint devbox `SHA256:e1eLio7qLntnO75+XJa8gBj2zPHzUXTEutRmA8/gtwU`
     (ED25519) — **тот же ключ хоста devbox**, что и на LAN-адресе
     (`[10.0.0.100]:2222`, P1 fingerprint).
  2. При точном совпадении — добавить строку ключа локально:
     ```bash
     ssh-keyscan -T 10 -p <внешний порт> -t ed25519 <публичный адрес> 2>/dev/null >> ~/.ssh/known_hosts
     ssh-keygen -F '[<публичный адрес>]:<внешний порт>' -f ~/.ssh/known_hosts   # до: не найден; после: найден
     ```
  3. **Запасной путь** (внешний порт ещё не проброшен, работа только из
     LAN) — keyscan LAN-адреса через jump и запись `[10.0.0.100]:2222`:
     ```bash
     ssh -o BatchMode=yes g9s-devbox-jump \
       'ssh-keyscan -T 10 -p 2222 -t ed25519 10.0.0.100 2>/dev/null' >> ~/.ssh/known_hosts
     ```
     (та же сверка fingerprint до добавления). Jump-ключ доверяется по
     fingerprint, полученному по доверенному каналу (P1 runbook /
     secrets-каталог); нужен только для запасного варианта и аккаунта узла.
  4. Несовпадение fingerprint — **стоп, ключ не принимать**: prompt
     «принять новый» не реакция (P1 runbook §7).
- **`~/.ssh/config`** — основной вариант: **прямой блок через внешний
  порт** (без jump; проверен 2026-12-03, `94` — keyscan на проброшенном
  порте вернул закреплённый ключ, реальный вход под `dev`); значения —
  из доверенного конфига оператора, в репозиторий не пишутся:

  ```sshconfig
  Host g9s-devbox
      HostName <публичный адрес>
      Port <внешний порт>        # не 22
      User dev
      IdentityFile <путь к ключу>
      IdentitiesOnly yes
      StrictHostKeyChecking yes
  ```

  Проверка без печати приватных данных: `ssh -G g9s-devbox` (HostName/Port
  — из доверенного конфига, User `dev`, без ProxyJump). VS Code
  (Remote-SSH) читает тот же `~/.ssh/config` — следующее подключение идёт
  напрямую; уже открытое окно держит прежний маршрут до переподключения.
  Из LAN тот же публичный порт доступен (hairpin) — одна запись годится и
  дома, и снаружи.
- **Запасной вариант — двухблочный через jump** (когда внешний порт не
  проброшен: только LAN / до проброса); значения — из доверенного конфига
  оператора:

  ```sshconfig
  Host g9s-devbox-jump
      HostName <адрес jump-хоста>
      Port <порт jump>
      User <аккаунт jump>
      IdentityFile <путь к ключу jump>
      IdentitiesOnly yes
      StrictHostKeyChecking yes

  Host g9s-devbox
      HostName 10.0.0.100
      Port 2222
      User dev
      ProxyJump g9s-devbox-jump
      IdentityFile <путь к ключу>
      IdentitiesOnly yes
      StrictHostKeyChecking yes
  ```

  Jump-вариант проверен агентом (`42-ssh-config-jump.log`,
  `SSH_CONFIG_JUMP=PASS`; P1 battery 9/9 — `43`, `44`); он же нужен для
  аккаунта узла (host-аккаунт — из доверенного конфига) и LAN-адресов.
- **Безопасность прямого маршрута:** SSH devbox виден из интернета — вход
  только по ключу (парольная аутентификация отключена и её отказ доказан
  P1 battery), порт нестандартный, ключ хоста закреплён после сверки
  fingerprint; по желанию — ограничение частоты подключений на роутере.

## 2. Первый connect: client-managed server и автоустановка extensions

*Client-managed* = server ставится и обновляется desktop-клиентом при
подключении, а не образом.

### 2.1 Connect

GUI-путь оператора: **Remote-SSH: Connect to Host… → `g9s-devbox`**;
workspace: открыть папку `/var/lib/devbox/workspaces`. Документированный
CLI-путь того же действия (проверен 2026-12-01, `56`):

```bash
code --new-window --remote ssh-remote+g9s-devbox /var/lib/devbox/workspaces
```

На macOS команда `code` доступна только после **Shell Command: Install
'code' command in PATH** (Command Palette); если она не установлена —
использовать GUI-путь через Command Palette, CLI-путь не обязателен.

Первый connect — server ставит сам desktop client: разрешить установку,
сохранить observable UI progress и **Remote - SSH** output. Ожидание в
output: установка в `/var/lib/devbox/home/.vscode-server`, загрузка tarball
самим узлом (`Downloading with curl` → `Download complete`), целостность
проверена клиентом (`Server integrity verified, version: <версия> / <commit> /
x64`), `Server setup complete`, `Server started`.

Затем в integrated terminal:

```bash
id
printf '%s\n' "$HOME"
```

Ожидание: `uid=1000(dev) gid=1000(dev)` и `/var/lib/devbox/home`.

### 2.2 Автоустановка extensions (`remote.SSH.defaultExtensions`)

Remote-SSH передаёт ID из `defaultExtensions` в server-side CLI как
`code --install-extension <id>` — **без версии и без `--force`**. Следствия
(official source, research `66`):

- свежая установка по голому ID **не закрепляется** (`pinned` не ставится) —
  дальше extension обновляет Marketplace при включённом desktop
  `extensions.autoUpdate` (default on);
- уже установленный extension не трогается (install без `--force` ничего не
  меняет), прежний `pinned` сохраняется — закреплённый ранее extension
  открепляется вручную (§8);
- установка через `code --install-extension id@version` или VSIX наоборот
  закрепляет версию (`pinned: true`) и выключает для неё автообновление —
  в штатном ходе фазы так не делать.

Ожидание после connect: обе cards — `anthropic.claude-code` и
`sst-dev.opencode` — в Extensions view, секция **SSH: g9s-devbox —
Installed**; версии — текущие Marketplace на момент установки (на
2026-12-01 это `2.1.333`; измеренная величина, **не требование**). В
**Remote - SSH** output строка `Extensions to install:` перечисляет оба ID —
readback настройки.

### 2.3 Нормы состояния и наблюдения real-env (2026-12-01)

- **Пустой `~/.vscode-server` до первого connect — норма, а не ошибка:**
  image не содержит server и не preload'ит его каталоги; server ставит
  desktop client при подключении. Healthcheck контейнера на это не завязан.
- **Второй server build (Agent Host) — что это.** Экспериментальная функция
  Remote-SSH (`remote.SSH.experimental.chat`, **включена по default**): при
  подключении она дополнительно скачивает второй server build (~694 МБ) в
  persistent home и запускает его процесс под `dev` (измерено — `57`). На
  работу editor'а и extensions это не влияет. Чтобы отключить — выставить
  настройку в `false` (страница настроек Remote-SSH,
  `code.visualstudio.com/docs/remote/ssh`); включать или выключать для
  devbox — решение оператора, на контракт P2 не влияет.
- **Extension Claude Code без credentials не делает модельных запросов.**
  При открытии панели выполняет не-LLM исходящие (телеметрия, реестр MCP —
  Model Context Protocol, серверная инфраструктура инструментов extension'а)
  и запускает bundled CLI служебными запросами; без credential модельных
  запросов нет (наблюдение `60`). Это ожидаемое поведение, не отказ.
- **Отклонённые WebSocket-попытки (наблюдение, не отказ).** В логе remote
  extension Claude Code — 11 × `Unauthorized WebSocket connection attempt`
  (2026-12-01, 10:03:40–10:03:50Z, ~1/с), все отклонены; по времени совпало
  с первым запуском TUI OpenCode. Повторный запуск TUI в pty (псевдотерминал)
  без VS Code —
  0 новых попыток; источник не установлен — перепроверить при следующем
  открытии integrated terminal без TUI (§8).
- Сохранённый **Remote - SSH** output — улика client-managed установки
  (V04); без неё server-часть остаётся `не доказано`.

## 3. One-time install standalone CLI

Предусловие: доступ под `dev` (plain SSH или integrated terminal remote
window; `id` → `uid=1000(dev)`). Home devbox **не содержит** `~/.bashrc` и
`~/.profile` — измерено (`69`); PATH-проводка делается явными шагами
one-time install (§3.2) и остаётся в persistent home. CLI ставится
**один раз** и дальше обновляется сам (§4); переживает restart/recreate
(§7). Extension и standalone независимы (§3.3).

**Переходный период** (относится только к инстансу, созданному **до**
переработки контракта; для свежей установки по этому runbook неприменимо):
до recreate на новом образе в контейнере продолжают действовать копии и
блокировщики старого контракта (`/usr/bin/claude`, `/usr/local/bin/opencode`,
`update: disable`, `OPENCODE_DISABLE_AUTOUPDATE`) — не целевое состояние,
снимается пересборкой/recreate (§3.2, §4; процедура перехода — §7.0). На
таком контейнере стоит **старый probe**: он FAIL по блокировщикам не даёт
никогда (он проверяет, что блокировщики **на месте**) — до reconnect
`pass=8 fail=0 not_proven=3`, `RESULT: NOT_PROVEN`, rc 2; после connect
`pass=10 fail=0 not_proven=0`, `RESULT: PASS`, rc 0 (улики `62`, `65`).
PASS-строки `claude-managed-settings` / `opencode-managed-config` /
`opencode-autoupdate-env` — сами по себе признак прежнего контракта.
Единственный достижимый случай `update-blockers: FAIL` — **новый** probe,
запущенный вручную в контейнере, где блокировщики ещё есть; в штатных
потоках он не встречается. Останавливаться по §8 из-за «старого» состояния
здесь не требуется, если оператор знает, что контейнер ещё не пересоздан
(способ определить режим — §1.2).

### 3.1 Claude Code — заблокировано регионом узла (измерено)

Установщик `https://claude.ai/install.sh` с исходящего адреса узла отдаёт
**302 → `https://claude.com/app-unavailable-in-region`** (HTML «App
unavailable in region»); установка не выполняется, home не изменяется
(`67`). Standalone `claude` на devbox отсутствует; в старом образе временно
остаётся закреплённый `/usr/bin/claude` (пропадёт при recreate). Extension
Claude Code ставится из Marketplace независимо от этого ограничения.

- Шаг **необязательный** и в настоящий момент **заблокированный**: решение —
  за оператором. Обход регионального ограничения не выполняется и в
  процедурах не описывается.
- Named limit: установка и, возможно, последующее автообновление зависят от
  доступности endpoint'ов вендора с исходящего адреса узла.
- PATH-подготовка на случай будущей доступности включена в проводку §3.2
  (строка `~/.local/bin`). При успешной установке: launcher
  `~/.local/bin/claude` (symlink в `~/.local/share/claude/versions/`),
  фоновое автообновление по default, `claude update` — немедленно (§8).

### 3.2 OpenCode (измерено 2026-12-01)

```bash
curl -fsSL https://opencode.ai/v2/install | bash
```

- Измерено (`68`): скрипт отдаётся (200), установщик ставит
  `~/.opencode/bin/opencode` (v2.4.3), rc 0. На home **без shell-файлов**
  установщик печатает `No config file found for bash. You may need to
  manually add to PATH: export PATH=…/.opencode/bin:$PATH` и **PATH сам не
  меняет** (создаёт только `~/.opencode/`) — логика «первого существующего
  shell-файла» на голом home вырождается в отказ от правки.
- **Явная PATH-проводка** — часть one-time install (файлы без секретов;
  на этом инстансе оба файла создавались при отсутствии — `69`, владелец
  `dev`, режим 0644). Guard от перезаписи чужих файлов — перед каждым
  `cat >`:

  ```bash
  test -e ~/.bashrc && echo 'EXISTS — не перезаписывать: добавьте в конец существующего файла две строки export PATH (как ниже)' \
    || cat > ~/.bashrc <<'EOF'
  # devbox: user-home agent tools installed by their official installers
  # (see docs/runbooks/p2-vscode-agents.md). The home has no skeleton rc
  # files, so the PATH wiring is written here explicitly.
  export PATH="$HOME/.opencode/bin:$PATH"
  export PATH="$HOME/.local/bin:$PATH"
  EOF
  test -e ~/.profile && echo 'EXISTS — не перезаписывать: убедитесь, что он подключает ~/.bashrc под bash (guard $BASH_VERSION + . ~/.bashrc)' \
    || cat > ~/.profile <<'EOF'
  # devbox: login shells read this file, interactive non-login shells read
  # ~/.bashrc. Source it here so both shell kinds see the user-home tools.
  if [ -n "$BASH_VERSION" ] && [ -f "$HOME/.bashrc" ]; then
      . "$HOME/.bashrc"
  fi
  EOF
  ```

  Второй export — подготовка под §3.1 (`~/.local/bin`). `~/.profile`
  обязателен: `~/.bashrc` читают только interactive-оболочки — **без него
  login-shell пользовательскую копию PATH не видит** (измерено, `69`).
  После проводки и login-, и interactive-shell резолвят `opencode` →
  `/var/lib/devbox/home/.opencode/bin/opencode`. Записи PATH могут
  дублироваться (VS Code env-resolution плюс `~/.bashrc`) — безвредно
  (измерено, `82`). В переходный период в PATH выигрывает
  **пользовательская копия** — `~/.bashrc` подставляет `~/.opencode/bin`
  впереди; системная `/usr/local/bin/opencode` остаётся мёртвым грузом до
  recreate. Проверка: `command -v opencode` в новом terminal/сессии.
- **Автоустановка обновлений — не default** (default `notify`). User-конфиг
  (создан 2026-12-01, `69`):

  ```bash
  mkdir -p ~/.config/opencode
  printf '{ "update": "auto" }\n' > ~/.config/opencode/opencode.json
  ```

  Readback: `cat ~/.config/opencode/opencode.json`. По документации проверка
  обновления выполняется **при запуске CLI**; автоустановка не перезапускает
  уже работающий server/TUI — новая версия подхватывается при следующем
  запуске. До recreate на новом образе (только для инстанса, созданного до
  переработки) действуют управляемый `/etc/opencode/opencode.json`
  (`update: disable`) и env-гейт `OPENCODE_DISABLE_AUTOUPDATE=1` старого
  образа — автообновление реально заработает только после пересборки; до
  тех пор `update check skipped reason=disabled` в логах — ожидаемо,
  не отказ.
- Ручное обновление: `opencode upgrade` (§8).

### 3.3 Extension vs standalone: кто что несёт

- **Extension Claude Code** несёт собственный bundled CLI (версия extension =
  версия bundled CLI); для `claude` в integrated terminal нужна **отдельная**
  standalone-установка — bundled CLI наружу как `claude` не предоставляется.
- **Extension OpenCode** CLI **не содержит**: команда `Open opencode`
  создаёт terminal и отправляет `opencode` — разрешение имени выполняет
  shell через PATH. Без standalone-установки (§3.2) discovery не работает.

## 4. Что и как обновляется само

| Компонент | Кто ставит | Кто обновляет | Условие |
|---|---|---|---|
| VS Code Server | desktop client (Remote-SSH) при подключении | desktop client при подключении/обновлении desktop-клиента | commit server'а следует версии desktop-клиента; egress |
| Extensions (`anthropic.claude-code`, `sst-dev.opencode`) | Remote-SSH при подключении, если нет (`defaultExtensions`) | Marketplace через desktop client | `extensions.autoUpdate` default (on); extension не закреплён (`pinned: false`); egress |
| Claude Code standalone | one-time установщик (§3.1), один раз | сам CLI, фоновое автообновление | default поведение; egress до endpoint'ов вендора; установка с адреса узла сейчас заблокирована регионом (§3.1) — строка описывает поведение «если установлен» |
| Claude Code bundled CLI (внутри extension) | ставится вместе с extension | вместе с extension | без отдельной настройки |
| OpenCode standalone | one-time установщик (§3.2), один раз | сам CLI | `update: "auto"` в `~/.config/opencode/opencode.json`; egress |
| Образ и entrypoint-скрипты | agent build (§7.0) | **никто — не самообновляются** | обновляются только пересборкой/recreate (§7.0) |

Всё перечисленное лежит в persistent home (`/var/lib/devbox/home`) и
переживает restart/recreate. Обновление может произойти **в любой момент**
включённого автообновления, в том числе между before/after замерами §7 —
смена версии фиксируется как recorded event, не как расхождение (§7.5).
Переходный период до recreate на новом образе (относится только к инстансу,
созданному до переработки; для свежей установки неприменимо): блокировщики
старого образа (§3) ещё действуют — автообновление OpenCode не срабатывает,
standalone `claude` отсутствует; целевое состояние таблицы достигается после
пересборки/recreate.

## 5. LLM-роутер и credentials (необязательный site-specific шаг)

**Этот раздел — необязательный шаг, зависящий от площадки.** Продукт не
поставляет ни адрес роутера, ни credential; без этого шага panel Claude Code
хватает входа учётной записью вендора, а для приёмки P2 LLM-запросы не
нужны. Всё ниже — только если оператор решит подключить роутер.

- **Настройки читаются на devbox.** Claude Code в remote window читает
  настройки той машины, где работает: user-настройки
  `~/.claude/settings.json` в persistent home, проектные
  `.claude/settings*.json` рабочей папки, managed
  `/etc/claude-code/managed-settings.json`. Файлы клиентской машины туда
  **не попадают** (наблюдение с уликой `75`: remote-лог искал настройки
  только на devbox — `~/.claude/settings.json`, workspace
  `.claude/settings*.json`, managed `/etc/claude-code/`; env клиента sshd не
  передаёт). Локальный `settings.json` Mac на remote не действует.
- **Что за файл и какие переменные.** Пользовательские настройки Claude Code
  на devbox — `~/.claude/settings.json` (JSON с блоком `env`). Имена
  переменных — по официальной документации (`code.claude.com/docs/en/llm-gateway-connect`,
  сверено 2026-12-01): endpoint — `ANTHROPIC_BASE_URL`; credential —
  `ANTHROPIC_AUTH_TOKEN` (bearer / Authorization header) либо
  `ANTHROPIC_API_KEY` (API key / x-api-key); **если тип credential не
  указан площадкой — `ANTHROPIC_AUTH_TOKEN`**. Значения секретов в runbook,
  логах и уликах не приводятся.
- **Исполнители.** Файл собирает **оператор** (рабочая копия — в
  secrets-каталоге дома проекта в workbench, gitignored). Переносит на
  devbox — **агент вслепую** по правилам
  `{instance_root}/projects/g9s-devbox/secrets/CLAUDE.md` и
  `{instance_root}/projects/g9s-devbox/secrets/INDEX.md` (`{instance_root}` —
  корень верстака: каталог, где лежат `projects/<slug>/` и `dirijet/`;
  содержимое агент не читает, сверяет только хеш `MATCH`/`MISMATCH`,
  целевой режим `0600`), **либо оператор сам копирует файл** любым
  безопасным способом — оба пути
  допустимы. Факт 2026-12-01: файл перенесён агентом (`MATCH`, режим 0600);
  реальное использование роутера — вне приёмки P2 и в отчёте валидации
  строкой «доказано» не является.
- **Адрес LLM-роутера — два измеренных варианта** (2026-12-01).
  **Рекомендация для нового оператора: по умолчанию `<имя роутера
  оператора>` по HTTPS** —
  документированная форма, TLS проверен. Прямой **`http://10.0.0.100:4000`**
  — вариант, принятый на этом инстансе: доступен с devbox, приём CLI
  значения с `http://` официальной документацией не подтверждён
  (research `66`), но по наблюдению оператора CLI его принял; решение
  2026-12-01 — прямой вариант.
- **Реальные LLM-запросы — вне приёмки P2.** Настройка credentials не
  является зелёным критерием фазы; после настройки агент по-прежнему не
  выполняет модельных запросов в рамках P2, значения не попадают в
  улики/логи/память.

## 6. Probes и git smoke

### 6.1 Read-only probe

```bash
/usr/local/bin/devbox-remote-probe
```

Read-only проверки:

- identity (`id` — именно `dev`, `HOME` ровно `/var/lib/devbox/home`);
- `git --version`;
- **отсутствие блокировщиков обновлений** прежнего контракта: два
  managed/system-файла (`/etc/claude-code/managed-settings.json`,
  `/etc/opencode/opencode.json` — FAIL при существовании) и три env-гейта
  (`OPENCODE_DISABLE_AUTOUPDATE`, `DISABLE_AUTOUPDATER`, `DISABLE_UPDATES` —
  FAIL только при значении `1`/`true`; значения вроде `0`/`false` отказом не
  считаются). Каждый сработавший блокировщик называется в выводе отдельно;
- presence `opencode` — отсутствие в PATH даёт **`NOT_PROVEN`**: CLI нужен
  extension'у `sst-dev.opencode`; до one-time install (§3.2) `NOT_PROVEN` —
  ожидаемое состояние свежего devbox, не ошибка;
- presence `claude` — **информационная строка, не FAIL и не NOT_PROVEN**:
  standalone `claude` необязателен — extension несёт собственный bundled
  CLI, а установщик с адреса узла заблокирован регионом (§3.1); ABSENT —
  норма;
- наличие `code` CLI: при наличии — строка
  `code-cli: PASS: code CLI found on PATH` плюс `code-version` /
  `code-extensions`; при отсутствии — три NOT_PROVEN-строки `code-*`
  (ожидаемо в plain SSH, «дочищать» скрытыми server paths запрещено).

Итог на исправной системе **без** standalone `claude` — `RESULT: PASS`
(rc 0) — **после** one-time install OpenCode (§3.2) и первого connect; до
этого — `NOT_PROVEN` по соответствующим строкам. Формат итога:
`summary: pass=… fail=… not_proven=…` и
`RESULT: PASS` (rc 0) / `RESULT: FAIL` (rc 1 — есть FAIL) /
`RESULT: NOT_PROVEN` (rc 2 — FAIL нет, есть NOT_PROVEN). Перечень и точные
тексты строк — в output прогона; ожидания для приёмки —
[validation report](../validation/p2-vscode-agents.md).

Test-only переменная `DEVBOX_PROBE_SYSTEM_ETC` переопределяет базовый
каталог проверки двух файловых блокировщиков; в реальной работе она не
задаётся — если задана, проверка файловых блокировщиков читается как
`NOT_PROVEN` (под override `PASS` недостижим — только FAIL или NOT_PROVEN).

Probe строго read-only: не запускает claude/opencode без version-флага, не
делает login/LLM, не мутирует git, секреты и environment целиком не печатает;
git smoke сам не вызывает (§6.4).

### 6.2 Claude Code: диагностика (read-only)

`claude doctor` под `dev` — штатная read-only диагностика standalone (rc 0
ожидаем): тип установки (native home-установка §3.1), статус и последние
попытки автообновления, проблемы окружения; полезна при разборе «обновления
не приходят» (§8). Доступна только после появления standalone `claude` —
сейчас установка заблокирована регионом узла (§3.1), поэтому probe печатает
для `claude` информационную ABSENT-строку (§6.1) — ожидаемая норма. Запрещено:
login/sign-in, ввод credentials, tasks/prompts. Расхождение версий bundled
CLI (extension) и standalone — норма, они обновляются независимо (§3.3, §4).

### 6.3 OpenCode: discovery operator-only

Выполняет оператор (агент TUI за оператора не запускает):

1. Command Palette (`Cmd+Shift+P` на macOS / `Ctrl+Shift+P` на Linux/Windows)
   → набрать `opencode` → **`Open opencode`**. Extension сам создаёт
   terminal и отправляет `opencode` — discovery выполняется через shell PATH
   (поэтому обязателен §3.2).
2. Discovery доказан, когда CLI стартует из PATH и появляется TUI
   (терминальный пользовательский интерфейс OpenCode). Ничего не вводить:
   не выбирать model, не отправлять task, не делать auth.
3. Завершить TUI обычным Ctrl+C.

**Native service после выхода из TUI — норма** (наблюдение `59`, принято
оператором 2026-12-01): остаётся per-user `opencode serve --service` под
`dev`, listener только `127.0.0.1` внутри контейнера (не published),
умирает вместе с контейнером и после рестарта сам не возвращается
(поднимется при следующем TUI). Не останавливать и не «чинить».
State в persistent home (`~/.config/opencode/service.json`,
`~/.local/state/opencode/`, `~/.local/share/opencode/`) переживает
restart/recreate как часть home.

### 6.4 Git smoke

```bash
/usr/local/bin/devbox-git-smoke
```

Один прогон = **один fresh persistent workspace**: `mktemp -d` создаёт
`/var/lib/devbox/workspaces/devbox-git-smoke-XXXXXX`, пишет deterministic
`devbox-git-smoke.txt` и `.vscode/settings.json` (`files.autoSave: off`),
делает `git init`, ставит **repo-local** test identity
(`devbox-git-smoke <devbox-git-smoke@invalid>`; `--global` не используется),
commit и readback HEAD двумя независимыми командами. Успех —
`workspace: <путь>`, `head: <hash>`, `RESULT: PASS`, rc 0; любая отказная
ветка — `RESULT: FAIL`, rc 1, с причиной; workspace остаётся на месте.

Hard limits: прогон от **root отказывается до создания чего-либо**; no
remotes — явный `git remote` readback; no credentials, no push/fetch/clone,
**no deletes**; smoke не трогает ничего вне созданного workspace.

Накопление workspaces: каждый прогон оставляет новый каталог — ожидаемое
поведение. Очистка старых smoke-workspaces — **названный предел**: P2 её не
выполняет (no-deletes предел §9); это отдельное ручное решение оператора на
узле, вне фазы.

## 7. Restart / recreate: два независимых цикла readback

Restart и recreate — **два полных независимых цикла**, каждый со своим
набором before/after: before-readback → disconnect → offline before-manifests
→ restart/recreate → offline after-manifests **до reconnect** → reconnect тем
же desktop-клиентом + after-readback. Не объединять restart и recreate в один
before/after set. Оба цикла начинаются только когда desktop state уже
существует (server, extensions, CLI). Циклы §7.3/§7.4 — **приёмочные**: для
обычного первого запуска продукта они не обязательны.

**Определения.** *Offline* в этом разделе = remote window закрыт (server и
extension host остановлены), контейнер работает. *Compose-команды* выполняются
**на узле**, в дереве продукта этого узла (текущее —
`/tmp/g9s-devbox-p2.aLMc97`; в общем случае — каталог, подготовленный по P1
runbook), от host-пользователя узла (аккаунт — из доверенного конфига
оператора); docker — через `sudo -n` (socket
принадлежит root): `sudo -n docker compose --env-file .env -f
deploy/compose.yml …`; `.env` подключается по пути, значения не читаются.
**Исполнитель шагов этого раздела — любой, у кого есть host-доступ к узлу**
(host-пользователь узла, docker через `sudo -n`): агент сессии или сам
оператор — роли взаимозаменяемы; в уликах называется фактический исполнитель.

### 7.0 Переход на образ P2

Три шага (исполнитель — см. определения выше):

1. **Сборка** — на узле, в дереве продукта, docker через `sudo -n`:

   ```bash
   sudo -n docker compose --env-file .env -f deploy/compose.yml build devbox
   ```

   Running container продолжает держать прежний образ до recreate.
2. **Recreate** — по §7.4 (`sudo -n docker compose --env-file .env -f
   deploy/compose.yml up -d --force-recreate devbox`) с обычными оговорками §7.4:
   bind-дерево переживает, `/tmp` контейнера теряется, in-flight процессы
   останавливаются.
3. **Проверка режима** — по §1.2: probe без строк `update-blockers: FAIL:`,
   `devbox-vscode-converge` отсутствует, ID образа совпадает с указанным в
   [validation report](../validation/p2-vscode-agents.md).

**Исправление к прежней версии runbook: манифесты хранить вне контейнера.**
`/tmp` контейнера переживает restart, но **не переживает recreate** —
манифесты, положенные в контейнерный `/tmp`, цикл recreate теряет. Манифесты
сохраняются на машине исполнителя (агент — локально на своём рабочем месте,
например `/tmp/p2-manifests/`; оператор — в локальном файле вне devbox);
в улики идут итоговые sha256 и diff, не сырые манифесты.

Обязательный порядок офлайн-состояний: **сначала** оператор disconnect'ит
remote window, **затем** снимаются offline manifests — снимок при живом
подключённом окне offline не называется и уликой before/after не служит.
After-manifests снимаются тоже офлайн, **до** reconnect'а. Container ID
фиксируется в after-точке: **тот же** для restart, **новый** для recreate.

**Одно окружение на цикл.** `code`-зависимые шаги выполняются в VS Code
integrated terminal; before/after идут в одинаковом integrated-terminal
environment (не обязательно буквально тот же terminal process). Plain SSH
годится для standalone/agent-проб, но там `code`-строки ожидаемо NOT_PROVEN,
и такой вывод **не сравнивается** с integrated-terminal before/after.

### 7.1 Before-readback (connected, integrated terminal)

```bash
id && printf '%s\n' "$HOME"
code --list-extensions --show-versions
claude --version
opencode --version
/usr/local/bin/devbox-remote-probe
```

Версии extensions и CLI фиксируются **как есть** — после операции они могут
уйти вперёд из-за автообновления (§7.5), это не расхождение.

### 7.2 Offline manifests (после disconnect; исполнитель — агент на узле)

Null-safe манифесты **обычных файлов**; полный stdout каждого сохраняется в
файл **вне контейнера** (пример пути на машине исполнителя:
`/tmp/p2-manifests/<phase>-server.manifest`), итоговый hash печатается в
улюку. `<phase>` — `restart-before` / `restart-after` / `recreate-before` /
`recreate-after`:

```bash
# Container ID: до операции и после (тот же для restart, новый для recreate)
sudo -n docker ps --filter name=devbox --format '{{.ID}}'

# Manifest ~/.vscode-server (полный stdout -> файл вне контейнера)
find /var/lib/devbox/home/.vscode-server -type f -print0 \
  | sort -z | xargs -0 -r sha256sum | sha256sum

# Manifest workspaces (включает P1 p1-persistence.txt и git-smoke файлы)
find /var/lib/devbox/workspaces -type f -print0 \
  | sort -z | xargs -0 -r sha256sum | sha256sum
```

`-print0 | sort -z | xargs -0 -r` — null-safe к пробелам/переводам строк в
именах; `-r` не зовёт sha256sum на пустом вводе. Голый `find | xargs` без
`-print0`/`-0` ненадёжен и не используется. Пути `/var/lib/devbox/…`
**одинаковы** внутри контейнера и на узле (корень bind-монтирования —
единственного persistent mount этого продукта с подкаталогами
home/workspaces/system/services) — команды работают в обеих средах без
правки. `p1-persistence.txt` — сторожевой файл persistence-пробы P1 в
workspaces. Сравнение after с before — по сохранённым манифестам (`diff`),
не по одному числу. Ожидание **offline** diff — **пустой**: это состояние с
закрытым окном **до reconnect**, tree агентом не меняется; изменения,
произошедшие после reconnect (автообновление клиента/вендора), — recorded
event по §7.5 и в offline diff не попадают. Между before и after новые
git-smoke прогоны не делать — новый workspace закономерно разошёл бы
workspace-manifest.

### 7.3 Цикл 1 — restart

1. Before-readback (§7.1) → оператор закрывает remote window/disconnect и
   сообщает агенту; после disconnect server до reconnect не запускать.
   Закрытие окна останавливает server и extension host — ожидаемо.
2. Агент: offline before-manifests (§7.2, `restart-before`) + container ID.
3. Агент на узле (см. определения §7): `sudo -n docker compose --env-file
   .env -f deploy/compose.yml restart devbox`. Container ID не меняется; in-flight
   процессы остановлены (named limit), файлы на месте.
4. Агент: offline after-manifests (`restart-after`) **до reconnect**;
   container ID обязан остаться **тем же**.
5. Оператор: reconnect тем же desktop-клиентом + after-readback (§7.5).

### 7.4 Цикл 2 — recreate

Новый полный набор, не переиспользует before цикла 1:

1. Before-readback (§7.1) → disconnect → агент: offline before-manifests
   (`recreate-before`) + container ID.
2. Агент на узле (см. определения §7): `sudo -n docker compose --env-file
   .env -f deploy/compose.yml up -d --force-recreate devbox`. Bind-дерево —
   bind-монтирование `/var/lib/devbox`, единственный persistent mount
   продукта (подкаталоги home/workspaces/system/services) — переживает:
   включая `~/.vscode-server`, standalone CLI, shell-файлы и конфиги home.
   Только `/tmp` контейнера теряется.
3. Агент: offline after-manifests (`recreate-after`) до reconnect; container
   ID обязан **измениться**.
4. Оператор: reconnect тем же desktop-клиентом + after-readback (§7.5).

### 7.5 After-readback (operator reconnect, integrated terminal)

Для обоих циклов:

- `id` + `HOME` — прежние; reconnect в UI тем **же** desktop-клиентом;
- в **Remote - SSH** output — `Found existing installation at
  /var/lib/devbox/home/.vscode-server…` (server взят из сохранённого дерева,
  без новой загрузки); если client предложил/выполнил server update —
  сохранить версии и output до/после (улика V13);
- `code --list-extensions --show-versions` — оба extension на месте; версии
  могут отличаться от before (Marketplace-автообновление) — recorded event;
- `claude --version`, `opencode --version` — на месте; версии могут уйти
  вперёд (автообновление вендора) — recorded event;
- `/usr/local/bin/devbox-remote-probe` — ожидаем `RESULT: PASS` (rc 0):
  identity/git/отсутствие блокировщиков/presence — без изменений;
- workspace: `diff` сохранённых before/after манифестов — P1
  `p1-persistence.txt`, git-smoke файлы на месте;
- container ID: same (restart) / new (recreate).

Семантика:

- **Client server update ≠ потеря state** — ожидаемое поведение
  client-managed модели, state остаётся.
- **Image rollback ≠ rollback persistent home** — откат системного образа не
  откатывает server/extensions/CLI в home (§9).
- **Смена версии extensions/CLI между замерами ≠ расхождение** —
  автообновление включено контрактом; смена фиксируется как recorded event
  (версии до/после), не как провал persistence.

## 8. Troubleshooting и recovery

Принцип: любая ошибка — сохранить точный текст / terminal output / rc и
остановиться. Никаких скрытых путей: не «дочищать» NOT_PROVEN ручным поиском
server paths. **Destructive действия (Remote-SSH: Kill VS Code Server on
Host / Uninstall, удаление `~/.vscode-server`, `rm -rf` state) процедурами
P2 не являются**; если их предлагает UI при штатном ходе — не выполнять,
зафиксировать, эскалация оператору.

| Ситуация | Видимость | Реакция |
|---|---|---|
| `claude`/`opencode` не найдены в integrated terminal (`command not found`, probe NOT_PROVEN) | probe/output | два случая: one-time install (§3) ещё не сделан — норма свежего devbox; либо сделан, но PATH не попал в shell integrated terminal — проверить наличие файлов установки (`~/.local/bin/claude`, `~/.opencode/bin/opencode`), проводку в `~/.bashrc`, открыть **новый** terminal; сохранять output |
| Extension не появился после reconnect при настроенном `defaultExtensions` | Extensions view / Remote - SSH output | проверить readback настройки (строка `remote.SSH.defaultExtensions` в output), egress до Marketplace (§9); повторить reconnect; сохранить output; ручной `code --install-extension <id>` — только как задокументированный обход с пометкой в уликах |
| Версия extension не меняется при доступных обновлениях | Extensions view | закрепление: установка с `@version`/VSIX ставит `pinned: true` и отключает автообновление **только для него**. Снятие: Extensions view → right-click на card → **Auto Update** (включить). Documented CLI-команды «unpin» нет |
| Ручной откат версии extension | Extensions view | right-click → **Install Another Version** → выбрать версию. Выбранная версия ставится **закреплённой** (`pinned: true`) — осознанное действие, после которого автообновление для этого extension выключено (снять по предыдущей строке) |
| Ручное немедленное обновление CLI | terminal | `claude update` (немедленно) / `opencode upgrade`; background-автообновление при этом не отключается |
| Обновления CLI не приходят | `claude doctor` / логи | `claude doctor` показывает тип установки, статус и ошибки попыток обновления; проверить egress до endpoint'ов вендора; для OpenCode — readback `{"update":"auto"}` (default `notify` только уведомляет) |
| Установщик вендора недоступен с узла (HTTP 302 / «unavailable in region», egress-ошибка) | output install-команды | зафиксировать точный вывод; обход регионального ограничения не выполняется; решение за оператором (текущий случай — Claude Code, `67`) |
| Native service `opencode serve --service` висит после TUI | process/listener | норма (§6.3): per-user, listener только `127.0.0.1` внутри контейнера, не published, умирает с контейнером, сам не возвращается. Не останавливать |
| Client предлагает/выполняет server update при reconnect | UI / Remote - SSH output | разрешить, сохранить версии и output до/после — это улика V13, не отказ и не потеря state |
| Marketplace/egress недоступен при connect | install-ошибки в output | видимый отказ сети, не offline-режим: зафиксировать output, восстановить доступ, reconnect; extensions без egress не установятся, CLI-обновления не придут |
| `devbox-remote-probe` FAIL (rc 1) | summary + RESULT | остановка; зафиксировать полный output. На контейнере прежнего контракта старый probe FAIL не даёт никогда (§3) — его PASS-строки `claude-managed-settings` / `opencode-managed-config` / `opencode-autoupdate-env` признак прежнего контракта; `update-blockers: FAIL` возможен только от нового probe, запущенного вручную в ещё не пересозданном контейнере — это не отказ приёмки |
| Неожиданный auth/update prompt Claude/OpenCode | UI/TUI | стоп, зафиксировать, ничего не вводить (credentials — только по §5) |
| Отклонённые `Unauthorized WebSocket connection attempt` в логе remote extension Claude Code | extension log | наблюдение, не отказ (§2.3): зафиксировать контекст (был ли TUI OpenCode), перепроверить при следующем открытии integrated terminal без TUI |
| Host-key mismatch при connect | UI prompt | не принимать, остановка (P1 runbook §7) |

## 9. Сеть, безопасность и пределы

- **Сеть/поверхности не меняются:** один published endpoint
  `10.0.0.100:2222 → 22` (P2 не добавляет endpoint'ов; с установленным P3
  добавляются SMB и WebDAV — [runbook P3](p3-file-exchange.md)); новых host ports, binds, `docker.sock`, host-home
  mounts, compose env keys нет. P2-слой — image: два entrypoint'а —
  read-only probe + bounded-write git smoke (§1.2), root-owned.
- **Egress для самообновления** — контрактное требование: desktop client и
  вендоры обновляются только при доступности их endpoint'ов (Marketplace,
  claude.ai/Anthropic, opencode.ai); доступность может зависеть от региона
  исходящего адреса узла — измерено: установщик Claude Code отдаёт
  302 → `app-unavailable-in-region` (`67`), обход не выполняется (§3.1).
  Открытые порты на момент приёмки — point-in-time наблюдение скана V14;
  критерий V14 — по контейнеру devbox, уточнён оператором 2026-12-03
  ([validation report](../validation/p2-vscode-agents.md)). Входящих
  поверхностей автообновление не добавляет: слушатели server'ов — только
  loopback/unix, native service OpenCode — `127.0.0.1` и не published.
- **Ресурсы без изменений:** CPU `6.0`, memory `6656m`, PIDs `1024`, логи
  `10m×3`, stop grace `30s`; healthcheck P1 не завязан на VS Code/extension/
  LLM readiness.
- **Без LLM и секретов:** приёмка P2 не выполняет LLM-запросы и не вводит
  credentials (§5); значения секретов не печатаются в логи/улики; `.env`
  gitignored, `.dockerignore` держит `.env`/`.git`/`secrets/` вне build
  context.
- **Non-root:** server, extensions, CLI и все процессы — под `dev`
  (uid/gid `1000`).

**Named limits P2:**

- **Версии — движущаяся цель.** Точные версии extensions и CLI не контракт;
  обновление вендора может изменить поведение без изменения продукта.
- **Нет product-level rollback для extensions/CLI:** откат образа не трогает
  persistent home — на него image rollback не распространяется. Ручные
  рычаги: Install Another Version (extensions; закрепляет, §8), переустановка
  установщиком (CLI ставит текущую; документированного downgrade-пути для
  standalone CLI в официальных docs не приведено).
- **Remote-событие автообновления**: до управляемого эксперимента не
  наблюдалось; 2026-12-02 наблюдено одно remote-событие с ручным триггером
  (документированный откат + включение Auto Update оператором в UI —
  `82`/`83`); самопроизвольное фоновое обновление remote extension не
  наблюдалось; событие обновления VS Code Server — `не доказано` (V13).
- In-flight работа не переживает restart/recreate; persistence ≠ backup
  (backup/restore — P6).
- LLM-запросы (реальные), backup, P3–P6 (файловые сервисы, agent lifecycle,
  публичный образ, removal/redeploy) — вне P2.
- **Полномочия:** GUI-only наблюдения — оператор; CLI-пробы/узел — агент;
  commit/push/deploy — отдельные санкции, этим runbook'ом не разрешаются.
