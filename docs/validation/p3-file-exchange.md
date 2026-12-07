# Validation report — P3 файловый обмен: Samba, WebDAV и selective export (g9s-devbox)

**Дата среза:** 2026-12-07 · **Фаза:** P3 · **Сессия:** impl
`261204-01-p3-file-exchange` (дом проекта в workbench) ·
**Итог: P3 реализован, проверен на тестовом стенде и переведён в live
(2026-12-07); gate держится на одном шаге оператора — проверке SMB через
Finder.** Security mutation `wide links` выполнена по санкции оператора и
прошла. На рабочем проекте `up -d` не пересоздал `devbox`, restart и recreate
сохранили `home`/`workspaces`, P1 battery 9/9, сторонние сервисы узла не
изменились. Не засчитано: операции с файлами через Finder (агенту их не даёт
локальная защита macOS), reconnect VS Code после recreate, второй
авторизованный ключ оператора, governetics Path A.

Отчёт для операторов. Улики `NN` — файлы `evidence/NN-…` каталога названной
сессии; индекс и оговорки — `EVIDENCE.md` там же. Операторские процедуры —
[runbook P3](../runbooks/p3-file-exchange.md). Отчёт не разрешает
commit/push/deploy/publish/tag и не является приёмкой P3V/P4–P6.

## Коды статусов и классы среды

- **PASS real-env** — критерий строки доказан на Linux-узле в TEST T/T2;
  это не означает live-переход или gate фазы.
- **PASS local-only** — заявленный метод исполнен только на macOS/Docker
  Desktop или local test-double; real-env не засчитывается.
- **PARTIAL** — часть критерия доказана real-env, но обязательная часть
  отсутствует либо финальная ревизия соответствующего кода имеет только local
  результат.
- **PENDING** — предмет пробы не выполнен; причина названа.
- **local** = macOS, включая реальные upstream-образы и test-double docker/yq;
  **TEST** = изолированные тестовые проекты и host roots на Linux-узле;
  **live** = рабочий проект. Live read-only baseline не равен live-приёмке.

Невалидные участки улик не повышают статус. Заголовок сценария без
подтверждённого результата не считается PASS.

## Среда и исполнители

- **Linux-узел:** Ubuntu 24.04.4, x86_64, kernel `6.8.0-149-generic`;
  Docker **29.10.0**, Compose **v5.7.1** (`04b`, `07`; live read-only).
- **Локальный контур:** macOS 26.6.2, Docker 29.10.1, Compose v5.8.1;
  F4 stand — bash 3.2, jq 1.7.1, test-double docker/yq (`69`). Local не
  заменяет Linux real-env.
- **Образы:** `drakkan/sftpgo:v2.7.6`, `crazymax/samba:4.23.8`; yq в Samba
  image v4.53.3. Load-bearing upstream facts сверены research R1/R2 и
  менеджером (`08`–`09d`, `52b`).
- **TEST T:** UID:GID `1000:1000`; **TEST T2:** произвольный numeric
  `2000:2000` без host account. Оба на отдельных временных host roots, с
  credentials, сгенерированными вслепую; значения в отчёт не входят.
- **Произвольный UID:** host-prep, siblings, SMB/WebDAV/OpenSSH owners и P1
  battery на `2000:2000` — `55`/`56`, `57`; штатный preflight PASS на 1000 и
  2000 — `66` (F3), `97` (F9), `105` (F10), `114` (финальная ревизия F11).
- **Исполнители:** manager — Linux real-env, host CLI, SMB/WebDAV/REST probes и
  манифесты; implementer — local I1/F3/F4 stands; research/reviewers —
  read-only. SMB из позиции вне узла исполнен агентом через `smbclient` в
  контейнере на Mac (`59`), не через Finder. Finder/GUI и финальные operator
  credentials/reconnect — оператор, ещё не исполнено.
- **Live:** рабочая инсталляция переведена на P3 2026-12-07 (`122`–`137`):
  baseline read-only, сверка hash devbox, `up -d` без пересоздания `devbox`,
  restart и recreate, пробы SMB/WebDAV/REST/export, P1 battery, P2 probe.
  Исполнитель — агент; reconnect VS Code и Finder — оператор.
- **Текущая ревизия на Linux TEST:** P1/P2/P3 — 25/37/102 теста, rc=0, NOT PROVEN=0
  (`112`); штатный pre-up/post-start PASS на UID/GID 1000:1000 и 2000:2000
  (`114`); реальные негативы на T (`115`–`119`). Тестовый двойник и реальный jq
  проверяют решение preflight; отдельные сценарии с недоступным runtime
  подтверждены только двойником.

## Матрица V01–V21

| ID | Формулировка и метод | Улика(и) | Среда | Статус |
|---|---|---|---|---|
| V01 | Generated standalone валиден; у обязательных keys есть consumers; missing/empty keys и missing host path отказывают без создания source. Метод: render/check, `compose config`, fault injection A/H/I | `10`–`13`, `25`/`26`, `49`/`49b`, `54e`, `67b`; live `123`, `128` | local + TEST + live | **PASS real-env** — на финальном F3 deploy-слое; live: обязательные ключи сработали, `up` не пересоздал devbox |
| V02 | Шаг A: effective `devbox` старого и generated standalone равны по per-service hash и JSON diff | `06`, `10`–`12`, `54e`; hash `48b61f4f…` | local (+ hash primitive сверен с live read-only) | **PASS real-env** — live: hash devbox «P2 compose + прежний env» == «P3 compose + расширенный env» (`123`), контейнер devbox не пересоздан (`128`) |
| V03 | Шаг B: `render.py --check`; ручная правка обнаруживается; devbox hash прежний; variant fixture использует общие блоки; `with-vpn` не материализован | `10`–`13`, `54e` (self-check 129/0) | local | **PASS local-only** — финальный постоянный test-suite/ревью дополнительно числятся в V21 |
| V04 | Host-prep: два прогона идемпотентны; unknown state/symlink/owners/modes отказывают; derived service/export dirs и writability корректны | `26`/`27`, `40`/`40b`, `55`/`56`; F3 differential stand `53` | TEST + local F3 | **PARTIAL** — основная матрица и arbitrary UID доказаны на TEST; полный повтор всех refusal-сценариев на финальном F3 host-prep sha отдельно не записан, F3 refinements держатся local stand `53` |
| V05 | Samba fail-loud: missing/unparsable/no-auth/no-share/structural errors, missing export/state paths и configuration-stage failure дают ненулевой старт/restart-loop без обслуживаемой шары | `09`–`09d`, `49`/`49b`, `60`, `62`/`63`, `67b` | local upstream + TEST final | **PASS real-env** |
| V06 | Mount audit: siblings несут только разрешённые binds; `system/`, чужие `services/*`, `docker.sock`, host-home отсутствуют; missing/extra/non-bind/export drift отклоняются; devbox rendered и actual проверяются даже при noncanonical rendered set | positive `34`, `50`, `67`, `114`, `119`; F3 negatives `65`; Linux test-double `112`; реальные отклонения `116`, `118` | TEST + Linux test-double | **PASS real-env на TEST T** — фактический drift `/export/home` остановил только sftpgo, лишний bind devbox дал FAIL без остановок, восстановление PASS. На T2 негативы не выполнялись |
| V07 | SMB real clients: list/read/write/rename/delete; numeric owner совпадает с WebDAV/OpenSSH; Finder и CLI | `31`, `33`, `56`, `59`, `67`/`67b`; live `129`, `137` | TEST + node + live | **PASS real-env для CLI-клиентов; Finder — за оператором** — операции с файлами доказаны smbclient с узла (LAN-позиция) и из контейнера вне узла, на live — с узла; владелец `1000:1000` (и `2000:2000` на T2). macOS-клиент (тот же стек, что Finder): аутентификация, список шар и монтирование live-шары через SSH-туннель работают (`137`); операции с файлами из процесса агента блокирует локальная защита macOS для сетевых томов — не засчитано, осталось оператору |
| V08 | OpenSSH SFTP fallback под `dev`: put/get/rename; `system/` denied; P1 client battery | `33`, `50b`, `56`, `57`, `67b` | TEST T/T2 + Mac | **PASS real-env** — 9/9 на uid 1000 и 2000; live smoke отдельно остаётся в V17/V19 |
| V09 | Local WebDAV user-path: PROPFIND `/`, PUT, GET, DELETE, после delete 404; auth negatives | `32`, `56`, `67` | TEST T/T2 | **PASS real-env** |
| V10 | WebAdmin/REST internal-only: без host publication admin endpoint (runtime scan с клиентской позиции); token/readback через compose network или SSH internal path; WebClient off | `32`, `34`, `56`, `67`, `130`; live scan `139`, `140` | TEST + live | **PASS real-env** — в TEST: WebAdmin/REST internal, WebClient 404, публикация отсутствует. Live: полный TCP-скан (1–65535) с LAN-позиции видит только `22` (SSH узла), `2222` (SSH devbox), `445` (SMB) и сторонний `4000`; admin-порт `8080` не опубликован; WebDAV `8081` опубликован только на loopback и с LAN не виден |
| V11 | Native global allowlist: readback entries; listed source достигает auth; non-listed отбрасывается до auth; sensitivity ON→OFF→ON | `32`, `34b`, `56`, `67`, `67c` | TEST + Mac | **PASS real-env** — ON 503, OFF 401, ON 503; listed internal 401/207 |
| V12 | SFTPGo arbitrary numeric identity на пустом/пережившем restart-recreate state; symlink target вне `/export` отклонён; создание symlink выключено | `08`, `55`/`56`, `58`, `67`, `115` | local upstream + TEST | **PASS real-env на TEST T** — identity и confinement доказаны ранее; запрет dangerous rights и bootstrap boundary подтверждён pre-up на работающем стенде. Отдельная попытка создания symlink через клиент на текущей ревизии не записана |
| V13 | Samba symlinks: effective `wide links=No`, `follow symlinks=Yes`, `allow insecure wide links=No`; internal link работает; absolute/relative escapes в `/etc` и state отклонены | `29`, `31`, `56`, `61`, `66`, `67` | TEST | **PASS real-env** для safe-политики; чувствительность mutation отдельно V14 |
| V14 | Security mutation `wide links=yes` → restart/readback/reconnect → escape-positive → вернуть `no` → повтор safe probes, финальный effective `no` | `121` (санкция оператора 2026-12-07), фикстуры `120` | TEST | **PASS real-env** — при `wide links=yes` выходы в `/etc/passwd` по absolute и relative symlink читаются; preflight блокирует мутировавший writer; после возврата `no` все выходы отклонены, effective `no` |
| V15 | UID preflight: marker ↔ source Samba и numeric SFTPGo до up; effective identity/masks/symlinks/mounts после start; mismatch блокирует writer; form-FAIL и NOT PROVEN различимы | `46`, `47`, `64`–`66`, `67c`, `114`–`119` | TEST + Linux test-double | **PASS real-env на TEST T, PARTIAL на T2** — на текущей ревизии bootstrap-негативы, mount drift, конфликт масок и лишний bind devbox дают ожидаемый результат на работающих сервисах; T2 — только штатный PASS/PASS |
| V16 | Export boundary: direct/traversal/symlink/canary probes; `system/`, service state/config и canary secrets не читаются через SMB/WebDAV/OpenSSH | `50`/`50b`, `65`, `67`/`67b`, `115`, `116` | TEST + Mac | **PASS real-env на TEST T** — canary/traversal/token leak 0; adversarial bootstrap и export-bind drift на текущей ревизии отклонены или остановлены. Прогоны Mac-позиции относятся к ревизии до F5 |
| V17 | Exploitation: health/restart/log/CPU/memory/PIDs limits, named volumes 0, только ожидаемые host-published endpoints (runtime scan); live `up -d` не пересоздаёт неизменённый devbox | `34`, `51`, `67`; live `122`, `128`–`130`, `135`, `136`, `139`, `140` | TEST + live | **PASS real-env** — live: hash devbox совпал, контейнер не пересоздан; опубликованы ровно `445` (SMB, LAN-адрес) и `127.0.0.1:8081` (WebDAV); полный TCP-скан с LAN-позиции (`139`): только `22`, `2222`, `445` и сторонний `4000`, `8081` с LAN не виден; mounts ровно контрактные, named volumes 0, сторонние контейнеры узла не изменились. На TEST полный скан после P3 не выполнялся (проекты сняты) — там поверхность подтверждена inspect |
| V18 | Restart и recreate — независимые циклы: SFTPGo DB/users, Samba passdb/state, workspace, home, VS Code/agent state и numeric ownership сохранены | `42`, `47`, `58`, `67`/`67b`, `94`; live `131`, `132` | TEST + live | **PASS real-env для файлов и сервисов** — на live манифест `home`+`workspaces` (тип/путь/владелец/права/размер) совпал до restart, после restart и после recreate (devbox включён), SMB и WebDAV отвечают, preflight PASS. Reconnect VS Code оператора после recreate не проверялся агентом. Host-ключей SFTPGo в P3 нет (SFTPD выключен) |
| V19 | P1 battery 9/9 обоими ключами, P2 runtime probe PASS, A-2 не тронут; `llm-gate` и прочие контейнеры узла не изменились | `48`, `57`; live `133`, `134`, `136` | TEST + live | **PARTIAL** — live: P1 battery 9/9 с авторизованным ключом, два неавторизованных отклонены; P2 probe 5 PASS / 0 FAIL / 3 NOT PROVEN (`code` CLI появится после первого Remote-SSH подключения); сторонние контейнеры не изменились. Второй авторизованный ключ оператора на машине агента отсутствует — не проверялся |
| V20 | Secrets hygiene: нет credentials в VCS/evidence/logs/images/public docs; финальные TEST down и secret scan дерева/истории/улик | `93` (промежуточный scan), `126` (слепая генерация live credentials), `136` (TEST down), `138` (итоговый scan) | TEST/local/live | **PASS** — значения не печатались ни на одном шаге; итоговый scan дерева продукта, истории продукта и каталога сессии чистый (0 canary-токенов, 0 JWT, 0 приватных ключей, 0 credential-литералов); TEST-проекты сняты, деревья сохранены; временные копии live credentials на узле удалены — значения остались только в файловых конфигах host-дерева |
| V21 | Docs/gate: README/as-is/vision/CHANGELOG/plan, runbook/report, reader-tests, grep/ledger consistency, `sync-detect`; финальные tests/reviews | ревью волн 1–2, F5–F11; reader-test runbook (2 прохода); ревью документации; корпусное ревью; Linux `112` | docs/process | **PARTIAL** — корпус, runbook и отчёт написаны и прошли независимые ревью, замечания закрыты (включая довыполненный клиентский скан `139`, `140`); gate держится на Finder-проверке оператора |

## Раунды правок по результатам независимых ревью

Контроль fix-round 3 вернул NEEDS REWORK с тремя критичными замечаниями. Каждый
следующий раунд закрывал замечания предыдущего независимого ревью; отчёты — в
`reviews/` сессии. Номера улик без окружения — local/Linux test-double; «real» —
работающие сервисы TEST.

| Раунд | Что закрыто | Улика |
|---|---|---|
| F4 | Bootstrap: `home_dir=/export`, запрет virtual-folder/filesystem, прав и wildcard; точный mount whitelist; конфликт effective-значений = mismatch | `69` local |
| F5 | Запрет group mappings; формат IP/CIDR и любой префикс длины 0; независимая сверка rendered/actual mounts devbox | `72`–`79` |
| F6 | Ранний общий отказ pre-up больше не обходит селективную остановку в post-start | `80`–`82` |
| F7 | Независимы чтение Samba-эталона, rendered Compose и фактических mounts | `83`–`84` |
| F8 | Каналы чтения внутри одного writer независимы; отказ канала не скрывает подтверждённый mismatch | `85`–`92`, включая real |
| F9 | Пустой ответ `id` больше не PASS; имя и путь шары независимы; двойник строже; мутационный ledger дополнен | `95`–`102`, включая real |
| F10 | Стенд: след отказа двойника доходит до oracle и держится мутантом; непечатаемые символы не попадают в вывод; закрыты ветки без сценариев | `103`–`110`, включая real |
| F11 | Правило замены в сообщениях не зависит от locale: управляющий байт заменяется видимым `?`, остальной текст проходит; лимит длины; стражи тестового стенда поставлены под мутанты (остаток — в named limits сессии) | `111`–`119`, включая real |

Текущая ревизия preflight: sha256
`3a663096cbce21000e8b3e64457313f09b5ac00766af4e7dff2d78d4c0959330`.

| Замечание контроля F3 | Доказательство на текущей ревизии |
|---|---|
| Bootstrap не ограничивал export root | 24 негатива → pre-up FAIL (`115`, real); Linux test-double `112` |
| Не сверялись export binds и полный mount-set | фактический drift `/export/home` → остановлен только sftpgo (`116`, real); лишний bind devbox → FAIL без остановок (`118`, real) |
| Effective conflict ошибочно становился NOT PROVEN | конфликт масок → остановлена только Samba (`117`, real) |

Реальные негативы выполнены только на TEST T. На T2 подтверждён штатный прогон
(`114`). Остановка работающего сервиса для остальных синтетических сценариев
(недоступный runtime, нечитаемый rendered, отказы getent/id) подтверждена
тестовым двойником, не работающими сервисами.

## Явно открытые работы

1. **Finder (оператор):** mount/read/write/rename/delete через Finder macOS.
   macOS-клиент аутентифицируется, перечисляет и монтирует шару (`137`);
   файловые операции из процесса агента не засчитаны. Инструкция — runbook §9.
2. **Reconnect VS Code (оператор):** после recreate рабочего `devbox`; P2
   probe внутри него: 5 PASS / 0 FAIL / 3 NOT PROVEN (`code` CLI появится
   после первого Remote-SSH подключения, `134`).
3. **Второй авторизованный ключ оператора:** на машине агента отсутствовал —
   P1 battery выполнена одним ключом + два неавторизованных контроля (`133`).
4. **Вне scope P3:** governetics Configure/Deploy/Reapply (Path A) в real-env
   не выполнялись; removal/backup — P6; public edge и measured public source —
   P5; VPN/P3V — отдельная фаза.
5. **Credentials live-инсталляции (оператор):** Samba и SFTPGo credentials
   сгенерированы вслепую (`126`), оператор их не знает. До использования
   Finder/WebDAV — установить собственные по runbook §6.4 и §7.3.
6. **D-003 (ж):** uid/gid/group Samba применяются только при recreate —
   зафиксировано в runbook, примере и этом отчёте; amendment ADR — по команде
   оператора, без правки самовольно.
7. **Named limits 12–16 сессии (workbench):** точность формулировок гигиены
   сообщений, непокрытые мутантами стражи тестового стенда — решения
   оператора по backlog.

## Названные пределы

- **Named limit 9 — readable, но structurally broken bootstrap.** Entrypoint
  SFTPGo проверяет только читаемость. Upstream пишет `unable to load initial
  data` и продолжает работать на прежней DB (`49`, `67b`). Host pre-up должен
  отклонить файл; post-start по failure signal блокирует writer. Container-level
  structural validation отсутствует.
- **Named limit 10 — deny-list вместо полного allow-list параметров Samba.**
  Boundary/identity/symlink overrides запрещены, но неизвестные опасные опции
  (`root preexec`, `include`, `panic action`, `vfs objects`…) не отвергаются.
  `samba.yml` пишет доверенный оператор; allow-list остаётся backlog-кандидатом.
- **Named limit 11 — положительный bootstrap signal в логе.** При rotation
  `10m×3` или снятом `SFTPGO_LOADDATA_FROM` post-start возвращает NOT PROVEN,
  не PASS (`69` P09). Процедура — post-start сразу после start/restart/recreate.
- **Разные create modes:** SMB `0664/0775`, WebDAV/OpenSSH SFTP `0644/0755`;
  numeric owner одинаков (`33`, `51`, `56`, `67b`). Это не дефект owner, а
  различие masks/umask протоколов.
- **Secrets-bearing home:** network export включает agent credentials/auth
  state — принятый риск single-operator контура. Per-person ownership/audit
  отсутствуют. Samba WARN-preset реально допускает anonymous listing (`45`,
  `67c`) и не является безопасным live preset.
- **Merge-only, не reconcile:** DB-only user/list entry переживает
  restart/recreate (`42`, `58`); отзыв требует REST DELETE, удаления из файла,
  restart и readback. Запись, оставленная в файле, вернётся.
- **Samba identity = recreate only:** restart того же контейнера оставляет
  прежний uid/gid/group, несмотря на строку `Creating user …` (`47`).
- **SMB encryption не настроен:** только LAN/VPN; discovery/NAT traversal не
  обещаются. `proxy_allowed` не ACL; production public source ещё не измерен.
- **Persistence ≠ backup:** in-flight работа прерывается; removal/redeploy и
  backup/restore — P6. TEST persistence не равен live VS Code/agent readback.
- **RSS sampling:** idle около 20 MiB SFTPGo / 16 MiB Samba; после коротких
  64 MiB transfers 21.8/18.1 MiB (`51`). Пик во время передачи не сэмплирован;
  limits — upper bounds, не capacity benchmark.
- **Local macOS artifacts не переносятся на узел:** virtiofs rename/rmdir
  `NOT_SUPPORTED` в `09d` не засчитан как Linux failure; Linux SMB ops
  доказаны отдельно.

## Не засчитанное и исторические отказы

- `04` — замер случайно выполнен на jump-host, исключён; используется `04b`.
- OFF/ON-часть `34` недействительна из-за несуществующего флага `up --quiet`;
  sensitivity засчитана по `34b` и финальной `67c`.
- Заголовки `49` E/F о ненулевом exit SFTPGo не подтвердились. Это привело к
  fail-loud fix и named limit 9; broken-readable JSON остаётся healthy в
  `67b`, а не переписывается в PASS.
- Первый SMB operations block `56` помечен VOID в самой улике; засчитаны
  исправленные повторы ниже в том же файле. Аналогично harness-опечатки `58`
  не используются как доказательство bootstrap-user control; он подтверждён
  `56`.
- `68` — отвергнутый yq BV2-подход, не подтверждение семантики. F4 использует
  host-side `jq`; локальные test-double yq/docker в `69` не называются real-env.
- Ранние compose/preflight дефекты (`16`, `28`/`29`) и находки волн ревью не
  скрыты; статусы выше относятся к ревизии preflight sha `3a663096…` и
  deploy-слою ревизии F3.

**Фазовый вывод:** P3 реализован, проверен на тестовом стенде и переведён в
live; security mutation пройдена. Единственный незакрытый пункт gate —
подтверждение оператором операций с файлами через Finder; строки PARTIAL выше
называют точные остатки и не являются редакторской оговоркой.
