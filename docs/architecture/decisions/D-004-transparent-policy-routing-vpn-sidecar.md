# D-004. Transparent policy routing и per-network VPN sidecar'ы (2026-12-04)

## Контекст

`devbox` должен сохранять `tini + sshd`, client-managed VS Code и self-updating agent tooling; его
пользовательские процессы не получают Docker socket или новые privileges
[D-001](D-001-runtime-devbox.md), включая Amendment A-2. Нужны несколько одновременно доступных
сетей с независимыми credentials и отказами (`corp1`, `corp2`, опциональный `egress`), без
настройки каждого proxy-unaware инструмента [B-001](../../project/B-001-vpn-sidecar-socks5.md).

Политика выбирает назначение по canonical domain/CIDR, оставляет unmatched трафик DIRECT, не
хардкодит адреса dynamic CDN и не переключает matched поток на другой выход при отказе. Новых
host-published портов нет; существующий SSH остаётся единственным endpoint core-шаблона
[compose.yml](../../../deploy/compose.yml). Входящие SSH/SMB не должны заворачиваться в VPN:
через router идут исходящие соединения `devbox`, а для ответов на принятые входящие SSH требуется
симметричный return path.

Credentials поступают файлами вне образа и VCS, переживают removal/redeploy и не попадают в
logs/reports; OTP требует человека, а не автономного re-auth. Нужны один canonical source и два
deployment-варианта (`standalone`, `with-vpn`), а не две независимо поддерживаемые топологии.
Persistent host root, immutable image delivery и единый local/Path A канал сохраняются
[D-002](D-002-sostoyanie-i-postavka.md). Файловые siblings и их export-границы сохраняются; общий
PID namespace и служебные binds в `devbox` не добавляются [D-003](D-003-failovyi-obmen.md).

Прозрачный захват всего egress — осознанная модель оператора: default DIRECT сохраняет split
routing, но не является per-process authorization boundary. Отдельный UI не нужен: write-поверхность — governetics panel; mihomo config генерируется из манифестов.

### Термины

- **Profile** — именованная политика сети (corp1, corp2, опциональный egress); **driver** — VPN-клиент, поднимающий туннель профиля: corp1 — legacy OpenVPN-совместимый driver ([manual](https://github.com/OpenVPN/openvpn/blob/fa51f369c51806271a75be813169e368dc13885d/doc/man-sections/vpn-network-options.rst)), corp2 — cpyvpn/Check Point ([README](https://gitlab.com/cpvpn/cpyvpn/-/blob/db5acf53dcd599383539bdf8e99bbc56894e00de/README.md)); **sidecar** `vpn-<profile>` — контейнер driver + policy front.
- **Router** — mihomo TUN policy gateway; **route-init** — one-shot helper для default route, effective DNS upstream и SSH return rule; **canonical source / deployment-вариант** — одна модель и генерируемые `standalone`/`with-vpn`; **Path A** — поставка compose + `envs`/`files` через governetics panel (`x-g9s-config.files` → `/etc/g9s/files:ro`).
- **Canary** — обязательный target из манифеста (TCP/HTTP), выполняемый supervisor через туннель; без успешной canary профиль не считается `up`. **Pinhole** — узкое разрешённое исключение; **blind-copy** — перенос без чтения содержимого; **hitless reload** — обновление без разрыва сессий (не обещается).
- **TUNNEL** — именованный direct-outbound mihomo (туннельность дают routes + kill-switch, а не имя); **mihomo/sing-tun** — rule engine и его TUN-библиотека; **ct mark** — метка conntrack-сессии. **P3/P3V/P5/P6** — фазы implementation-plan; **pre-P3V per-service baseline** — host-порты до P3V (SSH, SMB/TCP445, WebDAV backend).

## Решение

**(а) Два deployment-варианта из одного источника.** Каноническая модель сервисов, ключей,
binds, health и limits одна. Из неё генерируются два compose-шаблона:

- `standalone`: `devbox`, `sftpgo`, `samba` и другие обычные siblings, без VPN-блоков и с прежним
  Docker DNS/default route;
- `with-vpn`: те же базовые сервисы плюс `router`, one-shot `route-init`, internal `vpn-transit`
  и по одному `vpn-<profile>` на сеть; `devbox` получает resolver=router static IP.

Это не `local` против `Path A` редакции и не две независимые топологии. Второй шаблон не
редактируется вручную; базовые блоки обязаны совпадать по generator/readback проверкам. P3 и
будущие siblings (например, LiteLLM) вносятся в canonical source и попадают в оба варианта.
Переход standalone → with-vpn и обратный требуют planned recreate `devbox` из-за `dns:`; in-flight
работа при этом останавливается. Compose `profiles` как enable/disable-механизм не используются.

**(б) Топология `with-vpn`.** `devbox` подключён только к project default и internal
`vpn-transit`; per-profile attachments у него нет. `router` подключён к project default для
DIRECT, к `vpn-transit` со static IP (покрытым явным IPAM) и к каждой `proxy-<profile>`.
Static IP обязателен для router; IP `devbox` на `vpn-transit` может быть динамическим. Router DNS
слушает стандартный порт 53 (ожидание DNS-клиентов), отсюда `NET_BIND_SERVICE` ниже.
`vpn-<profile>` подключён только к своей internal `proxy-<profile>` и non-internal
`egress-<profile>`; другие profiles, `sftpgo`, `samba`, LiteLLM и `devbox` в эти сети не входят.
Internal-сеть не имеет external gateway, а dual-homed sidecar выходит только через свою
non-internal egress [Compose internal networks](https://docs.docker.com/compose/how-tos/networking/#internal-networks).

`route-init` использует `network_mode: service:devbox`, не объявляет `networks`, получает
`cap_drop: [ALL]`, точечный `NET_ADMIN`, `no-new-privileges`, `restart: no` и завершается
[Compose network_mode](https://docs.docker.com/reference/compose-file/container-spec/#network_mode).
`devbox` не получает TUN, `NET_ADMIN`, mihomo или новые binds/ports; `route-init` — единственный
компонент, меняющий его routes. Router DNS слушает только на transit static IP. Docker embedded
resolver `127.0.0.11` у `devbox` сохраняется, но его единственный external upstream — router;
второго host-fallback нет. Readback проверяет **effective upstream**, а не литерал `resolv.conf`.

**(в) Старт, recreate и disable.** `devbox` зависит от `router: service_healthy`; `route-init`
зависит от `devbox: service_started` и `router: service_healthy`. Условие `service_healthy` у
`devbox` в `route-init` запрещено: оно создало бы цикл со стартовым барьером. Compose health ждёт
только при явном условии [startup order](https://docs.docker.com/compose/how-tos/startup-order/#control-startup).

Root-bootstrap `devbox` до запуска `sshd` ограниченно опрашивает nonsecret readiness state,
записанный `route-init`, и сам выполняет readback default route, effective DNS upstream и SSH
return rule; timeout = fail-before-sshd/unhealthy, а не запуск потребителей через прежний DIRECT.
`service_started` означает, что контейнер running, а не что bootstrap завершён; `route-init` не
ждёт `devbox` health/sshd, поэтому цикла нет. Barrier относится только к старту/recreate: при
позднем падении уже работающего router `sshd` не обязан останавливаться; сохранение
management-канала — отдельная проба приёмки.

`route-init` успешно завершается; последующий route readback заменяет long-running healthcheck.
Enable сохраняет nonsecret original-default record в root-only `services/vpn/route-init/`: прежний
gateway/interface, netns identity (inode network namespace) и version; повторный enable идемпотентен
и не перезаписывает original router-маршрутом. Disable по совпадающей identity восстанавливает
ровно сохранённый default и снимает SSH return rule; unknown/stale/mismatch = отказ без маршрутной
догадки.

Любой recreate `devbox` — обязательная paired-процедура «`devbox` + принудительный новый
прогон `route-init` + readback», никогда solo recreate и не транзакция: Compose не обещает повторный запуск уже
exited dependent [Compose up](https://docs.docker.com/reference/cli/docker/compose/up/).
Полное выключение `with-vpn → standalone` — planned recreate `devbox`: новый контейнер получает
прежние DNS/default route. Disable в текущем netns без немедленного variant transition оставляет
resolver=router — названный предел, требующий незамедлительного перехода.

Добавление profile меняет только manifest, его sidecar/networks и `router`; static transit IP и
`devbox` не меняются, container ID/netns `devbox` читаются до и после. Recreate `router` разрывает
текущие DIRECT/VPN-сессии, но не recreate `devbox`; hitless reload не обещается.

**(г) Router policy и DNS.** Правила генерируются из всего набора манифестов: UDP REJECT;
служебные DIRECT-исключения; exceptions; exact/suffix domain; CIDR `no-resolve`; финальный
`MATCH,DIRECT`. Mihomo сопоставляет правила сверху вниз, `DOMAIN-SUFFIX` соблюдает границу
DNS-метки, `no-resolve` подавляет resolve для IP-правил [mihomo rules](https://wiki.metacubex.one/en/config/rules/).
У каждого профиля ровно один upstream — его собственный sidecar; fallback/load-balance в DIRECT
или другой профиль запрещены; `MATCH,DIRECT` применим только к изначально unmatched потоку.

Для forwarded data-plane в netns router обязан **FORWARD default-deny** на non-TUN interfaces:
правило устанавливается до `ip_forward=1` с default target DROP и разрешает только обработанный
mihomo/TUN путь, включая контрольные service/bootstrap-исключения. Разрешённый путь опознаётся по
TUN-интерфейсу и routing-mark mihomo; точный механизм закрепляется реализацией и readback, не
догадкой читателя. `ip_forward` включается лишь после readback правил;
forwarded TCP и UDP при start/crash/recreate/reload не выходят через project default мимо mihomo.
Sing-tun REDIRECT для TCP сам по себе такого барьера не создаёт; sidecar kill-switch его тоже не
заменяет [sing-tun redirect rules](https://github.com/MetaCubeX/sing-tun/blob/e454d9c11e5a41ee348dd22fda93e9bb441ea2d8/redirect_nftables_rules.go#L750-L776),
[kernel ip-sysctl](https://docs.kernel.org/networking/ip-sysctl.html).

Для router DNS обязателен `enhanced-mode: fake-ip` и `fake-ip-filter-mode: rule`: matched domains
получают `fake-ip`, финальный filter rule — `MATCH,real-ip`. Fake-IP handler отвечает без
upstream exchange и сохраняет host mapping, а TUN восстанавливает FQDN по fake IP
[mihomo DNS middleware](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/dns/middleware.go#L149-L195), [metadata recovery](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/tunnel/tunnel.go#L285-L307).
Filter и routing rules порождаются из одних canonical domains; рассинхронизация = validation
failure, поскольку `real-ip` ветка выполняет upstream DNS. DIRECT-имена и имена
siblings/sidecar'ов резолвятся через Docker embedded DNS `127.0.0.11` router'а; `respect-rules`
выключен во избежание policy-loop [Docker DNS](https://docs.docker.com/engine/network/#dns-services).
Прежний embedded DNS `devbox` пересылал бы external lookups в resolver узла до domain policy,
поэтому и нужен effective upstream=router. Литерал `127.0.0.11` в `resolv.conf` сохраняется;
проверяется, что все external lookups идут только к router, без host-fallback: readback =
счётчики DNS-запросов на router + отсутствие запросов к host resolver.

Matched FQDN передаётся sidecar'у через SOCKS5 domain ATYP; sidecar резолвит его только после
policy match объявленными DNS профиля через туннель [RFC 1928 §5](https://www.rfc-editor.org/rfc/rfc1928#section-5). DNS hijack
допускается только в router DNS module; прочий data-plane UDP и SOCKS BIND отклоняются, а VPN
control UDP разрешён лишь точечным kill-switch pinhole.

**(д) Sidecar enforcement.** Sidecar rules: UDP REJECT; exceptions REJECT; разрешённые
domain/CIDR в именованный `TUNNEL`; финальный `MATCH,REJECT`. `TUNNEL` — direct-outbound без
fallback-цепочки; туннельность обеспечивают routes и nftables, а не имя outbound. Поле
`udp:false` у direct-outbound барьером не считается: pinned source задаёт `UDP:true` и не читает
такое поле [mihomo direct option](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/adapter/outbound/direct.go#L18-L21),
[mihomo direct constructor](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/adapter/outbound/direct.go#L67-L80).

Kill-switch запрещает data-plane через egress до и после tunnel up; разрешены только declared
VPN control/bootstrap pinhole и туннельный интерфейс. Router и sidecar получают
`cap_drop: [ALL]`, точечный `NET_ADMIN`, `/dev/net/tun`, `no-new-privileges`; `--privileged`
запрещён. Router дополнительно получает `NET_BIND_SERVICE` для privileged DNS listener;
`route-init` не получает TUN или этот capability [Docker capabilities](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities).
Root supervisor владеет bootstrap; понижение UID/GID drivers допускается только после
driver-specific reconnect/capability пробы.

Split-профиль маршрутизирует только declared CIDR; DNS и canary обязаны находиться внутри них,
а resolved-вне-CIDR завершается REJECT, не DIRECT. `tunnel_all_allowed: true` — явный атрибут
только named profile: default route внутри sidecar ведёт в tunnel, позволяя dynamic public CDN
без hardcoded IP, но не меняет router MATCH/DIRECT.

Front — один mixed HTTP/SOCKS5 listener только на proxy-интерфейсе, без host publication, с
`udp:false` и source-ACL только proxy-сети [mihomo general](https://wiki.metacubex.one/en/config/general/).
Listener поднимается лишь в `up` после driver/routes/DNS и обязательной сквозной canary (target манифеста, TCP/HTTP, выполняется через туннель); выход из
`up` останавливает front и разрывает accepted sessions. Fail-visible =
handshake-success→close/EOF либо HTTP error, причина в state/log и доказанное отсутствие
исходящих данных; конкретный SOCKS REP/HTTP status не обещается.

**(е) Входящие сервисы и SSH return path.** Входящий SYN приходит напрямую через project default;
через router идут только исходящие соединения `devbox`. Ответ `sshd` — исходящий пакет и без
специального правила пошёл бы через router. Поэтому до запуска `sshd` `route-init` создаёт
исключение для ответов именно входящих SSH-conntrack-сессий через сохранённый project-default
gateway: `ct mark` на входящем NEW SSH → `meta mark set ct mark` на ответах → отдельная
`ip rule fwmark` table [nftables](https://www.netfilter.org/projects/nftables/manpage.html),
[ip-rule](https://man7.org/linux/man-pages/man8/ip-rule.8.html). Широкое исключение по source
port запрещено: оно относилось бы и к новым исходящим сокетам. Samba имеет собственный netns и
не заворачивается через router; её входящие/ответы не затрагиваются. Работоспособность
Remote-SSH/SFTP после L4 capture считается недоказанной до положительной real-env пробы.

**(ж) Манифест и delivery.** Один YAML на profile со strict JSON Schema описывает
driver/config/credentials refs, routes/exceptions/DNS, `tunnel_all_allowed`, consumers/listener,
canary/timings и non-empty resources. Весь effective набор валидируется до запуска нового
туннеля: unknown fields/types, malformed/empty routes, пересечения profiles, cross-profile
exceptions, network overlaps, listener conflicts (кроме одинаковых портов в разных netns),
refs/host paths и resources дают отказ. Credentials проверяются только как локальные
файлы/refs — наличие, непустота, права и формат; успешная удалённая auth не обещается и не
проверяется валидатором. «Атомарно» относится только к validation/render: невалидная часть не
активируется; Compose apply транзакционным не объявляется — staged recreate, readback и rollback
обязательны, частичный результат виден как failure.

Path A manifest доставляется в `/etc/g9s/files:ro`; local manifest монтируется в другой
read-only target, поэтому двух mounts на один target нет. Per-profile panel file имеет приоритет
над local copy; содержимое двух источников одного profile не merge'ится, весь выбранный набор
валидируется заново. Отдельный UI не вводится.

Начальный источник driver config и credentials — secrets-контур дома проекта (готовые файлы,
`INDEX.md`, агент не читает значения); manifest и panel несут только refs без значений.
Driver config и credentials в обоих режимах blind-copy'ятся в root-only
`DEVBOX_HOST_PATH/services/vpn/<id>/` вне Path A project dir и монтируются read-only только
своему sidecar'у. Host bundle не экспортируется через file services, переживает
removal/redeploy и не использует named volumes; временная driver-копия — tmpfs `0600`,
удаляемая на выходе. Credentials не передаются через env/argv/image/panel/agent context;
rotation = новый файл + blind-copy/hash + recreate только sidecar'а + secret/log scan.
Per-driver immutable images на общем base собираются вне узла и доставляются registry/digest;
обновление одного driver не меняет другой.

**(з) OTP и health.** `vpn-otp <profile>` — root-owned host helper, доставляемый на узел
отдельно от `devbox`; запускается только оператором из **отдельного host shell** (`ssh -t` к узлу
или VS Code terminal вне `devbox`), но не из terminal внутри `devbox`: D-001 исключает Docker
socket, а compose монтирует в `devbox` только persistent root. Скрипт работает при ровно одном
running container по Compose label и не выполняет `up`. Supervisor с `stdin_open:true`, `tty:true`
и `restart: unless-stopped` живёт в `awaiting-otp → connecting → up`, а expiry/restart возвращает
`awaiting-otp` без автономного auth. Process/container restart разрешён; автономный re-auth — нет.

Cpyvpn использует и `input()`, и `getpass()`, поэтому echo отключается и на controlling TTY, и на
container slave, с trap/restore [cpyvpn TUI](https://gitlab.com/cpvpn/cpyvpn/-/blob/db5acf53dcd599383539bdf8e99bbc56894e00de/cpyvpn/cui.py#L29-L33).
`vpn-otp` создаёт собственный PTY-relay для `docker attach`, приватно удерживает введённую строку
только в памяти процесса и затем делает fixed-string log-scan без печати логов. Прямой pipe в
TTY-enabled `docker attach` не является рабочим контрактом: Docker запрещает redirect stdin в
этом режиме; detach — `Ctrl-P Ctrl-Q` [Docker attach](https://docs.docker.com/reference/cli/docker/container/attach/#description).
OTP не попадает в args/env/file/history/report/agent context; DEBUG/auth payloads/cookies
запрещены. Статусы: `CONNECTED`, `NOT_READY`, `OTP_IN_LOGS`, `NOT_RUNNING`, `ERROR`.

`awaiting-otp`, auth-error и canary failure = unhealthy/front down; long-running services
используют `unless-stopped`, JSON rotation и измеренные limits, а health не отождествляется с
работоспособностью приложения [D-002](D-002-sostoyanie-i-postavka.md).

**(и) Persistent state.** Существующий bind `DEVBOX_HOST_PATH → /var/lib/devbox` сохраняется:
`home/`, `workspaces/`, `system/`, `services/` переживают recreate/removal/redeploy; named volumes
не используются. Весь rootfs bind не вводится: образ остаётся immutable, а производные mihomo
конфиги регенерируются из манифестов. VPN bundle и route-init state живут в `services/vpn/` и не
экспортируются через SMB/WebDAV.

**(к) Обязательная приёмка.** Каждый negative control имеет отдельный positive control
чувствительности и packet/log evidence; `converged` сам по себе зеленью не является. В сценариях
ниже A/B = corp1/corp2, profile C — третья тестовая политика, не production egress.

- **Enable failure:** router или `route-init` не ready ⇒ `sshd` не слушает, matched probe не
  уходит DIRECT.
- **Config negatives:** unknown fields/types, malformed/empty routes, пересечения профилей,
  listener conflicts (кроме одинаковых портов в разных netns), missing/malformed/unreadable
  credentials refs дают fail-loud до запуска драйвера; валидация всего набора не активирует
  невалидную часть.
- **Host ports:** фиксируется **pre-P3V per-service baseline** — прежние SSH, SMB/TCP445 и WebDAV backend (по P3) сохраняются; router, route-init и sidecar'ы не добавляют ни одного host-published порта. Runtime port scan/readback до/после enable и после добавления profile C сверяется с этим baseline (текстовый пин compose не заменяет runtime-скан).
- **Route-init matrix:** enable×2 идемпотентен; каждый recreate `devbox` paired с новым прогоном
  route-init+readback; disable по совпадающей netns identity восстанавливает ровно сохранённый
  default; stale/unknown state = fail-loud; route/resolver readback и отсутствие DIRECT-fallback.
- **DIRECT-positive:** unmatched canary проходит при исправном router; matched canary при down
  sidecar не проходит ни DIRECT, ни через другой profile.
- **Router down/recreate:** default route и единственный resolver не меняются на прежний DIRECT;
  после same-IP recreate новые DIRECT/VPN probes восстанавливаются без recreate `devbox`. Во время
  start/crash/recreate/reload forwarded TCP и UDP не выходят через project default мимо mihomo
  (FORWARD default-deny readback + packet-negative controls).
- **Growth:** profile C добавляется при работающих A/B; container ID/netns `devbox` неизменны,
  существующие manifests клиентов не редактируются.
- **Variants:** `standalone` и `with-vpn` генерируются из одного источника, базовые сервисы/ключи
  совпадают; переходы между ними — planned recreate с paired route-init и DNS readback.
- **Isolation:** A и B одновременно дают свои positive probes, A→B и B→A отклоняются,
  routes/listeners/source ACL читаются обратно. Restart/recreate A при непрерывном positive probe
  B; state/health обоих читаются обратно. Отдельный общий сценарий: **A down/restarting ⇒ B и
  unmatched DIRECT продолжают работать**, matched A не уходит ни в DIRECT, ни в B.
- **DNS:** canonical/bare/subdomain/lookalike/case/trailing-dot, denied-no-DNS,
  multi-A/AAAA/TTL/CDN change проверяются на router и sidecar счётчиках. Раздельные пробы:
  (1) router DNS module down — разрешение matched и unmatched имён видимо падает без
  direct-fallback; (2) sidecar/upstream DNS down — fake-ip matched-ответ возможен без upstream
  exchange, но соединение через sidecar видимо падает; unmatched DIRECT не затронут. Routing и
  DNS-filter rules совпадают по generator/readback; fake mappings восстанавливаются после router
  recreate.
- **Kill-switch:** route-loss, driver-crash и reconnect не выпускают data packets через egress;
  listener исчезает, accepted sessions разрываются.
- **SSH:** реальный Remote-SSH/SFTP reconnect доказывает conntrack return path; новое исходящее
  соединение с совпадающим номером порта не получает исключение. Samba не затрагивается. При
  позднем падении router уже принятая SSH-сессия и новый reconnect остаются доступными, а новые
  исходящие policy-соединения видимо падают.
- **OTP:** start/attach/SMS/detach/reattach/expiry дают ожидаемые статусы (SMS — канал доставки
  OTP оператору; expiry — истечение VPN-сессии по auth time, не срока самого кода); echo и exact
  OTP отсутствуют в captured logs, агент ввод не выполняет. Positive host-side probe; negative —
  из `devbox` нет Docker socket/CLI-канала для запуска helper.
- **Delivery:** local/Path A выбирают один expected manifest, credentials видны только своему
  sidecar'у, rotation не recreate другие profiles. Missing/malformed/unreadable credential refs
  дают fail-loud до запуска драйвера; remote auth failure отличима от локальной ошибки. Local
  delivery доказывается в P3V; production Path A passthrough (privileged attrs, static IP, shared
  netns), panel/local precedence, one-shot status и `awaiting-otp` health переносятся в **P5** и не
  считаются доказанными на gate P3V.
- **Persistence:** после санкционированного removal/redeploy host bundle и SSH identity
  сохраняются, project-dir copies удаляются, secret scan чист; локальная механика — в P3V,
  санкционированный `with-vpn` removal/redeploy — в **P6**.
- **Rollback:** искусственный сбой на каждом apply-этапе остаётся fail-visible и восстанавливает
  прежний effective manifest без DIRECT-fallback.

## Отвергнутые альтернативы

- **Прямой per-tool proxy config** — меньше компонентов и центральных отказов, но не покрывает
  proxy-unaware, распределяет policy по инструментам и требует нового attachment/recreate `devbox`.
- **Explicit mixed dispatcher** — сохраняет stable endpoint и domain split, но оставляет
  proxy-unaware за пределами контракта и делает opt-in обязательным для каждого потребителя.
- **Mihomo внутри `devbox`** — даёт process-aware ближе к PID, но меняет runtime/privileges и
  связывает VPN failure с SSH/VS Code/agents, нарушая границу D-001.
- **Общий netns `devbox` + router** — убирает `route-init`, но recreate router разрушает consumer
  netns и переносит/связывает SSH endpoint; отказная связность неприемлема.
- **DinD** — изолирует nested control plane, но добавляет отдельный Docker lifecycle/privilege/
  storage контур и скрывает siblings от Path A; существующие siblings предпочтительнее.
- **Один всегда растущий compose** — проще на старте, но смешивает standalone и VPN-режимы;
  выбраны два deployment-варианта из одного canonical source, а не две независимые редакции.

## Последствия

- Весь новый egress `devbox` проходит destination policy; router становится общей точкой отказа
  для connectivity/DNS, а его recreate прерывает все текущие egress-сессии. Входящие SSH/SMB не
  заворачиваются в VPN; SSH return path — отдельное обязательное свойство.
- Первичная миграция и полное отключение останавливают `devbox` и in-flight работу; persistent
  home/workspace сохраняются, но процессы не переживают recreate [D-001](D-001-runtime-devbox.md).
- **D-001 amendment:** разрешить router/sidecar siblings, one-shot `route-init`,
  DNS/default/SSH-return изменения и стартовый barrier; `tini`, непривилегированный userland и
  отсутствие TUN/capabilities/binds/ports у `devbox` сохранить.
- A-2 self-updating tooling и необязательность standalone `claude` не меняются; named `egress` —
  опциональный способ доступа, не обязательный глобальный proxy и не отмена исключения Microsoft
  Tunnel/Azure Relay.
- **D-002 amendment:** canonical source + два deployment-варианта (`standalone`, `with-vpn`) вместо
  одного всегда растущего compose; `services/vpn/` host-prep/binds и новые immutable images;
  только `route-init` получает исключение из long-running health/`unless-stopped`, OTP supervisor — нет.
- **D-003 amendment:** network matrix project default + internal `vpn-transit`/`proxy-*` +
  non-internal `egress-*`, membership router/sidecar'ов и отсутствие новых host ports/PID sharing.
- `system/` и `services/`, включая VPN credentials, по-прежнему не попадают в SMB/WebDAV export;
  SFTP/Samba/edge-контракты не пересматриваются [D-003](D-003-failovyi-obmen.md).
- Legacy cryptography `corp1`, Python/superuser `cpyvpn`, single-account session `corp2` и
  privileged router остаются названными рисками с изолированным blast radius, а не доказанной
  безопасностью. Source-ACL авторизует router/container, не процесс; per-tool opt-in и process
  matching security boundary не становятся.

## Открытое

- Конкретные image pins/digests, JSON Schema, ключи delivery, generator двух variants,
  resource/log/timing values и stop grace назначаются реализацией после измерений.
- Исполняемые prove/rollback для paired `devbox` + `route-init`, disable state, variant transitions
  и добавления profile без смены `devbox` ID/netns.
- Router `ip_forward`, forwarded TUN `auto-route`/`auto-redirect`, DNS listener privilege,
  policy-loop exclusions и same-static-IP recreate; `auto-redirect` документирован для Linux
  routers, но не доказан здесь [mihomo TUN](https://wiki.metacubex.one/en/config/inbound/tun/),
  [kernel ip_forward](https://docs.kernel.org/networking/ip-sysctl.html). FORWARD default-deny и
  packet-negative controls на всех transition-окнах router обязательны до включения forwarding.
- DIRECT-positive, matched-no-fallback, router-down-no-direct, SSH/SFTP conntrack return path и
  отсутствие исходящего direct при negative controls.
- Fake/real DNS filter consistency, denied-no-DNS, bare/subdomain/trailing-dot/case/lookalike,
  multi-A/AAAA/TTL/stale/CDN change и recovery fake mappings после router recreate.
- Sidecar route-loss/driver-crash kill-switch, listener/session teardown, canary
  retries/connect-storm, UDP/BIND-off и split-вне-CIDR.
- OTP PTY-relay, SMS/detach/reattach/expiry, echo-off/log-scan, minimal capabilities и abnormal
  exit classes обоих drivers.
- Path A privileged/static-IP/shared-netns passthrough, one-shot `exited(0)` status,
  `awaiting-otp` visibility, immutable images и persistence после санкционированного removal/redeploy.
- Одновременная работа `corp1` + `corp2` и производительность/limits — отдельные санкционированные
  real-env этапы. Частный будущий тест: маршрут к серверам Anthropic через named `egress` без
  hardcoded IP и без глобального VPN по умолчанию; выполняется только по отдельной санкции.

## Pre-conditions

- D-001…D-003 и перечисленные узкие amendments ратифицированы; изменения file-service exports и
  agent self-update не входят в scope.
- Canonical model изменяется последовательно с P3; две независимые compose-редакции не создаются.
- `DEVBOX_HOST_PATH` находится вне удаляемого Path A project dir, host-prep создаёт root-only VPN
  bundle/state до `up`, named volumes не используются.
- Linux узел предоставляет `/dev/net/tun`, namespaced `ip_forward`, nftables/conntrack и
  совместимую версию Compose; отсутствие любого свойства блокирует enable.
- Router/sidecar images опубликованы как immutable artifacts и доступны по registry/digest
  маршруту; on-node build Path A не используется.
- Оператор поставляет canonical manifests, credentials refs и независимые canary targets;
  пересекающиеся политики и пустые limits не принимаются.
- OTP вводит оператор; параллельная сессия той же учётной записи остановлена; реальные
  credentials, VPN/network mutations и destructive removal требуют отдельных чекпойнтов.

## Cross-refs

- [D-001 — runtime devbox](D-001-runtime-devbox.md), включая A-2: неизменный userland/PID1,
  self-update и named limits.
- [D-002 — state и local/Path A delivery](D-002-sostoyanie-i-postavka.md): host root, bind
  discipline, images, health/restart/removal.
- [D-003 — sibling/network/export boundaries](D-003-failovyi-obmen.md): файловые сервисы и запрет
  export `system/`/`services/`.
- [Текущий compose](../../../deploy/compose.yml): исходный SSH endpoint, persistent bind,
  health/restart/log/resource дисциплина.
- [B-001 — управляемый исходящий доступ](../../project/B-001-vpn-sidecar-socks5.md).
- [Compose shared netns](https://docs.docker.com/reference/compose-file/container-spec/#network_mode),
  [startup dependencies](https://docs.docker.com/compose/how-tos/startup-order/#control-startup),
  [up/recreate](https://docs.docker.com/reference/cli/docker/compose/up/),
  [dns](https://docs.docker.com/reference/compose-file/container-spec/#dns).
- [Docker embedded DNS](https://docs.docker.com/engine/network/#dns-services),
  [internal networks](https://docs.docker.com/compose/how-tos/networking/#internal-networks).
- [Mihomo rules](https://wiki.metacubex.one/en/config/rules/),
  [DNS/filter](https://wiki.metacubex.one/en/config/dns/),
  [DNS flow](https://wiki.metacubex.one/en/config/dns/diagram/),
  [TUN](https://wiki.metacubex.one/en/config/inbound/tun/).
- [Pinned mihomo fake-IP implementation](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/dns/middleware.go#L149-L195)
  и [metadata recovery](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/tunnel/tunnel.go#L285-L307).
- [Docker attach/TTY](https://docs.docker.com/reference/cli/docker/container/attach/#description),
  [pinned cpyvpn TUI](https://gitlab.com/cpvpn/cpyvpn/-/blob/db5acf53dcd599383539bdf8e99bbc56894e00de/cpyvpn/cui.py#L29-L33).

## Ратификационные развилки

_(нет: направление, два deployment-варианта, startup barrier, OTP и delivery подтверждены оператором)_
