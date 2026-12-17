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

## Перечень Amendment'ов

- A-1 (2026-12-15) — sidecar без решений: вся политика в роутере.
- A-2 (2026-12-15) — барьер: readback маршрутизирующей половины, nft-часть — хешем
  `route-init`.
- A-3 (2026-12-15) — порядок `ip_forward` и названный предел.
- A-4 (2026-12-15) — определение «denied-no-DNS».
- A-5 (2026-12-16) — постоянный `route-init`: пара `devbox`/`route-init` внутри compose,
  восстановление после перезагрузки узла.
- A-6 (2026-12-16) — уточнения реализации: два канала credentials, валидация набора,
  раскладка манифестов, ротация.
- A-7 (2026-12-16) — управление и OTP через роутер.
- A-8 (2026-12-16) — ручной откат, приёмка Path A на стенде, persistence после снятия
  с узла.
- A-9 (2026-12-16) — четыре материализованных варианта из одной модели; замены
  формулировок тела о двух вариантах.
- A-10 (2026-12-16) — роутеру `SETUID` и `SETGID`: сброс прав процессом управления.
- A-11 (2026-12-16) — ввод кода: только команда `g9s-vpn`; `vpn-otp` снимается
  (заменяет A-7 (9)).
- A-12 (2026-12-16) — чтение A-8 (4): где виден отказ без credentials.
- A-13 (2026-12-16) — входящая половина SSH return path: обратный фильтр пути.
- A-14 (2026-12-16) — готовность записи readiness: запись должна быть свежей.
- A-15 (2026-12-16) — поставка Path A: измерения панели (уточнения к A-8 (4) и A-12).
- A-16 (2026-12-16) — статический адрес `devbox` в транзитной сети: возврат после
  перезапуска демона и перезагрузки узла.
- A-17 (2026-12-17) — `route-init`: отказ `original-lost` и парный путь возврата.
- A-18 (2026-12-17) — bootstrap-слушатель роутера: собственные HTTP(S)-запросы
  сайдкаров по общим правилам.

## Amendment A-1 — sidecar без решений: вся политика в роутере (2026-12-15)

Амендмент фиксирует решение оператора от 2026-12-15: sidecar есть **адаптер без
решений**; вся политика маршрутизации живёт в роутере. Действующая редакция пункта
(д) «Sidecar enforcement» — правила sidecar (UDP REJECT; exceptions REJECT;
разрешённые domain/CIDR в `TUNNEL`; финальный `MATCH,REJECT`) и связанная формула
«resolved-вне-CIDR завершается REJECT, не DIRECT» — заменяется настоящим
амендментом.

### (1) Что снимается

У sidecar'а нет правил политики и нет собственного rule engine: он не решает, какой
поток куда идёт, и не перепроверяет решения роутера. Исключения (`exceptions`) и
UDP-политика применяются только в роутере (пункт (г)).

### (2) Что остаётся — предохранители

1. **Kill-switch egress:** default-deny на исходящем интерфейсе `egress-<profile>` до
   и после tunnel up; разрешены только объявленный pinhole к VPN-серверу (адрес и порт
   из манифеста), туннельный интерфейс и ответы управляющей сессии драйвера.
   Разрешение — по интерфейсам, а не по состоянию соединения: установленный поток при
   route-loss не уходит через egress.
2. **Маршруты только из манифеста:** split-профиль маршрутизирует только объявленные
   `routes.cidrs`; pushed-маршруты сервера и локальные `route`/`redirect-gateway`
   конфига драйвера не применяются, фактические маршруты через туннель сверяются с
   манифестом — расхождение удерживает профиль вне `up` (front не поднимается),
   причина именована. `tunnel_all_allowed: true` — default внутри sidecar ведёт в
   туннель. Вне объявленных CIDR пути нет — fail-closed.
3. **Слушатель только в `up`:** front поднимается после драйвера, маршрутов, DNS и
   обязательной сквозной canary через туннель; выход из `up` гасит front и разрывает
   принятые сессии.
4. **Резолв имён профиля** — только через объявленные DNS профиля по туннелю.
5. **Отказы UDP ASSOCIATE и SOCKS BIND** — свойства слушателя front'а, не правило
   политики.

### (3) Цена — названный предел

Правильность политики держится **только роутером**: роутер отправил поток не туда
(ошибочное исключение, чужой профиль) — туннель это понесёт, если L3 туда ведёт.
Предел удерживается обязательными пакетными негативными пробами роутера: matched не
уходит DIRECT при упавшем sidecar; изоляция A/B (A→B и B→A отклоняются); «split-вне-
CIDR» держится маршрутизацией и egress deny; UDP/BIND-off — свойствами слушателя и
первым правилом роутера.

### Cross-refs

- Пункт (г) — вся политика в роутере; пункт (к) — обязательная приёмка (Sidecar,
  Isolation, Kill-switch) не снимается.
- [D-003, Amendment A-1](D-003-failovyi-obmen.md) — matrix сетей sidecar'а.

## Amendment A-2 — барьер: readback маршрутизирующей половины, nft-часть — хешем route-init (2026-12-15)

Амендмент фиксирует решение оператора от 2026-12-15 (C-1) и уточняет пункт (в):
формула «Root-bootstrap `devbox` … сам выполняет readback default route, effective
DNS upstream и SSH return rule» читается так.

### (1) Что читает барьер сам

Маршрутизирующую половину политики, доступную без привилегий: IPv4 default route
через роутер; отсутствие IPv6 default; правило fwmark SSH return path; немаркированный
и маркированный маршруты (`ip rule`, `ip route get`); DNS-пробу через embedded-резолвер
(эффективный upstream — роутер, а не литерал `resolv.conf`).

### (2) Что он читает хешем

nft-половину SSH return path барьер прочитать не может: `devbox` не получает
`NET_ADMIN` (того же требует пункт (д)), а чтение nftables через netlink его требует.
Вместо этого барьер сверяет sha256 листинга, который записал в readiness сам
`route-init` — единственный компонент, меняющий routes/nft в netns `devbox`.
Итог: `fail-before-sshd` сохраняется; полное доказательство SSH return path —
реальный Remote-SSH/SFTP reconnect (пункт (к), SSH).

### Cross-refs

- Пункт (в) — стартовый барьер; пункт (е) — SSH return path; [D-001, Amendment A-3](D-001-runtime-devbox.md).

## Amendment A-3 — порядок `ip_forward` и названный предел (2026-12-15)

Амендмент фиксирует решение оператора от 2026-12-15 (C-2) и уточняет пункт (г):
«правило устанавливается до `ip_forward=1` … `ip_forward` включается лишь после
readback правил».

### (1) Измеренное

В непривилегированном контейнере `/proc/sys` смонтирован read-only, а
`net.ipv4.ip_forward` в свежем контейнере уже равен `1` (наследуется от хоста, где его
включает Docker). Литеральный порядок «правило до `ip_forward`» недостижим без
`--privileged`, который пункт (д) запрещает.

### (2) Принятый порядок

1. `sysctls: net.ipv4.ip_forward=1` — при создании роутера: детерминированно и
   независимо от sysctl хоста.
2. **Первое действие entrypoint роутера** — до чтения манифестов и любых проверок —
   статическая таблица FORWARD default-deny (единственная цепочка `forward`,
   `policy drop`).
3. Полная таблица — после валидации и `mihomo -t`, одним атомарным батчем, заменяющим
   стартовую таблицу без мгновения без `policy drop`.
4. Вместо записи sysctl — readback: `ip_forward == 1`, иначе отказ с именованной
   причиной; mihomo не стартует.

### (3) Названный предел

При **первом** включении окна нет по построению: транзитный трафик адресуется роутеру
только после `route-init`, которому нужен healthy router. При crash/recreate **уже
работающего** роутера между подъёмом интерфейсов и первым действием процесса
контейнера технически возможно окно, в котором forwarded-пакет уйдёт через project
default мимо mihomo. Окно измеряется ловлей на egress-интерфейсе (не менее 10 циклов
crash / recreate / reload, подсчёт forwarded-пакетов мимо mihomo) и докладывается как
измеренный результат. Предел **не заменяет** пакетные негативные пробы переходов
(пункт (к), Router down/recreate): они остаются обязательной приёмкой.

### Cross-refs

- Пункт (г) — FORWARD default-deny; пункт (к) — приёмка переходов; [D-001, Amendment A-3](D-001-runtime-devbox.md).

## Amendment A-4 — определение «denied-no-DNS» (2026-12-15)

Амендмент фиксирует решение оператора от 2026-12-15 (C-3; уточнение подтверждено
оператором) и определяет термин пункта (к) (DNS), который в теле ADR определён не был.

### (1) DNS-пакеты клиента

DNS-пакеты `devbox` (UDP и TCP, порт 53, на любой адрес) перехватываются TUN роутера и
обслуживаются только его DNS-модулем — наружу не уходят. Прочий UDP клиента
отклоняется первым правилом роутера без какого-либо DNS-обмена.

### (2) Имена из `exceptions`

Имя из `exceptions` не получает fake-ip и не порождает ни одного запроса к DNS
профиля (счётчики sidecar = 0), но резолвится прямым путём — как DIRECT-имя.

### (3) Чего нет

Списка запретных имён (поле `deny`) в манифесте v1 нет; «запрещённое имя не
резолвится нигде» контрактом не является. В приёмке «denied-no-DNS» означает (1) и
(2): нулевые счётчики DNS профиля для имён `exceptions` и отсутствие DNS-обмена при
UDP-отказе.

### Cross-refs

- Пункт (г) — DNS hijack только в router DNS module; пункт (к) — DNS-приёмка.

## Amendment A-5 — постоянный `route-init`: пара `devbox`/`route-init` внутри compose, восстановление после перезагрузки узла (2026-12-16)

Амендмент фиксирует решения оператора от 2026-12-15 (C-4: «однозначно
автоматизировать сейчас, это load bearing») и от 2026-12-16 (постоянный `route-init`;
host-инструменты — только локальной установки и стендов) и меняет механизм, которым
пункты (б) и (в) держали paired-процедуру и восстановление после загрузки узла.
Решение C-4 сохраняется, способ его исполнения — другой: одноразовый `route-init` плюс
systemd-юнит на узле не вносится. Опирается на измерения на узле от 2026-12-16 — (2) — и
на указание оператора от 2026-12-16: узлом управляют через панель, а получившееся
решение должно реплицироваться на другие узлы и на VM оператора без ручных шагов; поэтому
вариант с VPN не добавляет на узле ручных шагов сверх базовой установки.

### (1) `route-init` — постоянный сервис

`route-init` — long-running сервис: тот же образ, тот же netns (`network_mode:
service:devbox`), `cap_drop: [ALL]`, точечный `NET_ADMIN`, без TUN,
`no-new-privileges`; `restart: unless-stopped`; healthcheck — готовность маршрутов
текущего netns; в осиротевшем состоянии (3) — `unhealthy`. Readiness
(`enabled`/`disabled`/`failed` с identity netns) остаётся тем, что читает барьер
`devbox`.

Упоминания одноразовости в теле заменяются настоящим amendment'ом — каждое названо:

- пункт (а): «плюс `router`, one-shot `route-init`, internal `vpn-transit`» — «плюс
  `router`, постоянный `route-init`, internal `vpn-transit`»;
- пункт (б): «`restart: no` и завершается» — «`restart: unless-stopped` и работает
  постоянно»;
- пункт (в): «`route-init` успешно завершается; последующий route readback заменяет
  long-running healthcheck» — readback **есть** healthcheck; paired-процедура — (4);
- Термины: «one-shot helper» — постоянный сервис;
- «Последствия», пункт «D-001 amendment»: «разрешить router/sidecar siblings, one-shot
  `route-init`, …» — «постоянный `route-init`»; пункт «D-002 amendment»: «только
  `route-init` получает исключение из long-running health/`unless-stopped`» — исключения
  нет, оно снимается в [D-002, Amendment A-1](D-002-sostoyanie-i-postavka.md) (3) и
  Amendment A-3;
- «Открытое»: «Исполняемые prove/rollback для paired `devbox` + `route-init`» — prove
  парной процедуры выполняется стендовыми пробами (3)–(5), rollback — Amendment A-8
  (disable state, variant transitions и рост набора в этом пункте не меняются);
  «one-shot `exited(0)` status» — healthcheck постоянного `route-init` (Amendment A-8 (3));
- пункт (к) Route-init matrix: «каждый recreate `devbox` paired с новым прогоном
  route-init+readback» — прогон выполняет постоянный сервис, (4);
- Pre-conditions: упоминаний одноразовости нет; его пункт о host-prep читается по
  Amendment A-6 (2);
- за пределами D-004: [D-001, Amendment A-3](D-001-runtime-devbox.md) (2) «One-shot
  `route-init` с `network_mode: service:devbox` — единственный компонент, изменяющий
  default route `devbox`; он завершается и не оставляет постоянного привилегированного
  процесса в `devbox`» и [D-003, Amendment A-1](D-003-failovyi-obmen.md) (2) «Общий PID
  namespace не вводится: `route-init` разделяет только netns `devbox`
  (`network_mode: service:devbox`) и завершается» заменяются их собственными
  amendment'ами — [D-001, Amendment A-4](D-001-runtime-devbox.md) и
  [D-003, Amendment A-3](D-003-failovyi-obmen.md).

Остальные упоминания `route-init` в теле (пункт (к) Host ports; «Открытое» о router
`ip_forward`) одноразовости не несят и не меняются.

### (2) Измерено на узле: владелец пространства и сосед по `network_mode: service:`

2026-12-16, на узле (Docker 29.10.2; в первой пробе — Compose v5.8.1 узла и v5.5.0 —
тот, каким агент панели применяет проекты: результаты обеих версий одинаковы, healthcheck
— только с Compose узла): одноразовые compose-проекты из трёх контейнеров с тем же связыванием
`network_mode: service:<owner>`, что у пары `devbox`/`route-init`; рабочая установка не
трогалась. Владелец — аналог `devbox`, сосед — аналог `route-init`; роутера и барьера в
пробах нет. Пункты 1–6 — применение Compose и перезапуски владельца; пункты 7–9 —
перезапуск демона Docker (`systemctl restart docker`, с разрешения оператора;
`live-restore` выключен).

1. `up -d` при изменённом определении владельца пересоздаёт и соседа; оба оказываются в
   одном новом пространстве. Одиночный `up -d --force-recreate <owner>` пересоздаёт
   только владельца — сосед остаётся в старом пространстве сиротой.
2. Перезапуск владельца — `docker restart`, `compose restart <owner>` и падение процесса
   с перезапуском политикой рестарта — даёт владельцу новое пространство; сосед
   продолжает работать в старом, без интерфейсов, кроме loopback (состояние running).
   Ни Docker, ни Compose его не перезапускают.
3. `up -d` без изменений осиротевшего соседа не трогает (Compose пишет Running). Лечат
   только `up -d --force-recreate` всего проекта и перезапуск самого соседа; после
   перезапуска сосед оказывается в текущем пространстве владельца — за секунды.
4. Healthcheck по наличию линка показывает осиротевшего соседа `unhealthy`: наблюдено к
   10 с после перезапуска владельца и между 3-й и 15-й секундой после падения процесса;
   около 6 с — расчётный минимум (interval 2 s, retries 3), не наблюдение.
5. Завершившийся одноразовый сервис (`restart: no`) запускается снова каждым `up -d`, в
   том числе без изменений; одиночный `up -d --force-recreate <owner>` его не запускает.
6. После `docker kill <owner>` политика рестарта за 8 с владельца не вернула (причина не
   устанавливалась); следующий `up -d` его запустил в новом пространстве, сосед остался
   сиротой.
7. После возврата демона движок запустил владельца, затем соседа — события старта одной
   секундой, сосед на 0,3 с позже по времени старта; ни одной неудачной попытки
   (`RestartCount` 0 у обоих); оба в одном новом пространстве; healthcheck соседа стал
   `healthy` через 2 с после возврата демона. Сам перезапуск демона занял 31,8 с: один
   контейнер не вышел за 30 с по SIGTERM и был убит принудительно; контейнеры пробы — за
   10 с.
8. Завершившийся одноразовый сервис (`restart: no`) движок снова не запустил — остался
   `exited` с прежним временем старта: одноразовый `route-init` после загрузки сам не
   повторился бы.
9. Рабочая установка без VPN вернулась и стала `healthy` через 8 с после возврата демона.

Пределы измерения: по одному прогону на пробу; пары — одноразовые, на образе-помощнике,
без роутера и барьера; измерен перезапуск демона, а не перезагрузка узла (5).

### (3) Требование к хранителю: подмена пространства и неготовность роутера — без человека

Перезапуск `devbox` — кнопкой перезапуска сервиса в панели (`docker restart`),
`compose restart` или политикой после падения процесса — штатное событие, а не
исключение. По измерению (2) постоянный `route-init` остаётся в старом пространстве без
интерфейсов и сам прогон в новом пространстве не выполнит. Поэтому:

- `route-init` обязан **сам заметить подмену пространства владельца** — измеренный
  признак: его интерфейсы, кроме loopback, исчезли, — и **выйти**, чтобы политика
  рестарта подняла его в текущем пространстве владельца (измерено: перезапуск соседа
  возвращает его). Период обнаружения называет реализация.
- healthcheck `route-init` обязан стать `unhealthy` в осиротевшем состоянии (измерено) —
  как индикатор: `unhealthy` сам по себе перезапуска не выполняет
  ([D-002](D-002-sostoyanie-i-postavka.md) (ж)).
- Барьер `devbox` за это время ждёт readiness с identity нового пространства; таймаут
  барьера (180 с) на порядки больше измеренного времени возврата (секунды).
- `route-init` обязан **сам ждать готовности роутера** перед прогоном `enable`: при
  возврате движка зависимость `depends_on` не действует — порядок задаёт движок (измерено
  (2), п. 7), поэтому недоступность роутера для хранителя — ожидание, а не отказ. Иначе
  записанный в текущем пространстве `failed` — для барьера окончательный (Amendment A-6
  (5)) — уронит `devbox`, и каждая загрузка узла даст лишние перезапуски `devbox`.

Требования выведены из измерений; исполнение и доказательство на реальной паре —
★`S-M15-B2` (перезапуск `devbox` тремя способами: `route-init` замечает, выходит,
возвращается, выполняет прогон, барьер выпускает `sshd` без человека; время до `sshd`);
ожидание роутера доказывается ★`S-M15-B1` (5).

### (4) Парная процедура — внутри compose; восстановление после загрузки узла

Пункт (в) «обязательная paired-процедура «`devbox` + принудительный новый прогон
`route-init` + readback», никогда solo recreate» читается так: пересоздание или
перезапуск `devbox` всегда сопровождается прогоном постоянного `route-init` в новом
пространстве без команды оператора — пересозданием вместе с владельцем (измерено (2),
п. 1) либо выходом и возвратом (3); readback — его healthcheck. Команда
`paired-recreate.sh` остаётся инструментом локальной установки и стендов и нужна только
для явного одиночного `--force-recreate devbox` из host shell: сосед такого пересоздания
сам не возвращается ((2), п. 1 и 3). В Path A пересоздание выполняется средствами панели.

После перезагрузки узла (перезапуска демона) контейнеры поднимает restart policy, а не
Compose; `devbox` получает новое пространство, readiness прежнего для барьера — stale.
Прогон в нём выполняет тот же код `enable`: для пространства без записи — запись
original-default, SSH return path, default через роутер и новая readiness; барьер
выпускает `sshd` только после readiness с identity этого пространства. Действия на узле
не требуется: systemd-юнит `g9s-devbox-paired-<project>.service`, `paired-recreate.sh`
при загрузке и `host-prep --with-vpn` с параметрами compose-проекта снимаются. Механизм
один для обеих доставок. Порядок возврата движком измерен на одноразовой паре: владелец,
затем сосед в ту же секунду, без неудачных попыток ((2), п. 7). В реальном стеке рядом
стоит роутер: зависимость `depends_on` действует при применении Compose, а при возврате
движка порядок задаёт движок, поэтому хранитель ждёт готовности роутера сам — (3); на
реальной тройке это не измерено (5).

### (5) Открытые пункты — до измерения не предполагаются

1. Реальная тройка `router`/`devbox`/`route-init` с барьером после перезапуска демона:
   старт постоянного `route-init` относительно готовности роутера и `devbox` (хранитель
   ждёт роутер — (3)); критерий — **ноль перезапусков `devbox` до `sshd`**; видимость
   причины в Path A. Механика движка на одноразовой паре измерена ((2), п. 7).
   ★`S-M15-B1` — на стенде, перезапуск демона по согласованию с оператором.
2. Настоящая перезагрузка узла: ожидается тот же путь восстановления движка, что при
   перезапуске демона, но порядок других служб узла не измерялся. Доказывается только
   исполнением — отдельная санкция оператора. ★`S-M15-B5`.
3. Поведение пары, когда владелец не вернулся политикой рестарта ((2), п. 6; причина
   не устанавливалась). ★`S-M15-B4`.
4. Окно наблюдения агента панели (около 10 с после пересоздания или перезапуска) против
   барьера и выхода `route-init`, поднятого политикой рестарта. ★`S-M15-B3`.

### Отвергнутые альтернативы

- **Одноразовый `route-init` и systemd-юнит на узле** — восстанавливал после загрузки,
  но требует host-инструментов: shell на узле, `python3` с библиотеками, репозиторий на
  узле; в операторской модели панели такого канала нет — отвергнуто решением оператора
  2026-12-16. Измерение (2), п. 5 и 8 добавляет: завершившийся одноразовый сервис
  перезапускается каждым применением панели без изменений — и не запускается снова после
  возврата движка.

### Cross-refs

- Пункты (б), (в); Amendment'ы A-2 (что читает барьер) и A-6 (ожидание барьера).
- [D-002, Amendment A-1](D-002-sostoyanie-i-postavka.md) (3) и Amendment A-3 (снятие
  исключения); [D-001, Amendment A-3](D-001-runtime-devbox.md) (2) → Amendment A-4 и
  [D-003, Amendment A-1](D-003-failovyi-obmen.md) (2) → Amendment A-3 — общий netns без
  общего PID namespace сохраняется, одноразовость заменяется.
- [validation report Path A](../../validation/path-a-panel.md) — после перезапуска узла
  порядок старта задаёт restart policy, а не Compose (измерено для установки без VPN);
  для пары с общим пространством — (2), п. 7.

## Amendment A-6 — уточнения реализации (2026-12-16)

Амендмент фиксирует, как решения тела и Amendment'ов A-1…A-5, A-7, A-8 исполнены или
закрепляются; решений не меняет. Основание — решения оператора от 2026-12-15 (C-1…C-4;
указание «есть готовые модули, не изобретай велосипед») и от 2026-12-16 (невидимые файлы
панели как канал Path A; host-инструменты — локальной установки и стендов). Доказанное к
дате — статические пробы на macOS, пробы в контейнерах linux/arm64, сборка и smoke
([validation report P3V](../../validation/p3v-vpn.md) §1a, §4); на узле настоящим
amendment'ом не измерено ничего (измерения на узле — Amendment A-5 (2)).
Способы, помеченные «закрепляется», код этапа A ещё не реализует — до реализации фактом
они не являются.

### (1) Front sidecar — тот же mihomo в режиме `direct`

Вместо второго прокси-сервера — один бинарник и один сериализатор конфигурации во всех
образах: слушатель только на адресе proxy-сети, `udp: false`, source-ACL подсетью proxy,
режим `direct`, без правил и без TUN; резолв имён — системным резолвером профиля
(`resolv.conf` из `dns.servers`). Правил политики по-прежнему нет (Amendment A-1); отказы
BIND и UDP ASSOCIATE — свойства слушателя. _Исполнено: конфигурация — статически;
отказы BIND/UDP ASSOCIATE — по закреплённому коммиту._

### (2) Источник и доставка driver config и credentials — два канала

Пункт (ж) «Начальный источник driver config и credentials — secrets-контур дома
проекта», «manifest и panel несут только refs без значений», «Driver config и
credentials в обоих режимах blind-copy'ятся в root-only
`DEVBOX_HOST_PATH/services/vpn/<id>/` вне Path A project dir и монтируются read-only
только своему sidecar'у.
Host bundle … переживает removal/redeploy», «Credentials не передаются через
env/argv/image/panel/agent context», а также Pre-conditions «host-prep создаёт root-only
VPN bundle/state до `up`» читаются так. Источник один: **хранилище credentials оператора**
— вне репозитория и вне дома проекта, по правилам самого хранилища. Значения credentials
не попадают в контекст агента ни на каком шаге. Refs без значений несёт **только
манифест**; в Path A сами значения credentials доставляют невидимые файлы панели — они и
есть канал значений в панели, больше ничего в панели значений credentials не несёт
(манифест файлом панели — не секрет и значений не содержит). Канал — по варианту
доставки:

- **`standalone`** (локальная установка, стенды): host-bundle — `host-prep --with-vpn`
  создаёт дерево; слепой перенос делает скрипт (`bundle.py`): читает байты, переносит и
  сверяет хеш, содержимое не интерпретируется и не печатается; файлы лежат в root-only
  `services/vpn/`, read-only и только своему sidecar'у; переживают removal/redeploy с тем
  же host-path. Фраза (ж) «в обоих режимах blind-copy'ятся … в bundle» верна только
  здесь. _Исполнено статически; дерево на Linux под root — не исполнено._
- **Path A:** невидимые файлы проекта (`x-g9s-config.files`, `visibility: invisible`),
  каждый — только своему sidecar'у, read-only; как они переживают снятие с узла —
  Amendment A-8 (4). _Решено оператором 2026-12-16; закрепляется
  реализацией; доказывается ★`S-M20-P1` (файл виден только своему sidecar'у, read-only)._

Как значения credentials попадают в панель **при первой поставке** — решено оператором
2026-12-16: агент загружает их **вслепую через API панели**, как
[D-002, Amendment A-2](D-002-sostoyanie-i-postavka.md) (2) делает для паролей файловых
сервисов: загрузчик читает байты из хранилища оператора и передаёт их в панель, не
интерпретируя и не печатая; значения в контекст агента не попадают. Для реальной установки
это выполняется после отдельной санкции на включение (Amendment A-8 (3)). Первичная и
повторная загрузка расходятся: повторная после «Снять с узла» — оператор (Amendment
A-8 (4)). _Решено оператором 2026-12-16; загрузчик закрепляется реализацией;
доказывается ★`S-M20-P2` (файлы доставлены, значения не появились ни в выводе
загрузчика, ни в контексте агента)._

В обоих каналах запрет env/argv/image/agent context сохраняется; панель — разрешённый
канал только для Path A. Файлы панели — текст в UTF-8 (руководство оператора панели):
двоичные материалы этим каналом не доставляются — **именованный предел Path A**.

### (3) Валидация набора до любого туннеля и порядок процедуры

Пункт (ж) «Весь effective набор валидируется до запуска нового туннеля» и пункт (в)
«Добавление profile меняет только manifest, его sidecar/networks и `router`».

- Каждый sidecar перед запуском драйвера валидирует **весь** набор как набор (пересечения
  профилей, cross-profile exceptions и прочие правила) и дескриптор своего профиля;
  невалидный набор, отсутствие своего профиля, чужой дескриптор, ошибка чтения каталога
  манифестов — `init-failed` (`manifest-set`, `descriptor-drift`), драйвер не
  запускается. _Исполнено: статически; в контейнере linux/arm64 — валидация полного
  набора до драйвера._
- `standalone`: шаг 0 — валидация всего набора на хосте перед `up` (`paired-recreate.sh`;
  узлу нужны `python3` с PyYAML и `jsonschema`). _Исполнено статически._
- Path A: проверки до `up` на стороне панели нет (панель содержимое файлов не
  интерпретирует) — набор валидируют сами контейнеры. Невалидный набор виден на строке
  проекта как отказ контейнера до запуска драйвера и mihomo, а не как отказ до `up`.
  _Следствие решений 2026-12-16; доказывается ★`S-M14-P2`._
- Рост набора, `standalone`: новый файл в `manifests/` + генератор + `up` — пересоздаётся
  только `router`; определения `devbox` и существующих sidecar'ов байт-в-байт не меняются.
  _Исполнено статически — пин с мутацией._
- Рост набора, Path A: каждый манифест — отдельный файловый ключ с потребителями «роутер
  + все sidecar'ы», поэтому рост меняет потребителей существующих файлов. Пересоздаёт ли
  панель существующие sidecar — **именованный предел Path A** (пин
  `test_panel_delivery_limit`); доказывается ★`S-M14-G1` (container ID/netns `devbox` и
  ID существующих sidecar до/после). Если пересоздаёт — требуется Amendment к пункту (в).

### (4) Раскладка манифестов

- `standalone`: манифесты — одним root-only каталогом `services/vpn/manifests/<id>.yaml`,
  смонтированным read-only роутеру и каждому sidecar'у; под `services/vpn/<id>/` — только
  `driver/`. У sidecar нет дескриптора набора — только дескриптор своего профиля.
  _Исполнено._
- Path A: **только файлы панели** `/etc/g9s/files/vpn-manifest-<id>`; bind на
  host-каталоги из варианта `with-vpn-panel` уходит, локальной копии манифеста нет.
  Правило тела (ж) «Per-profile panel file имеет приоритет над local copy;
  содержимое двух источников … не merge'ится» не применяется — двух источников одного
  profile нет. _Следствие решений оператора 2026-12-16 (2 (а), 6 (а)); закрепляется
  реализацией: код этапа A держит оба источника с приоритетом panel-файла._
- Состояние `route-init` (`original-default.json`, `readiness.json`) должно быть доступно
  и сервису, и барьеру `devbox`. Где оно живёт в Path A — называет реализация; требование
  то же, что в [D-002, Amendment A-3](D-002-sostoyanie-i-postavka.md) (4): без `host-prep`.
- Требование к Path A в целом — указание оператора 2026-12-16 (узлом управляют через
  панель; решение реплицируется на другие узлы и на VM без ручных шагов): вариант с VPN
  не добавляет на узле ручных шагов сверх базовой установки — все новые каталоги и
  настройки создаются без `host-prep`. Подготовка host-дерева для свежей установки —
  открытый пункт [D-002, Amendment A-2](D-002-sostoyanie-i-postavka.md) (4), не этого
  решения. На стенде фиксируется, что ни одного ручного шага на узле сверх базовой
  установки не выполнялось.

### (5) Семантика ожидания барьера

Готов только readiness `enabled` с identity **этого** netns. Немедленное падение — только
`failed` в этом netns; запись чужого netns, `disabled`, `failed` в другом netns, отсутствие
записи — опрашивается до таймаута. _Исполнено статически._ С постоянным `route-init`
(Amendment A-5) ожидание сохраняется; число циклов перезапуска `devbox` до готовности и
видимость причины в Path A — открытый пункт пробы ★`S-M15-B1`.

### (6) Хеш nft-таблицы в readiness

Хеш, которым барьер удостоверяет nft-половину SSH return path (Amendment A-2), сравним с
листингом только в пределах жизни таблицы: таблица пересоздаётся (handle растёт) тем же
прогоном `enable`, который пишет readiness. Независимо сохранённый хеш после пересоздания
таблицы ни с чем не сравнивать. _Исполнено: настоящие листинги nftables в контейнере._

### (7) Таймаут подключения и материал драйвера

Обязательный `timings.connect_timeout` ограничивает ожидание первого подтверждённого
connect там, где не ждут человека: профиль без OTP — всегда; профиль с OTP — никогда в
ожидании команды оператора, только после неё. По истечении драйвер завершается,
supervisor выходит с ошибкой, причина `connect-timeout`. Производный конфиг OpenVPN
запускается с `--cd` каталога профиля — относительные `ca`/`cert`/`key` разрешаются
оттуда; неразрешающийся материал — отказ до запуска драйвера. _Исполнено в контейнере
linux/arm64 (таймаут end-to-end, материал сертификатов настоящим OpenVPN); ветка «после
команды оператора» закрепляется реализацией — ★`S-M20-C5`._

### (8) Credentials не попадают в argv — без исключений

Логин драйвера не передаётся аргументом командной строки: драйвер запускается in-process,
значения читаются внутри процесса из cred-файла; пароль — путём к файлу в tmpfs. Формула
пункта (ж) «Credentials не передаются через env/argv/…» исполнена буквально. _Исполнено;
сверено по закреплённому коммиту драйвера._

### (9) Готовые модули — без systemd

Разбор YAML и проверка схемы манифеста — готовые библиотеки (PyYAML со строгим
`SafeLoader`-подклассом, `jsonschema`), а не самописные; пины — в одном месте
`deploy/vpn/requirements.txt`. Front sidecar — тот же mihomo. Восстановление после
загрузки узла — средствами самого compose (restart policy и постоянный `route-init`,
Amendment A-5), не systemd. _Исполнено, кроме постоянного `route-init`._

### (10) Ротация credentials

- `standalone`: новый файл + слепой перенос со сверкой хеша + recreate только этого
  sidecar'а + secret/log scan. _Исполнено статически._
- Path A: новое значение файла панели и перезапуск sidecar'а средствами панели. Какое
  действие панели доводит новый файл до контейнера — не измерено (★`S-M20-R2`);
  сверка хеша перенесённых байтов недоступна (значение невидимо) — правильность доставки
  подтверждается запуском sidecar'а и, для реальной сети, подключением; удалённая auth
  по-прежнему не обещается валидатором.

### Отвергнутые альтернативы

- **Host-bundle в Path A (слепой перенос по SSH)** — требует shell на узле; в
  операторской модели панели такого канала нет — отвергнуто решением оператора
  2026-12-16.
- **Каталог манифестов на хосте в Path A, как в `standalone`** — сохранил бы «рост не
  трогает соседей», но требует `host-prep` на узле; предел Path A принят именованным с
  пробой на стенде.

### Открытое

- Предел Path A: рост набора (3); ротация (10); каталог состояния `route-init` без
  `host-prep` (4).
- Первичная загрузка credentials в панель решена (2); остаётся закрепить загрузчик
  реализацией и доказать ★`S-M20-P2`.

### Cross-refs

- Пункты (в), (ж), (к); Amendment'ы A-2, A-5, A-7, A-8.
- [D-002, Amendment A-2](D-002-sostoyanie-i-postavka.md) (2), (4) и Amendment A-3.

## Amendment A-7 — управление и OTP через роутер (2026-12-16)

Амендмент фиксирует решение оператора от 2026-12-16 («управление — только через роутер»)
и заменяет механизм пункта (з): host helper `vpn-otp`, запускаемый оператором из
отдельного host shell командами Docker, перестаёт быть путём оператора панели. Цель
пункта (з) сохраняется и усиливается: OTP вводит только человек, интерактивно;
автономного re-auth нет; код не попадает в аргументы, переменные окружения, файлы,
журналы и контекст агента. Пункт «Открытого» тела «OTP PTY-relay,
SMS/detach/reattach/expiry, echo-off/log-scan…» заменяется настоящим amendment'ом.

### (1) Модель: sidecar — подключаемый адаптер роутера

Sidecar `vpn-<profile>` — адаптер без решений (Amendment A-1), подключаемый к роутеру.
Роутер держит **единую точку управления** на своём транзитном адресе; эндпоинт
супервизора sidecar слушает в сети своего профиля (`proxy-<profile>`) и принимает только
роутер. Терминал оператора — VS Code внутри `devbox`: клиент обращается к точке
управления роутера, роутер передаёт команду sidecar'у профиля. Роутер решений о
подключении не принимает — он транспорт управления; состояние профиля решает супервизор
sidecar'а. Контракт адаптера один на все драйверы; драйверная специфика (способ ввода
кода, обмен с драйвером) — внутри адаптера.

### (2) Новых сетевых связей нет

Пункт (б) и матрица [D-003, Amendment A-1](D-003-failovyi-obmen.md) не меняются: связи
`devbox` ↔ роутер по `vpn-transit` и роутер ↔ sidecar по `proxy-<profile>` уже
существуют. Добавляются слушатели на уже объявленных адресах — в пункте (г) «Router DNS
слушает только на transit static IP» дополняется: там же точка управления, принимающая
только `devbox`; в пункте (д) «Front — один mixed HTTP/SOCKS5 listener только на
proxy-интерфейсе»
дополняется: там же эндпоинт супервизора, принимающий только роутер. Host-published
портов не добавляется (пункт (к), Host ports, — без изменений).

### (3) Профиль с OTP ждёт команды

Supervisor живёт в `awaiting-otp → connecting → up`. Для профиля с OTP после старта и
после перезагрузки узла драйвер не запускается и к серверу профиль не обращается — до
команды оператора; попытка подключения — только по команде. Process/container restart
разрешён; после него профиль снова ждёт. Автономный re-auth — нет. Формула тела
«expiry/restart возвращает `awaiting-otp`» сохраняется. Формула «`awaiting-otp` … =
unhealthy/front down» сохраняется: ожидание команды — не `up`, front не поднимается
(цена в Path A названа в «Открытом»).

### (4) Код и контроль журналов — по компонентам

Код вводит только оператор, интерактивно, из терминала `devbox`. Путь кода: клиент в
`devbox` → через точку управления роутера в память процесса управления роутера → в память
супервизора sidecar'а → драйверу, который запускается in-process. Код не попадает в
аргументы, переменные окружения, файлы, журналы компонентов и контекст агента. Контроль —
точный log-scan; код держат в памяти три компонента, каждый отвечает за себя:

- **клиент в `devbox`** не передаёт код в аргументы, переменные окружения, файлы и
  собственный журнал и сканирует собственный вывод;
- **процесс управления роутера** сканирует собственный вывод;
- **супервизор sidecar'а** сканирует свой журнал и вывод драйвера.

Чужие журналы компоненты не читают; вердикт команды отражает попадание любого из трёх —
`OTP_IN_LOGS` (5). Сверх того сценарий стенда читает из host shell стенда журналы всех
трёх контейнеров — `devbox`, роутера и sidecar'а — независимый скан (8).

Обнаружение кода — инцидент приёмки, а не допустимый исход. В Path A журналы
контейнеров из панели недоступны (руководство оператора панели), поэтому для оператора
панели единственный контроль — вердикт команды; независимый скан — инструмент стенда и
локальной установки. Явное исключение — по решению оператора 2026-12-16: видимый ввод на
терминале оператора. Код виден на экране оператора и остаётся в ленте его терминала — это
не журнал компонента; ADR не налагает здесь ни скрытия, ни показа.

### (5) Вердикты команды

Имена — из пункта (з): `CONNECTED`, `NOT_READY`, `OTP_IN_LOGS`, `NOT_RUNNING`, `ERROR`.
Для нового пути `NOT_RUNNING` читается как «sidecar профиля не запущен или не отвечает»,
`OTP_IN_LOGS` — как инцидент (4).

### (6) Статическая настройка sidecar

Переменные и файлы — панелью (Path A) или локально (`standalone`); через точку
управления передаются только команды состояния и одноразовый код.

### (7) Именованные пределы управления

1. Любой процесс `devbox` может вызвать точку управления — это не граница авторизации,
   как и default DIRECT.
2. Обмен идёт открытым текстом по внутренним сетям узла — тот же уровень доверия, что
   root на узле.
3. Попытки подключения ограничены по частоте (окно и предел — реализация).
4. Управление недоступно, пока роутер не работает, — включая подключение профиля с OTP.
5. Процесс управления в контейнере роутера работает с минимальными правами и не
   участвует в загрузке маршрутов.
6. Встроенный управляющий API mihomo наружу не открывается.

### (8) Приёмка — пункт (к) OTP

«start/attach/SMS/detach/reattach/expiry … Positive host-side probe» читается так:

- после старта и после имитации перезагрузки профиль с OTP к серверу не обращается до
  команды (нулевое число попыток драйвера) — ★`S-M20-C1`;
- команда без кода, с неверным кодом и успешная команда, detach/reattach/expiry дают
  вердикты (5) — ★`S-M20-C2`;
- после ввода код отсутствует в аргументах, окружении и файлах всех процессов sidecar,
  роутера и клиента в `devbox`, а также в журналах компонентов; все три компонента,
  державшие код, дают вердикт без `OTP_IN_LOGS`; независимый скан журналов всех трёх
  контейнеров (`devbox`, роутер, sidecar) из host shell стенда пуст — ★`S-M20-C3`;
- точки управления доступны только из объявленных сетей и только объявленным
  адресатам (`devbox` → роутер, роутер → sidecar), иные источники отклоняются;
  минимальные права процесса управления читаются обратно — ★`S-M20-C4`;
- из `devbox` по-прежнему нет Docker socket/CLI-канала (S-M20-01); агент код не вводит.

Всё перечисленное — **стенд**, затем real-env corp2 (этап D); ничто из этого не исполнено.

### (9) `vpn-otp` для локальной установки

Готовый `vpn-otp` (подключение к контейнеру командами Docker с узла) остаётся
инструментом установок, где у оператора есть shell на узле, и стендов; в Path A не
используется.

### Отвергнутые альтернативы

- **Отдельная служба управления** — новый компонент и новая точка отказа и доверия;
  роутер уже единственный транзит между `devbox` и sidecar'ами.
- **Sidecar, слушающий в транзитной сети** — новая связь `devbox` ↔ sidecar, вопреки
  пункту (б) и матрице D-003 Amendment A-1.
- **Управление командами Docker с узла** — требует Docker socket или CLI на пути
  оператора; из `devbox` они исключены (D-001), остаётся shell на узле, которого в
  операторской модели панели нет.
- **OTP файлом панели** — код живёт секунды, а файл — персистентный носитель: нарушает
  «код не в файлах» и превращает одноразовый акт в настройку строки проекта.

### Открытое

- Протокол обмена клиент — роутер — sidecar называет реализация; требования к нему —
  один контракт на все драйверы и пригодность для тонкого клиента.
- Ожидание команды профилем с OTP в Path A длится неопределённо долго и по пункту (з)
  означает unhealthy — строка проекта показывает деградацию до ввода кода оператором.
  Оператор 2026-12-16: оставить unhealthy как в теле; решение о смене — по стенду на
  этапе D.
- Будущий UI — тонкий клиент того же обмена; его проработка — отдельная работа.

### Cross-refs

- Пункты (г), (д), (з), (к) (OTP, Host ports); Amendment'ы A-1, A-5, A-6, A-8.
- [D-001, Amendment A-3](D-001-runtime-devbox.md) — Docker socket исключён;
  [D-003, Amendment A-1](D-003-failovyi-obmen.md) — матрица сетей.

## Amendment A-8 — ручной откат, приёмка Path A на стенде, persistence после снятия с узла (2026-12-16)

Амендмент фиксирует решения оператора от 2026-12-16: откат ручной; вариант с VPN
рассчитан на новый образ `devbox` с барьером — защиты от «старого образа» нет; поставка
Path A с VPN доказывается на стенде этой фазы, включение в работу — отдельная санкция;
после «Снять с узла» credentials загружает оператор заново. Уточняет пункты (к) Rollback,
Delivery, Persistence, пункт (и), Pre-conditions и пункты «Открытого» о Path A.

### (1) Откат — ручной (пункт (к) Rollback)

«искусственный сбой на каждом apply-этапе остаётся fail-visible и восстанавливает
прежний effective manifest без DIRECT-fallback» читается так: система делает сбой
каждого этапа видимым (именованные отказы процедуры и контейнеров) и ни на каком этапе
не уходит в DIRECT — default route и resolver не возвращаются к прежним, `sshd` не
слушает до готовности. Прежний effective manifest возвращает **оператор** по процедуре
runbook: панелью — в Path A, файлами — в `standalone`. Автоматического восстановления
нет. _Решено оператором 2026-12-16; доказывается ★`S-M14-05` (сценарий стенда: сбой на
каждом этапе — видимый отказ, отсутствие DIRECT-fallback, возврат прежнего набора
оператором, readback прежнего набора) — в обеих доставках._

### (2) «Старого образа» нет — снятие предела

Предел «образ `devbox` без барьера молча игнорирует флаг барьера» снимается с повестки:
сервис не в эксплуатации, старых образов нет; вариант с VPN рассчитан на образ `devbox`
с барьером. Защита от неверного образа (закрепление digest в runbook, маркер барьера в
healthcheck) не строится. Принимаемое следствие, точно: неверно выбранный образ отказа не
даёт. `devbox` по-прежнему ждёт healthy router (`depends_on`, пункт (в)), затем `sshd`
слушает сразу, а трафик уходит прежним DIRECT до завершения прогона `enable` — секунды;
окно открывается при каждом старте и пересоздании `devbox`. Признак один — отсутствие
строки `route barrier: passed` в журнале `devbox`; в Path A он из панели не виден —
журналов контейнеров в панели нет (руководство оператора панели). Неверный образ
обнаруживают пробы стенда (3), а не видимость в панели. Следствие принято оператором
2026-12-16.
_Pre-conditions дополняется: образ `devbox` варианта с VPN содержит барьер._

### (3) Приёмка Path A — на стенде этой фазы (пункт (к) Delivery)

«production Path A passthrough (privileged attrs, static IP, shared netns),
panel/local precedence, one-shot status и `awaiting-otp` health переносятся
в **P5** и не считаются доказанными на gate P3V» заменяется. Поставка Path A с VPN —
передача панелью
привилегированных атрибутов (`cap_add`, `devices`, `sysctls`), static IP и общего netns;
доставка файлами панели (манифесты, конфиг драйвера, credentials); healthcheck
постоянного `route-init`; видимость ожидания OTP; immutable per-driver images —
доказывается **в этой фазе на стенде**: отдельный проект в панели на том же узле,
рабочая установка не трогается. Локальная поставка доказывается там же отдельным
compose-проектом. Включение на рабочей установке — отдельная санкция оператора после
зелёного стенда. Из прежнего перечня уходят `panel/local precedence` (Amendment A-6 (4))
и one-shot статус (Amendment A-5). _Решено оператором 2026-12-16; пробы ★`S-M14-P1`
(Deploy через панель, `converged`, барьер и readback на реальном netns; на узле не
выполнено ни одного ручного шага сверх базовой установки), ★`S-M14-P2`,
★`S-M14-G1`, ★`S-M15-B3`._

### (4) Persistence (пункты (и), (к))

- `standalone`: без изменений — bundle и route-init state переживают removal/redeploy с
  тем же host-path.
- Path A: свойство «переживают removal/redeploy» (Контекст, пункт (ж)) читается так —
  переживают restart, recreate и перезагрузку узла. «Снять с узла» удаляет настройки
  строки: панель выполняет `docker compose down -v` и удаляет переменные и файлы
  (руководство оператора панели) — манифесты, конфиг драйвера и credentials уходят с
  узла; повторная загрузка — **акт оператора** из его хранилища.
- Сохраняются SSH identity и host-дерево (`home/`, `workspaces/`, `system/`,
  `services/`): данные по абсолютному пути хоста панель и «Снять с узла» не трогают.
  Пункт (и) «VPN bundle и route-init state живут в `services/vpn/`» читается: bundle —
  только в `standalone`; в Path A в host-дереве может оставаться только состояние
  `route-init` (Amendment A-6 (4)).
- До повторной загрузки credentials sidecar не запускает драйвер (`init-failed`) —
  видимый отказ на строке проекта, не молчание.

_Доказывается ★`S-M20-R1`: «Снять с узла» и повторное развёртывание на стенде —
матрица до/после (SSH identity, host-дерево), отказ sidecar без credentials, схождение
после загрузки оператором._ Пункт (к) Persistence: «санкционированный
`with-vpn` removal/redeploy — в **P6**» сохраняется для рабочей установки.

### Отвергнутые альтернативы

- **Автоматический откат** — новый компонент, который сам меняет маршруты и набор по
  признаку сбоя; его собственные отказы пришлось бы откатывать тем же способом.
- **Перенос приёмки Path A целиком в P5** — оставлял бы поставку панели с VPN
  недоказанной до включения в работу; оператор поручил репетировать на стенде до
  запуска.
- **Защита от старого образа как предел** — порождена посылом «на узле могут остаться
  старые образы»; посыл снят оператором, предел снят вместе с ним.

### Открытое

- Настоящая перезагрузка узла и снятие с узла рабочей установки — отдельные санкции
  оператора.

### Cross-refs

- Пункты (и), (к), Pre-conditions; Amendment'ы A-5, A-6, A-7.
- [D-002, Amendment A-2](D-002-sostoyanie-i-postavka.md) (2), (4) и Amendment A-3.

## Amendment A-9 — четыре материализованных варианта из одной модели (2026-12-16)

Амендмент фиксирует, как исполнено решение пункта (а) о вариантах из одного источника
после появления второй оси — доставки ([D-002, Amendment A-2](D-002-sostoyanie-i-postavka.md) (1));
решений не меняет.

### (1) Пункт (а), Контекст и связанные формулировки — две оси

«Из неё генерируются два compose-шаблона» (пункт (а)) и «два deployment-варианта
(`standalone`, `with-vpn`)» (Контекст) читаются так: canonical model одна, осей две — VPN
(без VPN / с VPN) и доставка (локальная установка / панель). Материализуются четыре
compose-файла: `standalone`, `panel`, `with-vpn`, `with-vpn-panel`. Вариант с VPN
доставляется и локально, и панелью; вариант панели бывает и без VPN, и с VPN.

Формулировки тела о двух вариантах заменяются — каждая названа:

- Термины: «одна модель и генерируемые `standalone`/`with-vpn`» — «одна модель и
  генерируемые `standalone`/`panel`/`with-vpn`/`with-vpn-panel`»;
- пункт (а): «Второй шаблон не редактируется вручную» — «Ни один из четырёх файлов не
  редактируется вручную»;
- пункт (а): «P3 и будущие siblings (например, LiteLLM) вносятся в canonical source и
  попадают в оба варианта» — «… и попадают во все четыре варианта»;
- «Последствия»: «canonical source + два deployment-варианта (`standalone`, `with-vpn`)
  вместо одного всегда растущего compose» — «canonical source + четыре материализованных
  варианта вместо одного всегда растущего compose»;
- «Открытое»: «generator двух variants» — «generator четырёх variants».

Сохраняется без изменений: назначение вариантов — `standalone` и `panel` без VPN-блоков,
с прежним Docker DNS/default route; `with-vpn` и `with-vpn-panel` — плюс `router`,
`route-init`, internal `vpn-transit` и по одному `vpn-<profile>`; «базовые блоки обязаны
совпадать по generator/readback проверкам»; «Это не `local` против `Path A` редакции и не
две независимые топологии»; переходы `standalone → with-vpn` — planned recreate
(пункт (а)); Pre-conditions «две независимые compose-редакции не создаются». Отвергнутая
альтернатива тела «Один всегда растущий compose» читается так: отвергалась ручная двойная
книга, а не число генерируемых файлов. _Исполнено статически: генератор сверяет каждый
материализованный файл с моделью, байты двух файлов без VPN прежние._

### (2) Что этим закрывается

Открытый пункт [D-002, Amendment A-2](D-002-sostoyanie-i-postavka.md) «Вариант-матрица при
появлении VPN-оси (P3V): число и имена вариантов» закрывается: четыре, с именами (1).
Утверждения того же amendment'а — что `with-vpn` до P3V не материализуется, что `panel`
— это Path A без VPN-блоков и что Path A доставляется только через `panel`, —
заменяются: с P3V материализуются оба варианта с VPN, а Path A доставляется через `panel`
и через `with-vpn-panel`.

### Cross-refs

- Пункт (а); Amendment'ы A-6 (4), A-8 (3).
- [D-002, Amendment A-1](D-002-sostoyanie-i-postavka.md) (1) и Amendment A-2 (1).

## Amendment A-10 — роутеру `SETUID` и `SETGID`: сброс прав процессом управления (2026-12-16)

Амендмент фиксирует решение оператора от 2026-12-16 по находке реализации этапа A-2:
пункта (д) не хватает для того, чего уже требует Amendment A-7 (7), п. 5, — процесс
управления стартует от root и сбрасывает права.

### (1) Пункт (д) — возможности контейнера роутера

«Router дополнительно получает `NET_BIND_SERVICE` для privileged DNS listener» читается
так: Router дополнительно получает `NET_BIND_SERVICE` для privileged DNS listener и
`SETUID`, `SETGID` — единственно для сброса прав процессом управления. Переход
`setgroups`/`setgid`/`setuid` в `65534` без `CAP_SETUID` и `CAP_SETGID` ядро запрещает
(`Operation not permitted`; измерено в Linux-контейнере): процесс управления не открывает
слушатель, перезапускается и строка проекта показывает `unhealthy`. Обе возможности
покидают процесс вместе с переходом — после него эффективные возможности процесса
считываются обратно как нулевые, иначе процесс не открывает слушатель. В загрузке
маршрутов процесс управления по-прежнему не участвует.

`cap_drop: [ALL]`, точечные возможности, `/dev/net/tun`, `no-new-privileges`, запрет
`--privileged` — без изменений; sidecar'ы и `route-init` новых возможностей не получают.
_Решено оператором 2026-12-16. Доказывается ★`S-M20-C4` (шаг чтения минимальных прав
процесса управления) — на стенде, в обеих поставках._

### Отвергнутые альтернативы

- **Процесс управления от root без сброса прав** — держал бы `NET_ADMIN` и мог бы менять
  маршруты; против Amendment A-7 (7), п. 5.
- **Отдельный контейнер процесса управления с `user: 65534`** — против буквы Amendment
  A-7 (7), п. 5 («в контейнере роутера»); второй участник общего сетевого пространства —
  вторая проблема сиротства (Amendment A-5).
- **Сброс возможностей без смены uid** — процесс остаётся `uid 0` рядом с mihomo, который
  работает от root, и может послать ему сигнал.

### Cross-refs

- Пункт (д); Amendment'ы A-5, A-7 (7).

## Amendment A-11 — ввод кода: только команда `g9s-vpn`; `vpn-otp` снимается (2026-12-16)

Амендмент фиксирует решение оператора от 2026-12-16 по находке реализации этапа A-2 и
заменяет Amendment A-7 (9).

### (1) Amendment A-7 (9) заменяется

«Готовый `vpn-otp` (подключение к контейнеру командами Docker с узла) остаётся
инструментом установок, где у оператора есть shell на узле, и стендов; в Path A не
используется» заменяется: **host helper `vpn-otp` снимается и удаляется из репозитория.**
После Amendment A-7 терминал драйвера принадлежит супервизору sidecar (PTY супервизора; у
`vpn-<profile>` нет `stdin_open` и `tty`), поэтому механизм `vpn-otp` — ретрансляция в
`stdin` контейнера командами Docker — не доходит до драйвера ни в одной поставке.

Ввод кода во всех поставках и на стенде — одна команда: `g9s-vpn connect <profile>` в
`devbox` — из SSH-сессии (терминал VS Code) либо `docker exec -it <контейнер devbox>
g9s-vpn connect <profile>` там, где у оператора есть shell на узле (локальная установка,
стенд). Вердикты — Amendment A-7 (5).

### (2) Что сохраняется

Пункт (з) и Amendment A-7 (4), (8) — без изменений: код вводит только оператор,
интерактивно; код не попадает в аргументы, переменные окружения, файлы, журналы
компонентов и контекст агента. Локальная установка пути ввода не теряет: `g9s-vpn` входит
в образ `devbox`; ни одна поставка не требует команд Docker — путь ввода тот же терминал `devbox`;
`docker exec -it` (см. выше) остаётся носителем той же команды там, где у оператора есть shell на узле.

### Отвергнутые альтернативы

- **Оставить `vpn-otp` как отказ с сообщением** — инструмент, который ничего не делает;
  каждый его запуск читался бы как поломка.
- **Вернуть ретрансляцию через `docker attach`** — потребовала бы `stdin_open` и `tty` у
  sidecar и второго владельца терминала драйвера рядом с супервизором; против Amendment
  A-7 (1).

### Cross-refs

- Пункт (з); Amendment'ы A-7 (1), (4), (5), (8), (9).

## Amendment A-12 — чтение Amendment A-8 (4): где виден отказ без credentials (2026-12-16)

Амендмент фиксирует решение оператора от 2026-12-16 и уточняет одну фразу Amendment A-8
(4); решение о повторной загрузке не меняется.

### (1) Уточнение

«До повторной загрузки credentials sidecar не запускает драйвер (`init-failed`) — видимый
отказ на строке проекта, не молчание» читается так. Манифесты, конфиг драйвера и
credentials — обязательные ключи строки проекта. **Отсутствующее значение обязательного
ключа панель называет до применения**: «Развернуть» отвечает `422 required_missing` с
именами недостающих ключей. **Пустое или негодное значение** применяется и даёт
`init-failed` на строке проекта — супервизор при старте не запускает драйвер. В обоих
случаях отказ видимый, молчания нет; меняется место, где отказ виден. До повторной
загрузки драйвер не запускается.
_Решено оператором 2026-12-16. Доказывается ★`S-M20-R1` (снятие с узла и повторное
развёртывание) и ★`S-M20-P2`._

### Cross-refs

- Amendment'ы A-6 (2), A-8 (4).

## Amendment A-13 — входящая половина SSH return path: обратный фильтр пути (2026-12-16)

Амендмент фиксирует решение оператора от 2026-12-16 по находке стенда Path A и уточняет
пункты (в), (е) и Amendment A-9 (состав отличия службы `devbox` в вариантах с VPN). Шаг
`route-init` описан телом в пункте (в); в черновике он был назван пунктом (к), который в теле —
«Обязательная приёмка».

### (1) Пункт (е) — SSH return path: вторая половина

SSH return path состоит из двух половин: ответы уходят через сохранённый шлюз по conntrack
mark, и входящие пакеты должны быть допущены ядром. Вторая половина не была записана. Ядро
проверяет каждый входящий пакет по маршруту обратно к его источнику
(`net.ipv4.conf.*.rp_filter`; применяется более строгое из значений `all` и устройства: `0` —
выключен, `1` — строгий, `2` — свободный); строгий режим отбрасывает пакет, чей обратный путь
уходит через другое устройство. Как только `route-init` переключает default через роутер на
транзитном устройстве, это — каждый SSH-пакет, пришедший на устройство исходного шлюза из-за
пределов его подсети; пометка ответов на входящие пакеты не действует.
_Измерено на стенде Path A (2026-12-16): узел, где новые пространства имён наследуют строгий
режим; через опубликованный порт баннера нет, счётчик ядра `IPReversePathFilter` растёт,
on-link сессии целы; со свободным фильтром устройства баннер приходит._ Решено оператором
2026-12-16: входящая половина входит в механизм SSH return path.

### (2) Amendment A-9 — служба `devbox` в вариантах с VPN: ещё одно отличие

К отличиям службы (`dns`, `networks`, `depends_on`, флаг барьера, адрес роутера) добавляется
ровно один ключ: `sysctls: {net.ipv4.conf.default.rp_filter: "2"}`. Значение устройства
фиксируется при создании устройства, а `/proc/sys` внутри контейнера доступен только на
чтение (_измерено на стенде: запись значения из `route-init` отказана с `EROFS`_); движок
применяет ключ до появления первого устройства (_измерено: контейнер двух сетей, созданный с этим
ключом, несёт свободный фильтр на `eth0` и `eth1` при `all=1`_), поэтому устройства сетей Compose
пространства имён `devbox` рождаются со свободной проверкой. Граница контура `devbox` не расширяется: ни
возможностей, ни устройств, ни монтирований, ни портов — это параметр сети собственного
пространства имён, того же рода, что `dns`. Варианты без VPN ключа не несут.
_Решено оператором 2026-12-16. Доказывается ★`S-M14-P1` (ключ службы; значение устройства;
баннер и команда терминала через опубликованный порт в состоянии с VPN)._

### (3) Пункт (в) — `route-init`: чтение до переключения default

`enable` после установки правила и таблицы и до переключения default читает эффективный
обратный фильтр устройства исходного шлюза. Отказы, оба **до** переключения default (readiness
`failed`, барьер видит сразу): `rp-filter-unknown` — значение не читается или не 0/1/2 (никогда
«не строгий»); `rp-filter-strict` — строгое (пространство имён рождено без ключа варианта).
`route-init` ничего не пишет. Схема записи readiness не меняется: шесть проверок readback
прежние.

### (4) Пункт (в) — барьер: ещё одно чтение

Барьер после чтения маршрутов читает то же значение (`all` и устройство исходного шлюза из
записи) и падает до `sshd`: `the reverse-path filter is strict on <dev>` — строгое, `… is
unknown` — нечитаемое. Строка прохождения называет значение: `reverse-path filter <0|2> on
<dev>`.

### Отвергнутые альтернативы

- **Запись значения из `route-init`.** Отвергнута измерением (`EROFS`); потребовала бы
  привилегированного контейнера или `SYS_ADMIN` — против контура `route-init`.
- **`src_valid_mark=1` и маркировка входящих пакетов.** Тот же sysctl службы (тот же путь)
  плюс правила в двух цепочках nft ради строгого режима, который в пространстве имён без
  пересылки (`ip_forward=0`) ничего не добавляет.
- **Ключ на службе `route-init`.** У неё нет своего пространства имён
  (`network_mode: service:devbox`).
- **`net.ipv4.conf.all.rp_filter`.** Ядро берёт более строгое из `all` и устройства: `all=2`
  при устройстве `1` ничего не меняет.
- **Выключение (`0`).** Больше необходимого: свободный режим продолжает отбрасывать
  источники, к которым нет никакого маршрута.

### Открытое

- Хранитель не перечитывает фильтр в KEEP: после рождения пространства имён его в продукте
  не меняет никто.
- real-env — терминал оператора после включения corp1.

### Cross-refs

- Пункты (в) (старт, recreate и disable; барьер), (е) (SSH return path); Amendment'ы A-2 (что
  читает барьер), A-9 (состав отличия `devbox`).
- Runbook P3V: §1.3 (барьер), §14 (коды `rp-filter-*`, отказы барьера).

## Amendment A-14 — готовность записи readiness: запись должна быть свежей (2026-12-16)

Амендмент фиксирует находку стенда (2026-12-16), решённую оператором 2026-12-17, и уточняет
одно условие пункта (в): готовность — запись `enabled` с identity этого netns **и написанная
после старта этого контейнера**.

### (1) Пункт (в) — условие готовности

Ядро выдаёт номер (inode) освободившегося сетевого пространства имён следующему созданному. При парном
пересоздании (`devbox` и `route-init` вместе) запись прежнего пространства имён несла номер нового;
барьер принимал её за готовую, читал default ещё прямым и отказывал — дважды, пока хранитель нового
пространства не переписывал запись. Измерено на стенде: два `FATAL: route barrier: default route is
'… dev eth0'` перед прохождением на каждом таком старте (fail-closed, но два перезапуска `devbox`).

Запись не может принадлежать этому пространству, если она написана раньше старта контейнера: `route-init`
присоединяется к пространству только после старта `devbox`. Секунда записи (`enabled_at`) сравнивается
с началом работы entrypoint (`$SECONDS`, допуск одна секунда). Старая по времени запись `enabled` с тем же
номером опрашивается как чужая (`last observed: stale-record`); `failed` в этом netns остаётся
немедленным отказом. Схема записи не меняется (`enabled_at` есть с A-5).
_Решено оператором 2026-12-17. Доказывается на стенде: старт без отказов после правки — ★`S-M14-P1`,
строка прохождения с первого запуска; проба и мутация — модуль `c_routeinit`._

### Отвергнутые альтернативы

- **Новый идентификатор пространства имён в записи** (например, время создания `/proc/<pid>/ns/net`):
  ещё одно поле в обеих строгих схемах и вторая сущность, которую надо согласовать; секунды записи
  достаточно, поскольку порядок «старт владельца — присоединение хранителя» задан compose.

### Открытое

- real-env — терминал оператора после включения corp1.

### Cross-refs

- Пункт (в) (барьер); Amendment'ы A-2 (что читает барьер), A-5 (схема записи).
- Runbook P3V: §1.3 (барьер).

## Amendment A-15 — поставка Path A: измерения панели (уточнения к A-8 (4) и A-12) (2026-12-16)

Амендмент фиксирует измеренные на настоящей панели факты (2026-12-16 и 2026-12-17), принятые
оператором 2026-12-17; кода не меняет.

### (1) Возврат оператора после «Снять с узла»

После «Снять с узла» строка проекта исчезает (`404 project_not_found` для `configure` и `config`). Возврат
оператора: назначить проект узлу снова (`assign`), ввести значения заново, при смене шаблона — удалить
ключи, не объявленные новым шаблоном (иначе `422 config_invalid: persisted consumer(s) … are not among
the template's declared services`), загрузить файлы заново, «Развернуть». На девственном дереве развёртывание
без значений даёт `422 required_missing` со всем перечнем обязательных ключей — как записано в A-12.

### (2) Предел: вариант с VPN не первым на девственном дереве — измеренная картина

Агент панели применяет проект одним `compose up`; на дереве без базовой подготовки применение отказывает
(`agent_deferred` / `compose_up_failed`), и `devbox` никогда не стартует. Поэтому первый старт `devbox` на
новом дереве — базовым шаблоном (Runbook P3V, §5.1, шаг 1), затем повторная подготовка дерева. Измерено
(★`S-M15-P1` — PASS 35/35, 2026-12-17; `evidence/stand/S-M15-P1/fresh-{a,b}-containers.txt`):
(а) дерево с верхними корнями, но без маркера идентичности: `devbox` и `route-init` остаются `created`,
роутер и sidecar'ы запущены, файловые службы — контейнеры прежнего дерева; текст отказа движка через панель
не виден (`State.Error` пуст); (б) пустое дерево: отказ до всякого изменения. Какой контейнер отказал
первым, по панели не определяется; по монтированиям не хватать может только источники файловых служб
под `services/`.

### (3) Каталог состояния `route-init` создаёт движок

Источник bind с `create_host_path: true` (единственное исключение — A-9) движок создаёт при **старте**
контейнера, а не при его создании. Измерено: S-M15-P1.

### (3а) Строка панели, пока владелец умирает на барьере

Не `degraded`, а `failed / agent_deferred`, `apply_state.status=deferred`,
`reason=start_watch_failed` («service devbox was restarted by docker 3 time(s) within 2.0 s after start
(crash loop)»); `devbox` — `restarting`, хранитель — `exited`. Измерено: ★`S-M14-06` — PASS 21/21
(`evidence/stand/S-M14-06/row-keeper-failure.txt`). То же дерево причин у любой службы в crash loop
после действия панели (включая sidecar с конфигурацией драйвера, выходящей сразу).

### (4) Файлы проекта: объявленный режим действует на дереве узла; внутри потребителя — монтирование каталога службы

Измерено 2026-12-17 (★`S-M20-P1`; `evidence/stand/70-panel-files-modes.txt`). Агент панели кладёт ключи
`x-g9s-config.files` в дерево проекта на узле (`…/projects/<project>/files/<service>/`, атомарная раскладка
через `..data`): там действует объявленный режим — манифест, материал драйвера и credentials — `root:root
0600`, `bootstrap.json` — `0644`; сам каталог `files` проекта — `root:root 0700` (для остальных
пользователей узла файлы недостижимы). В контейнер-потребитель каталог его службы монтируется **целиком** и
только на чтение (`…/files/vpn-<id> -> /etc/g9s/files rw=false`; у роутера — каталог роутера: только
манифесты), и внутри потребителя каждый файл виден как `root:root 0777` — не как объявленный режим.
Изоляция «credentials — только своему sidecar» доказана (файл отсутствует в роутере, соседнем sidecar и
`devbox`); режим `0600` внутри потребителя в Path A **не достигается** — это свойство доставки агента, код
продукта его не выставляет. Для оператора: защита credentials на узле — режим дерева и `0700` каталога
проекта; внутри sidecar файл читает любой процесс этого контейнера (их два: супервизор и драйвер).

### Открытое

- Устранение предела (2) — отдельное решение: требует, чтобы агент панели применял службы по
  отдельности; вне P3V, кандидат в очередь верстака.

### Cross-refs

- Amendment'ы A-8 (4), A-9, A-12.
- Runbook P3V: §5.1 (поставка Path A), §12.1 («Снять с узла» и повторное развёртывание).

## Amendment A-16 — статический адрес `devbox` в транзитной сети: возврат после перезапуска демона и перезагрузки узла (2026-12-16)

Амендмент фиксирует находку стенда (2026-12-16), решённую оператором 2026-12-17, и уточняет пункт (б) и
Amendment A-5: оба участника транзитной сети имеют статические адреса; `devbox` получает ключ
`VPN_DEVBOX_TRANSIT_IP`.

### (1) Что измерено

После `systemctl restart docker` на стенде локальной поставки движок восстанавливал контейнеры в своём
порядке: `devbox` восстановился первым, получил **адрес роутера** (`100.100.x.2`) как динамический —
первый свободный в пуле, — и роутер не смог вернуться: `failed to set up container networking: Address
already in use`, контейнер `Exited (143)`, без перезапуска. `devbox` при этом умирал на барьере (180 с) и
запускался снова — терминала и маршрутизации нет, пока кто-то с shell на узле не вмешается. Перезагрузка
узла — тот же путь (демон стартует и восстанавливает контейнеры). Первая попытка (`aux_addresses` —
зарезервировать адрес роутера как вспомогательный) отвергнута измерением: движок тогда отказывает самому
роутеру в его статическом адресе.

### (2) Пункт (б) — топология `with-vpn`

В транзитной сети нет динамических адресов: роутер — `VPN_ROUTER_TRANSIT_IP` (как прежде), `devbox` —
новый обязательный ключ `VPN_DEVBOX_TRANSIT_IP` (в `.env.example` — `100.100.0.3`; на стенде —
`100.100.200.3`). Ключ объявлен в `x-g9s-config` с потребителем `devbox` (смена значения пересоздаёт
`devbox`). Обязательное значение отсутствующей строке проекта панель называет до применения (`422
required_missing`) — как всякий ключ варианта с VPN.
_Решено оператором 2026-12-17. Доказывается на стенде, обе поставки (2026-12-16/17). Локальная поставка:
два перезапуска демона подряд — после каждого роутер `running` без ошибки, адреса фиксированы,
`devbox`/`route-init`/роутер/файловые службы healthy в течение ~15 с; ★`S-M15-B1` — 9 шагов ok (шаг строки
панели — NOT PROVEN в этой поставке); ★`S-M20-C1` — 5/5; **★`S-M15-B5` — настоящая перезагрузка узла,
PASS 17/17**: ssh вернулся через 55 с, `devbox` здоров через 65 с после команды перезагрузки; хранитель —
тот же контейнер, healthy, `status` ok; журнал с момента загрузки — `waiting for the router` → `enabled` →
барьер `passed` → `starting sshd` один раз; OTP-профиль ждёт без попытки; ручных шагов нет. Стенд Path A:
★`S-M15-B1` — PASS 12/12 (строка: деградация → «применено + деградировано ожиданием кода» → после кода
`converged`); ★`S-M20-C1` — PASS 8/8. Не исполнено: настоящая перезагрузка узла в поставке панелью —
узел боевой, решение оператора._

### Отвергнутые альтернативы

- **`aux_addresses` для адреса роутера** — движок отказывает роутеру в его собственном статическом адресе
  (измерено).
- **`ip_range` для динамического пула** — требует второго ключа (диапазон не вычислить из подсети в compose)
  и оставляет динамический адрес у `devbox`.
- **`live-restore` демона** — сохраняет контейнеры при перезапуске демона, но не при перезагрузке узла.

### Cross-refs

- Пункт (б); Amendment A-5.
- Runbook P3V: §3 (ключи варианта с VPN), §12 (после перезапуска демона или перезагрузки узла).

## Amendment A-17 — `route-init`: отказ `original-lost` и парный путь возврата (2026-12-17)

Амендмент фиксирует находку стенда (2026-12-17), решённую оператором 2026-12-17, и дополняет пункт (в)
(`route-init`) и путь аварийного возврата: без записей состояния `enable` не считает исходным тот default,
что уже указывает на роутер; путь возврата — только парный. Сценарий `enable` описан телом в пункте (в).

### (1) Что измерено

Обе записи состояния (`original-default.json`, `readiness.json`) убрали под работающим хранителем. Очередной readback
не нашёл записи readiness и запустил `enable`; без записей `enable` считал исходным текущий default — а он уже
указывал на роутер. Хранитель записал роутер исходным шлюзом, перестроил таблицу SSH return path на транзитное
устройство (терминал оператора к **работающему** `devbox` закрылся) и на каждом старте отказывал
`transit-unreachable`. Аварийный возврат через панель возвращал пару за 165 с.

### (2) Пункт (в) — решение сценария `enable`

- Нет записи исходного default, и текущий default указывает на роутер → отказ **`original-lost`** до всякой записи и
  всякого изменения: таблица SSH return path, default, правило 100 и таблица 5348 не трогаются, терминал оператора
  цел. Тот же код — для записи этого пространства имён, в которой исходным шлюзом назван сам роутер.
- Легитимные пути не закрыты: нет записи и default исходный → `fresh`; запись этого пространства и шлюз не роутер →
  `resume`/`reapply`; запись другого пространства (в том числе «отравленная») → новое жизненное цикл, перезаписывается.
- Запись `failed` в этом случае не пишется (отказ до появления записи исходного default — как у прочих ранних
  отказов); хранитель выходит с кодом 1, журнал называет код.
_Решено оператором 2026-12-17. Доказывается ★`S-M15-B7` — на стенде, в обеих поставках; аварийный возврат —
★`S-M14-06`._

### (3) Путь возврата — парный

«Пересоздать» на панели (владелец и хранитель пересоздаются вместе), парная процедура standalone, либо аварийный
возврат через панель. **Перезапуск одного владельца не является путём возврата**: в цикле отказов хранитель
перезапускается политикой каждые 1–2 с; попытка, пришедшаяся на момент остановки владельца, падает на движке
(`cannot join network namespace of a non running container`), после чего движок хранителя не перезапускает, а
владелец умирает на барьере каждые 180 с (измерено на стенде локальной поставки: в одном прогоне из четырёх
перезапуск одного владельца пару не вернул — хранитель остался у движка без перезапуска; три прогона пару
вернули, повторяемость не доказана).

### Отвергнутые альтернативы

- **Дописывать исходную запись из памяти хранителя.** Помогло бы только тому же процессу: после его перезапуска
  память пуста; усложняет автомат без свойства.
- **Восстанавливать исходный default по подключённым маршрутам** (какой шлюз «настоящий»). Угадывание; нарушает
  «ничего не предполагается».
- **Писать `failed` в readiness при `original-lost`.** Записи исходного default нет — схема readiness требует его
  полей; барьер нового владельца и так ждёт свежую запись.

### Открытое

- Хранитель выходит с кодом 1 на отказы, требующие действия оператора; цикл перезапусков со всё большим интервалом
  может быть замечен стартовым наблюдением агента панели (`failed / agent_deferred`). Хранитель, который держит
  состояние вместо выхода (и делает надёжным один перезапуск владельца), — смена автомата A-5: пункт очереди
  B-008, решение оператора.

### Cross-refs

- Пункт (в) (`route-init`, барьер); Amendment A-5 (автомат хранителя).
- Runbook P3V: §10 (перезапуск, recreate и аварийный возврат), §14 (именованные отказы).

## Amendment A-18 — bootstrap-слушатель роутера: собственные HTTP(S)-запросы сайдкаров по общим правилам (2026-12-17)

Амендмент фиксирует решение оператора от 2026-12-17 по находке №16 из настоящего
окружения (real-env, измерение на настоящем шлюзе, только чтение): собственные
HTTP(S)-запросы драйвера сайдкара (издатель сертификата по ссылке AIA из неполной
цепочки шлюза) не могут покинуть сайдкар — резолвер сайдкара есть DNS профиля
(только сквозь туннель), kill-switch выпускает наружу только endpoint шлюза, — и
драйвер падает с `URLError` до входа. Решение: собственные запросы сайдкара
отправляются в роутер, а тот маршрутизирует их по **общим правилам** — запрос вне
правил маршрутизации уходит DIRECT; никаких отдельных правил и ограничений для
этого пути нет.

### (1) Дополнение к пункту (г): состав роутера

Роутер, помимо TUN, DNS и точки управления, держит по одному слушателю
`bootstrap-<id>` (тип `http`) на порту `BOOTSTRAP_PORT` = 17890 — на собственном
адресе роутера в `proxy-<id>` каждого профиля. Адрес — первый хост подсети
(`x.x.x.2`; `.1` — шлюз моста), вводится как функция подсети
(`router_proxy_address`) и **не входит** в дескриптор профиля и набора (V140
слеп к нему), но закрепляется в compose статическим `ipv4_address` по той же
причине, что и статические адреса членов transit-сети (Amendment A-16): движок
выдаёт динамические адреса в порядке старта. Слушатель несёт только ключи
`name`/`type`/`listen`/`port` пина mihomo v1.19.34 — без `rule` и без `proxy`,
поэтому маршрут запроса решают общие правила конфигурации роутера; fallback,
второй upstream и собственные правила слушателя запрещены (Amendment A-1
сохраняется: одна точка политики).

### (2) Дополнение к пункту (г): файрвол роутера

Цепочка `input` полной таблицы допускает порт 17890 только с интерфейса каждой
`proxy-<id>` на адрес роутера в этой сети (по правилу на профиль, в порядке id)
и считает отказы всех прочих источников на этом порту — по образцу точки
управления (Amendment A-7 (2)); финальный reject остаётся последним правилом.
Интерфейс bootstrap-адреса роутер находит по `ip -o addr` при старте; не нашёлся
ни один интерфейс — отказ `bootstrap-iface` до старта mihomo (fail-closed,
стартовая таблица FORWARD default-deny остаётся).

### (3) Дополнение к контракту адаптера cpyvpn

Адаптер записывает в `launch.json` `http_proxy` (адрес bootstrap-слушателя этого
профиля) и `no_proxy` = имя шлюза профиля; лаунчер перед вызовом точки входа
драйвера ставит `http_proxy`/`HTTP_PROXY`, `https_proxy`/`HTTPS_PROXY` (одно
значение) и `no_proxy`/`NO_PROXY`. `no_proxy` обязателен: имя шлюза подпадает
под доменное правило собственного профиля, и через роутер запрос к шлюзу ушёл бы
обратно в собственный туннель; шлюз остаётся прямым, через pinhole. Значения —
адреса и имя, не секреты; в argv и журналах их нет. Адаптер OpenVPN переменные
прокси не получает (не HTTP-клиент). Входная цепочка kill-switch сайдкара профиля
`cpyvpn` принимает от роутера и ответы слушателя — установленные соединения на
интерфейсе `proxy-<id>` (`ct state established,related`); иного нового входа от
роутера не появляется (SOCKS-порт и порт управления — как прежде). Найдено на
узле после первого deploy: ответ слушателя отбрасывала сама таблица сайдкара.

### Отвергнутые альтернативы

- **Сертификат издателя файлом панели** — отклонена оператором 2026-12-17: ручная
  операция на каждый шлюз (достать PEM издателя и положить в панель; повторять при
  его смене), новое поле манифеста и файловый ключ панели; закрывала только один
  случай — любой другой HTTP(S)-запрос драйвера упал бы так же.
- **Пускать собственные запросы сайдкара напрямую наружу** — дыра в kill-switch:
  отступление от матрицы сетей sidecar'а (egress — только туннель и pinhole к
  endpoint) и от Amendment A-1 (политика только в роутере): путь мимо политики
  невидим и нерегулируем.
- **Отдельное правило маршрутизации для запросов сайдкара** — вторая точка политики
  и дрейф: решением оператора выбраны общие правила без исключений; отдельное
  правило сделало бы поведение слушателя зависимым от ещё одного места конфига.

### Открытое

- Доказательство на настоящем шлюзе (запрос издателя через слушатель доходит до
  издателя и драйвер входит) — после выпуска v0.3.2; сетевая проверка — на узле и
  в real-env. Поведенческая проба в настоящих контейнерах (запрос через слушатель
  → origin как DIRECT) — в наборе (`b_router`); отказ порта 17890 для остальных
  источников доказан структурно (рендер, чтение таблицы, мутации).
- Через bootstrap-слушатель идут только HTTP(S)-запросы клиентов, чтущих
  переменные прокси; прочие протоколы и порты драйвера остаются запертыми на
  endpoint (предел runbook §15).
- Вопрос о «hardcoded» порте 17890 (как и 9900): число не передаётся окружением,
  обе константы живут в одном месте библиотеки и пинятся тестами.

### Cross-refs

- Пункты (г) (состав роутера и его файрвол), (д) (front и kill-switch сайдкара —
  входная цепочка принимает ответы слушателя); Amendment'ы A-1 (sidecar без
  решений), A-7 (2) (точка управления — образец counted reject), A-8 (4)/A-15
  (доставка Path A), A-16 (статические адреса transit-сети — та же механика
  статического адреса).
- Находка №16 — validation-отчёт §0.4; операционная часть — runbook P3V §1.2
  (шаг 4), §4.1, §14, §15.
