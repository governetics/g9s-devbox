# Runbook P3V — transparent policy routing и VPN sidecar'ы (g9s-devbox)

Операторский runbook фазы P3V для **двух путей поставки одного механизма**:
панель (Path A, `deploy/compose.vpn.panel.yml`) без shell на узле и локальная
установка (`standalone` → `with-vpn`, `deploy/compose.vpn.yml`) с host shell.
В обоих вариантах: отдельный `router` на mihomo TUN, **постоянный** `route-init`,
internal `vpn-transit`, по одному sidecar'у `vpn-<profile>` на сеть и клиент
`g9s-vpn` в образе `devbox`. Решение —
[D-004](../architecture/decisions/D-004-transparent-policy-routing-vpn-sidecar.md)
с Amendment'ами A-1…A-17, а также связанные поправки к D-001…D-003. Приёмочные
статусы и незакрытые пробы — [validation report P3V](../validation/p3v-vpn.md);
общие операции панели — [runbook Path A](path-a-panel.md).

Репозиторий публичный. Все имена профилей (`corp1`, `corp2`, `egress`, `dummy`), адреса,
домены и пути ниже — плейсхолдеры или диапазоны примеров. Реальные credentials, адреса
сетей, имена узлов, учётные записи и пути клиентского контура в документы, терминальный
вывод и VCS не переносить.

## 0. Статус: что доказано, а что нет

**Этап A-2 реализован 2026-12-16.** Постоянный хранитель `route-init`, поставка
Path A файлами панели, управление через роутер и команда `g9s-vpn` соответствуют
Amendment'ам A-5…A-13. Полный набор на рабочей станции после исправлений стенда:
**3533 PASS / 0 FAIL / 15 NOT PROVEN / 645 отвергнутых мутаций**
(`A2-INT-suite-full-18.log`); тот же набор исполнен на узле от root:
**3554 PASS / 0 FAIL / 15 NOT PROVEN / 642 мутаций**
(`stand-acer/27b-node-suite-root.log`; перечень известных «не доказано» пополнен
двумя записями для запуска от root). Регрессия P1–P3 — без отказов
(`A2-INT-p{1,2,3}-stand-fixes-13.log`; P3 сохраняет 16 поимённых Linux-root
`NOT PROVEN`). Эти числа относятся
к набору на рабочей станции и не заменяют исполнение на узле.

**Исполнено на настоящих узлах, реестр сценариев стенда исполнен (срез — отчёт
валидации §0.3):**

- **Первый узел (проект панели), 21 итоговых PASS:** поставка VPN панелью с барьером,
  readback на настоящем netns, SSH в состоянии с VPN и вводом кода с настоящего
  SSH-терминала (`S-M14-P1`), клиент без VPN (`S-M20-C6`), рост набора (`S-M14-G1`),
  crash loop и восстановление (`S-M14-P2`), перезапуск демона (`S-M15-B1`, 12/12),
  окно наблюдения (`S-M15-B3`), снятие/возврат и свежие деревья (`S-M15-P1`, 35/35),
  аварийный возврат (`S-M14-06`), staged rollback (`S-M14-05`), `original-lost`
  (`S-M15-B7`), контрольные и credential-сценарии (`S-M20-C1` 8/8, `C2`–`C8` —
  включая одну попытку OTP с двух терминалов, `P1` 18/18, `P2`, `R1`, `R2`). FAIL
  на первом узле не осталось: ложный FAIL `S-M20-C2` пачки M10 был дефектом cleanup
  самого стенда, в пачке M11 — PASS 28/28; NOT PROVEN — `S-M15-B2` (соло-шаги вне
  панели).
- **Второй узел (локальная поставка), 9 итоговых PASS:** рецепт §13 исполнен с первого
  старта (журналы `02-local-phase1.log` … `06-first-state.log`): барьер, шесть readback,
  хранитель `ok`; PASS — `S-M14-05`, `S-M15-B6` (healthcheck под лимитами),
  `S-M15-B7`, `S-M20-C2`–`C5`, `C7`, `C8`. NOT PROVEN — панельные шаги
  `S-M15-B1`/`B2` и `S-M20-C1` (исполнены на первом узле) и `S-M15-B4`
  (предел `docker kill`). Настоящая перезагрузка узла доказана вне реестра:
  `stand-acer/25-reboot.log` (17 PASS, 0 FAIL).
- Стенд нашёл и код получил **четырнадцать** исправлений: проба TUN с явным `mode tun`,
  имя `link_setup`, однократный запуск front, приём симлинков манифестов панели,
  разбор настоящего листинга nftables, свежесть readiness, входящая половина SSH
  return path (`rp_filter`, Amendment A-13), поиск программы драйвера в PATH и
  доступность `g9s-dummy-ctl` по имени в образе стенда; статический адрес `devbox`
  в транзитной сети (`VPN_DEVBOX_TRANSIT_IP`), чтобы при возврате демона динамический
  адрес `devbox` не занял адрес роутера; позднее событие `disconnect` уже закончившейся
  попытки больше не затирает её причину (`driver-exited`, `connect-timeout`); `enable`
  хранителя в пространстве без каналов распознаётся как сиротство (выход 3, запись
  readiness не трогается); итоговые строки хранителя печатаются без буферизации;
  записи состояния, удалённые под работающим хранителем (и запись, где исходным
  шлюзом назван сам роутер), дают отказ `original-lost` до всякой записи и всякого
  изменения — таблица, default, правило 100 и таблица 5348 не трогаются, SSH цел
  (§10, §14; проба `S-M15-B7`). Статический адрес и последние свойства `route-init`
  — факты кода; внесены в ADR 2026-12-17 решением оператора (Amendment'ы A-14…A-17).

**Не доказано:** сценарии без итоговой строки `RESULT PASS` в последнем журнале;
настоящая перезагрузка узла для поставки панелью (для локальной поставки доказана —
§12); реальные драйверы и их промпты, удалённая auth,
одновременная работа реальных corp1/corp2; real-env рабочей установки. Маршрут
реестра после новой публикации и production removal/redeploy — отдельные акты и
пробы. Полный перечень и имена улик — [validation report P3V](../validation/p3v-vpn.md).

До завершения зелёного стенда и отдельной санкции включать VPN-вариант на рабочей
установке нельзя. Рабочая установка продолжает работать без VPN: байты
`deploy/compose.yml` и `deploy/compose.panel.yml` прежние; в образ `devbox` добавлены
барьер и клиент, но без `DEVBOX_RUNTIME_ROUTE_BARRIER=1` барьер выключен, а клиент
отвечает «VPN is not enabled» с кодом 5.

**Метки шагов** обозначают среду команды, а не объявляют весь раздел доказанным:

| Метка | Значение |
|---|---|
| `[macOS]` | статическая или поведенческая проба на macOS; Linux/root-части — на двойниках, если не сказано иное |
| `[arm64]` | сборка, smoke или проба в настоящем контейнере linux/arm64 на macOS — не результат узла |
| `[стенд]` | исполняется или уже исполнено на стенде; фактом считается только названный PASS с уликой |
| `[узел]` | real-env рабочей установки; отдельная санкция, сейчас не начато |

## 1. Что даёт P3V и чего не даёт

### 1.1 Состав

В вариантах с VPN к трём базовым сервисам добавляются отдельные контейнеры;
VPN-драйверы и mihomo в образ `devbox` не зашиты. Источник манифестов зависит от
поставки: read-only host-каталог в `standalone`, файлы проекта панели в Path A.

| Сервис | Образ | Сети | Роль |
|---|---|---|---|
| `router` | `ghcr.io/governetics/g9s-devbox-vpn-router` | project `default`, `vpn-transit` (static IP), `proxy-<id>` | mihomo TUN, DNS `:53` на transit-адресе, **вся политика**, единая точка управления `<router_ip>:9900` и по одному слушателю стартовых запросов сайдкаров (bootstrap `:17890`) на своём адресе в каждой `proxy-<id>` (адрес — первый хост подсети, статический в compose). Процесс управления работает с uid/gid 65534 без эффективных capabilities |
| `route-init` | `…-vpn-route-init` | netns `devbox` (`network_mode: service:devbox`) | **постоянный** сервис `keep`: ждёт роутер, переносит default route, строит SSH return path, пишет readiness, каждые 30 с делает readback; при подмене netns выходит с кодом 3 и возвращается политикой рестарта |
| `vpn-<id>` | `…-vpn-openvpn`, `…-vpn-cpyvpn`, `…-vpn-dummy` (только стенд) | internal `proxy-<id>`, non-internal `egress-<id>` | драйвер туннеля + front SOCKS5 + kill-switch + супервизор с эндпоинтом `<listener.address>:9900`, доступным только роутеру. До драйвера валидирует весь набор; решений политики не принимает |
| `devbox` | тот же базовый образ + барьер и `/usr/local/bin/g9s-vpn` | `default`, `vpn-transit` со статическим `VPN_DEVBOX_TRANSIT_IP`; `dns:` = адрес роутера | клиент политики и точка ввода кода оператором. Получает `DEVBOX_RUNTIME_ROUTER_IP` и ровно один `sysctls`: `net.ipv4.conf.default.rp_filter: "2"` |

Ни один VPN-сервис не публикует порт на узле. `cap_drop: [ALL]` + точечные
capabilities: `NET_ADMIN` у роутера, хранителя и sidecar'ов; роутер дополнительно
получает `NET_BIND_SERVICE`, `SETUID`, `SETGID` (последние две — только для сброса
прав процесса управления). `/dev/net/tun` есть у роутера и sidecar'ов, у хранителя
его нет; `no-new-privileges` и запрет `--privileged` сохраняются.

### 1.2 Поток

1. **Исходящий трафик `devbox`** → default route на transit-адрес роутера → TUN
   роутера → правило (сверху вниз): DNS-пакеты клиента обслуживает только DNS-модуль
   роутера (`fake-ip`); UDP REJECT; служебные DIRECT-исключения; `exceptions`;
   точные и суффиксные домены; CIDR `no-resolve`; финальный `MATCH,DIRECT`.
2. **Матч** → единственный upstream профиля — его sidecar по `proxy-<id>` (SOCKS5,
   имя передаётся доменом) → front → туннель → `egress-<id>`. Fallback в DIRECT или в
   другой профиль запрещён: профиль упал — matched-поток видимо падает.
3. **Без матча** → DIRECT из netns роутера через project `default`.
4. **Собственные HTTP(S)-запросы драйвера cpyvpn** (Amendment A-18) (тянет издателя сертификата по
   ссылке AIA из неполной цепочки шлюза и т. п.) → переменные прокси, которые
   ставит лаунчер сайдкара → слушатель bootstrap роутера в своей `proxy-<id>` →
   **общие правила роутера**: запрос вне правил маршрутизации уходит DIRECT.
   Запросы к самому шлюзу в этот путь не входят — имя шлюза в `no_proxy`, шлюз
   остаётся прямым через pinhole (иначе запрос вернулся бы в собственный туннель
   профиля по его доменному правилу).
5. **DNS**: embedded-резолвер `devbox` (`127.0.0.11`) продолжает отвечать имена
   соседних сервисов, но его единственный внешний upstream — роутер; второго
   (резолвер узла) нет. Имена профилей получают fake-ip; имена из `exceptions` —
   реальный адрес прямым путём.
6. **Входящие SSH:** ответ `sshd` на принятую сессию помечается conntrack-меткой и
   возвращается через сохранённый gateway узла, минуя роутер. Вторая половина —
   входящие пакеты должен допустить обратный фильтр пути: устройство исходного шлюза
   рождается с `rp_filter=2` благодаря ключу `sysctls` службы `devbox`; `route-init`
   и барьер читают эффективное значение. Samba живёт в своём netns и не затрагивается.

### 1.3 Барьер

Entrypoint `devbox` в варианте с VPN **не запускает `sshd`**, пока не выполнено:
запись readiness от постоянного сервиса `route-init` с identity **этого** netns, state `enabled` и
**написанная после старта этого контейнера** (ядро выдаёт номер освободившегося netns
следующему: запись прежнего пространства имён с тем же номером готовностью не считается),
и собственный readback маршрутизирующей половины (IPv4 default через роутер; нет IPv6
default; правило fwmark; немаркированный и маркированный маршруты; обратный фильтр пути
`rp_filter` устройства исходного шлюза не строгий — см. §14; DNS-проба через
embedded-резолвер). Всё, кроме такого `enabled`, опрашивается до
таймаута (`DEVBOX_RUNTIME_ROUTE_BARRIER_TIMEOUT`, по умолчанию 180 с); единственное
немедленное падение — `failed` в этом netns. Таймаут = контейнер падает до `sshd`,
`restart: unless-stopped` повторяет. nft-половину SSH return path барьер прочитать не
может (у `devbox` нет `NET_ADMIN`) — она удостоверена хешем, который записал сам
`route-init`; полное доказательство — реальный Remote-SSH/SFTP reconnect (M19). Хеш
сравним с листингом **только в пределах жизни таблицы**: таблица пересоздаётся (её
handle растёт) тем же прогоном `enable`, который пишет readiness; независимо
сохранённый хеш после пересоздания таблицы ни с чем не сравнивать.

После прохождения барьера entrypoint атомарно материализует
`/etc/g9s-devbox/vpn.conf` (`G9S_VPN_ROUTER_IP`, `G9S_VPN_CTL_PORT=9900`,
root:root 0644). Этот файл, а не переменная окружения, даёт `g9s-vpn` настройку
в SSH-сессии. При устойчивом отказе оператор панели не ищет `docker logs` на узле:
если самовозврат хранителя не помогает, выполняется аварийный возврат на шаблон
без VPN (§10).

### 1.4 Чего P3V не даёт

- **Не per-process граница.** Весь исходящий трафик `devbox` проходит политику
  независимо от процесса; per-tool opt-in не появляется (§15, L5).
- **Data-plane — только TCP.** UDP клиента отклоняется; исключения — DNS-модуль
  роутера и точечный pinhole к VPN-серверу. DoH/DoT на 443 не перехватывается.
- **Hitless reload не обещается.** Recreate роутера разрывает текущие DIRECT/VPN-сессии
  (L1). Recreate `devbox` останавливает in-flight работу.
- **Правильность политики держится только роутером.** Sidecar не перепроверяет его
  решения: роутер отправил не туда — туннель это понесёт. Держится отрицательными
  пробами (§15, L7).
- **Успешная удалённая auth не обещается** и валидатором не проверяется (§15, L6).

## 2. Предпосылки

| Что | Требование | Чем проверяется / что видно при отказе |
|---|---|---|
| Санкция | Стенд — отдельные проекты и host-деревья. Включение на рабочем узле, реальное подключение к каждой сети, перезапуск демона, перезагрузка и destructive removal — самостоятельные санкции | отсутствие санкции = `NOT PROVEN`, не проба «по аналогии» |
| Узел | Linux, `/dev/net/tun`, nftables и conntrack в ядре, Docker Engine + Compose v2; локальный Docker может вызываться через `sudo -n docker` | именованные `capability-probe`, `firewall-*`, `ip_forward-*`; на стенде настоящий TUN/nft уже исполнен после исправления пробы |
| Панель (Path A) | Права на проект и строку узла; базовое host-дерево подготовлено по runbook Path A. VPN не требует `host-prep --with-vpn`: каталог состояния создаёт движок | `422 required_missing`, `422 config_invalid`, `compose_up_failed`; журналов контейнеров в панели нет |
| Python узла (`standalone`) | `python3` ≥ 3.9 + `python3-yaml`, `python3-jsonschema` нужны явной валидации и `paired-recreate.sh`. Постоянный хранитель при обычном старте и перезагрузке host-python не вызывает | `validate.py: startup error` / `paired-recreate: precondition`, ничего не запущено |
| Клон (`standalone`) | `scripts/host-prep.sh`, `deploy/vpn/{bundle.py,paired-recreate.sh}`, compose-файлы и `image/vpn/vpnlib`; для Path A клон на узле не нужен | ошибки пути и отсутствующие файлы останавливают шаг до изменений |
| Образы | Шесть VPN-образов `g9s-devbox-vpn-{base,router,route-init,openvpn,cpyvpn,dummy}`; публикуются пять, dummy — только стенд. Локальная сборка: `DOCKER="sudo -n docker" bash scripts/vpn-build-images.sh --platform linux/amd64 --tag <tag>` | первая ошибка — `vpn-build-images: FATAL: <step>: <detail>`; ссылки по digest проверяются readback образов |
| Образ `devbox` | Собран из той же редакции, что VPN-вариант: несёт барьер, `python3`, `iproute2` и `/usr/local/bin/g9s-vpn`. Вариант с VPN рассчитан на этот образ; защита от произвольно выбранного неверного образа не заявляется | штатный признак прохождения — `route barrier: passed` и наличие `vpn.conf`; в Path A подтверждением служит SSH и команда клиента |
| Свежая установка | Сначала базовый вариант без VPN и identity marker; затем переход на VPN. В Path A применение одним `compose up` не позволяет начать с VPN на девственном дереве | `compose_up_failed` до старта `devbox`; процедура §5 и предел §15 |
| Credentials checkpoint | Оператор хранит файлы вне VCS. `standalone`: манифесты, driver config и auth переносит `bundle.py`. Path A: те же значения — файлами проекта через `panel-push.py` или форму; первичная загрузка агентом вслепую, повторная после снятия — оператором | `FORMAT`, `FATAL leak`, `422 required_missing`, `init-failed`; содержимое не печатается |
| Одна сессия на учётку | Если сервер допускает одну сессию на учётную запись, параллельную локальную VPN-сессию оператора погасить до включения | обрыв сессии, `driver-exited`, повторные canary; это не DIRECT-fallback |

## 3. Четыре compose-варианта из одной модели

`deploy/compose.model.yml` — единственный hand-maintained источник. Из него
генерируются **четыре** файла — две топологии по двум способам доставки:

| Топология \ доставка | локально (`.env` оператора) | панель (Path A) |
|---|---|---|
| без VPN | `deploy/compose.yml` (`standalone`) | `deploy/compose.panel.yml` (`panel`) |
| с VPN | `deploy/compose.vpn.yml` (`with-vpn`) | `deploy/compose.vpn.panel.yml` (`with-vpn-panel`) |

Файлы с VPN отличаются от файлов без VPN добавлением у `devbox`: `dns:`,
членства в `vpn-transit` со статическим `VPN_DEVBOX_TRANSIT_IP`, зависимости от здорового `router`, флага барьера,
`DEVBOX_RUNTIME_ROUTER_IP` и одного ключа `sysctls`
(`net.ipv4.conf.default.rp_filter: "2"`); плюс сервисы `router`, `route-init`,
`vpn-<id>` и сети. Байты двух файлов без VPN прежние
(`[macOS]`: `render.py --check` — четыре `OK`). Варианты с VPN проходят
`docker compose config` (`[macOS]`).

Ни один из четырёх файлов не редактируется вручную. Части, зависящие от набора
профилей и поставки, — девять сгенерированных регионов модели
(`R1c, R1p, R1k, R2, R3n, R3e, R4, R4p, R5`, между маркерами
`# g9s-generated-begin/end`), пишет только `profiles.py`:

```bash
python3 deploy/vpn/validate.py --print-descriptors          # набор манифестов; [macOS]
python3 deploy/vpn/profiles.py --check                      # регионы ↔ набор: 9×OK; [macOS]
python3 deploy/render.py --check                            # 4 файла ↔ модель: 4×OK; [macOS]
python3 deploy/render.py --list                             # имена четырёх вариантов
```

`--check` обеих утилит обязательно выполнять перед каждым `up`: `DIFFERS <регион>` или
`DIFFERS <файл>` — compose отстаёт от набора профилей, запускать нельзя.

Ключи варианта с VPN (в `.env` локальной установки; в панели — переменные проекта):

- `VPN_TRANSIT_SUBNET`, `VPN_ROUTER_TRANSIT_IP`, `VPN_DEVBOX_TRANSIT_IP` —
  internal-сеть между `devbox` и роутером и **оба статических адреса** в ней. Роутер —
  единственный DNS upstream и next hop default route. Адрес `devbox` также статический:
  иначе при возврате демона `devbox`, запущенный первым, может занять адрес роутера из
  динамического пула, а роутер откажет `Address already in use`. Подсеть и адреса —
  вне пула Docker других сетей и вне LAN узла;
- `VPN_ROUTER_IMAGE`, `VPN_ROUTE_INIT_IMAGE`, `VPN_<ID>_IMAGE` — по одному ключу на
  профиль активного набора (id с дефисом даёт `_` в имени ключа); значение —
  опубликованная ссылка с digest либо локальный тег `local`.

Все переменные обязательные (`${KEY:?…}`): пустое значение роняет `config`/`up` до старта.
В Path A генератор дополнительно объявляет на профиль файловые ключи
`vpn-manifest-<id>` (роутер и все sidecar'ы, visible), при необходимости
`vpn-driver-<id>-config` и `vpn-cred-<id>-auth` (только свой sidecar, invisible;
на дереве узла `0600`, root). Все ключи required/mutable. Единственный `create_host_path: true`
в четырёх файлах — bind состояния `route-init` в `with-vpn-panel`; остальные bind
остаются `create_host_path: false`, именованных томов нет.

## 4. Набор профилей и входы драйвера

### 4.1 Откуда что берётся

Форма манифеста и валидация общие. В `standalone` входы живут в root-only
host-bundle (§4.2–§4.3); в Path A их доставляют файлы проекта панели (§4.4),
host-bundle и локальной копии манифеста нет.

- **Манифест профиля** — один YAML на профиль (форма v1, строгая схема
  `deploy/vpn/manifest-v1.schema.json`): драйвер, `routes`/`exceptions`, DNS,
  `tunnel_all_allowed`, слушатель, canary, тайминги, limits. В репозитории лежит
  **публичный плейсхолдер-набор** `deploy/vpn/profiles/{corp1,corp2}.yaml` и
  неактивные примеры `deploy/vpn/examples/{dummy,egress}.yaml`. В `standalone` манифесты
  лежат **отдельно от credentials** — одним root-only каталогом
  `services/vpn/manifests/<id>.yaml`, который монтируется read-only каждому
  потребителю (роутеру и каждому sidecar'у) одним и тем же монтированием; до `up` там
  должен лежать весь набор.
- **Дескриптор профиля** — хеш структурных полей (id, драйвер, имя TUN, сети,
  слушатель, limits). В compose дескриптор набора (`G9S_SET_DESCRIPTOR`) есть только
  у роутера; у каждого sidecar'а — только дескриптор его профиля
  (`G9S_PROFILE_DESCRIPTOR`): так рост набора не меняет определение существующих
  sidecar'ов и не пересоздаёт их. Роутер сверяет набор с дескриптором набора, sidecar —
  свой профиль со своим дескриптором; расхождение — отказ до старта (`descriptor-drift`).
  **Правило оператора:** реальный манифест повторяет структурные поля плейсхолдера;
  реальные домены, адреса, CIDR, canary и адрес VPN-сервера в дескриптор не входят и в
  репозиторий не попадают. Если структурное поле всё же меняется — compose
  перегенерируется из вашего набора (`profiles.py --profiles-dir <каталог> --write`,
  затем `render.py with-vpn --write` и `render.py with-vpn-panel --write`), и этот файл
  в VCS не коммитится.
- **Валидация всего набора до любого туннеля** (D-004 (ж)): роутер и каждый sidecar
  читают весь набор из единственного источника своей поставки. Каждый sidecar перед
  запуском драйвера валидирует **весь** набор как набор (пересечения профилей,
  cross-profile exceptions и прочие правила) — невалидный набор или отсутствие своего
  профиля в нём: `init-failed` с причиной `manifest-set`, драйвер не запускается.
  Роутер отказывает до старта mihomo. В `standalone` `paired-recreate.sh` дополнительно
  валидирует набор на хосте до `up`; в Path A это делают только контейнеры, панель
  содержимое файлов не интерпретирует.
- **Конфиг драйвера и файл auth** — файлы оператора, доставляемые вслепую по §4.3
  или §4.4.
  Для профиля OpenVPN адаптер **отказывает**, если в конфиге есть директивы
  `up`/`down`/`route-up`/`route-pre-down`/`script-security`/`plugin`/`learn-address`/
  `ipchange`: чужой скрипт мог бы ставить маршруты. Маршруты — только из манифеста.
- **Шлюз сегмента `tap` — поле манифеста** `driver.openvpn.gateway` (IPv4,
  необязательное; правило V154 допускает его только при `dev: tap`). Сайдкар ставит
  маршруты манифеста на broadcast-устройстве через этот шлюз. Нужно оно, когда цели
  маршрутизированной сети сидят за роутером на дальнем конце `tap`; не нужно для
  туннеля point-to-point (`dev: tun` — маршруты идут без шлюза) и для сети, где все
  цели в том же L2-сегменте. Драйвер сам сообщал бы шлюз (`route_vpn_gateway`
  сценарию `up`), но при `--route-noexec` (маршруты ставит супервизор, RB-5) он его
  не передаёт — поэтому шлюз назван явно. Если событие драйвера всё же несёт шлюз,
  берётся значение события. Плейсхолдер-набор поле не носит; пример — здесь и в
  схеме `deploy/vpn/manifest-v1.schema.json`.

- **Входы драйвера cpyvpn — без секретов в окружении** (Amendment A-18). Лаунчер (`cpyvpn_launch.py`)
  перед вызовом точки входа драйвера ставит `http_proxy`/`HTTP_PROXY`,
  `https_proxy`/`HTTPS_PROXY` и `no_proxy`/`NO_PROXY` из `launch.json` адаптера:
  адрес — слушатель bootstrap роутера в `proxy-<id>` (первый хост подсети,
  порт 17890 = `BOOTSTRAP_PORT` библиотеки), `no_proxy` — имя шлюза (запросы к
  самому шлюзу идут напрямую через pinhole). Значения — адреса и имя, не секреты;
  драйвер, чтущий переменные прокси (cpyvpn чтёт), отправляет через них свои
  собственные HTTP(S)-запросы (§1.2 шаг 4).

### 4.2 Раскладка `standalone` (`$DEVBOX_HOST_PATH/services/vpn/`)

| Путь | Владелец | Права | Кто пишет |
|---|---|---|---|
| `services/vpn/` | root:root | 0700 | `host-prep --with-vpn` |
| `services/vpn/route-init/original-default.json` | root:root | 0600 | `route-init enable` (один раз на netns) |
| `services/vpn/route-init/readiness.json` | root:root | 0644 | `route-init`; читает барьер `devbox` |
| `services/vpn/manifests/<id>.yaml` | root:root | 0600 (каталог 0700) | слепой перенос, слот `manifest`; читают роутер и **все** sidecar'ы (read-only) |
| `services/vpn/<id>/driver/<файлы>` | root:root | 0600 (каталог 0700) | слепой перенос, слоты `driver-config`, `auth`; читает только свой sidecar (read-only) |

Каталоги — только эти имена: под `services/vpn/` допустимы `route-init`, `manifests`
и каталоги названных профилей; в `manifests/` — только `<id>.yaml` профилей, переданных
в `--vpn-profile`; под `services/vpn/<id>/` — только `driver/`. Всё прочее — «unknown
state», отказ до любого изменения. Отсутствие `manifests/<id>.yaml` — `NOT READY`
(повторить `host-prep` после переноса), отсутствие двух файлов route-init — норма до
первого `enable`. Bundle лежит вне удаляемого project dir, переживает removal/redeploy
и **не экспортируется** через SMB/WebDAV (`services/` вне export). Named volumes не
используются.

### 4.3 Слепой перенос `standalone` — `bundle.py`

`bundle.py push` на рабочей станции читает файл как байты, считает хеш и передаёт байты
в stdin команды `ssh -T <alias> sudo -n python3 -I <клон>/deploy/vpn/bundle.py receive …`
кадром `sha256\n<длина>\n<байты>`. Сторона узла проверяет дерево раскладки (ничего не
создаёт), пишет временный файл `0600`, сверяет хеш того, что дошло до диска, и
переименовывает на место. Значение никогда не становится текстом: печатаются только
вердикт и код выхода — не хеш и не содержимое.

```bash
# <P> — клон на узле; <HP> — $DEVBOX_HOST_PATH; <src> — файл в хранилище оператора
python3 deploy/vpn/bundle.py push --node <ssh-alias> --repo-on-node <P> --host-path <HP> \
    --profile corp1 --slot manifest     --source <src>/corp1.yaml
python3 deploy/vpn/bundle.py push --node <ssh-alias> --repo-on-node <P> --host-path <HP> \
    --profile corp1 --slot driver-config --name corp1.ovpn --source <src>/corp1.ovpn
python3 deploy/vpn/bundle.py push --node <ssh-alias> --repo-on-node <P> --host-path <HP> \
    --profile corp1 --slot auth         --source <src>/auth
```

| Вердикт (одна строка) | Код | Значение |
|---|---|---|
| `MATCH` | 0 | записан новый файл |
| `UNCHANGED` | 0 | на месте уже эти байты |
| `ROTATED` | 0 | заменён другой файл — только с `--rotate` (§8) |
| `MISMATCH` | 2 | хеш кадра не сошёлся с байтами — транспорт, повторить |
| `FORMAT` | 3 | байты не той формы для слота (пусто, NUL, auth — не ровно две непустые строки) |
| `REFUSE exists` | 4 | на месте другой файл, а `--rotate` не задан |
| `ERROR <why>` | 1 | раскладка, кадр, назначение, транспорт |

`--name` обязателен только для `driver-config` (голое имя файла, которое манифест
называет в `driver.config`); слот `manifest` всегда пишет `manifests/<id>.yaml`. До
`up` в `manifests/` должен лежать **весь** набор — роутер и каждый sidecar читают
каталог целиком. Ярус: `[macOS]` — логика обеих сторон исполнена на тестовом дереве;
реальный перенос на стенде дал `MATCH`; положительная проверка владельца `root:root`
выполняется под root на Linux.

### 4.4 Файлы проекта панели — `panel-push.py`

В Path A `host-prep --with-vpn` не запускается. Манифесты, конфиг драйвера и
credentials загружаются в объявленные ключи проекта; состояние `route-init` остаётся
в `$DEVBOX_HOST_PATH/services/vpn/route-init`, но его каталог создаёт движок при
старте сервиса (`create_host_path: true`), после чего хранитель приводит его к `0700`.

```bash
python3 deploy/vpn/panel-push.py push \
  --panel-url https://<panel>.example --cacert <root.crt> --token-file <path> \
  --node <node-id> --project <name> [--resolve <host:port:addr>] \
  --manifest corp1=<src>/corp1.yaml --manifest corp2=<src>/corp2.yaml \
  [--driver-config corp1=<src>/driver.conf] [--auth corp1=<src>/auth]
```

Один вызов делает один `:configure`-запрос со всеми названными файлами. Токен читается
из файла, TLS проверяется по заданному корню, прокси и редиректы не используются.
Печатаются только `PUSHED <key>`, `version <n>` либо `FATAL <code>`; весь вывод и тело
ответа до печати сканируются на байты значений и токена. Коды: `0` успех, `1` ошибка,
`2` usage, `3` FORMAT, `4` отказ API, `5` leak. Текст UTF-8 обязателен; auth — ровно
две непустые строки. Двоичные материалы этим каналом не доставляются.

| Ключ | Потребители | Видимость и применение |
|---|---|---|
| `vpn-manifest-<id>` | `router` и все sidecar'ы | visible; панель может доставить его симлинком — роутер и супервизор прослеживают симлинк и требуют обычный файл-цель |
| `vpn-driver-<id>-config` | только `vpn-<id>` | invisible; обязателен, если манифест называет `driver.config` |
| `vpn-cred-<id>-auth` | только `vpn-<id>` | invisible; только свой профиль |

Режимы файлов (измерено, `stand/70-panel-files-modes.txt`): на дереве проекта узла
действует объявленный режим (`root:root 0600`, каталог `files` — `root:root 0700`;
`bootstrap.json` базового шаблона — `0644`). Внутри потребителя каталог его службы
монтируется целиком и только на чтение, и каждый файл виден как `root:root 0777` —
не как объявленный режим. Отсюда инвариант: пока панель доставляет файлы так, в
sidecar не может быть процесса не от root (кандидат B-007). Изоляция credentials —
манифест виден роутеру и всем sidecar'ам, driver config и auth — только своему
sidecar'у, в роутере и `devbox` их нет — доказана пробой ★`S-M20-P1` (PASS 18/18).

Sidecar материализует `/run/g9s-vpn/work/driver/` из файлов панели **при каждом
запуске драйвера**. Отсутствующее обязательное значение панель называет до применения
(`422 required_missing`); пустое или негодное — `init-failed` с
`driver-config-missing`, `credentials-missing` либо `manifest-set`. Дополнительные
внешние `ca`/`cert`/`key` отдельными файлами панели не доставляются: в Path A профиль
приводится к inline-материалам (§15).

## 5. Включение VPN в двух поставках

Общее: переход пересоздаёт `devbox`, поэтому SSH и in-flight работа прерываются,
home/workspaces сохраняются. Свежее дерево сначала приводится в рабочее состояние
базовым вариантом без VPN (identity marker и derived-каталоги), затем выполняется
переход. Активный набор и материализованные compose-файлы должны быть согласованы:
`profiles.py --check` — 9×`OK`, `render.py --check` — 4×`OK`.

### 5.1 Панель (Path A)

Оператор работает в панели, shell на узле для поставки не нужен.

1. **Шаблон.** Создать или обновить проект шаблоном
   `deploy/compose.vpn.panel.yml`, назначить его узлу. Для первого запуска на новом
   дереве сначала применяют базовый `deploy/compose.panel.yml`; VPN — следующим
   поколением шаблона.
2. **Переменные строки.** Задать базовые ключи runbook Path A, а также
   `VPN_TRANSIT_SUBNET`, `VPN_ROUTER_TRANSIT_IP`, `VPN_DEVBOX_TRANSIT_IP`, `VPN_ROUTER_IMAGE`,
   `VPN_ROUTE_INIT_IMAGE` и `VPN_<ID>_IMAGE` каждого профиля. Значения образов —
   ссылки с digest. `DEVBOX_RUNTIME_ROUTER_IP` отдельно не вводится: шаблон сам
   отображает его из `VPN_ROUTER_TRANSIT_IP`.
3. **Файлы.** Загрузить манифесты всего набора и нужные driver config/auth через
   `panel-push.py` (§4.4) либо форму. Первичная загрузка может выполняться агентом
   вслепую; значения в его контекст не попадают.
4. **«Развернуть».** Дождаться состояния **«применено + деградировано ожиданием
   кода»**: набор применён, OTP-sidecar `awaiting-otp` и unhealthy. В переходный
   период нездоров может быть и `route-init`. Свежий контейнер может некоторое время
   иметь health `starting`, даже если строка уже показала `converged`, — дождаться
   устоявшегося readback.
5. **Ввести код.** Из SSH-сессии `devbox` выполнить `g9s-vpn connect <profile>`
   для каждого OTP-профиля (§9). После `CONNECTED` и здоровых контейнеров строка
   должна стать `converged`; затем выполнить клиентские проверки §6.
6. **Если применение отказало.** `422 required_missing` — заполнить названные
   обязательные ключи. При смене шаблона ключи, не объявленные новым шаблоном,
   удаляются в строке: иначе панель отвечает `422 config_invalid`. Повторяющийся
   отказ хранителя с потерей SSH — §10.

Путь `S-M14-P1` исполнен на первом узле стенда: поставка панелью, SSH с VPN и ввод
кода из настоящего терминала доказаны. Это ещё не real-env рабочей установки.

### 5.2 Локальная установка (`standalone` → `with-vpn`)

Команды выполняются из **host shell узла**, не из терминала внутри `devbox`.
Ниже `<C>` — клон на узле, `<HP>` — `$DEVBOX_HOST_PATH`, `<PRJ>` — имя проекта.

1. **Снимок портов:** `sudo bash scripts/vpn-port-baseline.sh snapshot --out /root/vpn-ports.before`.
2. **Образы:** при локальной сборке —
   `DOCKER="sudo -n docker" bash scripts/vpn-build-images.sh --platform linux/amd64 --tag <tag>`.
3. **`.env`:** добавить ключи §3 и ссылки образов.
4. **Bundle:** перенести манифесты всех профилей, затем нужные `driver-config` и
   `auth` по §4.3; ожидаются `MATCH`/`UNCHANGED`.
5. **Host-prep без опций юнита:**

   ```bash
   sudo bash scripts/host-prep.sh --path <HP> --uid <UID> --gid <GID> \
     --with-vpn --vpn-profile corp1 --vpn-profile corp2
   ```

   Ожидается `with-vpn: bundle tree ready …`. `P3 NOT READY` называет недостающие
   входы; прежние опции `--compose-dir`, `--env-file`, `--compose-file`, `--project`,
   `--health-timeout`, `--vpn-revoke-paired` теперь дают usage с кодом 2.
6. **Валидация набора:**

   ```bash
   sudo python3 deploy/vpn/validate.py --profiles-dir <HP>/services/vpn/manifests \
     --bundle-root <HP>/services/vpn --transit-subnet <VPN_TRANSIT_SUBNET> \
     --direct-prefix <подсеть project default> --direct-prefix <LAN узла> --print-descriptors
   ```

   `REJECTED` — ничего не активировать. Дескрипторы должны совпасть с compose.
7. **Дрейф и config:** оба `--check`, затем
   `docker compose --env-file .env -f deploy/compose.vpn.yml config`.
8. **Применение:** `docker compose --env-file .env -f deploy/compose.vpn.yml up -d`.
   Compose поднимает роутер, пару `devbox`/`route-init` и sidecar'ы. Хранитель сам
   ждёт роутер и выполняет `enable`; обязательного запуска `paired-recreate.sh`
   при штатном `up` нет. Профиль без OTP подключается сам, OTP-профиль ждёт §9.
9. **Проверка:** §6 и `vpn-port-baseline.sh compare --baseline /root/vpn-ports.before`
   → `SAME`. Для явного одиночного force-recreate `devbox` — §10.

Локальная поставка по этому порядку исполнена на втором узле стенда с первого
старта; набор остальных сценариев продолжается.

## 6. Проверка после включения

Команды Docker ниже — для `standalone` и host-shell улик стенда. В Path A оператор
использует строку проекта и `g9s-vpn` из SSH-сессии `devbox`; журналов контейнеров
в панели нет.

| Что | Команда | Ожидание |
|---|---|---|
| Барьер пройден | `docker compose … logs devbox \| grep 'route barrier'` | `route barrier: passed (default via <router> dev <transit>; fwmark rule 100 present; marked return via <gateway> …; reverse-path filter <0|2> on <dev>; nft table attested by route-init sha256 …; dns …)`. Имя устройства исходного шлюза из записи, не предполагается |
| Readback маршрутов | `docker compose … run --rm --no-deps route-init readback` | JSON с `ok: true` и шестью проверками: `default`, `ipv6`, `fwmark`, `marked_route`, `nft`, `dns` |
| Состояние route-init | `docker compose … ps route-init`; `docker compose … run --rm --no-deps route-init status` | постоянный сервис `healthy`; readiness `enabled` для текущего netns, живой readback успешен, `failed[]` пуст |
| Управление и профили | из SSH `devbox`: `g9s-vpn status`; при необходимости `g9s-vpn status <profile>` | строки `<id> <state> <reason|-> <canary ok|fail|->`; без OTP профиль `up`, OTP до команды — `awaiting-otp` |
| Роутер | `docker compose … ps router`; `docker exec <router> ip rule`; `docker exec <router> nft list ruleset` | `healthy`, включая пробу `control`; правило `pref 8990`, правила sing-tun `9000–9010`; `inet g9s_router` с default-deny и входом на `9900` только с transit. Процесс `router_ctl` — uid/gid 65534, CapEff 0 |
| Счётчики роутера | API на loopback роутера `127.0.0.1:9090`, секрет — `/run/g9s-mihomo/api-secret` (`0600`, новый при каждом старте): эндпоинты `/rules`, `/proxies`, `/connections` | `/connections` перечисляет текущие соединения с цепочкой «правило → outbound»: matched-соединение несёт имя профиля, unmatched — `DIRECT`. Формат ответа закреплённого коммита сверяется на стенде — `[стенд]` |
| Sidecar | `docker compose … ps vpn-corp1 vpn-corp2`; `docker exec <vpn-id> cat /run/g9s-vpn/state.json` | без OTP — `healthy`, `"state": "up"`; с OTP до ввода — `unhealthy`, `"state": "awaiting-otp"` (это норма, не отказ) |
| Маршруты `devbox` | `docker exec <devbox> ip rule`; `docker exec <devbox> ip route show table 5348` | правило `100: from all fwmark 0x5348 lookup 5348`; немаркированный маршрут — через роутер |
| Политика с позиции клиента | из SSH-сессии `dev`: запрос к имени/адресу внутри canonical-набора профиля и к имени вне его | matched — идёт через туннель (соединение в `/connections` с именем профиля), unmatched — DIRECT; IP-литерал внутри `routes.cidrs` уходит в туннель, внутри `exceptions.cidrs` — DIRECT |
| Порты узла | `vpn-port-baseline.sh compare` | `SAME` — новых host-published портов нет |

DNS-пробы выполняйте на узле и в контейнерах: если на рабочей станции, с которой
проверяют, работает TUN-прокси с fake-IP, ответы «DNS недоступен» с неё ненадёжны.
Отсутствие запросов к резолверу узла (эффективный upstream = роутер, а не литерал
`resolv.conf`) доказывается только счётчиками DNS-модуля роутера и ловлей на узле —
на стенде (M17).

## 7. Добавление профиля

В обоих вариантах генератор меняет манифестный набор, сети, `router` и новый
sidecar; определения `devbox` и существующих sidecar'ов байт-в-байт сохраняются.
Роутер получает новый дескриптор набора и пересоздаётся, текущие DIRECT/VPN-сессии
разрываются. Реальные ID/netns в Path A проверяет `S-M14-G1`: до его итогового PASS
недеревянное обещание «панель никого не пересоздала» не делается.

### 7.1 `standalone`

1. Добавить манифест вне VCS; выполнить `host-prep --with-vpn` с полным списком
   `--vpn-profile`, перенести входы нового профиля через `bundle.py`.
2. В `.env` добавить `VPN_<ID>_IMAGE`; выполнить `profiles.py --write`,
   `render.py with-vpn --write`, `render.py with-vpn-panel --write`, затем оба `--check`.
3. `docker compose … up -d router`, затем `docker compose … up -d`. Новый sidecar
   валидирует весь набор; OTP-профиль ждёт команды §9.
4. `vpn-port-baseline.sh compare` → `SAME`; проверить прежние профили и readback.

### 7.2 Path A

1. Обновить шаблон проекта новым поколением `compose.vpn.panel.yml`.
2. Задать `VPN_<ID>_IMAGE` и новые файловые ключи через форму/`panel-push.py`;
   существующие манифестные ключи уже имеют потребителями все sidecar'ы нового набора.
3. «Развернуть» → «применено + деградировано ожиданием кода» → ввести код для нового
   OTP-профиля → `converged`. Проверить существующие профили.
4. При `422 config_invalid` удалить из строки ключи, которых новый шаблон не объявляет;
   не добавлять лишние ключи «про запас».

Измерение модели панели (P-3/P-8) показало, что новый файл появляется в живых
контейнерах, уже имеющих доставку файлов, без их пересоздания. На реальной паре
`devbox`/sidecar'ов это доказывает отдельно сценарий стенда `S-M14-G1`.

## 7a. Откат по этапам (staged rollback — вручную)

Код удерживает **видимость сбоя** на каждом этапе apply (`paired-recreate.sh`,
`init-failed`, readiness `failed`, отказы роутера), но прежний набор автоматически
не восстанавливает и не уходит в DIRECT. Решение — ручной откат оператором
(Amendment A-8 (1)). Сценарий `S-M14-05` доказывает процедуру на стенде; до его
итогового PASS полная матрица остаётся недоказанной.

**Инвариант отката:** возвращаются согласованные **манифест ↔ шаблон ↔ дескрипторы**.
Нельзя сначала убрать манифест, а роутер оставить с дескриптором расширенного набора:
при перезапуске он откажет `descriptor-drift`. В Path A изменение значения файла в
живом контейнере само по себе ничего не перезапускает и не меняет поколение compose.

| Поставка | Порядок возврата прежнего набора | Readback |
|---|---|---|
| Path A | восстановить прежнее поколение `compose.vpn.panel.yml`; удалить ключи, не объявленные прежним шаблоном; загрузить прежние значения манифестов/driver config/auth; «Развернуть». Затем ввести код OTP-профилей | «применено + деградировано ожиданием кода» → `CONNECTED` → `converged`; `g9s-vpn status`; клиентские пробы |
| `standalone` | восстановить/перегенерировать прежние модель и compose, прежний `VPN_<ID>_IMAGE`; применить прежний роутер; вернуть прежние файлы bundle и пересоздать только затронутый sidecar; **последним** убрать манифест/каталог добавленного профиля и повторить host-prep с прежним полным набором | `profiles.py --check` 9×OK, `render.py --check` 4×OK; router healthy; `G9S_SET_DESCRIPTOR` прежний; route-init status/readback ok |

При неудачном первом включении `standalone` — §11. При неудачной ротации —
прежнее значение и та же процедура §8. При устойчивом отказе хранителя и потере
SSH в Path A сначала аварийный возврат по §10, затем исправление и повторное включение.

## 8. Ротация credentials

Другие профили и `devbox` не пересоздаются; hot reload не обещается. Значения не
появляются в argv, env, выводе загрузчиков или контексте агента.

**`standalone`:** новый файл + слепой перенос + recreate только своего sidecar'а:

```bash
python3 deploy/vpn/bundle.py push … --profile corp1 --slot auth --source <новый auth> --rotate
# ожидается ROTATED; REFUSE exists — забыт --rotate; FORMAT — файл не той формы
docker compose --env-file .env -f deploy/compose.vpn.yml up -d --force-recreate vpn-corp1
```

**Path A:** загрузить новое значение того же файлового ключа формой или
`panel-push.py`; панель пишет его в живой контейнер, но не перезапускает процесс.
Новое значение файла читается при старте роутера и sidecar'ов — само по себе оно
ничего не перезапускает.
Выполнить «Перезапустить сервис» своего sidecar'а. После Restart сверить строку
проекта: ожидаемо «применено + деградировано ожиданием кода» (§14). Строка
`failed / agent_deferred` (`apply_state.status=deferred`,
`apply_state.reason=start_watch_failed`) означает негодное загруженное значение и
crash loop роутера и sidecar'ов — вернуть валидное значение, «Перезапустить сервис»
роутера и sidecar'ов, дождаться «применено + деградировано ожиданием кода», ввести
код и потребовать `converged` (улика стенда — `S-M14-05.out.log`, шаги
«set (panel): …»; `S-M14-P2.out.log`). Если OTP-профиль уже ждёт команды,
рестарт не обязателен: материализация каталога драйвера произойдёт при следующем
`g9s-vpn connect`. Если профиль был `up`, после restart он вернётся в `awaiting-otp`,
и оператор вводит код заново. Невидимое значение нельзя сверить чтением через панель:
readback — успешный init и, для реальной сети, подключение. `S-M20-R2` доказывает
эту механику на стенде; реальная удалённая auth остаётся real-env.

Прежнее значение удаляется из хранилища по правилам хранилища. Откат — вернуть
прежнее значение тем же путём и повторить применение.

## 9. Управление и подключение профиля с OTP — `g9s-vpn`

Клиент находится в образе `devbox` и обращается к единой точке управления роутера
на `9900`; роутер передаёт команду супервизору профиля. Профиль с OTP после старта,
перезапуска и возврата движка остаётся `awaiting-otp`: драйвер и обращения к серверу
начинаются только после команды оператора. Автономного re-auth нет.

```bash
# в SSH-сессии devbox (обе поставки)
g9s-vpn status [profile]
g9s-vpn connect <profile>
g9s-vpn stop <profile>
g9s-vpn logs <profile>|router [--lines N]

# локальная установка/стенд: та же команда из host shell с настоящим TTY
docker exec -it <контейнер devbox> g9s-vpn connect <profile>
```

`connect` требует терминал на stdin. Код вводится **видимо** подсказкой
`OTP for <profile>: `; пустой ввод — `NOT_READY otp-required`, попытка не создаётся.
Код не принимается аргументом, переменной или потоком, не пишется клиентом в файл и
в history попадает только имя команды. Если попытка уже идёт, второй код не
запрашивается: клиент продолжает опрос после `409 attempt-in-progress` или
`503 command-pending`. В состоянии `up` ответ — сразу `CONNECTED`.

Вердикт — последняя строка stdout вида `<VERDICT>[ <reason>]` (после видимого ввода
она может оказаться в той же строке, что prompt); подсказки идут в stderr.

| Вердикт | Код | Значение и действие |
|---|---|---|
| `CONNECTED` | 0 | профиль дошёл до `up`; front слушает, canary через туннель прошла |
| `ERROR` | 1 | роутер недоступен, неизвестный/не-OTP профиль, `init-failed`, нет терминала, `rate-limited`, ошибка конфигурации/протокола |
| `NOT_READY` | 2 | пустой код, `driver-exited`, `connect-timeout`, `unexpected-prompt` (неузнанный вопрос драйвера — §14), `prompt-timeout`, `canary-failed`, `routes-unexpected`, `stopped`; причина уточняется `status`/`logs` |
| `OTP_IN_LOGS` | 3 | код обнаружен в выводе клиента, роутера или sidecar'а; инцидент перекрывает `CONNECTED`, код считается скомпрометированным |
| `NOT_RUNNING` | 4 | sidecar профиля не запущен или устойчиво не отвечает роутеру |
| строка `VPN is not enabled` | 5 | установка без VPN, `/etc/g9s-devbox/vpn.conf` отсутствует; это вне словаря вердиктов подключения |

Коды выхода `g9s-vpn status` другие: `0` означает «роутер ответил» (строки профилей
прочитаны), а **не** «туннель поднят»; `4` — sidecar недостижим (`unreachable`);
`1` — ошибка вызова. «Ни один профиль не поднят» отдельным кодом не выделен —
кандидат B-010, решение оператора.

Код проходит по внутреннему HTTP открытым текстом (принятый предел), хранится в
памяти клиента/роутера/супервизора и затирается. Каждый компонент редактирует свой
вывод; `g9s-vpn logs` возвращает уже отредактированные строки. Независимый скан всех
трёх контейнеров доступен из host shell стенда/локальной установки; оператору панели
доступен вердикт. Лимит — не более трёх принятых `connect` за 60 с и не чаще одного
в 5 с. Программа драйвера ищется в PATH его окружения; отсутствующая программа —
явный `driver-start`, а не код 127 после fork.

Прежний host helper `vpn-otp` **удалён** (Amendment A-11): PTY принадлежит
супервизору, `stdin_open`/`tty` у sidecar нет, поэтому старый Docker-relay не достигает
драйвера ни в одной поставке. `docker attach` не является путём ввода кода.
Вопрос второго фактора настоящего шлюза измерен в real-env (2026-12-17:
`Standard login`, затем `Enter OTP code: `) и узнаётся адаптером (§15, предел 18);
стенд использует dummy-профиль с текстом `Your input: `.

## 10. Перезапуск, recreate и аварийный возврат

`route-init` — постоянный сервис с `restart: unless-stopped`. При перезапуске
`devbox` его сосед остаётся в старом netns, видит только `lo`, выходит с кодом 3,
перезапускается политикой и присоединяется к текущему пространству. Затем он сам
ждёт роутер, повторяет `enable` и readback; барьер ждёт свежую запись нового netns.
Ожидаемый возврат — секунды, без команды оператора; точные способы и время доказывает
`S-M15-B2`, окно наблюдения панели — `S-M15-B3`. На `S-M15-P1` ложное сиротство при
падении владельца уже дало выход и возврат хранителя.

| Ориентир после перезапуска `devbox` | Ожидаемое действие |
|---|---|
| до ~2 с | хранитель замечает `lo only` и выходит 3 |
| доли секунды + запуск | restart policy возвращает его в текущий netns; WAIT_ROUTER |
| следующие секунды | ENABLE/fresh → новый readiness → собственный readback барьера → `sshd` |

Это ожидаемый таймлайн, а не универсальный SLA: при неготовом роутере WAIT_ROUTER
длится дольше, общий предел ожидания барьера — 180 с.

**Пределы самовозврата (измерены на стенде).** `docker kill` для политики рестарта
— ручная остановка (`exit 137`, контейнер не возвращается), а не имитация падения:
проба crash должна убивать процесс владельца, а не контейнер через Docker API
(`stand/63-restart-policy-in-B2.log`). Если владелец не запущен, хранитель получает
`cannot join network namespace of a non running container`; после 4–5 попыток движок
прекращает его перезапускать — самовозврат не гарантирован, нужен явный запуск пары и
readback (`stand/64-recover-after-kill.log`). Соло-остановка и соло-пересоздание
владельца пару сами не возвращают: после соло-пересоздания определение контейнера
хранителя ссылается на прежнего владельца — нужен запуск или пересоздание хранителя
(парная процедура `deploy/vpn/paired-recreate.sh` в `standalone`; в Path A —
«Пересоздать»/«Развернуть»; записанный шаг — `stand-acer/S-M15-B2.out.log`, шаг 25).
Отсюда правило пары: никогда соло.

**Возврат после `original-lost` — только парный.** «Пересоздать» на панели
пересоздаёт владельца и хранителя вместе. Аварийный возврат через панель измерен:
базовый шаблон → «Развернуть» — SSH вернулся через 30 с; после удаления записей
`services/vpn/route-init/` возврат VPN-варианта дал строку «применено + деградировано
ожиданием кода» через 165 с (`stand/74-emergency-return.log`). **Один перезапуск
владельца — не путь возврата**: в цикле отказов хранитель перезапускается политикой
каждые 1–2 с, попытка, пришедшаяся на момент остановки владельца, падает на движке
(`cannot join network namespace of a non running container`), после чего движок
хранителя больше не перезапускает, а владелец умирает на барьере каждые 180 с
(`stand-acer/30-b7-owner-restart-keeper-dead.txt`; из четырёх прогонов один перезапуск
вернул пару в трёх, четвёртый вернула `compose up -d`).

**Path A:** «Перезапустить сервис» `devbox` или «Пересоздать» проект — штатные
операции панели. Парный host-скрипт не нужен и недоступен как операторский путь.
Панель отвечает на обе операции сразу, применяет с задержкой: перезапуск `devbox`
начинается в пределах секунд после ответа кнопки, «Пересоздать» возвращает `devbox`
здоровым за ~50 с (измерено 53 с, опрос каждые 5 с — панельный прогон
`stand/S-M15-B2.out.log`). После применения ждут «применено + деградировано ожиданием
кода», вводят код заново и требуют `converged`.

**`standalone`:** обычные `docker restart`, `compose restart` и `up -d` не требуют
ручного вмешательства. Для явного одиночного `--force-recreate devbox` остаётся
проверяющая процедура без юнита:

```bash
sudo bash deploy/vpn/paired-recreate.sh --compose-dir <C> --env-file <C>/.env \
  --project <PRJ> [--compose-file deploy/compose.vpn.yml]
```

Она валидирует весь набор, выполняет `up -d --force-recreate devbox route-init`,
ждёт health и запускает `run --rm --no-deps route-init readback`. Коды прежние:
`0/2/3/10/20/21/30`; `--unit-config` удалён (usage, код 2). Скрипт ничего не
откатывает. Постоянный хранитель способен вернуться и без него, но скрипт даёт
явную валидацию и readback.

### 10.1 Аварийный возврат через панель

Если после включения VPN или перезагрузки SSH не появляется, а самовозврат
хранителя не помогает:

1. Перевести проект на базовый шаблон без VPN (`deploy/compose.panel.yml`).
2. Удалить из строки VPN-ключи, не объявленные базовым шаблоном; иначе возможен
   `422 config_invalid`.
3. Нажать «Развернуть». `devbox` пересоздаётся без барьера и с прежним Docker DNS;
   роутер, `route-init` и sidecar'ы уходят, SSH возвращается.
4. Исправить причину по сохранённым уликам/строке проекта. При `original-lost` —
   удалить записи `services/vpn/route-init/` (хранителя к этому моменту уже нет).
   Затем вернуть VPN-шаблон,
   значения и файлы, «Развернуть», ввести код.

Измеренный прогон этого пути при `original-lost`: SSH вернулся через 30 с после
«Развернуть» базового шаблона; строка «применено + деградировано ожиданием кода»
после возврата VPN-варианта — через 165 с (`stand/74-emergency-return.log`).
Пока владелец умирает на барьере в цикле отказов, строка панели —
`failed / agent_deferred` (`apply_state.status=deferred`,
`apply_state.reason=start_watch_failed`, «service devbox was restarted by docker
3 time(s) within 2.0 s after start (crash loop)»), контейнер `devbox` —
`restarting`, хранитель — `exited` — **не `degraded`** (улика
`S-M14-06/row-keeper-failure.txt`). Один перезапуск владельца цикл
`original-lost` не прерывает (§10). «Перезапустить»,
«Сбросить» и повторный Deploy того же отказного VPN-шаблона цикл
не прерывают. Полный сценарий аварийного возврата `S-M14-06` — **PASS 21/21**
(пачка M10).
В `standalone` аварийный переход — §11 (`route-init disable` и немедленный возврат
к прежнему compose).

## 11. Отключение и возврат к варианту без VPN

**`standalone`.** `route-init disable` без немедленного перехода оставляет resolver
на роутере (предел L3), поэтому шаги 1–2 выполняются подряд. Переход пересоздаёт
`devbox` и прерывает сессии.

1. `docker compose --env-file .env -f deploy/compose.vpn.yml run --rm --no-deps route-init disable`
   — только при совпадающих netns identity и original-default; восстанавливает
   записанный default, снимает SSH return path, readiness → `disabled`. Чужой,
   stale или unknown state — отказ без маршрутной догадки.
2. Немедленно `docker compose --env-file .env -f deploy/compose.yml up -d --force-recreate devbox`.
3. Остановить и убрать VPN-сервисы **поимённо**, не `down` всего проекта:
   `stop router vpn-corp1 vpn-corp2`, затем `rm -f router route-init vpn-corp1 vpn-corp2`.
4. `vpn-port-baseline.sh compare` → `SAME`; проверить SSH и файловые сервисы.

Bundle `services/vpn/` не удаляется и переживает переход. Его вывод — отдельное
ручное удаление root-only дерева по решению оператора. Если на старом стенде остался
юнит прежней редакции, до обновления его снимают один раз:
`systemctl disable g9s-devbox-paired-<project>.service`, удаляют файл юнита из
`/etc/systemd/system/`, затем `systemctl daemon-reload`. Новая установка юнит не создаёт.

**Path A.** Перевести проект на `deploy/compose.panel.yml`, удалить не объявленные
им VPN-ключи и нажать «Развернуть». VPN-сервисы уходят, `devbox` возвращается к базовым
DNS/default route. Это также аварийный путь §10.1. Host-дерево и состояние
`route-init` сохраняются; значения VPN-файлов после перехода не считаются действующим
источником и при повторном включении загружаются согласованно с шаблоном.

## 12. После перезапуска демона или перезагрузки узла

Host-юнита и команды восстановления нет. `restart: unless-stopped` поднимает сервисы;
`devbox` получает новый netns. Постоянный `route-init` выполняет `START` →
`WAIT_ROUTER` → `ENABLE` → `KEEP`: недоступный после возврата движка роутер — ожидание
без записи `failed`, а не повод уронить `devbox`. Барьер ограничивает ожидание 180 с,
принимает только свежий `enabled` нового netns и затем выпускает `sshd`. Профиль с OTP
снова ждёт команды оператора, автономного подключения нет.

Оба члена transit-сети имеют статические адреса (`VPN_ROUTER_TRANSIT_IP`,
`VPN_DEVBOX_TRANSIT_IP`): это исключает измеренную гонку, где `devbox`, возвращённый
демоном первым, занимал адрес роутера и не давал роутеру подняться. Резервирование
через `aux_addresses` не используется — оно мешало самому роутеру.

На модели (B-9) движок запускал владельца, затем соседа в ту же секунду, в новом общем
netns; это не было реальной тройкой с роутером и барьером. Перезапуск демона доказан
на настоящем узле: полный сценарий `S-M15-B1` доказывает ноль
перезапусков `devbox` до `sshd` **журналом с момента старта демона** — `route barrier:
passed` и `starting sshd` ровно один раз, keeper ждал роутер и вернулся, OTP-профиль
не запускал драйвер; панельный прогон — PASS 12/12 (строка проекта: деградация →
«применено + деградировано ожиданием кода» → после кода `converged`);
на песочнице — 9 шагов `ok` и NOT PROVEN строки панели. Настоящая перезагрузка узла доказана для **локальной поставки**
(`stand-acer/25-reboot.log`, критерии `S-M15-B1`): ssh вернулся через 55 с после
команды перезагрузки, `devbox` здоров через 65 с; хранитель — тот же контейнер;
журнал с момента загрузки: `waiting for the router` → `enabled` → барьер `passed` →
`starting sshd` один раз; OTP-профиль ждёт без попытки; ручных шагов нет. Для поставки
панелью настоящая перезагрузка узла — **не доказана** (узел боевой; решение
оператора); доказанное там —
перезапуск демона, включая имитацию перезагрузки `S-M20-C1` (PASS 8/8 через панель).
Локальная перезагрузка исполнена дважды, на финальных образах — 17 PASS, 0 FAIL
(`stand-acer/25-reboot.log` и повтор `25b-reboot.log`: ssh через 55 с, `devbox`
здоров через 66 с).

**`RestartCount` ничего не говорит после перезапуска демона или перезагрузки узла**
(`stand-acer/26-restart-count.log`: 1 после падения, поднятого политикой → 0 после
`systemctl restart docker`; 1 → 0 через перезагрузку узла): счётчик живёт только в
пределах жизни демона. После такого события доказательство «ноль перезапусков `devbox`
до `sshd`» — журнал `devbox` с момента старта демона (строки `route barrier: passed`
→ `starting sshd` ровно один раз). В пределах жизни одного демона счётчик
доказателен (crash-случаи `S-M15-B2`, `S-M14-05`, `S-M20-C5`).

После события проверить §6. В Path A строка может временно быть `degraded`; для
OTP-набора устойчивый `converged` требуется после повторного ввода кода. Устойчивый
отказ с потерей SSH — §10.1.

### 12.1 «Снять с узла» и повторное развёртывание Path A

«Снять с узла» удаляет контейнеры, сети и **строку проекта с переменными и файлами**.
SSH identity и host-дерево сохраняются; из VPN-данных там остаётся только состояние
`services/vpn/route-init`. Поэтому простого повторного «Развернуть» недостаточно:

1. попытка без восстановленной строки/значений видимо отказывает `422 required_missing`;
2. назначить проект узлу снова;
3. ввести значения переменных, при смене шаблона удалить ключи, не объявленные новым
   шаблоном (`422 config_invalid` иначе);
4. загрузить манифесты, driver config и credentials заново — это акт оператора;
5. «Развернуть» → «применено + деградировано ожиданием кода» → ввести код → `converged`.

Хранитель перезаписывает записи прежнего netns на том же каталоге. Основной путь
исполнен в `S-M15-P1`; полная матрица identity/host-tree и повторной загрузки —
`S-M20-R1`. В `standalone` bundle и route-init state с тем же host-path сохраняются;
production removal/redeploy остаётся P6 и требует отдельной санкции.

## 13. Испытательный стенд двух поставок

Стенд — отдельные проекты, host-деревья и dummy-профили; рабочая установка не
трогается. Файлы и точные команды — [tests/stand/p3v/README.md](../../tests/stand/p3v/README.md),
сценарии — `tests/stand/p3v/scenarios/<имя>.sh`. Набор {corp1, corp2}, corp2 —
`otp: true`; дополнительные поколения — corp3 для роста и corpcred для доставки
credentials. Dummy-образ в релиз не публикуется.

**Два настоящих узла в текущем прогоне:**

- **первый узел (проект панели):** базовый Deploy → `S-M20-C6` → `S-M15-P1` первым
  на нетронутом дереве → `S-M14-P1` и остальные пробы поставки/управления. Затем
  поколение corpcred: `S-M20-P1`, `S-M20-P2`, `S-M20-R2`; далее `S-M20-R1`;
  аварийный возврат `S-M14-06` — последним. Рост `S-M14-G1` использует поколение
  corp3. Каждый Deploy ждёт «применено + деградировано ожиданием кода», затем код
  вводится через настоящий SSH-терминал, только после этого требуется `converged`.
- **второй узел (локальная поставка):** host-prep → базовый первый запуск `devbox`
  (identity marker) → `bundle.py push` манифестов (`MATCH`) → host-prep с профилями
  (`READY`) → генерация во временной копии `deploy/` → `compose config` с нулём
  опубликованных портов → `up -d`. Здесь исполняются readback, независимые сканы,
  перезапуски демона/владельца, `S-M15-B7` (записи состояния удалены под работающим
  хранителем — парный возврат) и нагрузочные пробы, требующие host shell.

Если обе поставки размещаются на одном узле, они идут последовательно: их подсети
профилей совпадают. Порты Path A-стенда не должны пересекаться с рабочей установкой;
локальная поставка публикаций не имеет, поэтому код вводится через
`docker exec -it <devbox> g9s-vpn connect <profile>`.

Каждый сценарий печатает предусловия, шаги `STEP ok|FAIL|NOT PROVEN`, пишет улики в
отдельный каталог и заканчивается одной строкой `RESULT PASS|FAIL|NOT PROVEN <имя>`.
Только последний итоговый PASS с журналом считается доказательством. Настоящая
перезагрузка узла доказана для локальной поставки журналом `stand-acer/25-reboot.log`
по критериям `S-M15-B1`; перезагрузка поставки панелью (`S-M15-B5`) — отдельная
санкция и остаётся не исполненной. Реальный драйвер,
его промпты и реальные сети остаются real-env после dummy-стенда.

Реестр сценариев исполнен на обоих узлах (21 итоговых PASS на первом, 9 на втором;
FAIL на первом узле не осталось — ложный FAIL `S-M20-C2` пачки M10 был дефектом
cleanup стенда; NOT PROVEN — шаги другой поставки и соло-шаги вне панели); статус каждого — поимённо в [validation report](../validation/p3v-vpn.md)
§0.3, а не предполагается по наличию файла сценария.

## 14. Неполадки — по именованным отказам

Общее правило: сохранить точную строку отказа и код выхода; не «дочищать» NOT PROVEN
предположениями; каждый отказ ниже виден в журнале, stderr или статусе — молчаливых
пропусков в реализации нет.

**host-prep** (`host-prep: FATAL: …`, rc 1; usage — rc 2)

| Строка | Значение | Действие |
|---|---|---|
| `--with-vpn requires at least one --vpn-profile <id>` | пустой набор | назвать хотя бы один профиль |
| `--vpn-profile '<id>' must match ^[a-z][a-z0-9-]{1,31}$ and must not be the reserved name 'route-init'` | недопустимый id | id из манифеста |
| `unknown state: an entry … under …/services/vpn` (или `… manifest set`) | лишнее имя в bundle: в `manifests/` — файл профиля, не переданного в `--vpn-profile`, или не `<id>.yaml`; под `services/vpn/` — лишний каталог | передать полный набор `--vpn-profile`; лишнее убрать руками (host-prep ничего не удаляет) |
| `P3 NOT READY` + `deliver every missing file with bundle.py push` | нет `manifests/<id>.yaml` профиля или конфигов P3; подсказка про bundle может печататься и когда не хватает только файлов P3 | проверить названный класс файлов, повторить той же командой |
| usage с кодом 2 на `--compose-dir`, `--env-file`, `--compose-file`, `--project`, `--health-timeout`, `--vpn-revoke-paired` | опции снятого host-юнита больше не принимаются | использовать только `--path/--uid/--gid [--with-vpn --vpn-profile …]` |

**bundle.py**: `ERROR …/services/vpn/<id> is missing (receive never creates anything; host-prep --with-vpn prepares the tree)` — дерево не подготовлено (§5 шаг 5); `ERROR receive must run as root` — `sudo -n` не настроен на alias; `FORMAT` / `REFUSE exists` / `MISMATCH` — §4.3.

**validate.py**: `REJECTED n profile(s), m violation(s)` — набор невалиден целиком (коды `V0xx` с пояснением; ничего не активируется); `bundle: NOT CHECKED (…)` — не задан `--bundle-root`, файлы creds не проверялись (не зелень); rc 2 — ошибка запуска (нет `jsonschema` и т. п.).

**profiles.py / render.py**: `DIFFERS <регион>` / `DIFFERS <файл>` — compose отстаёт от набора или модели: `profiles.py --write`, затем `render.py <вариант> --write`; rc 2 у `profiles.py` — набор невалиден, ничего не сгенерировано.

**compose**: `VPN_<…>_IMAGE is not set` — пустой ключ `.env`; `dependency failed to start` — роутер не стал healthy (в `standalone` смотреть его журнал); `bind source path does not exist` — отсутствует host-источник. В Path A движок создаёт только один источник — каталог состояния `route-init`, и только при старте контейнера; остальные каталоги должны быть подготовлены заранее. На девственном дереве единый `compose up` панели отказывает всё применение до старта `devbox`. `Address already in use` у роутера после возврата демона — проверить обязательный статический `VPN_DEVBOX_TRANSIT_IP` и его отличие от адреса роутера; динамический адрес `devbox` воспроизводил эту коллизию до исправления №10.

**Панель**: `422 required_missing` — задать/повторно загрузить обязательные переменные и файлы; после снятия с узла сначала назначить проект заново. `422 config_invalid` после смены шаблона — удалить ключи, не объявленные новым шаблоном. `degraded / container_unhealthy` с `awaiting-otp` до ввода кода — ожидаемое состояние. После «Перезапустить сервис» с негодным файловым значением (манифест и т. п.) виден **crash loop, а не ожидание кода**: строка `failed / agent_deferred`, `apply_state.status=deferred`, `apply_state.reason=start_watch_failed`; это не `awaiting-otp`. Действие: вернуть валидное значение, «Перезапустить сервис» роутера и sidecar'ов, дождаться «применено + деградировано ожиданием кода», ввести код, потребовать `converged` (улики `S-M14-05.out.log` — шаги «set (panel): …», `S-M14-P2.out.log`).
Пример того же класса: конфиг драйвера без CA — OpenVPN уходит
`Options error: You must define CA file…`, sidecar выходит сразу, агент панели
отвечает `start_watch_failed` (`stand/72-corpcred-cycle.log`). Этот вид строки
(`failed / agent_deferred`, не `degraded`) измерен и для барьерного цикла
`original-lost`: `devbox` — `restarting`, хранитель — `exited`
(`S-M14-06/row-keeper-failure.txt`, ★`S-M14-06` PASS 21/21). Устойчивый отказ без текста журнала диагностируется через `g9s-vpn status`/`logs` либо аварийный возврат §10.1.

**Роутер** (`docker compose … logs router`; после любого отказа mihomo не стартует, FORWARD остаётся `policy drop`):

| Строка | Значение |
|---|---|
| `router-entrypoint: FATAL: forward-drop: …` | не загрузилась статическая таблица FORWARD default-deny (самое первое действие) |
| `router-entrypoint: FATAL: capability-probe: …` | контейнер не может создать TUN или загрузить nft-таблицу с `ct mark set` — ядро/демон/`/dev/net/tun` |
| `router-boot: FATAL: <router-ip \| descriptor-input \| addresses \| manifest-source \| manifest-set \| manifest-setup \| route-shadowed \| descriptor-drift \| render \| config-test \| escape-rule[-readback] \| firewall-apply \| firewall-readback \| ip_forward-disabled \| ip_forward-unreadable \| run-dir \| bootstrap-iface>` | этап старта: адрес роутера, дескриптор набора, манифесты (`manifest-source`), затенение canonical-маршрута прямой подсетью, дрейф дескриптора, конфиг, правило 8990, полная таблица (включая bootstrap-правила `:17890`), readback `ip_forward`, интерфейс bootstrap-адреса (`bootstrap-iface` — ни один интерфейс netns не владеет первым хостом `proxy-<id>`; fail-closed) |
| `router-healthcheck: FAIL <probe>` | `tun`, `ip-rule`, `table-2022`, `firewall`, `ip-forward`, `dns-fake`, `dns-sibling`, **`control`** |
| `router-entrypoint: control process exited rc=N; restart in 5 s` | процесс управления упал и перезапускается няней; healthcheck `control` и `g9s-vpn` показывают недоступность точки |
| `router-ctl: FATAL start: … Operation not permitted` / `FATAL privileges` | роутер лишён `SETUID`/`SETGID` либо процесс не сбросил права до uid/gid 65534 и CapEff 0; слушатель не открывается |

Два известных слепых места: `mihomo -t` не ловит опечатку в имени ключа конфига
(держится текстовым пином ключей в тестах); отказ бинда DNS-модуля mihomo только
логирует — видит healthcheck (`dns-fake`/`dns-sibling`). Мёртвый upstream embedded DNS
healthcheck не ловит — доказывается DIRECT-positive на стенде.

Обратный фильтр пути: ядро проверяет каждый входящий пакет по маршруту обратно к источнику и берёт
более строгое из значений `all` и устройства; строгий (`1`) с момента переключения default через
роутер отбрасывает каждый SSH-пакет, пришедший на устройство исходного шлюза из-за пределов его
подсети. Значение устройства фиксируется при его создании, а `/proc/sys` внутри контейнера доступен
только на чтение — поэтому варианты с VPN несут на `devbox` один ключ `sysctls`
(`net.ipv4.conf.default.rp_filter: "2"`; движок применяет его до появления первого устройства).
`enable` перед переключением default читает эффективное значение: строгое — отказ
`rp-filter-strict` (вариант без этого ключа); нечитаемое или не 0/1/2 —
`rp-filter-unknown`; `off` и `loose` проходят. `route-init` ничего не пишет.
Имена интерфейсов `devbox` между созданиями контейнера меняются (`eth0`/`eth1`):
диагностика и процедуры обязаны брать устройство исходного шлюза из записи,
а не закреплять имя.

**route-init** (`route-init: FATAL: <код>: <деталь>`, rc 1; usage rc 2; осиротевший keeper — rc 3): `capability-probe`, `default-ambiguous`, `transit-unreachable`, `rp-filter-unknown`, `rp-filter-strict` (оба до переключения default), `router-ip-missing|invalid`, `rule-conflict`, `ssh-rule-failed`, `default-route-failed`, `state-*`, `netns-identity`, `netns-links`, `tool-unavailable`, `nft-failed`, `ipv6-default-present`, `readback-<check>`; для disable — `stale-readiness`, `original-mismatch`, `unknown-state`, `disable-failed`. Отказ после записи original попадает в readiness как `failed`.

**`original-lost`** — записи состояния (`original-default.json`, `readiness.json`)
удалены под работающим хранителем, либо в записи исходным шлюзом назван сам роутер.
До исправления №14 прежний код принимал уже маршрутизированный default за исходный:
записывал роутер исходным шлюзом, перестраивал таблицу SSH return path на транзитное
устройство — терминал оператора к **работающему** `devbox` закрывался — и отказывал
`transit-unreachable` на каждом старте (`stand/73-keeper-after-m6.txt`,
`73b-ssh-under-poisoned-keeper.txt` — прежнее поведение). Теперь — отказ
`original-lost` до всякой записи и всякого изменения: таблица, default, правило 100
и таблица 5348 не трогаются, SSH цел, запись не пишется; отказ повторяется на каждом
старте хранителя. Путь возврата — только парный (§10).

Хранитель выходит с кодом 1 именно на отказы, требующие действия оператора:
следствие — цикл перезапусков со всё большим интервалом. Стартовое наблюдение агента
панели может принять первые быстрые перезапуски за crash loop (`failed /
agent_deferred`, `start_watch_failed`) — сверяй названную причину в журнале
хранителя (через `g9s-vpn logs` там, где SSH жив). Healthcheck хранителя в
`WAIT_ROUTER` даёт `unhealthy` на всё время ожидания роутера — это состояние для
чтения; ничто в продукте не перезапускает контейнер за `unhealthy`, сторонний
«autoheal» оборвал бы ожидание (предел §15).

В `WAIT_ROUTER` строка `route-init: waiting for the router` повторяется не чаще раза
в 30 с — это ожидание, не `failed`. В `KEEP` полный readback выполняется каждые 30 с;
расхождение вызывает повторный `enable`, второе подряд — `failed` и выход. Строка
`route-init: orphaned: …` и код 3 означают штатный механизм возврата в новый netns.
`status` healthcheck называет `unknown-state`, `stale-readiness`, `state`, `orphaned`,
`netns-links`; успешный JSON содержит `ok: true`.

**Барьер `devbox`** (контейнер падает до `sshd` и перезапускается; в `standalone`
видно `docker compose … logs devbox`, в Path A — строка проекта и recovery-путь):

| Строка | Действие |
|---|---|
| `route barrier: timed out after 180s waiting for … (last observed: absent \| stale \| stale-record \| disabled)` | readiness нет, оно чужого netns, написано до старта контейнера или выключено — дождаться самовозврата хранителя; при повторе §10 |
| `route barrier: route-init failed in this netns (reason: …)` | `route-init` уже прошёл здесь и отказал — исправить названную причину; в Path A при потере SSH §10.1 |
| `route barrier: readiness record rejected` / `… unexpected line from the readiness parser` | запись не строгой формы — не ждать, а разбираться с файлом |
| `route barrier: default route is '…', expected 'default via <router> dev <transit>'` и прочие readback-отказы | маршрутизирующая половина не та, что записана |
| `route barrier: the reverse-path filter is strict on <dev> (…)` / `… is unknown (…)` | пространство `devbox` родилось со строгим/нечитаемым фильтром: проверить единственный ключ `sysctls` VPN-шаблона и фактическое значение на устройстве из записи; `sshd` не стартует |

Наблюдение стенда (2026-12-16), не в ADR: один раз отказ `route-init: FATAL: rp-filter-strict` пришёлся на
первый старт после пересоздания, а повторный старт (политика перезапуска — новое пространство имён) прошёл с
тем же шаблоном; предположительно движок применил ключ позже создания устройств. В 52 стартах той же
конфигурации через Compose на двух узлах не повторилось. Отказ повторяется на каждом старте — шаблон без ключа.

**paired-recreate.sh** (`paired-recreate: FATAL: …`): 3 PRECONDITION — до `up`: нет docker CLI/файлов, нет `python3` или библиотек на узле, каталога `manifests/` нет, набор невалиден или не проверен (строки `validate-set: <id>: <код> …` / `validate-set: REJECTED n profile(s), m violation(s)` на stderr), в `.env` нет `VPN_TRANSIT_SUBNET`; 10 UP_FAILED (compose; ничего не откачено), 20 HEALTH_TIMEOUT, 21 HEALTH_UNHEALTHY (барьер или sshd отказали — `docker logs <devbox>`), 30 READBACK_FAILED (`devbox` работает, состояние политики **не доказано**).

**Sidecar** (оператор обеих поставок: `g9s-vpn status <profile>` и
`g9s-vpn logs <profile>`; host shell `standalone` дополнительно может прочитать
`/run/g9s-vpn/state.json`):

- `awaiting-otp` — ждёт команды; `stopped` — результат `g9s-vpn stop`; unhealthy до
  ввода кода ожидаем. `driver-exited` — драйвер завершился (отказ auth, истечение
  сессии); `unexpected-prompt` / `prompt-timeout` — код не отправлялся;
  `connect-timeout` после команды — супервизор выходит, причина сохраняется в
  `last-exit.json` и видна после рестарта; `canary-failed` / `routes-unexpected` —
  front не поднимается либо гасится. На профиле `dev: tap` `canary-failed` с
  `Host is unreachable` в журнале означает, как правило, что в манифесте нет шлюза
  сегмента (`driver.openvpn.gateway`): маршруты встали без `via`, цели за роутером
  дальнего конца недостижимы (см. §4.1).
- `init-failed`: `profile-env`, `vpnlib`, `manifest-set`, `descriptor-drift`,
  `front-port-mismatch`, `proxy-address-missing`, `egress-address-missing`,
  `kill-switch`, `managed-file`, `pinhole-route`, `driver-prepare`, `driver-start`,
  `driver-config-missing`, `credentials-missing`. Отсутствующая программа драйвера
  теперь явно даёт `driver-start` после неуспешного поиска в PATH, а не молчаливый
  код 127. `g9s-dummy-ctl` в образе стенда доступен по имени из `/usr/local/bin`;
  прежний отказ «command not found» устранён.
- Симптом издателя сертификата (до v0.3.2; найдено в real-env 2026-12-17): журнал
  сайдкара `GW url(host) is: …` → `Checking SSL mode.` → `Fetching certs.` → через
  несколько секунд `cpyvpn-launch: driver exited with URLError`, драйвер падает до
  входа. Причина: шлюз присылает неполную цепочку сертификатов; `cpyvpn`
  (закреплённый коммит) при `verify_code 20` тянет издателя по ссылке AIA обычным
  HTTP-запросом, который из сайдкара невозможен по построению (резолвер — DNS
  профиля, kill-switch выпускает наружу только endpoint). Теперь запрос идёт через
  bootstrap-слушатель роутера по общим правилам (§1.2 шаг 4); доказательство на
  настоящем шлюзе — после выпуска, в работе. Ответы слушателя принимает входная
  цепочка kill-switch самого сайдкара — установленные соединения на
  proxy-интерфейсе, только для профилей cpyvpn; новые соединения от роутера
  по-прежнему допускаются лишь на SOCKS-порт и порт управления.
- Симптом вопроса второго фактора (до v0.3.2; найдено в real-env 2026-12-17):
  `g9s-vpn connect <profile>` принимает код и заканчивается `NOT_READY
  unexpected-prompt`; журнал сайдкара — строки входа до `Standard login`, затем
  `driver terminal: unexpected-prompt (password-prompt)`. Код не отправлялся.
  Причина: адаптер cpyvpn знал только вопрос `Your input: ` (`MultiChallenge`,
  Dynamic ID), а шлюз при входе задаёт **свой** вопрос — измерено: `Standard
  login`, затем `Enter OTP code: `; текст присылает шлюз (закреплённый коммит,
  `auth.py`: `prompt` ответа `authn_status: continue`), драйвер печатает его
  через `getpass`. Теперь вопрос второго фактора узнаётся **по слову** `OTP`
  (без учёта регистра) на stripped-строке: пробелы по краям не важны, текст до
  вопроса в той же строке — пока до слова нет двоеточия (решение оператора:
  запрос не сверяется целиком); вопросы первого фактора (`Password`, `Passcode`,
  `Tokencode`, `PIN`, `Keyfob PIN`), строка со значением после двоеточия и
  traceback с этим словом вопросом
  не считаются. Доказано на узле без шлюза настоящим драйвером (его
  `cui.TUI.ask_pwd` на терминале продукта): новый адаптер отправляет код после
  вопроса, прежний даёт этот же симптом. Если отказ повторился с иным текстом —
  журнал называет только класс, текст вопроса не пишет (предел 28): текст
  показывает запуск драйвера на отдельном терминале в контейнере сайдкара.
- `429 rate-limited` → `ERROR rate-limited` с `retry_after`; `409 attempt-in-progress`
  и `503 command-pending` клиент обрабатывает опросом, второй попытки не создаёт.
  Kill-switch отклоняет всё через `egress-<id>`, кроме pinhole к VPN-серверу и туннеля;
  точка управления `9900` доступна только из proxy-подсети роутера.

**Клиент**: `ERROR router-unreachable` — роутер/процесс управления недоступен;
`NOT_RUNNING` — sidecar устойчиво не отвечает; `ERROR invalid-config` — повреждён
`vpn.conf` или порт не 9900; `ERROR interactive-terminal-required` — нужен SSH/TTY;
`OTP_IN_LOGS` — инцидент §9. `g9s-vpn logs router` — замена недоступному в панели
журналу процесса управления роутера.

## 15. Названные пределы P3V

1. **L1 — hitless reload не обещается.** Recreate роутера разрывает текущие DIRECT/VPN-сессии.
2. **L2 — Compose apply не транзакционен.** Частичный apply виден как отказ; readback и ручной откат §7a.
3. **L3 — `disable` без немедленного перехода** оставляет resolver = роутер.
4. **L4 — production removal/redeploy с VPN — P6** и отдельная санкция; стендовое снятие/возврат Path A не заменяет его.
5. **L5 — Source-ACL авторизует роутер/контейнер, не процесс.** Per-process rules границей безопасности не становятся.
6. **L6 — успешная удалённая auth не обещается** и валидатором не проверяется; реальные драйверы и сети — real-env.
7. **L7 — цена Amendment A-1:** sidecar — адаптер без решений; правильность политики держится только роутером. Ошибочный match не превращается в DIRECT-fallback.
8. **L8 — порядок `ip_forward`.** `/proc/sys` read-only; forwarding задаётся namespaced-sysctl при создании роутера, FORWARD default-deny загружается первым действием. Остаточное окно при crash/recreate работающего роутера измеряется стендом, не предполагается нулевым.
9. **Path A — состав файлов драйвера.** Один `driver-config` и слоты credentials; отдельные внешние `ca`/`cert`/`key` этим каналом не доставляются — используются inline-материалы. Панель принимает только текст UTF-8, двоичные материалы вне канала.
10. **Панель не показывает журналы контейнеров.** Оператор видит состояние/health/код выхода; диагностика — `g9s-vpn status`/`logs` там, где SSH жив, и аварийный возврат §10.1 при устойчивом отказе барьера.
11. **VPN-вариант не первым на девственном дереве Path A.** Агент применяет проект одним `compose up`; отсутствие любого bind-источника валит всё применение до старта `devbox`. Сначала базовая подготовка и marker, затем VPN. Устранение требует посервисного применения агентом панели — вне этого продукта.
12. **После «Снять с узла» строка и файлы удаляются.** Возврат — назначить проект, ввести/загрузить значения и Deploy; `422 required_missing` — видимый отказ, не молчание.
13. **Маршрут реестра образов.** Публикация → источник/зеркало панели → узел и обновление одного драйвера через реестр доказываются после соответствующей публикации; локальные ссылки по digest не доказывают этот маршрут.
14. **Рост Path A.** Модель панели доставляет новый файл в живые контейнеры без их пересоздания, но реальная пара `devbox`/sidecar'ов закрепляется только `S-M14-G1`.
15. **Хранитель не перечитывает `rp_filter` в KEEP.** Значение проверяется в `enable` и барьере; после рождения netns продукт его не меняет. Изменение фильтра в работающем KEEP вне текущего readback.
16. **Имена интерфейсов не стабильны.** Сеть проекта может оказаться на `eth0` или `eth1`; код использует устройство из original-default. Закрепление порядка подключения сетей — отдельный кандидат, если Compose даёт такой контроль.
17. **Самоскан клиента ищет точное вхождение байтов кода.** Код из 1–2 символов дал бы ложный `OTP_IN_LOGS` (fail-closed).
18. **Для cpyvpn `otp: true` означает второй фактор: Dynamic ID (`Your input:`, authType 6) либо вопрос шлюза, называющий OTP.** Текст второго присылает шлюз — он узнаётся по слову `OTP` на stripped-строке, пока до слова в строке нет двоеточия (измерено на настоящем шлюзе 2026-12-17: `Enter OTP code:`). Другие вторые факторы (например `sms`) не поддерживаются: вопрос незнакомого вида заканчивает попытку `unexpected-prompt`, код не отправляется (fail-closed). Настоящее срабатывание с кодом — real-env (находка 16 отчёта валидации, §0.4).
19. **Staged rollback — вручную.** Автоматического восстановления прежнего набора нет; полная отказная матрица доказывается `S-M14-05`.
20. **DNS-кодек:** секция вопроса ответа пропускается, корреляция — по id; указатели сжатия только назад, с границей датаграммы и лимитом прыжков; TC-ответ отвергается.
21. **Старые наборы P1–P3 не удерживают число вызовов раскладки VPN в `host-prep.sh`**; раскладку держит набор P3V.
22. **Самовозврат пары не безусловен.** Пока владелец запущен и движок перезапускает соседа, пара возвращается сама (§10); если владелец остановлен (`docker kill` — ручная остановка для политики) и движок исчерпал старты хранителя (4–5 попыток `cannot join network namespace`), самовозврата нет — нужен явный запуск пары и readback. Соло-пересоздание владельца пару не возвращает (§10); `RestartCount` не переживает старт демона или перезагрузку узла (§12) и признаком числа перезапусков после таких событий не служит.
23. **Возврат после `original-lost` — только парный.** Один перезапуск владельца — не путь: попытка хранителя, пришедшаяся на остановку владельца, останавливает его перезапуск движком, владелец умирает на барьере каждые 180 с (§10, `stand-acer/30-b7-owner-restart-keeper-dead.txt`). Пути: «Пересоздать» (панель) либо аварийный возврат §10.1 с удалением записей.
24. **Healthcheck хранителя в `WAIT_ROUTER` — `unhealthy` на всё ожидание.** Это состояние для чтения; ничто в продукте не перезапускает контейнер за `unhealthy`; сторонний «autoheal» оборвал бы ожидание роутера.
25. **Профиль без OTP с недоступной конечной точкой не устанавливает строку панели**, пока `connect_timeout` не превосходит стартовый период healthcheck (60 с): контейнер остаётся в `starting`, «degraded» не видно (кандидат B-009).
26. **Через bootstrap-слушатель идут только HTTP(S)-запросы клиентов, чтущих
    переменные прокси** (`http_proxy`/`https_proxy`): драйвер cpyvpn чтёт, поэтому
    его собственные запросы (AIA и т. п.) проходят; прочие протоколы и порты
    драйвера остаются запертыми на endpoint шлюза (kill-switch не ослаблен).
    Роутер маршрутизирует эти запросы **общими правилами**: вне правил
    маршрутизации — DIRECT; отдельных правил или ограничений у слушателя нет.
27. **Файлы панели внутри потребителя видны как `root:root 0777`** на read-only монтировании каталога службы — не как объявленный режим (он действует на дереве узла). Отсюда: пока панель доставляет файлы так, в sidecar не может быть процесса не от root (кандидат B-007; §4.4).
28. **Текст неузнанного вопроса в журнал не попадает.** При `unexpected-prompt` журнал называет только класс: `password-prompt` либо метку известного предшествующего вопроса (`realm-selection`, `keyfob-pin`); что именно спросил драйвер, из журнала не видно. В real-env 2026-12-17 это стоило отдельной диагностики — ручного запуска драйвера на терминале (§14, симптом вопроса второго фактора). Передавать хвост терминала в журнал — отдельное решение оператора.


## 16. Secrets hygiene

- Значения паролей, логинов, OTP и содержимое cred-файлов не печатать: без `cat`
  конфигов, `env`, полного `docker inspect`. `bundle.py`, `panel-push.py` и валидатор
  не выводят значения; `host-prep` их не читает.
- Credentials живут вне образа и VCS. В `standalone` — слепой перенос в root-only
  bundle и read-only bind только своему sidecar'у. В Path A — **невидимые файлы
  проекта панели**, read-only только своему потребителю; панель здесь разрешённый
  канал, но значения по-прежнему не попадают в env, argv или контекст агента.
- `panel-push.py` читает токен из файла, печатает только `PUSHED`/`version` либо
  `FATAL`; вывод и ответ буферизуются и сканируются на значения до печати.
  Первичная загрузка — агент вслепую, повторная после снятия — оператор.
- Манифест профиля — не секрет, но несёт реальные домены и адреса сети: в
  репозитории только плейсхолдеры; реальный набор вне VCS.
- OTP вводит только оператор командой `g9s-vpn` из терминала `devbox`. Ввод видим
  на его экране по принятому решению; код не передаётся аргументом/env/файлом и не
  попадает в отчёт/контекст агента. `OTP_IN_LOGS` — инцидент.
- Перед commit/push — проверка дерева, истории и улик по правилам репозитория;
  `.env`, `secrets/`, `*.ovpn` не открываются для документационного сканирования.
  Найденный реальный credential — инцидент, а не повод молча переписать текст.

