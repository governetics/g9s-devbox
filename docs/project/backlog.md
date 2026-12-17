# Backlog — Index

Справочник «что может появиться когда-то» — **не** источник задач. Агенты не
берут пункты отсюда самостоятельно, только по решению оператора.

Форма жанра — индекс + неподвижные пофайловые записи `B-NNN.md`: индекс пруним, файлы записей остаются на месте.

**Локальная специфика:** секции по приоритету — `firing / high / medium / low`
+ `closed` (закрытые пруним из приоритетных секций в `closed`).

## firing

_(пусто)_

## high

_(пусто)_

## medium

- [B-003](B-003-public-docs-lan-hygiene.md) — привести LAN-адреса и operational details в public docs к согласованной политике публикации
- [B-005](B-005-panel-per-service-fresh-tree.md) — Path A: посервисное применение проекта, чтобы свежая установка не падала целиком до первого boot `devbox` (внешняя зависимость панели)
- [B-009](B-009-no-otp-connect-timeout-vs-health-start.md) — профиль без OTP с недоступной конечной точкой: при `connect_timeout` ≤ стартового периода healthcheck строка панели не устанавливается в «degraded»

## low

- [B-001](B-001-vpn-sidecar-socks5.md) — sidecar-контейнер с VPN-клиентом и SOCKS5-прокси: управляемый исходящий доступ за пределы закрытого контура (P3V A-2 реализован, стенд и real-env до приёмки)
- [B-002](B-002-vpn-udp-data-plane.md) — рассмотреть включение UDP data-plane в transparent policy routing (D-004 сейчас отклоняет UDP, кроме DNS и VPN control pinhole)
- [B-004](B-004-route-init-keep-rp-filter.md) — решить, должен ли KEEP хранителя перечитывать эффективный `rp_filter` устройства исходного шлюза
- [B-006](B-006-devbox-interface-order.md) — закрепить независимость от `eth0`/`eth1`; исследовать декларативный порядок подключения сетей Compose
- [B-007](B-007-sidecar-no-non-root-process.md) — sidecar без процесса не от root, пока панель доставляет файлы с `0777` внутри потребителя (заявка владельцу панели о режиме внутри потребителя)
- [B-008](B-008-keeper-holds-state-instead-of-exit.md) — хранитель держит состояние вместо выхода на отказы, требующие действия оператора (`original-lost`); healthcheck в WAIT_ROUTER — смена автомата, решение оператора
- [B-010](B-010-g9s-vpn-status-exit-code.md) — отдельный код выхода `g9s-vpn status`, когда ни один профиль не поднят (сейчас 0 = «роутер ответил»)
- [B-011](B-011-session-term-in-status.md) — срок сессии профиля cpyvpn (его даёт шлюз): показывать в `g9s-vpn status` и после `connect`; сейчас — только `g9s-vpn logs <profile> | grep -i expire`

## closed

_(пусто)_
