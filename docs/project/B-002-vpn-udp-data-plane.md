# B-002 — рассмотреть включение UDP data-plane в transparent policy routing

Категория: enhancement
Статус: open
Дата: 2026-12-04
Источник: сессия 261203-01-vpn-sidecar
Universality: instance-specific

## Контекст

[D-004](../architecture/decisions/D-004-transparent-policy-routing-vpn-sidecar.md) фиксирует
консервативный default: весь UDP data-plane отклоняется первым правилом `NETWORK,UDP → REJECT`,
listener'ы sidecar'ов имеют `udp:false`. Исключены только router DNS module (`dns-hijack`) и
точечный VPN control UDP pinhole в kill-switch sidecar'а. Это закрывает конкретный путь утечки
(mihomo пропускает UDP дальше по правилам, если proxy-узел не поддерживает UDP; sing-tun
auto-redirect для forwarded-трафика делает REDIRECT только для TCP), но означает, что UDP-only
приложения в `with-vpn` не работают ни через VPN, ни напрямую. Оператор поручил 2026-12-04
рассмотреть возможность включения UDP; остальные кандидаты сессии оставлены оркестратору.

## Почему не сейчас

Включение UDP — это не флаг, а расширение fail-closed поверхности: NAT/conntrack-таймауты,
UDP ASSOCIATE в SOCKS5, QUIC, отдельная nftables-механика для forwarded UDP, риск провала в
`MATCH → DIRECT`. Пока не доказан TCP-only baseline P3V, расширение увеличивает цену и риск
приёмки; кроме того, текущий D-004 прямо запрещает data-plane UDP, поэтому изменение требует
Amendment. Самостоятельного приоритета выше P3V у этого пункта нет.

## Возможная форма

- Per-profile признак `udp: true` (default `false`); включать UDP на listener'ах и upstream'ах
  только для профилей, которым он нужен.
- Разделить первое правило: `NETWORK,UDP` + объявленные назначения → `TUNNEL`; остальной UDP →
  `REJECT` (не `DIRECT`, если это не объявлено явно).
- Расширить kill-switch: UDP через egress разрешён только к объявленным назначениям и VPN control;
  остальное — drop. Спроектировать NAT/conntrack-таймауты и UDP-ассоциации.
- Обязательные пробы: QUIC, UDP ASSOCIATE, отсутствие утечки UDP в DIRECT, смена политики,
  port-scan, одновременная работа профилей с `udp:true` и `udp:false`.
- Оформление: Amendment A-1 к D-004 + обновление плана P3V/приёмки.

## Resolution
