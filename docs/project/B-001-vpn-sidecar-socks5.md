# B-001 — sidecar-контейнер с VPN-клиентом и SOCKS5-прокси: управляемый исходящий доступ за пределы закрытого контура

Категория: enhancement
Статус: open
Дата: 2026-12-01
Источник: сессия 261117-02-p2-vscode-agents
Universality: instance-specific

## Контекст

2026-12-01 при однократной установке standalone CLI Claude Code в persistent home
devbox официальный установщик (`https://claude.ai/install.sh`) с исходящего адреса
узла вернул HTTP 302 на страницу «App unavailable in region»; установка не
состоялась. Оператор выбрал жить без standalone `claude`: VS Code extension несёт
собственный bundled CLI и ставится из Marketplace независимо. Для подобных случаев —
«когда возникнет необходимость выхода за пределы закрытого контура» — оператор
попросил держать в backlog управляемый исходящий доступ: контейнер с VPN-клиентом
и SOCKS5-прокси на узле devbox.

Улики: `{instance_root}/projects/g9s-devbox/docs/sessions/impl/261117-02-p2-vscode-agents/evidence/67-one-time-install-claude.log`
(неудачная установка) и `{instance_root}/projects/g9s-devbox/docs/sessions/impl/261117-02-p2-vscode-agents/evidence/67b-claude-installer-redirect.log`
(механизм редиректа: с другого исходящего адреса тот же URL отдаёт скрипт).

## Почему не сейчас

Это новый компонент в compose (второй сервис) и новая политика исходящего
трафика — решения уровня ADR, вне scope P2:

- D-001 исключает Microsoft Tunnel / Azure Relay и фиксирует границы сети
  (шапка решения + named limits (а)–(ж)) — появление управляемого исходящего
  канала их пересматривает.
- VPN-credentials должны идти по секретному каналу верстака, не через образ.
- Нужны правила, какие инструменты и когда получают такой выход.

## Возможная форма

_Непроработанный набросок — решение отдельной design/arch-сессией._

Sidecar-сервис в `deploy/compose.yml` с VPN-клиентом, который поднимает SOCKS5
только на внутреннем интерфейсе узла / compose-сети (без новых host-published
портов); инструменты в devbox используют его явной настройкой (per-tool proxy
env), а не глобально; credentials — через секретный канал верстака (ссылка на
каталог secrets, без значений в репозитории).

Связи: D-001 (Microsoft Tunnel / Azure Relay исключены; named limits (а)–(ж));
Amendment A-2 к D-001 — пункт (2): standalone CLI ставится one-time установщиком
в persistent home, а в «Последствиях» A-2 названа измеренная зависимость
обновлений от доступности endpoint'ов инструментов с адреса узла — именно она
и мотивирует этот пункт; D-002 (единый compose-файл — P3 добавляет siblings в
тот же файл).

Уточнение оператора (2026-12-03): потребители — инструменты внутри devbox;
нужны оба корпоративных контура (нейтральные идентификаторы corp1 и corp2); через VPN направляются
только корпоративные подсети, остальной трафик идёт напрямую; учётные данные —
пока в secrets-каталоге дома проекта, позднее — отдельное решение по
Password Manager. Отправная точка — существующие VPN-обёртки локального
Docker Desktop; оформляется отдельной design-сессией с ADR (меняет сетевые
границы D-001).

## Resolution

Design-сессия `261203-01-vpn-sidecar` (2026-12-04): принято и ратифицировано оператором решение
[D-004](../architecture/decisions/D-004-transparent-policy-routing-vpn-sidecar.md) — transparent
policy routing (отдельный `router` + `vpn-transit` + **постоянный** `route-init`), per-network VPN
sidecar'ы с default DIRECT, fail-visible и без новых host-published портов; профили обозначены
нейтральными идентификаторами corp1/corp2/egress. Управление и ввод OTP — команда
`g9s-vpn connect <profile>` из терминала `devbox` через точку управления роутера
(Amendment'ы A-7/A-11); прежний host helper `vpn-otp` снят.

Реализация — фаза P3V: этап A-2 реализован 2026-12-16, включая поставку Path A файлами
панели и Amendment'ы A-5…A-13. Полный набор на рабочей станции — 3533 PASS / 0 FAIL /
15 NOT PROVEN / 645 мутаций. Стенд двух поставок на настоящих узлах: реестр сценариев
исполнен — 21 итоговых PASS на первом узле (поставка панелью, SSH с VPN, ввод кода
через настоящий терминал, рост набора, аварийный возврат, `original-lost`, свежие
деревья, одна попытка OTP с двух терминалов), 9 на втором (локальная поставка); FAIL
на первом узле не осталось (ложный FAIL S-M20-C2 пачки M10 — дефект cleanup стенда);
NOT PROVEN — шаги другой поставки и соло-шаги вне
панели. Real-env
corp1/corp2 не начат ([validation report P3V](../validation/p3v-vpn.md)). Пункт остаётся
открытым до завершения стенда, real-env и приёмки P3V.
