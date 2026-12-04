# S-001 — Credential provider и Password Manager для VPN profiles

Статус: OPEN
Origin: сессия 261203-01-vpn-sidecar
Targeted future ADR: «Credential provider для per-network VPN profiles: файловый provider → Password Manager»

## Принцип

Источник credentials должен быть заменяемым provider'ом за стабильной границей manifest/ref:
profile ссылается на логическую credential identity, а не на конкретный файл или значение. Текущий
root-only файловый bundle — первый provider; будущий Password Manager — сменный provider за той же
границей, а не новая топология VPN или причина переписывать profiles.

## Предварительные решения

- Манифесты и panel содержат refs/identities, но не значения credentials.
- Текущий provider материализует refs в root-only `DEVBOX_HOST_PATH/services/vpn/<id>/` через
  blind-copy/hash; значения не попадают в VCS/logs/images/public docs.
- Валидация различает missing/malformed/unreadable refs и remote auth failure; provider failure не
  превращается в DIRECT-fallback.
- Rotation заменяет только credential material и затрагивает только соответствующий sidecar.
- Будущий Password Manager обязан поддержать local и governetics Path A, root-only доступ к
  materialized secrets, offline/failure semantics и отсутствие секретов в agent context.

## Cross-references

- [D-004](../decisions/D-004-transparent-policy-routing-vpn-sidecar.md) (ж) — уже опирается на
  provider-neutral refs и отдельный канал materialization; замена provider не должна менять D-004.
- [B-001](../../project/B-001-vpn-sidecar-socks5.md) — оператор отдельно назвал будущее решение
  по Password Manager.
- [D-002](../decisions/D-002-sostoyanie-i-postavka.md) — persistent host bundle, image delivery
  и secrets-hygiene сохраняются независимо от выбранного provider.
- Фаза P3V в implementation-plan задаёт исходный файловый delivery; переход к Password Manager — предмет targeted ADR этого seed, подтверждённого связью с B-001.

## Открытые вопросы

- Конкретный Password Manager, способ аутентификации и делегирование прав по profile identity.
- API/provider contract: lookup/materialize/rotate/revoke/health, кэширование и время жизни secrets.
- Offline behavior при недоступности manager: fail-closed vs bounded cached bundle.
- Ротация без раскрытия в логах, аудит и revocation при смене владельца/узла.
- Соответствие local и Path A: refs, файлы, секретный delivery и восстановление после removal.
- Миграция существующего файлового bundle без перерыва доступа и без вывода secrets агенту.
