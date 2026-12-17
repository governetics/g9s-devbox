# Architecture Decision Records — Index

Навигационный индекс ADR. Каждое решение = отдельный файл в этом каталоге
(`D-NNN-<slug>.md`); non-md артефакты решения — в sidecar-директории `D-NNN/`.
Новое решение = новый файл + новая строка ниже.

Политика индекса — **prune разрешён**: SUPERSEDED ADR удаляется из таблицы с
пометкой в git-истории; сам файл может остаться (на него смотрят cross-ref).
Амендменты живут append-only секциями `## Amendment A-N` внутри файла ADR.

## Активные

| ID | Дата | Статус | Решение (1 строка) | Амендменты | Файл |
|---|---|---|---|---|---|
| D-001 | 2026-11-16 | ACTIVE | Runtime: Debian+tini+sshd, client-owned VS Code Server, self-updating extensions and user-installed CLI (A-2), native on-demand agents | A-1 (2026-11-18), A-2 (2026-12-01), A-3 (2026-12-04), A-4 (2026-12-16) | [D-001](D-001-runtime-devbox.md) |
| D-002 | 2026-11-16 | ACTIVE | Persistent host-root, UID/SSH identity, canonical model → deployment-варианты `standalone`/`with-vpn` (A-1), public registry delivery; поставка через панель — конфигурация как файлы проекта, варианты `standalone`/`panel` (A-2); постоянный `route-init`, credentials файлами панели, четыре материализованных варианта (A-3) | A-1 (2026-12-04), A-2 (2026-12-07), A-3 (2026-12-16) | [D-002](D-002-sostoyanie-i-postavka.md) |
| D-003 | 2026-11-16 | ACTIVE | Sibling SFTPGo/Samba, HTTPS WebDAV, SMB 445, selective home/workspaces export; host-side preflight — инструмент `standalone`, в Path A инварианты держат entrypoint'ы, шаблон и зависимость от health `devbox` (A-2) | A-1 (2026-12-04), A-2 (2026-12-07), A-3 (2026-12-16) | [D-003](D-003-failovyi-obmen.md) |
| D-004 | 2026-12-04 | ACTIVE | Transparent policy routing: router + vpn-transit + постоянный route-init, per-network VPN sidecar'ы, default DIRECT, fail-visible | A-1…A-4 (2026-12-15), A-5…A-13 (2026-12-16), A-14…A-18 (2026-12-17) | [D-004](D-004-transparent-policy-routing-vpn-sidecar.md) |

## Superseded / dropped

| ID | Дата | Кем заменён | Файл |
|---|---|---|---|
| _(пусто)_ | | | |
