# P3V test stand — files

Test rigging of phase P3V, not a deployment variant. The stand is a temporary
clone of the repository on the node with dummy-driver profiles; the working
installation on the same node is never touched. Two deliveries of the same
mechanism run one after the other (same profile subnets — never together):
the **local delivery** (a compose project of its own, nothing published) and
the **Path A stand** (a project of the panel of its own — Amendment A-8 (3):
acceptance of Path A is proven on a stand project). The scenarios of
`scenarios/` are run against one of the two (`STAND_DELIVERY`).

| File | Role |
|---|---|
| `profiles/corp1.yaml`, `profiles/corp2.yaml` | profiles A and B, `kind: dummy`; B is the OTP profile of the stand (`otp: true`, B-A2-16). They replace `deploy/vpn/profiles/` of a stand copy: the generator reads them there and they are the manifests the blind transfer delivers |
| `extra/corp3.yaml` | profile C — joins A and B in the growth scenario S-M14-G1 (the generation {corp1, corp2, corp3}); kept outside `profiles/` on purpose |
| `credentials/corpcred.yaml`, `credentials/corpcred.conf` | the profile with credentials for S-M20-P1 and S-M20-R2 (the generation {corp1, corp2, corpcred}): an OpenVPN profile with an unreachable endpoint (the validator admits credentials for real drivers only, V055) — the sidecar never connects, it only initializes |
| `compose.stand.yml` | second `-f` file of the local delivery: resets the published endpoints of `devbox`, `sftpgo`, `samba` |
| `env.stand.example` | operator inputs of both deliveries (copy to `.env.stand` next to it, gitignored; the example itself is tracked) |
| `panel/panel.sh` | helper of the panel API for the Path A stand (generic: address, token path, node and project are parameters) |
| `panel/image-refs.sh` | prints the `STAND_PA_*_IMAGE` lines (images by digest of the node) |
| `scenarios/` | the ★ scenarios of design 65 (one file each), their shared `_lib.sh` and the terminal helper `_otp_term.py` |

The stand differs from the working installation on purpose: its own project
name and host trees, the upper part of the reserved `100.100.0.0/16`
(transit `100.100.200.0/24`, router `100.100.200.2`, proxy/egress
`100.100.20x/21x`), routes `10.254.x.0/24`, and publication ports of its own.
Nothing real enters the repository: names are placeholders, the panel
address, the node identifier and the token path are parameters, values of
secrets stay in files outside the clone.

## Preparation (before any scenario; from the host shell of the node)

```bash
git clone -b p3v-vpn-sidecar <repository> /path/to/stand-clone && cd /path/to/stand-clone
cp tests/stand/p3v/env.stand.example tests/stand/p3v/.env.stand      # fill it (both deliveries)
DOCKER='sudo -n docker' scripts/vpn-build-images.sh --platform linux/amd64   # six VPN images, tag local, smoke included
sudo -n docker build -f image/Dockerfile -t g9s-devbox:p2-local .            # the devbox image of compose.vpn.yml
sudo scripts/host-prep.sh --path /var/lib/g9s-devbox-stand --uid 1000 --gid 1000          # tree of the LOCAL stand, first boot
sudo scripts/host-prep.sh --path /var/lib/g9s-devbox-stand-pa --uid 1000 --gid 1000        # tree of the PANEL stand, first boot
tests/stand/p3v/panel/image-refs.sh > /tmp/image-refs.txt && cat /tmp/image-refs.txt       # the STAND_PA_*_IMAGE lines (digest references)
```

The node keeps no state of the stand beyond these: the evidence goes to
`STAND_EVIDENCE` (outside the clone), the private inputs (panel token, CA
root, SSH key of the stand, operator files of the row, the auth placeholder
of `corpcred`) to one directory outside the clone named in `.env.stand`.

## Local delivery (a compose project)

Sequence (from the root of the stand clone, names from `.env.stand`). The
product files are never overwritten: the generator runs in a **temporary
copy** of `deploy/`.

```bash
# host-prep — only --path/--uid/--gid/--with-vpn/--vpn-profile (no unit options: usage, exit 2)
sudo scripts/host-prep.sh --path /var/lib/g9s-devbox-stand --uid 1000 --gid 1000 \
     --with-vpn --vpn-profile corp1 --vpn-profile corp2          # NOT READY until the manifests arrive
# manifests — the blind transfer (the loader checks the layout, never prints a value)
for p in corp1 corp2; do
  python3 deploy/vpn/bundle.py push --node stand-node --repo-on-node /path/to/stand-clone \
    --host-path /var/lib/g9s-devbox-stand --profile $p --slot manifest \
    --source tests/stand/p3v/profiles/$p.yaml                   # MATCH
done
sudo scripts/host-prep.sh --path /var/lib/g9s-devbox-stand --uid 1000 --gid 1000 \
     --with-vpn --vpn-profile corp1 --vpn-profile corp2          # READY
# samba.yml / bootstrap.json of the stand tree: deploy/samba.example.yml and
# deploy/sftpgo-bootstrap.example.json with placeholder passwords (runbook p3-file-exchange.md)
# templates — in a temporary copy of deploy/ (the files of the repository stay as they are):
# the copy's profile set is replaced by the stand's
COPY=$(mktemp -d) && cp -R deploy/. "$COPY"/ && rm -f "$COPY"/vpn/profiles/*.yaml \
  && cp tests/stand/p3v/profiles/*.yaml "$COPY/vpn/profiles/"
python3 deploy/vpn/validate.py --profiles-dir "$COPY/vpn/profiles" --transit-subnet 100.100.200.0/24
python3 deploy/vpn/profiles.py --write --profiles-dir "$COPY/vpn/profiles" --transit-subnet 100.100.200.0/24 --model "$COPY/compose.model.yml"
python3 "$COPY/render.py" with-vpn --write                    # writes $COPY/compose.vpn.yml only
# every local-delivery scenario must use this same generated file in compose()
export STAND_COMPOSE_VPN="$COPY/compose.vpn.yml"
# the stand compose project reads the generated file from the copy: point the two -f files at it
sudo -n docker compose -p g9s-p3v-stand --env-file tests/stand/p3v/.env.stand \
  -f "$COPY/compose.vpn.yml" -f tests/stand/p3v/compose.stand.yml config | grep -c 'published'   # 0 — the evidence
sudo -n docker compose -p g9s-p3v-stand --env-file tests/stand/p3v/.env.stand \
  -f "$COPY/compose.vpn.yml" -f tests/stand/p3v/compose.stand.yml up -d
```

`compose config` must show zero published ports (`compose.stand.yml` uses the
`!reset` merge tag): that output is the evidence of "no published ports".
The one-time code is entered from the host shell of the node on a terminal:

```bash
sudo -n docker exec -it <container of devbox> g9s-vpn connect corp2      # the code is typed visibly on the terminal
```

Here run the scenarios that need the host shell: `S-M15-B1` (daemon restart —
the operator's sanction), `S-M15-B2` (step 4: solo recreate), `S-M15-B4`
(the owner does not return by its restart policy), `S-M15-B6`, `S-M20-C3`
(the independent scans), readbacks. When the local
stand is no longer needed: `docker compose -p g9s-p3v-stand ... down` — the
Path A stand uses the same subnets.

## Path A stand (a project of the panel)

The delivery is the panel's only: creation, assignment, configuration,
"Развернуть" through the API (`panel/panel.sh`, `deploy/vpn/panel-push.py`).
The host shell of the node is used for the preparation above and for reading
evidence (`docker inspect`, `docker logs`) — nothing of the delivery.

```bash
. tests/stand/p3v/.env.stand && . tests/stand/p3v/panel/panel.sh && panel_init
# 1. three generations of the template, each from a temporary copy of deploy/:
#    {corp1, corp2} (most scenarios), {corp1, corp2, corp3} (S-M14-G1),
#    {corp1, corp2, corpcred} (S-M20-P1, S-M20-R2) — profiles.py --write, then render.py with-vpn-panel --write
# 2. the fresh tree starts with the BASE template (first boot writes the identity marker), then host-prep again:
panel_call 201 create_project "$STAND_PA_BASE_TEMPLATE" "$PANEL_NAMESPACE"
panel_call 201 assign
panel_call 200 configure_row "$(STAND_PA_TEMPLATE="$STAND_PA_BASE_TEMPLATE" row_env_file)" \
    "samba.yml=$STAND_PA_SAMBA_FILE" "bootstrap.json=$STAND_PA_BOOTSTRAP_FILE"
panel_call "201 202" deploy && wait_converged 300                       # -> S-M20-C6 (the client without VPN)
# 3. host-prep once more on the panel tree (with the marker), then the scenarios:
#    S-M15-P1 (the state directory created by the engine — first, on the untouched tree),
#    S-M14-P1, S-M14-P2, S-M20-C1…C8, S-M15-B2 (button, crash), S-M15-B3, S-M14-05,
#    S-M14-G1 (generation {corp1, corp2, corp3}), then the generation with corpcred:
#    S-M20-P1, S-M20-P2, S-M20-R2; S-M20-R1; S-M14-06 (emergency return) last.
```

`row_env_file` (in `scenarios/_lib.sh`) builds the variables of the row from
`.env.stand` for the keys the template declares; `manifest_push` runs the
loader for the manifests; the credentials of `corpcred` go with
`panel-push.py … --driver-config corpcred=tests/stand/p3v/credentials/corpcred.conf
--auth corpcred=$STAND_PA_CRED_AUTH`.

## Scenarios

Form (design 65 §3): header (name, what it proves, reference), preconditions
(a failing one is `PRECONDITION` → `RESULT NOT PROVEN`), steps with an
expectation — `STEP ok|FAIL <n> <what>`, the output of each step is an
evidence file under `$STAND_EVIDENCE/<name>/` — `STEP NOT PROVEN` for a step
that needs a sanction or a real VPN, cleanup in a trap, one final line
`RESULT PASS|FAIL|NOT PROVEN <name>`; exit codes 0 / 1 / 3 as the P3V suite.
Every deploy step waits "applied + degraded by waiting for the code"
(`wait_applied_degraded`: in-sync, applied, exactly the OTP sidecar
unhealthy), enters the code through a real terminal (`_otp_term.py` under a
pseudo-terminal: `docker exec -it` locally, SSH in the Path A stand), and
only then requires `converged`.

```bash
cd tests/stand/p3v && ./scenarios/S-M14-P1.sh          # STAND_DELIVERY of .env.stand selects the stand
```

| Scenario | Delivery | What needs the operator | Stays NOT PROVEN without it |
|---|---|---|---|
| S-M14-P1 | panel | images by digest on the node (`image-refs.sh`) | step (c) if the engine keeps no repository digest for a rebuilt image |
| S-M14-P2 | panel | — | the erased-credential step needs the generation with `corpcred` |
| S-M14-G1 | panel | the template of {corp1, corp2, corp3} | — |
| S-M14-05 | both | — | — |
| S-M14-06 | panel | — | — |
| S-M15-B1 | both | `STAND_ALLOW_DAEMON_RESTART=yes` (restart of the daemon) | the daemon restart; the row step needs the panel delivery |
| S-M15-B2 | both | — | `compose restart` and the solo recreate need the local delivery |
| S-M15-B3 | panel | — | — |
| S-M15-B4 | local | — | — |
| S-M15-B6 | both | `STAND_B6_SECONDS` (default 600 s of load) | — |
| S-M15-B7 | both | the stand's host access for the injection (the state directory of the keeper, `nsenter`) | — |
| S-M15-P1 | panel | a fresh tree; `STAND_PA_FRESH_TREE_A/_B` for step "fresh tree" | the two fresh-tree sub-cases |
| S-M20-C1 | both | the daemon restart for the imitated reboot | the reboot step; the row step needs the panel |
| S-M20-C2, S-M20-C3, S-M20-C4, S-M20-C5, S-M20-C7, S-M20-C8 | both | — | — |
| S-M20-C6 | panel (base template) | — | — |
| S-M20-P1, S-M20-P2, S-M20-R2 | panel | the generation with `corpcred` | — |
| S-M20-R1 | panel | — | — |

`S-M15-B5` (a real reboot of the node) is not a file here: it is a separate
operator's sanction with the criteria of B1. The real driver (the pinned
commit of the one-time-password driver, its prompts on the supervisor's PTY,
detach/reattach/expiry) is stage D, real-env — the stand proves the dummy
profile with `otp: true` only.

**The restart counter is no proof across a start of the daemon.** `RestartCount`
starts from 0 when the daemon starts (measured on the sandbox node,
2026-12-17: 1 after a fall raised by the policy, 0 after `systemctl restart
docker`; 1 → 0 across a reboot of the node): after a restart of the daemon it
compares 0 with 0 and passes always. `S-M15-B1` — and B5 by its criteria —
proves zero restarts of devbox before sshd by the journal since the restart:
the entrypoint reached `starting sshd` exactly once and no run refused or
timed out. The counter is a proof only within one life of the daemon (the
crash cases of `S-M15-B2`, `S-M14-05`, `S-M20-C5`).
