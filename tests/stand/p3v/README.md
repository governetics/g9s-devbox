# P3V test stand — files

Test rigging of phase P3V, not a deployment variant. The stand is a temporary
clone of the repository on the node, with its own compose project, its own host
tree and dummy-driver profiles; the working installation on the same node is
never touched.

| File | Role |
|---|---|
| `profiles/corp1.yaml`, `profiles/corp2.yaml` | profiles A and B, `kind: dummy`; replace `deploy/vpn/profiles/` of the stand clone with this directory — the compose generator reads them here, and they are what the blind transfer delivers to the bundle as `manifests/<id>.yaml` |
| `extra/corp3.yaml` | profile C — added by scenario S-M14-02 while A and B run; kept outside `profiles/` on purpose |
| `compose.stand.yml` | second `-f` file: resets the published endpoints of `devbox`, `sftpgo`, `samba` |
| `env.stand.example` | operator inputs of the stand (copy to `.env.stand` next to it, gitignored; the example itself is tracked — the `.env.*` ignore rule would hide it) |

Sequence (from the root of the stand clone, names from `env.stand.example`).
The bundle layout is the product's: `services/vpn/manifests/<id>.yaml` is the
set every consumer mounts, `services/vpn/<id>/driver/` holds the driver config
and credentials of one profile (a dummy profile has neither).

```bash
sudo scripts/host-prep.sh --path /var/lib/g9s-devbox-stand --uid 1000 --gid 1000   # first boot of the stand devbox
# ... identity marker appears, then:
sudo scripts/host-prep.sh --path /var/lib/g9s-devbox-stand --uid 1000 --gid 1000 \
     --with-vpn --vpn-profile corp1 --vpn-profile corp2 --project g9s-p3v-stand   # NOT READY until the manifests arrive
cp -R tests/stand/p3v/profiles/. deploy/vpn/profiles/
python3 deploy/vpn/profiles.py --write && python3 deploy/render.py with-vpn --write
python3 deploy/vpn/validate.py --profiles-dir deploy/vpn/profiles --transit-subnet 100.100.200.0/24
for p in corp1 corp2; do
  python3 deploy/vpn/bundle.py push --node <stand-node> --repo-on-node <stand clone on the node> \
    --host-path /var/lib/g9s-devbox-stand --profile $p --slot manifest --source deploy/vpn/profiles/$p.yaml   # MATCH
done
sudo scripts/host-prep.sh --path /var/lib/g9s-devbox-stand --uid 1000 --gid 1000 \
     --with-vpn --vpn-profile corp1 --vpn-profile corp2 --project g9s-p3v-stand   # READY
docker compose -p g9s-p3v-stand --env-file tests/stand/p3v/.env.stand \
  -f deploy/compose.vpn.yml -f tests/stand/p3v/compose.stand.yml config   # zero published ports — the evidence
```

Scenario scripts are not written yet: they follow the integration of the
packages.
