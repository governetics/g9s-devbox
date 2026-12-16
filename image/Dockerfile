# g9s-devbox runtime image, P2: local core + read-only operator probes.
#
# Contract (D-001 (a)/(в)/(г), Amendment A-2, D-002): pinned Debian 13 slim
# base by digest, exact package pins measured on the base (session
# 261117-01), tini -g as PID 1, root bootstrap entrypoint, foreground sshd.
# P2 adds ONLY the operator entrypoints (read-only probe + bounded-write
# git smoke) copied INTO the image (the product repo is not mounted into
# devbox):
#   - /usr/local/bin/devbox-remote-probe  (read-only environment probe)
#   - /usr/local/bin/devbox-git-smoke     (bounded-write git smoke)
# Agent software is client/vendor-managed and stays OUT of the image
# (Amendment A-2): the agent extensions and the standalone agent CLIs are
# installed AFTER the first connect into the persistent home, per the
# documented one-time install (docs/runbooks/p2-vscode-agents.md). The
# image therefore contains NO standalone claude/opencode binaries, NO
# extension manifest, NO convergence runner, and NO update-off contracts:
# no managed-settings.json, no /etc/opencode/opencode.json, no
# OPENCODE_DISABLE_AUTOUPDATE. The P1 `curl` and `ca-certificates` pins
# REMAIN on purpose: the documented one-time install downloads the agent
# software from inside the container into the persistent home and needs
# them; the libstdc++6 pin stays as the runtime baseline for those
# client-installed CLIs. The image still contains NO VS Code Server
# (client-installed on first desktop connect), NO SFTPGo/Samba (siblings,
# P3), NO supervisor, NO Node.js runtime, and it never ships its own
# `code` executable (the CLI comes from the client-installed server).
# Workspace baseline (v0.2.0): `jq` and `python3` are pinned Debian packages
# of the base layer — the shared runtime of the workspace harness (hooks
# parse tool JSON with jq, a few measure with python3). They are ordinary
# system utilities, not agent software: Amendment A-2 is untouched. Versioned
# project toolchains (Node.js, JDK, Maven) do NOT belong here: they stay out
# of the image and are a separate decision per workspace.
# P3V adds one file for the VPN variants: /usr/local/bin/g9s-vpn, the control
# client of the dev user's terminal (the base layer's Python standard library
# only, no third-party dependency). It is a user command, not agent software:
# Amendment A-2 is untouched.
# Persistent state lives only in the bind mount, not in named volumes or
# image layers.

# FROM pins the multi-arch INDEX digest of debian:13-slim (a72b4433...);
# its linux/amd64 child manifest is
# sha256:7378260c0a098d27ac206225db5e7d92b8c7c84ea7afccc86eeb513756bbd392
# (measured). A tag move cannot change which manifest list this build
# starts from.
FROM debian:13-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2

ENV DEBIAN_FRONTEND=noninteractive

# Exact pins agreed for P1 (apt candidates measured on this exact digest).
# openssh-server needs a client for key handling; `curl` and
# `ca-certificates` stay for the documented one-time agent install into
# the persistent home; libstdc++6 is pinned as the runtime baseline of the
# client-installed agent CLIs. apt fails the build when any pin is gone.
# The two workspace-baseline pins (jq, python3) were measured on the same
# digest for v0.2.0; python3 pulls the standard library of its own version.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssh-server=1:10.0p1-7+deb13u4 \
        openssh-client=1:10.0p1-7+deb13u4 \
        tini=0.19.0-3+b8 \
        git=1:2.47.3-0+deb13u1 \
        curl=8.14.1-2+deb13u7 \
        ca-certificates=20250419+deb13u1 \
        iproute2=6.15.0-1 \
        libstdc++6=14.2.0-19 \
        jq=1.7.1-6+deb13u4 \
        python3=3.13.5-1 \
    && rm -rf /var/lib/apt/lists/*

# sshd config: key-only `dev`, central authorized_keys, internal-sftp,
# root/password/kbd-interactive denied (see image/sshd_config).
COPY image/sshd_config /etc/ssh/sshd_config

# Root bootstrap + healthcheck. The entrypoint validates state/identity and
# execs sshd; it never regenerates host keys when the identity marker
# exists (seed-only host keys, D-002 (g)).
COPY image/entrypoint.sh /usr/local/bin/devbox-entrypoint.sh
COPY image/healthcheck.sh /usr/local/bin/devbox-healthcheck.sh
RUN chmod 0755 /usr/local/bin/devbox-entrypoint.sh /usr/local/bin/devbox-healthcheck.sh \
    && chmod 0644 /etc/ssh/sshd_config

# ---------------------------------------------------------------------------
# P2: operator entrypoints (read-only probe + bounded-write git smoke).
# Root-owned, executable, no agent software, no update-off contracts
# (Amendment A-2).
# ---------------------------------------------------------------------------

COPY scripts/p2-remote-probe.sh /usr/local/bin/devbox-remote-probe
COPY scripts/p2-git-smoke.sh /usr/local/bin/devbox-git-smoke
RUN chmod 0755 /usr/local/bin/devbox-remote-probe /usr/local/bin/devbox-git-smoke

# ---------------------------------------------------------------------------
# P3V: the VPN control client of the dev user's terminal (Amendment A-7).
# Root-owned, executable, standard library only. It runs as the unprivileged
# user and makes outgoing TCP connections to the router's control point; no
# privilege is added inside the container (D-001). Its configuration file
# /etc/g9s-devbox/vpn.conf is materialized by the entrypoint of the with-vpn
# variants, never baked into an image layer.
# ---------------------------------------------------------------------------

COPY image/vpn-client/g9s-vpn /usr/local/bin/g9s-vpn
RUN chmod 0755 /usr/local/bin/g9s-vpn

# tini -g as PID 1: signal reaping and process-group kill for the sshd
# tree. No CMD: the entrypoint ends with `exec /usr/sbin/sshd -D -e`.
ENTRYPOINT ["/usr/bin/tini", "-g", "--", "/usr/local/bin/devbox-entrypoint.sh"]
