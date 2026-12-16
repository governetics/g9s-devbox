set -u
apk add --no-cache nftables iproute2 > /tmp/apk.log 2>&1 || { cat /tmp/apk.log; exit 1; }
echo "== versions"; cat /etc/alpine-release; apk info -v nftables iproute2; nft --version; ip -V
cat > /tmp/ssh.nft <<'NFT'
destroy table inet g9s_ssh_return
table inet g9s_ssh_return {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    iifname "eth0" tcp dport 22 ct state new ct mark set 0x5348
  }
  chain output {
    type route hook output priority mangle; policy accept;
    ct mark 0x5348 meta mark set ct mark
  }
}
NFT
cat > /tmp/probe.nft <<'NFT'
destroy table inet g9s_probe
table inet g9s_probe {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    iifname "g9sprobe0" tcp dport 22 ct state new ct mark set 0x5349
  }
  chain output {
    type route hook output priority mangle; policy accept;
    ct mark 0x5349 meta mark set ct mark
  }
}
NFT
echo "== nft -f ssh (table absent: destroy + create in one batch)"; nft -f /tmp/ssh.nft; echo "rc=$?"
echo "== nft -f ssh (table present: destroy + create in one batch)"; nft -f /tmp/ssh.nft; echo "rc=$?"
echo "== BEGIN nft list table inet g9s_ssh_return"; nft list table inet g9s_ssh_return; echo "== END"
echo "== BEGIN nft -j list table inet g9s_ssh_return"; nft -j list table inet g9s_ssh_return; echo "== END"
echo "== BEGIN nft -j list tables (ssh table present)"; nft -j list tables; echo "== END"
nft destroy table inet g9s_ssh_return; echo "destroy rc=$?"
echo "== BEGIN nft -j list tables (none)"; nft -j list tables; echo "== END"
nft destroy table inet g9s_ssh_return; echo "destroy-absent rc=$?"
nft list table inet g9s_ssh_return; echo "list-absent rc=$?"
echo "== probe batch"; nft -f /tmp/probe.nft; echo "rc=$?"
echo "== BEGIN nft list table inet g9s_probe"; nft list table inet g9s_probe; echo "== END"
echo "== BEGIN nft -j list table inet g9s_probe"; nft -j list table inet g9s_probe; echo "== END"
echo "== BEGIN nft -j list tables (probe only)"; nft -j list tables; echo "== END"
nft destroy table inet g9s_probe; echo "probe destroy rc=$?"
ip link set lo up 2>/dev/null; true
echo "== ip -4 addr show eth0 (head)"; ip -4 addr show eth0 | head -4
echo "== BEGIN ip -4 route show"; ip -4 route show; echo "== END"
GW=$(ip -4 route show default | awk '{print $3}')
echo "GW=$GW"
ip rule add pref 5349 fwmark 0x5349/0xffffffff lookup main; echo "probe rule add rc=$?"
echo "== BEGIN ip rule show (probe rule)"; ip rule show; echo "== END"
ip rule del pref 5349; echo "probe rule del rc=$?"
ip rule add pref 100 fwmark 0x5348/0xffffffff lookup 5348; echo "rule 100 add rc=$?"
echo "== BEGIN ip rule"; ip rule; echo "== END"
ip rule del pref 101; echo "rule del absent rc=$?"
ip route replace default via $GW dev eth0 table 5348; echo "table route rc=$?"
echo "== BEGIN ip route show table 5348"; ip route show table 5348; echo "== END"
echo "== BEGIN ip -4 route show default"; ip -4 route show default; echo "== END"
echo "== od of default line"; ip -4 route show default | od -c | head -3
echo "== BEGIN ip -6 route show default"; ip -6 route show default; echo "rc=$? == END"
echo "== BEGIN ip route get 192.0.2.1"; ip route get 192.0.2.1; echo "== END"
echo "== BEGIN ip route get 192.0.2.1 mark 0x5348"; ip route get 192.0.2.1 mark 0x5348; echo "== END"
echo "== BEGIN ip route get GW"; ip route get $GW; echo "== END"
ip route flush table 5348; echo "flush rc=$?"
echo "== BEGIN ip route get 192.0.2.1 mark 0x5348 (table 5348 empty)"; ip route get 192.0.2.1 mark 0x5348; echo "== END"
echo "== BEGIN ip route show table 5348 (flushed)"; ip route show table 5348; echo "rc=$? == END"
ip route replace default via $GW dev eth0; echo "restore rc=$?"
echo "== BEGIN ip -4 route show default (restored)"; ip -4 route show default; echo "== END"
