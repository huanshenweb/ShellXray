#!/bin/sh
set -e

mkdir -p /data/ShellXray/scripts /tmp/ShellXray /tmp/dnsmasq.d /tmp/hosts

# Seed xray-core & geo assets into /tmp/ShellXray (mimicking RAM disk runtime on Xiaomi router)
if [ ! -x /tmp/ShellXray/xray ]; then
    cp -f /opt/xray-seed/xray /tmp/ShellXray/xray
    cp -f /opt/xray-seed/geoip.dat /tmp/ShellXray/geoip.dat
    cp -f /opt/xray-seed/geosite.dat /tmp/ShellXray/geosite.dat
    chmod +x /tmp/ShellXray/xray
fi
cp -f /opt/shellxray-scripts/*.sh /data/ShellXray/scripts/
chmod +x /data/ShellXray/scripts/*.sh

# Always sync image-bundled shellxray binary into persistent /data/ShellXray on container boot
if [ -x /opt/shellxray-seed/shellxray ]; then
    cp -f /opt/shellxray-seed/shellxray /data/ShellXray/shellxray.new
    chmod +x /data/ShellXray/shellxray.new
    mv -f /data/ShellXray/shellxray.new /data/ShellXray/shellxray
fi

# Identify LAN (192.168.31.1) and WAN (149.28.10.2) interfaces dynamically
LAN_IF=$(ip -o -4 addr show | awk '$4 ~ /^192\.168\.31\./ {print $2; exit}')
WAN_IF=$(ip -o -4 addr show | awk '$4 ~ /^149\.28\.10\./ {print $2; exit}')
echo "[router] Detected LAN_IF=${LAN_IF:-eth1}, WAN_IF=${WAN_IF:-eth0}"

# Ensure default route goes out WAN gateway (149.28.10.1)
ip route del default 2>/dev/null || true
ip route add default via 149.28.10.1 dev "${WAN_IF:-eth0}"

# Enable NAT MASQUERADE for LAN -> WAN (standard home router NAT)
iptables -t nat -C POSTROUTING -o "${WAN_IF:-eth0}" -j MASQUERADE 2>/dev/null || \
    iptables -t nat -A POSTROUTING -o "${WAN_IF:-eth0}" -j MASQUERADE

# Replicate Xiaomi RB06 exact DNS layout:
# - /tmp/resolv.conf.auto holds WAN upstream resolvers
# - /etc/resolv.conf points to local dnsmasq (127.0.0.1)
# - /tmp/hosts holds miwifi.com & www.miwifi.com local records
# - dnsmasq runs with `all-servers`, `resolv-file=/tmp/resolv.conf.auto`, `conf-dir=/tmp/dnsmasq.d`
cat <<EOF >/tmp/resolv.conf.auto
# Interface wan
nameserver 127.0.0.11
nameserver 223.5.5.5
EOF

echo "192.168.31.1 miwifi.com" >/tmp/hosts/miwifi.com
echo "192.168.31.1 www.miwifi.com" >/tmp/hosts/www.miwifi.com

cat <<EOF >/etc/dnsmasq.conf
user=root
port=53
all-servers
local=/lan/
addn-hosts=/tmp/hosts
dhcp-leasefile=/tmp/dhcp.leases
resolv-file=/tmp/resolv.conf.auto
address=/XiaoQiang/192.168.31.1
address=/test-target.lan/149.28.10.200
conf-dir=/tmp/dnsmasq.d
EOF

# Point router's own libc resolver at local dnsmasq (127.0.0.1) just like OpenWrt/MiWiFi!
printf "nameserver 127.0.0.1\n" >/etc/resolv.conf

# Seed realistic DHCP lease file for LAN client discovery in Web UI
touch /tmp/dhcp.leases

dnsmasq

# Start independent Fail-Open watchdog daemon in background
/data/ShellXray/scripts/watchdog.sh daemon &

echo "[router] Soft-router gateway ready on 192.168.31.1!"

# Supervise shellxray binary (allows hot-replacing /data/ShellXray/shellxray during dev)
while true; do
    if [ -x /data/ShellXray/shellxray ]; then
        echo "[router] Starting /data/ShellXray/shellxray..."
        /data/ShellXray/shellxray \
            --listen 0.0.0.0:8090 \
            --lan-iface "${LAN_IF:-eth1}" \
            --data-dir /data/ShellXray \
            --tmp-dir /tmp/ShellXray || true
        sleep 1
    else
        sleep 2
    fi
done
