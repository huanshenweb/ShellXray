#!/bin/sh
set -e

# Point default gateway strictly to soft-router container (192.168.31.1)
ip route del default 2>/dev/null || true
ip route add default via 192.168.31.1

# Point DNS resolver strictly to soft-router dnsmasq (192.168.31.1)
cat <<EOF >/etc/resolv.conf
nameserver 192.168.31.1
EOF

# Warm ARP entry on router
ping -c 1 -W 1 192.168.31.1 >/dev/null 2>&1 || true

echo "[client] LAN client (192.168.31.100) ready -> gateway & DNS = 192.168.31.1"
exec sleep infinity
