#!/bin/sh
# 实验室路由器入口(基于 docker/router/entrypoint.sh)：网段改为 192.168.41.0/24 + 149.28.20.0/24，
# 与用户正在运行的 shellxray-* 容器完全隔离；并新增两种启动模式：
#   LAB_MODE=dev      (默认) 容器自带守护循环启动面板，监听 0.0.0.0:8090，便于从宿主机浏览器访问
#   LAB_MODE=install  完全照真机方式部署：install_xiaomi.sh + cron + firewall include，
#                     LAN 网卡改名为 br-lan，面板默认只监听 LAN IPv4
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
sed -i 's/\r$//' /data/ShellXray/scripts/*.sh
chmod +x /data/ShellXray/scripts/*.sh

# Always sync lab-bundled shellxray binary into persistent /data/ShellXray on container boot
if [ -f /opt/shellxray-seed/shellxray ]; then
    cp -f /opt/shellxray-seed/shellxray /data/ShellXray/shellxray.new
    chmod +x /data/ShellXray/shellxray.new
    mv -f /data/ShellXray/shellxray.new /data/ShellXray/shellxray
fi

# Identify LAN (192.168.41.1) and WAN (149.28.20.2) interfaces dynamically
LAN_IF=$(ip -o -4 addr show | awk '$4 ~ /^192\.168\.41\./ {print $2; exit}')
WAN_IF=$(ip -o -4 addr show | awk '$4 ~ /^149\.28\.20\./ {print $2; exit}')
echo "[router] Detected LAN_IF=${LAN_IF:-eth1}, WAN_IF=${WAN_IF:-eth0}"

# 真机的 LAN 桥叫 br-lan，include / 安装脚本都写死了这个名字：install 模式下把 LAN 网卡改名以便原样验证
if [ "${LAB_MODE:-dev}" = "install" ] && [ -n "$LAN_IF" ] && [ "$LAN_IF" != "br-lan" ]; then
    LAN_CIDR=$(ip -o -4 addr show dev "$LAN_IF" | awk '{print $4; exit}')
    ip link set "$LAN_IF" down
    ip link set "$LAN_IF" name br-lan
    ip link set br-lan up
    ip addr show dev br-lan | grep -q "inet " || ip addr add "$LAN_CIDR" dev br-lan
    LAN_IF=br-lan
    echo "[router] LAN interface renamed to br-lan ($LAN_CIDR)"
fi

# Ensure default route goes out WAN gateway (149.28.20.1)
ip route del default 2>/dev/null || true
ip route add default via 149.28.20.1 dev "${WAN_IF:-eth0}"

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

echo "192.168.41.1 miwifi.com" >/tmp/hosts/miwifi.com
echo "192.168.41.1 www.miwifi.com" >/tmp/hosts/www.miwifi.com

cat <<EOF >/etc/dnsmasq.conf
user=root
port=53
all-servers
local=/lan/
addn-hosts=/tmp/hosts
dhcp-leasefile=/tmp/dhcp.leases
resolv-file=/tmp/resolv.conf.auto
address=/XiaoQiang/192.168.41.1
address=/test-target.lan/149.28.20.200
conf-dir=/tmp/dnsmasq.d
EOF

# OpenWrt 风格的 init 脚本：真机上 watchdog / 面板都是通过 /etc/init.d/dnsmasq restart 重启它
mkdir -p /etc/init.d
cat <<'EOF' >/etc/init.d/dnsmasq
#!/bin/sh
# Lab stand-in for OpenWrt's procd init script (restart = stop + start).
# 注意：这个脚本文件名本身就叫 dnsmasq，`killall dnsmasq` / `pidof dnsmasq` 会把脚本进程自己也算进去，
# 所以必须排除自己($$)，并且 restart 不能再递归调用 "$0"。
stop_dnsmasq() {
    for p in $(pidof dnsmasq); do
        [ "$p" = "$$" ] || kill "$p" 2>/dev/null
    done
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        alive=0
        for p in $(pidof dnsmasq); do
            [ "$p" = "$$" ] || alive=1
        done
        [ "$alive" = 0 ] && break
        sleep 0.2
    done
}
case "$1" in
    stop) stop_dnsmasq ;;
    start) dnsmasq ;;
    restart) stop_dnsmasq; dnsmasq ;;
esac
exit 0
EOF
chmod +x /etc/init.d/dnsmasq

# Point router's own libc resolver at local dnsmasq (127.0.0.1) just like OpenWrt/MiWiFi!
printf "nameserver 127.0.0.1\n" >/etc/resolv.conf

# Seed realistic DHCP lease file for LAN client discovery in Web UI
touch /tmp/dhcp.leases

dnsmasq

if [ "${LAB_MODE:-dev}" = "install" ]; then
    # ---- 真机部署流程：和用户在路由器上执行的完全一致 ----
    mkdir -p /etc/crontabs && touch /etc/crontabs/root
    crond -b -L /dev/null -c /etc/crontabs
    sh /data/ShellXray/scripts/install_xiaomi.sh
    echo "[router] install-mode ready on 192.168.41.1 (panel started by firewall_include.sh, supervised by cron)"
    exec sleep infinity
fi

# ---- dev 模式：容器自带守护循环 ----
/data/ShellXray/scripts/watchdog.sh daemon &

echo "[router] Soft-router gateway ready on 192.168.41.1!"

# Supervise shellxray binary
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
