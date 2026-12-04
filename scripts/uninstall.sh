#!/bin/sh
# ShellXray Clean Uninstaller (BusyBox v1.25+ ash compatible)
# 顺序很重要：先撤掉所有「会把面板重新拉起来」的东西(cron / firewall include / 看门狗守护进程)，
# 再停进程、摘规则，最后才删文件；否则 cron 可能在卸载中途又把面板启动起来。
set -e

IPT="iptables"
command -v iptables-legacy >/dev/null 2>&1 && IPT="iptables-legacy"
IP6T="ip6tables"
command -v ip6tables-legacy >/dev/null 2>&1 && IP6T="ip6tables-legacy"

echo "[ShellXray] Disabling auto-start (cron / firewall include)..."
touch /data/ShellXray/panel.disabled 2>/dev/null || true
if [ -f /etc/crontabs/root ]; then
    sed -i '/ShellXray/d' /etc/crontabs/root 2>/dev/null || true
    /etc/init.d/cron restart 2>/dev/null || true
fi
if command -v uci >/dev/null 2>&1; then
    uci delete firewall.ShellXray 2>/dev/null && uci commit firewall || true
fi

echo "[ShellXray] Stopping processes..."
rm -f /tmp/ShellXray/proxy.enabled
if [ -f /tmp/ShellXray/watchdog.pid ]; then
    kill "$(cat /tmp/ShellXray/watchdog.pid 2>/dev/null)" 2>/dev/null || true
fi
# 面板收到 SIGTERM 会先摘规则再停 Xray；稍等它退出，超时再强杀
killall shellxray 2>/dev/null || true
for _ in 1 2 3 4 5; do
    pidof shellxray >/dev/null 2>&1 || break
    sleep 1
done
killall -9 shellxray 2>/dev/null || true
killall xray 2>/dev/null || true

echo "[ShellXray] Removing firewall hooks and policy routing..."
while $IPT -t mangle -D PREROUTING -j SHELLXRAY_PRE 2>/dev/null; do :; done
while $IPT -t mangle -D PREROUTING -p tcp -m socket --transparent -j SHELLXRAY_DIVERT 2>/dev/null; do :; done
while $IPT -t mangle -D PREROUTING -p udp -m socket --transparent -j SHELLXRAY_DIVERT 2>/dev/null; do :; done
while $IPT -t filter -D FORWARD -j SHELLXRAY_FWD 2>/dev/null; do :; done
while $IPT -t filter -D INPUT -j SHELLXRAY_IN 2>/dev/null; do :; done
$IPT -t mangle -F SHELLXRAY_PRE 2>/dev/null || true
$IPT -t mangle -X SHELLXRAY_PRE 2>/dev/null || true
$IPT -t mangle -F SHELLXRAY_DIVERT 2>/dev/null || true
$IPT -t mangle -X SHELLXRAY_DIVERT 2>/dev/null || true
$IPT -t filter -F SHELLXRAY_FWD 2>/dev/null || true
$IPT -t filter -X SHELLXRAY_FWD 2>/dev/null || true
$IPT -t filter -F SHELLXRAY_IN 2>/dev/null || true
$IPT -t filter -X SHELLXRAY_IN 2>/dev/null || true

while $IP6T -t filter -D FORWARD -j SHELLXRAY6_FWD 2>/dev/null; do :; done
while $IP6T -t filter -D INPUT -j SHELLXRAY6_IN 2>/dev/null; do :; done
$IP6T -t filter -F SHELLXRAY6_FWD 2>/dev/null || true
$IP6T -t filter -X SHELLXRAY6_FWD 2>/dev/null || true
$IP6T -t filter -F SHELLXRAY6_IN 2>/dev/null || true
$IP6T -t filter -X SHELLXRAY6_IN 2>/dev/null || true

while ip rule del fwmark 0x197/0xfff lookup 197 2>/dev/null; do :; done
ip route flush table 197 2>/dev/null || true

ipset destroy shellxray_bypass4 2>/dev/null || true
ipset destroy shellxray_cn4 2>/dev/null || true

if [ -f /tmp/dnsmasq.d/shellxray.conf ]; then
    rm -f /tmp/dnsmasq.d/shellxray.conf
    if [ -x /etc/init.d/dnsmasq ]; then
        /etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
        # 局域网不能没有 DNS：重启后确认 dnsmasq 在运行，不在就再 start 一次
        sleep 1
        pidof dnsmasq >/dev/null 2>&1 || /etc/init.d/dnsmasq start >/dev/null 2>&1 || true
    elif command -v dnsmasq >/dev/null 2>&1; then
        killall dnsmasq >/dev/null 2>&1 || true
        sleep 1
        dnsmasq >/dev/null 2>&1 || true
    fi
fi

rm -rf /tmp/ShellXray /data/ShellXray
echo "[ShellXray] Uninstalled cleanly."
