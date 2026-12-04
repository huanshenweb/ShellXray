#!/bin/sh
# 在 LAN 客户端里持续探测：每 0.5 秒记录一行 "<epoch秒> <P|D|F> <ok|FAIL>"
#   P = 经代理节点访问目标站成功(目标站看到的是节点 IP)
#   D = 直连访问目标站成功(代理没生效，但网络通)
#   F = 访问目标站失败(断网 / 黑洞)
#   最后一列是 DNS 解析(经路由器 dnsmasq)是否成功
LOG=${1:-/tmp/probe.log}
: > "$LOG"
while :; do
    ts=$(date +%s)
    out=$(curl -s -m 2 http://149.28.20.200:8080/ 2>/dev/null)
    case "$out" in
        *PROXIED_VIA_XRAY_NODE*) h=P ;;
        *DIRECT_FROM_ROUTER_WAN*) h=D ;;
        *) h=F ;;
    esac
    if nslookup -timeout=1 -retry=0 example.com 192.168.41.1 >/dev/null 2>&1; then d=ok; else d=FAIL; fi
    echo "$ts $h $d" >> "$LOG"
    sleep 0.5
done
