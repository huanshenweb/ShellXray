#!/bin/sh
# ShellXray 独立 Fail-Open 看门狗 (BusyBox v1.25+ ash 兼容)
#
# 与面板(shellxray)、Xray 核心完全独立运行：
#   daemon    守护进程，每 3 秒检查一次(由 firewall_include.sh 拉起，单实例)
#   cron      每分钟一次的备份检查(crontab 调用)：除了做一次检查，还会把挂掉的面板 / 守护进程重新拉起来
#   fail-open 立即摘除全部透明代理规则，恢复全屋直连
#   (无参数)  只做一次检查
#
# 代理标记文件 /tmp/ShellXray/proxy.enabled 存在时，校验 Xray 进程存活且 TPROXY 端口处于 LISTEN(0A)。
# 连续 MAX_FAILS 次失败 => 摘除 PREROUTING/FORWARD 钩子、策略路由、dnsmasq 接管配置并重启 dnsmasq，
# 局域网立即恢复直连上网(Fail-Open)。

DATA_DIR="${SHELLXRAY_DATA_DIR:-/data/ShellXray}"
TMP_DIR="${SHELLXRAY_TMP_DIR:-/tmp/ShellXray}"
STATE_FILE="$TMP_DIR/proxy.enabled"
FAIL_COUNT_FILE="$TMP_DIR/watchdog.fails"
CIRCUIT_FILE="$TMP_DIR/circuit_open"
PID_FILE="$TMP_DIR/watchdog.pid"
MAX_FAILS=2

IPT="iptables"
command -v iptables-legacy >/dev/null 2>&1 && IPT="iptables-legacy"
IP6T="ip6tables"
command -v ip6tables-legacy >/dev/null 2>&1 && IP6T="ip6tables-legacy"

# 追加一行日志(/tmp 内存盘，超过 200 行自动裁剪，不写闪存)
wlog() {
    mkdir -p "$TMP_DIR" 2>/dev/null
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >> "$TMP_DIR/watchdog.log" 2>/dev/null
    N=$(wc -l < "$TMP_DIR/watchdog.log" 2>/dev/null || echo 0)
    if [ "${N:-0}" -gt 200 ] 2>/dev/null; then
        tail -n 100 "$TMP_DIR/watchdog.log" > "$TMP_DIR/watchdog.log.tmp" 2>/dev/null \
            && mv -f "$TMP_DIR/watchdog.log.tmp" "$TMP_DIR/watchdog.log"
    fi
}

dnsmasq_alive() {
    pidof dnsmasq >/dev/null 2>&1
}

restart_dnsmasq() {
    # 注意：dnsmasq 收到 SIGHUP 只会重读 hosts，不会重读 conf-dir 里的 server= 规则！
    # 必须真正重启，删除 /tmp/dnsmasq.d/shellxray.conf 后局域网才会立刻恢复走 WAN DNS。
    if [ -x /etc/init.d/dnsmasq ]; then
        /etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
        for _ in 1 2 3 4 5; do
            dnsmasq_alive && return 0
            sleep 1
        done
        # init 脚本没能把它拉起来：再 start 一次——局域网不能没有 DNS
        /etc/init.d/dnsmasq start >/dev/null 2>&1 || true
        sleep 1
        dnsmasq_alive && return 0
    fi
    if command -v dnsmasq >/dev/null 2>&1; then
        killall dnsmasq >/dev/null 2>&1 || true
        for _ in 1 2 3 4 5; do
            dnsmasq_alive || break
            sleep 1
        done
        dnsmasq >/dev/null 2>&1 || true
    fi
}

fail_open() {
    logger -t ShellXray "CRITICAL: xray unreachable, triggering FAIL-OPEN to restore direct internet!" 2>/dev/null || true
    wlog "FAIL-OPEN triggered by watchdog"

    # 1. 立即摘掉 IPv4 mangle / filter 的跳转
    while $IPT -t mangle -D PREROUTING -j SHELLXRAY_PRE 2>/dev/null; do :; done
    while $IPT -t mangle -D PREROUTING -p tcp -m socket --transparent -j SHELLXRAY_DIVERT 2>/dev/null; do :; done
    while $IPT -t mangle -D PREROUTING -p udp -m socket --transparent -j SHELLXRAY_DIVERT 2>/dev/null; do :; done
    while $IPT -t filter -D FORWARD -j SHELLXRAY_FWD 2>/dev/null; do :; done
    while $IPT -t filter -D INPUT -j SHELLXRAY_IN 2>/dev/null; do :; done

    # 2. 摘掉 IPv6 防泄漏 / 入站防护跳转
    while $IP6T -t filter -D FORWARD -j SHELLXRAY6_FWD 2>/dev/null; do :; done
    while $IP6T -t filter -D INPUT -j SHELLXRAY6_IN 2>/dev/null; do :; done

    # 3. 删除策略路由
    while ip rule del fwmark 0x197/0xfff lookup 197 2>/dev/null; do :; done

    # 规则已经摘除：先把状态落定，再去重启 dnsmasq(可能要好几秒)。
    # 这样守护进程与 cron 同时触发时，后到的那个看到标记文件已不存在，不会重复执行第二轮。
    rm -f "$STATE_FILE" "$FAIL_COUNT_FILE"
    touch "$CIRCUIT_FILE"

    # 4. 恢复 dnsmasq 到纯 WAN DNS
    if [ -f /tmp/dnsmasq.d/shellxray.conf ]; then
        rm -f /tmp/dnsmasq.d/shellxray.conf
        restart_dnsmasq
    fi
}

check_once() {
    # 只有代理被标记为启用时才守护
    [ -f "$STATE_FILE" ] || { rm -f "$FAIL_COUNT_FILE"; return 0; }

    TPROXY_PORT=$(cat "$STATE_FILE" 2>/dev/null)
    case "$TPROXY_PORT" in
        ''|*[!0-9]*) TPROXY_PORT=12345 ;;
    esac

    # 同时检查 xray 进程存活 与 TPROXY 端口处于 LISTEN(0A) 状态(/proc/net/tcp、tcp6)
    HEX_PORT=$(printf "%04X" "$TPROXY_PORT")
    if pidof xray >/dev/null 2>&1 && grep -Eqi ":${HEX_PORT} 0+:0000 0A " /proc/net/tcp /proc/net/tcp6 2>/dev/null; then
        rm -f "$FAIL_COUNT_FILE"
        return 0
    fi

    FAILS=0
    [ -f "$FAIL_COUNT_FILE" ] && FAILS=$(cat "$FAIL_COUNT_FILE" 2>/dev/null || echo 0)
    case "$FAILS" in
        ''|*[!0-9]*) FAILS=0 ;;
    esac
    FAILS=$((FAILS + 1))
    echo "$FAILS" > "$FAIL_COUNT_FILE"

    if [ "$FAILS" -ge "$MAX_FAILS" ]; then
        fail_open
    fi
}

daemon_alive() {
    [ -f "$PID_FILE" ] || return 1
    OLD_PID=$(cat "$PID_FILE" 2>/dev/null)
    [ -n "$OLD_PID" ] && [ -r "/proc/$OLD_PID/cmdline" ] \
        && tr '\0' ' ' < "/proc/$OLD_PID/cmdline" | grep -q "watchdog.sh"
}

# 面板或守护进程挂了就重新拉起(仅正式安装的 cron 模式使用)。
#  - 面板挂掉时 Xray 仍在独立运行，网络不受影响；但自愈、防火墙补回都依赖面板，所以要尽快拉起；
#  - 创建 /data/ShellXray/panel.disabled 可以让它不再自动拉起面板(调试 / 手动停用时用)；
#  - 崩溃循环保护：5 分钟内已经拉起 5 次，说明面板一启动就崩，继续拉起只会让网络反复抖动，先停手。
ensure_alive() {
    [ -e "$DATA_DIR/panel.disabled" ] && return 0
    [ -x "$DATA_DIR/shellxray" ] && [ -x "$DATA_DIR/scripts/firewall_include.sh" ] || return 0

    NEED=0
    pidof shellxray >/dev/null 2>&1 || NEED=1
    daemon_alive || NEED=1
    [ "$NEED" = 1 ] || return 0

    NOW=$(date +%s)
    STARTS_FILE="$TMP_DIR/panel.starts"
    RECENT=0
    if [ -f "$STARTS_FILE" ]; then
        while read -r T; do
            case "$T" in
                ''|*[!0-9]*) continue ;;
            esac
            [ $((NOW - T)) -lt 300 ] && RECENT=$((RECENT + 1))
        done < "$STARTS_FILE"
    fi
    if [ "$RECENT" -ge 5 ]; then
        return 0
    fi

    echo "$NOW" >> "$STARTS_FILE"
    tail -n 10 "$STARTS_FILE" > "$STARTS_FILE.tmp" 2>/dev/null && mv -f "$STARTS_FILE.tmp" "$STARTS_FILE"
    wlog "面板或看门狗守护进程不在运行，重新拉起"
    "$DATA_DIR/scripts/firewall_include.sh" >/dev/null 2>&1
}

case "$1" in
    daemon)
        mkdir -p "$TMP_DIR"
        # 单实例：已有存活的守护进程就直接退出
        if daemon_alive; then
            exit 0
        fi
        echo "$$" > "$PID_FILE"
        trap 'rm -f "$PID_FILE"; exit 0' INT TERM EXIT
        while true; do
            check_once
            sleep 3
        done
        ;;
    cron)
        check_once
        ensure_alive
        ;;
    fail-open)
        fail_open
        ;;
    *)
        check_once
        ;;
esac
