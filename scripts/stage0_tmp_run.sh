#!/bin/sh
# ShellXray Stage-0 Zero-Risk RAM-Disk (/tmp) Runner for Xiaomi Router
# - Writes ZERO bytes to /data flash
# - Modifies ZERO autostart / uci / crontab files
# - Power-cycling / rebooting the router wipes /tmp and restores 100% original state!
set -e

BASE_DIR="/tmp/ShellXray"
DATA_DIR="$BASE_DIR/data"
RUN_DIR="$BASE_DIR"

case "${1:-start}" in
    stop)
        echo "[Stage0] Stopping RAM-only ShellXray & restoring direct network..."
        rm -f "$RUN_DIR/proxy.enabled"
        if [ -f "$RUN_DIR/watchdog.pid" ]; then
            kill "$(cat "$RUN_DIR/watchdog.pid" 2>/dev/null)" 2>/dev/null || true
        fi
        killall shellxray 2>/dev/null || true
        killall xray 2>/dev/null || true
        SHELLXRAY_DATA_DIR="$DATA_DIR" SHELLXRAY_TMP_DIR="$RUN_DIR" "$BASE_DIR/watchdog.sh" fail-open 2>/dev/null || true
        rm -f "$RUN_DIR/circuit_open"
        echo "[Stage0] Stopped cleanly. Router is 100% back to direct mode."
        ;;
    start|*)
        mkdir -p "$DATA_DIR" "$RUN_DIR"
        chmod +x "$BASE_DIR/shellxray" "$BASE_DIR/watchdog.sh" 2>/dev/null || true
        [ -f "$BASE_DIR/xray" ] && chmod +x "$BASE_DIR/xray"

        # 预检：二进制能在本机 CPU 上执行(下错架构会在这里直接报错，而不是悄悄起不来)
        if ! "$BASE_DIR/shellxray" --version >/dev/null 2>&1; then
            echo "[Stage0] ERROR: $BASE_DIR/shellxray 无法在本机运行，请确认下载的是 aarch64(arm64) 版本且文件完整。"
            exit 1
        fi

        if pidof CrashCore >/dev/null 2>&1 || iptables -t nat -S PREROUTING 2>/dev/null | grep -q "shellcrash"; then
            echo "[Stage0] 注意: 当前 ShellCrash 仍在运行。你可以先打开面板导入/测速节点，或测试 10808 端口代理；"
            echo "[Stage0] 开启全局 TPROXY 透明代理前请先执行: /data/ShellCrash/start.sh stop"
        fi

        SHELLXRAY_DATA_DIR="$DATA_DIR" SHELLXRAY_TMP_DIR="$RUN_DIR" "$BASE_DIR/watchdog.sh" daemon >/dev/null 2>&1 &
        if ! pidof shellxray >/dev/null 2>&1; then
            "$BASE_DIR/shellxray" \
                --lan-iface br-lan \
                --data-dir "$DATA_DIR" \
                --tmp-dir "$RUN_DIR" >"$RUN_DIR/panel.log" 2>&1 &
        fi
        LAN_IP=$(ip -o -4 addr show dev br-lan 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)
        echo "[Stage0] Running purely in /tmp RAM disk! Open http://${LAN_IP:-192.168.31.1}:8090"
        echo "[Stage0] To stop anytime: sh /tmp/ShellXray/stage0_tmp_run.sh stop (or reboot router)"
        ;;
esac
