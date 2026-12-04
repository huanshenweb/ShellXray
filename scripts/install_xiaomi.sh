#!/bin/sh
# ShellXray Installer for Xiaomi Router (RB06 / OpenWrt 18.06-21.02)
set -e

DATA_DIR="/data/ShellXray"
TMP_DIR="/tmp/ShellXray"

# Guard /data (ubi1_0) flash reserve: never let /data drop below 3 MB free!
FREE_KB=$(df -Pk /data 2>/dev/null | awk 'NR==2 {print $4}')
if [ -n "$FREE_KB" ] && [ "$FREE_KB" -lt 3072 ]; then
    echo "[ShellXray] ERROR: /data 剩余空间不足 3 MB (当前 ${FREE_KB} KB)，拒绝写入以保护路由器固件配置分区！"
    echo "[ShellXray] 请先使用 scripts/stage0_tmp_run.sh 在 /tmp 内存盘无痕运行，或清理 /data 旧日志后再试。"
    exit 1
fi

if [ ! -f "$DATA_DIR/shellxray" ]; then
    echo "[ShellXray] ERROR: 未找到 $DATA_DIR/shellxray，请先把 shellxray-linux-arm64 上传到该路径(并改名为 shellxray)。"
    exit 1
fi
chmod +x "$DATA_DIR/shellxray" 2>/dev/null || true
# 预检：二进制能在本机 CPU 上执行(架构不对时这里会直接失败，而不是装完才发现面板起不来)
if ! "$DATA_DIR/shellxray" --version >/dev/null 2>&1; then
    echo "[ShellXray] ERROR: $DATA_DIR/shellxray 无法在本机运行，请确认下载的是 aarch64(arm64) 版本且文件完整。"
    exit 1
fi

if pidof CrashCore >/dev/null 2>&1 || iptables -t nat -S PREROUTING 2>/dev/null | grep -q "shellcrash"; then
    echo "[ShellXray] 提示: 检测到 ShellCrash 仍在运行。在网页开启透明代理前请先执行: /data/ShellCrash/start.sh stop"
fi

mkdir -p "$DATA_DIR/scripts" "$TMP_DIR"
chmod +x "$DATA_DIR/scripts/"*.sh

# 1. Register non-blocking firewall include (persisted in /etc/config/firewall on ubi1_0)
if command -v uci >/dev/null 2>&1; then
    uci set firewall.ShellXray=include
    uci set firewall.ShellXray.type='script'
    uci set firewall.ShellXray.path="$DATA_DIR/scripts/firewall_include.sh"
    uci set firewall.ShellXray.reload='1'
    uci set firewall.ShellXray.enabled='1'
    uci commit firewall
fi

# 2. 每分钟一次的备份看门狗：做一次 Fail-Open 检查，并把挂掉的面板 / 守护进程重新拉起
#    (3 秒一次的守护进程由 firewall_include.sh 拉起)
if [ -f /etc/crontabs/root ]; then
    sed -i '/ShellXray/d' /etc/crontabs/root
    echo "* * * * * $DATA_DIR/scripts/watchdog.sh cron >/dev/null 2>&1 #ShellXray Fail-Open Watchdog" >> /etc/crontabs/root
    /etc/init.d/cron restart 2>/dev/null || true
fi

# 3. Launch ShellXray panel + 3s watchdog daemon asynchronously
rm -f "$DATA_DIR/panel.disabled"
"$DATA_DIR/scripts/firewall_include.sh"

LAN_IP=$(ip -o -4 addr show dev br-lan 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)
echo "[ShellXray] Installed! Open http://${LAN_IP:-192.168.31.1}:8090 in your browser."
echo "[ShellXray] 提示: 首次打开会要求设置管理密码(至少 6 位)。如需让面板暂时不被自动拉起: touch $DATA_DIR/panel.disabled"
