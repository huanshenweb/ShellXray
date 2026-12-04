#!/bin/sh
# ShellXray 小米/红米路由器 & OpenWrt 一键安装 / 无损升级脚本 (BusyBox v1.25+ ash 兼容)
#
# 用法示例：
#   1. 在线一键安装 (默认从 GitHub Release 拉取最新完整包，国内可加 GH_PROXY 镜像前缀)：
#      sh -c "$(curl -fsSL https://raw.githubusercontent.com/menghuanbeicheng/ShellXray/main/scripts/onekey_install.sh)"
#      GH_PROXY="https://ghfast.top/" sh -c "$(curl -fsSL ${GH_PROXY}https://raw.githubusercontent.com/menghuanbeicheng/ShellXray/main/scripts/onekey_install.sh)"
#
#   2. 离线本地包一键安装 (电脑先把完整包 scp 到 /tmp 后执行)：
#      sh /tmp/onekey_install.sh --file /tmp/shellxray-xiaomi-arm64-full.tar.gz
#
#   3. 安装并同时自动清理卸载旧的 ShellCrash (释放 ~21MB /data 空间)：
#      在命令末尾追加 --purge-shellcrash

set -e

DATA_DIR="/data/ShellXray"
TMP_DIR="/tmp/ShellXray"
STAGE_DIR="/tmp/shellxray_stage_$$"
REPO="${REPO:-menghuanbeicheng/ShellXray}"
VERSION="${VERSION:-latest}"
GH_PROXY="${GH_PROXY:-}"
LOCAL_FILE=""
PURGE_SHELLCRASH=0

while [ $# -gt 0 ]; do
    case "$1" in
        --file|-f)
            LOCAL_FILE="$2"
            shift 2
            ;;
        --repo)
            REPO="$2"
            shift 2
            ;;
        --version|-v)
            VERSION="$2"
            shift 2
            ;;
        --gh-proxy)
            GH_PROXY="$2"
            shift 2
            ;;
        --purge-shellcrash)
            PURGE_SHELLCRASH=1
            shift
            ;;
        --uninstall)
            if [ -x "$DATA_DIR/scripts/uninstall.sh" ]; then
                exec sh "$DATA_DIR/scripts/uninstall.sh"
            else
                echo "[ShellXray] 未找到已安装的卸载脚本 ($DATA_DIR/scripts/uninstall.sh)"
                exit 1
            fi
            ;;
        *)
            shift
            ;;
    esac
done

cleanup_stage() {
    rm -rf "$STAGE_DIR" 2>/dev/null || true
}
trap cleanup_stage EXIT INT TERM

# 1. 自动识别路由器 CPU 架构
UNAME_M=$(uname -m 2>/dev/null || echo "unknown")
case "$UNAME_M" in
    aarch64|arm64)
        ARCH="arm64"
        ;;
    x86_64|amd64)
        ARCH="amd64"
        ;;
    *)
        echo "[ShellXray] ERROR: 当前路由器架构 ($UNAME_M) 暂无预编译包，目前支持 aarch64(arm64) 与 x86_64(amd64)。"
        exit 1
        ;;
esac
echo "==> [1/5] 检测到设备架构: $UNAME_M ($ARCH)"

# 2. 如果未指定 --file，自动检查 /tmp 下是否已有上传好的离线包；否则从 GitHub Release 下载
BUNDLE_NAME="shellxray-xiaomi-${ARCH}-full.tar.gz"
if [ -z "$LOCAL_FILE" ] && [ -f "/tmp/$BUNDLE_NAME" ]; then
    LOCAL_FILE="/tmp/$BUNDLE_NAME"
fi

mkdir -p "$STAGE_DIR/pkg"
if [ -n "$LOCAL_FILE" ]; then
    if [ ! -f "$LOCAL_FILE" ]; then
        echo "[ShellXray] ERROR: 找不到指定的本地安装包: $LOCAL_FILE"
        exit 1
    fi
    echo "==> [2/5] 使用本地安装包: $LOCAL_FILE"
    tar -xzf "$LOCAL_FILE" -C "$STAGE_DIR/pkg"
else
    if [ -z "$REPO" ]; then
        echo "[ShellXray] ERROR: 在线安装请指定环境变量 REPO=\"你的GitHub用户名/ShellXray\"，或先把 $BUNDLE_NAME 上传到 /tmp/"
        exit 1
    fi
    case "$GH_PROXY" in
        "") ;;
        */) ;;
        *) GH_PROXY="${GH_PROXY}/" ;;
    esac
    if [ "$VERSION" = "latest" ]; then
        DL_URL="${GH_PROXY}https://github.com/${REPO}/releases/latest/download/${BUNDLE_NAME}"
    else
        DL_URL="${GH_PROXY}https://github.com/${REPO}/releases/download/${VERSION}/${BUNDLE_NAME}"
    fi
    echo "==> [2/5] 正在下载安装包到内存盘: $DL_URL"
    if command -v curl >/dev/null 2>&1; then
        curl -fL --retry 3 --connect-timeout 15 -o "$STAGE_DIR/$BUNDLE_NAME" "$DL_URL"
    elif command -v wget >/dev/null 2>&1; then
        wget -O "$STAGE_DIR/$BUNDLE_NAME" "$DL_URL"
    else
        echo "[ShellXray] ERROR: 系统中未找到 curl 或 wget，请使用离线包安装。"
        exit 1
    fi
    tar -xzf "$STAGE_DIR/$BUNDLE_NAME" -C "$STAGE_DIR/pkg"
    rm -f "$STAGE_DIR/$BUNDLE_NAME"
fi

# 3. 写入闪存前先在内存盘做可执行与 CRC32 xz 解压预检
echo "==> [3/5] 校验安装包完整性与架构兼容性..."
chmod +x "$STAGE_DIR/pkg/shellxray" "$STAGE_DIR/pkg/scripts/"*.sh
if ! "$STAGE_DIR/pkg/shellxray" --version >/dev/null 2>&1; then
    echo "[ShellXray] ERROR: 安装包中的 shellxray 无法在当前路由器执行，已中止安装！"
    exit 1
fi
if [ -f "$STAGE_DIR/pkg/xray.xz" ]; then
    xz -dc "$STAGE_DIR/pkg/xray.xz" >/dev/null
fi

# 4. 处理旧版 ShellCrash 冲突与 SSH 密钥保护
if [ -f /data/ShellCrash/configs/dropbear_rsa_host_key ]; then
    mkdir -p /data/etc /etc/dropbear
    cp -f /data/ShellCrash/configs/dropbear_rsa_host_key /data/etc/dropbear_rsa_host_key
    chmod 600 /data/etc/dropbear_rsa_host_key
    rm -f /etc/dropbear/dropbear_rsa_host_key
    cp -f /data/etc/dropbear_rsa_host_key /etc/dropbear/dropbear_rsa_host_key
    chmod 600 /etc/dropbear/dropbear_rsa_host_key
fi

if [ "$PURGE_SHELLCRASH" = "1" ] && [ -d /data/ShellCrash ]; then
    echo "==> 正在按参数要求停止并彻底卸载旧的 ShellCrash..."
    /data/ShellCrash/start.sh stop >/dev/null 2>&1 || true
    /etc/init.d/shellcrash disable >/dev/null 2>&1 || true
    rm -f /etc/init.d/shellcrash /etc/rc.d/*shellcrash* 2>/dev/null || true
    uci delete firewall.ShellCrash 2>/dev/null && uci commit firewall || true
    sed -i '/ShellCrash/d' /etc/crontabs/root 2>/dev/null || true
    sed -i '/alias crash/d; /alias clash/d; /export CRASHDIR/d' /etc/profile 2>/dev/null || true
    for ch in shellcrash shellcrash_dns shellcrash_mark; do
        iptables -t nat -F "$ch" 2>/dev/null || true
        iptables -t nat -X "$ch" 2>/dev/null || true
    done
    ip6tables -t nat -F shellcrashv6_dns 2>/dev/null || true
    ip6tables -t nat -X shellcrashv6_dns 2>/dev/null || true
    if mount | grep -q "overlay_mods_only"; then
        umount /lib/modules/* 2>/dev/null && rm -rf /tmp/overlay || true
    fi
    rm -rf /data/ShellCrash /tmp/ShellCrash
elif pidof CrashCore >/dev/null 2>&1; then
    echo "==> 检测到 ShellCrash 正在运行，先执行平滑停止避免端口与防火墙冲突..."
    /data/ShellCrash/start.sh stop >/dev/null 2>&1 || true
fi

# 5. 备份已有节点配置 -> 校验 /data 空间 -> 写入 /data/ShellXray 并注册自启
echo "==> [4/5] 写入持久化目录 $DATA_DIR (保留已有节点与密码配置)..."
if [ -f "$DATA_DIR/config.json" ]; then
    cp -f "$DATA_DIR/config.json" "$STAGE_DIR/config.json.bak"
fi

# 升级时先删旧大文件再算可用空间，避免 40MB 的 /data 分区因同时存新旧两份报空间不足
rm -f "$DATA_DIR/shellxray" "$DATA_DIR/xray.xz" "$DATA_DIR/geoip.dat.xz" "$DATA_DIR/geosite.dat.xz" 2>/dev/null || true
sync

NEED_KB=$(du -sk "$STAGE_DIR/pkg" | awk '{print $1}')
FREE_KB=$(df -Pk /data 2>/dev/null | awk 'NR==2 {print $4}')
if [ -n "$FREE_KB" ] && [ "$FREE_KB" -lt $((NEED_KB + 3072)) ]; then
    echo "[ShellXray] ERROR: /data 可用空间 (${FREE_KB} KB) 不足以安全写入安装包 (${NEED_KB} KB + 3MB 保护余量)！"
    if [ -d /data/ShellCrash ]; then
        echo "[ShellXray] 提示: /data/ShellCrash 占用了大量空间，可追加 --purge-shellcrash 参数自动清理后再装。"
    fi
    [ -f "$STAGE_DIR/config.json.bak" ] && mkdir -p "$DATA_DIR" && cp -f "$STAGE_DIR/config.json.bak" "$DATA_DIR/config.json"
    exit 1
fi

mkdir -p "$DATA_DIR/scripts" "$TMP_DIR"
cp -f "$STAGE_DIR/pkg/shellxray" "$DATA_DIR/shellxray"
cp -f "$STAGE_DIR/pkg/scripts/"*.sh "$DATA_DIR/scripts/"
for f in xray.xz geoip.dat.xz geosite.dat.xz XRAY_VERSION; do
    [ -f "$STAGE_DIR/pkg/$f" ] && cp -f "$STAGE_DIR/pkg/$f" "$DATA_DIR/$f"
done
if [ -f "$STAGE_DIR/config.json.bak" ]; then
    cp -f "$STAGE_DIR/config.json.bak" "$DATA_DIR/config.json"
    chmod 600 "$DATA_DIR/config.json"
fi
chmod +x "$DATA_DIR/shellxray" "$DATA_DIR/scripts/"*.sh
sync

# 清理内存盘旧核心与旧面板，触发新版解压与热重启
killall shellxray 2>/dev/null || true
rm -f "$TMP_DIR/xray" "$TMP_DIR/geoip.dat" "$TMP_DIR/geosite.dat"

echo "==> [5/5] 注册小米路由器防火墙自启与看门狗守护..."
sh "$DATA_DIR/scripts/install_xiaomi.sh"
