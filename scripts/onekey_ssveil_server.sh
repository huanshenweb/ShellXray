#!/bin/sh
# ShadowVeil (SS-Veil / SSV 1.0) 服务端 Linux VPS 一键安装 / 升级 / 卸载脚本
# 支持 Debian / Ubuntu / CentOS / Rocky / Alpine (systemd, x86_64 & aarch64)
#
# 用法示例：
#   1. 无域名免证书模式 (Mode B, 默认推荐，开箱即用，自动输出 ssv:// 分享链接)：
#      sh -c "$(curl -fsSL https://raw.githubusercontent.com/huanshenweb/ShellXray/main/scripts/onekey_ssveil_server.sh)"
#
#   2. 指定监听端口与借用源站 SNI (例如 443 已被其他服务占用时指定 9443)：
#      curl -fsSL https://raw.githubusercontent.com/huanshenweb/ShellXray/main/scripts/onekey_ssveil_server.sh -o /tmp/install_ssv.sh
#      sh /tmp/install_ssv.sh --port 9443 --sni www.microsoft.com
#
#   3. 自有域名真站双栈模式 (Mode A, 同时开启 TCP TLS 1.3 H2 + UDP QUIC H3)：
#      sh /tmp/install_ssv.sh --mode web --port 443 --domain node.example.com \
#        --cert /etc/ssl/node/fullchain.pem --key /etc/ssl/node/privkey.pem --fallback 127.0.0.1:8443
#
#   4. 离线二进制一键安装 (本地编译好 ssveil-server-linux-amd64 上传至 /tmp 后执行)：
#      sh /tmp/install_ssv.sh --file /tmp/ssveil-server-linux-amd64
#
#   5. 查看当前节点 ssv:// 链接 / 一键卸载：
#      sh /tmp/install_ssv.sh --show-link
#      sh /tmp/install_ssv.sh --uninstall

set -e

BIN_PATH="/usr/local/bin/ssveil-server"
CONF_DIR="/etc/ssveil"
CONF_FILE="$CONF_DIR/config.json"
LINK_FILE="$CONF_DIR/share_links.txt"
SERVICE_FILE="/etc/systemd/system/ssveil-server.service"

REPO="${REPO:-huanshenweb/ShellXray}"
VERSION="${VERSION:-latest}"
GH_PROXY="${GH_PROXY:-}"

MODE="${MODE:-shadow}"
PORT="${PORT:-}"
SNI="${SNI:-www.microsoft.com}"
FALLBACK_DEST="${FALLBACK_DEST:-}"
DOMAIN="${DOMAIN:-}"
CERT_PATH="${CERT_PATH:-}"
KEY_PATH="${KEY_PATH:-}"
CUSTOM_PSK="${CUSTOM_PSK:-}"
LOCAL_FILE=""
NODE_NAME="${NODE_NAME:-}"

if [ "$(id -u 2>/dev/null || echo 1)" != "0" ]; then
    echo "[SS-Veil] ERROR: 请使用 root 权限运行本脚本 (sudo sh ...)"
    exit 1
fi

show_saved_links() {
    if [ -f "$LINK_FILE" ]; then
        echo "=================================================================="
        echo " 当前已部署的 SS-Veil (ssv://) 节点链接 (在 ShellXray 按 Ctrl+V 导入)："
        echo "=================================================================="
        cat "$LINK_FILE"
        echo "=================================================================="
    else
        echo "[SS-Veil] 尚未找到已保存的节点链接 ($LINK_FILE)"
        exit 1
    fi
}

do_uninstall() {
    echo "==> 正在停止并卸载 ssveil-server..."
    systemctl stop ssveil-server >/dev/null 2>&1 || true
    systemctl disable ssveil-server >/dev/null 2>&1 || true
    rm -f "$SERVICE_FILE" "$BIN_PATH"
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -rf "$CONF_DIR"
    echo "==> ssveil-server 已彻底卸载清理完毕。"
    exit 0
}

while [ $# -gt 0 ]; do
    case "$1" in
        --mode)       MODE="$2"; shift 2 ;;
        --port|-p)    PORT="$2"; shift 2 ;;
        --sni)        SNI="$2"; shift 2 ;;
        --fallback)   FALLBACK_DEST="$2"; shift 2 ;;
        --domain)     DOMAIN="$2"; shift 2 ;;
        --cert)       CERT_PATH="$2"; shift 2 ;;
        --key)        KEY_PATH="$2"; shift 2 ;;
        --psk)        CUSTOM_PSK="$2"; shift 2 ;;
        --name)       NODE_NAME="$2"; shift 2 ;;
        --file|-f)    LOCAL_FILE="$2"; shift 2 ;;
        --repo)       REPO="$2"; shift 2 ;;
        --version|-v) VERSION="$2"; shift 2 ;;
        --gh-proxy)   GH_PROXY="$2"; shift 2 ;;
        --show-link)  show_saved_links; exit 0 ;;
        --uninstall)  do_uninstall ;;
        *)            shift ;;
    esac
done

# 1. 识别服务器 CPU 架构
UNAME_M=$(uname -m 2>/dev/null || echo "unknown")
case "$UNAME_M" in
    x86_64|amd64)   ARCH="amd64" ;;
    aarch64|arm64)  ARCH="arm64" ;;
    *)
        echo "[SS-Veil] ERROR: 不支持的 CPU 架构 ($UNAME_M)，目前支持 x86_64 与 aarch64。"
        exit 1
        ;;
esac
echo "==> [1/5] 检测到服务器架构: $UNAME_M ($ARCH)"

# 2. 获取并安装 ssveil-server 静态二进制
ASSET_NAME="ssveil-server-linux-${ARCH}"
if [ -z "$LOCAL_FILE" ] && [ -f "/tmp/$ASSET_NAME" ]; then
    LOCAL_FILE="/tmp/$ASSET_NAME"
fi

TMP_BIN="/tmp/ssveil-server.$$"
trap 'rm -f "$TMP_BIN" 2>/dev/null || true' EXIT INT TERM

if [ -n "$LOCAL_FILE" ]; then
    if [ ! -f "$LOCAL_FILE" ]; then
        echo "[SS-Veil] ERROR: 找不到指定的本地二进制文件: $LOCAL_FILE"
        exit 1
    fi
    echo "==> [2/5] 使用本地二进制文件: $LOCAL_FILE"
    cp -f "$LOCAL_FILE" "$TMP_BIN"
else
    case "$GH_PROXY" in
        "") ;;
        */) ;;
        *) GH_PROXY="${GH_PROXY}/" ;;
    esac
    if [ "$VERSION" = "latest" ]; then
        DL_URL="${GH_PROXY}https://github.com/${REPO}/releases/latest/download/${ASSET_NAME}"
    else
        DL_URL="${GH_PROXY}https://github.com/${REPO}/releases/download/${VERSION}/${ASSET_NAME}"
    fi
    echo "==> [2/5] 正在下载 $ASSET_NAME: $DL_URL"
    if command -v curl >/dev/null 2>&1; then
        curl -fL --retry 3 --connect-timeout 15 -o "$TMP_BIN" "$DL_URL"
    elif command -v wget >/dev/null 2>&1; then
        wget -O "$TMP_BIN" "$DL_URL"
    else
        echo "[SS-Veil] ERROR: 未找到 curl 或 wget，请先执行 apt install -y curl"
        exit 1
    fi
fi

chmod 0755 "$TMP_BIN"
if ! "$TMP_BIN" --version >/dev/null 2>&1; then
    echo "[SS-Veil] ERROR: 下载的 ssveil-server 无法在当前系统执行，安装已中止！"
    exit 1
fi
mv -f "$TMP_BIN" "$BIN_PATH"
echo "    已安装版本: $($BIN_PATH --version)"

# 3. 智能选择监听端口（若未指定端口：443 空闲则用 443，443 已被 Nginx/Xray 占用则自动避让至 9443）
port_in_use() {
    if command -v ss >/dev/null 2>&1; then
        ss -tulnp 2>/dev/null | grep -v "ssveil-server" | grep -Eq ":${1}[[:space:]]"
    elif command -v netstat >/dev/null 2>&1; then
        netstat -tulnp 2>/dev/null | grep -v "ssveil-server" | grep -Eq ":${1}[[:space:]]"
    else
        return 1
    fi
}

if [ -z "$PORT" ]; then
    if port_in_use 443; then
        PORT="9443"
        echo "==> [3/5] 检测到 443 端口已被其他服务占用，自动选用 9443 端口（保护现有业务不受影响）"
    else
        PORT="443"
        echo "==> [3/5] 选用标准 HTTPS 443 端口"
    fi
else
    echo "==> [3/5] 使用指定监听端口: $PORT"
fi

# 4. 生成或复用 32 字节高熵 iPSK 密钥并渲染配置
mkdir -p "$CONF_DIR"
chmod 0700 "$CONF_DIR"

IPSK="$CUSTOM_PSK"
if [ -z "$IPSK" ] && [ -f "$CONF_FILE" ]; then
    IPSK=$(grep -o '"identity_psk"[[:space:]]*:[[:space:]]*"[^"]*"' "$CONF_FILE" 2>/dev/null | head -n 1 | sed 's/.*"identity_psk"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/' || true)
fi
if [ -z "$IPSK" ]; then
    IPSK=$("$BIN_PATH" --gen-key)
fi

if [ "$MODE" = "web" ]; then
    if [ -z "$CERT_PATH" ] || [ -z "$KEY_PATH" ]; then
        echo "[SS-Veil] ERROR: --mode web 必须指定 --cert <fullchain.pem> 与 --key <privkey.pem>"
        exit 1
    fi
    [ -z "$FALLBACK_DEST" ] && FALLBACK_DEST="127.0.0.1:80"
    cat <<EOF >"$CONF_FILE"
{
  "listen_tcp": "0.0.0.0:${PORT}",
  "listen_udp": "0.0.0.0:${PORT}",
  "mode": "web",
  "identity_psk": "${IPSK}",
  "fallback_dest": "${FALLBACK_DEST}",
  "cert_pem_path": "${CERT_PATH}",
  "key_pem_path": "${KEY_PATH}",
  "replay_window_sec": 90,
  "replay_filter_memory_mb": 8,
  "block_private_outbound": true,
  "bulkhead": {
    "max_concurrent_global": 192,
    "max_concurrent_per_subnet": 8,
    "rate_limit_cps": 35
  }
}
EOF
else
    MODE="shadow"
    [ -z "$FALLBACK_DEST" ] && FALLBACK_DEST="${SNI}:443"
    cat <<EOF >"$CONF_FILE"
{
  "listen_tcp": "0.0.0.0:${PORT}",
  "mode": "shadow",
  "identity_psk": "${IPSK}",
  "fallback_dest": "${FALLBACK_DEST}",
  "allowed_sni": ["${SNI}"],
  "replay_window_sec": 90,
  "replay_filter_memory_mb": 8,
  "block_private_outbound": true,
  "bulkhead": {
    "max_concurrent_global": 192,
    "max_concurrent_per_subnet": 8,
    "rate_limit_cps": 35
  }
}
EOF
fi
chmod 0600 "$CONF_FILE"
echo "==> [4/5] 配置文件已写入 $CONF_FILE (模式: $MODE)"

# 5. 注册并启动 systemd 守护服务
cat <<EOF >"$SERVICE_FILE"
[Unit]
Description=ShadowVeil (SS-Veil SSV/1.0) Anti-Detection Proxy Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_PATH} -c ${CONF_FILE}
Restart=always
RestartSec=2s
LimitNOFILE=131072
OOMScoreAdjust=-200

[Install]
WantedBy=multi-user.target
EOF

echo "==> [5/5] 启动 systemd 守护进程 ssveil-server..."
systemctl daemon-reload
systemctl enable ssveil-server >/dev/null 2>&1 || true
systemctl restart ssveil-server
sleep 1

if ! systemctl is-active --quiet ssveil-server; then
    echo "[SS-Veil] ERROR: 服务启动失败，请查看日志: journalctl -u ssveil-server -n 30"
    exit 1
fi

# 6. 自动探测公网 IP 并生成标准 ssv:// 分享链接
PUB_HOST="$DOMAIN"
if [ -z "$PUB_HOST" ]; then
    if command -v curl >/dev/null 2>&1; then
        PUB_HOST=$(curl -4fsSL --connect-timeout 4 https://api.ipify.org 2>/dev/null || curl -4fsSL --connect-timeout 4 https://ifconfig.me 2>/dev/null || echo "YOUR_SERVER_IP")
    else
        PUB_HOST="YOUR_SERVER_IP"
    fi
fi

USER_B64=$(printf "%s" "$IPSK" | base64 | tr -d '\n=' | tr '+/' '-_')
HOSTNAME_SHORT=$(hostname 2>/dev/null | tr -cd 'a-zA-Z0-9_-' || echo "VPS")
[ -z "$NODE_NAME" ] && NODE_NAME="SSVeil-${HOSTNAME_SHORT}-${MODE}"

if [ "$MODE" = "web" ]; then
    EFF_SNI="${DOMAIN:-$PUB_HOST}"
    SHARE_URI="ssv://${USER_B64}@${PUB_HOST}:${PORT}/?mode=web&sni=${EFF_SNI}&fp=chrome&alpn=h2,h3&shaping=balanced#${NODE_NAME}"
else
    SHARE_URI="ssv://${USER_B64}@${PUB_HOST}:${PORT}/?mode=shadow&sni=${SNI}&fp=chrome&alpn=h2&shaping=balanced#${NODE_NAME}"
fi

printf "%s\n" "$SHARE_URI" >"$LINK_FILE"
chmod 0600 "$LINK_FILE"

if [ "$MODE" = "shadow" ]; then
    MODE_DESC="无域名免证书借站 -> ${FALLBACK_DEST}"
else
    MODE_DESC="自有域名真站 H2+H3 双栈"
fi

echo ""
echo "======================================================================"
echo " SS-Veil (SSV/1.0) 服务端部署成功！"
echo "======================================================================"
echo " 运行状态 : active (systemd 开机自启已开启)"
echo " 部署模式 : ${MODE} (${MODE_DESC})"
echo " 监听端口 : ${PORT}"
echo " 主密钥   : ${IPSK}"
echo "----------------------------------------------------------------------"
echo " 复制下方链接，在 ShellXray 网页任意位置按 Ctrl + V 即可一键导入："
echo ""
echo " ${SHARE_URI}"
echo ""
echo "======================================================================"
