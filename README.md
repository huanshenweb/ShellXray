# ShellXray

专为**小米 / 红米路由器（MiWiFi / OpenWrt）**打造的超轻量 `Xray-core` 透明代理控制面板。采用 **Rust 静态控制面 + 官方原生 `XTLS/Xray-core` 数据面**解耦设计，桌面级 `v2rayN` 交互体验，彻底解决传统路由器脚本易被阻断、协议落后、节点增删繁琐与闪存空间紧张等痛点。

---

## 界面预览

### 1. 运行概览、实时流量与系统健康自检
![运行概览](docs/images/dashboard.jpg)

### 2. `v2rayN` 风格节点列表、真延迟测速与快捷键导入
![节点管理](docs/images/nodes.png)

### 3. 局域网在线设备扫描与按 MAC 独立分流策略
![设备分流](docs/images/devices.png)

---

## 核心特性

- **内置自研 `SS-Veil (ssv://)` 拟态抗检测协议**：
  - 基于 Shadowsocks 对称 `iPSK/uPSK` + `BLAKE3` 极简内核演进，将一次性加密令牌无痕嵌入浏览器 TLS 1.3 标准 `legacy_session_id` 随机域，实现 `< 500 ns` 零特征隐式认证与固定 `8 MB` 双缓冲防重放；
  - **免域名免证书开箱即用**：同时支持 **Mode B 无域名源站借用**（裸 IP 直连、自动校准源站 `ServerHello` 特征、主动探测零差异透明回落真实网站）与 **Mode A 自有域名真站双栈**（`TCP H2` + `UDP QUIC H3` 智能竞速与运营商 UDP 阻断毫秒级自动熔断）；
  - **消除 `TLS-in-TLS` 且满速低耗**：三阶段自适应流量塑形打碎嵌套握手包长指纹，大流量稳态自动归零填充开销（有效载荷率 `> 98.5%`），直连单层硬件 AEAD 省去双重加密 CPU 损耗，空闲期零周期心跳；完整设计白皮书见 [`新协议文档/`](新协议文档/README.md)。
- **全协议原生抗封锁数据面**：同时完整兼容上游 `XTLS/Xray-core`（26.x+），支持 `VLESS` 后量子加密（`mlkem768x25519plus`）、`REALITY`（含 `mldsa65Verify` / `pqv`）、`XTLS-Vision`、`XHTTP`（`extra` / `xPaddingBytes`）、`Hysteria2`（`ECH` + `Salamander` 混淆 + 自动探测叶子证书 SHA256 指纹固定）及自定义 Outbound JSON 原样透传。
- **双栈防泄漏与硬件加速兼得**：
  - 自动阻断局域网公网 IPv6 直连转发与海外 UDP 443（QUIC）泄漏，解决运营商双栈环境下流量绕过代理裸奔导致的频繁阻断；
  - 自动从 `geoip.dat` 提取 6,000+ 条国内 IPv4 网段装入内核 `ipset`（`shellxray_cn4`），国内流量在 `iptables` 层直接旁路放行，保留联发科 `mtkhnat` 硬件转发加速且不占代理 CPU。
- **`v2rayN` 风格桌面级 Web 面板**：
  - 页面任意位置按 `Ctrl + V` 直接从剪贴板批量识别导入 **`ssv://`**、`vless://`、`hy2://`、`trojan://`、`vmess://`、`ss://`、Base64 订阅文本与 JSON；
  - 支持手工新增/编辑节点（内置 `SS-Veil` 32 字节密钥一键生成器）、多选批量删除、导出分享链接、双通道订阅更新（防首次拉取死锁）、按设备 MAC 设置直连白名单或独立出口节点；
  - 并发跑 `Google 204` 真连接延迟测速（`SS-Veil` 节点由进程内原生引擎直接测速，免额外子进程开销），实时展示上下行速率与运行日志。
- **专为小米小闪存路由器优化（闪存压缩 + 内存运行）**：
  - 控制面板单二进制仅 **`~3.9 MB`**（已内嵌 Gzip 前端与完整 `SS-Veil` 原生引擎，路由器运行物理内存仅 **`~4.7 ~ 7.7 MB`**）；
  - 核心与路由库采用 BusyBox 兼容的 `CRC32 xz` 高比压缩存放于 `/data/ShellXray`（整套仅占 `~13 MB`），开机自动解压至 `/tmp` 内存盘运行，日常运行闪存零写入磨损。
- **断网兜底自愈（Fail-Open）**：
  - 每次切换配置前强制执行 `xray run -test` 与 `dnsmasq --test` 预检，未通过绝不切流；
  - 内置独立 3 秒级看门狗守护进程 + `crontab` 双保险：一旦 Xray 异常退出或被 OOM 强杀，**6 秒内**自动摘除防火墙规则并重启 `dnsmasq` 恢复全屋直连；系统防火墙重载（改 Wi-Fi / 光猫重拨触发 `fw3 reload`）后 5 秒内无感自动补回透明代理规则。

---

## 一、小米 / 红米路由器一键安装指南

### 1. 前置准备：连接路由器 SSH
确保你的小米/红米路由器已开启 SSH（常见 ARM64 机型如 Redmi AX6000、AX3000T、小米 AX3600 / AX6000 / AX9000 / 7000 / BE6500 等均适用）。

Windows 10/11 终端连接小米路由器（小米自带旧版 Dropbear 需附带 `ssh-rsa` 算法参数）：
```powershell
ssh -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa root@192.168.31.1
```

---

### 2. 方式 A：在线一键安装 / 无损升级（推荐）
在路由器 SSH 中执行一行命令即可自动识别架构、从 [GitHub Releases](https://github.com/huanshenweb/ShellXray/releases) 下载完整压缩包、校验并注册开机自启：

**如果路由器当前可直连 GitHub：**
```sh
sh -c "$(curl -fsSL https://raw.githubusercontent.com/huanshenweb/ShellXray/main/scripts/onekey_install.sh)"
```

**如果路由器处于国内纯直连环境（使用 GitHub 加速镜像前缀 `GH_PROXY`）：**
```sh
GH_PROXY="https://ghfast.top/"
sh -c "$(curl -fsSL ${GH_PROXY}https://raw.githubusercontent.com/huanshenweb/ShellXray/main/scripts/onekey_install.sh)"
```

**如果你之前装过 `ShellCrash` 且想在安装时一键彻底卸载它（释放约 `21 MB` `/data` 闪存空间，自动保护固化 SSH 密钥）：**
```sh
GH_PROXY="https://ghfast.top/"
curl -fsSL "${GH_PROXY}https://raw.githubusercontent.com/huanshenweb/ShellXray/main/scripts/onekey_install.sh" -o /tmp/onekey_install.sh
GH_PROXY="$GH_PROXY" sh /tmp/onekey_install.sh --purge-shellcrash
```

> **无损升级**：后续发布新版本后，直接重复执行同一条一键安装命令即可自动覆盖程序与核心，**原有的密码、节点列表和分流配置会自动完整保留**。

---

### 3. 方式 B：电脑局域网离线一键安装（无需路由器联网下载）
如果你已经在电脑上从 GitHub Releases 下载好了 `shellxray-xiaomi-arm64-full.tar.gz` 和 `onekey_install.sh`，在电脑 PowerShell 执行两行即可完成局域网秒级安装：

```powershell
# 1. 把安装包与一键脚本传进路由器 /tmp 内存盘（小米路由器需加 -O 使用传统 SCP 协议）
scp -O -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa `
  .\shellxray-xiaomi-arm64-full.tar.gz .\scripts\onekey_install.sh root@192.168.31.1:/tmp/

# 2. 执行离线一键安装（如需顺带卸载旧的 ShellCrash 可在末尾加 --purge-shellcrash）
ssh -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa root@192.168.31.1 `
  "sh /tmp/onekey_install.sh --file /tmp/shellxray-xiaomi-arm64-full.tar.gz"
```

---

### 4. 方式 C：零风险 `/tmp` 内存盘无痕体验（不写 `/data` 闪存）
首次尝鲜不想改动任何闪存分区或开机自启时，可使用纯内存模式（拔电重启即 100% 恢复原状）：

```sh
mkdir -p /tmp/ShellXray
# 将 shellxray、xray、geoip.dat、geosite.dat、watchdog.sh、stage0_tmp_run.sh 放入 /tmp/ShellXray 后执行：
sh /tmp/ShellXray/stage0_tmp_run.sh start

# 随时停止并还原直连：
sh /tmp/ShellXray/stage0_tmp_run.sh stop
```

---

## 二、`SS-Veil (ssv://)` 服务端 VPS 一键安装指南

如果你自建海外 Linux VPS（Debian / Ubuntu / CentOS / Rocky 等，支持 `x86_64` 与 `arm64`），可使用仓库内置的 `onekey_ssveil_server.sh` 一键部署抗检测服务端并自动输出 `ssv://` 导入链接：

### 1. 方式 A：无域名免证书一键安装（Mode B，默认推荐，开箱即用）
无需购买域名或申请 SSL 证书，登录 VPS 执行一行命令即可自动下载对应架构静态二进制、生成 32 字节高熵 `iPSK` 密钥、校准借用源站并注册 `systemd` 开机自启：

```bash
sh -c "$(curl -fsSL https://raw.githubusercontent.com/huanshenweb/ShellXray/main/scripts/onekey_ssveil_server.sh)"
```

> **智能端口避让保护**：若服务器 `443` 端口空闲则自动监听 `443`；若检测到 `443` 已被 `Nginx` / `x-ui` 等现有业务占用，脚本会自动避让至 `9443` 端口，绝不破坏已有服务。

如需手动指定端口与同机房低延迟借用源站 SNI（例如 `www.microsoft.com` / `www.cloudflare.com`）：
```bash
curl -fsSL https://raw.githubusercontent.com/huanshenweb/ShellXray/main/scripts/onekey_ssveil_server.sh -o /tmp/install_ssv.sh
sh /tmp/install_ssv.sh --port 9443 --sni www.microsoft.com
```

安装完成后终端会直接打印生成的 **`ssv://...` 节点分享链接**，复制该链接到 `ShellXray` 网页按 **`Ctrl + V`** 即可秒级导入使用。

---

### 2. 方式 B：自有域名真站双栈一键安装（Mode A，`TCP H2 + UDP H3 QUIC`）
如果你已有解析到该 VPS 的域名证书与本地 Web 伪装站（如本地 Nginx 监听 `127.0.0.1:8443` 或 `127.0.0.1:80`），可同时开启 `TLS 1.3 H2` 与 `QUIC H3` 双栈监听：

```bash
curl -fsSL https://raw.githubusercontent.com/huanshenweb/ShellXray/main/scripts/onekey_ssveil_server.sh -o /tmp/install_ssv.sh
sh /tmp/install_ssv.sh --mode web --port 443 --domain node.example.com \
  --cert /etc/nginx/ssl/node.example.com/fullchain.pem \
  --key /etc/nginx/ssl/node.example.com/privkey.pem \
  --fallback 127.0.0.1:8443
```

---

### 3. 方式 C：本地离线上传一键安装（无需 VPS 访问 GitHub）
如果已在本地通过 `.\build.ps1` 编译或下载好 `ssveil-server-linux-amd64`：

```powershell
scp .\dist\ssveil-server-linux-amd64 .\scripts\onekey_ssveil_server.sh root@YOUR_VPS_IP:/tmp/
ssh root@YOUR_VPS_IP "sh /tmp/onekey_ssveil_server.sh --file /tmp/ssveil-server-linux-amd64"
```

---

### 4. 服务端常用管理与卸载命令
```bash
# 重新查看已生成的 ssv:// 导入链接
cat /etc/ssveil/share_links.txt

# 查看服务运行状态与实时日志
systemctl status ssveil-server
journalctl -u ssveil-server -f

# 单独生成新的 32 字节 Base64 预共享密钥 (iPSK / uPSK)
/usr/local/bin/ssveil-server --gen-key

# 一键彻底卸载 ssveil-server 并清理配置
curl -fsSL https://raw.githubusercontent.com/huanshenweb/ShellXray/main/scripts/onekey_ssveil_server.sh | sh -s -- --uninstall
```

---

## 三、面板使用与日常维护说明

### 1. 登录与添加节点
1. 安装完成后，在局域网浏览器打开：**`http://192.168.31.1:8090`**（默认仅监听 `br-lan` 局域网 IPv4，绝不暴露到公网 IPv6）。
2. **首次初始化**：按提示设置至少 6 位的管理密码。
3. **添加节点**：
   - **剪贴板快捷键导入**：复制单条或多条节点分享链接（或 Base64 订阅内容），在面板页面直接按 **`Ctrl + V`**（或点击顶部「粘贴导入」）即可自动解析去重入库；
   - **订阅管理**：切换到「订阅」页添加机场订阅链接，默认采用「先走代理、失败自动回退直连」双通道拉取，解决首次无节点时的鸡生蛋死锁；
   - **手工新增 / JSON 透传**：点击「新建节点」可手动填写参数或直接粘贴完整 Xray Outbound JSON。
4. **测速与启用**：
   - 点击工具栏「真连接测速」，面板会拉起独立临时 Xray 进程并发测试 `https://www.google.com/generate_204` 真实握手往返延迟；
   - 选中延迟最低的节点，打开顶部主开关即可接管全屋透明代理。
5. **分设备分流（「设备」页）**：
   - 自动扫描局域网在线 DHCP / ARP 设备，可针对游戏主机、智能家居或特定电脑按 MAC 地址单独设为「纯直连（保留原生 NAT 类型）」或「指定专属节点」。
6. **网页在线更新核心（「设置」页）**：
   - 可直接在网页上传新解压的 `xray`、`geoip.dat`、`geosite.dat` 文件，后端会自动做架构可执行校验与 `CN` 网段解析预检后原子替换。

### 2. 路由器常用维护命令
```sh
# 查看运行状态与看门狗日志
ps | grep -E 'shellxray|xray|watchdog'
cat /tmp/ShellXray/watchdog.log

# 应急手动触发 Fail-Open（1 秒摘除透明代理恢复全屋纯直连）
sh /data/ShellXray/scripts/watchdog.sh fail-open

# 临时禁止看门狗自动拉起面板（调试用，删除该文件即恢复）
touch /data/ShellXray/panel.disabled

# 一键彻底干净卸载（清理进程、防火墙链、策略路由、ipset、dnsmasq 配置、uci 自启与目录）
sh /data/ShellXray/scripts/uninstall.sh
```

---

## 四、GitHub Actions 自动构建与发布工作流

项目已内置完整的 CI/CD 工作流配置文件：`.github/workflows/build.yml`。

### 1. 触发方式
1. **日常提交自动构建与单测**：每次向 `main` / `master` 推送代码或提交 PR 时，自动运行前端打包、后端 90+ 项单元与端到端测试、交叉编译 `arm64` / `amd64` 静态二进制（含 `shellxray` 与 `ssveil-server`），并在 Actions 页面生成 `shellxray-release-assets` 构建产物供下载。
2. **打标签自动发布正式版（GitHub Release）**：
   ```bash
   git add .
   git commit -m "release: v0.1.0"
   git tag v0.1.0
   git push origin main --tags
   ```
   推送 `v*` 标签后，工作流会自动拉取最新官方 `XTLS/Xray-core`，使用小米 BusyBox 专用的 `xz --check=crc32 -6` 参数压制核心与路由库，并自动创建 GitHub Release。
3. **网页手动一键发版（无需命令行打标）**：
   进入 GitHub 仓库 -> **Actions** -> **Build & Release ShellXray** -> 点击右上角 **Run workflow**：
   - `xray_version`：默认 `latest`（也可指定如 `v26.11.9`）；
   - `release_tag`：填入如 `v0.1.0` 即可直接发布到 GitHub Releases（留空则只产出测试包）。

### 2. 自动发布的产物清单
| 文件名 | 适用设备与用途 |
| :--- | :--- |
| `shellxray-xiaomi-arm64-full.tar.gz` | **小米/红米 ARM64 路由器完整安装包**（含内嵌 `SS-Veil` 引擎的 `shellxray`、CRC32 压缩版 `xray.xz` / `geoip.dat.xz` / `geosite.dat.xz` 及自启脚本） |
| `shellxray-xiaomi-amd64-full.tar.gz` | **x86_64 软路由 / OpenWrt 完整安装包** |
| `shellxray-linux-arm64` | ARM64 静态单文件控制面板（改面板代码后可直接覆盖 `/data/ShellXray/shellxray` 秒级热更新） |
| `shellxray-linux-amd64` | x86_64 静态单文件控制面板 |
| `ssveil-server-linux-amd64` | **`SS-Veil` 服务端 x86_64 Linux 静态单文件二进制**（零依赖，`~2.15 MB`） |
| `ssveil-server-linux-arm64` | **`SS-Veil` 服务端 ARM64 Linux 静态单文件二进制**（适配 Oracle ARM / 树莓派等服务器） |
| `onekey_install.sh` | 路由器端在线 / 离线二合一一键安装与无损升级脚本 |
| `onekey_ssveil_server.sh` | VPS 服务端 `SS-Veil` 一键部署 / 链接生成 / 卸载脚本 |
| `SHA256SUMS.txt` | 全部发布文件的 SHA-256 校验和清单 |

---

## 五、本地开发编译与 Docker 软路由仿真测试

### 1. Windows 本地一键交叉编译
首次需安装 Node.js 20+、Rust（含 `x86_64-unknown-linux-musl` 与 `aarch64-unknown-linux-musl` target）以及 Python `ziglang` + `cargo-zigbuild`：
```powershell
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
pip install ziglang cargo-zigbuild

# 同时编译前端 + amd64 + arm64 静态二进制（输出至 dist/ 目录）
.\build.ps1 -Target all

# 仅编译小米路由器 arm64 二进制且不触碰本地容器
.\build.ps1 -Target arm64 -NoDeploy
```

### 2. Docker 多容器软路由仿真环境
仓库内置 `docker-compose.yml`，在本地 1:1 复刻小米路由器（`shellxray-router` `192.168.31.1`，含 `all-servers` `dnsmasq`、`iptables-legacy` `TPROXY`、`ipset` 与看门狗）+ 局域网客户端（`shellxray-client` `192.168.31.100`）：
```powershell
# 启动完整仿真拓扑
docker compose up -d --build

# 浏览器访问本地软路由面板
start http://127.0.0.1:8090

# 在模拟局域网客户端容器内验证透明代理
docker exec shellxray-client curl -I https://www.google.com/generate_204

# 停止仿真环境释放内存
docker compose stop
```
