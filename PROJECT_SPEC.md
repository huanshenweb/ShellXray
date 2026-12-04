# ShellXray 项目需求与技术架构方案（v2.0 评审修订版）

> **版本说明**：本版吸收了首轮架构交叉评审的核心改进意见，并针对评审中标记为「需真机验证」的事项在目标路由器（`192.168.31.1`）完成了只读实测核验（还顺带定位了当前 ShellCrash 频繁被阻断的直接根因：**联通公网 IPv6 旁路泄漏**）。

---

## 一、项目背景、根因定位与目标范围

### 1. 现状痛点与最新查明的阻断根因
目前路由器运行 `ShellCrash`（`crashcore=meta`、`redir_mod=Redir模式`、`ipv6_redir=未开启`、`ipv6_dns=未开启`），结合最新真机实测，频繁被阻断的原因已完全查明：
1. **【头号真凶 - 已实测定位】公网 IPv6 裸连泄漏**：
   - 实测路由器 `br-lan` 正在向局域网所有设备下发**中国联通公网 IPv6 前缀（`2408:8214:...::1/64`）**！
   - 由于当前代理仅接管了 IPv4 TCP（Redir 模式）且未处理 IPv6，手机/电脑因 Happy Eyeballs 机制优先使用公网 IPv6 直连双栈目标（Google、Cloudflare、GitHub、Telegram 等）以及通过浏览器内置 DoH / QUIC 发包，**流量完全绕过代理裸奔撞墙，直接触发 GFW TCP RST 或丢包阻断**。
2. **协议栈与指纹差异**：Mihomo 自研协议栈与订阅转换易丢失或偏离原版 Xray 的 `uTLS` 指纹（`fp=chrome`）、`XTLS-Vision`、`REALITY`、`XHTTP` 及后量子握手等细节。
3. **节点管理不便**：缺乏桌面版 `v2rayN` 直观的剪贴板粘贴、多选批量删除、单节点编辑与真延迟排序体验。

### 2. 目标与非目标（Scope & Non-Goals）
- **核心目标**：
  - 数据面采用官方原版 **`XTLS/Xray-core`**；控制面自研轻量 **Rust 守护进程 + 仿 `v2rayN` Web 面板**。
  - 默认 **Fail-open（故障自动回退直连）**，任何进程崩溃、配置错误或升级失败绝不导致全家断网或锁死 SSH。
  - 支持剪贴板粘贴与订阅管理、真连接延迟测速、实时日志与活动流量展示、局域网按设备（MAC）分流控制。
- **明确非目标（首版不做）**：
  - 不做多用户计费/面板公网暴露（仅面向家庭内网单管理员）；
  - 不内置复杂的第三方 Clash YAML 分流规则集编译器（聚焦 Xray 原生路由语义：绕过大陆 / GFWList / 全局 / 直连 + 自定义域名/IP/设备黑白名单）；
  - 不支持老旧已淘汰协议（如 `SSR`、`VMess MD5`）。

### 3. 为什么不选现有替代方案？
- **为什么不改用 `v2rayA` / `PassWall` / `OpenClash`**：小米原厂固件根分区 `/` 只读、无 LuCI 环境、`/data` 总共仅 40.4 MB（共存期仅剩 13.1 MB），大型 Go 单体面板（如 `v2rayA` 二进制本身即十几 MB）或强绑定高版本 OpenWrt LuCI 的插件无法轻量原生运行，且交互与 `v2rayN` 差异较大。
- **为什么不用 `sing-box` 统一内核**：`XHTTP`（SplitHTTP / XMUX）及最新 `VLESS / REALITY` 演进特性（如 `vlessenc`、后量子密钥交换等）均为 `XTLS/Xray-core` 首发原生标准，配合服务端原版 Xray 双端兼容性与防阻断一致性最高。

---

## 二、真机实测环境（Ground Truth，含首轮评审待验项实测结果）

以下全部在目标红米 AX6000（`RB06`，官方固件 `ROM 1.0.67`，`Linux 5.4.150 aarch64`）上实测确认：

| 检查项 | 真机实测结果（【已真机核实】） | 架构结论 |
| :--- | :--- | :--- |
| **内存与 `/tmp` 权限** | 512MB RAM（空闲 ~220MB）；`/tmp` 为 `rw,nosuid,nodev,noatime`（**无 `noexec`**，剩 184MB） | `/tmp` 可直接存放并执行 `xray` 二进制 |
| **`/data` 挂载与绑定** | `ubi1_0` 总上限 `40.4MB`（共存剩 `13.1MB`，卸 ShellCrash 后剩 `~33MB`）；挂载含 **`sync`（同步写闪存）**；`/etc/config` 与 `/etc/crontabs` 均绑定在 `ubi1_0` 上 | 严禁高频写 `/data`；UCI 防火墙 `include` 与 `crontab` 原生断电持久化（且机器已有独立 `auto_ssh_patch`，卸 ShellCrash 不丢 SSH） |
| **内置解压与 `ip` 工具** | BusyBox `v1.25.1` **原生内置 `xz` / `unxz` / `gzip` / `tar`**；固件 SquashFS **原生自带 `/sbin/ip -> /usr/libexec/ip-full`** | 无需依赖外部 `/data/sftp`，固件原生具备完整策略路由与 `.xz` 解压能力（Rust 面板亦可内置解压兜底） |
| **`iptables` / `ip6tables` 扩展** | `/usr/lib/iptables/` 实测具备 `libxt_TPROXY.so`、`libxt_socket.so`、`libxt_CONNMARK.so`；实测 **`iptables` 与 `ip6tables` 的 `-j TPROXY`、`-j REJECT`、`-m socket`、`-m set`、`-m mac`** 及 `iptables-restore` / `ip6tables-restore` **全部可用** | IPv4 与 IPv6 均具备完整用户态与内核态透明代理/拒绝回退及 MAC 匹配能力 |
| **路由表与 `mangle` 占用** | `ip rule` 仅默认 `0/32766/32767`，`rt_tables` 预留 `252 vpn`；**`iptables -t mangle` 完全空白**（仅 2 条 WAN TCPMSS）；`net.bridge.bridge-nf-call-iptables = 0` | 无系统 mark 冲突；选用独立 `table 197` 与 `fwmark 0x197/0xfff` 彻底避开常见脚本撞车 |
| **LAN 双栈网络状态** | `br-lan` IPv4 为 `192.168.31.1/24`，同时存在动态公网 IPv6 **`2408:8214:...::1/64`** | 必须做 `ip6tables` 转发层防泄漏，且管理面板严禁绑定 `0.0.0.0` / `[::]` |
| **`dnsmasq` 机制** | 运行参数含 **`conf-dir=/tmp/dnsmasq.d`**；固件 `nat` 表自带 `xt_string` 规则强制将 `miwifi.com` 重定向至本机 53 | 绝不能粗暴把全部 53 端口绕过 `dnsmasq`，应通过 `/tmp/dnsmasq.d/` 分流协同 |
| **硬件加速模块** | 已加载 **`mtkhnat` + `mtk_warp`**（`/etc/init.d/mtkhnat`，暴露 `/sys/kernel/debug/hnat/hook_toggle`）；`nf_conntrack_max = 32768` | 需在「阶段 0」单机灰测验证 `TPROXY` 与 `mtkhnat` 流表共存表现 |

---

## 三、阶段 0：编码前真机可行性预检（半天完成，单 IP 灰测不影响全屋）

在正式编写业务代码前，先用最小测试脚本在真机针对**单台测试电脑 IP（`-s 192.168.31.x`）**完成最后 3 项动态验证：
1. **单机 TPROXY + UDP + `mtkhnat` 吞吐实测**：手工在 `/tmp` 拉起官方 `xray`（`tunnel` 入站 + `tproxy`），仅劫持测试机单 IP，验证 TCP/UDP 代理连通性；对比开启前后国内直连测速，确认 `mtkhnat` 是否抢流导致断流、启用规则时是否需清理 `conntrack` 或 `/sys/kernel/debug/hnat` 流表。
2. **UBIFS 压缩比实测**：拷贝一份 `xray` 至 `/tmp` 与 `/data`（临时测试即删），对比 UBIFS 原生透明压缩与 `.xz` 压缩包的真实 `df` 空间消耗。
3. **`fw3 reload` 与 WAN 重拨行为确认**：验证 `/etc/init.d/firewall reload` 时 UCI `include` 的执行时机与耗时要求。

---

## 四、核心架构与关键设计（已吸收评审修正）

### 1. 故障兜底（Fail-Open 第一原则）
- **移除 `panic = "abort"`**：改用默认 `unwind` + `tower_http::catch_panic`，单个请求异常绝不令控制面进程退出。
- **启动顺序与幂等自洁**：面板启动时先幂等清空旧自定义链、`ip rule` 与 `/tmp/dnsmasq.d/shellxray.conf`；先拉起 `xray` 并探活其监听端口成功后，**最后一步**才通过 `iptables-restore --noflush` 挂入 `PREROUTING` 跳转规则。
- **外部独立轻量看门狗（Shell）**：由 `crontab` + 后台轻量巡检脚本独立运行（不依赖面板存活）：
  - 若处于“已启用代理”状态，但探测到 `xray` TPROXY 端口连续不可达且面板未能自愈拉起，**看门狗立即摘除 `iptables/ip6tables` 跳转链与 `dnsmasq` 分流配置并 reload dnsmasq**，实现全屋秒级退回直连（Fail-open）；
  - 连续崩溃达到阈值（如 3 次）写入熔断标记 `.circuit_open`，停止自动重试并在面板置顶告警。
- **防火墙重载非阻塞自愈**：UCI `firewall include` 脚本仅向本地面板发送轻量异步通知并**立即 `exit 0`**（绝不阻塞系统防火墙重建）；同时面板内置每 5 秒检查一次 `PREROUTING` 挂载点（纯内存/netlink 或轻量 `-C` 检查），若被系统冲掉则在 `xray` 存活前提下毫秒级补回。
- **互斥保护**：启动代理前自动检测 `ShellCrash`（`CrashCore` 进程或 `shellcrash` iptables 链）是否正在运行，若运行中则提示一键停用 ShellCrash 后再挂载，杜绝双代理抢劫流量。

### 2. 面向未来演进的节点模型与配置预检（不丢新字段）
- **混合节点存储结构（Typed + Passthrough）**：
  - 常用核心字段（协议、地址、端口、UUID/密码、常用传输层与 TLS/REALITY 参数）强类型化以支撑表格展示与表单编辑；
  - 未知/前沿字段通过 `#[serde(flatten)] extra: Map<String, Value>` 原样保留，同时持久化保存节点的 **`raw_uri` 或原始 `outbound_json`**，支持在 UI 中像 `v2rayN` 一样直接打开 JSON 编辑器微调任意新参数（如 `vlessenc`、`mldsa65`、`mlkem768`、复杂 `xhttp` XMUX 设置等）。
  - 适配最新 Xray 配置规范（如入站采用新标准 `tunnel` 替代旧名 `dokodemo-door`，出站原生支持 `hysteria` v2 等）。
- **强制预检与原子切换**：每次应用配置或切换节点前，先生成临时文件执行 **`xray run -test -c /tmp/ShellXray/config.staging.json`**；校验返回码为 `0` 才原子替换运行配置并重启/热切核心，否则保留原可用连接并将 `xray` 原始报错直接返回前端提示。
- **明确的协议支持矩阵**：
  - 首版原生解析支持：`vless://`、`vmess://`（AEAD）、`trojan://`、`ss://`（AEAD & 2022）、`hysteria2://` (`hy2://`)、Base64 订阅文本、标准 Xray Outbound JSON。
  - 导入反馈机制：遇到暂不支持的协议（如 `ssr://`、`tuic://`、特殊 SIP003 插件或纯 Clash YAML 规则文件）绝不静默丢弃，导入弹窗明确汇报“成功 N 条，跳过 M 条（附具体原因与行号）”。
  - 订阅刷新合并策略：按订阅源分组隔离存储，保留用户对订阅节点的手动置顶/排序偏好，刷新订阅后按 `(协议+地址+端口+身份标识)` 指纹自动恢复原活动节点选中态。

### 3. 消除更新死锁与存储三级分离
- **订阅拉取防死锁**：提供三档拉取策略（默认 **「直连失败自动走代理 / 代理失败自动回退直连」** 双路兜底，可选强制直连或强制代理），支持自定义请求 `User-Agent`（默认 `v2rayN/7.x` 以获取纯净原始节点订阅）。
- **核心与 Geo 更新路径**：**主路径为 Web 界面直接从本地电脑拖拽上传** `xray` / `.xz` 压缩包与 `geoip.dat` / `geosite.dat`（在 `/tmp` 解压并执行 `xray version` 与 `-test` 校验通过后，再原子写入 `/data`）；GitHub 在线拉取仅作为可选辅助功能。
- **空间预算与数据三级分离（适配 `sync` 挂载的 UBIFS）**：
  - Rust 面板实事求是按 **`3 ~ 4 MB`** 预算（`rustls` 明确选用 `ring` 后端而非 `aws-lc-rs`，`tokio` 限制 1~2 worker 线程，静态资源仅做 `gzip` 预压缩）。
  - **共存测试期（剩 `13.1 MB`）**：`/data/ShellXray` 仅存放面板二进制（3~4 MB）与配置文件（<100 KB）；`xray` 与 `geo` 文件仅驻留 `/tmp/ShellXray`（184MB 内存盘）。待彻底卸载 ShellCrash 释放 `~33 MB` 后，再将核心包持久化至 `/data`。
  - **三级数据分离**：
    1. **持久化配置**（节点、订阅、策略，带 `schema_version` 与乐观锁版本号 `revision` 防多标签页覆盖）：低频原子写 `/data`；
    2. **高频运行态**（测速延迟、节点实时速率、环形运行日志）：**100% 纯内存持有**，默认关闭 `xray` 的 `access` 日志，由 Rust 捕获 `xray` stdout/stderr 存入固定容量内存环形队列（如最近 1000 条），严禁写爆 `/tmp` 或刷写 `/data`；
    3. **指标与实时推送**：启用 Xray 内置轻量 HTTP **`metrics` (`/debug/vars`)** 获取累计上下行字节数并在面板端差分计算**当前活动节点**实时速率（列表其余非活动节点仅展示累计流量，不虚标实时速率），前端通过**单条多路复用 SSE 连接**同时接收日志流与速率状态。

### 4. DNS 入口（与 `dnsmasq` 协同）、ECH 与 IPv6/QUIC 防泄漏
- **DNS 入口设计（保留原厂 `dnsmasq` 局域网能力）**：
  - LAN 设备默认 DNS 仍指向路由器 `53` 端口 `dnsmasq`（确保 `miwifi.com`、DHCP 局域网主机名、国内域名缓存及 Fail-open 100% 正常）。
  - 代理开启时，动态写入 `/tmp/dnsmasq.d/shellxray.conf`：在「绕过大陆」模式下，非国内域名转发至 Xray 本地 DNS 入站端口（走代理隧道查询远程 DoH/TCP 8.8.8.8），国内域名列表与局域网域名保留给 `dnsmasq` 直连上游运营商 DNS（路由器本机 `OUTPUT` 直连，不进 TPROXY）。
- **Real-IP 优先 + Sniffing 防推送断连**：
  - 默认采用 **Real-IP 模式**（避免 FakeDNS 停机后污染设备缓存导致断网），FakeDNS 仅作高级可选项。
  - Xray `tunnel` 入站开启 `sniffing`：`destOverride: ["http", "tls", "quic"]` + **`routeOnly: true`**（仅用于修正路由分流，不篡改直连包目标 IP）+ **`domainsExcluded`** 默认内置 `courier.push.apple.com`（iOS 推送）、`dlg.io.mi.com`（米家生态）等对嗅探敏感域名；`UDP 123` (NTP) 直接在 `iptables` 层 `RETURN` 直连放行。
- **防 ECH 绕过嗅探**：在代理 DNS 侧拦截/过滤待代理域名的 `HTTPS (TYPE 65)` / `SVCB (TYPE 64)` 记录，防止浏览器启用 ECH 隐藏真实内层 SNI 导致黑名单/分流规则失准。
- **精准 QUIC 抑制与 IPv6 严密防泄漏**：
  - **QUIC (`UDP 443`)**：仅对**未命中国内 `cn_ip` ipset 的目标地址**执行 `REJECT --reject-with icmp-port-unreachable`（不影响国内 B站/抖音等直连 HTTP/3 提速，仅强制国外连接平滑回退标准 TLS TCP 以发挥 `uTLS` 指纹优势）。
  - **IPv6 防泄漏（针对真机联通公网 IPv6）**：当未开启 IPv6 代理或当前节点不支持 IPv6 时，不仅在代理 DNS 中屏蔽国外 `AAAA` 返回，同时在 **`ip6tables` 转发层（`FORWARD` / `mangle`）对非局域网、非国内 IPv6 目标网段执行 `REJECT --reject-with icmp6-adm-prohibited`**，即使设备使用硬编码 IPv6 或内置 DoH 也能毫秒级回退至受保护的 IPv4 TPROXY 通道！
- **动态网段白名单**：防锁死规则不硬编码 `192.168.31.0/24`，启动时动态枚举 `br-lan`（及可选访客网桥）接口网段与本机地址加入直连白名单。

### 5. 面板安全模型、设备级策略与资源护栏
- **面板自身安全**：
  - 默认仅绑定 `br-lan` 的 **IPv4 地址**（如 `192.168.31.1:端口`），严禁默认监听 `0.0.0.0` 或 `[::]`（彻底杜绝通过真机公网 IPv6 暴露到公网！）。
  - 首次访问强制设置管理员密码（Argon2/Bcrypt 哈希存储）；登录后颁发 `HttpOnly + SameSite=Strict` 会话 Cookie，所有 API 与 SSE 流均强制鉴权，并校验 `Host` 与 `Origin` 头防御 DNS Rebinding 与 CSRF；UI 查看 JSON 或导出日志默认对 UUID/密码/私钥脱敏（点击明文需二次确认）。（注：局域网内默认采用 HTTP 访问，文档明确说明内网明文风险，支持用户按需放置自签名证书开启 HTTPS）。
- **家庭网关设备级分流策略（首版预留并实现基础能力）**：
  - 以设备 **MAC 地址** 为主键（定期读取 `/proc/net/arp` 与 `/tmp/dhcp.leases` 自动展示局域网在线设备名称、IP、MAC）：
    - **设备直连白名单**（如游戏主机保 NAT 类型、智能家居、NAS PT 下载）：在 `iptables -m mac --mac-source` 层直接 `RETURN`，完全绕过 Xray 享受原厂硬件转发；
    - **设备指定节点分流**（如电视固定走流媒体节点）：通过 MAC->IP 映射注入 Xray `routing.rules` 的 `source` 字段路由至指定 `outboundTag`；
    - **自动故障切换（后续阶段）**：基于 Xray 原生 `observatory` + `balancer` 实现主备节点自动切换。
- **运行时资源护栏**：
  - 启动 `xray` 时注入环境变量 **`GOMEMLIMIT=96MiB`**、提升文件描述符上限 `RLIMIT_NOFILE=65535`，调整 `oom_score_adj`（优先保 SSH 与系统核心服务，万一 OOM 由外部看门狗触发 Fail-open）；
  - 路由规则支持一键将嗅探到的 `protocol: ["bittorrent"]` 流量强制 `direct` 直连（既防跑满代理内存和 `nf_conntrack`，又防节点被机场封禁）。

### 6. 本地仿真测试环境与完整生命周期脚本
- **修正测试分工**：
  - 前端 UI、URI 解析器、配置生成器与 `xray run -test` 在 Windows / WSL2 本地秒级单元测试与热更新联调；
  - 透明代理、`fw3 reload`、`procd` 与看门狗联调：**使用 Windows Hyper-V 运行 `OpenWrt 21.02.7 x86_64` 完整虚拟机**（同为 `Linux 5.4` 内核 + `iptables` + `ipset` + `BusyBox ash` + `dnsmasq`，性能快且行为一致；Docker Desktop 因共享 WSL2 内核不再承担防火墙仿真）；交叉编译出的 `aarch64` 产物通过「阶段 0」及真机灰测直接验证。
- **安装、升级、回滚与干净卸载**：提供一键 `install.sh` 与 `uninstall.sh`（干净移除 UCI `firewall include`、`crontab` 看门狗、`iptables/ip6tables` 自定义链、`ip rule`、`ipset`、`/tmp/ShellXray` 与 `/data/ShellXray`，恢复原厂纯净状态）。

---

## 五、分阶段里程碑与量化验收标准

| 阶段 | 核心交付内容 | 量化验收标准 |
| :--- | :--- | :--- |
| **M0：真机可行性预检** | 单测试机 IP 手工验证 `TPROXY` + `mtkhnat` + UBIFS 压缩比 | 测试机 TCP/UDP 代理全通；开启后国内直连千兆测速无明显衰减；`fw3 reload` 行为摸清 |
| **M1：核心闭环 MVP** | Rust 后端骨架 + 节点粘贴导入/删除 + Xray 启停 + TPROXY/IPv6 防泄漏 + 外部 Fail-open 看门狗 + 密码鉴权 | 1. 解决公网 IPv6 泄漏导致的阻断（双栈测试无 IPv6 抢答泄漏）；<br>2. `kill -9 xray` 后 **≤10 秒**内恢复或由看门狗自动摘规则回到直连；<br>3. `fw3 reload` 后 **≤5 秒**内自动补回规则；<br>4. 面板常驻 RSS 内存 **≤8 MB**，裸二进制 **≤4.5 MB** |
| **M2：完整 v2rayN 体验** | 高密度表格完善、单节点可视化/JSON 双模编辑、并发 `204` 真延迟测速、订阅防死锁更新、SSE 实时日志与流量速率 | 100 个节点并发真连接测速期间路由器不卡顿、内存回收正常；非法配置 100% 被 `xray run -test` 拦截且不断网 |
| **M3：家庭网关增强** | 局域网设备（MAC）直连白名单与分流、BT 自动直连保护、`observatory` 自动故障切换、一键卸载/备份恢复 | 指定 MAC 设备完全走直连（保留原厂硬件加速与 NAT 类型）；卸载脚本执行后系统零残留 |
