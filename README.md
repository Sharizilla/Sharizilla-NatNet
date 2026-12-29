# 🦖 Sharizilla-NatNet

> **轻量级容器网络编排 · Cloudflare 边缘配置网关与多端模板渲染实验项目**  
> 运行时内存仅 `~12MB`，面向超微型 NAT 容器（96MB~128MB）实现控制面与数据面解耦、零常驻用量观测与动态配置下发。

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![sing-box-lite](https://img.shields.io/badge/sing--box--lite-v1.14.12-success.svg)](https://github.com/Sharizilla/Sharizilla-NatNet/releases)
[![Runtime RAM](https://img.shields.io/badge/Container_RAM-~12MB_on_128MB_Alpine-brightgreen.svg)](docs/ARCHITECTURE.md)
[![Architecture](https://img.shields.io/badge/Architecture-详解白皮书-8A2BE2.svg)](docs/ARCHITECTURE.md)

> **🚧 早期迭代说明**：**优先推荐直接丢给 AI 助手辅助部署**（参考 [`SKILL.md`](SKILL.md) 与 [《AI 全托管执行指南》](docs/AI_AGENT_GUIDE.md)，遇报错和填端口更省心）。本项目目前仍处于快速迭代的早期阶段，代码与部分边界场景中可能会存在较多 Bug，欢迎提 Issue / PR 一起打磨；但**整体架构思路（控制面与数据面解耦、超微容器极简内核、零常驻流量账单）是清晰且正确的**。

---

## ⚡ 即开即用（复制一行直接跑）

### 模式 1：单机 30 秒秒开（`solo.sh` · 免域名 / 免 Cloudflare / 免 Python）

如果你只想在 **单台 Alpine / Debian / Ubuntu 小鸡或 VPS** 上立刻跑通 `Hysteria2`（支持端口跳跃）、`VLESS-Reality` 或 `AnyTLS`，SSH 登录后直接复制执行（装完随时输入 **`natnet-solo`** 唤出管理菜单）：

```sh
curl -fsSL https://raw.githubusercontent.com/Sharizilla/Sharizilla-NatNet/main/solo.sh -o /tmp/solo.sh && sh /tmp/solo.sh
```

> 自动适配 `amd64 / arm64`、`systemd / OpenRC / nohup`，向导自动区分 **独立 VPS** 与 **NAT 小鸡**（支持异端口 DNAT 转发与 3 秒自查），强制 `SHA256` 校验拉取官方透明构建内核 `sing-box-lite v1.14.12`，依据 `/proc/meminfo` 自动配置防 OOM `GOMEMLIMIT`。

### 模式 2：完整版私有控制面（本地交互菜单 · 零敏感 Token 上小鸡）

想要 **「换机不换订阅 + 一人一密独立账单 + 跨国链式中转 + Cloudflare 私有门户」**？在**你自己的电脑**上复制下面一行，自动创建隔离环境并弹出类似 `vasma` 的中文编号菜单（缺 `.env` 会逐项引导填写）：

- **Windows (PowerShell)：**
  ```powershell
  irm https://raw.githubusercontent.com/Sharizilla/Sharizilla-NatNet/main/install.ps1 | iex
  ```
- **Linux / macOS：**
  ```sh
  curl -fsSL https://raw.githubusercontent.com/Sharizilla/Sharizilla-NatNet/main/install.sh | sh
  ```

### 模式 3：丢给 AI 全托管

直接把 [`SKILL.md`](SKILL.md) 或 **[《AI 全托管执行指南》](docs/AI_AGENT_GUIDE.md)** 里的 Prompt 发给你的 AI 编程助手，免手抄离散端口，自动完成选机、部署与长期运维。

---

### 单机版 vs 完整版怎么选？

| 能力 | 单机版 (`solo.sh`) | 完整版 (`install.ps1` / `install.sh` -> `natnet menu`) |
| :--- | :---: | :---: |
| 需不需要域名 / Cloudflare | **不需要** | 需要 1 个已托管至 CF 的自定义域名（免费版即可） |
| 跑在哪里 | 目标 VPS / NAT 容器本机 | **你的本地电脑**（敏感 API Token 永不上传远端容器） |
| 协议支持 | Hysteria2 / VLESS-Reality / AnyTLS | Hy2 10端口跳跃 + AnyTLS 兜底 + VLESS-Reality + 跨机链式 |
| 配置热更新 / 多凭证用量观测 | — | ✅ **全支持**（21 模块 Worker + KV/D1） |
| 适合场景 | 30 秒验证单台容器 | 长期自用 / 多设备管理 / 多节点实验网格 |

<details>
<summary><b>🧭 第一次玩 NAT 小鸡？1 分钟看懂端口填法与选机避坑（新手必看）</b></summary>

普通独立 VPS 全端口开放，而 **NAT 小鸡是共享 IPv4，只能使用面板分配给你的端口**。部署前对照面板「端口映射表」填：

| 机器类型 | 监听端口（程序内） | 外网连接端口（客户端） | 跳跃端口 (`mport`) |
| :--- | :---: | :---: | :--- |
| **独立公网 IP VPS** | 随意（默认 `8443` / `443`） | 同监听端口（放行防火墙） | 可填区间（如 `30000-30500`） |
| **NAT（1:1 同端口）** | 如 `41001` | `41001`（与内网相同） | 不确定是否支持多对一转发请留空 |
| **NAT（异端口 DNAT 转发）** | 如 `8443`（内网端口） | 如 `35704`（外网端口） | 填已全部转到 `8443` 的外网端口 |

- **选购 5 条速记**：内存建议 **`≥ 128MB`**；警惕网卡 **`RX+TX` 双向计费**（实际可用量 ≈ 标注 ÷ 2.3）；下单前必看备注是否「禁 UDP / 纯落地」；Hy2 多端口跳跃建议 **`5~10` 个 UDP 端口**；入口机看三网延迟、落地机看低价原生 IP。
- 完整对照、协议区分与买前检查清单 👉 **[《NAT 小鸡端口映射与节点选购避坑指南》](docs/BUYING_GUIDE.md)**

</details>

---

## ✨ 为什么选择这套路线？

- 🔄 **配置热更新（节点更换无感切换）**：控制面与数据面彻底解耦。底层容器销毁重开并同步至 Cloudflare 边缘网关后，**各终端刷新配置即可平滑切换**。
- 🪶 **极致轻量化（96MB~128MB 小容器稳跑）**：静态裁剪内核 `sing-box-lite` + 零常驻定时脚本，**物理内存仅占 `~12MB`**，降低超微容器 OOM 风险。
- 🔒 **全加密边缘网关（源码零明文）**：节点凭据与访问白名单全量经 `secret_text` 加密绑定，内置**独立凭证月度用量观测**与**异常来源 IP 审计告警**。
- 🚀 **UDP 端口跳跃 + 跨机链式转发**：入口支持 UDP Hy2 多端口跳跃优化传输稳定性；海外节点支持 `detour` 链式转发与可选内嵌 WireGuard IPv6 双栈出口（详见 [WARP_IPV6_GUIDE.md](docs/WARP_IPV6_GUIDE.md)）。
- 🔌 **全商家双模通吃**：原生集成**独角鲸云 API**，也支持**任意第三方普通 SSH NAT / 独立 VPS**。

---

<details>
<summary><b>🏗️ 点击展开：完整全栈技术架构图与内核透明构建说明</b></summary>

```mermaid
flowchart TB
    subgraph Client["📱 终端客户端层 (永久固定订阅域名)"]
        Apps["sing-box 1.14+ / Clash Mihomo / Shadowrocket / v2rayN"]
    end

    subgraph ControlPlane["☁️ Cloudflare 边缘控制面 (21 模块 ES Worker · 零代理流量 · 源码零明文)"]
        Zone["纯净主域名 Zone (强制 ECH=off · HSTS · WAF · 15次/10s 限频)"]
        Worker["sub-portal Worker (Encrypted secret_text · 双主题按需懒加载 · 5s 批量读缓存)"]
        KV[("PORTAL_KV / 可选 PORTAL_DB D1 (按月分桶账单 & 7d 境外 IP 审计)")]
        Zone --> Worker
        Worker <--> KV
    end

    subgraph DataPlane["⚡ 超微 NAT 容器数据面 (~12MB RAM · 可热替换节点池)"]
        Entry["🇯🇵/🇭🇰/🇸🇬 入口节点 NAT (UDP Hy2 · 10端口跳跃 · 指纹钉扎)"]
        Exit["🇺🇸/🇪🇺 出口节点 NAT/VPS (VLESS-Reality TCP / Hy2 热备)"]
        WARP["🌐 可选内嵌 WireGuard (WARP IPv6 双栈出口)"]
        Entry ==>|"骨干网 detour / dialer-proxy 链式转发"| Exit
        Exit -.->|"特定域名按需双栈分流"| WARP
    end

    subgraph Ops["🛠️ 本地自动化与云端透明构建"]
        CLI["natnet.py 菜单 / CLI / AI Agent Skill"]
        GH["GitHub Actions (从 SagerNet/sing-box 官方源码自动构建 sing-box-lite)"]
        GH -.->|"SHA256 校验拉取"| CLI
    end

    Apps -->|"1. 直连拉取配置 (多网段 CF IP 容灾)"| Zone
    Apps ==>|"2. 加密传输数据流"| Entry
    Exit ==>|"3. 出口节点转发"| Internet(("🌍 Global Internet"))
    Entry -.->|"4. 30min 增量 HMAC 上报 (空闲 0 请求)"| Worker
    Exit -.->|"4. 30min 增量 HMAC 上报 (空闲 0 请求)"| Worker
    CLI -->|"API 自动编排"| ControlPlane
    CLI -->|"SSH 免密加固部署"| DataPlane
```

> **透明构建说明**：本仓库 Releases 中的 `sing-box-lite` 由公开的 [`.github/workflows/build-singbox-lite.yml`](.github/workflows/build-singbox-lite.yml) 在 GitHub 云端直接拉取 `SagerNet/sing-box` 官方源码静态裁剪构建（tags: `with_quic,with_utls,with_wireguard,with_v2ray_api`），构建日志与 `SHA256SUMS.txt` 全程公开可查。也可随时 Fork 本仓库自行编译并通过 `SINGBOX_LITE_REPO` / `NATNET_SOLO_REPO` 指向你自己的仓库。

</details>

<details>
<summary><b>📋 点击展开：完整版 4 步前置准备清单 (Prerequisites)</b></summary>

1. **自定义域名 1 个并托管至 Cloudflare（免费计划即可）**：
   - **不要为任何 VPS 节点的连接 IP 开启 Cloudflare 小云朵 (`Proxied`)**。
   - 控制面域名默认关闭 `ECH` 以提升各类网络环境下的 TLS 握手兼容性（初始化脚本会自动处理）。
2. **NAT 容器 / VPS（单机可跑，双机可组链式转发）**：
   - **入口节点（必选）**：重点关注链路延迟与丢包率，内存 `>= 96MB`，需 `1` 个 SSH TCP 端口 + `5~10` 个可用 UDP 端口。
   - **出口节点（可选）**：按需选用独立地区 IP，需 `1` 个 SSH TCP 端口 + `1+` 个外网 TCP 端口（跑 VLESS-Reality）。
   - **IPv6 双栈出口（可选）**：可接入 WireGuard / WARP IPv6 按域名分流（详见 [WARP_IPV6_GUIDE.md](docs/WARP_IPV6_GUIDE.md)）。
3. **API 密钥（最小权限原则）**：
   - **Cloudflare Scoped API Token**：`Workers Scripts: Edit`、`Workers KV Storage: Edit`、`Zone Settings: Edit`、`DNS: Edit`、`Zone WAF: Edit`（不授权 WAF 时 `init` 加 `--skip-waf` 即可）。
   - **服务器接入**：独角鲸云填 `NARWHAL_API_KEY`；其他任何商家直接用 `公网 IP + SSH 端口 + root 密码 + 可用端口段`。
4. **本地环境**：Python `3.10+` 与 `Git`（使用顶部 `install.ps1` / `install.sh` 会自动创建隔离 `.venv` 并安装依赖）。

</details>

<details>
<summary><b>📱 点击展开：完整版多端订阅端点一览</b></summary>

| 订阅路径 | 适用客户端 | 核心特性 |
| :--- | :--- | :--- |
| `/sing-box.json?token=...` | **sing-box `1.14.0+`** | 现代 `type: "fakeip"`、`store_fakeip`、Google 24 域防漏、三网段清洁 CF IP 防 TUN 死锁 |
| `/sing-box-global.json?token=...` | **sing-box 全局接管** *(仅管理员)* | 除内网与控制面外 100% 流量走代理 FakeIP |
| `/clash.yaml?token=...` | **Clash Verge Rev / Mihomo** | `respect-rules` + `direct-nameserver` 零泄露分流、SPKI 指纹钉扎、`dialer-proxy` 链式中转 |
| `/shadowrocket.yaml?token=...` | **iOS Shadowrocket** | 纯净 `proxies:` YAML（完整支持 Hy2 端口跳跃与链式中转） |
| `/sub.txt?token=...` | **v2rayN / NekoBox / 通用** | 默认返回直连节点 Base64 URI；检测到 Shadowrocket UA 自动切 YAML |
| `/admin?key=<ADMIN_KEY>` | **管理员浏览器后台** | 恒定时间 HMAC 鉴权看板、月流量与网卡损耗比、趋势图与一键清零 |
| `/download/sing-box/*` | **鉴权客户端加速下载** | 自动探测 GitHub 最新 `1.14.x` 稳定版（fallback `v1.14.12`） |

</details>

<details>
<summary><b>🧰 点击展开：常用 CLI 命令速查 (`natnet.py`)</b></summary>

```bash
# 0. 打开中文编号交互菜单（无参数默认也是进入菜单）
python natnet.py

# 1. 一键声明式全栈通关（填好 .env 与 bootstrap.yaml 后执行）
python natnet.py bootstrap --show-secrets

# 2. 单独初始化 Cloudflare 控制面（自动查 ID、建 PORTAL_KV、关 ECH、发 21 模块 Worker 门户）
python natnet.py init --show-secrets

# 3. 部署或更换节点（支持 Hy2 多端口跳跃、可选 AnyTLS 后量子 TCP 兜底与 VLESS 落地）
python natnet.py deploy-vpn <VM_UUID> --label "🇯🇵 日本" [--enable-anytls]
python natnet.py deploy-ssh --host 198.51.100.20 --ssh-port 41022 --password "xxx" --udp-ports "41001-41010" --enable-vless-exit --vless-port 41020 --label "🇺🇸 美南" --region US

# 4. 编排跨国链式中转
python natnet.py chain --entry 日本 --exit 美南 --title "🇺🇸 美南-中转"

# 5. 三级无损热部署（优先 --portal-only 0SSH / --hot-only 0重启）
python natnet.py sync-users --portal-only
python natnet.py sync-users --hot-only
python natnet.py sync-users [--skip-active] [--skip-binary-upgrade]

# 6. 一人一密白名单用户增删查
python natnet.py user list --show-secrets
python natnet.py user add "朋友小王" --sync
python natnet.py user del "朋友小王" --sync

# 7. 流量、网卡损耗比、SNMP 1s 实时增量与只读健康体检
python natnet.py audit [--no-write] [--with-ssh-nic] [--check-health]

# 8. 离线全栈回归测试（零网络依赖）
python natnet.py test
```

> **Optional Cloudflare D1 主库模式**：建库并执行 `scripts/migrations/0001_init.sql` 后，在 `.env` 配置 `CF_PORTAL_D1_ID` 与 `CF_PORTAL_STORAGE_MODE=d1_only`，可用 `python natnet.py migrate-d1` 与 `python natnet.py diff-d1` 完成迁移和对账。

</details>

---

## 📚 深入文档导航

- 🧭 **[新手必读：NAT 端口映射与节点选购避坑指南 (`docs/BUYING_GUIDE.md`)](docs/BUYING_GUIDE.md)**
- 🏗️ **[完整项目技术架构详解 (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)**
- 🛠️ **[手动部署完整指南 (`docs/MANUAL_GUIDE.md`)](docs/MANUAL_GUIDE.md)**
- 🤖 **[AI 全托管执行指南 (`docs/AI_AGENT_GUIDE.md`)](docs/AI_AGENT_GUIDE.md)**
- 🌐 **[可选进阶：内嵌 WireGuard / WARP IPv6 双栈出口指南 (`docs/WARP_IPV6_GUIDE.md`)](docs/WARP_IPV6_GUIDE.md)**
- 🩺 **[全栈实战故障排障宝典 (`docs/TROUBLESHOOTING.md`)](docs/TROUBLESHOOTING.md)**

---

## ⚖️ 合规声明与开源许可

本项目基于 [MIT License](LICENSE) 开源，仅用于超微型 Linux 容器资源调优、边缘 Serverless 网关安全架构及跨境企业/学术网络通信技术研究。请严格遵守所在国家或地区法律法规及云服务商服务条款（ToS），切勿用于任何违法违规用途。
