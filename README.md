# Rule · 三端原生零妥协分流规则集

基于个人家庭网络拓扑（[`carrotluo5/Lan`](https://github.com/carrotluo5/Lan)）与 Surge Mac / fnOS Mihomo（Docker TUN）真实流量审计维护的多端分流规则集。由 [`scripts/build_and_verify.py`](scripts/build_and_verify.py) 从单一标准清洗模型出发，分别为 **Surge**、**Loon**、**Mihomo** 各自构建**最原生、最高效、零格式妥协**的规则集产物，不迁就跨端最小公共子集。

---

## 一、各端目录架构与设计取舍

| 端 | 目录与产物格式 | 解锁的原生能力与优化 | DNS / Fake-IP 防泄漏机制 | 内核编译与性能 |
|---|---|---|---|---|
| **Surge**<br>（Mac / iOS / tvOS） | `Surge/*.list`（30 个单层文件） | 1. 单服务单文件，保留完整 Surge 原生原语：`DOMAIN-WILDCARD`、`USER-AGENT`、macOS `PROCESS-NAME`（Surge iOS 会自动静默忽略）；<br>2. 主配置全量挂载 `,extended-matching`（匹配 TLS SNI & HTTP Host）；<br>3. `[Rule]` 段仅需 30 行，清爽防呆。 | 1. 全部 30 个 `.list` 内的 `IP-CIDR` / `IP-CIDR6` / `IP-ASN` **行内强制 `,no-resolve`**，彻底保证上半段 **100% 零提前 DNS 解析**，且杜绝海外 `no-resolve` 规则受后续国内 DNS 污染 IP 误命中；<br>2. 仅在底部 `GEOIP,CN,DIRECT` 前留一条 Surge 内置 `RULE-SET,LAN,DIRECT` 兜底解析后落入内网 IP 的域名；<br>3. `Lan.list` 明确排除 `198.18.0.0/15` Fake-IP 段。 | Surge 6 自动将混合 `RULE-SET` 预处理编译为磁盘/树索引 + 二进制 IP/ASN 查询。 |
| **Loon**<br>（iOS / macOS / tvOS） | `Loon/*.list`（30 个单层文件） | 1. 单服务单文件，契合 Loon `[Remote Rule]` 订阅与界面管理；<br>2. 保留 `USER-AGENT`，保留 `DOMAIN-KEYWORD` 以 100% 兼容全版本 Loon；<br>3. 剔除 `PROCESS-NAME` 与 `DOMAIN-WILDCARD`。 | 所有 `IP-CIDR` / `IP-CIDR6` / `IP-ASN` 强制自带 `,no-resolve`；`Lan.list` 明确排除 `198.18.0.0/15`。 | Loon 原生文本规则集解析。 |
| **Mihomo**<br>（fnOS Docker / Kwrt Nikki） | `Mihomo/domain/*.mrs`（30）<br>`Mihomo/ip/*.mrs`（13）<br>`Mihomo/classical/*.list`（12） | 1. 因 `.mrs` 二进制格式只支持纯域名或纯 CIDR，故仅在 Mihomo 拆分三目录；<br>2. 纯域名与 CIDR 分别编译为 **`.mrs`（Zstd 压缩二进制树）**；<br>3. `classical/*.list` 仅保留 `.mrs` 无法表达的 `DOMAIN-WILDCARD`、`DOMAIN-KEYWORD`、`IP-ASN`（零重复、极精简）；<br>4. 剔除 `classical` 不支持的 `USER-AGENT` / `URL-REGEX` / `PROCESS-NAME`。 | 1. `Lan_ip` 顶层加 `,no-resolve`；<br>2. **10 个海外 `*_ip,no-resolve` 必须排在 `Lan_ip` / `Apple_ip` / `BiliBili_ip` / `GEOIP,CN` 之前**（避免在前置可解析规则触发 DNS 后拿污染 IP 误命中）；<br>3. `Lan` 明确排除 `198.18.0.0/15`。 | `.mrs` 零 YAML/文本反序列化开销、内存极低、启动毫秒级加载。 |

---

## 二、仓库目录结构

```text
Rule/
├── Surge/               # 30 个单层原生规则集（含 WILDCARD / UA / PROCESS-NAME + 全量 IP/ASN,no-resolve）
├── Loon/                # 30 个独立文本规则集（DOMAIN / SUFFIX / KEYWORD / UA / IP-CIDR(6) / IP-ASN,no-resolve）
├── Mihomo/
│   ├── domain/          # 30 个 .mrs 二进制域名树（behavior: domain, format: mrs）
│   ├── ip/              # 13 个 .mrs 二进制 CIDR 树（behavior: ipcidr, format: mrs）
│   └── classical/       # 12 个极简文本残差集（仅 DOMAIN-WILDCARD / KEYWORD / IP-ASN,no-resolve）
└── scripts/
    └── build_and_verify.py
```

---

## 三、30 个规则集清单（按 `EVAL_CHAIN` 匹配顺序）

Raw 前缀：`https://raw.githubusercontent.com/carrotluo5/Rule/main/`

| 顺序 | 规则集 | 推荐策略组 | Surge (`.list`) | Loon (`.list`) | Mihomo (`domain.mrs` / `ip.mrs` / `classical`) | 核心清洗与原语特性说明 |
|---:|---|---|---:|---:|---:|---|
| 1 | `Lan` | `DIRECT` | 32 | 32 | 15 / 17 / — | 家庭 LAN `10.0.0.0/24`、上行 `192.168.1.0/24`、`.local`/`.lan`/`.invalid` 与 `100.64.0.0/10`；**排除 `198.18.0.0/15` Fake-IP 段** |
| 2 | `ChatGPT` | `AI` | 30 | 30 | 23 / 4 / 3 | OpenAI / ChatGPT / Sora / Codex；Surge & Mihomo 将 `chatgpt-async-webps-prod` 升级为 `DOMAIN-WILDCARD`；剔除共享 SaaS |
| 3 | `Gemini` | `AI` | 51 | 51 | 51 / — / — | Gemini / AI Studio / NotebookLM / Google Antigravity / Cloud Code 全系域名 |
| 4 | `MetaAI` | `AI` | 10 | 10 | 10 / — / — | Meta AI / Llama / Muse；剔除 `atmeta.com` 与通用 `developer.meta.com` |
| 5 | `Claude` | `AI` | 30 | 30 | 27 / 2 / 1 | Anthropic / Claude / MCP（含 `IP-ASN,399358`）；剔除误劫持 GCS 的 `storage.googleapis.com` 与过宽关键字 |
| 6 | `Grok` | `AI` | 6 | 6 | 6 / — / — | Grok / xAI / SpaceX AI（`grok.com`、`grok.x.com`、`grokbot.com`、`grokipedia.com`、`x.ai`、`spacex.ai`），排在 `Twitter` 之前精准入 `AI` 组且不误伤 `spacex.com`/`starlink.com` |
| 7 | `OpenCode` | `AI` | 4 | 4 | 4 / — / — | OpenCode（Anomaly）AI 编程助手、Zen/Go 推理接口（`opencode.ai`）、官方短链/分享域（`opncd.ai`）、模型目录（`models.dev`）与内置 Exa MCP 搜索（精确 `mcp.exa.ai`）；排除无关 `opencode.cloud`/`opencode.sh`/`exa.ai` |
| 8 | `Speedtest` | `Proxies` | 32 | 32 | 31 / — / — | 核心测速后缀 + `USER-AGENT,SpeedTest*`；剔除 3,394 条过期单节点 FQDN、`mensura.cdn-apple.com` 与 `.cn` |
| 9 | `EHGallery` | `US` | 7 | 7 | 6 / 1 / — | E-Hentai / ExHentai 专用分流列表 |
| 10 | `Apple` | `Apple` | 245 | 237 | 219 / 13 / — | 合并 SukkaW 与真实 Apple/iCloud CN；恢复 5 条 `USER-AGENT`；Surge 独占 8 条 macOS `PROCESS-NAME`（含 `geod`/`apsd` 等，排除 `trustd`）；清除 1,500+ 条假鞋垃圾域名 |
| 11 | `YouTube` | `Proxies` | 184 | 184 | 178 / 3 / 1 | YouTube 网页、视频流、API 与 2 条 `USER-AGENT`；剔除 `gvt1/gvt2`（由下方 `Google` 接管） |
| 12 | `Google` | `Google` | 715 | 715 | 707 / 2 / 6 | Google 搜索、Firebase、GCS、`gvt1/gvt2` 等；剔除 `Gemini` / `YouTube` 已覆盖条目 |
| 13 | `GitHub` | `Github` | 65 | 65 | 64 / — / 1 | GitHub / Copilot / npm / ghcr；剔除 `sourcegraph.com` 与阿里云镜像 |
| 14 | `Microsoft` | `Microsoft` | 726 | 726 | 719 / — / 5 | Microsoft / Azure / Xbox / Office + `Microsoft*` / `OneDrive*` UA；剔除共享 CDN 与 GitHub 重复项 |
| 15 | `Mozilla` | `Proxies` | 72 | 72 | 72 / — / — | Mozilla / Firefox / MDN / Rust 生态（含 `sentry.prod.mozaws.net`） |
| 16 | `QQ` | `DIRECT` | 38 | 38 | 38 / — / — | QQ / 微信 / 腾讯云国内核心域名（`gtimg.cn`、`myqcloud.com`、`tencentcos.cn`、`idqqimg.com` 等） |
| 17 | `Telegram` | `Telegram` | 45 | 45 | 24 / 15 / 6 | Telegram 域名、归并后官方 IPv4/IPv6 CIDR 与 5 个官方 `IP-ASN` |
| 18 | `Twitter` | `Twitter` | 54 | 54 | 30 / 19 / 5 | 融合 MCX/SukkaW/bm7/yfamilys 的 X/Twitter 域名（含 `vxtwitter`/`fxtwitter`/`fixupx`）、归并 IPv4/IPv6 CIDR 与 4 个官方 `IP-ASN`（排除 Grok/xAI） |
| 19 | `Epic` | `Proxies` | 31 | 31 | 30 / — / 1 | Epic Games / Unreal Engine / Fab / ArtStation；剔除 `helpshift.com` |
| 20 | `PlayStation` | `Proxies` | 6 | 6 | 6 / — / — | PlayStation 海外服务域名（排除国行 `.cn`） |
| 21 | `SteamCN` | `DIRECT` | 21 | 21 | 21 / — / — | Steam 国区与下载 CDN（含 `queniuqe.com`、`lv.queniujq.cn` 等） |
| 22 | `Steam` | `Steam` | 62 | 62 | 47 / 12 / 3 | Steam 海外商店与社区；剔除 `SteamCN` 重叠与 `steamunlocked.net` |
| 23 | `Nintendo` | `Proxies` | 115 | 115 | 115 / — / — | Nintendo 海外 eShop 与账号服务；剔除腾讯国行 `.cn` |
| 24 | `Endfield` | `Proxies` | 2 | 2 | 2 / — / — | Arknights: Endfield 国际服（Asia 主入口 `beyond-asiapacific.gryphline.com` → `beyond-tyo`，东京）；Gryphline 全球账号/配置/游戏域名与 `hg-cdn.com` 静态资源，排除国服 `hypergryph.com`/`hycdn.cn` |
| 25 | `SilverPalace` | `Proxies` | 2 | 2 | 2 / — / — | 白银之城（Silver Palace）国际服（Elementa 全球官网/登录/启动器/游戏资源 `elementagames.com`、`silverpalacegame.com`，实测新加坡/HKG 边缘优先，Surge Mac 可指向 `HK`）；严格排除国服 `silverpalace.cn`/`leyuansu.com`/`happyelements.*` 与无关 `elementa.sg` |
| 26 | `QQMusic` | `DIRECT` | 7 | 7 | 7 / — / — | QQ 音乐核心域名 |
| 27 | `BiliBili` | `DIRECT` | 69 | 69 | 62 / 7 / — | B 站大陆域名与官方 IP；剔除 50 条失效 MCDN、`smtcdns.net` 与国际版 `bilibili.tv`/`biliintl.com` |
| 28 | `DouYin` | `DIRECT` | 91 | 91 | 91 / — / — | 抖音、西瓜、头条（含 `toutiaoapi.com`）、汽水音乐；严格隔离 TikTok |
| 29 | `ProxyMedia` | `Proxies` | 267 | 266 | 228 / 18 / 21 | 海外流媒体（含 `byspotify.com`）；Surge & Mihomo 将 5 个易误杀关键字升级为 6 条 `DOMAIN-WILDCARD`（精准防 `.evil.com` 劫持） |
| 30 | `ProxyLite` | `Proxies` | 893 | 892 | 843 / 34 / 13 | 海外高频域名兜底 + `Duolingo*`/`PayPal*`/`WhatsApp*` UA；`.pinterest.` 升级为 `*.pinterest.*` / `pinterest.*`；剔除 CN IP、宽泛 AWS 网段及 `Grok`/`OpenCode`/`Twitter` 已接管项 |

---

## 四、客户端引用模板

### 1. Surge（`[Rule]`）

```ini
[Rule]
# ══ 0. 局域网与本地域名优先直连（行内 IP 全带 no-resolve，零提前 DNS 解析）══
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Lan.list,DIRECT,extended-matching

# ══ 1. 进程规则（可选，仅 Surge Mac 生效；Surge iOS 自动忽略）══
PROCESS-NAME,/Applications/UURemote.app/,DIRECT
PROCESS-NAME,/Applications/QQMusic.app/,DIRECT
PROCESS-NAME,/Applications/QQ.app/,DIRECT
PROCESS-NAME,/Applications/Telegram.app/,Telegram
PROCESS-NAME,/Applications/AyuGram.app/,Telegram

# ══ 2. 精专小列表（开启 extended-matching 匹配 TLS SNI & HTTP Host；行内 IP/ASN 全自带 no-resolve）══
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ChatGPT.list,AI,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Gemini.list,AI,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/MetaAI.list,AI,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Claude.list,AI,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Grok.list,AI,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/OpenCode.list,AI,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Speedtest.list,Proxies,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/EHGallery.list,US,extended-matching

# ══ 3. 大服务域名组 ══
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Apple.list,Apple,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/YouTube.list,Proxies,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Google.list,Google,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/GitHub.list,Github,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Microsoft.list,Microsoft,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Mozilla.list,Proxies,extended-matching

# ══ 4. 社交与游戏平台 ══
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/QQ.list,DIRECT,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Telegram.list,Telegram,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Twitter.list,Twitter,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Epic.list,Proxies,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/PlayStation.list,Proxies,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/SteamCN.list,DIRECT,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Steam.list,Steam,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Nintendo.list,Proxies,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/Endfield.list,Proxies,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/SilverPalace.list,Proxies,extended-matching

# ══ 5. 流媒体与海外兜底 ══
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/QQMusic.list,DIRECT,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/BiliBili.list,DIRECT,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/DouYin.list,DIRECT,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ProxyMedia.list,Proxies,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ProxyLite.list,Proxies,extended-matching

# ══ 6. 底部解析后兜底（保留内置 LAN 接管解析后落入内网 IP 的域名 + 中国 GeoIP 兜底）══
RULE-SET,LAN,DIRECT
GEOIP,CN,DIRECT
FINAL,Proxies,dns-failed
```

### 2. Loon（`[Remote Rule]` + `[Rule]`）

```ini
[Remote Rule]
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Lan.list, policy=DIRECT, tag=Lan, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/ChatGPT.list, policy=AI, tag=ChatGPT, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Gemini.list, policy=AI, tag=Gemini, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/MetaAI.list, policy=AI, tag=MetaAI, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Claude.list, policy=AI, tag=Claude, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Grok.list, policy=AI, tag=Grok, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/OpenCode.list, policy=AI, tag=OpenCode, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Speedtest.list, policy=Proxies, tag=Speedtest, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/EHGallery.list, policy=US, tag=EHGallery, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Apple.list, policy=Apple, tag=Apple, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/YouTube.list, policy=Proxies, tag=YouTube, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Google.list, policy=Google, tag=Google, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/GitHub.list, policy=Github, tag=GitHub, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Microsoft.list, policy=Microsoft, tag=Microsoft, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Mozilla.list, policy=Proxies, tag=Mozilla, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/QQ.list, policy=DIRECT, tag=QQ, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Telegram.list, policy=Telegram, tag=Telegram, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Twitter.list, policy=Twitter, tag=Twitter, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Epic.list, policy=Proxies, tag=Epic, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/PlayStation.list, policy=Proxies, tag=PlayStation, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/SteamCN.list, policy=DIRECT, tag=SteamCN, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Steam.list, policy=Steam, tag=Steam, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Nintendo.list, policy=Proxies, tag=Nintendo, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Endfield.list, policy=Proxies, tag=Endfield, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/SilverPalace.list, policy=Proxies, tag=SilverPalace, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/QQMusic.list, policy=DIRECT, tag=QQMusic, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/BiliBili.list, policy=DIRECT, tag=BiliBili, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/DouYin.list, policy=DIRECT, tag=DouYin, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/ProxyMedia.list, policy=Proxies, tag=ProxyMedia, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/ProxyLite.list, policy=Proxies, tag=ProxyLite, enabled=true

[Rule]
GEOIP,CN,DIRECT
FINAL,Proxies
```

### 3. Mihomo（`rule-providers` + `rules`）

```yaml
rp_domain_mrs: &rp_domain_mrs
  type: http
  behavior: domain
  format: mrs
  interval: 86400

rp_ip_mrs: &rp_ip_mrs
  type: http
  behavior: ipcidr
  format: mrs
  interval: 86400

rp_classical_text: &rp_classical_text
  type: http
  behavior: classical
  format: text
  interval: 86400

rule-providers:
  # 1. Domain (.mrs)
  Lan_domain:         { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Lan.mrs",         path: "./ruleset/domain/Lan.mrs" }
  ChatGPT_domain:     { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/ChatGPT.mrs",     path: "./ruleset/domain/ChatGPT.mrs" }
  Gemini_domain:      { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Gemini.mrs",      path: "./ruleset/domain/Gemini.mrs" }
  MetaAI_domain:      { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/MetaAI.mrs",      path: "./ruleset/domain/MetaAI.mrs" }
  Claude_domain:      { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Claude.mrs",      path: "./ruleset/domain/Claude.mrs" }
  Grok_domain:        { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Grok.mrs",        path: "./ruleset/domain/Grok.mrs" }
  OpenCode_domain:    { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/OpenCode.mrs",    path: "./ruleset/domain/OpenCode.mrs" }
  Speedtest_domain:   { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Speedtest.mrs",   path: "./ruleset/domain/Speedtest.mrs" }
  EHGallery_domain:   { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/EHGallery.mrs",   path: "./ruleset/domain/EHGallery.mrs" }
  Apple_domain:       { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Apple.mrs",       path: "./ruleset/domain/Apple.mrs" }
  YouTube_domain:     { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/YouTube.mrs",     path: "./ruleset/domain/YouTube.mrs" }
  Google_domain:      { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Google.mrs",      path: "./ruleset/domain/Google.mrs" }
  GitHub_domain:      { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/GitHub.mrs",      path: "./ruleset/domain/GitHub.mrs" }
  Microsoft_domain:   { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Microsoft.mrs",   path: "./ruleset/domain/Microsoft.mrs" }
  Mozilla_domain:     { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Mozilla.mrs",     path: "./ruleset/domain/Mozilla.mrs" }
  QQ_domain:          { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/QQ.mrs",          path: "./ruleset/domain/QQ.mrs" }
  Telegram_domain:    { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Telegram.mrs",    path: "./ruleset/domain/Telegram.mrs" }
  Twitter_domain:     { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Twitter.mrs",     path: "./ruleset/domain/Twitter.mrs" }
  Epic_domain:        { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Epic.mrs",        path: "./ruleset/domain/Epic.mrs" }
  PlayStation_domain: { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/PlayStation.mrs", path: "./ruleset/domain/PlayStation.mrs" }
  SteamCN_domain:     { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/SteamCN.mrs",     path: "./ruleset/domain/SteamCN.mrs" }
  Steam_domain:       { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Steam.mrs",       path: "./ruleset/domain/Steam.mrs" }
  Nintendo_domain:    { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Nintendo.mrs",    path: "./ruleset/domain/Nintendo.mrs" }
  Endfield_domain:    { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Endfield.mrs",    path: "./ruleset/domain/Endfield.mrs" }
  SilverPalace_domain: { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/SilverPalace.mrs", path: "./ruleset/domain/SilverPalace.mrs" }
  QQMusic_domain:     { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/QQMusic.mrs",     path: "./ruleset/domain/QQMusic.mrs" }
  BiliBili_domain:    { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/BiliBili.mrs",    path: "./ruleset/domain/BiliBili.mrs" }
  DouYin_domain:      { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/DouYin.mrs",      path: "./ruleset/domain/DouYin.mrs" }
  ProxyMedia_domain:  { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/ProxyMedia.mrs",  path: "./ruleset/domain/ProxyMedia.mrs" }
  ProxyLite_domain:   { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/ProxyLite.mrs",   path: "./ruleset/domain/ProxyLite.mrs" }

  # 2. IP CIDR (.mrs)
  Lan_ip:             { <<: *rp_ip_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/ip/Lan.mrs",             path: "./ruleset/ip/Lan.mrs" }
  ChatGPT_ip:         { <<: *rp_ip_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/ip/ChatGPT.mrs",         path: "./ruleset/ip/ChatGPT.mrs" }
  Claude_ip:          { <<: *rp_ip_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/ip/Claude.mrs",          path: "./ruleset/ip/Claude.mrs" }
  EHGallery_ip:       { <<: *rp_ip_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/ip/EHGallery.mrs",       path: "./ruleset/ip/EHGallery.mrs" }
  Apple_ip:           { <<: *rp_ip_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/ip/Apple.mrs",           path: "./ruleset/ip/Apple.mrs" }
  YouTube_ip:         { <<: *rp_ip_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/ip/YouTube.mrs",         path: "./ruleset/ip/YouTube.mrs" }
  Google_ip:          { <<: *rp_ip_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/ip/Google.mrs",          path: "./ruleset/ip/Google.mrs" }
  Telegram_ip:        { <<: *rp_ip_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/ip/Telegram.mrs",        path: "./ruleset/ip/Telegram.mrs" }
  Twitter_ip:         { <<: *rp_ip_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/ip/Twitter.mrs",         path: "./ruleset/ip/Twitter.mrs" }
  Steam_ip:           { <<: *rp_ip_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/ip/Steam.mrs",           path: "./ruleset/ip/Steam.mrs" }
  BiliBili_ip:        { <<: *rp_ip_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/ip/BiliBili.mrs",        path: "./ruleset/ip/BiliBili.mrs" }
  ProxyMedia_ip:      { <<: *rp_ip_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/ip/ProxyMedia.mrs",      path: "./ruleset/ip/ProxyMedia.mrs" }
  ProxyLite_ip:       { <<: *rp_ip_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/ip/ProxyLite.mrs",       path: "./ruleset/ip/ProxyLite.mrs" }

  # 3. Classical 残差集（仅 DOMAIN-WILDCARD / DOMAIN-KEYWORD / IP-ASN）
  ChatGPT_classical:    { <<: *rp_classical_text, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/classical/ChatGPT.list",    path: "./ruleset/classical/ChatGPT.list" }
  Claude_classical:     { <<: *rp_classical_text, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/classical/Claude.list",     path: "./ruleset/classical/Claude.list" }
  YouTube_classical:    { <<: *rp_classical_text, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/classical/YouTube.list",    path: "./ruleset/classical/YouTube.list" }
  Google_classical:     { <<: *rp_classical_text, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/classical/Google.list",     path: "./ruleset/classical/Google.list" }
  GitHub_classical:     { <<: *rp_classical_text, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/classical/GitHub.list",     path: "./ruleset/classical/GitHub.list" }
  Microsoft_classical:  { <<: *rp_classical_text, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/classical/Microsoft.list",  path: "./ruleset/classical/Microsoft.list" }
  Telegram_classical:   { <<: *rp_classical_text, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/classical/Telegram.list",   path: "./ruleset/classical/Telegram.list" }
  Twitter_classical:    { <<: *rp_classical_text, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/classical/Twitter.list",    path: "./ruleset/classical/Twitter.list" }
  Epic_classical:       { <<: *rp_classical_text, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/classical/Epic.list",       path: "./ruleset/classical/Epic.list" }
  Steam_classical:      { <<: *rp_classical_text, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/classical/Steam.list",      path: "./ruleset/classical/Steam.list" }
  ProxyMedia_classical: { <<: *rp_classical_text, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/classical/ProxyMedia.list", path: "./ruleset/classical/ProxyMedia.list" }
  ProxyLite_classical:  { <<: *rp_classical_text, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/classical/ProxyLite.list",  path: "./ruleset/classical/ProxyLite.list" }

rules:
  # ══ 0. 局域网与本地域名优先直连 ══
  - RULE-SET,Lan_ip,DIRECT,no-resolve
  - RULE-SET,Lan_domain,DIRECT

  # ══ 1. 业务域名与残差集（classical 必须带 no-resolve；全程零提前 DNS 解析）══
  - RULE-SET,ChatGPT_domain,AI
  - RULE-SET,ChatGPT_classical,AI,no-resolve
  - RULE-SET,Gemini_domain,AI
  - RULE-SET,MetaAI_domain,AI
  - RULE-SET,Claude_domain,AI
  - RULE-SET,Claude_classical,AI,no-resolve
  - RULE-SET,Grok_domain,AI
  - RULE-SET,OpenCode_domain,AI
  - RULE-SET,Speedtest_domain,Proxies
  - RULE-SET,EHGallery_domain,US
  - RULE-SET,Apple_domain,Apple
  - RULE-SET,YouTube_domain,Proxies
  - RULE-SET,YouTube_classical,Proxies,no-resolve
  - RULE-SET,Google_domain,Google
  - RULE-SET,Google_classical,Google,no-resolve
  - RULE-SET,GitHub_domain,Github
  - RULE-SET,GitHub_classical,Github,no-resolve
  - RULE-SET,Microsoft_domain,Microsoft
  - RULE-SET,Microsoft_classical,Microsoft,no-resolve
  - RULE-SET,Mozilla_domain,Proxies
  - RULE-SET,QQ_domain,DIRECT
  - RULE-SET,Telegram_domain,Telegram
  - RULE-SET,Telegram_classical,Telegram,no-resolve
  - RULE-SET,Twitter_domain,Twitter
  - RULE-SET,Twitter_classical,Twitter,no-resolve
  - RULE-SET,Epic_domain,Proxies
  - RULE-SET,Epic_classical,Proxies,no-resolve
  - RULE-SET,PlayStation_domain,Proxies
  - RULE-SET,SteamCN_domain,DIRECT
  - RULE-SET,Steam_domain,Steam
  - RULE-SET,Steam_classical,Steam,no-resolve
  - RULE-SET,Nintendo_domain,Proxies
  - RULE-SET,Endfield_domain,Proxies
  - RULE-SET,SilverPalace_domain,Proxies
  - RULE-SET,QQMusic_domain,DIRECT
  - RULE-SET,BiliBili_domain,DIRECT
  - RULE-SET,DouYin_domain,DIRECT
  - RULE-SET,ProxyMedia_domain,Proxies
  - RULE-SET,ProxyMedia_classical,Proxies,no-resolve
  - RULE-SET,ProxyLite_domain,Proxies
  - RULE-SET,ProxyLite_classical,Proxies,no-resolve

  # ══ 2. 海外 IP CIDR (.mrs)（带 no-resolve；必须排在任何触发 DNS 解析的规则之前，仅匹配纯 IP 直连）══
  - RULE-SET,ChatGPT_ip,AI,no-resolve
  - RULE-SET,Claude_ip,AI,no-resolve
  - RULE-SET,EHGallery_ip,US,no-resolve
  - RULE-SET,YouTube_ip,Proxies,no-resolve
  - RULE-SET,Google_ip,Google,no-resolve
  - RULE-SET,Telegram_ip,Telegram,no-resolve
  - RULE-SET,Twitter_ip,Twitter,no-resolve
  - RULE-SET,Steam_ip,Steam,no-resolve
  - RULE-SET,ProxyMedia_ip,Proxies,no-resolve
  - RULE-SET,ProxyLite_ip,Proxies,no-resolve

  # ══ 3. 中国域名兜底（先于可解析 IP 规则，避免国内域名落入外网解析）══
  - DOMAIN-SUFFIX,cn,DIRECT
  - GEOSITE,cn,DIRECT

  # ══ 4. 可解析 IP CIDR (.mrs) 与中国 GeoIP 兜底（共享单次国内 DoH 解析，不受 GFW 污染）══
  - RULE-SET,Lan_ip,DIRECT
  - RULE-SET,Apple_ip,Apple
  - RULE-SET,BiliBili_ip,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,Proxies
```

---

## 五、本地构建与五重自动校验

首次构建前需安装本机 `mihomo` CLI（仅用于离线 `.mrs` 编译与配置/规则校验，无需启动后台服务）：

```bash
brew install mihomo
python3 scripts/build_and_verify.py
```

脚本会自动完成：
1. 生成 `Surge/`、`Loon/`、`Mihomo/` 全部三套原生规则集产物；
2. **Assertion A**：校验三端文件清单（30 个 `Surge/*.list`、30 个 `Loon/*.list`、30 个 `Mihomo/domain/*.mrs` + 13 个 `Mihomo/ip/*.mrs` + 12 个 `Mihomo/classical/*.list`）、UTF-8/LF 纯净度、`,no-resolve` 策略、`198.18.0.0/15` 排除与 `.mrs` Zstd 魔数；
3. **Assertion B**：运行 502 项跨三端回归测试矩阵（含精准通配符防劫持、`USER-AGENT` 与 macOS `PROCESS-NAME` 分平台校验）；
4. **Assertion C**：调用本机 `surge-cli --check` 对临时替换后的完整 Surge 配置（30 个单层 `Surge/*.list` 挂载 `,extended-matching` + 底部 `RULE-SET,LAN,DIRECT`）执行引擎校验；
5. **Assertion D**：调用 `mihomo -t` 及临时 Mihomo 内核加载器校验全部 55 个 `rule-providers`（3,891 条规则 0 警告）；
6. **Assertion E**：回放本机 Surge `this-month` 1,608 个真实域名流量并校验三端域名路由 0 分歧。
