# Rule · 三端原生零妥协分流规则集

基于个人家庭网络拓扑（[`carrotluo5/Lan`](https://github.com/carrotluo5/Lan)）与 Surge Mac / fnOS Mihomo（Docker TUN）真实流量审计维护的多端分流规则集。由 [`scripts/build_and_verify.py`](scripts/build_and_verify.py) 从单一标准清洗模型出发，分别为 **Surge**、**Loon**、**Mihomo** 各自构建**最原生、最高效、零格式妥协**的规则集产物，不迁就跨端最小公共子集。

---

## 一、为什么拆分三目录而非统一 `.list`？

| 端 | 目录与产物格式 | 解锁的原生能力与优化 | DNS / Fake-IP 防泄漏机制 | 内核编译与性能 |
|---|---|---|---|---|
| **Surge**<br>（Mac / iOS / tvOS） | `Surge/non_ip/*.list`（25）<br>`Surge/ip/*.list`（12） | 1. 按 `non_ip` / `ip` 物理分离；<br>2. 启用 `DOMAIN-WILDCARD` 替代易误杀的 `DOMAIN-KEYWORD`；<br>3. 保留精选 `USER-AGENT` 与 macOS `PROCESS-NAME`（Surge iOS 会静默忽略后者）；<br>4. 主配置可全量挂载 `,extended-matching`（匹配 TLS SNI & HTTP Host）。 | 1. 上半区纯 `non_ip` 零 DNS 解析；<br>2. 9 个海外 `ip/*.list` 行内强制 `,no-resolve`；<br>3. `Lan`（顶层 `no-resolve` + 底层可解析）、`Apple`、`BiliBili` 置于底部 `GEOIP,CN` 前共享单次解析；<br>4. `Lan` 明确排除 `198.18.0.0/15`。 | Surge 6 预处理索引 + 二进制 IP/ASN 查询。 |
| **Loon**<br>（iOS / macOS / tvOS） | `Loon/*.list`（25） | 1. 单服务单文件，契合 Loon `[Remote Rule]` 订阅与界面管理；<br>2. 保留 `USER-AGENT`，保留 `DOMAIN-KEYWORD` 以 100% 兼容全版本 Loon；<br>3. 剔除 `PROCESS-NAME` 与 `DOMAIN-WILDCARD`。 | 所有 `IP-CIDR` / `IP-CIDR6` / `IP-ASN` 强制自带 `,no-resolve`；`Lan` 明确排除 `198.18.0.0/15`。 | Loon 原生文本规则集解析。 |
| **Mihomo**<br>（fnOS Docker / Kwrt Nikki） | `Mihomo/domain/*.mrs`（25）<br>`Mihomo/ip/*.mrs`（12）<br>`Mihomo/classical/*.list`（11） | 1. **纯域名**与 **CIDR** 分别用 `mihomo convert-ruleset` 编译为 **`.mrs`（Zstd 压缩二进制树）**；<br>2. 仅将 `.mrs` 不支持的 `DOMAIN-WILDCARD`、`DOMAIN-KEYWORD`、`IP-ASN` 放入 `classical/*.list`（零重复、极精简）；<br>3. 剔除 `classical` 不支持的 `USER-AGENT` / `URL-REGEX` / `PROCESS-NAME`。 | 1. `Lan_ip` 顶层加 `,no-resolve`、底层位于 `DOMAIN-SUFFIX,cn` 与 `GEOSITE,cn` 之后；<br>2. 海外 `*_ip` 与 `*_classical` 引用带 `,no-resolve`；<br>3. `Lan` 明确排除 `198.18.0.0/15`。 | `.mrs` 零 YAML/文本反序列化开销、内存极低、启动毫秒级加载。 |

---

## 二、仓库目录结构

```text
Rule/
├── Surge/
│   ├── non_ip/          # 25 个纯非 IP 规则集（DOMAIN / SUFFIX / WILDCARD / KEYWORD / UA / PROCESS-NAME）
│   └── ip/              # 12 个 IP/ASN 规则集（9 个海外集自带 ,no-resolve；Lan/Apple/BiliBili 无硬编码以供底部复用 DNS）
├── Loon/                # 25 个独立文本规则集（DOMAIN / SUFFIX / KEYWORD / UA / IP-CIDR(6) / IP-ASN,no-resolve）
├── Mihomo/
│   ├── domain/          # 25 个 .mrs 二进制域名树（behavior: domain, format: mrs）
│   ├── ip/              # 12 个 .mrs 二进制 CIDR 树（behavior: ipcidr, format: mrs）
│   └── classical/       # 11 个极简文本残差集（仅 DOMAIN-WILDCARD / KEYWORD / IP-ASN,no-resolve）
└── scripts/
    └── build_and_verify.py
```

---

## 三、25 个规则集清单（按 `EVAL_CHAIN` 匹配顺序）

Raw 前缀：`https://raw.githubusercontent.com/carrotluo5/Rule/main/`

| 顺序 | 规则集 | 推荐策略组 | Surge (`non_ip` / `ip`) | Loon (`.list`) | Mihomo (`domain.mrs` / `ip.mrs` / `classical`) | 核心清洗与原语特性说明 |
|---:|---|---|---:|---:|---:|---|
| 1 | `Lan` | `DIRECT` | 15 / 17 | 32 | 15 / 17 / — | 家庭 LAN `10.0.0.0/24`、上行 `192.168.1.0/24`、`.local`/`.lan`/`.invalid` 与 `100.64.0.0/10`；**排除 `198.18.0.0/15` Fake-IP 段** |
| 2 | `ChatGPT` | `AI` | 25 / 5 | 30 | 23 / 4 / 3 | OpenAI / ChatGPT / Sora / Codex；Surge & Mihomo 将 `chatgpt-async-webps-prod` 升级为 `DOMAIN-WILDCARD`；剔除共享 SaaS |
| 3 | `Gemini` | `AI` | 51 / — | 51 | 51 / — / — | Gemini / AI Studio / NotebookLM / Google Antigravity / Cloud Code 全系域名 |
| 4 | `MetaAI` | `AI` | 10 / — | 10 | 10 / — / — | Meta AI / Llama / Muse；剔除 `atmeta.com` 与通用 `developer.meta.com` |
| 5 | `Claude` | `AI` | 27 / 3 | 30 | 27 / 2 / 1 | Anthropic / Claude / MCP（含 `IP-ASN,399358`）；剔除误劫持 GCS 的 `storage.googleapis.com` 与过宽关键字 |
| 6 | `Speedtest` | `Proxies` | 32 / — | 32 | 31 / — / — | 核心测速后缀 + `USER-AGENT,SpeedTest*`；剔除 3,394 条过期单节点 FQDN、`mensura.cdn-apple.com` 与 `.cn` |
| 7 | `EHGallery` | `US` | 6 / 1 | 7 | 6 / 1 / — | E-Hentai / ExHentai 专用分流列表 |
| 8 | `Apple` | `Apple` | 232 / 13 | 237 | 219 / 13 / — | 合并 SukkaW 与真实 Apple/iCloud CN；恢复 5 条 `USER-AGENT`；Surge 独占 8 条 macOS `PROCESS-NAME`（含 `geod`/`apsd` 等，排除 `trustd`）；清除 1,500+ 条假鞋垃圾域名 |
| 9 | `YouTube` | `Proxies` | 181 / 3 | 184 | 178 / 3 / 1 | YouTube 网页、视频流、API 与 2 条 `USER-AGENT`；剔除 `gvt1/gvt2`（由下方 `Google` 接管） |
| 10 | `Google` | `Google` | 713 / 2 | 715 | 707 / 2 / 6 | Google 搜索、Firebase、GCS、`gvt1/gvt2` 等；剔除 `Gemini` / `YouTube` 已覆盖条目 |
| 11 | `GitHub` | `Github` | 65 / — | 65 | 64 / — / 1 | GitHub / Copilot / npm / ghcr；剔除 `sourcegraph.com` 与阿里云镜像 |
| 12 | `Microsoft` | `Microsoft` | 726 / — | 726 | 719 / — / 5 | Microsoft / Azure / Xbox / Office + `Microsoft*` / `OneDrive*` UA；剔除共享 CDN 与 GitHub 重复项 |
| 13 | `Mozilla` | `Proxies` | 72 / — | 72 | 72 / — / — | Mozilla / Firefox / MDN / Rust 生态（含 `sentry.prod.mozaws.net`） |
| 14 | `QQ` | `DIRECT` | 38 / — | 38 | 38 / — / — | QQ / 微信 / 腾讯云国内核心域名（`gtimg.cn`、`myqcloud.com`、`tencentcos.cn`、`idqqimg.com` 等） |
| 15 | `Telegram` | `Telegram` | 25 / 20 | 45 | 24 / 15 / 6 | Telegram 域名、归并后官方 IPv4/IPv6 CIDR 与 5 个官方 `IP-ASN` |
| 16 | `Epic` | `Proxies` | 31 / — | 31 | 30 / — / 1 | Epic Games / Unreal Engine / Fab / ArtStation；剔除 `helpshift.com` |
| 17 | `PlayStation` | `Proxies` | 6 / — | 6 | 6 / — / — | PlayStation 海外服务域名（排除国行 `.cn`） |
| 18 | `SteamCN` | `DIRECT` | 21 / — | 21 | 21 / — / — | Steam 国区与下载 CDN（含 `queniuqe.com`、`lv.queniujq.cn` 等） |
| 19 | `Steam` | `Steam` | 50 / 12 | 62 | 47 / 12 / 3 | Steam 海外商店与社区；剔除 `SteamCN` 重叠与 `steamunlocked.net` |
| 20 | `Nintendo` | `Proxies` | 115 / — | 115 | 115 / — / — | Nintendo 海外 eShop 与账号服务；剔除腾讯国行 `.cn` |
| 21 | `QQMusic` | `DIRECT` | 7 / — | 7 | 7 / — / — | QQ 音乐核心域名 |
| 22 | `BiliBili` | `DIRECT` | 62 / 7 | 69 | 62 / 7 / — | B 站大陆域名与官方 IP；剔除 50 条失效 MCDN、`smtcdns.net` 与国际版 `bilibili.tv`/`biliintl.com` |
| 23 | `DouYin` | `DIRECT` | 91 / — | 91 | 91 / — / — | 抖音、西瓜、头条（含 `toutiaoapi.com`）、汽水音乐；严格隔离 TikTok |
| 24 | `ProxyMedia` | `Proxies` | 249 / 18 | 266 | 228 / 18 / 21 | 海外流媒体（含 `byspotify.com`）；Surge & Mihomo 将 5 个易误杀关键字升级为 6 条 `DOMAIN-WILDCARD`（精准防 `.evil.com` 劫持） |
| 25 | `ProxyLite` | `Proxies` | 875 / 34 | 908 | 858 / 34 / 14 | 海外高频域名兜底 + `Duolingo*`/`PayPal*`/`WhatsApp*` UA；`.pinterest.` 升级为 `*.pinterest.*` / `pinterest.*`；剔除 CN IP 与宽泛 AWS 网段 |

---

## 四、客户端引用模板

### 1. Surge（`[Rule]`）

```ini
[Rule]
# ══ 0. 局域网与本地域名优先直连（IP 规则带 no-resolve 防止提前触发 DNS；non_ip 开启扩展匹配）══
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ip/Lan.list,DIRECT,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/Lan.list,DIRECT,extended-matching

# ══ 1. 进程规则（可选，仅 Surge Mac 生效；Surge iOS 自动忽略）══
PROCESS-NAME,/Applications/UURemote.app/,DIRECT
PROCESS-NAME,/Applications/QQMusic.app/,DIRECT
PROCESS-NAME,/Applications/QQ.app/,DIRECT
PROCESS-NAME,/Applications/Telegram.app/,Telegram
PROCESS-NAME,/Applications/AyuGram.app/,Telegram

# ══ 2. 精专小列表（纯非 IP，开启 extended-matching 匹配 TLS SNI & HTTP Host）══
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/ChatGPT.list,AI,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/Gemini.list,AI,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/MetaAI.list,AI,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/Claude.list,AI,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/Speedtest.list,Proxies,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/EHGallery.list,US,extended-matching

# ══ 3. 大服务域名组（纯非 IP，零 DNS 触发）══
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/Apple.list,Apple,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/YouTube.list,Proxies,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/Google.list,Google,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/GitHub.list,Github,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/Microsoft.list,Microsoft,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/Mozilla.list,Proxies,extended-matching

# ══ 4. 社交与游戏平台 ══
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/QQ.list,DIRECT,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/Telegram.list,Telegram,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/Epic.list,Proxies,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/PlayStation.list,Proxies,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/SteamCN.list,DIRECT,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/Steam.list,Steam,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/Nintendo.list,Proxies,extended-matching

# ══ 5. 流媒体与海外兜底 ══
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/QQMusic.list,DIRECT,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/BiliBili.list,DIRECT,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/DouYin.list,DIRECT,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/ProxyMedia.list,Proxies,extended-matching
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/non_ip/ProxyLite.list,Proxies,extended-matching

# ══ 6. IP/ASN 类规则沉底（Lan/Apple/BiliBili 共享一次 DNS 解析；海外集强制 no-resolve）══
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ip/Lan.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ip/Apple.list,Apple
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ip/BiliBili.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ip/ChatGPT.list,AI,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ip/Claude.list,AI,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ip/EHGallery.list,US,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ip/YouTube.list,Proxies,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ip/Google.list,Google,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ip/Telegram.list,Telegram,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ip/Steam.list,Steam,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ip/ProxyMedia.list,Proxies,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/Surge/ip/ProxyLite.list,Proxies,no-resolve

# ══ 7. 中国 GeoIP 兜底与默认规则 ══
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
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Epic.list, policy=Proxies, tag=Epic, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/PlayStation.list, policy=Proxies, tag=PlayStation, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/SteamCN.list, policy=DIRECT, tag=SteamCN, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Steam.list, policy=Steam, tag=Steam, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/Loon/Nintendo.list, policy=Proxies, tag=Nintendo, enabled=true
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
  Epic_domain:        { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Epic.mrs",        path: "./ruleset/domain/Epic.mrs" }
  PlayStation_domain: { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/PlayStation.mrs", path: "./ruleset/domain/PlayStation.mrs" }
  SteamCN_domain:     { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/SteamCN.mrs",     path: "./ruleset/domain/SteamCN.mrs" }
  Steam_domain:       { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Steam.mrs",       path: "./ruleset/domain/Steam.mrs" }
  Nintendo_domain:    { <<: *rp_domain_mrs, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/Mihomo/domain/Nintendo.mrs",    path: "./ruleset/domain/Nintendo.mrs" }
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
  - RULE-SET,Epic_domain,Proxies
  - RULE-SET,Epic_classical,Proxies,no-resolve
  - RULE-SET,PlayStation_domain,Proxies
  - RULE-SET,SteamCN_domain,DIRECT
  - RULE-SET,Steam_domain,Steam
  - RULE-SET,Steam_classical,Steam,no-resolve
  - RULE-SET,Nintendo_domain,Proxies
  - RULE-SET,QQMusic_domain,DIRECT
  - RULE-SET,BiliBili_domain,DIRECT
  - RULE-SET,DouYin_domain,DIRECT
  - RULE-SET,ProxyMedia_domain,Proxies
  - RULE-SET,ProxyMedia_classical,Proxies,no-resolve
  - RULE-SET,ProxyLite_domain,Proxies
  - RULE-SET,ProxyLite_classical,Proxies,no-resolve

  # ══ 2. 中国域名兜底（先于可解析 IP 规则，避免国内域名落入外网解析）══
  - DOMAIN-SUFFIX,cn,DIRECT
  - GEOSITE,cn,DIRECT

  # ══ 3. IP CIDR (.mrs) 沉底（Lan/Apple/BiliBili 触发单次解析，海外集强制 no-resolve）══
  - RULE-SET,Lan_ip,DIRECT
  - RULE-SET,Apple_ip,Apple
  - RULE-SET,BiliBili_ip,DIRECT
  - RULE-SET,ChatGPT_ip,AI,no-resolve
  - RULE-SET,Claude_ip,AI,no-resolve
  - RULE-SET,EHGallery_ip,US,no-resolve
  - RULE-SET,YouTube_ip,Proxies,no-resolve
  - RULE-SET,Google_ip,Google,no-resolve
  - RULE-SET,Telegram_ip,Telegram,no-resolve
  - RULE-SET,Steam_ip,Steam,no-resolve
  - RULE-SET,ProxyMedia_ip,Proxies,no-resolve
  - RULE-SET,ProxyLite_ip,Proxies,no-resolve

  # ══ 4. 中国 GeoIP 兜底与默认规则 ══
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
2. **Assertion A**：校验三端文件清单、UTF-8/LF 纯净度、`,no-resolve` 策略、`198.18.0.0/15` 排除与 `.mrs` Zstd 魔数；
3. **Assertion B**：运行 350 项跨三端回归测试矩阵（含精准通配符防劫持、`USER-AGENT` 与 macOS `PROCESS-NAME` 分平台校验）；
4. **Assertion C**：调用本机 `surge-cli --check` 对临时替换后的完整 Surge 配置执行引擎校验；
5. **Assertion D**：调用 `mihomo -t` 及临时 Mihomo 内核加载器校验全部 48 个 `rule-providers`（3,839 条规则 0 警告）；
6. **Assertion E**：回放本机 Surge `this-month` 1,647 个真实域名流量并校验三端域名路由 0 分歧。
