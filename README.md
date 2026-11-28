# Rule · 自维护多端通用分流规则集

基于个人家庭网络拓扑（[`carrotluo5/Lan`](https://github.com/carrotluo5/Lan)）与 Surge Mac / fnOS Mihomo（Docker TUN）实际流量审计维护的规则集订阅仓库。仅维护当前生产配置实际使用的 **25 个核心规则集**（`Lan` + 24 个业务规则集），由 [`scripts/build_and_verify.py`](scripts/build_and_verify.py) 从 `yfamilys.com`、`MetaCubeX/meta-rules-dat`、`SukkaW/Surge` 与 `blackmatrix7/ios_rule_script` 等上游交叉清洗、去重并通过 `surge-cli` 校验后生成。

---

## 一、三大客户端（Surge / Loon / Mihomo）规则格式支持与最终选型

### 1. 支持格式与特性对比

| 内核 / 客户端 | 外部规则集格式与加载方式 | 支持的规则原语 | 局限与差异 |
|---|---|---|---|
| **Surge**<br>（Surge Mac / iOS / tvOS） | 1. **`RULE-SET`（`.list` / `.conf` / `.txt` 纯文本）**：每行一条无策略动作的规则；引擎自动将域名编译为树/磁盘索引、IP-CIDR 编译为二进制库、IP-ASN 为 O(1) 查询。<br>2. **`DOMAIN-SET`（纯域名列表）**：每行仅写域名或 `.suffix`。 | `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-WILDCARD`、`IP-CIDR`、`IP-CIDR6`、`IP-ASN`、`USER-AGENT`、`URL-REGEX`、`PROCESS-NAME`、`AND/OR/NOT`；支持 `,no-resolve`、`,extended-matching`。 | 不支持 Clash `.yaml`（`payload:`）和 Mihomo `.mrs` 二进制格式。 |
| **Loon**<br>（iOS / macOS / tvOS） | **`[Remote Rule]`（`.list` / `.txt` 纯文本）**：语法 `<URL>, policy=<策略>, tag=<标签>, enabled=true`。 | `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`USER-AGENT`、`URL-REGEX`、`IP-CIDR`、`IP-CIDR6`、`IP-ASN`；支持 `,no-resolve`。 | 不支持 `.yaml` 与 `.mrs`；纯域名无前缀 `DOMAIN-SET` 兼容性差，推荐显式类型前缀的 `.list`。 |
| **Mihomo**<br>（Clash.Meta 内核，含 fnOS Docker / Kwrt Nikki） | 通过 `rule-providers` 的 **`behavior` × `format`** 组合加载：<br>1. `behavior: classical` + `format: text`（**`.list` 纯文本**）或 `format: yaml`（`.yaml`）<br>2. `behavior: domain` / `ipcidr` + `format: yaml` / `text` / **`.mrs`**（二进制） | **`.list`（`classical + text`）**支持：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`IP-ASN` 及 `,no-resolve`。<br>**`.mrs`** 仅支持纯域名或纯 CIDR，性能最优但无法混写类型且不支持 `IP-ASN` / `DOMAIN-KEYWORD`。 | `rule-providers`（`classical`）不支持 `USER-AGENT`、`URL-REGEX`（实测 fnOS `mihomo v1.19.32` 加载上游 `.list` 时会直接丢弃 `USER-AGENT` 条目）。 |

### 2. 最终选型：统一跨三端公共子集的标准化 `.list`（Classical Text Rule-Set）

综合兼容度、维护成本与单文件表达力，本仓库最终选定 **严格遵循三端公共子集的纯文本 `.list` 格式**：

1. **一套文件三端通用**：Surge（`RULE-SET`）、Loon（`[Remote Rule]`）、Mihomo（`behavior: classical` + `format: text`）可直接订阅同一个 `.list` URL，无需维护 `.list` / `.yaml` / `.mrs` 三套冗余产物。
2. **保留完整单文件表达力**：与 `.mrs` / `DOMAIN-SET` 只能把同一服务的域名与 IP/ASN 拆成多个文件不同，`.list` 支持在单文件内同时保留精确域名、后缀、安全关键字、IPv4/IPv6 CIDR 与 `IP-ASN`（例如 `Telegram` 的 5 个官方 ASN 与 `ChatGPT`/`Claude` 的 ASN）。
3. **严格的跨端兼容性约束**：
   - 仅允许 **6 种** 三端 100% 原生兼容的规则原语：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`IP-ASN`。
   - 剔除所有 Mihomo 不兼容或三端语义不一致的 `USER-AGENT`、`URL-REGEX`、`PROCESS-NAME`。
   - 全部 `IP-CIDR` / `IP-CIDR6` / `IP-ASN` 强制附加 `,no-resolve`（避免 Surge Fake-IP `198.18.0.2` 或 fnOS Mihomo `redir-host` + `respect-rules` 下提前向国内 DoH 发起解析造成延迟与域名泄露）。
   - 统一使用 `#` 注释、UTF-8 无 BOM、LF 换行；同文件自动归并被父后缀覆盖的子域名与重叠 CIDR 网段。

---

## 二、维护规则集清单（共 25 个，按推荐匹配顺序排列）

订阅前缀：`https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/<Name>.list`

| 顺序 | 规则集 | 推荐策略组 | 条目数 | 核心修正与说明 |
|---:|---|---|---:|---|
| 1 | [`Lan.list`](rule/Lan.list) | `DIRECT` | 32 | 适配家庭 LAN `10.0.0.0/24`、上行 PVE/fnOS `192.168.1.0/24`、`.local`/`.lan`/`.invalid` 与 `100.64.0.0/10`；**明确剔除 `198.18.0.0/15`**，修复 `blackmatrix7/Lan.list` 误直连 Fake-IP 的缺陷 |
| 2 | [`ChatGPT.list`](rule/ChatGPT.list) | `AI` | 30 | OpenAI / ChatGPT / Sora / Codex；剔除 `stripe.com`、`sentry.io`、`auth0.com`、`algolia.net`、`intercom.io` 等共享 SaaS 后缀，仅保留 `openai.auth0.com` 与 OpenAI 专属 Sentry |
| 3 | [`Gemini.list`](rule/Gemini.list) | `AI` | 51 | Gemini / AI Studio / NotebookLM / Jules / Google Antigravity / Cloud Code 全系域名 |
| 4 | [`MetaAI.list`](rule/MetaAI.list) | `AI` | 10 | Meta AI / Llama / Muse（`muse.ai`）；剔除无关 `atmeta.com` 与通用 `developer.meta.com` |
| 5 | [`Claude.list`](rule/Claude.list) | `AI` | 30 | Anthropic / Claude / MCP；剔除误劫持 GCS 的 `storage.googleapis.com` 与过宽的 `sentry`/`datadog`/`sift` 关键字 |
| 6 | [`Speedtest.list`](rule/Speedtest.list) | `Proxies` | 31 | 精简核心测速后缀（`ooklaserver.net` 等），剔除 3,394 条过期单节点 FQDN、`mensura.cdn-apple.com` 与 `.cn` 国内测速点 |
| 7 | [`EHGallery.list`](rule/EHGallery.list) | `US` | 7 | E-Hentai / ExHentai 专用列表 |
| 8 | [`Apple.list`](rule/Apple.list) | `Apple` | 232 | 合并 SukkaW 与真实 Apple/iCloud CN 域名；清除 1,500+ 条 2013 假鞋垃圾域名及误劫持全网的 `akadns.net`/`digicert.com`/`crashlytics.com` |
| 9 | [`YouTube.list`](rule/YouTube.list) | `Proxies` | 182 | YouTube 网页、视频流与 API；剔除通用 `gvt1.com` / `gvt2.com`（交由下方 `Google.list` 接管） |
| 10 | [`Google.list`](rule/Google.list) | `Google` | 715 | Google 搜索、Firebase、GCS、`gvt1/gvt2` 等；剔除上方 `Gemini` / `YouTube` 已接管的完全重复条目 |
| 11 | [`GitHub.list`](rule/GitHub.list) | `Github` | 65 | GitHub / Copilot / npm / ghcr；剔除无关 `sourcegraph.com` 与阿里云镜像 |
| 12 | [`Microsoft.list`](rule/Microsoft.list) | `Microsoft` | 724 | Microsoft / Azure / Xbox / Office；剔除 `akadns.net`、`edgesuite.net`、`optimizely.com`、`helpshift.com`、`tenor.com` 等及 75 条 GitHub 重复项 |
| 13 | [`Mozilla.list`](rule/Mozilla.list) | `Proxies` | 72 | Mozilla / Firefox / MDN / Rust 生态（包含 `sentry.prod.mozaws.net`） |
| 14 | [`QQ.list`](rule/QQ.list) | `DIRECT` | 38 | 补全 QQ / 微信 / 腾讯云国内核心域名（`gtimg.cn`、`myqcloud.com`、`tencentcos.cn`、`idqqimg.com` 等），避免漏到末尾触发 `GEOIP,CN` 查询；排除海外游戏 |
| 15 | [`Telegram.list`](rule/Telegram.list) | `Telegram` | 45 | Telegram 域名、经 `collapse_addresses` 归并后的官方 IPv4/IPv6 CIDR 与 5 个官方 `IP-ASN` |
| 16 | [`Epic.list`](rule/Epic.list) | `Proxies` | 31 | Epic Games / Unreal Engine / Fab / ArtStation；剔除共享客服 `helpshift.com` |
| 17 | [`PlayStation.list`](rule/PlayStation.list) | `Proxies` | 6 | PlayStation 海外服务域名（排除国行 `.cn`） |
| 18 | [`SteamCN.list`](rule/SteamCN.list) | `DIRECT` | 21 | 维持现有 Steam 国区与下载 CDN 直连范围，并收纳原误放在 `Steam.list` 的国内下载节点（含 `queniuqe.com`、`lv.queniujq.cn` 等） |
| 19 | [`Steam.list`](rule/Steam.list) | `Steam` | 62 | 剔除 `SteamCN` 重叠项、自身冗余 `DOMAIN` 重复与盗版站 `steamunlocked.net` |
| 20 | [`Nintendo.list`](rule/Nintendo.list) | `Proxies` | 115 | Nintendo 海外 eShop 与账号服务；剔除 12 条腾讯国行 Switch `.cn` 域名 |
| 21 | [`QQMusic.list`](rule/QQMusic.list) | `DIRECT` | 7 | QQ 音乐核心域名 |
| 22 | [`BiliBili.list`](rule/BiliBili.list) | `DIRECT` | 69 | B站大陆域名与官方 IP；剔除 50 条失效 MCDN 节点、`smtcdns.net` 与国际版 `bilibili.tv` / `biliintl.com` |
| 23 | [`DouYin.list`](rule/DouYin.list) | `DIRECT` | 91 | 抖音、西瓜、头条（含 `toutiaoapi.com`）、汽水音乐及字节国内 CDN；严格隔离 TikTok |
| 24 | [`ProxyMedia.list`](rule/ProxyMedia.list) | `Proxies` | 265 | 海外流媒体；剔除 `Apple` / `YouTube` 重复项及通用 `sentry.io` / `optimizely.com` / AWS 区域后缀 |
| 25 | [`ProxyLite.list`](rule/ProxyLite.list) | `Proxies` | 905 | 剔除 `akamaihd.net`/`amazonaws.com`/`globalsign.com`/`comodoca.com`/CN IP/AWS 宽泛网段与前序重叠项；补入实测漏入 `FINAL` 的 `dlsite.com`/`.jp`、`ci-en.jp`、`chobit.cc`、`gamebanana.com`、`openrouter.ai`、`nousresearch.com`、`greasyfork.org`、`tampermonkey.net`、`pypi.org`、`huggingface.co`、`stripe.com`、`sentry.io`、`auth0.com`、`bonjourr.fr` 等高频海外域名 |

---

## 三、客户端引用示例

### 1. Surge（`[Rule]`）

```ini
[Rule]
# 局域网与本地域名优先直连（含 no-resolve，避免触发 DNS 解析）
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Lan.list,DIRECT,no-resolve

# 进程规则（可选，放在常规域名分流之前）
PROCESS-NAME,/Applications/UURemote.app/,DIRECT
PROCESS-NAME,/Applications/QQMusic.app/,DIRECT
PROCESS-NAME,/Applications/QQ.app/,DIRECT
PROCESS-NAME,/Applications/Telegram.app/,Telegram
PROCESS-NAME,/Applications/AyuGram.app/,Telegram

# 精专列表（优先命中）
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/ChatGPT.list,AI,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Gemini.list,AI,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/MetaAI.list,AI,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Claude.list,AI,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Speedtest.list,Proxies
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/EHGallery.list,US,no-resolve

# 大服务域名组
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Apple.list,Apple,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/YouTube.list,Proxies,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Google.list,Google,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/GitHub.list,Github
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Microsoft.list,Microsoft
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Mozilla.list,Proxies

# 社交与游戏平台
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/QQ.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Telegram.list,Telegram,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Epic.list,Proxies
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/PlayStation.list,Proxies
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/SteamCN.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Steam.list,Steam,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Nintendo.list,Proxies

# 流媒体与海外兜底
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/QQMusic.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/BiliBili.list,DIRECT,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/DouYin.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/ProxyMedia.list,Proxies,no-resolve
RULE-SET,https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/ProxyLite.list,Proxies,no-resolve

# IP 兜底与默认规则
GEOIP,CN,DIRECT
FINAL,Proxies,dns-failed
```

### 2. Loon（`[Remote Rule]` + `[Rule]`）

```ini
[Remote Rule]
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Lan.list, policy=DIRECT, tag=Lan, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/ChatGPT.list, policy=AI, tag=ChatGPT, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Gemini.list, policy=AI, tag=Gemini, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/MetaAI.list, policy=AI, tag=MetaAI, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Claude.list, policy=AI, tag=Claude, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Speedtest.list, policy=Proxies, tag=Speedtest, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/EHGallery.list, policy=US, tag=EHGallery, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Apple.list, policy=Apple, tag=Apple, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/YouTube.list, policy=Proxies, tag=YouTube, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Google.list, policy=Google, tag=Google, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/GitHub.list, policy=Github, tag=GitHub, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Microsoft.list, policy=Microsoft, tag=Microsoft, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Mozilla.list, policy=Proxies, tag=Mozilla, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/QQ.list, policy=DIRECT, tag=QQ, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Telegram.list, policy=Telegram, tag=Telegram, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Epic.list, policy=Proxies, tag=Epic, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/PlayStation.list, policy=Proxies, tag=PlayStation, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/SteamCN.list, policy=DIRECT, tag=SteamCN, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Steam.list, policy=Steam, tag=Steam, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Nintendo.list, policy=Proxies, tag=Nintendo, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/QQMusic.list, policy=DIRECT, tag=QQMusic, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/BiliBili.list, policy=DIRECT, tag=BiliBili, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/DouYin.list, policy=DIRECT, tag=DouYin, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/ProxyMedia.list, policy=Proxies, tag=ProxyMedia, enabled=true
https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/ProxyLite.list, policy=Proxies, tag=ProxyLite, enabled=true

[Rule]
GEOIP,CN,DIRECT
FINAL,Proxies
```

### 3. Mihomo（`rule-providers` + `rules`）

```yaml
rp_common: &rp_classical
  type: http
  behavior: classical
  format: text
  interval: 86400

rule-providers:
  Lan:         { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Lan.list",         path: "./ruleset/Lan.list" }
  ChatGPT:     { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/ChatGPT.list",     path: "./ruleset/ChatGPT.list" }
  Gemini:      { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Gemini.list",      path: "./ruleset/Gemini.list" }
  MetaAI:      { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/MetaAI.list",      path: "./ruleset/MetaAI.list" }
  Claude:      { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Claude.list",      path: "./ruleset/Claude.list" }
  Speedtest:   { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Speedtest.list",   path: "./ruleset/Speedtest.list" }
  EHGallery:   { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/EHGallery.list",   path: "./ruleset/EHGallery.list" }
  Apple:       { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Apple.list",       path: "./ruleset/Apple.list" }
  YouTube:     { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/YouTube.list",     path: "./ruleset/YouTube.list" }
  Google:      { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Google.list",      path: "./ruleset/Google.list" }
  GitHub:      { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/GitHub.list",      path: "./ruleset/GitHub.list" }
  Microsoft:   { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Microsoft.list",   path: "./ruleset/Microsoft.list" }
  Mozilla:     { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Mozilla.list",     path: "./ruleset/Mozilla.list" }
  QQ:          { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/QQ.list",          path: "./ruleset/QQ.list" }
  Telegram:    { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Telegram.list",    path: "./ruleset/Telegram.list" }
  Epic:        { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Epic.list",        path: "./ruleset/Epic.list" }
  PlayStation: { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/PlayStation.list", path: "./ruleset/PlayStation.list" }
  SteamCN:     { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/SteamCN.list",     path: "./ruleset/SteamCN.list" }
  Steam:       { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Steam.list",       path: "./ruleset/Steam.list" }
  Nintendo:    { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/Nintendo.list",    path: "./ruleset/Nintendo.list" }
  QQMusic:     { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/QQMusic.list",     path: "./ruleset/QQMusic.list" }
  BiliBili:    { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/BiliBili.list",    path: "./ruleset/BiliBili.list" }
  DouYin:      { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/DouYin.list",      path: "./ruleset/DouYin.list" }
  ProxyMedia:  { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/ProxyMedia.list",  path: "./ruleset/ProxyMedia.list" }
  ProxyLite:   { <<: *rp_classical, url: "https://raw.githubusercontent.com/carrotluo5/Rule/main/rule/ProxyLite.list",   path: "./ruleset/ProxyLite.list" }

rules:
  - RULE-SET,Lan,DIRECT,no-resolve
  - RULE-SET,ChatGPT,AI,no-resolve
  - RULE-SET,Gemini,AI,no-resolve
  - RULE-SET,MetaAI,AI,no-resolve
  - RULE-SET,Claude,AI,no-resolve
  - RULE-SET,Speedtest,Proxies
  - RULE-SET,EHGallery,US,no-resolve
  - RULE-SET,Apple,Apple,no-resolve
  - RULE-SET,YouTube,Proxies,no-resolve
  - RULE-SET,Google,Google,no-resolve
  - RULE-SET,GitHub,Github
  - RULE-SET,Microsoft,Microsoft
  - RULE-SET,Mozilla,Proxies
  - RULE-SET,QQ,DIRECT
  - RULE-SET,Telegram,Telegram,no-resolve
  - RULE-SET,Epic,Proxies
  - RULE-SET,PlayStation,Proxies
  - RULE-SET,SteamCN,DIRECT
  - RULE-SET,Steam,Steam,no-resolve
  - RULE-SET,Nintendo,Proxies
  - RULE-SET,QQMusic,DIRECT
  - RULE-SET,BiliBili,DIRECT,no-resolve
  - RULE-SET,DouYin,DIRECT
  - RULE-SET,ProxyMedia,Proxies,no-resolve
  - RULE-SET,ProxyLite,Proxies,no-resolve
  - DOMAIN-SUFFIX,cn,DIRECT
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,Proxies
```

---

## 四、更新与自动校验

```bash
python3 scripts/build_and_verify.py
```

脚本会自动完成：
1. 拉取上游源并按预设过滤/归并策略生成全部 25 个 `rule/*.list`；
2. 校验三端语法纯净度与 `,no-resolve` 完整性；
3. 运行 107 项跨规则集路由与防劫持回归用例矩阵；
4. 调用本机 `surge-cli --check` 对临时替换后的完整 Surge 配置执行引擎级语法检查；
5. 回放本机 Surge `this-month` 真实流量统计记录，输出逐域名变更对账清单。
