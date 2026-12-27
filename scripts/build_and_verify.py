#!/usr/bin/env python3
"""Build and verify native Surge, Loon, and Mihomo rulesets from one canonical model.

Generates three zero-compromise platform directories:
  - `Surge/*.list` (30 flat native rulesets with `,no-resolve` on every IP/ASN)
  - `Loon/*.list` (30)
  - `Mihomo/domain/*.mrs` (30) + `Mihomo/ip/*.mrs` (13) + `Mihomo/classical/*.list` (12)

Validates all artifacts across 5 assertions:
  A. Per-platform syntax, binary magic, no-resolve, and Fake-IP exclusion checks
  B. Multi-platform regression & anti-hijack matrix (domains, IPs, wildcards, UAs, processes)
  C. Offline Surge engine verification (`surge-cli --check` on temporary cloned profile)
  D. Offline Mihomo engine verification (`mihomo -t` + live provider load check via API)
  E. Live Surge `this-month` traffic replay & cross-platform consistency audit
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path
from typing import Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent
SURGE_DIR = REPO_ROOT / "Surge"
LOON_DIR = REPO_ROOT / "Loon"
MIHOMO_DIR = REPO_ROOT / "Mihomo"
MIHOMO_DOMAIN_DIR = MIHOMO_DIR / "domain"
MIHOMO_IP_DIR = MIHOMO_DIR / "ip"
MIHOMO_CLASSICAL_DIR = MIHOMO_DIR / "classical"

CACHE_DIR = REPO_ROOT / ".cache"
SURGE_CACHE_DIR = Path.home() / "Library/Caches/com.nssurge.surge-mac/External Resource"
SURGE_PROFILE = Path.home() / "Library/Application Support/Surge/Profiles/MegumiKato.conf"
SURGE_CLI = Path("/Applications/Surge.app/Contents/Applications/surge-cli")

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
FAKE_IP_POOL = ipaddress.ip_network("198.18.0.0/15")

# IP sets in Mihomo evaluated in the post-DNS resolvable block at the bottom of `rules:`.
MIHOMO_RESOLVABLE_IP_SETS = {"Lan", "Apple", "BiliBili"}

ALL_PLATFORMS = ("surge", "loon", "mihomo")

INGESTABLE_TYPES = (
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-WILDCARD",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
)

# Ordered evaluation chain matching MegumiKato.conf [Rule] and fnOS mihomo config.tmpl.
# Format: (ruleset_name, target_policy)
EVAL_CHAIN: list[tuple[str, str]] = [
    ("Lan", "DIRECT"),
    ("ChatGPT", "AI"),
    ("Gemini", "AI"),
    ("MetaAI", "AI"),
    ("Claude", "AI"),
    ("Grok", "AI"),
    ("OpenCode", "AI"),
    ("Speedtest", "Proxies"),
    ("EHGallery", "US"),
    ("Apple", "Apple"),
    ("YouTube", "Proxies"),
    ("Google", "Google"),
    ("GitHub", "Github"),
    ("Microsoft", "Microsoft"),
    ("Mozilla", "Proxies"),
    ("QQ", "DIRECT"),
    ("Telegram", "Telegram"),
    ("Twitter", "Twitter"),
    ("Epic", "Proxies"),
    ("PlayStation", "Proxies"),
    ("SteamCN", "DIRECT"),
    ("Steam", "Steam"),
    ("Nintendo", "Proxies"),
    ("Endfield", "Proxies"),
    ("SilverPalace", "Proxies"),
    ("QQMusic", "DIRECT"),
    ("BiliBili", "DIRECT"),
    ("DouYin", "DIRECT"),
    ("ProxyMedia", "Proxies"),
    ("ProxyLite", "Proxies"),
]

DESCRIPTIONS: dict[str, str] = {
    "Lan": "局域网、本机回环与内网路由保留地址（明确排除 198.18.0.0/15 Fake-IP 段）",
    "ChatGPT": "OpenAI / ChatGPT / Sora / Codex（剔除 Stripe、Sentry、Auth0 等共享 SaaS 后缀）",
    "Gemini": "Google Gemini / AI Studio / NotebookLM / Google Antigravity / Cloud Code",
    "MetaAI": "Meta AI / Llama / Muse（剔除无关 atmeta.com 等通用账号后缀）",
    "Claude": "Anthropic / Claude / MCP（剔除 storage.googleapis.com 与通用 Sentry/Datadog 关键字）",
    "Grok": "Grok / xAI / SpaceX AI（独立指向 AI 组，优先于 X/Twitter 匹配 grok.x.com）",
    "OpenCode": "OpenCode（Anomaly）AI 编程助手、Zen/Go 推理接口、opncd.ai、models.dev 模型目录与内置 Exa MCP 搜索（mcp.exa.ai）",
    "Speedtest": "全球测速核心域名（剔除过期单节点 FQDN、mensura.cdn-apple.com 与国内节点）",
    "EHGallery": "E-Hentai / ExHentai 专用分流列表",
    "Apple": "Apple / iCloud / App Store（剔除 2013 假鞋商标垃圾域名与共享 akadns/digicert 后缀）",
    "YouTube": "YouTube 网页、视频流与 API（剔除通用 gvt1.com / gvt2.com，交由 Google 组接管）",
    "Google": "Google 搜索、GCP、Firebase、Play 与 Gstatic（排除上方 Gemini / YouTube 重复项）",
    "GitHub": "GitHub / Copilot / npm / ghcr（剔除无关 sourcegraph.com 与阿里云镜像）",
    "Microsoft": "Microsoft / Azure / Xbox / Office（剔除 akadns/edgesuite/optimizely/helpshift 与 GitHub 重复项）",
    "Mozilla": "Mozilla / Firefox / MDN / Rust 生态（含 sentry.prod.mozaws.net）",
    "QQ": "腾讯 QQ / 微信 / 腾讯云国内核心域名（排除海外游戏与发行品牌）",
    "Telegram": "Telegram 域名与经 CIDR 归并的官方 IP / ASN",
    "Twitter": "X / Twitter 网页、媒体 CDN、官方 IP/ASN 与第三方嵌入代理（排除 Grok/xAI 域名）",
    "Epic": "Epic Games / Unreal Engine / Fab / ArtStation（剔除 helpshift.com）",
    "PlayStation": "PlayStation 海外商店与 PSN 服务（排除国行域名）",
    "SteamCN": "Steam 国区商店、完美世界代理与国内下载 CDN（保留现有直连范围）",
    "Steam": "Steam 海外商店、社区与 Valve 服务器（去重并剔除 SteamCN 重复项与盗版站）",
    "Nintendo": "Nintendo 海外 eShop 与账号服务（剔除腾讯国行 .cn 域名）",
    "Endfield": "Arknights: Endfield 国际服（Asia 服东京入口）与 Gryphline 全球账号/配置/下载域名（不含国服 hypergryph.com）",
    "SilverPalace": "白银之城（Silver Palace）国际服（Elementa Games 全球入口/登录/启动器与游戏资源 CDN，排除国服 silverpalace.cn / leyuansu.com / happyelements.*）",
    "QQMusic": "QQ 音乐核心域名",
    "BiliBili": "Bilibili 大陆主站与流媒体（剔除失效 MCDN 节点、国际版与 smtcdns.net）",
    "DouYin": "抖音、西瓜视频、今日头条、汽水音乐与字节国内 CDN（严格隔离 TikTok）",
    "ProxyMedia": "海外流媒体（剔除 Apple/YouTube 重复项与通用 Sentry/Optimizely/AWS 区域后缀）",
    "ProxyLite": "海外常用与易漏出 FINAL 的服务兜底（剔除共享 CDN、CA、CN IP 与宽泛 AWS 网段）",
}


def wildcard_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate Surge/Mihomo glob wildcard (`*` crosses dots, `?` matches 1 char) to regex."""
    parts = ["^"]
    for ch in pattern.lower():
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    parts.append("$")
    return re.compile("".join(parts))


def find_mihomo_bin() -> Path:
    """Locate the mihomo CLI binary."""
    for candidate in (
        shutil.which("mihomo"),
        "/opt/homebrew/bin/mihomo",
        "/usr/local/bin/mihomo",
    ):
        if candidate and Path(candidate).is_file():
            return Path(candidate)
    raise FileNotFoundError(
        "mihomo CLI binary not found. Install it first via: brew install mihomo"
    )


class SourceFetcher:
    """Fetch upstream rule sources with local Surge cache and `.cache/` fallback."""

    def __init__(self, use_cache: bool = True) -> None:
        self.use_cache = use_cache
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        self._mem: dict[str, str] = {}

    def fetch_text(self, url: str) -> str:
        """Return text for `url` using memory, Surge cache (for yfamilys), `.cache/`, or HTTP."""
        if url in self._mem:
            return self._mem[url]

        url_hash = hashlib.md5(url.encode("utf-8")).hexdigest()
        if self.use_cache and url.startswith("https://yfamilys.com/rule/"):
            surge_cached = SURGE_CACHE_DIR / url_hash
            if surge_cached.is_file():
                text = surge_cached.read_text(encoding="utf-8-sig")
                self._mem[url] = text
                return text

        disk_cache = CACHE_DIR / f"{url_hash}.txt"
        if self.use_cache and disk_cache.is_file():
            text = disk_cache.read_text(encoding="utf-8-sig")
            self._mem[url] = text
            return text

        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) RuleBuilder/2.0"},
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            text = resp.read().decode("utf-8-sig")
        disk_cache.write_text(text, encoding="utf-8")
        self._mem[url] = text
        return text

    def yfamilys(self, name: str) -> list[str]:
        return self.fetch_text(f"https://yfamilys.com/rule/{name}.list").splitlines()

    def mcx(self, name: str) -> list[str]:
        return self.fetch_text(
            f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/{name}.list"
        ).splitlines()

    def mcx_ip(self, name: str) -> list[str]:
        return self.fetch_text(
            f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/{name}.list"
        ).splitlines()

    def sukka(self, rel_path: str) -> list[str]:
        return self.fetch_text(
            f"https://raw.githubusercontent.com/SukkaW/Surge/master/Source/{rel_path}"
        ).splitlines()

    def bm7(self, name: str) -> list[str]:
        return self.fetch_text(
            f"https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/{name}/{name}.list"
        ).splitlines()


class RuleSet:
    """Canonical curated ruleset supporting native Surge, Loon, and Mihomo rendering."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.domains: set[str] = set()
        self.suffixes: set[str] = set()
        self.keywords: set[str] = set()
        self.wildcards: set[str] = set()
        self.wildcard_upgrades: dict[str, list[str]] = {}
        self.user_agents: set[str] = set()
        self.url_regexes: set[str] = set()
        self.process_names: set[str] = set()
        self.cidrs4: list[ipaddress.IPv4Network] = []
        self.cidrs6: list[ipaddress.IPv6Network] = []
        self.asns: set[int] = set()

    def add_entry(self, rule_type: str, value: str) -> None:
        """Add a normalized rule entry."""
        val = value.strip()
        if not val:
            return
        if rule_type == "DOMAIN":
            d = val.lower().strip(".")
            if d:
                self.domains.add(d)
        elif rule_type == "DOMAIN-SUFFIX":
            s = val.lower().lstrip("+.").strip(".")
            if s:
                self.suffixes.add(s)
        elif rule_type == "DOMAIN-KEYWORD":
            k = val.lower()
            if k:
                self.keywords.add(k)
        elif rule_type == "DOMAIN-WILDCARD":
            w = val.lower()
            if w:
                self.wildcards.add(w)
        elif rule_type == "USER-AGENT":
            self.user_agents.add(val)
        elif rule_type == "URL-REGEX":
            self.url_regexes.add(val)
        elif rule_type == "PROCESS-NAME":
            self.process_names.add(val)
        elif rule_type == "IP-CIDR":
            net = ipaddress.ip_network(val, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                self.cidrs4.append(net)
            else:
                self.cidrs6.append(net)
        elif rule_type == "IP-CIDR6":
            net = ipaddress.ip_network(val, strict=False)
            if isinstance(net, ipaddress.IPv6Network):
                self.cidrs6.append(net)
            else:
                self.cidrs4.append(net)
        elif rule_type == "IP-ASN":
            if val.isdigit():
                self.asns.add(int(val))

    def add_wildcard_upgrade(self, legacy_keyword: str, patterns: list[str]) -> None:
        """Register precise DOMAIN-WILDCARD replacements for Surge/Mihomo while keeping keyword for Loon."""
        kw = legacy_keyword.lower()
        assert kw in self.keywords, f"{self.name}: upgrade target keyword {kw!r} not in keywords"
        self.wildcard_upgrades[kw] = [p.lower() for p in patterns]

    def ingest_surge_lines(
        self,
        lines: Iterable[str],
        *,
        exclude_domains: set[str] | None = None,
        exclude_suffixes: set[str] | None = None,
        exclude_keywords: set[str] | None = None,
        exclude_cidrs: set[str] | None = None,
        exclude_asns: set[int] | None = None,
    ) -> None:
        """Parse Surge/Loon `.list` lines, retaining curated base primitives."""
        ex_d = exclude_domains or set()
        ex_s = exclude_suffixes or set()
        ex_k = exclude_keywords or set()
        ex_c = exclude_cidrs or set()
        ex_a = exclude_asns or set()

        for raw in lines:
            line = raw.strip()
            if not line or line.startswith(("#", ";", "//")):
                continue
            parts = [p.strip() for p in line.split(",")]
            rtype = parts[0].upper()
            if rtype not in INGESTABLE_TYPES or len(parts) < 2:
                continue
            val = parts[1]
            val_l = val.lower().lstrip("+.")
            if rtype == "DOMAIN" and (val_l in ex_d or val_l in ex_s):
                continue
            if rtype == "DOMAIN-SUFFIX" and val_l in ex_s:
                continue
            if rtype == "DOMAIN-KEYWORD" and val.lower() in ex_k:
                continue
            if rtype in ("IP-CIDR", "IP-CIDR6") and val in ex_c:
                continue
            if rtype == "IP-ASN" and val.isdigit() and int(val) in ex_a:
                continue
            self.add_entry(rtype, val)

    def ingest_mcx_lines(
        self,
        lines: Iterable[str],
        *,
        exclude_domains: set[str] | None = None,
        exclude_suffixes: set[str] | None = None,
    ) -> None:
        """Parse MetaCubeX geosite `.list` lines (`+.suffix`, `.suffix`, `domain`)."""
        ex_d = exclude_domains or set()
        ex_s = exclude_suffixes or set()
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("+."):
                s = line[2:].lower().strip(".")
                if s and s not in ex_s:
                    self.add_entry("DOMAIN-SUFFIX", s)
            elif line.startswith("."):
                s = line[1:].lower().strip(".")
                if s and s not in ex_s:
                    self.add_entry("DOMAIN-SUFFIX", s)
            else:
                d = line.lower().strip(".")
                if d and d not in ex_d and d not in ex_s:
                    self.add_entry("DOMAIN", d)

    def ingest_domainset_lines(
        self,
        lines: Iterable[str],
        *,
        exclude_domains: set[str] | None = None,
        exclude_suffixes: set[str] | None = None,
    ) -> None:
        """Parse Surge DOMAIN-SET `.conf` lines (`.suffix` or `domain`)."""
        ex_d = exclude_domains or set()
        ex_s = exclude_suffixes or set()
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith(("#", ";", "//")):
                continue
            if line.startswith("."):
                s = line[1:].lower().strip(".")
                if s and s not in ex_s:
                    self.add_entry("DOMAIN-SUFFIX", s)
            else:
                d = line.lower().strip(".")
                if d and d not in ex_d and d not in ex_s:
                    self.add_entry("DOMAIN", d)

    def ingest_cidr_lines(self, lines: Iterable[str]) -> None:
        """Parse bare IPv4/IPv6 CIDR lines (e.g. MetaCubeX geoip `.list`)."""
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            net = ipaddress.ip_network(line, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                self.add_entry("IP-CIDR", str(net))
            else:
                self.add_entry("IP-CIDR6", str(net))

    def remove_domains_covered_by(self, other: RuleSet) -> None:
        """Remove exact/suffix entries in `self` covered by `other` on ALL platforms."""
        self.domains = {
            d for d in self.domains
            if not all(other.matches_domain(d, p) for p in ALL_PLATFORMS)
        }
        self.suffixes = {
            s for s in self.suffixes
            if not all(other.matches_domain(s, p) for p in ALL_PLATFORMS)
        }

    def remove_cidrs_covered_by(self, other: RuleSet) -> None:
        """Remove IPv4/IPv6 networks in `self` that are subnets of any network in `other`."""
        self.cidrs4 = [n for n in self.cidrs4 if not any(n.subnet_of(o) for o in other.cidrs4)]
        self.cidrs6 = [n for n in self.cidrs6 if not any(n.subnet_of(o) for o in other.cidrs6)]

    def normalize(self) -> None:
        """Deduplicate subdomains covered by parent suffixes and collapse CIDR ranges."""
        ordered_suffixes = sorted(self.suffixes, key=lambda s: (s.count("."), s))
        kept_suffixes: set[str] = set()
        for s in ordered_suffixes:
            labels = s.split(".")
            if any(".".join(labels[i:]) in kept_suffixes for i in range(1, len(labels))):
                continue
            kept_suffixes.add(s)
        self.suffixes = kept_suffixes

        kept_domains: set[str] = set()
        for d in self.domains:
            labels = d.split(".")
            if any(".".join(labels[i:]) in self.suffixes for i in range(len(labels))):
                continue
            kept_domains.add(d)
        self.domains = kept_domains

        self.cidrs4 = list(ipaddress.collapse_addresses(self.cidrs4))
        self.cidrs6 = list(ipaddress.collapse_addresses(self.cidrs6))

    def effective_wildcards(self, platform: str) -> list[str]:
        """Return active DOMAIN-WILDCARD patterns for `platform`."""
        if platform == "loon":
            return []
        pats = set(self.wildcards)
        for kw in self.keywords:
            if kw in self.wildcard_upgrades:
                pats.update(self.wildcard_upgrades[kw])
        return sorted(pats)

    def effective_keywords(self, platform: str) -> list[str]:
        """Return active DOMAIN-KEYWORD terms for `platform`."""
        if platform == "loon":
            return sorted(self.keywords)
        return sorted(kw for kw in self.keywords if kw not in self.wildcard_upgrades)

    def has_ip_or_asn(self) -> bool:
        return bool(self.cidrs4 or self.cidrs6 or self.asns)

    def has_cidrs(self) -> bool:
        return bool(self.cidrs4 or self.cidrs6)

    def has_mihomo_classical(self) -> bool:
        return bool(self.effective_wildcards("mihomo") or self.effective_keywords("mihomo") or self.asns)

    def matches_domain(self, domain: str, platform: str = "surge") -> bool:
        """Evaluate whether a hostname matches this ruleset's domain rules on `platform`."""
        d = domain.lower().strip(".")
        if d in self.domains:
            return True
        labels = d.split(".")
        for i in range(len(labels)):
            if ".".join(labels[i:]) in self.suffixes:
                return True
        for w in self.effective_wildcards(platform):
            if wildcard_to_regex(w).match(d):
                return True
        for kw in self.effective_keywords(platform):
            if kw in d:
                return True
        return False

    def matches_user_agent(self, ua: str, platform: str = "surge") -> bool:
        """Evaluate whether a User-Agent matches this ruleset on `platform`."""
        if platform not in ("surge", "loon"):
            return False
        ua_l = ua.lower()
        return any(wildcard_to_regex(pat).match(ua_l) for pat in self.user_agents)

    def matches_process(self, proc: str, platform: str = "surge") -> bool:
        """Evaluate whether a macOS process name matches this ruleset on `platform`."""
        if platform != "surge":
            return False
        return proc.lower() in {p.lower() for p in self.process_names}

    def matches_ip(self, ip_str: str) -> bool:
        """Evaluate whether an IP address matches this ruleset's CIDR rules."""
        addr = ipaddress.ip_address(ip_str)
        if isinstance(addr, ipaddress.IPv4Address):
            return any(addr in net for net in self.cidrs4)
        return any(addr in net for net in self.cidrs6)

    def sorted_cidrs4(self) -> list[ipaddress.IPv4Network]:
        return sorted(self.cidrs4, key=lambda n: (int(n.network_address), n.prefixlen))

    def sorted_cidrs6(self) -> list[ipaddress.IPv6Network]:
        return sorted(self.cidrs6, key=lambda n: (int(n.network_address), n.prefixlen))

    def render_surge(self) -> str:
        """Render flat `Surge/<Name>.list` with native primitives and `,no-resolve` on all IP/ASN entries."""
        wildcards = self.effective_wildcards("surge")
        keywords = self.effective_keywords("surge")
        c4 = self.sorted_cidrs4()
        c6 = self.sorted_cidrs6()
        asns = sorted(self.asns)
        entries: list[str] = (
            [f"DOMAIN,{d}" for d in sorted(self.domains)]
            + [f"DOMAIN-SUFFIX,{s}" for s in sorted(self.suffixes)]
            + [f"DOMAIN-WILDCARD,{w}" for w in wildcards]
            + [f"DOMAIN-KEYWORD,{k}" for k in keywords]
            + [f"USER-AGENT,{ua}" for ua in sorted(self.user_agents)]
            + [f"URL-REGEX,{rx}" for rx in sorted(self.url_regexes)]
            + [f"PROCESS-NAME,{p}" for p in sorted(self.process_names)]
            + [f"IP-CIDR,{n},no-resolve" for n in c4]
            + [f"IP-CIDR6,{n},no-resolve" for n in c6]
            + [f"IP-ASN,{a},no-resolve" for a in asns]
        )
        desc = DESCRIPTIONS.get(self.name, self.name)
        header = [
            f"# NAME: {self.name}",
            f"# DESC: {desc}",
            f"# UPDATED: {date.today().isoformat()}",
            "# PLATFORM: Surge (Native Rule-Set, supports extended-matching)",
            f"# DOMAIN: {len(self.domains)}",
            f"# DOMAIN-SUFFIX: {len(self.suffixes)}",
            f"# DOMAIN-WILDCARD: {len(wildcards)}",
            f"# DOMAIN-KEYWORD: {len(keywords)}",
            f"# USER-AGENT: {len(self.user_agents)}",
            f"# URL-REGEX: {len(self.url_regexes)}",
            f"# PROCESS-NAME: {len(self.process_names)}",
            f"# IP-CIDR: {len(c4)}",
            f"# IP-CIDR6: {len(c6)}",
            f"# IP-ASN: {len(asns)}",
            f"# TOTAL: {len(entries)}",
            "",
        ]
        return "\n".join(header + entries) + "\n"

    def render_loon(self) -> str:
        """Render `Loon/<Name>.list`."""
        keywords = self.effective_keywords("loon")
        c4 = self.sorted_cidrs4()
        c6 = self.sorted_cidrs6()
        asns = sorted(self.asns)
        entries: list[str] = (
            [f"DOMAIN,{d}" for d in sorted(self.domains)]
            + [f"DOMAIN-SUFFIX,{s}" for s in sorted(self.suffixes)]
            + [f"DOMAIN-KEYWORD,{k}" for k in keywords]
            + [f"USER-AGENT,{ua}" for ua in sorted(self.user_agents)]
            + [f"URL-REGEX,{rx}" for rx in sorted(self.url_regexes)]
            + [f"IP-CIDR,{n},no-resolve" for n in c4]
            + [f"IP-CIDR6,{n},no-resolve" for n in c6]
            + [f"IP-ASN,{a},no-resolve" for a in asns]
        )
        desc = DESCRIPTIONS.get(self.name, self.name)
        header = [
            f"# NAME: {self.name}",
            f"# DESC: {desc}",
            f"# UPDATED: {date.today().isoformat()}",
            "# PLATFORM: Loon ([Remote Rule])",
            f"# DOMAIN: {len(self.domains)}",
            f"# DOMAIN-SUFFIX: {len(self.suffixes)}",
            f"# DOMAIN-KEYWORD: {len(keywords)}",
            f"# USER-AGENT: {len(self.user_agents)}",
            f"# URL-REGEX: {len(self.url_regexes)}",
            f"# IP-CIDR: {len(c4)}",
            f"# IP-CIDR6: {len(c6)}",
            f"# IP-ASN: {len(asns)}",
            f"# TOTAL: {len(entries)}",
            "",
        ]
        return "\n".join(header + entries) + "\n"

    def render_mihomo_domain_source(self) -> list[str]:
        """Return bare domain lines (`domain` and `+.suffix`) for `mihomo convert-ruleset domain text`."""
        return sorted(self.domains) + [f"+.{s}" for s in sorted(self.suffixes)]

    def render_mihomo_ip_source(self) -> list[str]:
        """Return bare CIDR lines for `mihomo convert-ruleset ipcidr text`."""
        return [str(n) for n in self.sorted_cidrs4()] + [str(n) for n in self.sorted_cidrs6()]

    def render_mihomo_classical(self) -> str:
        """Render `Mihomo/classical/<Name>.list` (residual non-MRS rules only)."""
        wildcards = self.effective_wildcards("mihomo")
        keywords = self.effective_keywords("mihomo")
        asns = sorted(self.asns)
        entries: list[str] = (
            [f"DOMAIN-WILDCARD,{w}" for w in wildcards]
            + [f"DOMAIN-KEYWORD,{k}" for k in keywords]
            + [f"IP-ASN,{a},no-resolve" for a in asns]
        )
        desc = DESCRIPTIONS.get(self.name, self.name)
        header = [
            f"# NAME: {self.name}",
            f"# DESC: {desc}",
            f"# UPDATED: {date.today().isoformat()}",
            "# PLATFORM: Mihomo (behavior: classical, format: text)",
            f"# DOMAIN-WILDCARD: {len(wildcards)}",
            f"# DOMAIN-KEYWORD: {len(keywords)}",
            f"# IP-ASN: {len(asns)}",
            f"# TOTAL: {len(entries)}",
            "",
        ]
        return "\n".join(header + entries) + "\n"


def build_all_rulesets(fetcher: SourceFetcher) -> dict[str, RuleSet]:
    """Construct, curate, and normalize all 30 active rulesets."""
    sets: dict[str, RuleSet] = {}

    # 1. Lan: Tailored to carrotluo5/Lan topology (excludes 198.18.0.0/15 Fake-IP pool)
    lan = RuleSet("Lan")
    lan.add_entry("DOMAIN", "localhost")
    for s in [
        "local", "lan", "internal", "home.arpa", "localhost", "test", "invalid",
        "router.asus.com", "repeater.asus.com", "hiwifi.com", "peiluyou.com",
        "phicomm.me", "tendawifi.com", "tplogin.cn", "miwifi.com",
    ]:
        lan.add_entry("DOMAIN-SUFFIX", s)
    for c4 in [
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
        "192.168.0.0/16", "198.51.100.0/24", "203.0.113.0/24",
        "224.0.0.0/4", "255.255.255.255/32",
    ]:
        lan.add_entry("IP-CIDR", c4)
    for c6 in ["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"]:
        lan.add_entry("IP-CIDR6", c6)
    sets["Lan"] = lan

    # 2. ChatGPT
    chatgpt = RuleSet("ChatGPT")
    chatgpt_ex_domains = {
        "browser-intake-datadoghq.com",
        "static.cloudflareinsights.com",
        "openai.qualtrics.com",
        "o33249.ingest.sentry.io",
        "o33249.ingest.us.sentry.io",
    }
    chatgpt_ex_suffixes = {
        "stripe.com", "sentry.io", "auth0.com", "algolia.net",
        "intercom.io", "intercomcdn.com", "identrust.com", "launchdarkly.com",
        "segment.io", "statsigapi.net", "api.statsig.com", "events.statsigapi.net",
        "featuregates.org", "observeit.net", "host.livekit.cloud",
        "turn.livekit.cloud", "client-api.arkoselabs.com", "openai.qualtrics.com",
    }
    chatgpt.ingest_mcx_lines(
        fetcher.mcx("openai"),
        exclude_domains=chatgpt_ex_domains,
        exclude_suffixes=chatgpt_ex_suffixes,
    )
    chatgpt.ingest_surge_lines(
        fetcher.yfamilys("ChatGPT"),
        exclude_domains=chatgpt_ex_domains,
        exclude_suffixes=chatgpt_ex_suffixes,
    )
    chatgpt.add_entry("DOMAIN", "openai.auth0.com")
    chatgpt.add_entry("DOMAIN", "o33249.ingest.sentry.io")
    chatgpt.add_entry("DOMAIN", "o33249.ingest.us.sentry.io")
    chatgpt.add_wildcard_upgrade("chatgpt-async-webps-prod", ["chatgpt-async-webps-prod*"])
    sets["ChatGPT"] = chatgpt

    # 3. Gemini (includes Google Antigravity & Cloud Code)
    gemini = RuleSet("Gemini")
    gemini.ingest_mcx_lines(fetcher.mcx("google-gemini"))
    gemini.ingest_surge_lines(fetcher.yfamilys("Gemini"))
    sets["Gemini"] = gemini

    # 4. MetaAI (includes Muse)
    meta_ai = RuleSet("MetaAI")
    meta_ai.ingest_surge_lines(
        fetcher.yfamilys("MetaAI"),
        exclude_domains={"developer.meta.com"},
        exclude_suffixes={"atmeta.com", "developer.meta.com"},
    )
    sets["MetaAI"] = meta_ai

    # 5. Claude
    claude = RuleSet("Claude")
    claude_ex_domains = {
        "storage.googleapis.com",
        "browser-intake-us5-datadoghq.com",
        "http-intake.logs.us5.datadoghq.com",
        "cdn.growthbook.io",
        "cdn.usefathom.com",
    }
    claude_ex_suffixes = {
        "sentry.io", "intercom.io", "intercomcdn.com", "statsigapi.net",
        "anthropic.com.cn", "sillylittleguy.org", "mcpservertest.online",
        "lcicat.org", "lcicollections.org", "muthos.com", "interface.feedback",
    }
    claude.ingest_mcx_lines(
        fetcher.mcx("anthropic"),
        exclude_domains=claude_ex_domains,
        exclude_suffixes=claude_ex_suffixes,
    )
    claude.ingest_surge_lines(
        fetcher.yfamilys("Claude"),
        exclude_domains=claude_ex_domains,
        exclude_suffixes=claude_ex_suffixes,
        exclude_keywords={"sentry", "datadog", "sift"},
    )
    claude.add_entry("DOMAIN", "o1158394.ingest.us.sentry.io")
    sets["Claude"] = claude

    # 6. Grok (xAI / SpaceX AI — routed to AI group, ahead of X/Twitter for grok.x.com)
    grok = RuleSet("Grok")
    grok.ingest_mcx_lines(fetcher.mcx("xai"))
    grok.ingest_surge_lines(fetcher.yfamilys("Grok"))
    for s in ["grok.com", "grok.x.com", "grokbot.com", "grokipedia.com", "x.ai", "spacex.ai"]:
        grok.add_entry("DOMAIN-SUFFIX", s)
    sets["Grok"] = grok

    # 7. OpenCode (Anomaly / OpenCode Zen & Go / models.dev / built-in Exa MCP websearch)
    opencode = RuleSet("OpenCode")
    for s in ["opencode.ai", "opncd.ai", "models.dev"]:
        opencode.add_entry("DOMAIN-SUFFIX", s)
    opencode.add_entry("DOMAIN", "mcp.exa.ai")
    sets["OpenCode"] = opencode

    # 8. Speedtest (drop 3394 stale FQDN server entries, .cn, and Apple mensura)
    speedtest = RuleSet("Speedtest")
    for s in [
        "speedtest.net", "ooklaserver.net", "ookla.com", "cdnst.net",
        "speedtest.co", "speedtest.app", "speedtest.cc", "speedtest.ee",
        "speedtest.in", "speedtest.me", "speedtest.ng", "speedtest.tv",
        "speedtestcustom.com", "fast.com", "speed.cloudflare.com", "speed.dler.io",
        "nperf.com", "openspeedtest.com", "openspeedtest.org", "librespeed.org",
        "testmy.net", "bandwidthplace.com", "bandwidthplace.co", "rootmetrics.com",
        "cellmaps.com", "ekahau.com", "ekahau.cloud", "pingtest.net", "webtest.net",
    ]:
        speedtest.add_entry("DOMAIN-SUFFIX", s)
    speedtest.add_entry("DOMAIN", "www.speedtest.net.cdn.cloudflare.net")
    for raw in fetcher.mcx("speedtest"):
        line = raw.strip().lower()
        if not line or line.startswith("#") or ".cn" in line or "mensura.cdn-apple.com" in line:
            continue
        if line.startswith("+."):
            speedtest.add_entry("DOMAIN-SUFFIX", line[2:])
        elif "." in line:
            speedtest.add_entry("DOMAIN", line)
    speedtest.add_entry("USER-AGENT", "SpeedTest*")
    sets["Speedtest"] = speedtest

    # 7. EHGallery
    eh = RuleSet("EHGallery")
    eh.ingest_surge_lines(fetcher.yfamilys("EHGallery"))
    sets["EHGallery"] = eh

    # 8. Apple (curated SukkaW + genuine Apple domains + curated User-Agent & macOS Process-Name)
    apple = RuleSet("Apple")
    apple_ex_domains = {"next.com"}
    apple_ex_suffixes = {"akadns.net", "digicert.com", "crashlytics.com", "next.com"}
    apple.ingest_surge_lines(fetcher.sukka("non_ip/apple_services.conf"))
    apple.ingest_surge_lines(fetcher.sukka("non_ip/apple_cn.conf"))
    apple.ingest_surge_lines(fetcher.sukka("ip/apple_services.conf"))
    apple.ingest_domainset_lines(fetcher.sukka("domainset/icloud_private_relay.conf"))

    genuine_apple_roots = {
        "aaplimg.com", "apple.com", "apple.com.cn", "apple.co", "apple.news",
        "apple-cloudkit.com", "apple-dns.net", "apple-dns.cn", "apple-dns.com",
        "apple-dns.com.cn", "apple-livephotoskit.com", "apple-mapkit.com",
        "apple.com.akadns.net", "apple-support.akadns.net", "icloud.com.akadns.net",
        "itunes-apple.com.akadns.net", "ls-apple.com.akadns.net",
        "origin-apple.com.akadns.net", "push-apple.com.akadns.net",
        "courier-push-apple.com.akadns.net", "cdn-apple.com.akadns.net",
        "appldnld.apple.com.edgesuite.net", "itunes.com.edgekey.net",
        "apple.com.edgekey.net.globalredir.akadns.net",
        "apple.com.cdn20.com", "apple.com.mwcloudcdn.com", "apple.com.mwcname.com",
        "appsto.re", "appstore.com", "apple-appstore.cn", "apple-store.cn",
        "apple-store.net", "appleicloud.cn", "appstoreapple.cn",
        "apzones.com", "cdn-apple.com", "icloud.com", "icloud.com.cn",
        "icloud.net.cn", "icloud-content.com", "icloud-content.com.cn",
        "icloud-apple.cn", "icloudapple.cn", "icloud-isupport.com",
        "icloud-sandbox.com", "icloudads.net", "icloudhome.com",
        "icloudmail.net", "icloudmusic.net", "icloudnet.net",
        "applemx-icloud.com", "axm-usercontent-apple.com",
        "itunes.com", "itunes-apple.cn", "itunesapple.cn",
        "itunes.ca", "itunes.co", "itunes.co.th", "itunes.hk", "itunes.mx",
        "itunes.org", "itunes.rio", "itunes.us", "itunesu.com", "itunesu.net",
        "mac.com", "me.com", "mzstatic.com",
        "shazam.com", "swift.org", "swiftui.com", "swiftui.cn", "swiftui.com.cn",
        "webkit.org", "webkit.com", "webkitgtk.org", "wpewebkit.org",
        "coreml.net", "calendarserver.org", "cups.org", "foundationdb.org",
        "researchandcare.org", "researchkit.org", "carekit.org",
        "organicfruitapps.com", "beats1.com", "beats2.com", "beatsep.com",
        "beatsbydre.com", "beatsmusic.com", "filemaker.com", "claris.com",
        "applemusic.com", "apple-pay.com", "apple-darwin.org", "apple-darwin.net",
        "apple-darwin.com", "apple-icloud.cn", "apple-itunes.cn", "apple-maps.cn",
        "apple-ibooks.cn", "apple-hk.com", "apple.cn", "apple.net", "apple.xyz",
        "apple.xn--czr694b", "apple.xn--fiqs8s", "apple-studies.com",
        "icloud.ch", "icloud.de", "icloud.ee", "icloud.fi", "icloud.fr",
        "icloud.hu", "icloud.ie", "icloud.is", "icloud.jp", "icloud.lv",
        "icloud.om", "icloud.org", "icloud.pt", "icloud.ro", "icloud.se",
        "icloud.si", "icloud.sk", "icloud.vn",
    }
    apple_country_re = re.compile(r"^apple\.(?:[a-z]{2}|co\.[a-z]{2}|com\.[a-z]{2})$")
    apple_cdn_re = re.compile(
        r"^(?:[a-z0-9-]+\.)*(?:apple|icloud|itunes|cdn-apple|itunes-apple|ls-apple|origin-apple|push-apple|apple-support)"
        r"\.(?:akadns\.net|edgesuite\.net|edgekey\.net(?:\.globalredir\.akadns\.net)?|mwcloudcdn\.com|mwcname\.com|cdn20\.com)$"
    )
    apple_specific_domains = {
        "apple-relay.fastly-edge.com",
        "apple-relay.cloudflare.com",
        "apple-relay.apple.com",
        "cp4.cloudflare.com",
        "apple.comscoreresearch.com",
        "appleworldwidedeveloper.hb-api.omtrdc.net",
        "appleworldwidedeveloper.sc.omtrdc.net",
        "beatselectronicsllc.tt.omtrdc.net",
        "notary-submissions-prod.s3-accelerate.amazonaws.com",
        "notary-submissions-prod.s3.us-west-2.amazonaws.com",
        "tv.applemusic.com",
    }

    for r in genuine_apple_roots:
        apple.add_entry("DOMAIN-SUFFIX", r)
    apple.add_entry("DOMAIN-SUFFIX", "apple")
    for d in apple_specific_domains:
        apple.add_entry("DOMAIN", d)

    for raw in fetcher.yfamilys("Apple") + [
        f"DOMAIN-SUFFIX,{l[2:]}" if l.startswith("+.") else f"DOMAIN,{l}"
        for l in (fetcher.mcx("apple") + fetcher.mcx("apple-cn") + fetcher.mcx("icloud"))
        if l.strip() and not l.startswith("#")
    ]:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        parts = [p.strip() for p in line.split(",")]
        rtype = parts[0].upper()
        if len(parts) < 2:
            continue
        val = parts[1].lower()
        if rtype in ("IP-CIDR", "IP-CIDR6"):
            apple.add_entry(rtype, parts[1])
        elif rtype in ("DOMAIN", "DOMAIN-SUFFIX"):
            if val in apple_ex_domains or val in apple_ex_suffixes:
                continue
            if (
                any(val == root or val.endswith("." + root) for root in genuine_apple_roots)
                or apple_country_re.match(val)
                or apple_cdn_re.match(val)
                or val in apple_specific_domains
            ):
                apple.add_entry(rtype, val)

    for ua in ["AppleNews*", "AppleTV*", "com.apple.news*", "com.apple.trustd*", "com.apple.tv*"]:
        apple.add_entry("USER-AGENT", ua)
    for proc in [
        "com.apple.geod", "mapspushd", "com.apple.Maps", "apsd",
        "fmfd", "findmydevice-user-agent", "CoreLocationAgent", "WeatherWidget",
    ]:
        apple.add_entry("PROCESS-NAME", proc)
    sets["Apple"] = apple

    # 9. YouTube (exclude shared gvt1.com & gvt2.com so Google.list catches them)
    yt = RuleSet("YouTube")
    yt_ex_suffixes = {"gvt1.com", "gvt2.com"}
    yt.ingest_mcx_lines(fetcher.mcx("youtube"), exclude_suffixes=yt_ex_suffixes)
    yt.ingest_surge_lines(fetcher.yfamilys("YouTube"), exclude_suffixes=yt_ex_suffixes)
    for ua in ["*youtube*", "YouTube*"]:
        yt.add_entry("USER-AGENT", ua)
    sets["YouTube"] = yt

    # 10. Google (exclude exact duplicates already in Gemini or YouTube, while keeping parent suffixes)
    google = RuleSet("Google")
    google.ingest_mcx_lines(fetcher.mcx("google"))
    google.ingest_surge_lines(fetcher.yfamilys("Google"))
    for upper in (gemini, yt):
        google.domains -= upper.domains
        google.suffixes -= upper.suffixes
        google.keywords -= upper.keywords
    sets["Google"] = google

    # 11. GitHub (exclude sourcegraph.com & aliyuncs mirror)
    github = RuleSet("GitHub")
    gh_ex_suffixes = {"sourcegraph.com", "github-avatars.oss-cn-hongkong.aliyuncs.com"}
    github.ingest_mcx_lines(fetcher.mcx("github"), exclude_suffixes=gh_ex_suffixes)
    github.ingest_surge_lines(
        fetcher.yfamilys("GitHub"),
        exclude_domains=gh_ex_suffixes,
        exclude_suffixes=gh_ex_suffixes,
    )
    sets["GitHub"] = github

    # 12. Microsoft (exclude shared CDN/SaaS and all GitHub entries already in GitHub.list)
    ms = RuleSet("Microsoft")
    ms_ex_domains = {
        "akadns.net", "edgesuite.net", "optimizely.com", "helpshift.com",
        "tenor.com", "fabric.io", "here.com", "here.net", "heremaps.cn",
        "uservoice.com", "localytics.com", "omniroot.com", "public-trust.com",
    }
    ms_ex_suffixes = ms_ex_domains | github.suffixes
    ms_ex_domains = ms_ex_domains | github.domains
    ms.ingest_mcx_lines(
        fetcher.mcx("microsoft"),
        exclude_domains=ms_ex_domains,
        exclude_suffixes=ms_ex_suffixes,
    )
    ms.ingest_surge_lines(
        fetcher.yfamilys("Microsoft"),
        exclude_domains=ms_ex_domains,
        exclude_suffixes=ms_ex_suffixes,
    )
    ms.ingest_surge_lines(
        fetcher.sukka("non_ip/microsoft.conf"),
        exclude_domains=ms_ex_domains,
        exclude_suffixes=ms_ex_suffixes,
    )
    for ak in ["microsoft.com.akadns.net", "live.com.akadns.net", "office.com.akadns.net"]:
        ms.add_entry("DOMAIN-SUFFIX", ak)
    ms.remove_domains_covered_by(github)
    for ua in ["Microsoft*", "OneDrive*"]:
        ms.add_entry("USER-AGENT", ua)
    sets["Microsoft"] = ms

    # 13. Mozilla
    mozilla = RuleSet("Mozilla")
    moz_ex = {"firefox.com.cn", "opentimetable.jp"}
    mozilla.ingest_mcx_lines(fetcher.mcx("mozilla"), exclude_domains=moz_ex, exclude_suffixes=moz_ex)
    mozilla.ingest_surge_lines(
        fetcher.yfamilys("Mozilla"),
        exclude_domains=moz_ex,
        exclude_suffixes=moz_ex,
    )
    sets["Mozilla"] = mozilla

    # 14. QQ (curated domestic Tencent QQ / WeChat / Cloud communication & storage, NO overseas games)
    qq = RuleSet("QQ")
    for d in [
        "apd-pcdnwxlogin.teg.tencent-cloud.net",
        "slife.xy-asia.com",
        "wup.imtt.qq.com",
    ]:
        qq.add_entry("DOMAIN", d)
    for s in [
        "qq.com", "qq.com.cn", "qqmail.com", "qzone.com", "qlogo.cn", "qpic.cn",
        "gtimg.cn", "gtimg.com", "idqqimg.com", "imqq.com", "mqqurl.com",
        "qqopenapp.com", "myapp.com", "myqcloud.com", "tencent.com",
        "tencent.cn", "tencent-cloud.net", "tencent-cloud.com", "tencentcos.cn",
        "tencentcdb.com", "tenpay.com", "weiyun.com", "foxmail.com",
        "servicewechat.com", "wechat.com", "wechatos.net", "wechatpay.com",
        "wechatlegal.net", "weixin.com", "weixinbridge.com", "weixinsxy.com",
        "cdn-go.cn", "url.cn", "iot-tencent.com", "vweixinf.tc.qq.com",
        "vweixinthumb.tc.qq.com", "wxapp.tc.qq.com", "up-hl.3g.qq.com",
        "yun-hl.3g.qq.com", "acimg.cn", "apcdns.net", "fyeds5.com",
    ]:
        qq.add_entry("DOMAIN-SUFFIX", s)
    sets["QQ"] = qq

    # 16. Telegram
    tg = RuleSet("Telegram")
    tg.ingest_surge_lines(fetcher.sukka("non_ip/telegram.conf"))
    tg.ingest_surge_lines(fetcher.sukka("ip/telegram_asn.conf"))
    tg.ingest_surge_lines(fetcher.yfamilys("Telegram"))
    sets["Telegram"] = tg

    # 17. Twitter / X (routed to dedicated Twitter group, strictly excluding Grok/xAI domains)
    twitter = RuleSet("Twitter")
    twitter_ex_grok = {"grok.com", "grok.x.com", "grokbot.com", "grokipedia.com", "x.ai", "spacex.ai"}
    twitter.ingest_mcx_lines(
        fetcher.mcx("twitter"),
        exclude_domains=twitter_ex_grok,
        exclude_suffixes=twitter_ex_grok,
    )
    twitter.ingest_cidr_lines(fetcher.mcx_ip("twitter"))
    twitter.ingest_surge_lines(
        fetcher.bm7("Twitter"),
        exclude_domains=twitter_ex_grok,
        exclude_suffixes=twitter_ex_grok,
    )
    twitter.ingest_surge_lines(
        fetcher.yfamilys("Twitter"),
        exclude_domains=twitter_ex_grok,
        exclude_suffixes=twitter_ex_grok,
    )
    for s in ["vxtwitter.com", "fxtwitter.com", "fixupx.com", "fixvx.com"]:
        twitter.add_entry("DOMAIN-SUFFIX", s)
    for asn in [13414, 35995, 54888, 63179]:
        twitter.add_entry("IP-ASN", str(asn))
    sets["Twitter"] = twitter

    # 18. Epic
    epic = RuleSet("Epic")
    epic.ingest_mcx_lines(fetcher.mcx("epicgames"), exclude_suffixes={"helpshift.com"})
    epic.ingest_surge_lines(
        fetcher.yfamilys("Epic"),
        exclude_domains={"helpshift.com"},
        exclude_suffixes={"helpshift.com"},
    )
    sets["Epic"] = epic

    # 17. PlayStation (overseas only, exclude .cn)
    ps = RuleSet("PlayStation")
    for raw in fetcher.mcx("playstation") + [
        f"+.{l.split(',')[1].strip()}"
        for l in fetcher.bm7("PlayStation")
        if l.strip().startswith(("DOMAIN,", "DOMAIN-SUFFIX,"))
    ] + [
        f"+.{l.split(',')[1].strip()}"
        for l in fetcher.yfamilys("PlayStation")
        if l.strip().startswith(("DOMAIN,", "DOMAIN-SUFFIX,"))
    ]:
        line = raw.strip().lower()
        if not line or line.startswith("#"):
            continue
        val = line.lstrip("+.")
        if val.endswith(".cn"):
            continue
        ps.add_entry("DOMAIN-SUFFIX", val)
    ps.add_entry("DOMAIN-SUFFIX", "sie.com")
    sets["PlayStation"] = ps

    # 18. SteamCN (keep user's direct scope + move CN download domains out of Steam.list)
    steamcn = RuleSet("SteamCN")
    steamcn.ingest_surge_lines(fetcher.yfamilys("SteamCN"))
    for s in [
        "steamcontent.tnkjmec.com", "csgo.com.cn", "dota2.com.cn",
        "lv.queniujq.cn", "queniuqe.com",
    ]:
        steamcn.add_entry("DOMAIN-SUFFIX", s)
    sets["SteamCN"] = steamcn

    # 19. Steam (remove SteamCN overlaps, pirated steamunlocked.net, and edgesuite redundancy)
    steam = RuleSet("Steam")
    steam_ex = {"steamunlocked.net", "steamcommunity-a.akamaihd.net.edgesuite.net"}
    steam.ingest_surge_lines(
        fetcher.yfamilys("Steam"),
        exclude_domains=steam_ex,
        exclude_suffixes=steam_ex,
    )
    steam.remove_domains_covered_by(steamcn)
    sets["Steam"] = steam

    # 20. Nintendo (exclude Tencent Switch .cn / .com.cn domains)
    nintendo = RuleSet("Nintendo")
    for lines, is_mcx in [(fetcher.mcx("nintendo"), True), (fetcher.yfamilys("Nintendo"), False)]:
        if is_mcx:
            for raw in lines:
                s = raw.strip().lower().lstrip("+.")
                if s and not s.startswith("#") and not s.endswith(".cn"):
                    nintendo.add_entry("DOMAIN-SUFFIX", s)
        else:
            for raw in lines:
                line = raw.strip()
                if not line or line.startswith(("#", ";", "//")):
                    continue
                parts = [p.strip() for p in line.split(",")]
                if len(parts) >= 2 and not parts[1].lower().endswith(".cn"):
                    nintendo.add_entry(parts[0].upper(), parts[1])
    sets["Nintendo"] = nintendo

    # Endfield (Arknights: Endfield international; the Asia entry is
    # beyond-asiapacific.gryphline.com -> beyond-tyo -> Tokyo).
    # gryphline.com covers the global login/config/game endpoints shared by the
    # Asia and Americas/Europe servers; hg-cdn.com covers the global asset CDN.
    # Deliberately exclude China-only hypergryph.com and hycdn.cn.
    endfield = RuleSet("Endfield")
    for suffix in ["gryphline.com", "hg-cdn.com"]:
        endfield.add_entry("DOMAIN-SUFFIX", suffix)
    sets["Endfield"] = endfield

    # SilverPalace (白银之城国际服, published globally by Elementa Games).
    # elementagames.com covers the global portal, launcher API/CDN, login/passport,
    # payment, config, and telemetry (fixing Tencent Cloud 43.164.x.x GeoIP-CN leaks);
    # silverpalacegame.com covers the global game/patch asset CDN.
    # Deliberately exclude China-only silverpalace.cn, leyuansu.com, happyelements.*,
    # and unrelated elementa.sg.
    silver_palace = RuleSet("SilverPalace")
    for suffix in ["elementagames.com", "silverpalacegame.com"]:
        silver_palace.add_entry("DOMAIN-SUFFIX", suffix)
    sets["SilverPalace"] = silver_palace

    # 21. QQMusic
    qqmusic = RuleSet("QQMusic")
    qqmusic.ingest_surge_lines(fetcher.yfamilys("QQMusic"))
    qqmusic.add_entry("DOMAIN-SUFFIX", "kg.qq.com")
    sets["QQMusic"] = qqmusic

    # 22. BiliBili (remove dead MCDN FQDN nodes, smtcdns.net, mcbbs.net, and international BiliBili)
    bili = RuleSet("BiliBili")
    bili_ex_suffixes = {
        "ourdvsss.com", "ksyungslb.com", "00cdn.com", "smtcdns.net",
        "mcbbs.net", "bilibili.tv", "biliintl.com", "biliintl.co",
        "apiintl.biliapi.net",
    }
    bili.ingest_mcx_lines(fetcher.mcx("bilibili"), exclude_suffixes=bili_ex_suffixes)
    for raw in fetcher.yfamilys("BiliBili"):
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 2:
            continue
        rtype, val = parts[0].upper(), parts[1].lower()
        if rtype in ("DOMAIN", "DOMAIN-SUFFIX"):
            if any(val == ex or val.endswith("." + ex) for ex in bili_ex_suffixes):
                continue
        bili.add_entry(rtype, parts[1])
    sets["BiliBili"] = bili

    # 23. DouYin (strictly domestic ByteDance/Douyin/Toutiao/Qishui, zero TikTok)
    douyin = RuleSet("DouYin")
    tiktok_guard = {
        "tiktok.com", "tiktokv.com", "tiktokcdn.com", "byteoversea.com",
        "ibytedtos.com", "ipstatp.com", "muscdn.com", "musical.ly", "tik-tokapi.com",
    }
    douyin.ingest_mcx_lines(fetcher.mcx("douyin"), exclude_suffixes=tiktok_guard)
    douyin.ingest_surge_lines(
        fetcher.yfamilys("DouYin"),
        exclude_domains=tiktok_guard,
        exclude_suffixes=tiktok_guard,
    )
    douyin.add_entry("DOMAIN-SUFFIX", "toutiaoapi.com")
    sets["DouYin"] = douyin

    # 24. ProxyMedia (clean Apple/YouTube overlaps, corporate Amazon HR, shared Sentry/Optimizely/AWS suffixes)
    pmedia = RuleSet("ProxyMedia")
    pmedia_ex_domains = {
        "sentry.io", "cdn.optimizely.com",
        "execute-api.us-east-1.amazonaws.com", "s3-ap-southeast-1.amazonaws.com",
        "cognito-identity.us-east-1.amazonaws.com", "mobileanalytics.us-east-1.amazonaws.com",
        "gspe1-ssl.ls.apple.com", "np-edge.itunes.apple.com", "play-edge.itunes.apple.com",
        "tv.apple.com", "youtubei.googleapis.com", "yt3.ggpht.com", "music.youtube.com",
        "aboutamazon.com", "amazon.jobs", "amazontools.com", "amazontours.com",
        "amazonuniversity.jobs", "seattlespheres.com",
    }
    pmedia_ex_suffixes = pmedia_ex_domains | {
        "googlevideo.com", "gvt2.com", "withyoutube.com", "youtu.be",
        "youtube-nocookie.com", "youtube.com", "youtubeeducation.com",
        "youtubegaming.com", "youtubekids.com", "yt.be", "ytimg.com",
    }
    pmedia.ingest_surge_lines(
        fetcher.yfamilys("ProxyMedia"),
        exclude_domains=pmedia_ex_domains,
        exclude_suffixes=pmedia_ex_suffixes,
        exclude_keywords={"youtube"},
    )
    pmedia.add_wildcard_upgrade("-spotify-", ["*-spotify-*"])
    pmedia.add_wildcard_upgrade("abematv.akamaized.net", ["*abematv.akamaized.net"])
    pmedia.add_wildcard_upgrade("apiproxy-device-prod-nlb-", ["apiproxy-device-prod-nlb-*.amazonaws.com"])
    pmedia.add_wildcard_upgrade("dualstack.apiproxy-", ["dualstack.apiproxy-*.amazonaws.com"])
    pmedia.add_wildcard_upgrade("spotify.com", ["spotify.com.*", "*.spotify.com.*"])
    pmedia.add_entry("DOMAIN-SUFFIX", "byspotify.com")
    sets["ProxyMedia"] = pmedia

    # 25. ProxyLite (clean CDN/CA/AWS/CN-IP/overlaps, add verified FINAL overseas domains)
    plite = RuleSet("ProxyLite")
    plite_ex_domains = {
        "akamai.net", "akamaihd.net", "edgekey.net", "fastly.net",
        "amazonaws.com", "comodoca.com", "globalsign.com", "godaddy.com",
        "ap-sin-00001.s3.dualstack.ap-southeast-1.amazonaws.com",
    }
    plite_ex_suffixes = set(plite_ex_domains)
    plite_ex_keywords = {"porn", "abema", "spotify", "telegram", "twitter", "ttvnw", "uk-live", "1e100"}
    plite_ex_cidrs = {
        "120.232.181.162/32", "120.241.147.226/32", "120.253.253.226/32",
        "120.253.255.34/32", "120.253.255.98/32", "120.253.255.162/32",
        "180.163.150.34/32", "180.163.150.162/32", "180.163.151.34/32",
        "180.163.151.162/32", "220.181.174.34/32", "220.181.174.162/32",
        "220.181.174.226/32", "203.208.39.0/24", "203.208.40.0/23",
        "203.208.43.0/24", "203.208.50.0/24",
        "13.32.0.0/15", "13.35.0.0/17", "13.251.24.0/24", "13.251.41.0/24",
        "18.184.0.0/15", "18.194.0.0/15", "18.208.0.0/13", "18.232.0.0/14",
        "34.224.0.0/12", "52.58.0.0/15", "52.74.0.0/16", "52.77.0.0/16",
        "52.84.0.0/15", "52.200.0.0/13", "54.93.0.0/16", "54.156.0.0/14",
        "54.226.0.0/15", "54.230.156.0/22", "54.242.0.0/15",
        "50.22.198.204/30", "74.86.0.0/16", "75.126.0.0/16",
        "158.85.5.192/27", "158.85.46.128/27", "158.85.224.160/27",
        "173.192.222.160/27", "173.192.231.32/27", "174.37.0.0/16",
        "184.173.128.0/17", "208.43.0.0/16",
    }
    plite.ingest_surge_lines(
        fetcher.yfamilys("ProxyLite"),
        exclude_domains=plite_ex_domains,
        exclude_suffixes=plite_ex_suffixes,
        exclude_keywords=plite_ex_keywords,
        exclude_cidrs=plite_ex_cidrs,
    )
    plite.ingest_mcx_lines(fetcher.mcx("dlsite"))
    for s in [
        "dlsite.com", "dlsite.jp", "dlsite.org", "ci-en.jp", "chobit.cc", "vivion-bcs.com",
        "iwara.tv", "gamebanana.com", "openrouter.ai", "nousresearch.com",
        "greasyfork.org", "sleazyfork.org", "tampermonkey.net",
        "brew.sh", "pypi.org", "pythonhosted.org", "huggingface.co", "hf.co",
        "docker.com", "docker.io", "linear.app", "stripe.com", "stripecdn.com",
        "stripe.network", "hcaptcha.com", "sentry.io", "intercom.io", "intercomcdn.com",
        "auth0.com", "algolia.net", "bonjourr.fr", "setapp.com", "itch.io",
        "mathworks.com", "ccswitch.io", "mtool.app",
        "yfamilys.com", "ddgksf2013.top", "exteragram.app",
        "nsloon.com", "immersivetranslate.com", "ghostty.org", "vndb.org",
    ]:
        plite.add_entry("DOMAIN-SUFFIX", s)

    for name, _ in EVAL_CHAIN[:-1]:
        plite.remove_domains_covered_by(sets[name])
        plite.remove_cidrs_covered_by(sets[name])

    for s in ["stripe.com", "sentry.io", "auth0.com", "algolia.net", "intercom.io", "intercomcdn.com"]:
        plite.add_entry("DOMAIN-SUFFIX", s)

    plite.add_wildcard_upgrade(".pinterest.", ["*.pinterest.*", "pinterest.*"])
    for ua in ["Duolingo*", "PayPal*", "WhatsApp*"]:
        plite.add_entry("USER-AGENT", ua)
    sets["ProxyLite"] = plite

    for name, _ in EVAL_CHAIN:
        sets[name].normalize()

    return sets


def _reset_dir(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def write_all_platforms(sets: dict[str, RuleSet], mihomo_bin: Path) -> None:
    """Write native Surge/, Loon/, and Mihomo/ outputs cleanly."""
    _reset_dir(SURGE_DIR)
    _reset_dir(LOON_DIR)
    _reset_dir(MIHOMO_DIR)
    MIHOMO_DOMAIN_DIR.mkdir(parents=True, exist_ok=True)
    MIHOMO_IP_DIR.mkdir(parents=True, exist_ok=True)
    MIHOMO_CLASSICAL_DIR.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="mihomo-build-") as tmpdir:
        tmp_path = Path(tmpdir)
        for name, _ in EVAL_CHAIN:
            rs = sets[name]

            # 1. Surge
            (SURGE_DIR / f"{name}.list").write_text(rs.render_surge(), encoding="utf-8")

            # 2. Loon
            (LOON_DIR / f"{name}.list").write_text(rs.render_loon(), encoding="utf-8")

            # 3. Mihomo
            dom_lines = rs.render_mihomo_domain_source()
            assert dom_lines, f"{name}: empty domain list for Mihomo"
            dom_src = tmp_path / f"{name}.domain.txt"
            dom_src.write_text("\n".join(dom_lines) + "\n", encoding="utf-8")
            subprocess.run(
                [str(mihomo_bin), "convert-ruleset", "domain", "text", str(dom_src), str(MIHOMO_DOMAIN_DIR / f"{name}.mrs")],
                check=True,
                capture_output=True,
                text=True,
            )

            if rs.has_cidrs():
                ip_lines = rs.render_mihomo_ip_source()
                ip_src = tmp_path / f"{name}.ip.txt"
                ip_src.write_text("\n".join(ip_lines) + "\n", encoding="utf-8")
                subprocess.run(
                    [str(mihomo_bin), "convert-ruleset", "ipcidr", "text", str(ip_src), str(MIHOMO_IP_DIR / f"{name}.mrs")],
                    check=True,
                    capture_output=True,
                    text=True,
                )

            if rs.has_mihomo_classical():
                (MIHOMO_CLASSICAL_DIR / f"{name}.list").write_text(
                    rs.render_mihomo_classical(), encoding="utf-8"
                )


def evaluate_domain(domain: str, sets: dict[str, RuleSet], platform: str = "surge") -> tuple[str, str]:
    """Simulate top-down domain rule evaluation for `platform`."""
    for name, policy in EVAL_CHAIN:
        if sets[name].matches_domain(domain, platform=platform):
            return name, policy
    return "FINAL", "Proxies"


def evaluate_user_agent(ua: str, sets: dict[str, RuleSet], platform: str = "surge") -> tuple[str, str]:
    """Simulate top-down User-Agent evaluation for `platform`."""
    for name, policy in EVAL_CHAIN:
        if sets[name].matches_user_agent(ua, platform=platform):
            return name, policy
    return "FINAL", "Proxies"


def evaluate_process(proc: str, sets: dict[str, RuleSet], platform: str = "surge") -> tuple[str, str]:
    """Simulate top-down Process-Name evaluation for `platform`."""
    for name, policy in EVAL_CHAIN:
        if sets[name].matches_process(proc, platform=platform):
            return name, policy
    return "FINAL", "Proxies"


def evaluate_ip(ip_str: str, sets: dict[str, RuleSet]) -> tuple[str, str]:
    """Simulate top-down IP rule evaluation."""
    for name, policy in EVAL_CHAIN:
        if sets[name].matches_ip(ip_str):
            return name, policy
    return "FINAL", "Proxies"


def _check_text_file(
    path: Path,
    allowed_types: set[str],
    no_resolve_policy: str,
    check_no_fake_ip: bool = False,
) -> int:
    """Validate encoding, comments, rule grammar, no-resolve rules, and Fake-IP exclusion."""
    raw_bytes = path.read_bytes()
    assert not raw_bytes.startswith(b"\xef\xbb\xbf"), f"BOM found in {path}"
    text = raw_bytes.decode("utf-8")
    assert "\r\n" not in text, f"CRLF found in {path}"

    line_re = re.compile(r"^([A-Z0-9-]+),([^,]+)(?:,([^,\s]+))?$")
    rule_count = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if line.startswith("#"):
            continue
        assert not line.startswith((";", "//")), f"Non-# comment in {path}:{lineno}: {line}"
        m = line_re.match(line)
        assert m, f"Invalid rule syntax in {path}:{lineno}: {line}"
        rtype, val, opt = m.groups()
        assert rtype in allowed_types, f"Forbidden rule type {rtype} in {path}:{lineno}: {line}"

        if rtype in ("IP-CIDR", "IP-CIDR6"):
            net = ipaddress.ip_network(val, strict=False)
            if check_no_fake_ip:
                assert not net.overlaps(FAKE_IP_POOL), f"Fake-IP overlap {net} in {path}:{lineno}"
        elif rtype == "IP-ASN":
            assert val.isdigit(), f"Invalid ASN in {path}:{lineno}: {line}"

        if rtype in ("IP-CIDR", "IP-CIDR6", "IP-ASN"):
            if no_resolve_policy == "require":
                assert opt == "no-resolve", f"Missing ,no-resolve in {path}:{lineno}: {line}"
            elif no_resolve_policy == "forbid":
                assert opt is None, f"Unexpected ,{opt} in resolvable Surge IP file {path}:{lineno}: {line}"
            else:
                raise AssertionError(f"Unknown no_resolve_policy={no_resolve_policy}")
        else:
            assert opt is None, f"Unexpected trailing option in {path}:{lineno}: {line}"

        rule_count += 1
    assert rule_count > 0, f"Empty ruleset file: {path}"
    return rule_count


def verify_platform_artifacts(sets: dict[str, RuleSet]) -> None:
    """Assertion A: Validate all Surge, Loon, and Mihomo generated files."""
    expected_all = [name for name, _ in EVAL_CHAIN]
    expected_cidr = [name for name, _ in EVAL_CHAIN if sets[name].has_cidrs()]
    expected_classical = [name for name, _ in EVAL_CHAIN if sets[name].has_mihomo_classical()]

    # Surge (flat 30 files, no subdirectories)
    assert not any(p.is_dir() for p in SURGE_DIR.iterdir()), f"Unexpected subdirs in {SURGE_DIR}"
    surge_files = sorted(SURGE_DIR.glob("*.list"))
    assert [p.stem for p in surge_files] == sorted(expected_all)
    surge_types = {
        "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD", "DOMAIN-KEYWORD",
        "USER-AGENT", "URL-REGEX", "PROCESS-NAME",
        "IP-CIDR", "IP-CIDR6", "IP-ASN",
    }
    for p in surge_files:
        _check_text_file(p, surge_types, no_resolve_policy="require", check_no_fake_ip=(p.stem == "Lan"))

    # Loon
    loon_files = sorted(LOON_DIR.glob("*.list"))
    assert [p.stem for p in loon_files] == sorted(expected_all)
    loon_types = {
        "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
        "USER-AGENT", "URL-REGEX", "IP-CIDR", "IP-CIDR6", "IP-ASN",
    }
    for p in loon_files:
        _check_text_file(p, loon_types, no_resolve_policy="require", check_no_fake_ip=(p.stem == "Lan"))

    # Mihomo/domain
    mihomo_dom_files = sorted(MIHOMO_DOMAIN_DIR.glob("*.mrs"))
    assert [p.stem for p in mihomo_dom_files] == sorted(expected_all)
    for p in mihomo_dom_files:
        data = p.read_bytes()
        assert len(data) > 4 and data.startswith(ZSTD_MAGIC), f"Invalid .mrs header in {p}"

    # Mihomo/ip
    mihomo_ip_files = sorted(MIHOMO_IP_DIR.glob("*.mrs"))
    assert [p.stem for p in mihomo_ip_files] == sorted(expected_cidr)
    for p in mihomo_ip_files:
        data = p.read_bytes()
        assert len(data) > 4 and data.startswith(ZSTD_MAGIC), f"Invalid .mrs header in {p}"
    assert not any(net.overlaps(FAKE_IP_POOL) for net in sets["Lan"].cidrs4), "Fake-IP found in Lan IPv4"

    # Mihomo/classical
    mihomo_cls_files = sorted(MIHOMO_CLASSICAL_DIR.glob("*.list"))
    assert [p.stem for p in mihomo_cls_files] == sorted(expected_classical)
    mihomo_cls_types = {"DOMAIN-WILDCARD", "DOMAIN-KEYWORD", "IP-ASN"}
    for p in mihomo_cls_files:
        _check_text_file(p, mihomo_cls_types, no_resolve_policy="require")

    print(
        "[PASS] Assertion A: Verified "
        f"Surge ({len(surge_files)} list), "
        f"Loon ({len(loon_files)} list), and "
        f"Mihomo ({len(mihomo_dom_files)} domain .mrs + {len(mihomo_ip_files)} ip .mrs + {len(mihomo_cls_files)} classical .list)."
    )


def verify_regression_matrix(sets: dict[str, RuleSet]) -> None:
    """Assertion B: Verify cross-platform domain/IP routing, wildcards, UAs, processes, and anti-hijack cases."""
    common_domain_cases = [
        # LAN
        ("nas.local", "Lan", "DIRECT"),
        ("kwrt.lan", "Lan", "DIRECT"),
        ("router.asus.com", "Lan", "DIRECT"),
        # AI
        ("chatgpt.com", "ChatGPT", "AI"),
        ("api.openai.com", "ChatGPT", "AI"),
        ("sora.com", "ChatGPT", "AI"),
        ("openai.auth0.com", "ChatGPT", "AI"),
        ("o33249.ingest.sentry.io", "ChatGPT", "AI"),
        ("chatgpt-async-webps-prod-eastus-1.webpubsub.azure.com", "ChatGPT", "AI"),
        ("gemini.google.com", "Gemini", "AI"),
        ("antigravity.google", "Gemini", "AI"),
        ("antigravity-pa.googleapis.com", "Gemini", "AI"),
        ("daily-cloudcode-pa.googleapis.com", "Gemini", "AI"),
        ("aicode.googleapis.com", "Gemini", "AI"),
        ("robinfrontend-pa.googleapis.com", "Gemini", "AI"),
        ("muse.ai", "MetaAI", "AI"),
        ("meta.ai", "MetaAI", "AI"),
        ("claude.ai", "Claude", "AI"),
        ("api.anthropic.com", "Claude", "AI"),
        ("modelcontextprotocol.io", "Claude", "AI"),
        ("o1158394.ingest.us.sentry.io", "Claude", "AI"),
        # Grok / xAI / SpaceX AI (and anti-hijack for spacex.com / starlink.com)
        ("grok.com", "Grok", "AI"),
        ("api.x.ai", "Grok", "AI"),
        ("us.api.x.ai", "Grok", "AI"),
        ("console.x.ai", "Grok", "AI"),
        ("grok.x.com", "Grok", "AI"),
        ("grokipedia.com", "Grok", "AI"),
        ("spacex.ai", "Grok", "AI"),
        ("spacex.com", "FINAL", "Proxies"),
        ("starlink.com", "FINAL", "Proxies"),
        # OpenCode (and anti-hijack for unrelated opencode.cloud / opencode.sh / exa.ai)
        ("opencode.ai", "OpenCode", "AI"),
        ("api.opencode.ai", "OpenCode", "AI"),
        ("console.opencode.ai", "OpenCode", "AI"),
        ("models.opencode.ai", "OpenCode", "AI"),
        ("update.opencode.ai", "OpenCode", "AI"),
        ("r1.tunnel.opencode.ai", "OpenCode", "AI"),
        ("opncd.ai", "OpenCode", "AI"),
        ("share.opncd.ai", "OpenCode", "AI"),
        ("models.dev", "OpenCode", "AI"),
        ("mcp.exa.ai", "OpenCode", "AI"),
        ("opencode.cloud", "FINAL", "Proxies"),
        ("opencode.sh", "FINAL", "Proxies"),
        ("exa.ai", "FINAL", "Proxies"),
        # AI anti-hijack exclusions
        ("storage.googleapis.com", "Google", "Google"),
        ("api.msn.com", "Microsoft", "Microsoft"),
        ("location.microsoft.com", "Microsoft", "Microsoft"),
        ("sentry.prod.mozaws.net", "Mozilla", "Proxies"),
        ("disney.my.sentry.io", "ProxyMedia", "Proxies"),
        ("auth0.com", "ProxyLite", "Proxies"),
        ("stripe.com", "ProxyLite", "Proxies"),
        ("stripecdn.com", "ProxyLite", "Proxies"),
        ("algolia.net", "ProxyLite", "Proxies"),
        ("browser-intake-datadoghq.com", "FINAL", "Proxies"),
        # Speedtest vs Apple mensura / CN
        ("www.speedtest.net", "Speedtest", "Proxies"),
        ("speed.cloudflare.com", "Speedtest", "Proxies"),
        ("mensura.cdn-apple.com", "Apple", "Apple"),
        ("speedtest.bmcc.com.cn", "FINAL", "Proxies"),
        # EHGallery
        ("e-hentai.org", "EHGallery", "US"),
        ("exhentai.org", "EHGallery", "US"),
        ("ehgt.org", "EHGallery", "US"),
        # Apple vs shared CDN/CA anti-hijack
        ("icloud.com", "Apple", "Apple"),
        ("icloud.com.cn", "Apple", "Apple"),
        ("icloud-content.com.cn", "Apple", "Apple"),
        ("updates-http.cdn-apple.com.akadns.net", "Apple", "Apple"),
        ("appldnld.apple.com.edgesuite.net", "Apple", "Apple"),
        ("iosapps.itunes.apple.com", "Apple", "Apple"),
        ("tv.apple.com", "Apple", "Apple"),
        ("digicert.com", "FINAL", "Proxies"),
        ("firebase-settings.crashlytics.com", "Google", "Google"),
        ("live.com.akadns.net", "Microsoft", "Microsoft"),
        # YouTube vs Google gvt1/gvt2
        ("www.youtube.com", "YouTube", "Proxies"),
        ("r1---sn-abc.googlevideo.com", "YouTube", "Proxies"),
        ("youtubei.googleapis.com", "YouTube", "Proxies"),
        ("yt3.googleusercontent.com", "YouTube", "Proxies"),
        ("redirector.offline-maps.gvt1.com", "Google", "Google"),
        ("beacons.gvt2.com", "Google", "Google"),
        ("google.com", "Google", "Google"),
        # GitHub vs Microsoft
        ("github.com", "GitHub", "Github"),
        ("githubcopilot.com", "GitHub", "Github"),
        ("npmjs.org", "GitHub", "Github"),
        ("copilotprodattachments.blob.core.windows.net", "GitHub", "Github"),
        # Microsoft vs Netflix/Epic/Steam Akamai anti-hijack
        ("login.microsoftonline.com", "Microsoft", "Microsoft"),
        ("netflix.com.edgesuite.net", "ProxyMedia", "Proxies"),
        ("support.helpshift.com", "FINAL", "Proxies"),
        # QQ / WeChat
        ("qq.com", "QQ", "DIRECT"),
        ("idqqimg.com", "QQ", "DIRECT"),
        ("gtimg.cn", "QQ", "DIRECT"),
        ("myqcloud.com", "QQ", "DIRECT"),
        ("tencentcos.cn", "QQ", "DIRECT"),
        ("weixin.qq.com", "QQ", "DIRECT"),
        ("y.qq.com", "QQ", "DIRECT"),
        ("tencentmusic.com", "QQMusic", "DIRECT"),
        # Telegram, Twitter/X, Epic, PlayStation, SteamCN, Steam, Nintendo
        ("t.me", "Telegram", "Telegram"),
        ("x.com", "Twitter", "Twitter"),
        ("api.x.com", "Twitter", "Twitter"),
        ("twitter.com", "Twitter", "Twitter"),
        ("pbs.twimg.com", "Twitter", "Twitter"),
        ("t.co", "Twitter", "Twitter"),
        ("fxtwitter.com", "Twitter", "Twitter"),
        ("vxtwitter.com", "Twitter", "Twitter"),
        ("fixupx.com", "Twitter", "Twitter"),
        ("pscp.tv", "Twitter", "Twitter"),
        ("epicgames.com", "Epic", "Proxies"),
        ("store.playstation.com", "PlayStation", "Proxies"),
        ("store.steamchina.com", "SteamCN", "DIRECT"),
        ("alibaba.cdn.steampipe.steamcontent.com", "SteamCN", "DIRECT"),
        ("client-update.queniuqe.com", "SteamCN", "DIRECT"),
        ("store.steampowered.com", "Steam", "Steam"),
        ("eshop.nintendo.net", "Nintendo", "Proxies"),
        ("nintendoswitch.com.cn", "FINAL", "Proxies"),
        # Arknights: Endfield international (Asia entry hosted in Tokyo);
        # keep China-only Hypergryph domains outside this ruleset.
        ("beyond-asiapacific.gryphline.com", "Endfield", "Proxies"),
        ("as.gryphline.com", "Endfield", "Proxies"),
        ("beyond.hg-cdn.com", "Endfield", "Proxies"),
        ("gl-utils-public.hg-cdn.com", "Endfield", "Proxies"),
        ("beyond-cn.hypergryph.com", "FINAL", "Proxies"),
        ("beyond.hycdn.cn", "FINAL", "Proxies"),
        # Silver Palace international (Elementa Games); keep China-only Happy Elements /
        # Leyuansu domains and unrelated elementa.sg outside this ruleset.
        ("silverpalace.elementagames.com", "SilverPalace", "Proxies"),
        ("hestore.elementagames.com", "SilverPalace", "Proxies"),
        ("login.elementagames.com", "SilverPalace", "Proxies"),
        ("usercenter.elementagames.com", "SilverPalace", "Proxies"),
        ("p7m2vn8h.elementagames.com", "SilverPalace", "Proxies"),
        ("www.silverpalacegame.com", "SilverPalace", "Proxies"),
        ("silverpalacegame.com", "SilverPalace", "Proxies"),
        ("silverpalace.cn", "FINAL", "Proxies"),
        ("silverpalace.leyuansu.com", "FINAL", "Proxies"),
        ("hestore.happyelements.cn", "FINAL", "Proxies"),
        ("happyelements.com", "FINAL", "Proxies"),
        ("happyelement.com.cn", "FINAL", "Proxies"),
        ("elementa.sg", "FINAL", "Proxies"),
        # BiliBili vs international + DouYin vs TikTok
        ("bilibili.com", "BiliBili", "DIRECT"),
        ("hdslb.com", "BiliBili", "DIRECT"),
        ("biliintl.com", "FINAL", "Proxies"),
        ("douyin.com", "DouYin", "DIRECT"),
        ("toutiaoapi.com", "DouYin", "DIRECT"),
        ("www.tiktok.com", "ProxyMedia", "Proxies"),
        # ProxyMedia wildcards (common across all 3)
        ("apiproxy-device-prod-nlb-123.us-east-1.amazonaws.com", "ProxyMedia", "Proxies"),
        ("dualstack.apiproxy-abc.elb.us-east-1.amazonaws.com", "ProxyMedia", "Proxies"),
        ("ds-linear-abematv.akamaized.net", "ProxyMedia", "Proxies"),
        ("spotify.com.edgesuite.net", "ProxyMedia", "Proxies"),
        ("byspotify.com", "ProxyMedia", "Proxies"),
        # ProxyLite curated overseas additions
        ("www.pinterest.jp", "ProxyLite", "Proxies"),
        ("www.dlsite.com", "ProxyLite", "Proxies"),
        ("ci-en.jp", "ProxyLite", "Proxies"),
        ("chobit.cc", "ProxyLite", "Proxies"),
        ("gamebanana.com", "ProxyLite", "Proxies"),
        ("openrouter.ai", "ProxyLite", "Proxies"),
        ("hermes-agent.nousresearch.com", "ProxyLite", "Proxies"),
        ("greasyfork.org", "ProxyLite", "Proxies"),
        ("pypi.org", "ProxyLite", "Proxies"),
        ("huggingface.co", "ProxyLite", "Proxies"),
        ("linear.app", "ProxyLite", "Proxies"),
        ("hcaptcha.com", "ProxyLite", "Proxies"),
        ("bonjourr.fr", "ProxyLite", "Proxies"),
    ]

    wildcard_only_cases = [
        # Surge & Mihomo DOMAIN-WILDCARD precision & anti-hijack
        ("pinterest.jp", "ProxyLite", "Proxies", ("surge", "mihomo")),
        ("abematv.akamaized.net.evil.com", "FINAL", "Proxies", ("surge", "mihomo")),
        ("apiproxy-device-prod-nlb-123.evil.com", "FINAL", "Proxies", ("surge", "mihomo")),
    ]

    ua_cases = [
        ("SpeedTest/5.0", "Speedtest", "Proxies"),
        ("AppleTV/1.0", "Apple", "Apple"),
        ("YouTube/19.0", "YouTube", "Proxies"),
        ("OneDrive/24.0", "Microsoft", "Microsoft"),
        ("PayPal/8.0", "ProxyLite", "Proxies"),
        ("WhatsApp/2.24", "ProxyLite", "Proxies"),
    ]

    process_cases = [
        ("com.apple.geod", "Apple", "Apple"),
        ("apsd", "Apple", "Apple"),
    ]

    ip_cases = [
        ("10.0.0.1", "Lan", "DIRECT"),
        ("192.168.1.50", "Lan", "DIRECT"),
        ("100.64.0.1", "Lan", "DIRECT"),
        # Fake-IP pool MUST NOT hit Lan!
        ("198.18.0.2", "FINAL", "Proxies"),
        ("198.19.0.1", "FINAL", "Proxies"),
        # ProxyLite must NOT hijack CN IPs or AWS shared ranges!
        ("120.232.181.162", "FINAL", "Proxies"),
        ("203.208.40.1", "FINAL", "Proxies"),
        ("52.84.10.1", "FINAL", "Proxies"),
        # Telegram, Twitter/X, Apple & Steam IPs
        ("149.154.167.50", "Telegram", "Telegram"),
        ("104.244.42.1", "Twitter", "Twitter"),
        ("199.59.148.10", "Twitter", "Twitter"),
        ("17.253.144.10", "Apple", "Apple"),
        ("155.133.248.1", "Steam", "Steam"),
    ]

    failures: list[str] = []
    total_checks = 0

    for plat in ALL_PLATFORMS:
        for host, exp_set, exp_pol in common_domain_cases:
            total_checks += 1
            got = evaluate_domain(host, sets, platform=plat)
            if got != (exp_set, exp_pol):
                failures.append(f"[{plat}] DOMAIN {host}: expected {(exp_set, exp_pol)}, got {got}")

    for host, exp_set, exp_pol, plats in wildcard_only_cases:
        for plat in plats:
            total_checks += 1
            got = evaluate_domain(host, sets, platform=plat)
            if got != (exp_set, exp_pol):
                failures.append(f"[{plat}] WILDCARD {host}: expected {(exp_set, exp_pol)}, got {got}")

    for ua, exp_set, exp_pol in ua_cases:
        for plat in ("surge", "loon"):
            total_checks += 1
            got = evaluate_user_agent(ua, sets, platform=plat)
            if got != (exp_set, exp_pol):
                failures.append(f"[{plat}] USER-AGENT {ua}: expected {(exp_set, exp_pol)}, got {got}")
        total_checks += 1
        got_m = evaluate_user_agent(ua, sets, platform="mihomo")
        if got_m != ("FINAL", "Proxies"):
            failures.append(f"[mihomo] USER-AGENT {ua}: expected ('FINAL', 'Proxies'), got {got_m}")

    for proc, exp_set, exp_pol in process_cases:
        total_checks += 1
        got_s = evaluate_process(proc, sets, platform="surge")
        if got_s != (exp_set, exp_pol):
            failures.append(f"[surge] PROCESS-NAME {proc}: expected {(exp_set, exp_pol)}, got {got_s}")
        for plat in ("loon", "mihomo"):
            total_checks += 1
            got_other = evaluate_process(proc, sets, platform=plat)
            if got_other != ("FINAL", "Proxies"):
                failures.append(f"[{plat}] PROCESS-NAME {proc}: expected ('FINAL', 'Proxies'), got {got_other}")

    for ip_str, exp_set, exp_pol in ip_cases:
        total_checks += 1
        got = evaluate_ip(ip_str, sets)
        if got != (exp_set, exp_pol):
            failures.append(f"IP {ip_str}: expected {(exp_set, exp_pol)}, got {got}")

    assert not failures, "Regression failures:\n  " + "\n  ".join(failures)
    print(f"[PASS] Assertion B: All {total_checks} multi-platform regression checks passed (0 failures).")


def verify_surge_cli_check(sets: dict[str, RuleSet]) -> None:
    """Assertion C: Run `surge-cli --check` on a temporary profile referencing flat Surge/*.list."""
    assert SURGE_CLI.is_file(), f"surge-cli not found at {SURGE_CLI}"
    assert SURGE_PROFILE.is_file(), f"Surge profile not found at {SURGE_PROFILE}"

    profile_lines = SURGE_PROFILE.read_text(encoding="utf-8").splitlines()
    has_twitter_group = any(re.match(r"^\s*Twitter\s*=", l) for l in profile_lines)
    new_lines: list[str] = []
    replaced_names: set[str] = set()
    replaced_lan = False
    has_bottom_lan = False

    rule_set_re = re.compile(
        r"^RULE-SET,https://(?:yfamilys\.com/rule|raw\.githubusercontent\.com/carrotluo5/Rule/main/(?:rule|Surge/non_ip|Surge))/([A-Za-z0-9_-]+)\.list,([^,]+)(?:,.*)?$"
    )
    lan_re = re.compile(
        r"^RULE-SET,(?:LAN|https://raw\.githubusercontent\.com/carrotluo5/Rule/main/(?:rule|Surge/ip|Surge/non_ip|Surge)/Lan\.list),DIRECT(?:,.*)?$"
    )

    for line in profile_lines:
        stripped = line.strip()
        if not has_twitter_group and stripped == "[Proxy Group]":
            new_lines.append(line)
            new_lines.append("Twitter = select, DIRECT")
            has_twitter_group = True
            continue

        if stripped == "RULE-SET,LAN,DIRECT" and replaced_lan:
            has_bottom_lan = True
            new_lines.append(line)
            continue

        if lan_re.match(stripped):
            if not replaced_lan:
                new_lines.append(f"RULE-SET,{SURGE_DIR / 'Lan.list'},DIRECT,extended-matching")
                replaced_lan = True
            continue

        m = rule_set_re.match(stripped)
        if m:
            name, pol = m.group(1), m.group(2)
            if name == "Lan":
                if not replaced_lan:
                    new_lines.append(f"RULE-SET,{SURGE_DIR / 'Lan.list'},DIRECT,extended-matching")
                    replaced_lan = True
                continue
            if name in sets:
                new_lines.append(f"RULE-SET,{SURGE_DIR / f'{name}.list'},{pol},extended-matching")
                replaced_names.add(name)
                continue

        if stripped.startswith("RULE-SET,") and "/Surge/ip/" in stripped:
            continue

        if stripped.startswith("GEOIP,CN,") and not has_bottom_lan:
            new_lines.append("RULE-SET,LAN,DIRECT")
            has_bottom_lan = True

        new_lines.append(line)

    # Bootstrap Grok/Twitter lines if the live profile does not yet contain them
    if "Grok" not in replaced_names:
        idx = next(i for i, l in enumerate(new_lines) if f"{SURGE_DIR / 'Claude.list'}" in l)
        new_lines.insert(idx + 1, f"RULE-SET,{SURGE_DIR / 'Grok.list'},AI,extended-matching")
        replaced_names.add("Grok")
    if "OpenCode" not in replaced_names:
        idx = next(i for i, l in enumerate(new_lines) if f"{SURGE_DIR / 'Grok.list'}" in l)
        new_lines.insert(idx + 1, f"RULE-SET,{SURGE_DIR / 'OpenCode.list'},AI,extended-matching")
        replaced_names.add("OpenCode")
    if "Twitter" not in replaced_names:
        idx = next(i for i, l in enumerate(new_lines) if f"{SURGE_DIR / 'Telegram.list'}" in l)
        new_lines.insert(idx + 1, f"RULE-SET,{SURGE_DIR / 'Twitter.list'},Twitter,extended-matching")
        replaced_names.add("Twitter")
    if "SilverPalace" not in replaced_names:
        idx = next(i for i, l in enumerate(new_lines) if f"{SURGE_DIR / 'Endfield.list'}" in l)
        new_lines.insert(idx + 1, f"RULE-SET,{SURGE_DIR / 'SilverPalace.list'},HK,extended-matching")
        replaced_names.add("SilverPalace")

    assert replaced_lan, "Failed to locate LAN RULE-SET in MegumiKato.conf"
    assert has_bottom_lan, "Failed to locate GEOIP,CN in MegumiKato.conf"
    expected_biz = {n for n, _ in EVAL_CHAIN[1:]}
    missing = expected_biz - replaced_names
    assert not missing, f"Missing business rulesets in MegumiKato.conf: {missing}"

    with tempfile.TemporaryDirectory(prefix="surge-rule-check-") as tmpdir:
        os.chmod(tmpdir, 0o700)
        cand = Path(tmpdir) / "MegumiKato-native-surge.conf"
        cand.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        os.chmod(cand, 0o600)
        proc = subprocess.run([str(SURGE_CLI), "--check", str(cand)], capture_output=True, text=True, check=False)
        output = (proc.stdout + proc.stderr).strip()
        assert proc.returncode == 0, f"surge-cli --check failed ({proc.returncode}):\n{output}"
        for line in output.splitlines():
            low = line.lower()
            if "error" in low or "invalid" in low or "warning" in low:
                if "rule" in low or "ruleset" in low or "error" in low:
                    raise AssertionError(f"surge-cli --check reported rule warning/error: {line}")
        print(
            "[PASS] Assertion C: `surge-cli --check` exited 0 with 0 rule warnings "
            f"({len(EVAL_CHAIN)} flat Surge/*.list w/ extended-matching + bottom RULE-SET,LAN,DIRECT)."
        )


def _free_local_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def verify_mihomo_check(sets: dict[str, RuleSet], mihomo_bin: Path) -> None:
    """Assertion D: Validate all Mihomo .mrs + classical .list files with `mihomo -t` and live loading."""
    policies = sorted({pol for _, pol in EVAL_CHAIN})
    lines: list[str] = [
        "bind-address: 127.0.0.1",
        f"external-controller: 127.0.0.1:{_free_local_port()}",
        "mode: rule",
        "log-level: info",
        "proxy-groups:",
    ]
    for pol in policies:
        if pol == "DIRECT":
            continue
        lines.extend([
            f"  - name: {pol}",
            "    type: select",
            "    proxies: [DIRECT]",
        ])

    lines.append("rule-providers:")
    expected_counts: dict[str, int] = {}

    for name, _ in EVAL_CHAIN:
        rs = sets[name]
        dom_prov = f"{name}_domain"
        lines.extend([
            f"  {dom_prov}:",
            "    type: file",
            "    behavior: domain",
            "    format: mrs",
            f"    path: {MIHOMO_DOMAIN_DIR / f'{name}.mrs'}",
        ])
        expected_counts[dom_prov] = len(rs.domains) + len(rs.suffixes)

        if rs.has_cidrs():
            ip_prov = f"{name}_ip"
            lines.extend([
                f"  {ip_prov}:",
                "    type: file",
                "    behavior: ipcidr",
                "    format: mrs",
                f"    path: {MIHOMO_IP_DIR / f'{name}.mrs'}",
            ])
            expected_counts[ip_prov] = len(rs.cidrs4) + len(rs.cidrs6)

        if rs.has_mihomo_classical():
            cls_prov = f"{name}_classical"
            lines.extend([
                f"  {cls_prov}:",
                "    type: file",
                "    behavior: classical",
                "    format: text",
                f"    path: {MIHOMO_CLASSICAL_DIR / f'{name}.list'}",
            ])
            expected_counts[cls_prov] = (
                len(rs.effective_wildcards("mihomo"))
                + len(rs.effective_keywords("mihomo"))
                + len(rs.asns)
            )

    lines.append("rules:")
    lines.append("  - RULE-SET,Lan_ip,DIRECT,no-resolve")
    lines.append("  - RULE-SET,Lan_domain,DIRECT")
    for name, pol in EVAL_CHAIN[1:]:
        lines.append(f"  - RULE-SET,{name}_domain,{pol}")
        if sets[name].has_mihomo_classical():
            lines.append(f"  - RULE-SET,{name}_classical,{pol},no-resolve")
    for name, pol in EVAL_CHAIN[1:]:
        if name not in MIHOMO_RESOLVABLE_IP_SETS and sets[name].has_cidrs():
            lines.append(f"  - RULE-SET,{name}_ip,{pol},no-resolve")
    lines.append("  - RULE-SET,Lan_ip,DIRECT")
    lines.append("  - RULE-SET,Apple_ip,Apple")
    lines.append("  - RULE-SET,BiliBili_ip,DIRECT")
    lines.append("  - MATCH,Proxies")

    with tempfile.TemporaryDirectory(prefix="mihomo-rule-check-") as tmpdir:
        os.chmod(tmpdir, 0o700)
        tdp = Path(tmpdir)
        asn_cache = CACHE_DIR / "ASN.mmdb"
        if asn_cache.is_file():
            os.symlink(asn_cache, tdp / "ASN.mmdb")

        cfg_path = tdp / "config.yaml"
        cfg_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        # 1. Config syntax validation (-t)
        mihomo_env = {**os.environ, "SAFE_PATHS": str(MIHOMO_DIR)}
        t_proc = subprocess.run(
            [str(mihomo_bin), "-t", "-d", str(tdp), "-f", str(cfg_path)],
            capture_output=True,
            text=True,
            env=mihomo_env,
            check=False,
        )
        t_out = (t_proc.stdout + t_proc.stderr).strip()
        assert t_proc.returncode == 0, f"mihomo -t failed ({t_proc.returncode}):\n{t_out}"

        # 2. Ephemeral runtime load to verify every .mrs and classical .list provider initializes with exact ruleCount
        port_line = lines[1]
        port = int(port_line.rsplit(":", 1)[1])
        proc = subprocess.Popen(
            [str(mihomo_bin), "-d", str(tdp), "-f", str(cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=mihomo_env,
        )
        providers_data: dict[str, dict] | None = None
        try:
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/providers/rules", timeout=0.5) as resp:
                        payload = json.loads(resp.read().decode("utf-8"))
                    provs = payload.get("providers", {})
                    if len(provs) == len(expected_counts) and all(
                        provs.get(k, {}).get("ruleCount", 0) > 0 for k in expected_counts
                    ):
                        providers_data = provs
                        break
                except Exception:
                    pass
                time.sleep(0.1)
        finally:
            proc.terminate()
            try:
                runtime_out, _ = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                runtime_out, _ = proc.communicate()

        assert providers_data is not None, (
            "mihomo failed to initialize all rule-providers within timeout:\n" + runtime_out
        )
        for line in runtime_out.splitlines():
            low = line.lower()
            if "level=error" in low or ("level=warning" in low and "shutting down" not in low):
                raise AssertionError(f"mihomo reported warning/error while loading providers: {line}")

        mismatches: list[str] = []
        for prov_name, exp_cnt in expected_counts.items():
            got_cnt = providers_data[prov_name]["ruleCount"]
            if got_cnt != exp_cnt:
                mismatches.append(f"{prov_name}: expected ruleCount={exp_cnt}, got {got_cnt}")
        assert not mismatches, "Mihomo provider ruleCount mismatches:\n  " + "\n  ".join(mismatches)

        n_dom = len(EVAL_CHAIN)
        n_ip = sum(1 for n, _ in EVAL_CHAIN if sets[n].has_cidrs())
        n_cls = sum(1 for n, _ in EVAL_CHAIN if sets[n].has_mihomo_classical())
        print(
            f"[PASS] Assertion D: `mihomo -t` and live provider loader verified all "
            f"{len(expected_counts)} providers ({n_dom} domain .mrs + {n_ip} ip .mrs + {n_cls} classical .list, "
            f"{sum(expected_counts.values())} loaded rules, 0 warnings)."
        )


def verify_live_traffic_replay(sets: dict[str, RuleSet]) -> None:
    """Assertion E: Replay this month's Surge traffic domains and audit cross-platform consistency."""
    out = subprocess.check_output([str(SURGE_CLI), "dump", "traffic-stat-records", "this-month"], text=True)
    domain_reqs: dict[str, int] = defaultdict(int)
    for line in out.splitlines():
        m = re.match(r"^(\S+)\s+\([^)]+\):\s*(\d+)\s*requests,", line)
        if not m:
            continue
        host, reqs = m.group(1), int(m.group(2))
        try:
            ipaddress.ip_address(host)
        except ValueError:
            domain_reqs[host] += reqs

    def check_old(host: str) -> tuple[str, str, str]:
        r = subprocess.run([str(SURGE_CLI), "rule", "match", f"https://{host}"], capture_output=True, text=True)
        mr, pol = "", ""
        for l in r.stdout.splitlines():
            if l.startswith("Matched rule:"):
                mr = l.split(":", 1)[1].strip()
            elif l.startswith("Policy:"):
                pol = l.split(":", 1)[1].strip()
        return host, mr, pol

    hosts_sorted = sorted(domain_reqs.keys(), key=lambda h: -domain_reqs[h])
    with ThreadPoolExecutor(max_workers=8) as pool:
        old_results = list(pool.map(check_old, hosts_sorted))

    changed: list[tuple[str, int, str, str, str]] = []
    still_final: list[tuple[str, int]] = []
    divergences: list[tuple[str, tuple[str, str], tuple[str, str], tuple[str, str]]] = []

    for host, old_mr, _ in old_results:
        if old_mr.startswith("RULE-SET,https://yfamilys.com/rule/"):
            old_set = old_mr.split("/rule/")[1].split(".list")[0]
        elif "/Surge/" in old_mr:
            old_set = old_mr.rsplit("/", 1)[1].split(".list")[0]
        elif old_mr.startswith("RULE-SET,LAN"):
            old_set = "Lan"
        elif old_mr.startswith("GEOIP,CN"):
            old_set = "GEOIP,CN"
        elif old_mr.startswith("FINAL"):
            old_set = "FINAL"
        else:
            old_set = old_mr

        res_surge = evaluate_domain(host, sets, platform="surge")
        res_loon = evaluate_domain(host, sets, platform="loon")
        res_mihomo = evaluate_domain(host, sets, platform="mihomo")
        if not (res_surge == res_loon == res_mihomo):
            divergences.append((host, res_surge, res_loon, res_mihomo))

        new_set, new_pol = res_surge
        if new_set == "FINAL" and old_set == "FINAL":
            still_final.append((host, domain_reqs[host]))
        elif old_set != new_set:
            if old_set == "GEOIP,CN" and new_set == "FINAL":
                continue
            changed.append((host, domain_reqs[host], old_set, new_set, new_pol))

    assert not divergences, (
        "Cross-platform live traffic divergences found:\n  "
        + "\n  ".join(
            f"{host}: surge={rs_s}, loon={rs_l}, mihomo={rs_m}"
            for host, rs_s, rs_l, rs_m in divergences
        )
    )
    print(
        f"[PASS] Assertion E: Replayed {len(hosts_sorted)} live domains from this-month Surge stats "
        f"(cross-platform domain divergences: 0)."
    )
    print(f"  Routing changes ({len(changed)} hosts):")
    for host, reqs, old_s, new_s, new_p in changed:
        print(f"    - {host:40s} ({reqs:4d} reqs): {old_s:12s} -> {new_s} ({new_p})")
    print(
        f"  Remaining FINAL domains (not in domain rulesets): {len(still_final)} hosts "
        f"(top 10: {[h for h, _ in still_final[:10]]})"
    )


def main() -> None:
    mihomo_bin = find_mihomo_bin()
    fetcher = SourceFetcher(use_cache=True)
    sets = build_all_rulesets(fetcher)
    write_all_platforms(sets, mihomo_bin)

    print("Generated native rulesets across Surge/, Loon/, Mihomo/:")
    for name, pol in EVAL_CHAIN:
        rs = sets[name]
        s_ip = len(rs.cidrs4) + len(rs.cidrs6) + len(rs.asns)
        s_tot = (
            len(rs.domains)
            + len(rs.suffixes)
            + len(rs.effective_wildcards("surge"))
            + len(rs.effective_keywords("surge"))
            + len(rs.user_agents)
            + len(rs.url_regexes)
            + len(rs.process_names)
            + s_ip
        )
        l_tot = len(rs.domains) + len(rs.suffixes) + len(rs.effective_keywords("loon")) + len(rs.user_agents) + len(rs.url_regexes) + s_ip
        m_dom = len(rs.domains) + len(rs.suffixes)
        m_ip = len(rs.cidrs4) + len(rs.cidrs6)
        m_cls = len(rs.effective_wildcards("mihomo")) + len(rs.effective_keywords("mihomo")) + len(rs.asns)
        print(
            f"  {name:12s} -> {pol:9s} | "
            f"Surge={s_tot:3d} | "
            f"Loon={l_tot:3d} | "
            f"Mihomo(dom={m_dom:3d}, ip={m_ip:2d}, cls={m_cls:2d})"
        )

    verify_platform_artifacts(sets)
    verify_regression_matrix(sets)
    verify_surge_cli_check(sets)
    verify_mihomo_check(sets, mihomo_bin)
    verify_live_traffic_replay(sets)


if __name__ == "__main__":
    main()
