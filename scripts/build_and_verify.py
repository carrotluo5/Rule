#!/usr/bin/env python3
"""Build and verify universal Surge / Loon / Mihomo `.list` rulesets.

Generates the 25 active rulesets used in the user's network topology under
`rule/<Name>.list`, validates cross-client syntax compatibility, runs a
regression routing matrix, invokes `surge-cli --check` against a temporary
cloned profile, and replays today's real Surge traffic logs to audit diffs.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path
from typing import Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent
RULE_DIR = REPO_ROOT / "rule"
CACHE_DIR = REPO_ROOT / ".cache"
SURGE_CACHE_DIR = Path.home() / "Library/Caches/com.nssurge.surge-mac/External Resource"
SURGE_PROFILE = Path.home() / "Library/Application Support/Surge/Profiles/MegumiKato.conf"
SURGE_CLI = Path("/Applications/Surge.app/Contents/Applications/surge-cli")

VALID_TYPES = ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "IP-ASN")
TYPE_ORDER = {t: i for i, t in enumerate(VALID_TYPES)}

# Ordered evaluation chain matching MegumiKato.conf [Rule] and fnOS mihomo config.tmpl.
# Format: (ruleset_name, target_policy)
EVAL_CHAIN: list[tuple[str, str]] = [
    ("Lan", "DIRECT"),
    ("ChatGPT", "AI"),
    ("Gemini", "AI"),
    ("MetaAI", "AI"),
    ("Claude", "AI"),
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
    ("Epic", "Proxies"),
    ("PlayStation", "Proxies"),
    ("SteamCN", "DIRECT"),
    ("Steam", "Steam"),
    ("Nintendo", "Proxies"),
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
    "Epic": "Epic Games / Unreal Engine / Fab / ArtStation（剔除 helpshift.com）",
    "PlayStation": "PlayStation 海外商店与 PSN 服务（排除国行域名）",
    "SteamCN": "Steam 国区商店、完美世界代理与国内下载 CDN（保留现有直连范围）",
    "Steam": "Steam 海外商店、社区与 Valve 服务器（去重并剔除 SteamCN 重复项与盗版站）",
    "Nintendo": "Nintendo 海外 eShop 与账号服务（剔除腾讯国行 .cn 域名）",
    "QQMusic": "QQ 音乐核心域名",
    "BiliBili": "Bilibili 大陆主站与流媒体（剔除失效 MCDN 节点、国际版与 smtcdns.net）",
    "DouYin": "抖音、西瓜视频、今日头条、汽水音乐与字节国内 CDN（严格隔离 TikTok）",
    "ProxyMedia": "海外流媒体（剔除 Apple/YouTube 重复项与通用 Sentry/Optimizely/AWS 区域后缀）",
    "ProxyLite": "海外常用与易漏出 FINAL 的服务兜底（剔除共享 CDN、CA、CN IP 与宽泛 AWS 网段）",
}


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
            headers={"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) RuleBuilder/1.0"},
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

    def sukka(self, rel_path: str) -> list[str]:
        return self.fetch_text(
            f"https://raw.githubusercontent.com/SukkaW/Surge/master/Source/{rel_path}"
        ).splitlines()

    def bm7(self, name: str) -> list[str]:
        return self.fetch_text(
            f"https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/{name}/{name}.list"
        ).splitlines()


class RuleSet:
    """Normalized, deduplicated, cross-client-compatible classical ruleset."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.domains: set[str] = set()
        self.suffixes: set[str] = set()
        self.keywords: set[str] = set()
        self.cidrs4: list[ipaddress.IPv4Network] = []
        self.cidrs6: list[ipaddress.IPv6Network] = []
        self.asns: set[int] = set()

    def add_entry(self, rule_type: str, value: str) -> None:
        """Add a normalized rule entry if its type is part of the 6 cross-client primitives."""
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
        """Parse Surge/Loon `.list` lines, ignoring comments and unsupported primitives."""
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
            if rtype not in VALID_TYPES or len(parts) < 2:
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

    def remove_domains_covered_by(self, other: RuleSet) -> None:
        """Remove exact/suffix entries in `self` that are already covered by `other`."""
        self.domains = {d for d in self.domains if not other.matches_domain(d)}
        self.suffixes = {s for s in self.suffixes if not other.matches_domain(s)}

    def remove_cidrs_covered_by(self, other: RuleSet) -> None:
        """Remove IPv4/IPv6 networks in `self` that are subnets of any network in `other`."""
        self.cidrs4 = [n for n in self.cidrs4 if not any(n.subnet_of(o) for o in other.cidrs4)]
        self.cidrs6 = [n for n in self.cidrs6 if not any(n.subnet_of(o) for o in other.cidrs6)]

    def normalize(self) -> None:
        """Deduplicate subdomains covered by parent suffixes and collapse CIDR ranges."""
        # Keep only minimal DOMAIN-SUFFIX entries (drop child suffixes covered by a parent suffix).
        ordered_suffixes = sorted(self.suffixes, key=lambda s: (s.count("."), s))
        kept_suffixes: set[str] = set()
        for s in ordered_suffixes:
            labels = s.split(".")
            if any(".".join(labels[i:]) in kept_suffixes for i in range(1, len(labels))):
                continue
            kept_suffixes.add(s)
        self.suffixes = kept_suffixes

        # Drop DOMAIN entries already covered by any DOMAIN-SUFFIX in the same set.
        kept_domains: set[str] = set()
        for d in self.domains:
            labels = d.split(".")
            if any(".".join(labels[i:]) in self.suffixes for i in range(len(labels))):
                continue
            kept_domains.add(d)
        self.domains = kept_domains

        # Collapse overlapping/adjacent IPv4 and IPv6 networks.
        self.cidrs4 = list(ipaddress.collapse_addresses(self.cidrs4))
        self.cidrs6 = list(ipaddress.collapse_addresses(self.cidrs6))

    def matches_domain(self, domain: str) -> bool:
        """Evaluate whether a hostname matches this ruleset's domain/suffix/keyword rules."""
        d = domain.lower().strip(".")
        if d in self.domains:
            return True
        labels = d.split(".")
        for i in range(len(labels)):
            if ".".join(labels[i:]) in self.suffixes:
                return True
        for kw in self.keywords:
            if kw in d:
                return True
        return False

    def matches_ip(self, ip_str: str) -> bool:
        """Evaluate whether an IP address matches this ruleset's CIDR rules."""
        addr = ipaddress.ip_address(ip_str)
        if isinstance(addr, ipaddress.IPv4Address):
            return any(addr in net for net in self.cidrs4)
        return any(addr in net for net in self.cidrs6)

    def render_entries(self) -> list[str]:
        """Return deterministically sorted rule strings."""
        out: list[str] = []
        for d in sorted(self.domains):
            out.append(f"DOMAIN,{d}")
        for s in sorted(self.suffixes):
            out.append(f"DOMAIN-SUFFIX,{s}")
        for k in sorted(self.keywords):
            out.append(f"DOMAIN-KEYWORD,{k}")
        for n4 in sorted(self.cidrs4, key=lambda n: (int(n.network_address), n.prefixlen)):
            out.append(f"IP-CIDR,{n4},no-resolve")
        for n6 in sorted(self.cidrs6, key=lambda n: (int(n.network_address), n.prefixlen)):
            out.append(f"IP-CIDR6,{n6},no-resolve")
        for asn in sorted(self.asns):
            out.append(f"IP-ASN,{asn},no-resolve")
        return out

    def render_file(self) -> str:
        """Render complete `.list` file content with standardized header metadata."""
        self.normalize()
        entries = self.render_entries()
        desc = DESCRIPTIONS.get(self.name, self.name)
        header = [
            f"# NAME: {self.name}",
            f"# DESC: {desc}",
            f"# UPDATED: {date.today().isoformat()}",
            "# FORMAT: Universal Classical Rule-Set (Surge / Loon / Mihomo)",
            f"# DOMAIN: {len(self.domains)}",
            f"# DOMAIN-SUFFIX: {len(self.suffixes)}",
            f"# DOMAIN-KEYWORD: {len(self.keywords)}",
            f"# IP-CIDR: {len(self.cidrs4)}",
            f"# IP-CIDR6: {len(self.cidrs6)}",
            f"# IP-ASN: {len(self.asns)}",
            f"# TOTAL: {len(entries)}",
            "",
        ]
        return "\n".join(header + entries) + "\n"


def build_all_rulesets(fetcher: SourceFetcher) -> dict[str, RuleSet]:
    """Construct and curate all 25 active rulesets."""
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

    # 6. Speedtest (drop 3394 stale FQDN server entries, .cn, and Apple mensura)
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
    # Also incorporate clean non-.cn entries from MetaCubeX speedtest lists
    for raw in fetcher.mcx("speedtest"):
        line = raw.strip().lower()
        if not line or line.startswith("#") or ".cn" in line or "mensura.cdn-apple.com" in line:
            continue
        if line.startswith("+."):
            speedtest.add_entry("DOMAIN-SUFFIX", line[2:])
        elif "." in line:
            speedtest.add_entry("DOMAIN", line)
    sets["Speedtest"] = speedtest

    # 7. EHGallery
    eh = RuleSet("EHGallery")
    eh.ingest_surge_lines(fetcher.yfamilys("EHGallery"))
    sets["EHGallery"] = eh

    # 8. Apple (curated SukkaW + genuine Apple domains from yfamilys/MCX, removing 2013 typo spam)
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

    # Pull clean country TLDs & Akamai/Edgekey Apple subdomains + IPv4/IPv6 from yfamilys/MCX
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
    sets["Apple"] = apple

    # 9. YouTube (exclude shared gvt1.com & gvt2.com so Google.list catches them)
    yt = RuleSet("YouTube")
    yt_ex_suffixes = {"gvt1.com", "gvt2.com"}
    yt.ingest_mcx_lines(fetcher.mcx("youtube"), exclude_suffixes=yt_ex_suffixes)
    yt.ingest_surge_lines(fetcher.yfamilys("YouTube"), exclude_suffixes=yt_ex_suffixes)
    sets["YouTube"] = yt

    # 10. Google (exclude exact duplicates already in Gemini or YouTube, while keeping parent suffixes)
    google = RuleSet("Google")
    google.ingest_mcx_lines(fetcher.mcx("google"))
    google.ingest_surge_lines(fetcher.yfamilys("Google"))
    # Remove exact items already explicitly listed in Gemini or YouTube (keep broad suffixes like googleapis.com)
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

    # 15. Telegram
    tg = RuleSet("Telegram")
    tg.ingest_surge_lines(fetcher.sukka("non_ip/telegram.conf"))
    tg.ingest_surge_lines(fetcher.sukka("ip/telegram_asn.conf"))
    tg.ingest_surge_lines(fetcher.yfamilys("Telegram"))
    sets["Telegram"] = tg

    # 16. Epic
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
    sets["ProxyMedia"] = pmedia

    # 25. ProxyLite (clean CDN/CA/AWS/CN-IP/overlaps, add verified FINAL overseas domains)
    plite = RuleSet("ProxyLite")
    plite_ex_domains = {
        "akamai.net", "akamaihd.net", "edgekey.net", "fastly.net",
        "amazonaws.com", "comodoca.com", "globalsign.com", "godaddy.com",
        "ap-sin-00001.s3.dualstack.ap-southeast-1.amazonaws.com",
    }
    plite_ex_suffixes = set(plite_ex_domains)
    plite_ex_keywords = {"porn", "abema", "spotify", "telegram", "ttvnw", "uk-live", "1e100"}
    plite_ex_cidrs = {
        # CN IPs wrongly listed in upstream ProxyLite
        "120.232.181.162/32", "120.241.147.226/32", "120.253.253.226/32",
        "120.253.255.34/32", "120.253.255.98/32", "120.253.255.162/32",
        "180.163.150.34/32", "180.163.150.162/32", "180.163.151.34/32",
        "180.163.151.162/32", "220.181.174.34/32", "220.181.174.162/32",
        "220.181.174.226/32", "203.208.39.0/24", "203.208.40.0/23",
        "203.208.43.0/24", "203.208.50.0/24",
        # Broad shared AWS / CloudFront / IBM SoftLayer cloud ranges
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

    # Add DLsite ecosystem from MetaCubeX + verified overseas FINAL domains from Surge & fnOS
    plite.ingest_mcx_lines(fetcher.mcx("dlsite"))
    for s in [
        "dlsite.com", "dlsite.jp", "dlsite.org", "ci-en.jp", "chobit.cc", "vivion-bcs.com",
        "iwara.tv", "gamebanana.com", "openrouter.ai", "nousresearch.com",
        "greasyfork.org", "sleazyfork.org", "tampermonkey.net",
        "brew.sh", "pypi.org", "pythonhosted.org", "huggingface.co", "hf.co",
        "docker.com", "docker.io", "linear.app", "stripe.com", "stripecdn.com",
        "stripe.network", "hcaptcha.com", "sentry.io", "intercom.io", "intercomcdn.com",
        "auth0.com", "algolia.net", "bonjourr.fr", "setapp.com", "itch.io",
        "mathworks.com", "ccswitch.io", "mtool.app", "opencode.ai", "models.dev",
        "grok.com", "x.ai", "yfamilys.com", "ddgksf2013.top", "exteragram.app",
        "nsloon.com", "immersivetranslate.com", "ghostty.org", "vndb.org",
    ]:
        plite.add_entry("DOMAIN-SUFFIX", s)

    # Deduplicate against all earlier rulesets so ProxyLite stays strictly lean and conflict-free
    for name, _ in EVAL_CHAIN[:-1]:
        plite.remove_domains_covered_by(sets[name])
        plite.remove_cidrs_covered_by(sets[name])

    # Explicitly keep stripe.com / sentry.io / auth0.com / algolia.net / intercom.io / intercomcdn.com
    # in ProxyLite (they were excluded from ChatGPT/Claude/ProxyMedia so they fall back to Proxies)
    for s in ["stripe.com", "sentry.io", "auth0.com", "algolia.net", "intercom.io", "intercomcdn.com"]:
        plite.add_entry("DOMAIN-SUFFIX", s)

    sets["ProxyLite"] = plite
    return sets


def evaluate_domain(domain: str, sets: dict[str, RuleSet]) -> tuple[str, str]:
    """Simulate Surge/Mihomo top-down domain rule evaluation."""
    for name, policy in EVAL_CHAIN:
        if sets[name].matches_domain(domain):
            return name, policy
    return "FINAL", "Proxies"


def evaluate_ip(ip_str: str, sets: dict[str, RuleSet]) -> tuple[str, str]:
    """Simulate Surge/Mihomo top-down IP rule evaluation (with no-resolve semantics)."""
    for name, policy in EVAL_CHAIN:
        if sets[name].matches_ip(ip_str):
            return name, policy
    return "FINAL", "Proxies"


def verify_syntax_and_format(written_files: list[Path]) -> None:
    """Assertion A: Ensure 100% cross-client syntax purity across all 25 `.list` files."""
    line_re = re.compile(r"^(DOMAIN|DOMAIN-SUFFIX|DOMAIN-KEYWORD|IP-CIDR|IP-CIDR6|IP-ASN),([^,\s]+)(?:,(no-resolve))?$")
    assert len(written_files) == 25, f"Expected 25 files, got {len(written_files)}"
    for path in written_files:
        raw_bytes = path.read_bytes()
        assert not raw_bytes.startswith(b"\xef\xbb\xbf"), f"BOM found in {path}"
        text = raw_bytes.decode("utf-8")
        assert "\r\n" not in text, f"CRLF found in {path}"
        rule_count = 0
        for lineno, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            if line.startswith("#"):
                continue
            assert not line.startswith((";", "//")), f"Non-# comment in {path}:{lineno}: {line}"
            m = line_re.match(line)
            assert m, f"Invalid or non-portable rule in {path}:{lineno}: {line}"
            rtype, val, opt = m.groups()
            if rtype in ("IP-CIDR", "IP-CIDR6", "IP-ASN"):
                assert opt == "no-resolve", f"Missing no-resolve in {path}:{lineno}: {line}"
                if rtype in ("IP-CIDR", "IP-CIDR6"):
                    ipaddress.ip_network(val, strict=False)
                else:
                    assert val.isdigit(), f"Invalid ASN in {path}:{lineno}: {line}"
            else:
                assert opt is None, f"Unexpected option in {path}:{lineno}: {line}"
            rule_count += 1
        assert rule_count > 0, f"Empty ruleset: {path}"
    print(f"[PASS] Assertion A: All {len(written_files)} `.list` files pass cross-client syntax & no-resolve purity checks.")


def verify_regression_matrix(sets: dict[str, RuleSet]) -> None:
    """Assertion B: Verify 65+ critical routing & anti-hijack cases."""
    domain_cases = [
        # LAN
        ("nas.local", "Lan", "DIRECT"),
        ("kwrt.lan", "Lan", "DIRECT"),
        ("router.asus.com", "Lan", "DIRECT"),
        # AI: ChatGPT / Gemini / Antigravity / Muse / Claude
        ("chatgpt.com", "ChatGPT", "AI"),
        ("api.openai.com", "ChatGPT", "AI"),
        ("sora.com", "ChatGPT", "AI"),
        ("openai.auth0.com", "ChatGPT", "AI"),
        ("o33249.ingest.sentry.io", "ChatGPT", "AI"),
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
        # AI anti-hijack exclusions (critical fixes!)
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
        # Telegram, Epic, PlayStation, SteamCN, Steam, Nintendo
        ("t.me", "Telegram", "Telegram"),
        ("epicgames.com", "Epic", "Proxies"),
        ("store.playstation.com", "PlayStation", "Proxies"),
        ("store.steamchina.com", "SteamCN", "DIRECT"),
        ("alibaba.cdn.steampipe.steamcontent.com", "SteamCN", "DIRECT"),
        ("client-update.queniuqe.com", "SteamCN", "DIRECT"),
        ("store.steampowered.com", "Steam", "Steam"),
        ("eshop.nintendo.net", "Nintendo", "Proxies"),
        ("nintendoswitch.com.cn", "FINAL", "Proxies"),
        # BiliBili vs international + DouYin vs TikTok
        ("bilibili.com", "BiliBili", "DIRECT"),
        ("hdslb.com", "BiliBili", "DIRECT"),
        ("biliintl.com", "FINAL", "Proxies"),
        ("douyin.com", "DouYin", "DIRECT"),
        ("toutiaoapi.com", "DouYin", "DIRECT"),
        ("www.tiktok.com", "ProxyMedia", "Proxies"),
        # ProxyLite curated overseas additions (no longer falling through to FINAL)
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
        # Telegram & Apple & Steam IPs
        ("149.154.167.50", "Telegram", "Telegram"),
        ("17.253.144.10", "Apple", "Apple"),
        ("155.133.248.1", "Steam", "Steam"),
    ]

    failures: list[str] = []
    for host, exp_set, exp_pol in domain_cases:
        got_set, got_pol = evaluate_domain(host, sets)
        if (got_set, got_pol) != (exp_set, exp_pol):
            failures.append(f"DOMAIN {host}: expected ({exp_set}, {exp_pol}), got ({got_set}, {got_pol})")
    for ip_str, exp_set, exp_pol in ip_cases:
        got_set, got_pol = evaluate_ip(ip_str, sets)
        if (got_set, got_pol) != (exp_set, exp_pol):
            failures.append(f"IP {ip_str}: expected ({exp_set}, {exp_pol}), got ({got_set}, {got_pol})")

    assert not failures, "Regression failures:\n  " + "\n  ".join(failures)
    print(f"[PASS] Assertion B: All {len(domain_cases) + len(ip_cases)} regression test cases passed (0 failures).")


def verify_surge_cli_check() -> None:
    """Assertion C: Run `surge-cli --check` on a temporary profile referencing all 25 local rulesets."""
    assert SURGE_CLI.is_file(), f"surge-cli not found at {SURGE_CLI}"
    assert SURGE_PROFILE.is_file(), f"Surge profile not found at {SURGE_PROFILE}"

    profile_text = SURGE_PROFILE.read_text(encoding="utf-8")
    replaced = profile_text.replace(
        "RULE-SET,LAN,DIRECT,no-resolve",
        f"RULE-SET,{RULE_DIR / 'Lan.list'},DIRECT,no-resolve",
    )
    for name, _ in EVAL_CHAIN[1:]:
        old_url = f"https://yfamilys.com/rule/{name}.list"
        assert old_url in replaced, f"Expected {old_url} in MegumiKato.conf"
        replaced = replaced.replace(old_url, str(RULE_DIR / f"{name}.list"))

    with tempfile.TemporaryDirectory(prefix="surge-rule-check-") as tmpdir:
        os.chmod(tmpdir, 0o700)
        cand = Path(tmpdir) / "MegumiKato-local-rules.conf"
        cand.write_text(replaced, encoding="utf-8")
        os.chmod(cand, 0o600)
        proc = subprocess.run([str(SURGE_CLI), "--check", str(cand)], capture_output=True, text=True, check=False)
        output = (proc.stdout + proc.stderr).strip()
        assert proc.returncode == 0, f"surge-cli --check failed ({proc.returncode}):\n{output}"
        for line in output.splitlines():
            low = line.lower()
            if "error" in low or "invalid" in low or "warning" in low:
                # Print any warnings/errors clearly and fail on rule errors
                if "rule" in low or "ruleset" in low or "error" in low:
                    raise AssertionError(f"surge-cli --check reported rule warning/error: {line}")
        print(f"[PASS] Assertion C: `surge-cli --check` exited 0 with 0 rule warnings across all 25 local rulesets.")


def verify_live_traffic_replay(sets: dict[str, RuleSet]) -> None:
    """Assertion D: Replay this month's Surge traffic domains comparing old live matches vs new rulesets."""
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
    for host, old_mr, _ in old_results:
        # Normalize old label
        if old_mr.startswith("RULE-SET,https://yfamilys.com/rule/"):
            old_set = old_mr.split("/rule/")[1].split(".list")[0]
        elif old_mr.startswith("RULE-SET,LAN"):
            old_set = "Lan"
        elif old_mr.startswith("GEOIP,CN"):
            old_set = "GEOIP,CN"
        elif old_mr.startswith("FINAL"):
            old_set = "FINAL"
        else:
            old_set = old_mr

        new_set, new_pol = evaluate_domain(host, sets)
        # Note: in offline replay without DNS lookup, GEOIP,CN hosts not covered by domain rules map to FINAL;
        # we track domains that hit a ruleset in either old or new.
        if new_set == "FINAL" and old_set == "FINAL":
            still_final.append((host, domain_reqs[host]))
        elif old_set != new_set:
            # Skip expected GEOIP,CN -> FINAL difference because offline domain evaluator doesn't invoke GeoIP
            if old_set == "GEOIP,CN" and new_set == "FINAL":
                continue
            changed.append((host, domain_reqs[host], old_set, new_set, new_pol))

    print(f"[PASS] Assertion D: Replayed {len(hosts_sorted)} live domains from this-month Surge stats.")
    print(f"  Routing changes ({len(changed)} hosts):")
    for host, reqs, old_s, new_s, new_p in changed:
        print(f"    - {host:40s} ({reqs:4d} reqs): {old_s:12s} -> {new_s} ({new_p})")
    print(f"  Remaining FINAL domains (not in domain rulesets): {len(still_final)} hosts "
          f"(top 10: {[h for h, _ in still_final[:10]]})")


def main() -> None:
    fetcher = SourceFetcher(use_cache=True)
    sets = build_all_rulesets(fetcher)

    RULE_DIR.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, _ in EVAL_CHAIN:
        out_path = RULE_DIR / f"{name}.list"
        out_path.write_text(sets[name].render_file(), encoding="utf-8")
        written.append(out_path)

    print(f"Generated {len(written)} rulesets in {RULE_DIR}:")
    for name, pol in EVAL_CHAIN:
        rs = sets[name]
        total = len(rs.render_entries())
        print(
            f"  {name:12s} -> {pol:10s} | total={total:4d} "
            f"(D={len(rs.domains)}, DS={len(rs.suffixes)}, DK={len(rs.keywords)}, "
            f"IP4={len(rs.cidrs4)}, IP6={len(rs.cidrs6)}, ASN={len(rs.asns)})"
        )

    verify_syntax_and_format(written)
    verify_regression_matrix(sets)
    verify_surge_cli_check()
    verify_live_traffic_replay(sets)


if __name__ == "__main__":
    main()
