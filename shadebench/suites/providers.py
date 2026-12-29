"""Suite 5: providers. Exit IP classes, direct vs tunneled speed, stability, and site access.

Imports a fleet pane snapshot (`pane.json`) and writes a public, strictly whitelisted
and anonymized snapshot using private non-reversible labels.

Hard confidentiality and methodology invariants:
- ZERO hardcoded vendor brand names in source code. Dynamic leak-audit tokens are
  derived solely from the input snapshot and optional caller-supplied private token lists.
- Private non-reversible labels: supports a persistent private label map (stored outside
  the public run directory with 0600 permissions) and/or a private HMAC salt (via
  `--label-salt-file` or `SHADEBENCH_LABEL_SALT`). Newly seen providers without a salt
  are shuffled with `secrets.SystemRandom()`, never sorted by unsalted SHA-256 of IDs.
- Whitelist-only public exports: when `anonymize=True`, free-text operational prose
  (`our_status`, arbitrary `basis`/`method` notes, raw ISP/ASN names, exact cities,
  URLs, aliases, hostnames, IPs) is excluded or mapped strictly through canonical enums.
  Timestamps (`generated_at`, `observed_at`) are parsed strictly as ISO-8601 and
  re-emitted in canonical UTC (`YYYY-MM-DDTHH:MM:SSZ`) or dropped to `None`.
  Site keys are restricted to the explicit `ALLOWED_SITE_KEYS` allowlist; unknown keys
  are dropped and counted. List prices are coarsened into price bands.
  A post-serialization leak audit asserts zero matches before returning or writing.
- Measurement bases (`direct_proxy`, `shadenet_tunnel`, `exit_watch`, `browser_direct_proxy`,
  `browser_shadenet`) are kept strictly separate and never merged or overwritten on collision.
- Failure categories separate anti-bot responses (`captcha`, `block`, `challenge`,
  `rate_limited`) from transport/runtime failures (`timeout`, `error`, `other`) in
  site-access results, and separate categorized vs uncategorized failures in reliability.
- Exit IP stability requires >= 2 checks to classify a node as `stable`; single-check
  nodes and boolean claims without a check count are classified as `insufficient_checks`,
  never `stable`, `check_match_rate` uses only `checks_with_known_matches`, and
  `multi_check_nodes` counts all nodes with >= 2 checks regardless of rotation.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import os
import pathlib
import re
import secrets
import stat
from collections import Counter, defaultdict
from statistics import median
from typing import Any, Dict, List, Optional, Pattern, Sequence, Set, Tuple
from urllib.parse import urlsplit

from ..core import RunWriter, utc_now_iso
from ..provenance import strip_local_paths

CONFOUNDED_SITE_KEYS = frozenset({"reddit_deep_link", "google_repeated_query"})

# Explicit allowlist of public benchmark site keys permitted in anonymized exports.
# Any unknown or internal site key (e.g. `client-acme.internal`) is dropped when
# `anonymize=True` and counted in `dropped_unknown_site_keys`.
ALLOWED_SITE_KEYS = frozenset(
    {
        "google",
        "cloudflare",
        "wikipedia",
        "amazon",
        "reddit",
        "youtube",
        "github",
        "nytimes",
        "craigslist",
        "zillow",
        "ticketmaster",
        "x",
        "twitter",
        "instagram",
        "linkedin",
        "reddit_deep_link",
        "google_repeated_query",
        "httpbin",
        "example",
        "example_search",
        "duckduckgo",
        "bing",
        "bbc",
        "reuters",
        "hackernews",
        "stackoverflow",
        "ebay",
        "walmart",
        "target",
        "bestbuy",
        "airbnb",
        "booking",
        "indeed",
        "glassdoor",
        "yelp",
        "imdb",
        "twitch",
        "spotify",
        "hulu",
        "netflix",
        "discord",
        "openai",
        "chatgpt",
        "anthropic",
        "claude",
        "archive",
        "iana",
        "mozilla",
    }
)

ALLOWED_PRICE_BANDS = frozenset({"<$2", "$2-$5", "$5-$10", "$10-$25", "$25+", "unknown"})

# Generic terms excluded from auto-extracted word-level leak tokens so normal
# technical labels (e.g. "residential", "proxy", "provider") never false-positive.
_GENERIC_STOPWORDS = frozenset(
    {
        "proxy",
        "proxies",
        "provider",
        "providers",
        "vendor",
        "vendors",
        "network",
        "networks",
        "internet",
        "service",
        "services",
        "residential",
        "datacenter",
        "mobile",
        "static",
        "rotating",
        "cloud",
        "hosting",
        "telecom",
        "direct",
        "tunnel",
        "shadenet",
        "exit",
        "node",
        "nodes",
        "watch",
        "check",
        "checks",
        "test",
        "tests",
        "tier",
        "tiers",
        "unknown",
        "other",
        "stable",
        "rotated",
        "untested",
        "insufficient",
        "business",
        "corporate",
        "education",
        "browser",
        "median",
        "method",
        "basis",
        "label",
        "cable",
        "fiber",
        "timeout",
        "error",
        "captcha",
        "block",
        "challenge",
        "limited",
        "strict",
        "whitelist",
        "private",
        "sequential",
        "salted",
        "hmac",
        "random",
        "ephemeral",
        "band",
        "dropped",
    }
)

_IP_CLASS_MAP = {
    "residential": "residential",
    "res": "residential",
    "home": "residential",
    "isp": "isp",
    "isp_proxy": "isp",
    "static_residential": "isp",
    "static_isp": "isp",
    "mobile": "mobile",
    "cellular": "mobile",
    "4g": "mobile",
    "5g": "mobile",
    "datacenter": "datacenter",
    "dc": "datacenter",
    "data_center": "datacenter",
    "hosting": "hosting",
    "vps": "hosting",
    "business": "business",
    "commercial": "business",
    "corporate": "corporate",
    "education": "education",
    "edu": "education",
}

# Whole-word region matching rules. US state names and cities appear before
# country/continent keywords so e.g. "Indiana" always maps to US, never APAC via "india".
_REGION_KEYWORDS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    (
        "US",
        (
            "united states",
            "usa",
            "u.s.",
            "u.s.a.",
            "us",
            # All 50 US states + DC
            "alabama",
            "alaska",
            "arizona",
            "arkansas",
            "california",
            "colorado",
            "connecticut",
            "delaware",
            "district of columbia",
            "florida",
            "georgia",
            "hawaii",
            "idaho",
            "illinois",
            "indiana",
            "iowa",
            "kansas",
            "kentucky",
            "louisiana",
            "maine",
            "maryland",
            "massachusetts",
            "michigan",
            "minnesota",
            "mississippi",
            "missouri",
            "montana",
            "nebraska",
            "nevada",
            "new hampshire",
            "new jersey",
            "new mexico",
            "new york",
            "north carolina",
            "north dakota",
            "ohio",
            "oklahoma",
            "oregon",
            "pennsylvania",
            "rhode island",
            "south carolina",
            "south dakota",
            "tennessee",
            "texas",
            "utah",
            "vermont",
            "virginia",
            "washington",
            "west virginia",
            "wisconsin",
            "wyoming",
            # Major US cities / data-center metros
            "ashburn",
            "dallas",
            "chicago",
            "miami",
            "seattle",
            "los angeles",
            "san jose",
            "san francisco",
            "san diego",
            "atlanta",
            "denver",
            "boston",
            "nyc",
            "phoenix",
            "houston",
            "austin",
            "charlotte",
            "detroit",
            "minneapolis",
            "philadelphia",
            "newark",
            "secaucus",
            "buffalo",
            "salt lake city",
            "las vegas",
            "indianapolis",
            "columbus",
            "piscataway",
            "manassas",
            "reston",
            "fremont",
            "santa clara",
            "portland",
            "tampa",
            "orlando",
            "sacramento",
            "oakland",
            "pittsburgh",
            "cleveland",
            "cincinnati",
            "raleigh",
            "nashville",
            "kansas city",
            "st louis",
            "san antonio",
            "new orleans",
        ),
    ),
    ("CA", ("canada", "toronto", "montreal", "vancouver", "calgary", "ottawa")),
    ("UK", ("united kingdom", "great britain", "england", "scotland", "wales", "london", "manchester", "uk", "gb")),
    (
        "EU",
        (
            "europe",
            "eu",
            "germany",
            "frankfurt",
            "munich",
            "berlin",
            "netherlands",
            "amsterdam",
            "france",
            "paris",
            "marseille",
            "spain",
            "madrid",
            "barcelona",
            "italy",
            "milan",
            "rome",
            "poland",
            "warsaw",
            "sweden",
            "stockholm",
            "finland",
            "helsinki",
            "ireland",
            "dublin",
            "austria",
            "vienna",
            "switzerland",
            "zurich",
            "belgium",
            "brussels",
            "czech",
            "czechia",
            "prague",
            "romania",
            "bucharest",
            "norway",
            "oslo",
            "denmark",
            "copenhagen",
            "portugal",
            "lisbon",
            "hungary",
            "budapest",
            "greece",
            "athens",
            "bulgaria",
            "sofia",
        ),
    ),
    (
        "APAC",
        (
            "japan",
            "tokyo",
            "osaka",
            "singapore",
            "australia",
            "sydney",
            "melbourne",
            "india",
            "mumbai",
            "bangalore",
            "bengaluru",
            "delhi",
            "chennai",
            "hyderabad",
            "korea",
            "seoul",
            "hong kong",
            "taiwan",
            "taipei",
            "new zealand",
            "auckland",
            "vietnam",
            "thailand",
            "bangkok",
            "malaysia",
            "indonesia",
            "jakarta",
            "philippines",
            "manila",
            "apac",
        ),
    ),
    ("LATAM", ("brazil", "sao paulo", "rio de janeiro", "mexico", "argentina", "buenos aires", "chile", "santiago", "colombia", "bogota", "peru", "latam")),
    ("MEA", ("israel", "tel aviv", "uae", "dubai", "abu dhabi", "south africa", "johannesburg", "turkey", "istanbul", "egypt", "cairo", "saudi arabia", "mea")),
)

# Leading two-letter ISO region prefixes (e.g. "us-east-1", "ca_tor", "de-fra").
# Matched only at string start so "Rio de Janeiro" or "San Diego, CA" never misclassify.
_REGION_PREFIX_RULES: Tuple[Tuple[str, Pattern[str]], ...] = (
    ("US", re.compile(r"^us[-_]")),
    ("CA", re.compile(r"^ca[-_]")),
    ("UK", re.compile(r"^(?:uk|gb)[-_]")),
    ("EU", re.compile(r"^(?:eu|de|nl|fr|es|it|pl|se|fi|ie|at|ch|be|cz|ro)[-_]")),
    ("APAC", re.compile(r"^(?:ap|jp|sg|au|in|kr|hk|tw)[-_]")),
    ("LATAM", re.compile(r"^(?:br|mx|ar|cl|co|sa-east)[-_]")),
    ("MEA", re.compile(r"^(?:me|il|ae|za|tr|eg)[-_]")),
)


def _compile_word_patterns(
    groups: Tuple[Tuple[str, Tuple[str, ...]], ...],
) -> Tuple[Tuple[str, Pattern[str]], ...]:
    compiled: List[Tuple[str, Pattern[str]]] = []
    for bucket, keywords in groups:
        # Sort longest first so multi-word names match cleanly; enforce non-alphanumeric boundaries.
        alts = "|".join(re.escape(k) for k in sorted(keywords, key=len, reverse=True))
        pat = re.compile(rf"(?<![a-z0-9])(?:{alts})(?![a-z0-9])")
        compiled.append((bucket, pat))
    return tuple(compiled)


_REGION_PATTERNS: Tuple[Tuple[str, Pattern[str]], ...] = _compile_word_patterns(_REGION_KEYWORDS)

_CARRIER_KEYWORDS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("mobile_carrier", ("mobile", "wireless", "cellular", "t-mobile", "verizon wireless", "vodafone", "o2", "orange mobile")),
    ("cable_isp", ("comcast", "xfinity", "charter", "spectrum", "cox", "optimum", "altice", "mediacom", "rogers", "virgin media")),
    ("fiber_isp", ("fiber", "fios", "sonic", "google fiber", "hyperoptic", "swisscom")),
    ("telecom_isp", ("at&t", "att", "verizon", "centurylink", "lumen", "frontier", "windstream", "bell", "telus", "bt", "deutsche telekom", "orange", "telefonica", "ntt", "kddi", "telecom")),
    ("hosting_datacenter", ("cloud", "hosting", "datacenter", "data center", "server", "vps", "colocation", "colo", "amazon", "aws", "digitalocean", "hetzner", "ovh", "linode", "vultr", "choopa", "m247", "cogent", "leaseweb")),
)

_CARRIER_PATTERNS: Tuple[Tuple[str, Pattern[str]], ...] = _compile_word_patterns(_CARRIER_KEYWORDS)

ALLOWED_MEASUREMENT_BASES = frozenset(
    {
        "direct_proxy",
        "shadenet_tunnel",
        "exit_watch",
        "setup_exit_check",
        "browser_direct_proxy",
        "browser_shadenet",
        "other",
        "unknown",
    }
)

ALLOWED_COST_BASES = frozenset({"held_nodes", "list_30d_tiers", "unknown"})

_DIRECT_SPEED_KEYS = ("small_fetch_s", "download_mbit", "upload_mbit")
_SHADENET_SPEED_KEYS = (
    "tunnel_first_s",
    "tunnel_warm_s",
    "tunnel_download_mbit",
    "tunnel_upload_mbit",
)

_FAILURE_CATEGORY_KEYS = (
    "timeout",
    "transport_err",
    "node_refused",
    "http_block",
    "auth_err",
    "other",
)


def _label_for_index(idx: int) -> str:
    """0 -> 'Provider A', 25 -> 'Provider Z', 26 -> 'Provider AA'."""
    chars = []
    n = idx
    while True:
        chars.append(chr(ord("A") + (n % 26)))
        n = n // 26 - 1
        if n < 0:
            break
    return "Provider " + "".join(reversed(chars))


def _fact_val(obj: Any) -> Any:
    if isinstance(obj, dict) and "value" in obj:
        return obj["value"]
    return obj


def _normalize_ip_class(raw: Any) -> str:
    if raw is None:
        return "unknown"
    s = re.sub(r"[\s\-]+", "_", str(raw).strip().lower())
    if not s:
        return "unknown"
    if s in _IP_CLASS_MAP:
        return _IP_CLASS_MAP[s]
    if re.search(r"(?<![a-z0-9])non_residential(?![a-z0-9])", s):
        return "other"
    for token, canonical in _IP_CLASS_MAP.items():
        if re.search(r"(?<![a-z0-9])" + re.escape(token) + r"(?![a-z0-9])", s):
            return canonical
    return "other"


_ISO_DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_ISO_DATETIME_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$"
)


def _normalize_iso_timestamp(raw: Any) -> Optional[str]:
    """Strictly parse ISO-8601 date/datetime and re-emit canonical UTC `YYYY-MM-DDTHH:MM:SSZ`.

    Returns `None` for any unparseable or free-text string so operational metadata
    (IPs, hostnames, operator notes) can never leak through timestamp fields.
    """
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    m_date = _ISO_DATE_RE.match(s)
    if m_date:
        try:
            dt = datetime(
                int(m_date.group(1)),
                int(m_date.group(2)),
                int(m_date.group(3)),
                tzinfo=timezone.utc,
            )
        except ValueError:
            return None
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    m_dt = _ISO_DATETIME_RE.match(s)
    if not m_dt:
        return None
    date_part, time_part, frac_part, tz_part = m_dt.groups()
    tz_norm = "+00:00" if tz_part == "Z" else tz_part
    if frac_part:
        # Python 3.9 fromisoformat supports up to 6 fractional digits (microseconds)
        frac_norm = "." + frac_part[:6].ljust(6, "0")
    else:
        frac_norm = ""
    try:
        dt = datetime.fromisoformat(f"{date_part}T{time_part}{frac_norm}{tz_norm}")
        if dt.tzinfo is None:
            return None
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError):
        return None


def _normalize_region_bucket(raw: Any) -> str:
    if raw is None:
        return "unknown"
    s = str(raw).strip().lower()
    if not s:
        return "unknown"
    if s in ("us", "usa"):
        return "US"
    if s in ("ca", "can"):
        return "CA"
    if s in ("uk", "gb"):
        return "UK"
    if s == "eu":
        return "EU"
    for bucket, word_pat in _REGION_PATTERNS:
        if word_pat.search(s):
            return bucket
    for bucket, pref_pat in _REGION_PREFIX_RULES:
        if pref_pat.search(s):
            return bucket
    return "other"


def _normalize_carrier_tier(raw: Any) -> str:
    if raw is None:
        return "unknown"
    s = str(raw).strip().lower()
    if not s:
        return "unknown"
    for tier, word_pat in _CARRIER_PATTERNS:
        if word_pat.search(s):
            return tier
    return "other"


def _normalize_measurement_basis(raw: Any, default: str = "unknown") -> str:
    if raw is None:
        return default
    s = str(raw).strip().lower()
    if not s:
        return default
    if s in ALLOWED_MEASUREMENT_BASES:
        return s
    if "browser" in s and "shadenet" in s:
        return "browser_shadenet"
    if "browser" in s or "chromium" in s or "playwright" in s:
        return "browser_direct_proxy"
    if "shadenet" in s or "tunnel" in s or "onion" in s:
        return "shadenet_tunnel"
    if "exit" in s and ("watch" in s or "readings" in s):
        return "exit_watch"
    if "exit" in s and ("set up" in s or "setup" in s or "check" in s):
        return "setup_exit_check"
    if "direct" in s or "proxy" in s:
        return "direct_proxy"
    return "other"


def _normalize_site_key(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_.\-]", "", str(raw).strip().lower())
    return cleaned or "unknown_site"


def _extract_speed_metric(speed_dict: Dict[str, Any], key: str) -> Optional[Dict[str, Any]]:
    f = (speed_dict or {}).get(key)
    if not isinstance(f, dict) or f.get("value") is None:
        return None
    val = f.get("value")
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    unit = f.get("unit")
    unit_clean = str(unit) if unit in ("s", "ms", "Mbit/s", "Mbps", "KB/s") else None
    obs = _normalize_iso_timestamp(f.get("observed_at"))
    return {
        "median": round(float(val), 4),
        "min": round(float(f["min"]), 4) if isinstance(f.get("min"), (int, float)) and not isinstance(f.get("min"), bool) else None,
        "max": round(float(f["max"]), 4) if isinstance(f.get("max"), (int, float)) and not isinstance(f.get("max"), bool) else None,
        "n_nodes": int(f["n"]) if isinstance(f.get("n"), int) and not isinstance(f.get("n"), bool) else None,
        "unit": unit_clean,
        "observed_at": obs,
    }


def _collect_forbidden_tokens(
    pane: Dict[str, Any],
    extra_redact_tokens: Optional[Sequence[str]] = None,
) -> List[str]:
    """Dynamically extract provider/vendor identifiers from the input snapshot and caller tokens.

    No vendor brand names are hardcoded in source code.
    """
    tokens: Set[str] = set()
    for tok in extra_redact_tokens or ():
        if isinstance(tok, str) and len(tok.strip()) >= 3:
            tokens.add(tok.strip().lower())

    def _add_name_tokens(val: Any) -> None:
        if not isinstance(val, str):
            return
        full = val.strip().lower()
        if len(full) >= 3 and full not in _GENERIC_STOPWORDS:
            tokens.add(full)
        base = re.sub(r"\s*\([^)]*\)", "", full).strip()
        if len(base) >= 3 and base not in _GENERIC_STOPWORDS:
            tokens.add(base)
        for paren in re.findall(r"\(([^)]+)\)", full):
            for part in re.split(r"[,;/]", paren):
                pclean = re.sub(r"^(?:was|formerly|aka|fka)\s+", "", part.strip())
                if len(pclean) >= 3 and pclean not in _GENERIC_STOPWORDS:
                    tokens.add(pclean)
        for word in re.findall(r"[a-z0-9][a-z0-9\-]{3,}", full):
            if word not in _GENERIC_STOPWORDS:
                tokens.add(word)

    def _add_url_tokens(u: Any) -> None:
        if not isinstance(u, str) or not u.strip():
            return
        host = urlsplit(u).netloc.lower()
        if "@" in host:
            host = host.split("@", 1)[1]
        if ":" in host:
            host = host.split(":", 1)[0]
        if host.startswith("www."):
            host = host[4:]
        if host and len(host) >= 3:
            tokens.add(host)
            root = host.split(".")[0]
            if len(root) >= 4 and root not in _GENERIC_STOPWORDS:
                tokens.add(root)

    for p in pane.get("providers") or []:
        for field in ("id", "name"):
            _add_name_tokens(p.get(field))
        for alias in p.get("aliases") or []:
            _add_name_tokens(alias)
        _add_url_tokens(p.get("url"))
        for t in p.get("price_tiers") or []:
            if isinstance(t, dict):
                _add_url_tokens(t.get("source_url"))

    for n in pane.get("nodes") or []:
        if not isinstance(n, dict):
            continue
        _add_name_tokens(n.get("provider"))
        for sensitive_field in ("hostname", "onion", "exit_ip", "ip"):
            v = _fact_val(n.get(sensitive_field))
            if isinstance(v, str) and len(v.strip()) >= 4:
                tokens.add(v.strip().lower())

    return sorted(tokens, key=len, reverse=True)


def _price_band(usd: Optional[float]) -> str:
    """Map an exact monthly USD price to a coarse anti-fingerprinting band."""
    if usd is None or isinstance(usd, bool) or not isinstance(usd, (int, float)):
        return "unknown"
    val = float(usd)
    if not math.isfinite(val) or val < 0:
        return "unknown"
    if val < 2.0:
        return "<$2"
    if val < 5.0:
        return "$2-$5"
    if val < 10.0:
        return "$5-$10"
    if val < 25.0:
        return "$10-$25"
    return "$25+"


def _estimate_monthly_usd(
    provider: Dict[str, Any],
    nodes: List[Dict[str, Any]],
    *,
    anonymize: bool = True,
) -> Dict[str, Any]:
    prices: List[float] = []
    approx = False
    for n in nodes:
        pf = n.get("price") or {}
        v = pf.get("value") if isinstance(pf, dict) else pf
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            fv = float(v)
            if math.isfinite(fv) and fv >= 0:
                prices.append(fv)
                if isinstance(pf, dict) and pf.get("approx"):
                    approx = True
    basis = "unknown"
    if prices:
        basis = "held_nodes"
    else:
        for t in provider.get("price_tiers") or []:
            if not isinstance(t, dict):
                continue
            term = str(t.get("term") or "").lower()
            u = t.get("unit_usd")
            if isinstance(u, (int, float)) and not isinstance(u, bool) and ("30" in term or "month" in term):
                fu = float(u)
                if math.isfinite(fu) and fu >= 0:
                    prices.append(fu)
        if prices:
            basis = "list_30d_tiers"
            approx = True

    if not prices:
        if anonymize:
            return {"band": "unknown", "approx": True, "basis": "unknown"}
        return {"min": None, "max": None, "band": "unknown", "approx": True, "basis": "unknown"}

    band = _price_band(median(prices))
    if anonymize:
        # Omit exact numeric list prices in public exports to prevent vendor fingerprinting.
        return {
            "band": band,
            "approx": True,
            "basis": basis,
        }
    return {
        "min": round(min(prices), 2),
        "max": round(max(prices), 2),
        "band": band,
        "approx": approx,
        "basis": basis,
    }


def _extract_failure_categories(rel: Dict[str, Any], failed: int) -> Dict[str, int]:
    """Extract structured failure categories and explicitly account for any uncategorized failures."""
    raw_cats = rel.get("failure_categories") or rel.get("failures") or {}
    cats: Dict[str, int] = {k: 0 for k in _FAILURE_CATEGORY_KEYS}
    if isinstance(raw_cats, dict):
        for k in _FAILURE_CATEGORY_KEYS:
            v = raw_cats.get(k)
            if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
                cats[k] = v
    for k in _FAILURE_CATEGORY_KEYS:
        v = rel.get(k)
        if cats[k] == 0 and isinstance(v, int) and not isinstance(v, bool) and v >= 0:
            cats[k] = v
    categorized_total = sum(cats.values())
    cats["uncategorized"] = max(0, failed - categorized_total)
    return cats


def _summarize_reliability_block(rel: Dict[str, Any], default_basis: str = "unknown") -> Dict[str, Any]:
    checks = int(rel.get("checks") or 0)
    ok = int(rel.get("ok") or 0)
    count_mismatch = bool(checks > 0 and ok > checks)
    ok_bounded = min(ok, checks) if checks > 0 else ok
    failed = max(0, checks - ok_bounded)
    basis = _normalize_measurement_basis(
        rel.get("measurement_basis") if rel.get("measurement_basis") is not None else rel.get("basis"),
        default=default_basis,
    )
    obs = _normalize_iso_timestamp(rel.get("observed_at"))
    return {
        "measurement_basis": basis,
        "checks": checks,
        "ok": ok_bounded,
        "failed": failed,
        "count_mismatch": count_mismatch,
        "ok_rate": round(ok_bounded / checks, 4) if checks > 0 else None,
        "nodes": int(rel.get("nodes") or 0),
        "failure_categories": _extract_failure_categories(rel, failed),
        "observed_at": obs,
    }


def _compute_exit_ip_stability(p_nodes: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute node-level and check-level exit IP stability without false stability on <2 checks."""
    stable_yes = 0
    stable_no = 0
    insufficient_checks = 0
    single_check_mismatch = 0
    untested = 0
    multi_check_nodes = 0
    verified_stable_multi_check_nodes = 0
    total_checks = 0
    checks_with_known_matches = 0
    total_matches = 0

    for n in p_nodes:
        node_rel = n.get("reliability") or {}
        st_obj = node_rel.get("exit_ip_stable")
        if isinstance(st_obj, dict):
            val = st_obj.get("value")
            checks = st_obj.get("checks")
            if checks is None:
                checks = st_obj.get("n")
            matches = st_obj.get("matches")
            if matches is None:
                matches = st_obj.get("expected_matches")
            unique_ips = st_obj.get("unique_ips")
            rotations = st_obj.get("rotations")
        else:
            val = st_obj
            checks = None
            matches = None
            unique_ips = None
            rotations = None

        if checks is None:
            checks = node_rel.get("exit_ip_checks")
        if matches is None:
            matches = node_rel.get("exit_ip_matches")
        if unique_ips is None:
            unique_ips = node_rel.get("unique_exit_ips")
        if rotations is None:
            rotations = node_rel.get("exit_ip_rotations")

        checks_i = int(checks) if isinstance(checks, int) and not isinstance(checks, bool) and checks >= 0 else None
        matches_i = int(matches) if isinstance(matches, int) and not isinstance(matches, bool) and matches >= 0 else None
        unique_i = int(unique_ips) if isinstance(unique_ips, int) and not isinstance(unique_ips, bool) and unique_ips >= 0 else None
        rot_i = int(rotations) if isinstance(rotations, int) and not isinstance(rotations, bool) and rotations >= 0 else None

        if checks_i is not None and checks_i >= 2:
            # Count multi-check coverage independently of stable vs rotated outcome.
            multi_check_nodes += 1

        has_multi_check_evidence = (
            (checks_i is not None and checks_i >= 2)
            or (rot_i is not None and rot_i > 0)
            or (unique_i is not None and unique_i > 1)
        )
        observed_mismatch = (
            (rot_i is not None and rot_i > 0)
            or (unique_i is not None and unique_i > 1)
            or (checks_i is not None and matches_i is not None and matches_i < checks_i)
            or (val is False)
            or (isinstance(val, (int, float)) and not isinstance(val, bool) and val < 1.0)
        )
        is_rotated = observed_mismatch and has_multi_check_evidence

        if checks_i is not None and checks_i > 0:
            total_checks += checks_i
            if matches_i is not None:
                checks_with_known_matches += checks_i
                total_matches += min(matches_i, checks_i)
            elif (
                not observed_mismatch
                and checks_i >= 2
                and (val is True or (isinstance(val, (int, float)) and not isinstance(val, bool) and val == 1.0))
                and (rot_i is None or rot_i == 0)
                and (unique_i is None or unique_i <= 1)
            ):
                checks_with_known_matches += checks_i
                total_matches += checks_i

        if is_rotated:
            stable_no += 1
        elif checks_i is not None and checks_i == 0:
            untested += 1
        elif checks_i is not None and checks_i == 1:
            # A single check cannot establish >= 2-check stability or rotation.
            insufficient_checks += 1
            if observed_mismatch:
                single_check_mismatch += 1
        elif observed_mismatch and not has_multi_check_evidence:
            # Bare boolean/ratio with no recorded >= 2 check count cannot verify stability/rotation.
            insufficient_checks += 1
            single_check_mismatch += 1
        elif (
            checks_i is not None
            and checks_i >= 2
            and (
                matches_i == checks_i
                or val is True
                or (isinstance(val, (int, float)) and not isinstance(val, bool) and val == 1.0)
            )
        ):
            stable_yes += 1
            verified_stable_multi_check_nodes += 1
        elif checks_i is None and (
            val is True
            or (isinstance(val, (int, float)) and not isinstance(val, bool) and val == 1.0)
        ):
            # A bare boolean/ratio with no recorded check count cannot verify >= 2 checks.
            insufficient_checks += 1
        else:
            untested += 1

    tested_nodes = stable_yes + stable_no
    return {
        "nodes_total": len(p_nodes),
        "stable": stable_yes,
        "rotated": stable_no,
        "insufficient_checks": insufficient_checks,
        "single_check_mismatch": single_check_mismatch,
        "untested": untested,
        "tested_nodes": tested_nodes,
        "stable_node_rate": round(stable_yes / tested_nodes, 4) if tested_nodes > 0 else None,
        "checks_total": total_checks,
        "checks_with_known_matches": checks_with_known_matches,
        "checks_matched": total_matches if checks_with_known_matches > 0 else 0,
        "check_match_rate": (
            round(total_matches / checks_with_known_matches, 4)
            if checks_with_known_matches > 0
            else None
        ),
        "multi_check_nodes": multi_check_nodes,
        "verified_multi_check_nodes": verified_stable_multi_check_nodes,
    }


def _normalize_label_map_input(label_map: Optional[Dict[str, str]]) -> Dict[str, str]:
    """Accept `{real_id: 'Provider ...'}` or legacy inverted `{'Provider ...': real_id}`."""
    if not label_map:
        return {}
    out: Dict[str, str] = {}
    for k, v in label_map.items():
        ks, vs = str(k), str(v)
        if ks.startswith("Provider ") and not vs.startswith("Provider "):
            out[vs] = ks
        else:
            out[ks] = vs
    return out


def load_label_map(path: pathlib.Path) -> Dict[str, str]:
    """Load a private `{provider_id: label}` mapping from disk if present."""
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"label map must be a JSON object: {path}")
    return _normalize_label_map_input(raw)


def _assert_outside_run_dir(private_path: pathlib.Path, run_dir: pathlib.Path) -> None:
    priv = private_path.resolve()
    rdir = run_dir.resolve()
    try:
        priv.relative_to(rdir)
    except ValueError:
        return
    raise ValueError(
        f"private label/key map path ({priv}) must be outside public run directory ({rdir})"
    )


def save_label_map(
    path: pathlib.Path,
    mapping: Dict[str, str],
    *,
    run_dir: Optional[pathlib.Path] = None,
) -> None:
    """Persist a private mapping with owner-only permissions (0600), strictly outside `run_dir`."""
    if run_dir is not None:
        _assert_outside_run_dir(path, run_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(mapping, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_label_salt_file(
    path: pathlib.Path,
    *,
    run_dir: Optional[pathlib.Path] = None,
) -> str:
    """Read a secret label salt from a private file outside `run_dir` (refusing world-accessible files)."""
    if run_dir is not None:
        _assert_outside_run_dir(path, run_dir)
    if not path.exists() or not path.is_file():
        raise ValueError(f"label salt file does not exist or is not a regular file: {path}")
    if os.name != "nt":
        mode = stat.S_IMODE(os.stat(path).st_mode)
        if mode & 0o007:
            raise ValueError(
                f"label salt file must not be world-readable/accessible "
                f"(got mode {oct(mode)}; chmod 600 recommended): {path}"
            )
    salt = path.read_text(encoding="utf-8").strip()
    if not salt:
        raise ValueError(f"label salt file is empty: {path}")
    return salt


def _assign_private_labels(
    providers_raw: List[Dict[str, Any]],
    *,
    anonymize: bool,
    label_map: Optional[Dict[str, str]],
    label_salt: Optional[str],
) -> Tuple[Dict[str, str], str]:
    """Assign non-reversible labels without leaking plaintext or unsalted-hash provider order."""
    if not anonymize:
        return (
            {
                str(p.get("id") or f"unknown-{i}"): str(p.get("name") or p.get("id") or f"unknown-{i}")
                for i, p in enumerate(providers_raw)
            },
            "unmasked_private",
        )

    existing = _normalize_label_map_input(label_map)
    used_labels: Set[str] = set(existing.values())
    assigned: Dict[str, str] = {}
    used_map = False
    used_hmac = False
    used_random = False

    unassigned_pids: List[str] = []
    for i, p in enumerate(providers_raw):
        pid = str(p.get("id") or f"unknown-{i}")
        if pid in existing:
            assigned[pid] = existing[pid]
            used_map = True
        else:
            unassigned_pids.append(pid)

    salt_clean = label_salt.strip() if isinstance(label_salt, str) else ""
    if salt_clean:
        salt_bytes = salt_clean.encode("utf-8")
        for pid in unassigned_pids:
            digest = hmac.new(salt_bytes, pid.encode("utf-8"), hashlib.sha256).hexdigest()
            candidate = f"Provider {digest[:8].upper()}"
            suffix = 8
            while candidate in used_labels and suffix < len(digest):
                suffix += 2
                candidate = f"Provider {digest[:suffix].upper()}"
            assigned[pid] = candidate
            used_labels.add(candidate)
            used_hmac = True
    else:
        # Shuffle newly seen provider IDs with a CSPRNG so labels are NEVER
        # derivable from unsalted hashes or alphabetical order of candidate IDs.
        ordered_unassigned = list(unassigned_pids)
        secrets.SystemRandom().shuffle(ordered_unassigned)
        next_idx = 0
        for pid in ordered_unassigned:
            while _label_for_index(next_idx) in used_labels:
                next_idx += 1
            lbl = _label_for_index(next_idx)
            assigned[pid] = lbl
            used_labels.add(lbl)
            next_idx += 1
            used_random = True

    if used_map and not used_hmac and not used_random:
        mode = "private_label_map"
    elif used_hmac and not used_random:
        mode = "private_label_map+salted_hmac" if used_map else "private_salted_hmac"
    elif used_map:
        mode = "private_label_map+random"
    else:
        mode = "ephemeral_random"
    return assigned, mode


def build_provider_snapshot(
    pane: Dict[str, Any],
    anonymize: bool = True,
    measured_only: bool = False,
    *,
    label_map: Optional[Dict[str, str]] = None,
    label_salt: Optional[str] = None,
    extra_redact_tokens: Optional[Sequence[str]] = None,
) -> Tuple[Dict[str, Any], Dict[str, str]]:
    """Transform `pane.json` into a strictly whitelisted public provider snapshot + private key map."""
    providers_raw = list(pane.get("providers") or [])
    nodes_raw = list(pane.get("nodes") or [])

    nodes_by_prov: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for n in nodes_raw:
        if not isinstance(n, dict):
            continue
        pid = n.get("provider")
        if pid:
            nodes_by_prov[str(pid)].append(n)

    def has_measurements(p: Dict[str, Any]) -> bool:
        rel = p.get("reliability") or {}
        rel_by_basis = p.get("reliability_by_basis") or (
            rel.get("by_basis") if isinstance(rel, dict) else None
        ) or {}
        has_rel_basis = any(
            isinstance(v, dict) and (v.get("checks") or 0) > 0
            for v in rel_by_basis.values()
        )
        sp = p.get("speed") or {}
        sa = p.get("site_access") or {}
        has_sp = any(isinstance(v, dict) and v.get("value") is not None for v in sp.values())
        return bool((rel.get("checks") or 0) > 0 or has_rel_basis or has_sp or sa)

    pid_to_label, label_mode = _assign_private_labels(
        providers_raw,
        anonymize=anonymize,
        label_map=label_map,
        label_salt=label_salt,
    )

    forbidden = (
        _collect_forbidden_tokens(pane, extra_redact_tokens=extra_redact_tokens)
        if anonymize
        else []
    )
    scrub_pat = (
        re.compile("|".join(re.escape(t) for t in forbidden), re.IGNORECASE)
        if forbidden
        else None
    )

    key_map: Dict[str, str] = {}
    out_providers: List[Dict[str, Any]] = []
    reliability_bases_seen: Set[str] = set()
    site_bases_seen: Set[str] = set()
    dropped_unknown_site_keys_total = 0

    for idx, p in enumerate(providers_raw):
        if measured_only and not has_measurements(p):
            continue
        pid = str(p.get("id") or f"unknown-{idx}")
        label = pid_to_label[pid]
        key_map[label] = pid

        p_nodes = nodes_by_prov.get(pid, [])
        if anonymize:
            declared_counts = Counter(
                _normalize_ip_class(_fact_val(n.get("declared_type")))
                for n in p_nodes
                if _fact_val(n.get("declared_type")) is not None
            )
            inferred_counts = Counter(
                _normalize_ip_class(_fact_val(n.get("inferred_type")))
                for n in p_nodes
                if _fact_val(n.get("inferred_type")) is not None
            )
            region_counts = Counter(
                _normalize_region_bucket(_fact_val(n.get("region")))
                for n in p_nodes
                if _fact_val(n.get("region")) is not None
            )
            carrier_counts = Counter(
                _normalize_carrier_tier(_fact_val(n.get("isp")))
                for n in p_nodes
                if _fact_val(n.get("isp")) is not None
            )
        else:
            declared_counts = Counter(
                str(_fact_val(n.get("declared_type")))
                for n in p_nodes
                if _fact_val(n.get("declared_type")) is not None
            )
            inferred_counts = Counter(
                str(_fact_val(n.get("inferred_type")))
                for n in p_nodes
                if _fact_val(n.get("inferred_type")) is not None
            )
            region_counts = Counter(
                str(_fact_val(n.get("region")))
                for n in p_nodes
                if _fact_val(n.get("region")) is not None
            )
            carrier_counts = Counter(
                str(_fact_val(n.get("isp")))
                for n in p_nodes
                if _fact_val(n.get("isp")) is not None
            )

        stability = _compute_exit_ip_stability(p_nodes)

        rel = p.get("reliability") or {}
        raw_by_basis = p.get("reliability_by_basis") or (
            rel.get("by_basis") if isinstance(rel, dict) else None
        )
        by_basis: Dict[str, Any] = {}
        if isinstance(raw_by_basis, dict) and raw_by_basis:
            for basis_key, b_rec in sorted(raw_by_basis.items()):
                if not isinstance(b_rec, dict):
                    continue
                norm_basis = _normalize_measurement_basis(
                    b_rec.get("measurement_basis") or basis_key,
                    default="unknown",
                )
                entry_b = _summarize_reliability_block(b_rec, default_basis=norm_basis)
                entry_b["measurement_basis"] = norm_basis
                # Never overwrite a distinct raw basis that normalizes to the same bucket.
                out_key = norm_basis
                if out_key in by_basis:
                    suffix = 2
                    while f"{norm_basis}_{suffix}" in by_basis:
                        suffix += 1
                    out_key = f"{norm_basis}_{suffix}"
                    entry_b["basis_collision_suffix"] = suffix
                by_basis[out_key] = entry_b
                if entry_b["checks"] > 0:
                    reliability_bases_seen.add(norm_basis)
            primary_rel = next(iter(by_basis.values())) if len(by_basis) == 1 else None
        else:
            primary_rel = _summarize_reliability_block(rel)
            if primary_rel["checks"] > 0:
                by_basis[primary_rel["measurement_basis"]] = primary_rel
                reliability_bases_seen.add(primary_rel["measurement_basis"])

        if primary_rel is not None:
            rel_out: Dict[str, Any] = {
                "measurement_basis": primary_rel["measurement_basis"],
                "checks": primary_rel["checks"],
                "ok": primary_rel["ok"],
                "failed": primary_rel["failed"],
                "ok_rate": primary_rel["ok_rate"],
                "nodes": primary_rel["nodes"],
                "failure_categories": primary_rel["failure_categories"],
                "observed_at": primary_rel["observed_at"],
                "by_basis": by_basis,
                "exit_ip_stability": stability,
            }
        else:
            # Multiple distinct reliability measurement bases: NEVER merge them into one rate.
            rel_out = {
                "measurement_basis": "multiple_separated",
                "checks": None,
                "ok": None,
                "failed": None,
                "ok_rate": None,
                "nodes": len(p_nodes),
                "failure_categories": None,
                "observed_at": None,
                "by_basis": by_basis,
                "exit_ip_stability": stability,
            }

        sp = p.get("speed") or {}
        speed_direct: Dict[str, Any] = {
            "measurement_basis": "direct_proxy",
            "method": "direct through proxy (not over Tor)",
        }
        for k in _DIRECT_SPEED_KEYS:
            speed_direct[k] = _extract_speed_metric(sp, k)

        speed_shadenet: Dict[str, Any] = {
            "measurement_basis": "shadenet_tunnel",
            "method": "through pinned ShadeNet tunnel over Tor",
        }
        for k in _SHADENET_SPEED_KEYS:
            speed_shadenet[k] = _extract_speed_metric(sp, k)

        sa_raw = p.get("site_access") or {}
        site_access: Dict[str, Any] = {}
        site_access_confounded: Dict[str, Any] = {}
        dropped_unknown_site_keys = 0
        for site, rec in sorted(sa_raw.items()):
            if not isinstance(rec, dict):
                continue
            site_clean = _normalize_site_key(site)
            if anonymize and site_clean not in ALLOWED_SITE_KEYS:
                dropped_unknown_site_keys += 1
                dropped_unknown_site_keys_total += 1
                continue
            ok_c = int(rec.get("ok") or 0)
            cap_c = int(rec.get("captcha") or 0)
            blk_c = int(rec.get("block") or 0)
            chal_c = int(rec.get("challenge") or 0)
            rl_c = int(rec.get("rate_limited") or 0)
            to_c = int(rec.get("timeout") or 0)
            err_c = int(rec.get("error") or 0)
            oth_c = int(rec.get("other") or 0)
            anti_bot_total = cap_c + blk_c + chal_c + rl_c
            transport_total = to_c + err_c + oth_c
            sum_counts = ok_c + anti_bot_total + transport_total
            n_tot = int(rec.get("n") or 0)
            count_mismatch = bool(n_tot > 0 and sum_counts != n_tot)
            denom = n_tot if n_tot > 0 else sum_counts
            sa_basis = _normalize_measurement_basis(
                rec.get("measurement_basis") if rec.get("measurement_basis") is not None else rec.get("method"),
                default="browser_direct_proxy",
            )
            site_bases_seen.add(sa_basis)
            obs_sa = _normalize_iso_timestamp(rec.get("observed_at"))
            entry = {
                "measurement_basis": sa_basis,
                "ok": ok_c,
                "captcha": cap_c,
                "block": blk_c,
                "challenge": chal_c,
                "rate_limited": rl_c,
                "timeout": to_c,
                "error": err_c,
                "other": oth_c,
                "n": denom,
                "count_mismatch": count_mismatch,
                "ok_rate": round(ok_c / denom, 4) if denom else None,
                "anti_bot_total": anti_bot_total,
                "anti_bot_rate": round(anti_bot_total / denom, 4) if denom else None,
                "transport_error_total": transport_total,
                "transport_error_rate": round(transport_total / denom, 4) if denom else None,
                "failure_categories": {
                    "anti_bot": {
                        "captcha": cap_c,
                        "block": blk_c,
                        "challenge": chal_c,
                        "rate_limited": rl_c,
                        "total": anti_bot_total,
                    },
                    "transport_and_runtime": {
                        "timeout": to_c,
                        "error": err_c,
                        "other": oth_c,
                        "total": transport_total,
                    },
                },
                "runs": int(rec["runs"]) if isinstance(rec.get("runs"), int) and not isinstance(rec.get("runs"), bool) else None,
                "single_round": bool(rec.get("single_round")),
                "observed_at": obs_sa,
            }
            target_dict = site_access_confounded if site_clean in CONFOUNDED_SITE_KEYS else site_access
            if site_clean in target_dict:
                # Merge case/format colliding site keys (e.g. "Google" and "google") without silent overwrite
                prev = target_dict[site_clean]
                m_ok = prev["ok"] + ok_c
                m_cap = prev["captcha"] + cap_c
                m_blk = prev["block"] + blk_c
                m_chal = prev["challenge"] + chal_c
                m_rl = prev["rate_limited"] + rl_c
                m_to = prev["timeout"] + to_c
                m_err = prev["error"] + err_c
                m_oth = prev["other"] + oth_c
                m_anti = m_cap + m_blk + m_chal + m_rl
                m_trans = m_to + m_err + m_oth
                m_denom = prev["n"] + denom
                m_sum = m_ok + m_anti + m_trans
                prev.update({
                    "ok": m_ok,
                    "captcha": m_cap,
                    "block": m_blk,
                    "challenge": m_chal,
                    "rate_limited": m_rl,
                    "timeout": m_to,
                    "error": m_err,
                    "other": m_oth,
                    "n": m_denom,
                    "count_mismatch": bool(prev["count_mismatch"] or count_mismatch or (m_denom > 0 and m_sum != m_denom)),
                    "ok_rate": round(m_ok / m_denom, 4) if m_denom else None,
                    "anti_bot_total": m_anti,
                    "anti_bot_rate": round(m_anti / m_denom, 4) if m_denom else None,
                    "transport_error_total": m_trans,
                    "transport_error_rate": round(m_trans / m_denom, 4) if m_denom else None,
                    "failure_categories": {
                        "anti_bot": {"captcha": m_cap, "block": m_blk, "challenge": m_chal, "rate_limited": m_rl, "total": m_anti},
                        "transport_and_runtime": {"timeout": m_to, "error": m_err, "other": m_oth, "total": m_trans},
                    },
                    "merged_duplicate_keys": prev.get("merged_duplicate_keys", 1) + 1,
                })
            else:
                target_dict[site_clean] = entry

        # Whitelist-only provider record (no free-text operational notes or raw vendor strings)
        prov_record: Dict[str, Any] = {
            "label": label,
            "measured": has_measurements(p),
            "nodes_held": len(p_nodes),
            "nodes_public": sum(1 for n in p_nodes if n.get("status") == "public"),
            "ip_classes": {
                "declared": dict(sorted(declared_counts.items())),
                "inferred": dict(sorted(inferred_counts.items())),
            },
            "regions": dict(sorted(region_counts.items())),
            "carrier_tiers": dict(sorted(carrier_counts.items())),
            "cost_usd_per_ip_mo": _estimate_monthly_usd(p, p_nodes, anonymize=anonymize),
            "reliability": rel_out,
            "speed_direct": speed_direct,
            "speed_shadenet": speed_shadenet,
            "site_access": site_access,
            "site_access_confounded": site_access_confounded,
            "dropped_unknown_site_keys": dropped_unknown_site_keys,
        }
        out_providers.append(prov_record)

    # Sort output purely by public fields so input/ID order is never leaked
    out_providers.sort(key=lambda r: (0 if r["measured"] else 1, r["label"]))

    snapshot = {
        "generated_at": utc_now_iso(),
        "source_snapshot_at": _normalize_iso_timestamp(pane.get("generated_at")),
        "anonymized": anonymize,
        "export_policy": "strict_whitelist" if anonymize else "private_unmasked",
        "label_mode": label_mode,
        "provider_count": len(out_providers),
        "measured_provider_count": sum(1 for x in out_providers if x["measured"]),
        "dropped_unknown_site_keys": dropped_unknown_site_keys_total,
        "measurement_bases_present": {
            "reliability": sorted(reliability_bases_seen),
            "speed": ["direct_proxy", "shadenet_tunnel"],
            "site_access": sorted(site_bases_seen),
        },
        "providers": out_providers,
        "notes": [
            "Public export uses a strict field, timestamp, site-key, and enum whitelist; free-text operational notes, unknown site keys, and raw vendor identifiers are omitted.",
            "Exact catalog prices are replaced with coarse price bands in anonymized exports to prevent vendor fingerprinting.",
            "Direct-through-proxy speed and through-ShadeNet speed are measured on different bases and never mixed.",
            "Reliability metrics are separated by measurement basis and failure category; different bases are never merged or overwritten.",
            "Site-access anti-bot responses (captcha/block/challenge/rate_limited) are separated from transport/runtime errors.",
            "Exit IP stability requires >= 2 checks per node to classify as stable; single-check and check-count-less boolean claims are reported as insufficient_checks, and check_match_rate uses only checks with known match counts.",
            "Confounded site-access probes (reddit_deep_link, google_repeated_query) are separated from fair browser loads.",
            "No composite ranking or single score is assigned; provider, ASN, and geography co-vary in this sample.",
        ],
    }

    if anonymize and scrub_pat is not None:
        serialized = json.dumps(snapshot)
        leaks = sorted(set(m.group(0).lower() for m in scrub_pat.finditer(serialized)))
        if leaks:
            raise RuntimeError(f"anonymization leak audit failed; found vendor tokens: {leaks}")

    return snapshot, key_map


def run_providers(
    *,
    run_dir: pathlib.Path,
    from_pane: pathlib.Path,
    anonymize: bool = True,
    measured_only: bool = False,
    save_key_map: Optional[pathlib.Path] = None,
    label_map_path: Optional[pathlib.Path] = None,
    label_salt: Optional[str] = None,
    label_salt_file: Optional[pathlib.Path] = None,
    ephemeral_labels: bool = True,
    extra_redact_tokens: Optional[Sequence[str]] = None,
    quiet: bool = False,
) -> pathlib.Path:
    if save_key_map is not None:
        _assert_outside_run_dir(save_key_map, run_dir)
    if label_map_path is not None:
        _assert_outside_run_dir(label_map_path, run_dir)
    if label_salt is not None and label_salt_file is not None:
        raise ValueError("specify only one of label_salt or label_salt_file, not both")

    effective_salt: Optional[str] = None
    if label_salt_file is not None:
        effective_salt = load_label_salt_file(label_salt_file, run_dir=run_dir)
    elif label_salt is not None:
        effective_salt = label_salt.strip() or None
    else:
        env_salt = os.environ.get("SHADEBENCH_LABEL_SALT", "").strip()
        if env_salt:
            effective_salt = env_salt

    if anonymize and label_map_path is None and not effective_salt and not ephemeral_labels:
        raise ValueError(
            "anonymize=True requires label_map_path, label_salt_file / SHADEBENCH_LABEL_SALT, "
            "or explicit ephemeral_labels=True"
        )

    pane = json.loads(from_pane.read_text(encoding="utf-8"))
    existing_map = load_label_map(label_map_path) if label_map_path else None
    snapshot, key_map = build_provider_snapshot(
        pane,
        anonymize=anonymize,
        measured_only=measured_only,
        label_map=existing_map,
        label_salt=effective_salt,
        extra_redact_tokens=extra_redact_tokens,
    )

    writer = RunWriter(run_dir)
    try:
        writer.write_meta(
            {
                "suite": "providers",
                "anonymized": anonymize,
                "export_policy": snapshot["export_policy"],
                "label_mode": snapshot["label_mode"],
                "measured_only": measured_only,
                "from_pane": (
                    from_pane.name if not anonymize or from_pane.name == "pane.json" else None
                ),
                "source_snapshot_at": snapshot["source_snapshot_at"],
                "provider_count": snapshot["provider_count"],
                "measured_provider_count": snapshot["measured_provider_count"],
            }
        )
        (run_dir / "providers.json").write_text(
            json.dumps(strip_local_paths(snapshot), indent=2) + "\n", encoding="utf-8"
        )
        if label_map_path is not None:
            merged = dict(existing_map or {})
            for lbl, pid in key_map.items():
                merged[pid] = lbl
            save_label_map(label_map_path, merged, run_dir=run_dir)
        if save_key_map is not None:
            save_label_map(save_key_map, key_map, run_dir=run_dir)
    finally:
        writer.close()

    if not quiet:
        print(
            f"Exported {snapshot['provider_count']} providers "
            f"({snapshot['measured_provider_count']} measured, anonymized={anonymize}, "
            f"label_mode={snapshot['label_mode']}) -> {run_dir}"
        )
    return run_dir
