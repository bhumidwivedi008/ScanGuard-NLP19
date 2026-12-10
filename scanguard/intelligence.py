import os
import re
import time
import hashlib
import unicodedata
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, TimeoutError

import requests
import dns.resolver
import tldextract

URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+")
SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly"}
SUSPICIOUS_TLDS = {"xyz", "top", "click", "work", "info", "support", "buzz", "tk", "cn", "zip", "review", "country"}
HINGLISH_TERMS = {
    "turant", "abhi", "jald", "jaldi", "otp", "pin", "karo", "kijiye",
    "paisa", "paise", "inke", "band", "rok", "inaam", "lakh", "rupaye",
    "prize", "jeet", "kisi", "account", "link", "click", "verify", "confirm",
}


def normalize_unicode(text):
    text = str(text or "")
    normalized = unicodedata.normalize("NFKC", text)
    normalized = "".join(ch for ch in normalized if unicodedata.category(ch)[0] != "C")
    return normalized


def detect_unicode_obfuscation(text):
    original = str(text or "")
    normalized = normalize_unicode(original)
    suspicious = []
    dev_count = sum("DEVANAGARI" in unicodedata.name(ch, "") for ch in original)
    latin_count = sum("LATIN" in unicodedata.name(ch, "") for ch in original)
    zero_width_count = sum(ch in "\u200b\u200c\u200d\ufeff" for ch in original)
    if dev_count:
        suspicious.append({"type": "devanagari_text", "count": dev_count})
    if dev_count and latin_count:
        suspicious.append({"type": "mixed_hinglish", "count": dev_count + latin_count})
    if zero_width_count:
        suspicious.append({"type": "zero_width_characters", "count": zero_width_count})
    if normalized != original:
        suspicious.append({"type": "unicode_normalization_change", "count": sum(a != b for a, b in zip(original, normalized))})
    homoglyph_count = sum(ch in "аеорсхАВСЕНКМОРТХіІјЈ" for ch in original)
    if homoglyph_count:
        suspicious.append({"type": "homoglyph_characters", "count": homoglyph_count})
    return normalize_unicode(original), suspicious


def hinglish_analysis(text):
    normalized = normalize_unicode(text).lower()
    words = set(re.findall(r"[a-zA-Z]+", normalized))
    hits = sorted(words & HINGLISH_TERMS)
    dev_count = sum("DEVANAGARI" in unicodedata.name(ch, "") for ch in normalized)
    latin_count = sum("LATIN" in unicodedata.name(ch, "") for ch in normalized)
    return {
        "hinglish_terms": hits,
        "hinglish_term_count": len(hits),
        "devanagari_character_count": dev_count,
        "latin_character_count": latin_count,
        "likely_hinglish": bool(hits and (dev_count or latin_count)),
    }


def extract_urls(text):
    found = []
    for raw in URL_RE.findall(str(text or "")):
        raw = raw.rstrip('.,!?;:)]}"\'')
        if raw.lower().startswith("www."):
            raw = "http://" + raw
        found.append(raw)
    return list(dict.fromkeys(found))


def analyze_url_domain(url):
    result = {
        "url": url,
        "domain": None,
        "registered_domain": None,
        "scheme": None,
        "is_ip": False,
        "is_http": False,
        "is_shortener": False,
        "suspicious_tld": False,
        "redirect_count": 0,
        "final_url": None,
        "dns_resolves": None,
        "threat_intelligence": {"status": "not_configured", "providers": []},
    }
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            return result
        result["scheme"] = parsed.scheme.lower()
        result["domain"] = host
        result["is_http"] = parsed.scheme.lower() == "http"
        result["is_ip"] = bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))
        extracted = tldextract.extract(host)
        registered = ".".join(p for p in (extracted.domain, extracted.suffix) if p)
        result["registered_domain"] = registered or host
        suffix = extracted.suffix.lower().lstrip(".")
        result["suspicious_tld"] = suffix in SUSPICIOUS_TLDS
        result["is_shortener"] = host in SHORTENER_DOMAINS or host.endswith("." + "tinyurl.com")
        try:
            answers = dns.resolver.resolve(host, "A", lifetime=1.5)
            result["dns_resolves"] = bool(list(answers))
        except Exception:
            result["dns_resolves"] = False
    except Exception:
        pass
    return result


def redirect_chain(url, timeout=1.5):
    try:
        response = requests.get(url, allow_redirects=True, timeout=timeout, headers={"User-Agent": "ScanGuard-NLP19/1.0"})
        chain = [r.url for r in response.history] + [response.url]
        return response.url, max(0, len(chain) - 1), chain
    except Exception:
        return None, 0, []


def google_safe_browsing_lookup(url):
    key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
    if not key:
        return None
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}"
    payload = {
        "client": {"clientId": "scanguard-nlp19", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    response = requests.post(endpoint, json=payload, timeout=2)
    response.raise_for_status()
    data = response.json()
    matches = data.get("matches", [])
    return {"provider": "Google Safe Browsing", "malicious": bool(matches), "matches": matches}


def virustotal_lookup(url):
    key = os.getenv("VIRUSTOTAL_API_KEY")
    if not key:
        return None
    headers = {"x-apikey": key}
    url_id = hashlib.sha256(url.encode("utf-8")).hexdigest()
    response = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers, timeout=2)
    if response.status_code == 404:
        requests.post("https://www.virustotal.com/api/v3/urls", headers=headers, data={"url": url}, timeout=2)
        return {"provider": "VirusTotal", "malicious": False, "status": "submitted_for_analysis"}
    response.raise_for_status()
    stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0)) > 0 or int(stats.get("suspicious", 0)) > 0
    return {"provider": "VirusTotal", "malicious": malicious, "stats": stats}


def analyze_urls(text):
    urls = extract_urls(text)
    if not urls:
        return {"url_count": 0, "urls": [], "overall_risk": 0, "threat_intelligence": {"status": "not_configured", "providers": []}}

    results = []
    for url in urls:
        item = analyze_url_domain(url)
        with ThreadPoolExecutor(max_workers=2) as executor:
            redirect_future = executor.submit(redirect_chain, url)
            ti_futures = []
            if os.getenv("GOOGLE_SAFE_BROWSING_API_KEY"):
                ti_futures.append(executor.submit(google_safe_browsing_lookup, url))
            if os.getenv("VIRUSTOTAL_API_KEY"):
                ti_futures.append(executor.submit(virustotal_lookup, url))
            try:
                final_url, redirect_count, chain = redirect_future.result(timeout=2)
            except TimeoutError:
                final_url, redirect_count, chain = None, 0, []
            item["final_url"] = final_url
            item["redirect_count"] = redirect_count
            item["redirect_chain"] = chain
            provider_results = []
            for future in ti_futures:
                try:
                    value = future.result(timeout=2)
                    if value:
                        provider_results.append(value)
                except Exception as exc:
                    provider_results.append({"provider": "threat_api", "status": "error", "detail": str(exc)[:160]})
            item["threat_intelligence"] = {
                "status": "configured" if provider_results else "not_configured",
                "providers": provider_results,
            }
        results.append(item)

    risk = 0
    for item in results:
        risk += 10 if item["is_http"] else 0
        risk += 18 if item["is_ip"] else 0
        risk += 20 if item["is_shortener"] else 0
        risk += 15 if item["suspicious_tld"] else 0
        risk += min(item["redirect_count"] * 5, 15)
        for provider in item["threat_intelligence"].get("providers", []):
            if provider.get("malicious"):
                risk += 35
    providers = []
    for item in results:
        providers.extend(item["threat_intelligence"].get("providers", []))
    return {
        "url_count": len(results),
        "urls": results,
        "overall_risk": min(risk, 100),
        "threat_intelligence": {
            "status": "configured" if providers else "not_configured",
            "providers": providers,
        },
    }
