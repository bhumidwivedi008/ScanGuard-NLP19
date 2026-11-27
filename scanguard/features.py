
import re
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://\S+|www\.\S+", re.I)

PATTERNS = {
    "urgent": r"\b(urgent|immediately|act now|within 24 hours|expires today|final warning)\b",
    "account": r"\b(account|bank|blocked|suspended|unusual activity|security alert)\b",
    "credential": r"\b(password|pin|otp|one.?time|verify|verification|login|credentials)\b",
    "money": r"\b(refund|prize|reward|cash|wallet|fee|credited|debited)\b",
    "threat": r"\b(avoid arrest|legal action|fine|penalty|will be closed)\b",
    "request": r"\b(click|tap|visit|confirm|update|share|send|call|reply)\b",
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".click", ".work",
    ".info", ".support", ".buzz", ".tk"
}


def extract_features(text):
    text = str(text or "")
    urls = URL_RE.findall(text)

    ip_url = 0
    http_count = 0
    risky_tld = 0
    at_url = 0

    for raw in urls:
        url = raw.rstrip(".,!?)\"")

        if url.startswith("www."):
            url = "http://" + url

        try:
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            netloc = parsed.netloc
        except ValueError:
            continue

        ip_url += int(
            bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))
        )

        http_count += int(parsed.scheme == "http")

        risky_tld += int(
            any(host.endswith(tld) for tld in SUSPICIOUS_TLDS)
        )

        at_url += int("@" in netloc)

    features = {
        "char_count": len(text),
        "word_count": len(text.split()),
        "url_count": len(urls),
        "ip_url_count": ip_url,
        "http_url_count": http_count,
        "risky_tld_count": risky_tld,
        "at_in_url_count": at_url,
        "digit_ratio": sum(c.isdigit() for c in text) / max(len(text), 1),
        "upper_ratio": sum(c.isupper() for c in text) / max(len(text), 1),
        "exclamation_count": text.count("!"),
        "currency_count": len(re.findall(r"[$₹€£]", text)),
    }

    for name, pattern in PATTERNS.items():
        features[f"{name}_count"] = len(
            re.findall(pattern, text, re.I)
        )

    return features


def suspicious_phrases(text):
    text = str(text or "")
    hits = []

    for label, pattern in PATTERNS.items():
        for match in re.finditer(pattern, text, re.I):
            hits.append({
                "phrase": match.group(0),
                "category": label,
                "start": match.start(),
                "end": match.end()
            })

    for match in URL_RE.finditer(text):
        hits.append({
            "phrase": match.group(0),
            "category": "url",
            "start": match.start(),
            "end": match.end()
        })

    return sorted(hits, key=lambda item: item["start"])


class FeatureExtractor:
    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return [extract_features(text) for text in X]
