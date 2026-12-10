import re
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://\S+|www\.\S+", re.I)

PATTERNS = {
    "urgent": r"\b(urgent|immediately|act now|within 24 hours|expires today|final warning)\b",
    "account": r"\b(blocked|suspended|unusual activity|security alert|wallet is frozen|account closed)\b",
    "credential": r"\b(password|pin|otp|one.?time|verify|verification|login|credentials)\b",
    "money": r"\b(refund|prize|reward|cash|wallet|fee|credited|debited)\b",
    "threat": r"\b(avoid arrest|legal action|fine|penalty|will be closed)\b",
    "request": r"\b(click|tap|visit|confirm|update|share|send|call|reply)\b",
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".click", ".work",
    ".info", ".support", ".buzz", ".tk"
}

SAFE_CONTEXT_PATTERNS = {
    "no_action_required": r"\b(no action (is )?required|no action needed|nothing to do|no need to (act|respond))\b",
    "official_channel": r"\b(official (?:mobile )?(?:app|application)|official banking app|through the app|using our service)\b",
    "informational_status": r"\b(statement is (?:available|ready)|available in|(?:transaction|payment|card payment|upi payment).*?(?:was )?(?:successful|completed successfully|processed successfully)|completed successfully|bill payment .* received|refund .* returned|credited to|debited from|purchase .* confirmed|receipt is available|subscription renews|appointment .* scheduled|package .* delivery|password changed successfully|no (?:further )?action (?:is )?(?:needed|required)|no otp (?:or pin )?(?:is )?required)\b",
    "do_not_share": r"\b(do not share|never share|no (?:otp|pin|password)(?: or (?:otp|pin|password))* (?:is )?required|(?:otp|pin|password) is not required|not share (?:your )?(?:otp|pin|password)|keep (?:your )?(?:otp|pin) (?:private|confidential))\b",
    "thank_you": r"\b(thank you|thanks for your order|reminder:)\b",
}

MALICIOUS_CONTEXT_PATTERNS = {
    "credential_request": r"\b(share (?:your )?(?:otp|pin|password)|send (?:your )?(?:otp|pin)|verify (?:your )?(?:otp|pin|account)|enter (?:your )?(?:otp|pin|password)|provide (?:your )?(?:otp|pin|password))\b",
    "account_threat": r"\b(account (?:is |will be )?(?:blocked|suspended|closed)|wallet is frozen|security alert|unusual activity)\b",
    "urgent_action": r"\b(urgent|immediately|act now|within 24 hours|expires today|final warning)\b",
    "payment_or_fee": r"\b(pay (?:a )?(?:processing )?fee|send advance fee|registration fee|claim (?:your )?(?:reward|prize)|processing fee)\b",
    "link_action": r"\b(click|tap|open|visit|update|confirm)\b.{0,100}(?:https?://|www\.|\.click|\.top|\.xyz)",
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

    context = contextual_analysis(text)
    features["safe_context_score"] = context["safe_context_score"]
    features["malicious_context_score"] = context["malicious_context_score"]
    features["safe_context_count"] = len(context["safe_evidence"])
    features["malicious_context_count"] = len(context["malicious_evidence"])

    return features


def suspicious_phrases(text):
    text = str(text or "")
    context = contextual_analysis(text)
    if context["safe_context_score"] >= 40 and context["malicious_context_score"] == 0:
        return []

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


def contextual_analysis(text):
    text = str(text or "")
    safe_evidence = []
    malicious_evidence = []
    for label, pattern in SAFE_CONTEXT_PATTERNS.items():
        if re.search(pattern, text, re.I | re.S):
            safe_evidence.append(label)
    for label, pattern in MALICIOUS_CONTEXT_PATTERNS.items():
        if re.search(pattern, text, re.I | re.S):
            malicious_evidence.append(label)

    safe_score = min(100, len(safe_evidence) * 24)
    malicious_score = min(100, len(malicious_evidence) * 26)
    if "do_not_share" in safe_evidence:
        safe_score = min(100, safe_score + 20)

    return {
        "safe_evidence": safe_evidence,
        "malicious_evidence": malicious_evidence,
        "safe_context_score": safe_score,
        "malicious_context_score": malicious_score,
    }


class FeatureExtractor:
    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return [extract_features(text) for text in X]
