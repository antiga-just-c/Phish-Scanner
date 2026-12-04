# All modules/libraries was used are in here
import json
import re
import datetime
import joblib
import pandas as pd
from pathlib import Path
from urllib.parse import urlparse

# ==========================================
# 1. LOAD MODEL & FEATURE LIST
# ==========================================

PROJECT_DIR = Path(__file__).resolve().parent
MODEL_PATH = PROJECT_DIR / "models" / "random_forest_v3.joblib"
FEATURE_PATH = PROJECT_DIR / "dataset" / "processed" / "feature_columns.json"

model = joblib.load(MODEL_PATH)

with open(FEATURE_PATH, "r") as f:
    FEATURES = json.load(f)


# ==========================================
# 2. EXACT PHIUSIIL FEATURE EXTRACTOR
# ==========================================

def extract_url_features(url: str) -> dict:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.netloc

    # PhiUSIIL dataset normalizes bare domains with www.
    if not domain.startswith("www.") and domain.count(".") == 1:
        domain = "www." + domain
        url = f"{parsed.scheme}://{domain}{parsed.path}"
        if parsed.query:
            url += f"?{parsed.query}"

    # Strip trailing slash if root path only
    if url.endswith("/") and parsed.path == "/":
        url = url[:-1]

    # 1. Lengths (PhiUSIIL URLLength is len(url) - 1)
    url_length = max(1, len(url) - 1)
    domain_length = len(domain)

    # 2. Protocol & Domain properties
    is_https = 1 if parsed.scheme == "https" else 0
    clean_host = domain.split(":")[0]
    is_domain_ip = 1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", clean_host) else 0

    domain_parts = clean_host.split(".")
    no_of_sub_domain = max(0, len(domain_parts) - 2)
    tld_length = len(domain_parts[-1]) if len(domain_parts) > 1 else 0

    # 3. Body without scheme ("https://") for character counts
    body = url.split("://", 1)[-1]

    # Letters in URL body (excluding 'www' prefix if present, matching PhiUSIIL)
    body_for_letters = body[4:] if body.startswith("www.") else body
    no_of_letters = max(0, sum(c.isalpha() for c in body_for_letters) - 1)
    no_of_digits = sum(c.isdigit() for c in body)

    # 4. Specific & Other Special Characters
    no_of_equals = body.count("=")
    no_of_qmark = body.count("?")
    no_of_amp = body.count("&")

    # All non-alphanumeric chars in body, minus '=', '?', '&', and the 1 primary domain dot
    total_non_alnum = sum(not c.isalnum() for c in body)
    excluded_specific = no_of_equals + no_of_qmark + no_of_amp
    primary_dot = 1 if "." in clean_host else 0
    no_of_other_special = max(0, total_non_alnum - excluded_specific - primary_dot)

    # 5. Ratios (rounded to 3 decimals, using NoOfOtherSpecialCharsInURL for SpacialCharRatioInURL)
    letter_ratio = round(no_of_letters / url_length, 3)
    digit_ratio = round(no_of_digits / url_length, 3)
    special_char_ratio = round(no_of_other_special / url_length, 3)

    # 6. Obfuscation
    no_of_obfuscated = len(re.findall(r"%[0-9a-fA-F]{2}", body)) + body.count("@")
    has_obfuscation = 1 if no_of_obfuscated > 0 else 0
    obfuscation_ratio = round(no_of_obfuscated / url_length, 3)

    all_extracted = {
        "URLLength": url_length,
        "DomainLength": domain_length,
        "IsDomainIP": is_domain_ip,
        "TLDLength": tld_length,
        "NoOfSubDomain": no_of_sub_domain,
        "HasObfuscation": has_obfuscation,
        "NoOfObfuscatedChar": no_of_obfuscated,
        "ObfuscationRatio": obfuscation_ratio,
        "NoOfLettersInURL": no_of_letters,
        "LetterRatioInURL": letter_ratio,
        "NoOfDegitsInURL": no_of_digits,
        "DegitRatioInURL": digit_ratio,
        "NoOfEqualsInURL": no_of_equals,
        "NoOfQMarkInURL": no_of_qmark,
        "NoOfAmpersandInURL": no_of_amp,
        "NoOfOtherSpecialCharsInURL": no_of_other_special,
        "SpacialCharRatioInURL": special_char_ratio,
        "IsHTTPS": is_https,
    }

    return {col: all_extracted[col] for col in FEATURES}


# ==========================================
# 3. URL ANATOMY SPLITTER (FOR VISUAL BAR)
# ==========================================

def parse_url_anatomy(raw_url: str) -> dict:
    clean_url = raw_url.strip()
    if not clean_url.startswith(("http://", "https://")):
        clean_url = "https://" + clean_url

    parsed = urlparse(clean_url)
    protocol = f"{parsed.scheme}://"
    hostname = parsed.hostname or ""
    port = f":{parsed.port}" if parsed.port else ""

    # Check if IP address
    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname))

    if is_ip:
        subdomains = ""
        registered_domain = hostname + port
    else:
        parts = hostname.split(".")
        if len(parts) > 2:
            registered_domain = ".".join(parts[-2:]) + port
            subdomains = ".".join(parts[:-2]) + "."
        else:
            registered_domain = hostname + port
            subdomains = ""

    # Handle @-redirect userinfo prefix (e.g., paypal.com@evil-domain.xyz)
    if parsed.username:
        auth_prefix = parsed.username
        if parsed.password:
            auth_prefix += f":{parsed.password}"
        subdomains = f"{auth_prefix}@" + subdomains

    path_query = parsed.path or ""
    if parsed.query:
        path_query += f"?{parsed.query}"
    if parsed.fragment:
        path_query += f"#{parsed.fragment}"

    return {
        "protocol": protocol,
        "subdomains": subdomains,
        "registered_domain": registered_domain,
        "path_query": path_query,
    }


# ==========================================
# 4. PREDICTION FUNCTION
# ==========================================

def predict_url(url: str) -> dict:
    features_dict = extract_url_features(url)
    input_df = pd.DataFrame([features_dict])

    prediction = int(model.predict(input_df)[0])
    probabilities = model.predict_proba(input_df)[0]

    classes = list(model.classes_)
    phishing_prob = float(probabilities[classes.index(0)] * 100)
    legit_prob = float(probabilities[classes.index(1)] * 100)

    label = "PHISHING" if prediction == 0 else "LEGITIMATE"
    confidence = phishing_prob if prediction == 0 else legit_prob
    risk_score = round(phishing_prob)  # 0 (Safe) to 100 (High Risk)

    if risk_score >= 70:
        risk_level = "High risk"
    elif risk_score >= 35:
        risk_level = "Medium risk"
    else:
        risk_level = "Low risk"

    return {
        "url": url,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "model_version": "RF-v3",
        "prediction": prediction,
        "label": label,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "confidence": round(confidence, 2),
        "phishing_prob": round(phishing_prob, 2),
        "legit_prob": round(legit_prob, 2),
        "indicators": {
            "is_https": bool(features_dict.get("IsHTTPS", 0)),
            "has_obfuscation": bool(features_dict.get("HasObfuscation", 0)),
            "subdomains": int(features_dict.get("NoOfSubDomain", 0)),
        },
        "anatomy": parse_url_anatomy(url),
        "features": features_dict,
    }