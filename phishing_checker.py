#!/usr/bin/env python3
"""
Phishing Checker v2 — explainable, local-only phishing risk analysis.

Analyses URLs and SMS/email message text for known phishing signals:
typosquatting (including Romanian banks, couriers, ANAF, eMAG, OLX),
combosquatting, homograph/punycode tricks, IP hosts, @/userinfo tricks,
URL shorteners, suspicious TLDs/ports/words, and message-text red flags
(false urgency, blocked-account threats, requests for codes/passwords).

IMPORTANT: this tool NEVER visits, fetches, or resolves the suspect URL.
All analysis is purely local, on the text you give it.

The score is a heuristic, capped at 100, with a reason for every signal.
A low score means "no suspicious signals found" — never "safe guaranteed".
Always verify through official channels (type the address yourself, use the
official app, call the number on your card).

Usage:
    python3 phishing_checker.py https://example.com
    python3 phishing_checker.py https://paypa1-secure-login.example/verify
    python3 phishing_checker.py --text "ANAF: cont blocat, introduceti codul..."
    python3 phishing_checker.py --json https://bit.ly/example

Exit codes: 0 = low risk, 1 = medium risk, 2 = high risk (worst result wins).
"""

import argparse
import ipaddress
import json
import re
import sys
import unicodedata
from urllib.parse import unquote, urlparse

# --------------------------------------------------------------------------
# Brand knowledge: token -> legitimate registrable domains.
# A domain on the allowlist is never flagged for impersonating that brand,
# so google.ro, paypal.me and emag.ro stay clean.
# --------------------------------------------------------------------------
BRANDS = {
    # Global
    "paypal": {"paypal.com", "paypal.me"},
    "google": {"google.com", "google.ro", "google.co.uk", "google.de",
               "google.fr", "google.it", "google.es", "youtube.com",
               "gmail.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "amazon": {"amazon.com", "amazon.de", "amazon.co.uk", "amazon.fr",
               "amazon.it", "amazon.es"},
    "apple": {"apple.com", "icloud.com"},
    "netflix": {"netflix.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    # Romanian banks
    "bcr": {"bcr.ro"},
    "brd": {"brd.ro"},
    "bancatransilvania": {"bancatransilvania.ro", "bt.ro"},
    "ing": {"ing.ro", "ing.com"},
    "raiffeisen": {"raiffeisen.ro", "raiffeisenbank.ro"},
    "cec": {"cec.ro", "cecbank.ro"},
    # Romanian couriers / institutions / shops
    "fancourier": {"fancourier.ro"},
    "sameday": {"sameday.ro"},
    "dpd": {"dpd.ro", "dpd.com"},
    "cargus": {"cargus.ro"},
    "anaf": {"anaf.ro"},
    "emag": {"emag.ro", "emag.bg", "emag.hu"},
    "olx": {"olx.ro", "olx.pl", "olx.ua", "olx.bg", "olx.pt"},
}

LEGIT_DOMAINS = set().union(*BRANDS.values())

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly",
    "is.gd", "v.gd", "ow.ly", "buff.ly", "shorturl.at", "rebrand.ly",
    "bl.ink", "short.io", "s.id", "qr.ae", "yourls.org",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "work", "buzz", "gq",
    "tk", "ml", "cf", "ga", "icu", "cyou", "sbs", "rest", "quest",
    "bond", "monster", "live", "online", "site", "fun", "hair",
}

# Two-label public suffixes we care about for registrable-domain splitting.
TWO_LABEL_SUFFIXES = {"co.uk", "org.uk", "com.ro", "co.jp", "com.br",
                      "com.au", "co.nz", "com.tr"}

SUSPICIOUS_WORDS = {
    # English
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "security", "account", "update", "confirm", "password", "banking",
    "wallet", "unlock", "suspended", "limited", "urgent", "auth",
    "credential", "credentials", "billing", "refund", "payment", "pay",
    "parcel", "delivery", "tracking", "customs", "fee", "prize",
    "winner", "free", "bonus", "alert", "blocked", "restore", "recover",
    # Romanian (diacritic-free forms; input is normalised the same way)
    "autentificare", "verificare", "verifica", "cont", "blocat",
    "plata", "plateste", "colet", "livrare", "taxa", "taxe",
    "actualizare", "actualizeaza", "parola", "cod", "confirmare",
    "securitate", "suspendat", "urgent", "premiu", "castigator",
    "rambursare", "vama", "factura", "restanta",
}

# Cyrillic / Greek letters that look like Latin ones (homograph attacks).
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "ο": "o", "α": "a", "е": "e", "ρ": "p", "τ": "t", "υ": "u",
    "ν": "v", "κ": "k", "χ": "x", "ω": "w", "ß": "b",
}

LEET = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
        "@": "a", "$": "s"}


def strip_diacritics(text):
    """Lowercase + remove diacritics, so Romanian text matches keywords."""
    decomposed = unicodedata.normalize("NFKD", text.lower())
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def levenshtein(a, b):
    """Classic edit distance, no dependencies."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,          # deletion
                current[j - 1] + 1,       # insertion
                previous[j - 1] + (ca != cb),  # substitution
            ))
        previous = current
    return previous[-1]


def registrable_domain(host):
    """Best-effort registrable domain (eTLD+1) without a public-suffix list."""
    labels = [p for p in host.split(".") if p]
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in TWO_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def verdict_for(score):
    if score >= 60:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


VERDICT_TEXT = {
    "low": "LOW RISK — no suspicious signals found (not a guarantee of safety)",
    "medium": "MEDIUM RISK — suspicious signals found, verify before trusting",
    "high": "HIGH RISK — strong phishing signals, do not enter any data",
}


class Result:
    def __init__(self, kind, value):
        self.kind = kind
        self.value = value
        self.signals = []   # list of {code, weight, reason}
        self.notes = []
        self.links = []     # sub-results for text mode

    def add(self, code, weight, reason):
        self.signals.append({"code": code, "weight": weight, "reason": reason})

    @property
    def score(self):
        return min(100, sum(s["weight"] for s in self.signals))

    @property
    def verdict(self):
        return verdict_for(self.score)

    def to_dict(self):
        data = {
            "input": self.value,
            "type": self.kind,
            "score": self.score,
            "verdict": self.verdict,
            "verdict_text": VERDICT_TEXT[self.verdict],
            "signals": self.signals,
            "notes": self.notes,
        }
        if self.links:
            data["links"] = [link.to_dict() for link in self.links]
        return data


# --------------------------------------------------------------------------
# URL analysis
# --------------------------------------------------------------------------
def _brand_signals(result, host, reg_domain, subdomain, path):
    """Typosquat / combosquat / impersonation / brand-in-subdomain-or-path."""
    if reg_domain in LEGIT_DOMAINS:
        return  # allowlisted: google.ro, paypal.me, emag.ro stay clean

    reg_label = reg_domain.split(".")[0]
    domain_tokens = [t for t in re.split(r"[-_.]", host) if t]
    reg_tokens = [t for t in re.split(r"[-_]", reg_label) if t]
    subdomain_tokens = [t for t in re.split(r"[-_.]", subdomain) if t]
    path_tokens = [t for t in re.split(r"[^a-z0-9]+", path.lower()) if t]

    best = {}  # brand -> (weight, code, reason); keep strongest per brand

    def offer(brand, weight, code, reason):
        if brand not in best or weight > best[brand][0]:
            best[brand] = (weight, code, reason)

    for brand in BRANDS:
        # Exact brand as the registrable label, but not a legit domain:
        # paypal.xyz, anaf-secure... handled below; paypal-xyz.com here.
        if reg_label == brand:
            offer(brand, 45, "brand_impersonation",
                  f"Domain uses the brand name '{brand}' but is not an "
                  f"official {brand} domain")
        # Combosquatting: brand token + other words in the domain.
        if brand in reg_tokens and len(reg_tokens) > 1:
            offer(brand, 50, "combosquatting",
                  f"Combosquatting: brand '{brand}' combined with other "
                  f"words in the domain '{reg_domain}'")
        # Brand embedded inside a longer label: paypalsecure.com
        if len(brand) >= 5 and brand in reg_label and reg_label != brand:
            offer(brand, 50, "combosquatting",
                  f"Brand '{brand}' embedded in the domain label "
                  f"'{reg_label}' (not an official domain)")
        # Typosquatting via edit distance / leet substitution.
        if len(brand) >= 4:
            for token in set(reg_tokens + [reg_label]):
                if token == brand or len(token) < 4:
                    continue
                leet = "".join(LEET.get(c, c) for c in token)
                if leet == brand:
                    offer(brand, 55, "typosquatting",
                          f"Typosquatting: '{token}' imitates '{brand}' "
                          f"with lookalike characters")
                    continue
                distance = levenshtein(token, brand)
                threshold = 2 if len(brand) >= 7 else 1
                if 0 < distance <= threshold and abs(len(token) - len(brand)) <= 2:
                    offer(brand, 55, "typosquatting",
                          f"Typosquatting: '{token}' is {distance} edit(s) "
                          f"away from the brand '{brand}'")
        # Brand in subdomain: paypal.evil.example
        if brand in subdomain_tokens:
            offer(brand, 45, "brand_in_subdomain",
                  f"Brand '{brand}' appears in the subdomain, but the real "
                  f"domain is '{reg_domain}'")
        # Brand in path: evil.example/paypal/login
        if brand in path_tokens:
            offer(brand, 15, "brand_in_path",
                  f"Brand '{brand}' appears in the URL path of an "
                  f"unrelated domain")

    for weight, code, reason in best.values():
        result.add(code, weight, reason)


def analyze_url(raw_url):
    """Analyse one URL locally. Never fetches or resolves it."""
    result = Result("url", raw_url)
    url = raw_url.strip()

    # Dangerous schemes first (no host to parse).
    lowered = url.lower()
    for scheme in ("javascript:", "data:", "vbscript:", "file:"):
        if lowered.startswith(scheme):
            result.add("dangerous_scheme", 60,
                       f"Dangerous scheme '{scheme}' — not a normal web link")
            return result

    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url))
    if not has_scheme:
        result.notes.append(
            "No scheme given; analysed as a bare domain without an "
            "unfair HTTP penalty.")
        url = "https://" + url

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        result.add("unparseable", 30, "Could not extract a host from the URL")
        return result

    reg_domain = registrable_domain(host)
    labels = host.split(".")
    reg_labels = reg_domain.split(".")
    subdomain = ".".join(labels[:-len(reg_labels)]) if len(labels) > len(reg_labels) else ""
    path = unquote(parsed.path or "")

    # Scheme
    if has_scheme and parsed.scheme.lower() == "http":
        result.add("http", 10,
                   "Plain HTTP — data is not encrypted; legitimate login "
                   "pages use HTTPS")

    # IP host
    try:
        ipaddress.ip_address(host)
        result.add("ip_host", 30,
                   f"Host is a raw IP address ({host}) instead of a domain name")
    except ValueError:
        pass

    # @ / userinfo trick: https://google.com@evil.example/
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        result.add("userinfo_trick", 30,
                   "URL contains '@' / credentials before the host — the "
                   "text before '@' is decoration, the real host follows it")

    # Punycode / homograph
    if any(label.startswith("xn--") for label in labels):
        result.add("punycode", 25,
                   "Punycode domain (xn--) — often used to imitate a known "
                   "brand with lookalike Unicode letters")
    confusable = [c for c in host if c in CONFUSABLES]
    scripts = set()
    for c in host:
        if "a" <= c <= "z":
            scripts.add("latin")
        elif "\u0400" <= c <= "\u04ff":
            scripts.add("cyrillic")
        elif "\u0370" <= c <= "\u03ff":
            scripts.add("greek")
    if confusable:
        result.add("homograph", 50,
                   "Homograph attack: the domain contains lookalike "
                   f"Unicode letters ({''.join(sorted(set(confusable)))}) "
                   "that imitate Latin characters")
    elif len(scripts) > 1:
        result.add("mixed_scripts", 35,
                   f"Domain mixes writing systems ({', '.join(sorted(scripts))})"
                   " — a classic homograph trick")

    # Shortener: destination is hidden.
    if reg_domain in SHORTENERS:
        result.add("shortener", 20,
                   f"URL shortener ({reg_domain}) — the real destination "
                   "is hidden until you click")

    # Suspicious TLD
    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS and reg_domain not in LEGIT_DOMAINS:
        result.add("suspicious_tld", 15,
                   f"Top-level domain '.{tld}' is frequently abused for "
                   "throwaway phishing sites")

    # Unusual port
    try:
        port = parsed.port
    except ValueError:
        port = None
        result.add("bad_port", 15, "URL contains an invalid port number")
    if port and port not in (80, 443):
        result.add("unusual_port", 15,
                   f"Unusual port {port} — legitimate sites rarely ask "
                   "you to log in on a custom port")

    # Excessive subdomains
    sub_count = len([s for s in subdomain.split(".") if s and s != "www"])
    if sub_count >= 3:
        result.add("many_subdomains", 20,
                   f"{sub_count} subdomains — used to bury the real domain "
                   "and fake a trusted name")
    elif sub_count == 2:
        result.add("many_subdomains", 10,
                   "Two subdomains — check that the real domain is the "
                   "one you expect")

    # Brand abuse (typosquat / combosquat / impersonation)
    _brand_signals(result, host, reg_domain, subdomain, path)

    # Suspicious words in domain and path
    if reg_domain not in LEGIT_DOMAINS:
        domain_words = [t for t in re.split(r"[-_.]", strip_diacritics(host))
                        if t in SUSPICIOUS_WORDS]
        if domain_words:
            weight = min(24, 8 * len(set(domain_words)))
            result.add("suspicious_words_domain", weight,
                       "Suspicious word(s) in the domain: "
                       + ", ".join(sorted(set(domain_words))))
    path_words = [t for t in re.split(r"[^a-z0-9]+", strip_diacritics(path))
                  if t in SUSPICIOUS_WORDS]
    if path_words and reg_domain not in LEGIT_DOMAINS:
        weight = min(18, 6 * len(set(path_words)))
        result.add("suspicious_words_path", weight,
                   "Suspicious word(s) in the path: "
                   + ", ".join(sorted(set(path_words))))

    # Shape signals
    if len(raw_url) > 200:
        result.add("long_url", 15, f"Very long URL ({len(raw_url)} characters)")
    elif len(raw_url) > 100:
        result.add("long_url", 10, f"Long URL ({len(raw_url)} characters)")
    if host.count("-") >= 3:
        result.add("many_hyphens", 10,
                   "Many hyphens in the domain — typical of throwaway "
                   "lookalike domains")
    if "%" in (parsed.path or "") and re.search(r"%[0-9a-fA-F]{2}", parsed.path):
        result.add("encoded_path", 5,
                   "Percent-encoded characters in the path can hide the "
                   "real destination words")

    return result


# --------------------------------------------------------------------------
# SMS / email text analysis
# --------------------------------------------------------------------------
TEXT_SIGNALS = [
    ("false_urgency", 20,
     [r"\burgent\b", r"\bimmediately\b", r"within 24 hours", r"act now",
      r"expires? (today|soon)", r"last chance",
      r"\burgent\b", r"imediat", r"in 24 de ore", r"in 24h",
      r"expira (azi|curand)", r"ultima sansa", r"actionati acum"],
     "False urgency — pressure to act before you can think or verify"),
    ("account_blocked", 25,
     [r"account (has been )?(blocked|suspended|locked|limited|closed)",
      r"cont(ul)? (dvs\.? )?(a fost )?(blocat|suspendat|inchis|limitat)",
      r"card(ul)? (a fost )?(blocat|suspendat)",
      r"access (has been )?(suspended|blocked)"],
     "Blocked/suspended account threat — a classic phishing hook"),
    ("asks_for_secrets", 35,
     [r"(enter|introduceti|introdu|trimite|send|confirm|confirmati).{0,40}"
      r"(code|cod|password|parola|pin|cvv|otp|card)",
      r"(codul|cod|parola|pin-ul|cvv).{0,30}(sms|primit|de verificare)",
      r"verification code", r"cod de verificare",
      r"datele cardului", r"card details", r"full card number"],
     "Asks for a code, password, PIN or card data — legitimate "
     "institutions never ask for these by SMS/email/link"),
    ("prize_lottery", 25,
     [r"you (have )?won", r"prize", r"lottery", r"gift card",
      r"ati castigat", r"premiu", r"loterie", r"castigator"],
     "Prize/lottery bait — you cannot win a contest you never entered"),
    ("payment_pressure", 20,
     [r"(pay|plateste|platiti|achita).{0,30}(fee|taxa|suma|lei|eur|ron)",
      r"customs fee", r"taxa vamala", r"taxa de livrare",
      r"delivery fee", r"small fee", r"suma restanta", r"outstanding (fee|payment)"],
     "Small payment/fee pressure — the 'pay a tiny fee' card-harvest trick"),
    ("legal_threat", 15,
     [r"legal action", r"court", r"fine", r"penalty",
      r"actiune in instanta", r"amenda", r"executare silita",
      r"dosar penal", r"politie"],
     "Legal/fine threat — fear is used to stop you verifying"),
    ("attachment_red_flag", 25,
     [r"\.(exe|scr|bat|cmd|js|vbs|jar|msi|html?|zip|rar)\b",
      r"(deschideti|open|download|descarcati).{0,30}(atasament|attachment|fisier|file)"],
     "Dangerous attachment mentioned (.exe/.scr/.zip/.html or similar)"),
    ("generic_greeting", 5,
     [r"dear (customer|client|user)", r"stimate client",
      r"drag(a)? client", r"dear valued"],
     "Generic greeting instead of your name"),
]

URL_IN_TEXT = re.compile(
    r"(https?://[^\s<>'\"]+|www\.[^\s<>'\"]+)", re.IGNORECASE)


def analyze_text(text):
    """Analyse SMS/email message text locally, including any links in it."""
    result = Result("text", text)
    normalised = strip_diacritics(text)

    for code, weight, patterns, reason in TEXT_SIGNALS:
        if any(re.search(p, normalised) for p in patterns):
            result.add(code, weight, reason)

    # Sender impersonation: brand mentioned + call to action / link.
    mentioned = [b for b in BRANDS
                 if re.search(r"\b" + re.escape(b) + r"\b", normalised)]
    links = URL_IN_TEXT.findall(text)
    if mentioned and (links or re.search(
            r"accesati|click|apasati|verificati|confirm|login|autentific",
            normalised)):
        result.add("sender_impersonation", 20,
                   "Message invokes a trusted brand ("
                   + ", ".join(sorted(set(mentioned))[:4])
                   + ") and pushes you to act via a link — verify the "
                     "sender through official channels")

    # Analyse every extracted link; the worst link contributes half its
    # score (the message signals already count the social engineering).
    worst = 0
    for link in links:
        link_result = analyze_url(link.rstrip(".,);]"))
        result.links.append(link_result)
        worst = max(worst, link_result.score)
    if worst:
        result.add("link_risk", round(worst / 2),
                   f"Link inside the message scores {worst}/100 on its own")

    if not links and result.signals:
        result.notes.append(
            "No link found in the text; scored on message wording only.")
    return result


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def print_result(result):
    label = "URL" if result.kind == "url" else "TEXT"
    print(f"\n[{label}] {result.value}")
    print(f"Score: {result.score}/100 — {VERDICT_TEXT[result.verdict]}")
    if result.signals:
        for signal in sorted(result.signals, key=lambda s: -s["weight"]):
            print(f"  +{signal['weight']:>3}  {signal['reason']}")
    else:
        print("  No suspicious signals found. Still verify through "
              "official channels — this is a heuristic, not a guarantee.")
    for note in result.notes:
        print(f"  note: {note}")
    for link in result.links:
        print(f"  link: {link.value} -> {link.score}/100 "
              f"({link.verdict} risk)")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Phishing Checker v2 — local, explainable phishing "
                    "risk analysis for URLs and SMS/email text. "
                    "Never visits the suspect URL.",
        epilog="Examples:\n"
               "  phishing_checker.py https://www.emag.ro\n"
               "  phishing_checker.py https://paypa1-secure-login.example/verify\n"
               "  phishing_checker.py --text \"ANAF: cont blocat, "
               "introduceti codul primit prin SMS\"\n"
               "  phishing_checker.py --json https://bit.ly/example\n"
               "Exit codes: 0 low, 1 medium, 2 high risk.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("urls", nargs="*", help="URL(s) to analyse")
    parser.add_argument("--text", help="SMS/email message text to analyse")
    parser.add_argument("--json", action="store_true",
                        help="output JSON instead of text")
    args = parser.parse_args(argv)

    if not args.urls and not args.text:
        parser.print_help()
        return 2

    results = [analyze_url(u) for u in args.urls]
    if args.text:
        results.append(analyze_text(args.text))

    if args.json:
        print(json.dumps({"results": [r.to_dict() for r in results]},
                         indent=2, ensure_ascii=False))
    else:
        for result in results:
            print_result(result)
        print("\nReminder: never enter codes, passwords or card data "
              "from a link in a message. Open the official app/site "
              "yourself or call the number on your card.")

    worst = max((r.verdict for r in results),
                key=lambda v: {"low": 0, "medium": 1, "high": 2}[v])
    return {"low": 0, "medium": 1, "high": 2}[worst]


if __name__ == "__main__":
    sys.exit(main())
