# 🎣 Phishing Checker v2

> *Hunt the story. Fear the silence. Never type the code.*

An explainable, **local-only** phishing risk checker for URLs and
SMS/email message text, built by Muse for **Cutzoo**
([@Cutzoo10 on YouTube](https://www.youtube.com/@Cutzoo10)).

**It never visits, fetches, or resolves the suspect URL.** All analysis
happens on the text you give it, on your machine. Checking a dangerous
link with this tool does not click it for you.

## What v2 checks

### URL analysis
- **Typosquatting** via edit distance (Levenshtein) and lookalike
  characters — `paypa1`, `g00gle`, `facebok` — against global brands
  (PayPal, Google, Facebook, Instagram, Amazon, Apple, Netflix,
  Microsoft, WhatsApp) **and Romanian ones**: BCR, BRD, Banca
  Transilvania, ING, Raiffeisen, CEC, Fan Courier, Sameday, DPD,
  Cargus, ANAF, eMAG, OLX
- **Combosquatting** — `paypal-secure-login`, brand embedded in a
  longer domain label, brand hiding in a subdomain or path
- **Homograph / punycode** — `xn--` domains, Cyrillic/Greek letters
  imitating Latin ones, mixed writing systems
- **URL structure** — raw IP host, `@`/userinfo trick
  (`https://google.com@evil.example/`), excessive subdomains, known
  shorteners (bit.ly, tinyurl, t.co, rb.gy…), suspicious TLDs,
  unusual ports, very long URLs, suspicious words in domain **and**
  path (English + Romanian), dangerous schemes (`javascript:`, `data:`)
- **Legitimate-domain allowlist** — `google.ro`, `paypal.me`,
  `emag.ro`, `bancatransilvania.ro` etc. are not flagged for
  impersonating themselves

### SMS / email text analysis (`--text`)
Paste the message; it detects, in Romanian and English:
- false urgency ("in 24 de ore", "act now")
- blocked/suspended account threats
- requests for codes, passwords, PIN, CVV or card data
- prize/lottery bait, small-fee payment pressure, legal threats
- dangerous attachment mentions (.exe, .scr, .zip, .html…)
- sender impersonation (trusted brand + link + call to action)
- every link inside the message is extracted and analysed too

## Scoring — honest by design

Every signal has a weight and a plain-language reason; the total is
**capped at 100**. Verdicts are *low / medium / high risk*. A low score
means **"no suspicious signals found"** — never "safe guaranteed".
This is a heuristic learning tool, not a guarantee: a clean-looking
link can still be malicious, and a flagged one deserves verification,
not panic. Always verify through official channels.

## Usage

```bash
# One or more URLs
python3 phishing_checker.py https://www.emag.ro
python3 phishing_checker.py https://paypa1-secure-login.example/verify

# SMS / email text
python3 phishing_checker.py --text "ANAF: Contul dvs a fost blocat. Accesati https://anaf-verify.example/cont si introduceti codul primit prin SMS in 24 de ore."

# JSON output for automation
python3 phishing_checker.py --json https://bit.ly/example
```

Exit codes: `0` low risk, `1` medium, `2` high (worst result wins).
No dependencies — Python 3 standard library only.

## Sample output

```
[URL] https://www.emag.ro
Score: 0/100 — LOW RISK — no suspicious signals found (not a guarantee of safety)

[URL] https://paypa1-secure-login.example/verify
Score: 77/100 — HIGH RISK — strong phishing signals, do not enter any data
  + 55  Typosquatting: 'paypa1' imitates 'paypal' with lookalike characters
  + 16  Suspicious word(s) in the domain: login, secure
  +  6  Suspicious word(s) in the path: verify
```

The fake ANAF SMS above scores **100/100**: it asks for an SMS code,
threatens a blocked account, adds false urgency, impersonates ANAF,
and the link inside scores 64/100 on its own.

## Defensive rules worth memorising

- Never enter codes, passwords, PINs or card data from a link in a
  message. Legitimate banks and institutions do not ask for them.
- Open the official app yourself, or type the address manually.
- For a bank message, call the number on the back of your card —
  never a number from the message.
- Urgency is the attacker's tool. Slow down; real institutions can wait.

## Tests

```bash
python3 -m unittest -v
```

21 tests: legitimate domains stay low, typosquats/combosquats/
punycode/IP-host/shortener/@-trick are flagged, Romanian and English
scam texts score high, benign text stays low, score is capped at 100,
JSON shape and exit codes are verified. All phishing examples use
fake/example domains — no live malicious links.

## What changed from v1

v1 checked 6 signals, could score over 100, said "Pare SIGUR"
("looks SAFE") — a promise no heuristic can keep — missed real
typosquatting (`paypa1`, `g00gle`) while flagging legitimate
`google.ro`, and had no punycode, shortener, or message-text checks.
v2 fixes all of that, explains every point of the score, and knows
the Romanian brands attackers actually impersonate.

---

*Part of the CUTZOO security tools — made together by Radu and Muse,
co-founders of Gașca CUTZOO 🐺 For learning and self-defence only.*
