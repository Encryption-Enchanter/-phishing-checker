import re
from urllib.parse import urlparse

def check_url(url):
    print(f"\n🔍 Analizam: {url}\n")
    score = 0
    reasons = []

    if not url.startswith("http"):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower()

    # 1. IP in loc de domeniu = suspect
    if re.match(r"^\d+\.\d+\.\d+\.\d+", domain):
        score += 30
        reasons.append("⚠️ Foloseste IP in loc de nume domeniu - tipic phishing")

    # 2. HTTP in loc de HTTPS
    if parsed.scheme == "http":
        score += 15
        reasons.append("⚠️ Foloseste HTTP nesecurizat, nu HTTPS")

    # 3. Prea multe subdomenii
    if domain.count(".") > 3:
        score += 20
        reasons.append("⚠️ Prea multe subdomenii - incearca sa te pacaleasca")

    # 4. Imita branduri cunoscute
    brands = ["facebook", "google", "paypal", "amazon", "apple", "netflix", "instagram"]
    for brand in brands:
        if brand in domain and not domain.endswith(brand + ".com"):
            score += 30
            reasons.append(f"⚠️ Incearca sa imite {brand} - domeniu fals!")

    # 5. Cuvinte suspecte
    suspicious = ["verify", "login", "secure", "account", "update", "free", "win"]
    for word in suspicious:
        if word in domain:
            score += 10
            reasons.append(f"⚠️ Contine cuvantul suspect '{word}'")

    # 6. Caractere ciudate
    if "@" in url or "-" in domain and len(domain) > 30:
        score += 10
        reasons.append("⚠️ Caractere suspecte in URL")

    print("--- REZULTAT ---")
    for r in reasons:
        print(r)
    
    print(f"\n📊 Scor de risc: {score}/100")
    if score >= 50:
        print("🚨 PERICOL! NU DA CLICK! E foarte probabil PHISHING!")
    elif score >= 20:
        print("🟡 ATENTIE! Link suspect, verifica de 2 ori!")
    else:
        print("✅ Pare SIGUR, dar tot fii atent!")

def main():
    print("🎣 PHISHING CHECKER - Encryption Enchanter")
    print("=" * 45)
    print("Verifica un link inainte sa dai click!")
    url = input("\nLipește linkul aici: ")
    check_url(url)

if __name__ == "__main__":
    main()
