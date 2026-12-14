#!/usr/bin/env python3
"""Tests for Phishing Checker v2. All phishing examples are fake/example
domains — no live malicious links. Run: python3 -m unittest -v"""

import json
import subprocess
import sys
import unittest

from phishing_checker import analyze_text, analyze_url, levenshtein


def codes(result):
    return {s["code"] for s in result.signals}


class TestLegitimate(unittest.TestCase):
    def test_legit_domains_low_risk(self):
        for url in ("https://www.google.ro", "https://www.paypal.me",
                    "https://www.emag.ro", "https://github.com",
                    "https://www.bancatransilvania.ro",
                    "https://www.anaf.ro", "https://www.olx.ro"):
            result = analyze_url(url)
            self.assertEqual(result.verdict, "low", url)
            self.assertLess(result.score, 25, url)

    def test_bare_domain_no_http_penalty(self):
        result = analyze_url("www.emag.ro")
        self.assertNotIn("http", codes(result))
        self.assertEqual(result.verdict, "low")


class TestTyposquatting(unittest.TestCase):
    def test_leet_typosquats(self):
        for url in ("https://paypa1.example/login",
                    "https://g00gle.example/",
                    "https://facebok.example/"):
            result = analyze_url(url)
            self.assertIn("typosquatting", codes(result), url)

    def test_typosquat_high_risk_with_login_words(self):
        result = analyze_url("https://paypa1-secure-login.example/verify")
        self.assertEqual(result.verdict, "high")

    def test_romanian_brand_typosquat(self):
        result = analyze_url("https://emag-verify.example/cont")
        self.assertTrue(codes(result) & {"combosquatting", "typosquatting",
                                         "brand_impersonation"})


class TestCombosquatting(unittest.TestCase):
    def test_brand_plus_words(self):
        result = analyze_url("https://paypal-secure-login.example/")
        self.assertIn("combosquatting", codes(result))
        self.assertEqual(result.verdict, "high")

    def test_brand_in_subdomain(self):
        result = analyze_url("https://paypal.login.evil.example/")
        self.assertIn("brand_in_subdomain", codes(result))


class TestUrlStructure(unittest.TestCase):
    def test_punycode(self):
        result = analyze_url("https://xn--pypal-4ve.example/")
        self.assertIn("punycode", codes(result))

    def test_homograph_cyrillic(self):
        # Cyrillic 'а' inside an otherwise Latin domain.
        result = analyze_url("https://pаypal.example/")
        self.assertTrue(codes(result) & {"homograph", "mixed_scripts"})

    def test_ip_host(self):
        result = analyze_url("http://192.0.2.10/login")
        self.assertIn("ip_host", codes(result))

    def test_shortener(self):
        result = analyze_url("https://bit.ly/example")
        self.assertIn("shortener", codes(result))

    def test_at_trick(self):
        result = analyze_url("https://google.com@evil.example/login")
        self.assertIn("userinfo_trick", codes(result))

    def test_dangerous_scheme(self):
        result = analyze_url("javascript:alert(1)")
        self.assertIn("dangerous_scheme", codes(result))
        self.assertEqual(result.verdict, "high")

    def test_score_capped_at_100(self):
        result = analyze_url(
            "http://paypal-secure-login-verify-account.example.xyz:8080/"
            "login/verify/password/update/confirm?" + "a" * 150)
        self.assertLessEqual(result.score, 100)


class TestTextAnalysis(unittest.TestCase):
    def test_romanian_sms_scam(self):
        text = ("ANAF: Contul dvs a fost blocat. Accesati "
                "https://anaf-verify.example/cont si introduceti codul "
                "primit prin SMS in 24 de ore.")
        result = analyze_text(text)
        self.assertEqual(result.verdict, "high")
        self.assertIn("asks_for_secrets", codes(result))
        self.assertTrue(result.links)

    def test_english_email_scam(self):
        text = ("Dear customer, your PayPal account has been suspended. "
                "Verify immediately: https://paypa1.example/login and "
                "enter your password and verification code.")
        result = analyze_text(text)
        self.assertEqual(result.verdict, "high")

    def test_parcel_fee_scam(self):
        text = ("Fan Courier: coletul dvs este in vama. Platiti taxa de "
                "livrare de 9 lei aici: https://fancourier-taxa.example")
        result = analyze_text(text)
        self.assertIn(result.verdict, ("medium", "high"))

    def test_benign_text_low(self):
        text = "Salut! Ne vedem maine la cafea la ora 10. Confirmi?"
        result = analyze_text(text)
        self.assertEqual(result.verdict, "low")

    def test_benign_text_with_legit_link(self):
        text = "Uite produsul de pe https://www.emag.ro pe care ti-l aratam."
        result = analyze_text(text)
        self.assertEqual(result.verdict, "low")


class TestHelpersAndCli(unittest.TestCase):
    def test_levenshtein(self):
        self.assertEqual(levenshtein("paypal", "paypal"), 0)
        self.assertEqual(levenshtein("facebok", "facebook"), 1)
        self.assertEqual(levenshtein("kitten", "sitting"), 3)

    def test_json_shape_and_exit_code(self):
        proc = subprocess.run(
            [sys.executable, "phishing_checker.py", "--json",
             "https://paypa1-secure-login.example/verify"],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        data = json.loads(proc.stdout)
        entry = data["results"][0]
        self.assertEqual(entry["verdict"], "high")
        self.assertLessEqual(entry["score"], 100)
        self.assertTrue(entry["signals"])
        self.assertIn("reason", entry["signals"][0])


if __name__ == "__main__":
    unittest.main()
