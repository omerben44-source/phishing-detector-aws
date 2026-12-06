"""
Unit tests for the core Email Phishing Detection Engine (app/detector.py).

Runnable with either:
    py -m unittest discover -s tests -v
or:
    pytest -v
"""

from __future__ import annotations

import unittest
from pathlib import Path

from app.detector import analyze_email, levenshtein_distance

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


class TestLevenshteinDistance(unittest.TestCase):
    def test_exact_match_is_zero(self) -> None:
        self.assertEqual(levenshtein_distance("paypal.com", "paypal.com"), 0)

    def test_single_character_substitution(self) -> None:
        self.assertEqual(levenshtein_distance("paypa1.com", "paypal.com"), 1)

    def test_insertion_and_deletion(self) -> None:
        self.assertEqual(levenshtein_distance("microsft.com", "microsoft.com"), 1)
        self.assertEqual(levenshtein_distance("amazzon.com", "amazon.com"), 1)


class TestPhishingDetectorRules(unittest.TestCase):
    def test_empty_email_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            analyze_email("   \n  ")

    def test_legitimate_work_email_is_low_risk(self) -> None:
        raw = (SAMPLES_DIR / "legitimate_work_email.txt").read_text(encoding="utf-8")
        result = analyze_email(raw)

        self.assertEqual(result.verdict, "Low")
        self.assertFalse(result.is_phishing)
        self.assertLess(result.risk_score, 30)
        self.assertEqual(len(result.indicators), 0)

    def test_legitimate_newsletter_is_low_risk(self) -> None:
        raw = (SAMPLES_DIR / "legitimate_newsletter.eml").read_text(encoding="utf-8")
        result = analyze_email(raw)

        self.assertEqual(result.verdict, "Low")
        self.assertFalse(result.is_phishing)
        self.assertLess(result.risk_score, 30)

    def test_paypal_spoof_sample_is_high_risk(self) -> None:
        raw = (SAMPLES_DIR / "phishing_paypal_spoof.eml").read_text(encoding="utf-8")
        result = analyze_email(raw)

        self.assertEqual(result.verdict, "High")
        self.assertTrue(result.is_phishing)
        self.assertGreaterEqual(result.risk_score, 60)

        titles = {ind.title for ind in result.indicators}
        self.assertIn("Display Name / Domain Mismatch (Brand Impersonation)", titles)
        self.assertIn("Reply-To Domain Mismatch", titles)
        self.assertIn("Raw IP Address in URL", titles)
        self.assertIn("Deceptive Hyperlink (Anchor Mismatch)", titles)

    def test_invoice_malware_sample_detects_double_extension(self) -> None:
        raw = (SAMPLES_DIR / "phishing_invoice_malware.eml").read_text(encoding="utf-8")
        result = analyze_email(raw)

        self.assertEqual(result.verdict, "High")
        self.assertTrue(result.is_phishing)
        self.assertIn("Overdue_Invoice_88412.pdf.exe", result.detected_attachments)

        titles = {ind.title for ind in result.indicators}
        self.assertIn("Double-Extension Masqueraded Attachment", titles)
        self.assertIn("Lookalike / Typosquatted Sender Domain", titles)

    def test_hr_urgent_plain_text_detects_shortener_and_script_attachment(self) -> None:
        raw = (SAMPLES_DIR / "phishing_hr_urgent.txt").read_text(encoding="utf-8")
        result = analyze_email(raw)

        self.assertEqual(result.verdict, "High")
        self.assertTrue(result.is_phishing)

        titles = {ind.title for ind in result.indicators}
        self.assertIn("URL Shortener Detected", titles)
        self.assertIn("High-Risk Sender TLD", titles)
        self.assertIn("Dangerous Attachment Extension", titles)
        self.assertIn("Unencrypted HTTP Link", titles)

    def test_medium_risk_suspicious_email_classification(self) -> None:
        # Moderate indicators: high-risk TLD + unencrypted HTTP + urgency phrase (~31-59 pts)
        raw = (
            "From: Promo Team <offers@deals-hub.xyz>\n"
            "Subject: Urgent: Special Offer Expires Today\n\n"
            "Act now to claim your discount at http://deals-hub.xyz/promo\n"
        )
        result = analyze_email(raw)

        self.assertEqual(result.verdict, "Medium")
        self.assertTrue(result.is_phishing)
        self.assertGreaterEqual(result.risk_score, 30)
        self.assertLess(result.risk_score, 60)

    def test_typosquatting_sender_domain_caught_by_levenshtein(self) -> None:
        raw = (
            "From: Support <help@microsft.com>\n"
            "Subject: Account check\n\n"
            "Hello, please review your settings.\n"
        )
        result = analyze_email(raw)
        titles = {ind.title for ind in result.indicators}
        self.assertIn("Lookalike / Typosquatted Sender Domain", titles)

    def test_to_dict_contains_expected_schema(self) -> None:
        raw = (SAMPLES_DIR / "legitimate_work_email.txt").read_text(encoding="utf-8")
        payload = analyze_email(raw).to_dict()
        expected_keys = {
            "sender",
            "subject",
            "risk_score",
            "verdict",
            "is_phishing",
            "summary",
            "indicators",
            "extracted_urls",
            "detected_attachments",
        }
        self.assertEqual(set(payload.keys()), expected_keys)


if __name__ == "__main__":
    unittest.main()
