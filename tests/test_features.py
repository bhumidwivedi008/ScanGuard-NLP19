import unittest
from scanguard.features import extract_features, suspicious_phrases
from scanguard.intelligence import detect_unicode_obfuscation, hinglish_analysis, analyze_urls


class FeatureTests(unittest.TestCase):
    def test_url_and_keyword(self):
        f = extract_features("URGENT verify OTP at http://192.168.1.2/login")
        self.assertGreaterEqual(f["url_count"], 1)
        self.assertGreaterEqual(f["ip_url_count"], 1)
        self.assertGreaterEqual(f["urgent_count"], 1)

    def test_phrase_detection(self):
        hits = suspicious_phrases("Click now to verify your OTP: https://fake.xyz")
        self.assertTrue(any(x["category"] == "credential" for x in hits))
        self.assertTrue(any(x["category"] == "url" for x in hits))

    def test_hinglish_detection(self):
        analysis = hinglish_analysis("Aapka account band ho gaya hai, turant OTP verify karo")
        self.assertTrue(analysis["likely_hinglish"])
        self.assertIn("turant", analysis["hinglish_terms"])

    def test_unicode_obfuscation_detection(self):
        normalized, signals = detect_unicode_obfuscation("verify\u200b your account")
        self.assertNotIn("\u200b", normalized)
        self.assertTrue(any(x["type"] == "zero_width_characters" for x in signals))

    def test_url_intelligence_is_real_and_safe(self):
        result = analyze_urls("Please visit https://example.com")
        self.assertEqual(result["url_count"], 1)
        self.assertIn(result["threat_intelligence"]["status"], {"configured", "not_configured"})

    def test_legitimate_banking_context(self):
        from scanguard.predict import predict_text
        from scanguard.app import app
        result = predict_text("Your monthly bank statement is available in the official mobile application. No action is required.")
        self.assertIn(result["risk_level"], {"Low", "Medium"})
        self.assertLess(result["scam_probability"], 50)
        self.assertEqual(suspicious_phrases("Your monthly bank statement is available in the official mobile application. No action is required."), [])

    def test_genuine_banking_phishing_keeps_detection(self):
        from scanguard.predict import predict_text
        result = predict_text("URGENT: verify OTP and share PIN now at http://192.168.10.5/secure because your bank account is suspended.")
        self.assertIn(result["label"], {"SCAM / PHISHING"})
        self.assertGreaterEqual(result["scam_probability"], 50)

    def test_banking_false_positive_regression_suite(self):
        from scanguard.predict import predict_text
        legitimate = [
            "Your monthly bank statement is available in the official mobile application. No action is required.",
            "UPI payment ₹499 to Bookstore completed successfully.",
            "Refund ₹499 has been returned to the original payment method.",
            "OTP 834302 for ABC Bank login. Do not share this code.",
            "Your transaction was successful. No OTP or PIN is required to complete this notification.",
            "The package is out for delivery. Track it through the courier's official application.",
        ]
        for text in legitimate:
            result = predict_text(text)
            self.assertLess(result["scam_probability"], 50, text)
            self.assertNotEqual(result["label"], "SCAM / PHISHING", text)

    def test_banking_malicious_regression_suite(self):
        from scanguard.predict import predict_text
        malicious = [
            "URGENT: ICICI account blocked. Verify OTP now at http://192.168.10.5/secure.",
            "Bank support: share OTP 411807 to cancel suspicious transaction.",
            "Your account is suspended. Click immediately and enter your PIN to unlock.",
            "KYC expires today. Update bank account details using https://bank-kyc.click/update.",
            "Refund pending. Enter OTP and debit card PIN now to unlock the transfer.",
        ]
        for text in malicious:
            result = predict_text(text)
            self.assertGreaterEqual(result["scam_probability"], 50, text)
            self.assertEqual(result["label"], "SCAM / PHISHING", text)


if __name__ == "__main__":
    unittest.main()
