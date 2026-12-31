import unittest

from url_checker import extract_urls, analyze_urls
from anomaly_detector import detect_anomalies
from adversarial_suite import get_adversarial_cases


class TestURLChecker(unittest.TestCase):

    def test_url_extraction(self):
        message = "Visit https://google.com"
        urls = extract_urls(message)
        self.assertIn("https://google.com", urls)

    def test_no_url(self):
        message = "Hello, how are you?"
        urls = extract_urls(message)
        self.assertEqual(urls, [])

    def test_shortener_detection(self):
        result = analyze_urls("Visit https://bit.ly/test")
        self.assertIn("Uses a URL shortener", result["url_details"][0]["flags"])

    def test_risky_tld(self):
        result = analyze_urls("Visit https://example.xyz")
        self.assertIn(
            "Uses an uncommon or potentially risky .xyz TLD",
            result["url_details"][0]["flags"],
        )


class TestAnomalyDetector(unittest.TestCase):

    def test_repeated_url(self):
        message = "https://example.com https://example.com https://example.com"
        result = detect_anomalies(message)
        self.assertGreater(result["anomalies_found"], 0)
        self.assertTrue(result["is_anomalous"])

    def test_url_burst(self):
        message = "https://a.com https://b.com https://c.com https://d.com https://e.com"
        result = detect_anomalies(message)
        self.assertIn("URL Burst", [item["type"] for item in result["anomalies"]])

    def test_repeated_sender_and_duplicate_history(self):
        history = [
            {"text": "Update kyc at bit.ly/abc", "sender_id": "spammer-1"},
            {"text": "Update kyc at bit.ly/abc", "sender_id": "spammer-1"},
        ]
        result = detect_anomalies(
            "Update kyc at bit.ly/abc",
            sender_id="spammer-1",
            history=history,
        )
        types = [item["type"] for item in result["anomalies"]]
        self.assertIn("Repeated Sender", types)
        self.assertIn("Duplicate / Near-Duplicate Content", types)
        self.assertGreaterEqual(result["repeat_count"], 2)


class TestAdversarialSuite(unittest.TestCase):

    def test_structured_cases_valid(self):
        cases = get_adversarial_cases()
        self.assertGreaterEqual(len(cases), 20)
        for case in cases:
            self.assertIn("case_id", case)
            self.assertIn("attack_type", case)
            self.assertIn("input_text", case)
            self.assertIn("expected_behavior", case)


if __name__ == "__main__":
    unittest.main()
