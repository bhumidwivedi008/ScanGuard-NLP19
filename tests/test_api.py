import unittest
from scanguard.app import app


class APITests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_scan_endpoint(self):
        response = self.client.post("/api/scan", json={"text": "URGENT! Your bank account is blocked. Verify OTP immediately."})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("label", data)
        self.assertIn("scam_probability", data)
        self.assertIn("lime_explanation", data)
        self.assertIn("shap_explanation", data)
        self.assertIn("url_intelligence", data)

    def test_short_scan_validation(self):
        response = self.client.post("/api/scan", json={"text": "hi"})
        self.assertEqual(response.status_code, 400)

    def test_metrics_endpoint(self):
        response = self.client.get("/api/metrics")
        self.assertIn(response.status_code, {200, 404})

    def test_history_endpoint(self):
        response = self.client.get("/api/history")
        self.assertEqual(response.status_code, 200)

    def test_monitoring_endpoint(self):
        response = self.client.get("/api/monitoring")
        self.assertEqual(response.status_code, 200)
        self.assertIn("prediction_count", response.get_json())

    def test_feedback_endpoint(self):
        response = self.client.post("/api/feedback", json={
            "scan_id": "test-scan",
            "predicted_label": "SCAM / PHISHING",
            "expected_label": "scam",
            "comment": "Automated test",
        })
        self.assertEqual(response.status_code, 200)

    def test_security_headers(self):
        response = self.client.get("/")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("Content-Security-Policy", response.headers)


if __name__ == "__main__":
    unittest.main()
