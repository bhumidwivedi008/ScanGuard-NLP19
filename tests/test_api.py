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

    def test_metrics_endpoint(self):
        response = self.client.get("/api/metrics")
        self.assertEqual(response.status_code, 200)

    def test_history_endpoint(self):
        response = self.client.get("/api/history")
        self.assertEqual(response.status_code, 200)

if __name__ == "__main__":
    unittest.main()
