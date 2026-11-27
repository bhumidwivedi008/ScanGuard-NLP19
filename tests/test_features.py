import unittest
from scanguard.features import extract_features, suspicious_phrases
class FeatureTests(unittest.TestCase):
 def test_url_and_keyword(self):
  f=extract_features('URGENT verify OTP at http://192.168.1.2/login')
  self.assertGreaterEqual(f['url_count'],1);self.assertGreaterEqual(f['ip_url_count'],1);self.assertGreaterEqual(f['urgent_count'],1)
 def test_phrase_detection(self):
  hits=suspicious_phrases('Click now to verify your OTP: https://fake.xyz')
  self.assertTrue(any(x['category']=='credential' for x in hits));self.assertTrue(any(x['category']=='url' for x in hits))
if __name__=='__main__':unittest.main()
