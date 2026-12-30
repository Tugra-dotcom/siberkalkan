"""SiberKalkan Otomatik Güvenlik Birim Test Paketi.

Çalıştırma:
    python -m unittest test_engine.py -v
"""

from __future__ import annotations

import io
import unittest

from PIL import Image

import security_engine as se


class TestAlgorithmicValidators(unittest.TestCase):
    def test_tckn_valid_and_invalid(self) -> None:
        self.assertTrue(se.is_valid_tckn("10000000146"))
        self.assertFalse(se.is_valid_tckn("12345678901"))
        self.assertFalse(se.is_valid_tckn("00000000000"))

    def test_iban_mod97(self) -> None:
        self.assertTrue(se.is_valid_iban("TR33 0006 1005 1978 6457 8413 26"))
        self.assertFalse(se.is_valid_iban("TR00 0000 0000 0000 0000 0000 00"))

    def test_luhn_credit_card(self) -> None:
        self.assertTrue(se.is_valid_luhn("4532 0151 1283 0366"))
        self.assertFalse(se.is_valid_luhn("4532 0151 1283 0367"))

    def test_shannon_entropy(self) -> None:
        self.assertLess(se.shannon_entropy("aaaaaaaaaaaa"), 1.0)
        self.assertGreater(se.shannon_entropy("X9kL2mP8qR4zT7wV3nB6"), 4.0)


class TestDlpMasking(unittest.TestCase):
    def test_masks_verified_pii_without_false_positives(self) -> None:
        sample = (
            "TCKN: 10000000146 | Siparis: 99988877766 | "
            "IBAN: TR33 0006 1005 1978 6457 8413 26 | "
            "Token: ghp_9xK2mP7qR4tV8wZ1aB3cD5eF6gH7jK8lM9nO"
        )
        res = se.mask_sensitive_text(sample)
        self.assertIn("[TCKN_GİZLENDİ]", res["masked_text"])
        self.assertIn("99988877766", res["masked_text"])
        self.assertIn("[IBAN_GİZLENDİ]", res["masked_text"])
        self.assertIn("[API_ANAHTARI_GİZLENDİ]", res["masked_text"])
        self.assertGreaterEqual(res["total_masked"], 3)


class TestPhishingAndSocialEngineering(unittest.TestCase):
    def test_detects_turkish_social_engineering_and_typosquatting(self) -> None:
        msg = (
            "ACİL: Hakkınızda icra dosyası açıldı, 24 saat içinde e-devlet üzerinden "
            "ödeme yapın: http://ptt-karg0-dogrulama.com/giris"
        )
        res = se.analyze_message_and_urls(msg, enable_network=False)
        self.assertGreaterEqual(res["score"], 65)
        self.assertEqual(res["status"], "critical")
        self.assertGreaterEqual(len(res["social_signals"]), 2)
        self.assertEqual(res["url_count"], 1)

    def test_clean_official_url_is_low_risk(self) -> None:
        res = se.analyze_message_and_urls("https://www.turkiye.gov.tr", enable_network=False)
        self.assertLess(res["score"], 35)
        self.assertEqual(res["status"], "safe")


class TestFileSecurityAndSanitization(unittest.TestCase):
    def test_detects_magic_bytes_spoofing(self) -> None:
        res = se.analyze_file_security("sozlesme.pdf", b"MZ\x90\x00fake_executable")
        self.assertGreaterEqual(res["score"], 50)
        categories = [s["category"] for s in res["signals"]]
        self.assertTrue(any("Magic-Bytes" in c for c in categories))

    def test_detects_double_extension_and_eicar(self) -> None:
        payload = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        res = se.analyze_file_security("fatura.pdf.exe", payload)
        self.assertEqual(res["score"], 100)

    def test_strips_exif_metadata_from_jpeg(self) -> None:
        buf = io.BytesIO()
        img = Image.new("RGB", (40, 40), color=(16, 185, 129))
        exif = img.getexif()
        exif[271] = "DemoCameraBrand"
        img.save(buf, format="JPEG", exif=exif)
        raw_jpeg = buf.getvalue()

        before = se.analyze_file_security("foto.jpg", raw_jpeg)
        self.assertIn("Make", before["metadata"])

        sanitized = se.sanitize_file_metadata("foto.jpg", raw_jpeg)
        self.assertIsNotNone(sanitized)
        clean_bytes, _, _ = sanitized  # type: ignore[misc]

        after = se.analyze_file_security("foto_temiz.jpg", clean_bytes)
        self.assertNotIn("Make", after["metadata"])


if __name__ == "__main__":
    unittest.main()