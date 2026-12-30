"""SiberKalkan — Bireysel Siber Güvenlik, Quishing, KVKK DLP ve Dosya Analiz Motoru.

Sektör standartlarında (OWASP, MITRE ATT&CK farkındalığı, ISO 13616, Luhn,
Shannon entropisi, magic-bytes ve metadata arındırma) tamamen yerel ve
gizlilik odaklı (sıfır kalıcı kayıt) çalışan çekirdek analiz kütüphanesi.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from difflib import SequenceMatcher
import hashlib
import io
import ipaddress
from datetime import datetime, timezone
import math
import re
import socket
import ssl
from typing import Any
from urllib.parse import urlparse

import requests

# ---------------------------------------------------------------------------
# 1. URL, Oltalama ve Türkçe Sosyal Mühendislik Kalıpları
# ---------------------------------------------------------------------------

URL_REGEX = re.compile(r"(?P<url>(?:https?://|www\.)[^\s<>\"'()\[\]{}]+)", re.IGNORECASE)

KNOWN_BRAND_DOMAINS: tuple[str, ...] = (
    "turkiye.gov.tr",
    "edevlet.gov.tr",
    "uyap.gov.tr",
    "gib.gov.tr",
    "ptt.gov.tr",
    "hgs.pttavm.com",
    "ziraatbank.com.tr",
    "garantibbva.com.tr",
    "isbank.com.tr",
    "akbank.com",
    "yapikredi.com.tr",
    "vakifbank.com.tr",
    "halkbank.com.tr",
    "enpara.com",
    "yurticikargo.com",
    "araskargo.com.tr",
    "mngkargo.com.tr",
    "trendyol.com",
    "hepsiburada.com",
    "sahibinden.com",
    "google.com",
    "microsoft.com",
    "apple.com",
    "instagram.com",
    "whatsapp.com",
)

URL_SHORTENERS: frozenset[str] = frozenset(
    {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at"}
)

LEET_TABLE = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s"})

# Türkçe sosyal mühendislik ve psikolojik manipülasyon taksonomisi
SOCIAL_ENGINEERING_RULES: tuple[tuple[str, int, tuple[str, ...]], ...] = (
    (
        "Aciliyet ve Zaman Baskısı (T1566)",
        20,
        (
            "son gün",
            "acil",
            "hemen tıklayın",
            "24 saat",
            "saat içinde",
            "süreniz dolmadan",
            "bloke edilecek",
            "askıya alınacak",
            "kapatılacak",
        ),
    ),
    (
        "Korku / Yasal Yaptırım Tehdidi",
        25,
        (
            "icra dosyası",
            "icra takibi",
            "hakkınızda dava",
            "uzlaşma dosyası",
            "ceza kesildi",
            "hgs borcu",
            "vergi borcu",
            "savcılık",
            "hukuki işlem",
        ),
    ),
    (
        "Resmî Kurum / Banka Otorite Taklidi",
        20,
        (
            "e-devlet",
            "uyap",
            "ptt kargo",
            "gümrük",
            "kargonuz teslim edilemedi",
            "banka hesabınız",
            "kartınız kısıtlandı",
            "kimlik doğrulama",
        ),
    ),
    (
        "Hassas Bilgi / Ödeme Talebi",
        20,
        (
            "şifrenizi girin",
            "kart bilgilerinizi",
            "doğrulama kodu",
            "sms kodu",
            "iban",
            "ödeme yapın",
            "adresinizi güncelleyin",
            "ücret iadesi",
        ),
    ),
)

OWASP_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("Strict-Transport-Security", "HSTS (HTTPS zorlama)"),
    ("Content-Security-Policy", "CSP (XSS koruma politikası)"),
    ("X-Frame-Options", "Clickjacking koruması"),
    ("X-Content-Type-Options", "MIME-sniffing koruması"),
    ("Referrer-Policy", "Yönlendiren (Referrer) gizliliği"),
)

# ---------------------------------------------------------------------------
# 2. KVKK / DLP Algoritmik Doğrulayıcılar (TCKN, IBAN MOD-97, Luhn, Entropi)
# ---------------------------------------------------------------------------


def is_valid_tckn(value: str) -> bool:
    """11 haneli T.C. Kimlik Numarası resmî modüler doğrulama algoritması."""
    if not re.fullmatch(r"[1-9]\d{10}", value):
        return False
    digits = [int(c) for c in value]
    odd_sum = sum(digits[0:9:2])
    even_sum = sum(digits[1:8:2])
    d10 = ((odd_sum * 7) - even_sum) % 10
    d11 = sum(digits[0:10]) % 10
    return digits[9] == d10 and digits[10] == d11


def is_valid_iban(raw: str) -> bool:
    """ISO 13616 MOD-97-10 algoritması ile gerçek IBAN doğrulaması."""
    iban = re.sub(r"\s+", "", raw).upper()
    if not re.fullmatch(r"TR\d{24}", iban):
        return False
    rearranged = iban[4:] + iban[:4]
    numeric_str = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(numeric_str) % 97 == 1


def is_valid_luhn(raw: str) -> bool:
    """Kredi/banka kartı numaraları için Luhn (Mod 10) doğrulaması."""
    digits = [int(c) for c in re.sub(r"[\s\-]", "", raw) if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def shannon_entropy(data: bytes | str) -> float:
    """Verilen metin veya bayt dizisinin Shannon entropisini (bit/sembol) hesaplar."""
    if not data:
        return 0.0
    counts: dict[Any, int] = {}
    for item in data:
        counts[item] = counts.get(item, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# ---------------------------------------------------------------------------
# 3. Dosya İmzaları (Magic Bytes) ve Tehlikeli Uzantılar
# ---------------------------------------------------------------------------

DANGEROUS_EXTENSIONS: frozenset[str] = frozenset(
    {".exe", ".bat", ".cmd", ".scr", ".msi", ".vbs", ".js", ".ps1", ".hta", ".com", ".pif", ".apk", ".jar", ".sh"}
)

MAGIC_SIGNATURES: tuple[tuple[bytes, str, tuple[str, ...]], ...] = (
    (b"%PDF-", "PDF Belgesi", (".pdf",)),
    (b"MZ", "Windows Çalıştırılabilir (PE/EXE/DLL)", (".exe", ".dll", ".scr", ".msi")),
    (b"\x7fELF", "Linux Çalıştırılabilir (ELF)", (".elf", ".bin", "")),
    (b"PK\x03\x04", "ZIP Arşivi / OOXML Office Belgesi", (".zip", ".docx", ".xlsx", ".pptx", ".apk", ".jar")),
    (b"\x89PNG\r\n\x1a\n", "PNG Görseli", (".png",)),
    (b"\xff\xd8\xff", "JPEG Görseli", (".jpg", ".jpeg")),
    (b"GIF87a", "GIF Görseli", (".gif",)),
    (b"GIF89a", "GIF Görseli", (".gif",)),
    (b"Rar!\x1a\x07", "RAR Arşivi", (".rar",)),
    (b"#!", "Kabuk / Betik Dosyası (Shebang)", (".sh", ".py", ".pl", ".rb")),
)

EICAR_MARKER = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


# ---------------------------------------------------------------------------
# 4. Ortak Veri Yapıları ve Yardımcılar
# ---------------------------------------------------------------------------


@dataclass
class Signal:
    category: str
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    points: int
    detail: str


def _risk_level(score: int) -> tuple[str, str]:
    if score >= 65:
        return "YÜKSEK RİSK", "critical"
    if score >= 35:
        return "ŞÜPHELİ", "medium"
    return "DÜŞÜK RİSK", "safe"


def extract_urls(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for match in URL_REGEX.finditer(text or ""):
        raw = match.group("url").rstrip(".,;:!?)\"'")
        normalized = raw if raw.lower().startswith(("http://", "https://")) else f"http://{raw}"
        if normalized not in seen:
            seen.add(normalized)
            found.append(normalized)
    return found


def _extract_registered_domain(host: str) -> str:
    host = host.lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"com", "gov", "org", "edu", "net", "k12"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _check_typosquatting(host: str) -> tuple[str | None, float]:
    reg_domain = _extract_registered_domain(host)
    if reg_domain in KNOWN_BRAND_DOMAINS:
        return None, 0.0
    norm_label = reg_domain.split(".")[0].translate(LEET_TABLE)
    best_brand: str | None = None
    best_ratio = 0.0
    for brand in KNOWN_BRAND_DOMAINS:
        brand_label = brand.split(".")[0]
        if brand_label in host.lower() and not host.lower().endswith(brand):
            return brand, 0.96
        ratio = SequenceMatcher(None, norm_label, brand_label).ratio()
        if ratio > best_ratio:
            best_ratio = ratio
            best_brand = brand
    if best_brand and best_ratio >= 0.78:
        return best_brand, best_ratio
    return None, best_ratio




def inspect_tls_certificate(host: str, port: int = 443, timeout: float = 4.0) -> dict[str, Any]:
    """Hedef alan adının TLS/SSL sertifikasını, sağlayıcısını ve geçerlilik süresini denetler."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                tls_version = ssock.version() or "Bilinmiyor"
                cipher = ssock.cipher()
                cipher_name = cipher[0] if cipher else "Bilinmiyor"

                issuer_dict = dict(x[0] for x in cert.get("issuer", ()) if x)
                issuer = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Bilinmiyor"

                not_after_raw = cert.get("notAfter", "")
                days_remaining = None
                expires_iso = ""
                if not_after_raw:
                    exp_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_remaining = (exp_dt - datetime.now(timezone.utc)).days
                    expires_iso = exp_dt.strftime("%Y-%m-%d")

                return {
                    "ok": True,
                    "tls_version": tls_version,
                    "cipher": cipher_name,
                    "issuer": issuer,
                    "expires": expires_iso,
                    "days_remaining": days_remaining,
                }
    except ssl.SSLCertVerificationError as exc:
        return {"ok": False, "error": f"Sertifika doğrulama hatası: {exc.verify_message}"}
    except Exception as exc:
        return {"ok": False, "error": f"TLS bağlantısı kurulamadı ({type(exc).__name__})"}


# ---------------------------------------------------------------------------
# 5. MODÜL 1: Link, E-posta/SMS Sosyal Mühendislik ve OWASP Header Analizi
# ---------------------------------------------------------------------------


def analyze_message_and_urls(text: str, *, enable_network: bool = True) -> dict[str, Any]:
    """Metindeki Türkçe sosyal mühendislik kalıplarını ve tüm URL'leri birlikte analiz eder."""
    signals: list[Signal] = []
    score = 0
    lower_text = (text or "").lower()

    # A. Türkçe Sosyal Mühendislik Analizi
    for category, pts, keywords in SOCIAL_ENGINEERING_RULES:
        matched = [kw for kw in keywords if kw in lower_text]
        if matched:
            score = min(100, score + pts)
            signals.append(
                Signal(
                    category=category,
                    severity="high" if pts >= 25 else "medium",
                    points=pts,
                    detail=f"Tespit edilen manipülasyon ifadeleri: {', '.join(matched[:4])}",
                )
            )

    # B. URL Teknik ve OWASP Güvenlik Analizi
    urls = extract_urls(text)
    url_results: list[dict[str, Any]] = []

    for url in urls[:5]:
        u_signals: list[Signal] = []
        u_score = 0
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        scheme = parsed.scheme.lower()
        reg_domain = _extract_registered_domain(host)
        headers_audit: list[dict[str, Any]] = []
        tls_info: dict[str, Any] | None = None
        final_url = url
        redirects = 0

        if scheme != "https":
            u_score += 25
            u_signals.append(Signal("Şifresiz Protokol", "high", 25, "Bağlantı HTTPS yerine şifresiz HTTP kullanıyor."))

        try:
            ipaddress.ip_address(host)
            u_score += 35
            u_signals.append(Signal("Doğrudan IP Kullanımı", "critical", 35, "Alan adı yerine doğrudan IP adresi kullanılıyor."))
        except ValueError:
            pass

        if "@" in url:
            u_score += 35
            u_signals.append(Signal("URL Gizleme (@)", "critical", 35, "URL içinde '@' işareti ile gerçek hedef gizleniyor."))

        if "xn--" in host:
            u_score += 30
            u_signals.append(Signal("IDN Homograph (Punycode)", "high", 30, "Alan adında 'xn--' (benzer harf saldırısı) tespit edildi."))

        if host.count(".") >= 4:
            u_score += 15
            u_signals.append(Signal("Aşırı Alt Alan Adı", "medium", 15, "Olağandışı sayıda alt alan adı (subdomain) bulunuyor."))

        if reg_domain in URL_SHORTENERS:
            u_score += 15
            u_signals.append(Signal("Link Kısaltıcı", "medium", 15, f"'{reg_domain}' kısaltıcı servisi gerçek hedefi gizleyebilir."))

        brand, ratio = _check_typosquatting(host)
        if brand:
            u_score += 45
            u_signals.append(
                Signal(
                    "Marka Taklidi (Typosquatting)",
                    "critical",
                    45,
                    f"Alan adı bilinen '{brand}' adresine %{int(ratio * 100)} benziyor. Olası oltalama!",
                )
            )

        if enable_network and host:
            try:
                resp = requests.head(
                    url,
                    allow_redirects=True,
                    timeout=4,
                    headers={"User-Agent": "SiberKalkan-SecurityAuditor/2.0"},
                )
                final_url = resp.url
                redirects = len(resp.history)
                final_host = (urlparse(final_url).hostname or "").lower()
                if redirects > 0 and final_host and final_host != host:
                    u_score += 20
                    u_signals.append(
                        Signal(
                            "Alan Adı Değiştiren Yönlendirme",
                            "high",
                            20,
                            f"{redirects} yönlendirme ile farklı bir alan adına ({final_host}) gidiyor.",
                        )
                    )
                for h_name, h_desc in OWASP_SECURITY_HEADERS:
                    present = h_name in resp.headers
                    headers_audit.append({"header": h_name, "description": h_desc, "present": present})
            except requests.RequestException:
                pass

            if scheme == "https":
                tls_info = inspect_tls_certificate(host)
                if not tls_info.get("ok"):
                    u_score += 30
                    u_signals.append(
                        Signal(
                            "Geçersiz / Güvenilmez SSL Sertifikası",
                            "critical",
                            30,
                            tls_info.get("error", "TLS sertifikası doğrulanamadı."),
                        )
                    )
                else:
                    days_left = tls_info.get("days_remaining")
                    if days_left is not None and days_left < 14:
                        u_score += 15
                        u_signals.append(
                            Signal(
                                "SSL Sertifikası Süresi Dolmak Üzere",
                                "medium",
                                15,
                                f"Sertifikanın geçerlilik süresine {days_left} gün kalmış.",
                            )
                        )

        u_score = min(100, u_score)
        score = min(100, max(score, u_score) + (10 if (score >= 20 and u_score >= 25) else 0))
        u_level, u_status = _risk_level(u_score)

        url_results.append(
            {
                "url": url,
                "host": host,
                "scheme": scheme.upper(),
                "final_url": final_url,
                "redirects": redirects,
                "score": u_score,
                "level": u_level,
                "status": u_status,
                "signals": [s.__dict__ for s in u_signals],
                "owasp_headers": headers_audit,
                "tls_certificate": tls_info,
            }
        )

    level, status = _risk_level(score)
    return {
        "score": score,
        "level": level,
        "status": status,
        "social_signals": [s.__dict__ for s in signals],
        "urls": url_results,
        "url_count": len(urls),
    }


# ---------------------------------------------------------------------------
# 6. MODÜL 2: Yapay Zekâ (LLM) & KVKK Veri Sızıntısı Maskeleme Kalkanı (DLP)
# ---------------------------------------------------------------------------

PII_PATTERNS: tuple[tuple[str, str, re.Pattern[str], Any], ...] = (
    ("T.C. Kimlik No", "[TCKN_GİZLENDİ]", re.compile(r"\b[1-9]\d{10}\b"), is_valid_tckn),
    ("TR IBAN", "[IBAN_GİZLENDİ]", re.compile(r"\bTR\d{2}(?:\s?\d{4}){5}\s?\d{2}\b", re.IGNORECASE), is_valid_iban),
    (
        "Kredi/Banka Kartı",
        "[KART_NO_GİZLENDİ]",
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        is_valid_luhn,
    ),
    (
        "Telefon Numarası",
        "[TELEFON_GİZLENDİ]",
        re.compile(r"(?<!\d)(?:\+90|0)?\s?5\d{2}[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}(?!\d)"),
        None,
    ),
    (
        "E-posta Adresi",
        "[EPOSTA_GİZLENDİ]",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        None,
    ),
    (
        "API Anahtarı / Token",
        "[API_ANAHTARI_GİZLENDİ]",
        re.compile(
            r"\b(?:ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{30,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_\-]{15,}\.[A-Za-z0-9_\-]{15,}\.[A-Za-z0-9_\-]{10,})\b"
        ),
        None,
    ),
)

GENERIC_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|token|password|parola|sifre)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\/+]{12,})['\"]?"
)


def mask_sensitive_text(text: str) -> dict[str, Any]:
    """KVKK ve LLM veri sızıntısı koruması için hassas verileri algoritmik doğrulama ile maskeler."""
    if not text:
        return {"masked_text": "", "findings": [], "risk_score": 0, "level": "TEMİZ", "status": "safe"}

    masked = text
    findings: list[dict[str, Any]] = []

    for label, placeholder, pattern, validator in PII_PATTERNS:
        matches = list(pattern.finditer(masked))
        valid_values: list[str] = []
        for m in matches:
            candidate = m.group(0)
            if validator is None or validator(candidate):
                valid_values.append(candidate)

        if valid_values:
            # Benzersiz değerleri uzundan kısaya doğru değiştir
            for val in sorted(set(valid_values), key=len, reverse=True):
                masked = masked.replace(val, placeholder)
            findings.append(
                {
                    "type": label,
                    "count": len(valid_values),
                    "placeholder": placeholder,
                    "verified": validator is not None,
                }
            )

    # Yüksek entropili bilinmeyen gizli anahtar tespiti (Shannon Entropy >= 3.6)
    entropy_hits: list[str] = []
    for m in GENERIC_SECRET_ASSIGNMENT.finditer(masked):
        secret_val = m.group(1)
        if not secret_val.startswith("[") and shannon_entropy(secret_val) >= 3.4:
            entropy_hits.append(secret_val)
    if entropy_hits:
        for val in sorted(set(entropy_hits), key=len, reverse=True):
            masked = masked.replace(val, "[GİZLİ_ANAHTAR_MASKELENDİ]")
        findings.append(
            {
                "type": "Yüksek Entropili Parola / Secret",
                "count": len(entropy_hits),
                "placeholder": "[GİZLİ_ANAHTAR_MASKELENDİ]",
                "verified": True,
            }
        )

    risk_score = min(100, sum(30 if f["verified"] else 15 for f in findings))
    level, status = _risk_level(risk_score)
    if not findings:
        level, status = "TEMİZ (VERİ SIZINTISI YOK)", "safe"

    return {
        "masked_text": masked,
        "findings": findings,
        "total_masked": sum(f["count"] for f in findings),
        "risk_score": risk_score,
        "level": level,
        "status": status,
    }


# ---------------------------------------------------------------------------
# 7. MODÜL 3: QR Kod (Quishing) Çözümleyici + Dosya & Metadata Arındırıcı
# ---------------------------------------------------------------------------


def decode_qr_from_bytes(image_bytes: bytes) -> dict[str, Any]:
    """Yüklenen görseldeki QR kodu açmadan çözümler ve içindeki metni/linki analiz eder."""
    try:
        import cv2  # pylint: disable=import-outside-toplevel
        import numpy as np  # pylint: disable=import-outside-toplevel
    except ImportError:
        return {"ok": False, "error": "QR çözümleme için opencv-python-headless kurulu olmalıdır."}

    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return {"ok": False, "error": "Geçerli bir görsel dosyası okunamadı."}

    detector = cv2.QRCodeDetector()
    decoded_text, _, _ = detector.detectAndDecode(img)
    if not decoded_text:
        return {"ok": False, "error": "Görsel içinde okunabilir bir QR kod bulunamadı."}

    analysis = analyze_message_and_urls(decoded_text, enable_network=False)
    return {
        "ok": True,
        "decoded_text": decoded_text,
        "analysis": analysis,
    }


def _detect_magic_type(content: bytes) -> tuple[str | None, tuple[str, ...]]:
    for sig, label, exts in MAGIC_SIGNATURES:
        if content.startswith(sig):
            return label, exts
    return None, ()


def _extract_metadata(filename: str, content: bytes) -> tuple[dict[str, str], bool]:
    """PNG/JPEG EXIF veya PDF üst verilerini (metadata) okur."""
    ext = "." + filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    meta: dict[str, str] = {}
    sanitizable = False

    if ext in {".jpg", ".jpeg", ".png"}:
        try:
            from PIL import ExifTags, Image  # pylint: disable=import-outside-toplevel

            with Image.open(io.BytesIO(content)) as img:
                sanitizable = True
                raw_exif = img.getexif()
                if raw_exif:
                    for tag_id, val in raw_exif.items():
                        tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                        meta[str(tag_name)] = str(val)[:120]
                for k, v in (img.info or {}).items():
                    if isinstance(v, (str, int, float)) and k.lower() not in {"dpi", "jfif", "jfif_version", "jfif_unit", "jfif_density"}:
                        meta[f"Info:{k}"] = str(v)[:120]
        except Exception:
            pass
    elif ext == ".pdf" and content.startswith(b"%PDF-"):
        try:
            from pypdf import PdfReader  # pylint: disable=import-outside-toplevel

            reader = PdfReader(io.BytesIO(content))
            sanitizable = True
            if reader.metadata:
                for k, v in reader.metadata.items():
                    if v:
                        meta[str(k).lstrip("/")] = str(v)[:120]
        except Exception:
            pass

    return meta, sanitizable


def analyze_file_security(filename: str, content: bytes) -> dict[str, Any]:
    """Dosyayı çalıştırmadan SHA-256, entropi, magic-bytes, çift uzantı ve metadata analizi yapar."""
    signals: list[Signal] = []
    score = 0
    sha256_hex = hashlib.sha256(content).hexdigest()
    file_entropy = round(shannon_entropy(content[:65536]), 2)
    lower_name = filename.lower().strip()
    parts = lower_name.split(".")
    ext = f".{parts[-1]}" if len(parts) > 1 else ""

    if EICAR_MARKER in content:
        score += 90
        signals.append(
            Signal("EICAR Test İmzası", "critical", 90, "Standart antivirüs test imzası (zararlı yazılım simülasyonu) tespit edildi.")
        )

    if len(parts) >= 3 and ext in DANGEROUS_EXTENSIONS:
        score += 55
        signals.append(
            Signal("Gizli Çift Uzantı", "critical", 55, f"'{filename}' belge gibi görünüp çalıştırılabilir ({ext}) dosya gizliyor!")
        )
    elif ext in DANGEROUS_EXTENSIONS:
        score += 35
        signals.append(Signal("Çalıştırılabilir Uzantı", "high", 35, f"'{ext}' uzantısı doğrudan kod çalıştırabilen yüksek riskli bir türdür."))

    magic_label, valid_exts = _detect_magic_type(content)
    if magic_label and ext and valid_exts and ext not in valid_exts:
        score += 50
        signals.append(
            Signal(
                "Uzantı Sahteciliği (Magic-Bytes Uyuşmazlığı)",
                "critical",
                50,
                f"Dosya '{ext}' uzantılı görünse de gerçek dosya başlığı: {magic_label}.",
            )
        )

    if file_entropy >= 7.3 and ext not in {".jpg", ".jpeg", ".png", ".zip", ".docx", ".xlsx", ".pptx", ".pdf", ".rar"}:
        score += 20
        signals.append(
            Signal(
                "Yüksek Bayt Entropisi (Paketleme/Şifreleme)",
                "medium",
                20,
                f"Dosya entropisi {file_entropy}/8.0 — sıkıştırılmış veya gizlenmiş zararlı yük (packed payload) belirtisi olabilir.",
            )
        )

    metadata, sanitizable = _extract_metadata(filename, content)
    if metadata:
        score += 10
        signals.append(
            Signal(
                "Gizli Üst Veri (Metadata) Sızıntısı",
                "low",
                10,
                f"Dosyada {len(metadata)} adet gizli üst veri alanı bulundu (yazar, cihaz veya yazılım izi). Tek tıkla temizlenebilir.",
            )
        )

    score = min(100, score)
    level, status = _risk_level(score)
    return {
        "filename": filename,
        "size_kb": round(len(content) / 1024, 2),
        "sha256": sha256_hex,
        "entropy": file_entropy,
        "magic_type": magic_label or "Düz Metin / Tanımsız İkili Veri",
        "metadata": metadata,
        "sanitizable": sanitizable,
        "score": score,
        "level": level,
        "status": status,
        "signals": [s.__dict__ for s in signals],
    }


def sanitize_file_metadata(filename: str, content: bytes) -> tuple[bytes, str, str] | None:
    """Görsel (PNG/JPEG) veya PDF dosyasındaki gizli üst verileri temizleyip yeni kopya üretir."""
    ext = "." + filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    stem = filename.rsplit(".", 1)[0] if "." in filename else filename

    if ext in {".jpg", ".jpeg", ".png"}:
        from PIL import Image  # pylint: disable=import-outside-toplevel

        with Image.open(io.BytesIO(content)) as img:
            clean = Image.new(img.mode, img.size)
            clean.putdata(list(img.getdata()))
            out = io.BytesIO()
            fmt = "PNG" if ext == ".png" else "JPEG"
            clean.save(out, format=fmt)
            mime = "image/png" if fmt == "PNG" else "image/jpeg"
            return out.getvalue(), f"{stem}_temiz{ext}", mime

    if ext == ".pdf" and content.startswith(b"%PDF-"):
        from pypdf import PdfReader, PdfWriter  # pylint: disable=import-outside-toplevel

        reader = PdfReader(io.BytesIO(content))
        writer = PdfWriter()
        for page in reader.pages:
            writer.add_page(page)
        writer.add_metadata({})
        out = io.BytesIO()
        writer.write(out)
        return out.getvalue(), f"{stem}_temiz.pdf", "application/pdf"

    return None