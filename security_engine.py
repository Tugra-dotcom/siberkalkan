"""SiberKalkan v4 — SOC & DFIR Analist İş İstasyonu ve KVKK Mahremiyet Motoru.

Sektör standartlarında (SSRF koruması, OWASP, MITRE ATT&CK, ISO 13616, Luhn,
Shannon entropisi, TLS/SSL, DNS-over-HTTPS SPF/DMARC, k-Anonymity HIBP,
E-posta Header DFIR, IOC Defang/Pivot, JWT/PowerShell Deobfuscation,
magic-bytes ve metadata arındırma) tamamen yerel ve sıfır kalıcı kayıtla
çalışan çekirdek güvenlik kütüphanesi.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
from difflib import SequenceMatcher
from email import policy as email_policy
from email.parser import Parser as EmailParser
from email.utils import parseaddr
import hashlib
import io
import ipaddress
import json
import math
import re
import secrets
import socket
import ssl
import string
from typing import Any
from urllib.parse import quote, unquote, urljoin, urlparse

import requests

# ---------------------------------------------------------------------------
# 1. SSRF Koruması (İç Ağ, Loopback ve Bulut Metadata Engelleme)
# ---------------------------------------------------------------------------

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {"localhost", "localhost.localdomain", "metadata.google.internal", "metadata"}
)


def is_ip_public(ip_str: str) -> bool:
    """Verilen IPv4 veya IPv6 adresinin yalnızca herkese açık (global) olduğunu doğrular."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def validate_public_target(host: str, *, resolve_dns: bool = True) -> tuple[bool, str]:
    """SSRF saldırılarına karşı hedef ana bilgisayarın iç ağ/metadata olmadığını doğrular."""
    clean = (host or "").strip().lower().strip("[]").rstrip(".")
    if not clean:
        return False, "Boş hedef alan adı."
    if clean in BLOCKED_HOSTNAMES or clean.endswith(".local") or clean.endswith(".internal"):
        return False, f"SSRF Koruması: Yerel/iç ağ hedefi ({clean}) engellendi."

    try:
        ipaddress.ip_address(clean)
        if not is_ip_public(clean):
            return False, f"SSRF Koruması: Özel/yerel/metadata IP adresi ({clean}) engellendi."
        return True, ""
    except ValueError:
        pass

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(clean, None)
            resolved_ips = {info[4][0] for info in infos if info and info[4]}
            if not resolved_ips:
                return False, f"DNS çözümlemesi boş döndü ({clean})."
            for ip_str in resolved_ips:
                if not is_ip_public(ip_str):
                    return False, f"SSRF Koruması: '{clean}' iç ağ IP adresine ({ip_str}) çözümlendi ve engellendi."
        except socket.gaierror:
            return False, f"DNS çözümlenemedi ({clean})."
        except Exception as exc:
            return False, f"Hedef doğrulama hatası ({type(exc).__name__})."

    return True, ""


# ---------------------------------------------------------------------------
# 2. URL, Oltalama ve Türkçe Sosyal Mühendislik Kalıpları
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

SOCIAL_ENGINEERING_RULES: tuple[tuple[str, int, tuple[str, ...]], ...] = (
    (
        "Aciliyet ve Zaman Baskısı (MITRE T1566)",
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
# 3. KVKK / DLP Algoritmik Doğrulayıcılar (TCKN, IBAN MOD-97, Luhn, Entropi)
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
# 4. Dosya İmzaları (Magic Bytes) ve Tehlikeli Uzantılar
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
# 5. Ortak Veri Yapıları ve Yardımcılar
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


def _safe_head_with_redirects(url: str, max_hops: int = 5, timeout: float = 4.0) -> tuple[requests.Response | None, str, int, str]:
    """SSRF korumalı yönlendirme takipçisi: her redirect adımında hedef IP'yi doğrular."""
    current = url
    hops = 0
    last_resp: requests.Response | None = None
    for _ in range(max_hops + 1):
        parsed = urlparse(current)
        if parsed.scheme.lower() not in {"http", "https"}:
            return last_resp, current, hops, "Yalnızca HTTP/HTTPS protokolleri desteklenir."
        ok, err = validate_public_target(parsed.hostname or "", resolve_dns=True)
        if not ok:
            return last_resp, current, hops, err
        resp = requests.head(
            current,
            allow_redirects=False,
            timeout=timeout,
            headers={"User-Agent": "SiberKalkan-SOC/4.0"},
        )
        last_resp = resp
        if 300 <= resp.status_code < 400 and "location" in resp.headers:
            next_url = urljoin(current, resp.headers["location"])
            hops += 1
            current = next_url
            continue
        return resp, current, hops, ""
    return last_resp, current, hops, ""


def inspect_tls_certificate(host: str, port: int = 443, timeout: float = 4.0) -> dict[str, Any]:
    """Hedef alan adının TLS/SSL sertifikasını, sağlayıcısını ve geçerlilik süresini denetler."""
    ok, err = validate_public_target(host, resolve_dns=True)
    if not ok:
        return {"ok": False, "error": err}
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


def parse_email_auth_records(txt_records: list[str], dmarc_records: list[str]) -> dict[str, Any]:
    """Ham DNS TXT kayıtlarından SPF ve DMARC e-posta sahteciliği korumalarını çözümler."""
    spf_record = ""
    for rec in txt_records:
        cleaned = rec.strip().strip('"').replace('" "', "")
        if cleaned.lower().startswith("v=spf1"):
            spf_record = cleaned
            break

    dmarc_record = ""
    for rec in dmarc_records:
        cleaned = rec.strip().strip('"').replace('" "', "")
        if cleaned.lower().startswith("v=dmarc1"):
            dmarc_record = cleaned
            break

    spf_present = bool(spf_record)
    spf_strict = "-all" in spf_record.lower()
    dmarc_present = bool(dmarc_record)
    dmarc_policy = "yok"
    if dmarc_present:
        m = re.search(r"\bp=([a-zA-Z]+)", dmarc_record)
        if m:
            dmarc_policy = m.group(1).lower()

    if spf_present and dmarc_policy in {"reject", "quarantine"}:
        status = "safe"
        summary = f"Güçlü e-posta koruması (SPF mevcut, DMARC p={dmarc_policy})."
    elif spf_present or dmarc_present:
        status = "medium"
        summary = f"Kısmi e-posta koruması (SPF: {'var' if spf_present else 'yok'}, DMARC: {dmarc_policy})."
    else:
        status = "critical"
        summary = "SPF ve DMARC kaydı bulunamadı — alan adı e-posta taklidine (spoofing) açık olabilir."

    return {
        "ok": True,
        "spf_present": spf_present,
        "spf_strict": spf_strict,
        "spf_record": spf_record[:140],
        "dmarc_present": dmarc_present,
        "dmarc_policy": dmarc_policy,
        "dmarc_record": dmarc_record[:140],
        "status": status,
        "summary": summary,
    }


def _query_doh_txt(name: str, timeout: float = 4.0) -> list[str]:
    resp = requests.get(
        "https://cloudflare-dns.com/dns-query",
        params={"name": name, "type": "TXT"},
        headers={"Accept": "application/dns-json", "User-Agent": "SiberKalkan-SOC/4.0"},
        timeout=timeout,
    )
    resp.raise_for_status()
    payload = resp.json()
    answers = payload.get("Answer") or []
    return [str(a.get("data", "")) for a in answers if a.get("type") == 16]


def inspect_email_auth_dns(domain: str, timeout: float = 4.0) -> dict[str, Any]:
    """DNS-over-HTTPS (DoH) ile hedef alan adının SPF ve DMARC kayıtlarını denetler."""
    reg_domain = _extract_registered_domain(domain)
    if not reg_domain:
        return {"ok": False, "error": "Alan adı çözümlenemedi."}
    ok, err = validate_public_target(reg_domain, resolve_dns=False)
    if not ok:
        return {"ok": False, "error": err}
    try:
        ipaddress.ip_address(reg_domain)
        return {"ok": False, "error": "IP adresleri için DNS SPF/DMARC kaydı uygulanmaz."}
    except ValueError:
        pass

    try:
        txt_records = _query_doh_txt(reg_domain, timeout=timeout)
        dmarc_records = _query_doh_txt(f"_dmarc.{reg_domain}", timeout=timeout)
        parsed = parse_email_auth_records(txt_records, dmarc_records)
        parsed["domain"] = reg_domain
        return parsed
    except Exception as exc:
        return {"ok": False, "domain": reg_domain, "error": f"DNS-over-HTTPS sorgusu başarısız ({type(exc).__name__})"}


# ---------------------------------------------------------------------------
# 6. MODÜL 1: Link, E-posta/SMS Sosyal Mühendislik, TLS, OWASP ve SPF/DMARC
# ---------------------------------------------------------------------------


def analyze_message_and_urls(text: str, *, enable_network: bool = True) -> dict[str, Any]:
    """Metindeki Türkçe sosyal mühendislik kalıplarını ve tüm URL'leri birlikte analiz eder."""
    signals: list[Signal] = []
    score = 0
    lower_text = (text or "").lower()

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
        email_auth: dict[str, Any] | None = None
        final_url = url
        redirects = 0

        # SSRF ön kontrolü (ağ kapalı olsa bile iç ağ/metadata hedefini işaretle)
        ssrf_ok, ssrf_err = validate_public_target(host, resolve_dns=False)
        if not ssrf_ok:
            u_score += 50
            u_signals.append(Signal("SSRF / İç Ağ Hedefi Engellendi", "critical", 50, ssrf_err))

        if scheme != "https":
            u_score += 25
            u_signals.append(Signal("Şifresiz Protokol", "high", 25, "Bağlantı HTTPS yerine şifresiz HTTP kullanıyor."))

        is_ip = False
        try:
            ipaddress.ip_address(host)
            is_ip = True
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

        if enable_network and host and ssrf_ok:
            try:
                resp, final_url, redirects, redir_err = _safe_head_with_redirects(url)
                if redir_err and "SSRF" in redir_err:
                    u_score += 50
                    u_signals.append(Signal("SSRF Yönlendirme Engellendi", "critical", 50, redir_err))
                if resp is not None:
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

            if not is_ip and reg_domain:
                email_auth = inspect_email_auth_dns(reg_domain)
                if email_auth.get("ok") and not email_auth.get("spf_present") and not email_auth.get("dmarc_present"):
                    u_score += 10
                    u_signals.append(
                        Signal(
                            "E-Posta Sahteciliği Koruması Eksik (SPF/DMARC)",
                            "low",
                            10,
                            f"'{reg_domain}' alan adında ne SPF ne de DMARC kaydı bulunuyor.",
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
                "email_auth": email_auth,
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
# 7. MODÜL 2: Yapay Zekâ (LLM) & KVKK Veri Sızıntısı Maskeleme Kalkanı (DLP)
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
# 8. MODÜL 3: QR Kod (Quishing) Çözümleyici + Dosya & Metadata Arındırıcı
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
            Signal("Gizli Çift Uzantı (MITRE T1036.007)", "critical", 55, f"'{filename}' belge gibi görünüp çalıştırılabilir ({ext}) dosya gizliyor!")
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


# ---------------------------------------------------------------------------
# 9. MODÜL 4: Parola Güvenliği, K-Anonymity Veri İhlali (HIBP) & CSPRNG Üretici
# ---------------------------------------------------------------------------

COMMON_WEAK_PATTERNS: tuple[str, ...] = (
    "123456",
    "12345678",
    "password",
    "qwerty",
    "asdfgh",
    "zxcvbn",
    "admin",
    "sifre",
    "parola",
    "turkiye",
    "istanbul",
    "ankara",
    "galatasaray",
    "fenerbahce",
    "besiktas",
    "trabzonspor",
    "abc123",
)


def parse_hibp_range_response(body: str, suffix: str) -> int:
    """HIBP Pwned Passwords range API yanıtında 35 karakterlik SHA-1 son ekini yerel olarak arar."""
    target = suffix.strip().upper()
    for line in (body or "").splitlines():
        if ":" not in line:
            continue
        part_suffix, count_str = line.split(":", 1)
        if part_suffix.strip().upper() == target:
            try:
                return int(count_str.strip())
            except ValueError:
                return 0
    return 0


def _format_crack_time(entropy_bits: float) -> str:
    if entropy_bits <= 0:
        return "Anında (< 1 saniye)"
    log10_seconds = (entropy_bits - 1) * math.log10(2) - 10.0
    if log10_seconds < 0:
        return "Anında (< 1 saniye)"
    seconds = 10 ** min(log10_seconds, 20)
    if seconds < 60:
        return f"~{int(seconds)} saniye"
    if seconds < 3600:
        return f"~{int(seconds / 60)} dakika"
    if seconds < 86400:
        return f"~{int(seconds / 3600)} saat"
    if seconds < 86400 * 365:
        return f"~{int(seconds / 86400)} gün"
    years = seconds / (86400 * 365)
    if years < 1000:
        return f"~{int(years)} yıl"
    if years < 1_000_000:
        return f"~{int(years / 1000)} bin yıl"
    return "Yüzyıllar+ (Kaba kuvvetle pratikte kırılamaz)"


def analyze_password_security(password: str, *, check_breach: bool = True, timeout: float = 4.0) -> dict[str, Any]:
    """Parolanın entropisini, zayıf kalıplarını ve HIBP k-Anonymity veri ihlali durumunu analiz eder."""
    signals: list[Signal] = []
    score = 0
    length = len(password)

    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)

    pool = 0
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_symbol:
        pool += 32
    if any(ord(c) > 127 for c in password):
        pool += 20

    entropy_bits = round(length * math.log2(pool), 1) if (length and pool) else 0.0
    crack_time = _format_crack_time(entropy_bits)

    if length < 8:
        score += 45
        signals.append(Signal("Çok Kısa Parola", "critical", 45, f"Parola yalnızca {length} karakter. En az 12–16 karakter önerilir."))
    elif length < 12:
        score += 20
        signals.append(Signal("Orta Uzunluk", "medium", 20, f"Parola {length} karakter. NIST/OWASP en az 12+ karakter önerir."))

    missing_classes = []
    if not has_lower:
        missing_classes.append("küçük harf")
    if not has_upper:
        missing_classes.append("büyük harf")
    if not has_digit:
        missing_classes.append("rakam")
    if not has_symbol:
        missing_classes.append("özel sembol")
    if len(missing_classes) >= 2:
        score += 20
        signals.append(
            Signal("Düşük Karakter Çeşitliliği", "medium", 20, f"Eksik karakter türleri: {', '.join(missing_classes)}.")
        )

    lower_pw = password.lower()
    matched_weak = [p for p in COMMON_WEAK_PATTERNS if p in lower_pw]
    if matched_weak:
        score += 35
        signals.append(
            Signal("Sözlük / Yaygın Kalıp", "high", 35, f"Tahmin edilebilir yaygın ifade içeriyor ({matched_weak[0]}).")
        )

    if re.search(r"(.)\1\1", password):
        score += 15
        signals.append(Signal("Tekrarlayan Karakterler", "medium", 15, "Aynı karakter 3 veya daha fazla kez art arda tekrarlanıyor."))

    sha1_hex = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hex[:5], sha1_hex[5:]
    breach_checked = False
    breach_count: int | None = None
    breach_error = ""

    if check_breach:
        try:
            resp = requests.get(
                f"https://api.pwnedpasswords.com/range/{prefix}",
                headers={"Add-Padding": "true", "User-Agent": "SiberKalkan-SOC/4.0"},
                timeout=timeout,
            )
            resp.raise_for_status()
            breach_count = parse_hibp_range_response(resp.text, suffix)
            breach_checked = True
            if breach_count > 0:
                score = max(score, 85) + 15
                signals.append(
                    Signal(
                        "Veri İhlalinde Sızdırılmış Parola (HIBP)",
                        "critical",
                        85,
                        f"Bu parola bilinen veri ihlallerinde {breach_count:,} kez sızdırılmış! Kesinlikle kullanmayın.",
                    )
                )
        except requests.RequestException as exc:
            breach_error = f"HIBP canlı kontrolüne erişilemedi ({type(exc).__name__})"

    score = min(100, score)
    level, status = _risk_level(score)
    if status == "safe":
        level = "GÜÇLÜ PAROLA"
    elif status == "medium":
        level = "ORTA DÜZEY (GELİŞTİRİLEBİLİR)"
    else:
        level = "ZAYIF / RİSKLİ PAROLA"

    return {
        "length": length,
        "entropy_bits": entropy_bits,
        "crack_time": crack_time,
        "k_anonymity_prefix": prefix,
        "breach_checked": breach_checked,
        "breach_count": breach_count,
        "breach_error": breach_error,
        "score": score,
        "level": level,
        "status": status,
        "signals": [s.__dict__ for s in signals],
    }


def generate_strong_password(length: int = 18) -> str:
    """Kriptografik olarak güvenli rastgele sayı üreteci (CSPRNG / secrets) ile güçlü parola üretir."""
    safe_len = max(12, min(64, int(length)))
    symbols = "!@#$%^&*()-_=+?"
    required = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(symbols),
    ]
    alphabet = string.ascii_lowercase + string.ascii_uppercase + string.digits + symbols
    rest = [secrets.choice(alphabet) for _ in range(safe_len - len(required))]
    chars = required + rest
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


# ---------------------------------------------------------------------------
# 10. MODÜL 5 (SOC/DFIR): Ham E-Posta Başlığı (.eml / Header) Adli Analizi
# ---------------------------------------------------------------------------

IPV4_REGEX = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def _extract_email_domain(header_val: str) -> str:
    _, addr = parseaddr(header_val or "")
    if "@" in addr:
        return addr.split("@", 1)[1].strip().lower()
    return ""


def analyze_email_headers(raw_headers: str) -> dict[str, Any]:
    """Ham e-posta başlıklarını (Received zinciri, SPF/DKIM/DMARC, Reply-To spoofing) analiz eder."""
    msg = EmailParser(policy=email_policy.default).parsestr(raw_headers or "")
    signals: list[Signal] = []
    score = 0

    from_hdr = str(msg.get("From", "") or "")
    reply_to_hdr = str(msg.get("Reply-To", "") or "")
    return_path_hdr = str(msg.get("Return-Path", "") or "")
    to_hdr = str(msg.get("To", "") or "")
    subject_hdr = str(msg.get("Subject", "") or "")
    date_hdr = str(msg.get("Date", "") or "")
    msg_id_hdr = str(msg.get("Message-ID", "") or "")
    orig_ip_hdr = str(msg.get("X-Originating-IP", "") or "")

    from_domain = _extract_email_domain(from_hdr)
    reply_domain = _extract_email_domain(reply_to_hdr)
    return_domain = _extract_email_domain(return_path_hdr)

    if from_domain and reply_domain and _extract_registered_domain(from_domain) != _extract_registered_domain(reply_domain):
        score += 35
        signals.append(
            Signal(
                "Reply-To Sahteciliği / BEC Riski (MITRE T1566.002)",
                "critical",
                35,
                f"Gönderen ({from_domain}) ile Yanıt Adresi ({reply_domain}) farklı alan adlarına ait!",
            )
        )

    if from_domain and return_domain and _extract_registered_domain(from_domain) != _extract_registered_domain(return_domain):
        score += 25
        signals.append(
            Signal(
                "Return-Path (Zarf) Uyuşmazlığı",
                "high",
                25,
                f"Görünür gönderen ({from_domain}) ile gerçek zarf dönüş adresi ({return_domain}) uyuşmuyor.",
            )
        )

    if from_domain:
        brand, ratio = _check_typosquatting(from_domain)
        if brand:
            score += 40
            signals.append(
                Signal(
                    "Gönderen Alan Adında Marka Taklidi",
                    "critical",
                    40,
                    f"Gönderen '{from_domain}' bilinen '{brand}' alan adına %{int(ratio * 100)} benziyor.",
                )
            )

    # Authentication-Results / Received-SPF / DKIM-Signature incelemesi
    auth_headers = [str(v) for v in (msg.get_all("Authentication-Results") or [])]
    auth_blob = " ; ".join(auth_headers).lower()
    spf_hdr = " ".join(str(v) for v in (msg.get_all("Received-SPF") or [])).lower()

    def _extract_verdict(proto: str, blob: str, fallback: str = "") -> str:
        m = re.search(rf"\b{proto}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)", blob)
        if m:
            return m.group(1)
        if fallback:
            m2 = re.match(r"^\s*(pass|fail|softfail|neutral|none)", fallback)
            if m2:
                return m2.group(1)
        return "bulunamadı"

    spf_verdict = _extract_verdict("spf", auth_blob, spf_hdr)
    dkim_verdict = _extract_verdict("dkim", auth_blob)
    dmarc_verdict = _extract_verdict("dmarc", auth_blob)
    has_dkim_sig = bool(msg.get("DKIM-Signature"))

    if spf_verdict in {"fail", "softfail"}:
        score += 25
        signals.append(Signal(f"SPF Doğrulama Hatası ({spf_verdict})", "high", 25, "Gönderen sunucu bu alan adı adına e-posta gönderme yetkisine sahip değil."))
    if dkim_verdict == "fail":
        score += 25
        signals.append(Signal("DKIM Kriptografik İmza Hatası", "high", 25, "E-postanın dijital imzası doğrulanamadı (içerik değiştirilmiş veya taklit edilmiş olabilir)."))
    elif not has_dkim_sig and dkim_verdict == "bulunamadı":
        score += 10
        signals.append(Signal("DKIM İmzası Eksik", "low", 10, "E-postada DKIM-Signature başlığı bulunmuyor."))
    if dmarc_verdict == "fail":
        score += 30
        signals.append(Signal("DMARC Politikası Başarısız", "critical", 30, "E-posta DMARC kimlik doğrulama ve hizalama denetiminden geçemedi."))

    # Received sunucu atlama zinciri (kronolojik: kaynak -> hedef)
    raw_received = [str(v) for v in (msg.get_all("Received") or [])]
    hops: list[dict[str, Any]] = []
    for idx, line in enumerate(reversed(raw_received), start=1):
        compact = re.sub(r"\s+", " ", line).strip()
        from_m = re.search(r"\bfrom\s+([^\s(;]+)", compact, re.IGNORECASE)
        by_m = re.search(r"\bby\s+([^\s(;]+)", compact, re.IGNORECASE)
        ips = sorted(set(IPV4_REGEX.findall(compact)))
        timestamp = compact.rsplit(";", 1)[-1].strip() if ";" in compact else ""
        hops.append(
            {
                "hop": idx,
                "from_host": from_m.group(1) if from_m else "-",
                "by_host": by_m.group(1) if by_m else "-",
                "ips": ips,
                "timestamp": timestamp[:60],
            }
        )

    score = min(100, score)
    level, status = _risk_level(score)
    return {
        "summary": {
            "from": from_hdr or "-",
            "reply_to": reply_to_hdr or "-",
            "return_path": return_path_hdr or "-",
            "to": to_hdr or "-",
            "subject": subject_hdr or "-",
            "date": date_hdr or "-",
            "message_id": msg_id_hdr or "-",
            "originating_ip": orig_ip_hdr or "-",
        },
        "auth_results": {
            "spf": spf_verdict,
            "dkim": dkim_verdict,
            "dmarc": dmarc_verdict,
            "has_dkim_signature": has_dkim_sig,
        },
        "hops": hops,
        "hop_count": len(hops),
        "score": score,
        "level": level,
        "status": status,
        "signals": [s.__dict__ for s in signals],
    }


# ---------------------------------------------------------------------------
# 11. MODÜL 6 (SOC): IOC Çıkarıcı, Defang/Refang & Threat Intel Pivot
# ---------------------------------------------------------------------------

EMAIL_IOC_REGEX = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
SHA256_REGEX = re.compile(r"\b[A-Fa-f0-9]{64}\b")
SHA1_REGEX = re.compile(r"\b[A-Fa-f0-9]{40}\b")
MD5_REGEX = re.compile(r"\b[A-Fa-f0-9]{32}\b")
CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
DOMAIN_IOC_REGEX = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,14}\b")

IGNORED_DOMAIN_SUFFIXES: frozenset[str] = frozenset(
    {".exe", ".dll", ".pdf", ".docx", ".xlsx", ".pptx", ".png", ".jpg", ".jpeg", ".zip", ".txt", ".py", ".js", ".html", ".json", ".log"}
)


def defang_ioc(value: str) -> str:
    """Tehlikeli URL, alan adı, IP veya e-postayı yanlışlıkla tıklanmayacak hâle (defang) getirir."""
    out = re.sub(r"^https://", "hxxps://", value, flags=re.IGNORECASE)
    out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
    out = out.replace(".", "[.]").replace("@", "[@]")
    return out


def refang_text(text: str) -> str:
    """Defang edilmiş göstergeleri (hxxp, [.], [@], [:]) tekrar standart biçime çevirir."""
    out = re.sub(r"hxxps", "https", text or "", flags=re.IGNORECASE)
    out = re.sub(r"hxxp", "http", out, flags=re.IGNORECASE)
    out = out.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[@]", "@")
    return out


def extract_and_defang_iocs(text: str) -> dict[str, Any]:
    """Ham log veya olay metninden tüm IOC'leri ayıklar, defang eder ve Threat Intel pivot linkleri üretir."""
    normalized = refang_text(text or "")

    urls = extract_urls(normalized)
    emails = sorted(set(EMAIL_IOC_REGEX.findall(normalized)))
    ipv4s = sorted(set(IPV4_REGEX.findall(normalized)))
    sha256s = sorted(set(m.lower() for m in SHA256_REGEX.findall(normalized)))
    sha1s = sorted(set(m.lower() for m in SHA1_REGEX.findall(normalized) if not any(m.lower() in s for s in sha256s)))
    md5s = sorted(
        set(
            m.lower()
            for m in MD5_REGEX.findall(normalized)
            if not any(m.lower() in s for s in sha256s) and not any(m.lower() in s for s in sha1s)
        )
    )
    cves = sorted(set(m.upper() for m in CVE_REGEX.findall(normalized)))

    # Alan adlarını çıkar (dosya uzantılarını ve IP'leri dışla)
    raw_domains = set(m.lower() for m in DOMAIN_IOC_REGEX.findall(normalized))
    for u in urls:
        h = (urlparse(u).hostname or "").lower()
        if h:
            raw_domains.add(h)
    domains = sorted(
        d
        for d in raw_domains
        if not any(d.endswith(ext) for ext in IGNORED_DOMAIN_SUFFIXES)
        and d not in ipv4s
        and not any(d == e.split("@", 1)[1].lower() for e in emails)
    )

    items: list[dict[str, Any]] = []
    for u in urls:
        items.append(
            {
                "type": "URL",
                "value": u,
                "defanged": defang_ioc(u),
                "pivots": [
                    {"name": "VirusTotal", "url": f"https://www.virustotal.com/gui/search/{quote(u, safe='')}"},
                    {"name": "URLhaus", "url": f"https://urlhaus.abuse.ch/browse.php?search={quote(u, safe='')}"},
                ],
            }
        )
    for d in domains:
        items.append(
            {
                "type": "Domain",
                "value": d,
                "defanged": defang_ioc(d),
                "pivots": [
                    {"name": "VirusTotal", "url": f"https://www.virustotal.com/gui/domain/{quote(d, safe='')}"},
                    {"name": "AlienVault OTX", "url": f"https://otx.alienvault.com/indicator/domain/{quote(d, safe='')}"},
                ],
            }
        )
    for ip in ipv4s:
        pub = is_ip_public(ip)
        pivots = (
            [
                {"name": "VirusTotal", "url": f"https://www.virustotal.com/gui/ip-address/{ip}"},
                {"name": "AbuseIPDB", "url": f"https://www.abuseipdb.com/check/{ip}"},
                {"name": "Shodan", "url": f"https://www.shodan.io/host/{ip}"},
            ]
            if pub
            else []
        )
        items.append(
            {
                "type": "IPv4 (Public)" if pub else "IPv4 (Özel/İç Ağ)",
                "value": ip,
                "defanged": defang_ioc(ip),
                "pivots": pivots,
            }
        )
    for h_type, hashes in (("SHA-256", sha256s), ("SHA-1", sha1s), ("MD5", md5s)):
        for h in hashes:
            items.append(
                {
                    "type": h_type,
                    "value": h,
                    "defanged": h,
                    "pivots": [
                        {"name": "VirusTotal", "url": f"https://www.virustotal.com/gui/file/{h}"},
                        {"name": "MalwareBazaar", "url": f"https://bazaar.abuse.ch/browse.php?search=hash:{h}"},
                    ],
                }
            )
    for cve in cves:
        items.append(
            {
                "type": "CVE",
                "value": cve,
                "defanged": cve,
                "pivots": [{"name": "NIST NVD", "url": f"https://nvd.nist.gov/vuln/detail/{cve}"}],
            }
        )
    for em in emails:
        items.append({"type": "E-posta", "value": em, "defanged": defang_ioc(em), "pivots": []})

    defanged_report = "\n".join(f"[{it['type']}] {it['defanged']}" for it in items) if items else "IOC bulunamadı."
    return {
        "total": len(items),
        "counts": {
            "urls": len(urls),
            "domains": len(domains),
            "ips": len(ipv4s),
            "hashes": len(sha256s) + len(sha1s) + len(md5s),
            "cves": len(cves),
            "emails": len(emails),
        },
        "items": items,
        "defanged_report": defanged_report,
    }


# ---------------------------------------------------------------------------
# 12. MODÜL 7 (SOC): Mini-CyberChef — Payload, JWT & PowerShell Çözücü
# ---------------------------------------------------------------------------

SUSPICIOUS_CMD_PATTERNS: tuple[tuple[str, str], ...] = (
    ("Invoke-Expression / IEX (MITRE T1059.001)", r"(?i)\b(?:invoke-expression|iex)\b"),
    ("Uzak Dosya İndirme (DownloadString/WebClient)", r"(?i)(?:downloadstring|downloadfile|net\.webclient|invoke-webrequest|curl\s+|wget\s+)"),
    ("Gizli PowerShell Penceresi (-w hidden / -nop)", r"(?i)(?:-w\s+hidden|-windowstyle\s+hidden|-nop|-noprofile|-ep\s+bypass)"),
    ("Dinamik Kod Çalıştırma (FromBase64String / eval)", r"(?i)(?:frombase64string|\beval\s*\(|\bexec\s*\()"),
)


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def _decode_jwt(token: str) -> dict[str, Any]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {"ok": False, "error": "Geçerli bir 3 parçalı JWT (header.payload.signature) biçimi değil."}
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception as exc:
        return {"ok": False, "error": f"JWT çözümlenemedi ({type(exc).__name__})."}

    findings: list[dict[str, Any]] = []
    alg = str(header.get("alg", "")).strip()
    if alg.lower() == "none" or not alg:
        findings.append(
            {
                "category": "KRİTİK JWT Zafiyeti: alg=none (İmza Atlatma)",
                "severity": "critical",
                "detail": "Token 'alg: none' kullanıyor! Sunucu imza doğrulamasını atlatmaya açık olabilir.",
            }
        )
    elif alg.upper().startswith("HS"):
        findings.append(
            {
                "category": f"Simetrik JWT Algoritması ({alg})",
                "severity": "low",
                "detail": "HMAC tabanlı algoritma kullanılıyor; zayıf secret anahtarı kaba kuvvetle kırılabilir.",
            }
        )

    exp = payload.get("exp")
    if exp is None:
        findings.append(
            {
                "category": "Süre Sonu (exp) Alanı Eksik",
                "severity": "medium",
                "detail": "JWT içinde geçerlilik bitiş tarihi (exp) tanımlanmamış; çalınan token süresiz kullanılabilir.",
            }
        )
    else:
        try:
            exp_dt = datetime.fromtimestamp(float(exp), tz=timezone.utc)
            if exp_dt < datetime.now(timezone.utc):
                findings.append(
                    {
                        "category": "Süresi Dolmuş JWT",
                        "severity": "medium",
                        "detail": f"Token süresi {exp_dt.strftime('%Y-%m-%d %H:%M UTC')} tarihinde dolmuş.",
                    }
                )
        except Exception:
            pass

    return {
        "ok": True,
        "detected_mode": "jwt",
        "decoded_text": json.dumps({"header": header, "payload": payload}, indent=2, ensure_ascii=False),
        "jwt_header": header,
        "jwt_payload": payload,
        "findings": findings,
        "extracted_urls": extract_urls(json.dumps(payload)),
    }


def deobfuscate_payload(raw_input: str, mode: str = "auto") -> dict[str, Any]:
    """Base64, URL-encode, Hex, JWT ve PowerShell -EncodedCommand yüklerini güvenle çözümler."""
    text = (raw_input or "").strip()
    if not text:
        return {"ok": False, "error": "Çözümlenecek bir veri girin."}

    chosen = (mode or "auto").lower().strip()
    if chosen == "auto":
        if re.fullmatch(r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*", text):
            chosen = "jwt"
        elif re.search(r"(?i)(?:-enc(?:odedcommand)?|-e)\s+[A-Za-z0-9+/=]{12,}", text):
            chosen = "powershell"
        elif "hxxp" in text.lower() or "[.]" in text:
            chosen = "refang"
        elif "%" in text and re.search(r"%[0-9A-Fa-f]{2}", text):
            chosen = "url"
        elif re.fullmatch(r"(?:0x)?[0-9A-Fa-f\s]{12,}", text) and len(re.sub(r"\s+", "", text)) % 2 == 0:
            chosen = "hex"
        else:
            chosen = "base64"

    if chosen == "jwt":
        return _decode_jwt(text)

    decoded = ""
    findings: list[dict[str, Any]] = []

    try:
        if chosen == "powershell":
            m = re.search(r"(?i)(?:-enc(?:odedcommand)?|-e)\s+([A-Za-z0-9+/=]+)", text)
            b64_blob = m.group(1) if m else text
            b64_blob += "=" * ((4 - len(b64_blob) % 4) % 4)
            raw_bytes = base64.b64decode(b64_blob)
            decoded = raw_bytes.decode("utf-16le", errors="replace").strip("\x00")
        elif chosen == "base64":
            compact = re.sub(r"\s+", "", text)
            compact += "=" * ((4 - len(compact) % 4) % 4)
            raw_bytes = base64.b64decode(compact)
            # UTF-16LE otomatik algılama (PowerShell çıplak base64 ise)
            if b"\x00" in raw_bytes[:20]:
                decoded = raw_bytes.decode("utf-16le", errors="replace").strip("\x00")
                chosen = "powershell (UTF-16LE Base64)"
            else:
                decoded = raw_bytes.decode("utf-8", errors="replace")
        elif chosen == "url":
            decoded = unquote(text)
        elif chosen == "hex":
            cleaned = re.sub(r"(?:0x|\\x|\s+)", "", text)
            decoded = bytes.fromhex(cleaned).decode("utf-8", errors="replace")
        elif chosen == "refang":
            decoded = refang_text(text)
        else:
            return {"ok": False, "error": f"Desteklenmeyen çözümleme modu: {chosen}"}
    except Exception as exc:
        return {"ok": False, "error": f"'{chosen}' çözümleme başarısız: {exc}"}

    for label, pat in SUSPICIOUS_CMD_PATTERNS:
        if re.search(pat, decoded):
            findings.append(
                {
                    "category": label,
                    "severity": "critical",
                    "detail": "Çözümlenen payload içinde saldırı / zararlı komut kalıbı tespit edildi!",
                }
            )

    return {
        "ok": True,
        "detected_mode": chosen,
        "decoded_text": decoded,
        "findings": findings,
        "extracted_urls": extract_urls(decoded),
    }