"""SiberKalkan v4 — SOC & DFIR Analist İş İstasyonu (OWASP + SSRF + Rate-Limit Flask Sunucusu).

Özellikler:
- Sıfır kalıcı dosya/veri kaydı (tüm analizler yalnızca RAM üzerinde çalışır).
- Kendi HTTP yanıtlarında sıkı OWASP güvenlik başlıkları (CSP, X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy, Permissions-Policy) uygular.
- Canlı ağ sorgusu yapan uç noktalarda IP tabanlı bellek içi hız sınırlama (Rate Limit).
- 7 birleşik modül için REST API: Link/QR/TLS/SPF, KVKK DLP, Dosya/Metadata,
  Parola K-Anonymity, E-Posta Header DFIR, IOC Defang/Pivot ve Mini-CyberChef.
"""

from __future__ import annotations

from collections import deque
import io
import pathlib
import threading
import time

from flask import Flask, Response, jsonify, request, send_file

from security_engine import (
    analyze_email_headers,
    analyze_file_security,
    analyze_message_and_urls,
    analyze_password_security,
    decode_qr_from_bytes,
    deobfuscate_payload,
    extract_and_defang_iocs,
    generate_strong_password,
    mask_sensitive_text,
    sanitize_file_metadata,
)

BASE_DIR = pathlib.Path(__file__).resolve().parent

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB RAM koruma sınırı

# Bellek içi kayan pencere (sliding-window) Rate Limiter: dakikada en fazla 30 canlı ağ taraması
_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, deque[float]] = {}
RATE_LIMIT_MAX = 30
RATE_LIMIT_WINDOW = 60.0


def _client_ip() -> str:
    fwd = request.headers.get("X-Forwarded-For", "")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.remote_addr or "127.0.0.1"


def _check_rate_limit() -> tuple[bool, int]:
    now = time.monotonic()
    ip = _client_ip()
    with _RATE_LOCK:
        bucket = _RATE_BUCKETS.setdefault(ip, deque())
        while bucket and now - bucket[0] > RATE_LIMIT_WINDOW:
            bucket.popleft()
        if len(bucket) >= RATE_LIMIT_MAX:
            retry_after = max(1, int(RATE_LIMIT_WINDOW - (now - bucket[0])))
            return False, retry_after
        bucket.append(now)
    return True, 0


@app.after_request
def apply_owasp_security_headers(response: Response) -> Response:
    """Platformun kendi yanıtlarına OWASP güvenlik başlıklarını ekler."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "frame-ancestors 'none';"
    )
    return response


@app.get("/")
def index() -> Response:
    """Aynı klasördeki modern SOC arayüzünü sunar."""
    return send_file(BASE_DIR / "index.html")


@app.post("/api/analyze-text")
def api_analyze_text() -> tuple[Response, int]:
    data = request.get_json(silent=True) or {}
    text = str(data.get("text", "")).strip()
    enable_network = bool(data.get("enable_network", True))
    if not text:
        return jsonify({"error": "Analiz edilecek bir metin veya link girin."}), 400
    if enable_network:
        allowed, retry = _check_rate_limit()
        if not allowed:
            resp = jsonify({"error": f"Hız sınırı aşıldı. Lütfen {retry} saniye sonra tekrar deneyin."})
            resp.headers["Retry-After"] = str(retry)
            return resp, 429
    return jsonify(analyze_message_and_urls(text, enable_network=enable_network)), 200


@app.post("/api/mask-pii")
def api_mask_pii() -> tuple[Response, int]:
    data = request.get_json(silent=True) or {}
    text = str(data.get("text", ""))
    if not text.strip():
        return jsonify({"error": "Taranacak bir metin girin."}), 400
    return jsonify(mask_sensitive_text(text)), 200


@app.post("/api/decode-qr")
def api_decode_qr() -> tuple[Response, int]:
    file = request.files.get("file")
    if not file or not file.filename:
        return jsonify({"error": "Lütfen bir QR kod görseli yükleyin."}), 400
    result = decode_qr_from_bytes(file.read())
    status_code = 200 if result.get("ok") else 422
    return jsonify(result), status_code


@app.post("/api/analyze-file")
def api_analyze_file() -> tuple[Response, int]:
    file = request.files.get("file")
    if not file or not file.filename:
        return jsonify({"error": "Lütfen analiz edilecek bir dosya seçin."}), 400
    content = file.read()
    return jsonify(analyze_file_security(file.filename, content)), 200


@app.post("/api/sanitize-file")
def api_sanitize_file() -> Response | tuple[Response, int]:
    file = request.files.get("file")
    if not file or not file.filename:
        return jsonify({"error": "Temizlenecek bir PNG, JPEG veya PDF dosyası seçin."}), 400
    sanitized = sanitize_file_metadata(file.filename, file.read())
    if sanitized is None:
        return jsonify({"error": "Bu dosya türü için otomatik metadata temizleme desteklenmiyor (PNG, JPEG, PDF desteklenir)."}), 422
    clean_bytes, out_name, mime = sanitized
    return send_file(
        io.BytesIO(clean_bytes),
        mimetype=mime,
        as_attachment=True,
        download_name=out_name,
    )


@app.post("/api/analyze-password")
def api_analyze_password() -> tuple[Response, int]:
    data = request.get_json(silent=True) or {}
    password = str(data.get("password", ""))
    check_breach = bool(data.get("check_breach", True))
    if not password:
        return jsonify({"error": "Analiz edilecek bir parola girin."}), 400
    if check_breach:
        allowed, retry = _check_rate_limit()
        if not allowed:
            resp = jsonify({"error": f"Hız sınırı aşıldı. Lütfen {retry} saniye sonra tekrar deneyin."})
            resp.headers["Retry-After"] = str(retry)
            return resp, 429
    return jsonify(analyze_password_security(password, check_breach=check_breach)), 200


@app.get("/api/generate-password")
def api_generate_password() -> tuple[Response, int]:
    try:
        length = int(request.args.get("length", "18"))
    except ValueError:
        length = 18
    return jsonify({"password": generate_strong_password(length)}), 200


@app.post("/api/analyze-headers")
def api_analyze_headers() -> tuple[Response, int]:
    data = request.get_json(silent=True) or {}
    raw_headers = str(data.get("headers", "")).strip()
    if not raw_headers:
        return jsonify({"error": "Analiz edilecek ham e-posta başlıklarını yapıştırın."}), 400
    return jsonify(analyze_email_headers(raw_headers)), 200


@app.post("/api/extract-iocs")
def api_extract_iocs() -> tuple[Response, int]:
    data = request.get_json(silent=True) or {}
    text = str(data.get("text", "")).strip()
    if not text:
        return jsonify({"error": "IOC çıkarılacak bir log veya olay metni girin."}), 400
    return jsonify(extract_and_defang_iocs(text)), 200


@app.post("/api/deobfuscate")
def api_deobfuscate() -> tuple[Response, int]:
    data = request.get_json(silent=True) or {}
    payload = str(data.get("payload", "")).strip()
    mode = str(data.get("mode", "auto")).strip()
    if not payload:
        return jsonify({"error": "Çözümlenecek bir payload, Base64, JWT veya komut girin."}), 400
    result = deobfuscate_payload(payload, mode=mode)
    return jsonify(result), (200 if result.get("ok") else 422)


if __name__ == "__main__":
    print("SiberKalkan v4 SOC Workbench başlatıldı -> http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)