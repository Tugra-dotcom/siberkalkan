"""SiberKalkan Web Platformu — OWASP Sıkılaştırılmış Flask Sunucusu.

Özellikler:
- Sıfır kalıcı dosya/veri kaydı (tüm analizler yalnızca RAM üzerinde çalışır).
- Kendi HTTP yanıtlarında sıkı OWASP güvenlik başlıkları (CSP, X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy) uygular.
- 3 birleşik modül için REST API: Link/Sosyal Mühendislik + QR, KVKK/LLM DLP
  Maskeleme ve Dosya Güvenlik/Metadata Arındırma.
"""

from __future__ import annotations

import io
import pathlib

from flask import Flask, Response, jsonify, request, send_file

from security_engine import (
    analyze_file_security,
    analyze_message_and_urls,
    decode_qr_from_bytes,
    mask_sensitive_text,
    sanitize_file_metadata,
)

BASE_DIR = pathlib.Path(__file__).resolve().parent

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB RAM koruma sınırı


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


if __name__ == "__main__":
    print("SiberKalkan SOC Konsolu başlatıldı -> http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)