"""Consent-gated visitor log. Python standard library only."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from zoneinfo import ZoneInfo

BASE_DIR = Path(__file__).resolve().parent
HTML_PATH = BASE_DIR / "index.html"
PORT = int(os.environ.get("PORT", "3000"))
DB_PATH = Path(os.environ.get("DB_PATH", str(BASE_DIR / "visitors.db")))
WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK", "").strip()
# Enable only on a hosting platform whose reverse proxy overwrites X-Forwarded-For.
TRUST_PROXY = os.environ.get("TRUST_PROXY", "0") == "1"
RATE_LIMIT_SECONDS = int(os.environ.get("RATE_LIMIT_SECONDS", "30"))
MAX_BODY = 2048
RATE_LOCK = __import__("threading").Lock()
LAST_SUBMISSION: dict[str, float] = {}
KST = ZoneInfo("Asia/Seoul")

try:
    HTML = HTML_PATH.read_bytes()
except OSError as exc:
    raise SystemExit(f"index.html을 읽을 수 없습니다: {exc}")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def db_connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    conn.execute("PRAGMA busy_timeout=10000")
    return conn


def db_init():
    with db_connect() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS visits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            ip TEXT NOT NULL,
            isp TEXT,
            country TEXT,
            region TEXT,
            city TEXT,
            user_agent TEXT,
            page TEXT NOT NULL,
            consent INTEGER NOT NULL CHECK(consent = 1)
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_visits_created_at ON visits(created_at)")
        conn.execute("DELETE FROM visits WHERE created_at < ?", ((utc_now().timestamp() - 30 * 86400),))


def client_ip(handler: BaseHTTPRequestHandler) -> str:
    candidate = handler.client_address[0]
    if TRUST_PROXY:
        # Trust this only when the hosting reverse proxy sanitizes/overwrites this header.
        forwarded = handler.headers.get("X-Forwarded-For", "")
        if forwarded:
            candidate = forwarded.split(",", 1)[0].strip()
    if candidate.startswith("::ffff:"):
        candidate = candidate[7:]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return "unknown"


def geo_lookup(ip: str) -> dict:
    """Return approximate IP geolocation only; never GPS or street-level location."""
    try:
        parsed = ipaddress.ip_address(ip)
        if parsed.is_private or parsed.is_loopback or parsed.is_link_local or parsed.is_reserved:
            return {}
    except ValueError:
        return {}

    # HTTPS endpoint. Provider receives the visitor IP; this is disclosed in the consent UI.
    url = "https://ipwho.is/" + urllib.parse.quote(ip, safe="") + "?fields=success,country,region,city,connection"
    request = urllib.request.Request(url, headers={"User-Agent": "IPTool/3.0", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            data = json.loads(response.read(256_000).decode("utf-8"))
        if not data.get("success"):
            return {}
        connection = data.get("connection") or {}
        return {
            "isp": str(connection.get("isp") or "")[:160] or None,
            "country": str(data.get("country") or "")[:100] or None,
            "region": str(data.get("region") or "")[:100] or None,
            "city": str(data.get("city") or "")[:100] or None,
        }
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        print("Geo lookup unavailable:", type(exc).__name__)
        return {}


def discord_send(record: dict) -> bool:
    if not WEBHOOK_URL:
        return False
    fields = [
        {"name": "동의", "value": "확인됨", "inline": True},
        {"name": "IP", "value": f"`{record['ip']}`", "inline": True},
        {"name": "통신사 (IP 추정)", "value": record.get("isp") or "조회 불가", "inline": True},
        {"name": "지역 (IP 추정)", "value": " / ".join(filter(None, [record.get("country"), record.get("region"), record.get("city")])) or "조회 불가"},
        {"name": "페이지", "value": record.get("page") or "/"},
        {"name": "브라우저 정보", "value": (record.get("user_agent") or "알 수 없음")[:900]},
    ]
    payload = {"allowed_mentions": {"parse": []}, "embeds": [{
        "title": "동의한 방문 기록",
        "color": 0x2A45F5,
        "timestamp": record["created_at"],
        "fields": fields,
    }]}
    request = urllib.request.Request(
        WEBHOOK_URL,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "IPTool/3.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=6) as response:
            response.read()
        return True
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        # DB storage is still successful; webhook outage must not make the browser retry.
        print("Discord delivery failed:", type(exc).__name__)
        return False


def json_bytes(obj: dict) -> bytes:
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = "IPTool/3.0"

    def log_message(self, fmt, *args):
        # Avoid default request logging that may include sensitive query strings.
        print("HTTP", self.command, self.path.split("?", 1)[0], args[1] if len(args) > 1 else "")

    def reply(self, status: int, body: bytes, content_type: str = "application/json; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self' https://fonts.googleapis.com https://fonts.gstatic.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self.reply(200, HTML, "text/html; charset=utf-8")
        elif self.path == "/health":
            self.reply(200, json_bytes({"ok": True, "service": "IPTool"}))
        else:
            self.reply(404, json_bytes({"ok": False, "error": "not_found"}))

    def do_POST(self):
        if self.path != "/api/verify":
            return self.reply(404, json_bytes({"ok": False, "error": "not_found"}))
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self.reply(400, json_bytes({"ok": False, "error": "bad_content_length"}))
        if length <= 0 or length > MAX_BODY:
            return self.reply(413, json_bytes({"ok": False, "error": "invalid_size"}))
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self.reply(400, json_bytes({"ok": False, "error": "bad_json"}))
        if not isinstance(data, dict) or data.get("consent") is not True:
            return self.reply(400, json_bytes({"ok": False, "error": "consent_required"}))

        ip = client_ip(self)
        now = time.time()
        with RATE_LOCK:
            last = LAST_SUBMISSION.get(ip, 0)
            if now - last < RATE_LIMIT_SECONDS:
                return self.reply(429, json_bytes({"ok": False, "error": "rate_limited", "retry_after": max(1, int(RATE_LIMIT_SECONDS - (now - last)))}))
            LAST_SUBMISSION[ip] = now
            # Keep this in-memory map bounded.
            if len(LAST_SUBMISSION) > 5000:
                cutoff = now - RATE_LIMIT_SECONDS * 2
                for key in [k for k, v in LAST_SUBMISSION.items() if v < cutoff]:
                    LAST_SUBMISSION.pop(key, None)

        geo = geo_lookup(ip)
        page = data.get("page", "/")
        if not isinstance(page, str):
            page = "/"
        page = re.sub(r"[\r\n\x00-\x1f]", "", page)[:300] or "/"
        created = utc_now()
        created_kst = created.astimezone(KST)
        record = {
            "ip": ip,
            **geo,
            "user_agent": self.headers.get("User-Agent", "")[:900],
            "page": page,
            "created_at": created_kst.isoformat(timespec="seconds"),
            "db_time": created.strftime("%Y-%m-%d %H:%M:%S"),
        }
        try:
            with db_connect() as conn:
                conn.execute("DELETE FROM visits WHERE created_at < ?", ((created.timestamp() - 30 * 86400),))
                conn.execute("""INSERT INTO visits
                    (created_at, ip, isp, country, region, city, user_agent, page, consent)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)""",
                    (record["db_time"], record["ip"], record.get("isp"), record.get("country"),
                     record.get("region"), record.get("city"), record["user_agent"], record["page"]))
        except sqlite3.Error as exc:
            print("Database write failed:", type(exc).__name__)
            return self.reply(500, json_bytes({"ok": False, "error": "storage_failed"}))

        webhook_ok = discord_send(record)
        # Return success once stored. A Discord outage must not cause duplicate retries.
        return self.reply(200, json_bytes({"ok": True, "stored": True, "notification_sent": webhook_ok,
                                           "geo_available": bool(geo)}))

    def do_HEAD(self):
        if self.path in ("/", "/index.html", "/health"):
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_error(404)


def main():
    db_init()
    print(f"IPTool V3 listening on 0.0.0.0:{PORT}")
    if not WEBHOOK_URL:
        print("Discord webhook is not configured; notifications are disabled.")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
