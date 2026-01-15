import os
import json
import base64
import hmac
import hashlib
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any, Tuple
from pathlib import Path

from fastapi import FastAPI, Request, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse, JSONResponse, FileResponse
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

# ======================================================
# Load .env dari ROOT project (WAJIB sebelum import router lain)
# ======================================================
ROOT_DIR = Path(__file__).resolve().parents[1]  # .../robihapos-deposit-be
try:
    from dotenv import load_dotenv

    ENV_PATH = ROOT_DIR / ".env"
    load_dotenv(dotenv_path=ENV_PATH, override=False)
except Exception:
    pass

# ======================================================
# Config
# ======================================================
APP_TZ = timezone(timedelta(hours=7))  # WIB

SQLITE_PATH = os.getenv("SQLITE_PATH", "robihapos_deposit.db")

WEB_APPKEY = (os.getenv("WEB_APPKEY") or "").strip()
WEBDEV_PRIVATE_KEY = (os.getenv("WEBDEV_PRIVATE_KEY") or "").strip()
HANDSHAKE_TOKEN_TTL_SEC = int(os.getenv("HANDSHAKE_TOKEN_TTL_SEC", "300"))

FE_URL_DEFAULT = os.getenv("FE_URL_DEFAULT", "/deposit")

WEBDEV_DEBUG_PAYLOAD = os.getenv("WEBDEV_DEBUG_PAYLOAD", "0").strip() == "1"
WEBDEV_DEBUG_MAXLEN = int(os.getenv("WEBDEV_DEBUG_MAXLEN", "120"))

WEB_SESSION_TTL_MIN = int(os.getenv("WEB_SESSION_TTL_MIN", "240"))
WEB_SESSION_ROLLING = os.getenv("WEB_SESSION_ROLLING", "1").strip() == "1"

DEPOSIT_REQ_WINDOW_SEC = int(os.getenv("DEPOSIT_REQ_WINDOW_SEC", "30"))
DEPOSIT_REQ_MAX = int(os.getenv("DEPOSIT_REQ_MAX", "2"))

# ======================================================
# Helpers
# ======================================================
def now_wib() -> datetime:
    return datetime.now(APP_TZ)

def iso(dt: datetime) -> str:
    return dt.isoformat()

def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(SQLITE_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def _sig_components(req: Request) -> Tuple[str, str]:
    ip = req.client.host if req.client else "?"
    ua = (req.headers.get("user-agent") or "").strip()
    return ip, ua

def signature_hash(req: Request) -> str:
    ip, ua = _sig_components(req)
    raw = f"{ip}|{ua}"
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()

def log_req(req: Request, tag: str, extra: Optional[Dict[str, Any]] = None):
    auth = req.headers.get("authorization") or req.headers.get("Authorization") or ""
    has_enc = auth.strip().startswith("ENC")
    ua = req.headers.get("user-agent") or ""
    ip = req.client.host if req.client else "?"
    msg = {
        "tag": tag,
        "ip": ip,
        "method": req.method,
        "path": req.url.path,
        "has_enc": has_enc,
        "ua_short": ua[:80],
        "sig": signature_hash(req)[:12],
        "appkey": (req.url.path.split("/")[2][:8] + "...") if req.url.path.startswith("/web/") or req.url.path.startswith("/api/") else "",
    }
    if extra:
        msg.update(extra)
    print("[REQ]", json.dumps(msg, ensure_ascii=False))

SENSITIVE_KEYS = {"token", "date", "signature", "key", "password", "pass", "pwd", "jwt", "access_token", "refresh_token"}

def _mask_value(v: Any, maxlen: int = 120) -> str:
    if v is None:
        return "null"
    if isinstance(v, (int, float, bool)):
        return str(v)
    s = str(v).replace("\n", "\\n").replace("\r", "\\r")
    return s if len(s) <= maxlen else (s[:maxlen] + "...(truncated)")

def debug_print_payload(data: Dict[str, Any]):
    if not WEBDEV_DEBUG_PAYLOAD:
        return
    keys = sorted(list(data.keys()))
    print("[WEBDEV][PAYLOAD] keys =", keys)
    preview = {}
    for k in keys:
        if k.lower() in SENSITIVE_KEYS:
            preview[k] = "(masked)"
        else:
            preview[k] = _mask_value(data.get(k), WEBDEV_DEBUG_MAXLEN)
    print("[WEBDEV][PAYLOAD] preview =", json.dumps(preview, ensure_ascii=False))

# ======================================================
# SQLite init (session by signature)
# ======================================================
def init_sqlite():
    conn = _db()
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS webdev_seen_tokens (
        token TEXT PRIMARY KEY,
        agent_code TEXT,
        created_at TEXT NOT NULL,
        used_at TEXT NOT NULL
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS web_sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        appkey TEXT NOT NULL,
        sig_hash TEXT NOT NULL,
        agent_code TEXT NOT NULL,
        idmember TEXT,
        payload_json TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL
    )
    """)
    cur.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_web_sessions_app_sig ON web_sessions(appkey, sig_hash)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_web_sessions_exp ON web_sessions(expires_at)")

    cur.execute("""
    CREATE TABLE IF NOT EXISTS rate_limits (
        k TEXT PRIMARY KEY,
        window_start INTEGER NOT NULL,
        count INTEGER NOT NULL
    )
    """)

    conn.commit()
    conn.close()

def mark_seen_token_once(token: str, agent_code: str) -> None:
    conn = _db()
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO webdev_seen_tokens(token, agent_code, created_at, used_at) VALUES(?,?,?,?)",
            (token, agent_code, iso(now_wib()), iso(now_wib()))
        )
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=401, detail="Handshake token sudah pernah digunakan (replay ditolak).")
    finally:
        conn.close()

def require_appkey(appkey: str):
    if not WEB_APPKEY:
        raise HTTPException(status_code=500, detail="WEB_APPKEY belum diset di env.")
    if (appkey or "").strip() != WEB_APPKEY:
        raise HTTPException(status_code=404, detail="Invalid appkey.")

def upsert_web_session(appkey: str, sig_hash: str, agent_code: str, idmember: str, payload: Dict[str, Any]):
    conn = _db()
    cur = conn.cursor()

    cur.execute("DELETE FROM web_sessions WHERE expires_at < ?", (iso(now_wib()),))

    exp = iso(now_wib() + timedelta(minutes=WEB_SESSION_TTL_MIN))
    now_s = iso(now_wib())
    payload_json = json.dumps(payload or {}, ensure_ascii=False)[:20000]

    row = cur.execute(
        "SELECT id FROM web_sessions WHERE appkey=? AND sig_hash=? LIMIT 1",
        (appkey, sig_hash),
    ).fetchone()

    if row:
        cur.execute(
            """
            UPDATE web_sessions
            SET agent_code=?, idmember=?, payload_json=?, expires_at=?, last_seen_at=?
            WHERE appkey=? AND sig_hash=?
            """,
            (agent_code, idmember, payload_json, exp, now_s, appkey, sig_hash)
        )
    else:
        cur.execute(
            """
            INSERT INTO web_sessions(appkey, sig_hash, agent_code, idmember, payload_json, created_at, expires_at, last_seen_at)
            VALUES(?,?,?,?,?,?,?,?)
            """,
            (appkey, sig_hash, agent_code, idmember, payload_json, now_s, exp, now_s)
        )

    conn.commit()
    conn.close()

def get_session(appkey: str, req: Request) -> Optional[Dict[str, Any]]:
    sig = signature_hash(req)
    conn = _db()
    cur = conn.cursor()

    row = cur.execute(
        """
        SELECT agent_code, idmember, expires_at
        FROM web_sessions
        WHERE appkey=? AND sig_hash=? AND expires_at > ?
        LIMIT 1
        """,
        (appkey, sig, iso(now_wib()))
    ).fetchone()

    if not row:
        conn.close()
        return None

    if WEB_SESSION_ROLLING:
        exp = iso(now_wib() + timedelta(minutes=WEB_SESSION_TTL_MIN))
        cur.execute(
            "UPDATE web_sessions SET expires_at=?, last_seen_at=? WHERE appkey=? AND sig_hash=?",
            (exp, iso(now_wib()), appkey, sig)
        )
        conn.commit()

    conn.close()
    return {
        "sig_hash": sig,
        "agent_code": row["agent_code"],
        "idmember": (row["idmember"] or "").strip(),
        "expires_at": row["expires_at"],
    }

def require_session(appkey: str, req: Request) -> Dict[str, Any]:
    sess = get_session(appkey, req)
    if not sess:
        raise HTTPException(status_code=401, detail="Belum login (session signature tidak ditemukan / expired).")
    return sess

# ======================================================
# WebDev decrypt (ENC Key+Signature)
# ======================================================
def _b64decode_loose(s: str) -> bytes:
    s = (s or "").strip()
    if not s:
        return b""
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.b64decode(s + pad)

def parse_webdev_auth_header(auth_header: str) -> Dict[str, str]:
    if not auth_header:
        raise HTTPException(status_code=401, detail="Authorization header kosong.")
    s = auth_header.strip()
    if not s.startswith("ENC"):
        raise HTTPException(status_code=401, detail="Format Authorization bukan ENC.")
    rest = s[3:].strip()
    parts = [p.strip() for p in rest.split(",")]
    kv = {}
    for p in parts:
        if "=" not in p:
            continue
        k, v = p.split("=", 1)
        kv[k.strip()] = v.strip().strip('"')
    if not kv.get("Key") or not kv.get("Signature"):
        raise HTTPException(status_code=401, detail="Key/Signature tidak ditemukan di header ENC.")
    return {"Key": kv["Key"], "Signature": kv["Signature"]}

def decrypt_webdev_signature(signature_b64: str, authkey_b64: str, private_key_b64: str) -> str:
    if not private_key_b64:
        raise HTTPException(status_code=500, detail="WEBDEV_PRIVATE_KEY belum diset (cek .env).")

    pesan = _b64decode_loose(signature_b64)
    decode64 = _b64decode_loose(authkey_b64)

    sha512_hex = hashlib.sha512(decode64).hexdigest().encode("utf-8")
    decode64sha512 = base64.b64decode(sha512_hex, validate=False)

    mix = _b64decode_loose(private_key_b64)

    iv_len = 16
    if len(mix) < iv_len + 64 + 1:
        raise HTTPException(status_code=401, detail="Private key format tidak valid (mix terlalu pendek).")

    iv = mix[:iv_len]
    hashhmac = mix[iv_len:iv_len + 64]
    opensslenc = mix[iv_len + 64:]

    try:
        cipher = Cipher(algorithms.AES(decode64), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded = decryptor.update(opensslenc) + decryptor.finalize()
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Gagal AES decrypt: {e}")

    if not padded:
        raise HTTPException(status_code=401, detail="AES decrypt hasil kosong.")

    pad_len = padded[-1]
    if 1 <= pad_len <= 16:
        data_bytes = padded[:-pad_len]
    else:
        data_bytes = padded

    hashhmac_new = hmac.new(decode64sha512, opensslenc, digestmod=hashlib.sha3_512).digest()
    if not hmac.compare_digest(hashhmac, hashhmac_new):
        raise HTTPException(status_code=401, detail="HMAC mismatch (payload tidak valid).")

    try:
        priv = load_pem_private_key(data_bytes, password=None)
        plain = priv.decrypt(
            pesan,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA1()),
                algorithm=hashes.SHA1(),
                label=None
            )
        )
        return plain.decode("utf-8", errors="replace")
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Gagal RSA decrypt: {e}")

# ======================================================
# FastAPI app
# ======================================================
app = FastAPI(title="Robiha Deposit BE")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/static", StaticFiles(directory="app/static"), name="static")

@app.on_event("startup")
async def on_startup():
    print(f"[BOOT] ROOT_DIR = {ROOT_DIR}")
    print(f"[BOOT] SQLITE_PATH = {SQLITE_PATH}")
    print(f"[BOOT] WEB_APPKEY set? = {bool(WEB_APPKEY)}")
    print(f"[BOOT] WEBDEV_PRIVATE_KEY set? = {bool(WEBDEV_PRIVATE_KEY)}")
    print(f"[BOOT] HANDSHAKE_TOKEN_TTL_SEC = {HANDSHAKE_TOKEN_TTL_SEC}")
    print(f"[BOOT] SESSION TTL = {WEB_SESSION_TTL_MIN} ROLLING = {WEB_SESSION_ROLLING}")
    print("[BOOT] SIGNATURE = IP + UA")
    init_sqlite()

# ======================================================
# Import router SETELAH dotenv
# ======================================================
from .routers.deposit import router as deposit_router  # noqa: E402
app.include_router(deposit_router)

# ======================================================
# WEB endpoints (bootstrap & me)
# ======================================================
@app.get("/web/{appkey}/bootstrap")
async def web_bootstrap(appkey: str, req: Request, next: str = "/deposit"):
    require_appkey(appkey)
    log_req(req, "web_bootstrap_in", {"next": next})

    auth = req.headers.get("authorization") or req.headers.get("Authorization") or ""
    if not auth.strip().startswith("ENC"):
        raise HTTPException(status_code=401, detail="Authorization ENC wajib pada bootstrap.")

    kv = parse_webdev_auth_header(auth)
    plain = decrypt_webdev_signature(kv["Signature"], kv["Key"], WEBDEV_PRIVATE_KEY)

    try:
        payload = json.loads(plain)
        if not isinstance(payload, dict):
            raise ValueError("payload bukan object")
    except Exception:
        raise HTTPException(status_code=401, detail="Payload ENC bukan JSON object valid.")

    debug_print_payload(payload)

    idmember = (payload.get("idmember") or payload.get("agent") or "").strip()
    token = (payload.get("token") or "").strip()
    if not idmember:
        raise HTTPException(status_code=401, detail="idmember/agent kosong di payload.")
    if not token:
        raise HTTPException(status_code=401, detail="token kosong di payload.")

    mark_seen_token_once(token, idmember)

    sig = signature_hash(req)
    upsert_web_session(appkey, sig, agent_code=idmember, idmember=idmember, payload=payload)

    log_req(req, "web_bootstrap_ok", {"agent": idmember, "next": next})
    return RedirectResponse(url=(next or FE_URL_DEFAULT), status_code=302)

@app.get("/web/{appkey}/me")
async def web_me(appkey: str, req: Request):
    require_appkey(appkey)
    log_req(req, "web_me_in")
    sess = require_session(appkey, req)
    return {
        "ok": True,
        "agent": sess["agent_code"],
        "idmember": sess.get("idmember") or "",
        "auth": "signature (IP+UA)",
        "expires_at": sess.get("expires_at"),
    }

# ======================================================
# Static FE (dist) + SPA fallback (INI FIX /deposit 404)
# ======================================================
DIST_DIR = ROOT_DIR / "dist"

if DIST_DIR.exists() and (DIST_DIR / "index.html").exists():
    # Serve assets folder (Vite build)
    if (DIST_DIR / "assets").exists():
        app.mount("/assets", StaticFiles(directory=str(DIST_DIR / "assets")), name="assets")

    # Serve file root seperti /vite.svg, favicon, dll jika ada
    @app.get("/vite.svg")
    async def vite_svg():
        p = DIST_DIR / "vite.svg"
        if p.exists():
            return FileResponse(str(p))
        raise HTTPException(status_code=404, detail="Not found")

    @app.get("/favicon.ico")
    async def favicon():
        p = DIST_DIR / "favicon.ico"
        if p.exists():
            return FileResponse(str(p))
        raise HTTPException(status_code=404, detail="Not found")

    # SPA fallback: semua route UI (contoh /deposit) => index.html
    @app.get("/{full_path:path}")
    async def spa_fallback(full_path: str):
        # Jangan ganggu API routes
        if full_path.startswith("api/") or full_path.startswith("web/"):
            raise HTTPException(status_code=404, detail="Not found")

        file_path = DIST_DIR / full_path
        if file_path.exists() and file_path.is_file():
            return FileResponse(str(file_path))

        return FileResponse(str(DIST_DIR / "index.html"))
else:
    @app.get("/")
    async def root_hint():
        return JSONResponse({"ok": True, "hint": "dist folder tidak ditemukan. Jalankan FE build lalu taruh ke dist."})
