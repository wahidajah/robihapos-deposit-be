from __future__ import annotations

import os
import json
import sqlite3
import hashlib
import time
import uuid
import hmac
import re
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, List
from urllib.parse import urlencode, urlsplit

import httpx
from fastapi import APIRouter, HTTPException, Request, Body


# ======================================================
# Load .env dari ROOT project
# ======================================================
ROOT_DIR = Path(__file__).resolve().parents[2]  # .../robihapos-deposit-be
try:
    from dotenv import load_dotenv  # pip install python-dotenv
    load_dotenv(dotenv_path=ROOT_DIR / ".env", override=False)
except Exception:
    pass


router = APIRouter()
APP_TZ = timezone(timedelta(hours=7))  # WIB

# ===============================
# QRIS Config (manual mapping per agen)
# ===============================
QRIS_CONFIG_PATH = ROOT_DIR / "qris.config"

def _load_qris_config() -> Dict[str, str]:
    """
    Support:
    - JSON object: {"A01": "/static/qris/A01.png", ...}
    - ini-like: A01=/static/qris/A01.png
    """
    if not QRIS_CONFIG_PATH.exists():
        return {}

    raw = QRIS_CONFIG_PATH.read_text(encoding="utf-8").strip()
    if not raw:
        return {}

    # JSON mode
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            out = {}
            for k, v in (obj or {}).items():
                if not k:
                    continue
                out[str(k).strip().upper()] = str(v).strip()
            return out
        except Exception:
            return {}

    # ini-like mode
    out: Dict[str, str] = {}
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = (k or "").strip().upper()
        v = (v or "").strip()
        if k and v:
            out[k] = v
    return out


def _resolve_public_url(base: str, path_or_url: str) -> str:
    """
    - If already http(s), return as-is
    - If startswith '/', attach base
    - Else treat as file under /static/qris/<name>
    """
    v = (path_or_url or "").strip()
    if not v:
        return ""

    if v.startswith("http://") or v.startswith("https://"):
        return v

    if v.startswith("/"):
        return f"{base}{v}"

    # fallback: filename inside static/qris
    return f"{base}/static/qris/{v}"

# ======================================================
# Utils
# ======================================================
def now_wib() -> datetime:
    return datetime.now(APP_TZ)


def iso(dt: datetime) -> str:
    return dt.isoformat()


def _env(name: str, default: str = "") -> str:
    return (os.getenv(name) or default).strip()


def _clean_kode_reseller(kode: str) -> str:
    return (kode or "").strip().upper()


def signature_hash(req: Request) -> str:
    ip = req.client.host if req.client else "?"
    ua = (req.headers.get("user-agent") or "").strip()
    raw = f"{ip}|{ua}"
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()


def require_appkey(appkey: str):
    web_appkey = _env("WEB_APPKEY", "")
    if not web_appkey:
        raise HTTPException(status_code=500, detail="WEB_APPKEY belum diset di env.")
    if (appkey or "").strip() != web_appkey:
        raise HTTPException(status_code=404, detail="Invalid appkey.")


# ======================================================
# SQLite (session + ticket snapshot)
# ======================================================
def _sqlite_path() -> str:
    return _env("SQLITE_PATH", "robihapos_deposit.db")


def _ttl_min() -> int:
    v = _env("WEB_SESSION_TTL_MIN", "240")
    try:
        return int(v)
    except Exception:
        return 240


def _rolling() -> bool:
    return _env("WEB_SESSION_ROLLING", "1") == "1"


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(_sqlite_path(), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_tables(conn: sqlite3.Connection):
    cur = conn.cursor()

    # session
    cur.execute(
        """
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
        """
    )
    cur.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_web_sessions_app_sig ON web_sessions(appkey, sig_hash)")

    # ticket snapshot (key = kode_inbox)
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS deposit_ticket_snapshots (
            kode_inbox INTEGER PRIMARY KEY,
            kode_reseller TEXT NOT NULL,
            amount INTEGER NOT NULL,
            transfer_amount INTEGER,
            bank_code TEXT,
            bank_name TEXT,
            account_name TEXT,
            account_no TEXT,
            pesan TEXT,
            expires_at TEXT,
            created_at TEXT NOT NULL,
            raw_json TEXT
        )
        """
    )
    cur.execute("CREATE INDEX IF NOT EXISTS ix_deposit_ticket_snapshots_kode_reseller ON deposit_ticket_snapshots(kode_reseller)")

    # ---- MIGRATION: add missing columns (sqlite safe) ----
    cols = [r[1] for r in cur.execute("PRAGMA table_info(deposit_ticket_snapshots)").fetchall()]
    def addcol(name: str, ddl: str):
        if name not in cols:
            cur.execute(f"ALTER TABLE deposit_ticket_snapshots ADD COLUMN {name} {ddl}")

    addcol("trxid", "INTEGER")
    addcol("retail_pay_code", "TEXT")
    addcol("retail_sn", "TEXT")
    addcol("updated_at", "TEXT")

    cur.execute("CREATE INDEX IF NOT EXISTS ix_deposit_ticket_snapshots_trxid ON deposit_ticket_snapshots(trxid)")

    conn.commit()

def _require_session(appkey: str, req: Request) -> Dict[str, Any]:
    sig = signature_hash(req)
    conn = _db()
    _ensure_tables(conn)
    cur = conn.cursor()

    row = cur.execute(
        """
        SELECT agent_code, idmember, expires_at
        FROM web_sessions
        WHERE appkey=? AND sig_hash=? AND expires_at > ?
        LIMIT 1
        """,
        (appkey, sig, iso(now_wib())),
    ).fetchone()

    if not row:
        conn.close()
        raise HTTPException(status_code=401, detail="Belum login / session signature tidak ditemukan / expired.")

    if _rolling():
        exp = iso(now_wib() + timedelta(minutes=_ttl_min()))
        cur.execute(
            "UPDATE web_sessions SET expires_at=?, last_seen_at=? WHERE appkey=? AND sig_hash=?",
            (exp, iso(now_wib()), appkey, sig),
        )
        conn.commit()

    sess = {
        "sig_hash": sig,
        "agent_code": (row["agent_code"] or "").strip(),
        "idmember": (row["idmember"] or "").strip(),
        "expires_at": row["expires_at"],
    }
    conn.close()
    return sess


def _kode_reseller_from_session(sess: Dict[str, Any]) -> str:
    # default: pakai agent_code dulu
    return _clean_kode_reseller(sess.get("agent_code") or sess.get("idmember") or "")


# ======================================================
# Parse reply OtomaX: nominal transfer
# ======================================================
def _extract_transfer_amount_from_pesan(pesan: str) -> Dict[str, Any]:
    """
    Tangkap nominal transfer dari reply:
      "Mhn transfer Rp. 150.646 (HARUS SAMA) : ..."
    """
    text = (pesan or "").strip()
    if not text:
        return {"transfer_amount": None, "transfer_amount_text": None}

    m = re.search(r"transfer\s*Rp\.?\s*([0-9][0-9\.\,]*)", text, flags=re.IGNORECASE)
    if not m:
        return {"transfer_amount": None, "transfer_amount_text": None}

    raw = (m.group(1) or "").strip()           # "150.646"
    digits = re.sub(r"[^0-9]", "", raw)        # "150646"
    if not digits:
        return {"transfer_amount": None, "transfer_amount_text": raw}

    try:
        return {"transfer_amount": int(digits), "transfer_amount_text": raw}
    except Exception:
        return {"transfer_amount": None, "transfer_amount_text": raw}


# ======================================================
# Bank config (dari .env)
# ======================================================
def _bank_cfg(code: str) -> Dict[str, str]:
    c = (code or "").strip().upper()

    if c == "BCA":
        return {"bank": _env("DEPOSIT_BCA_BANK", "BCA"),
                "account_name": _env("DEPOSIT_BCA_NAME", ""),
                "account_no": _env("DEPOSIT_BCA_REK", "")}
    if c == "BNI":
        return {"bank": _env("DEPOSIT_BNI_BANK", "BNI"),
                "account_name": _env("DEPOSIT_BNI_NAME", ""),
                "account_no": _env("DEPOSIT_BNI_REK", "")}
    if c == "BRI":
        return {"bank": _env("DEPOSIT_BRI_BANK", "BRI"),
                "account_name": _env("DEPOSIT_BRI_NAME", ""),
                "account_no": _env("DEPOSIT_BRI_REK", "")}
    if c == "BSI":
        return {"bank": _env("DEPOSIT_BSI_BANK", "BSI"),
                "account_name": _env("DEPOSIT_BSI_NAME", ""),
                "account_no": _env("DEPOSIT_BSI_REK", "")}
    if c == "MANDIRI":
        return {"bank": _env("DEPOSIT_MANDIRI_BANK", "MANDIRI"),
                "account_name": _env("DEPOSIT_MANDIRI_NAME", ""),
                "account_no": _env("DEPOSIT_MANDIRI_REK", "")}

    return {"bank": c, "account_name": "", "account_no": ""}


# ===========================
# Retail methods + parser
# ===========================
RETAIL_METHODS = {
    "ALFAMART": {"prefix": "ALFA", "name": "Alfamart"},
    "INDOMARET": {"prefix": "INDO", "name": "Indomaret"},
}

def _is_retail_method(code: Optional[str]) -> bool:
    c = (code or "").strip().upper()
    return c in RETAIL_METHODS

def _extract_kode_bayar_from_pesan(pesan: str) -> Optional[str]:
    """
    Contoh pesan:
      "... SN: Kode Bayar anda: APCLRVQVLB46FK6, Pembayaran via Shopee ..."
    Ambil: APCLRVQVLB46FK6
    """
    text = (pesan or "").strip()
    if not text:
        return None

    # toleran variasi spasi & kapital
    m = re.search(r"kode\s*bayar\s*(?:anda)?\s*:\s*([A-Z0-9]{6,})", text, flags=re.IGNORECASE)
    if m:
        return (m.group(1) or "").strip().upper()

    return None

def _extract_refid_from_text(text: str) -> Optional[int]:
    """
    Ambil trxid internal dari format pesan OtomaX:
    contoh: "Refid#12 #10368147 Transaksi ..."
    return: 12
    """
    try:
        import re
        m = re.search(r"Refid#\s*(\d+)", text or "", flags=re.IGNORECASE)
        if not m:
            return None
        return int(m.group(1))
    except Exception:
        return None


def _pick_bank_code(method_code: Optional[str], otomax_pesan: str) -> str:
    """
    FE butuh "method_code" untuk render instruksi.
    Sekarang method_code bisa:
      - BANK: BCA/BNI/BRI/BSI/MANDIRI
      - RETAIL: ALFAMART/INDOMARET
    """
    c = (method_code or "").strip().upper()

    # bank codes
    if c in ("BCA", "BNI", "BRI", "BSI", "MANDIRI"):
        return c

    # retail codes
    if c in RETAIL_METHODS:
        return c

    return "BCA"

# ======================================================
# Gateway config + signature
# ======================================================
def _gateway_base() -> str:
    return _env("TIKET_API_BASE", "").rstrip("/")


def _gateway_secret() -> str:
    return _env("GATEWAY_HMAC_SECRET", "")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data or b"").hexdigest()


def _sign_gateway(method: str, full_url: str, body: bytes) -> Dict[str, str]:
    """
    Header signature gateway:
      X-TS, X-NONCE, X-SIGN
    StringToSign:
      "{ts}.{nonce}.{method}.{path_with_query}.{sha256(body)}"
    """
    secret = _gateway_secret()
    if not secret:
        return {}

    ts = str(int(time.time()))
    nonce = uuid.uuid4().hex

    sp = urlsplit(full_url)
    path = sp.path + (("?" + sp.query) if sp.query else "")

    s2s = f"{ts}.{nonce}.{method.upper()}.{path}.{_sha256_hex(body)}"
    sig = hmac.new(secret.encode("utf-8"), s2s.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"X-TS": ts, "X-NONCE": nonce, "X-SIGN": sig}

def _verify_gateway_callback(req: Request, raw_body: bytes) -> bool:
    """
    Verifikasi callback server-to-server dari gateway_app.
    Menggunakan skema signature yang sama dengan gateway_app:

      X-TS, X-NONCE, X-SIGN
      s2s = "{ts}.{nonce}.{method}.{path_with_query}.{sha256(body)}"

    NOTE:
    - Di sini kita cek timestamp skew supaya gak bisa replay lama.
    - Nonce replay protection bisa ditambah table khusus, tapi minimal ini sudah aman untuk internal.
    """
    secret = _gateway_secret()
    if not secret:
        return False

    ts = (req.headers.get("X-TS") or "").strip()
    nonce = (req.headers.get("X-NONCE") or "").strip()
    sign = (req.headers.get("X-SIGN") or "").strip()

    if not ts or not nonce or not sign:
        return False

    try:
        ts_i = int(ts)
    except Exception:
        return False

    nowu = int(time.time())
    # samakan dengan gateway_app (mereka pakai TS_SKEW_SEC), kita bikin konservatif 300s
    if abs(nowu - ts_i) > 300:
        return False

    method = (req.method or "").upper()
    path = req.url.path
    if req.url.query:
        path = path + "?" + req.url.query

    body_hash = _sha256_hex(raw_body or b"")
    s2s = f"{ts}.{nonce}.{method}.{path}.{body_hash}"

    expected = hmac.new(secret.encode("utf-8"), s2s.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.lower(), sign.lower())

# ===========================
# Verify callback dari gateway_app
# ===========================
TS_SKEW_SEC_CB = 120  # toleransi beda waktu 2 menit

def _const_time_equal(a: str, b: str) -> bool:
    try:
        return hmac.compare_digest((a or "").lower(), (b or "").lower())
    except Exception:
        return (a or "").lower() == (b or "").lower()

def _verify_gateway_callback(req: Request, raw_body: bytes) -> None:
    """
    Verifikasi signature callback dari gateway_app ke deposit.py
    Header wajib: X-TS, X-NONCE, X-SIGN
    StringToSign:
      "{ts}.{nonce}.{method}.{path_with_query}.{sha256(body)}"
    Secret: GATEWAY_HMAC_SECRET (HARUS sama dengan gateway_app.secret)
    """
    secret = _gateway_secret()
    if not secret:
        raise HTTPException(
            status_code=500,
            detail="GATEWAY_HMAC_SECRET belum diset (untuk verifikasi callback)."
        )

    ts = (req.headers.get("X-TS") or "").strip()
    nonce = (req.headers.get("X-NONCE") or "").strip()
    sign = (req.headers.get("X-SIGN") or "").strip()

    if not ts or not nonce or not sign:
        raise HTTPException(status_code=401, detail="Missing signature headers (X-TS, X-NONCE, X-SIGN).")

    try:
        ts_i = int(ts)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid X-TS")

    nowu = int(time.time())
    if abs(nowu - ts_i) > TS_SKEW_SEC_CB:
        raise HTTPException(status_code=401, detail="Signature timestamp skew too large")

    method = (req.method or "").upper()
    path = req.url.path
    if req.url.query:
        path = path + "?" + req.url.query

    body_hash = _sha256_hex(raw_body or b"")
    s2s = f"{ts}.{nonce}.{method}.{path}.{body_hash}"

    expected = hmac.new(secret.encode("utf-8"), s2s.encode("utf-8"), hashlib.sha256).hexdigest()

    if not hmac.compare_digest(expected.lower(), sign.lower()):
        raise HTTPException(status_code=401, detail="Invalid signature")


async def _gw_get(path: str, params: Optional[Dict[str, Any]] = None, timeout_sec: float = 20.0) -> Dict[str, Any]:
    base = _gateway_base()
    if not base:
        raise HTTPException(status_code=500, detail="TIKET_API_BASE belum diset di .env (endpoint gateway).")

    url = f"{base}{path}"
    params = params or {}

    full_url = url
    if params:
        full_url = url + "?" + urlencode({k: str(v) for k, v in params.items()})

    headers = _sign_gateway("GET", full_url, b"")
    async with httpx.AsyncClient(timeout=timeout_sec) as client:
        r = await client.get(url, params=params, headers=headers)

    if r.status_code != 200:
        raise HTTPException(status_code=502, detail=f"Gateway GET {path} gagal: HTTP {r.status_code} - {r.text[:200]}")
    try:
        return r.json()
    except Exception:
        raise HTTPException(status_code=502, detail=f"Gateway GET {path} response bukan JSON valid.")


async def _gw_post(path: str, payload: Dict[str, Any], timeout_sec: float = 25.0) -> Dict[str, Any]:
    base = _gateway_base()
    if not base:
        raise HTTPException(status_code=500, detail="TIKET_API_BASE belum diset di .env (endpoint gateway).")

    url = f"{base}{path}"
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", **_sign_gateway("POST", url, body)}

    try:
        async with httpx.AsyncClient(timeout=timeout_sec) as client:
            r = await client.post(url, content=body, headers=headers)
    except httpx.ConnectError as e:
        raise HTTPException(
            status_code=502,
            detail=f"Gagal konek ke gateway ({base}). Pastikan gateway_app ON & host/port benar. Err: {e}",
        )
    except httpx.RequestError as e:
        raise HTTPException(status_code=502, detail=f"Gateway request error ({base}): {e}")

    if r.status_code != 200:
        raise HTTPException(status_code=502, detail=f"Gateway POST {path} gagal: HTTP {r.status_code} - {r.text[:200]}")

    try:
        return r.json()
    except Exception:
        raise HTTPException(status_code=502, detail=f"Gateway POST {path} response bukan JSON valid.")


# ======================================================
# Gateway ops
# ======================================================
async def _gw_fetch_reseller(kode: str) -> Dict[str, Any]:
    return await _gw_get("/reseller", params={"kode": _clean_kode_reseller(kode)}, timeout_sec=15.0)


async def _gw_create_tiket_deposit(
    kode_reseller: str,
    jumlah: int,
    method_code: Optional[str] = None,
    timeout: int = 5,
) -> Dict[str, Any]:
    """
    Gateway: POST /tiket-deposit

    Konsisten: BE hanya kirim:
      - kode_reseller
      - jumlah
      - method_code (BANK/ALFAMART/INDOMARET)
    Sisanya (pin, nomor terdaftar, format tiket/ALFA/INDO) dibangun oleh gateway.
    """
    payload: Dict[str, Any] = {
        # kirim keduanya biar kompatibel dengan gateway lama/baru
        "kode_reseller": _clean_kode_reseller(kode_reseller),
        "kode": _clean_kode_reseller(kode_reseller),
        "jumlah": int(jumlah),
        "timeout": int(timeout),
    }
    if method_code:
        payload["method_code"] = str(method_code).strip().upper()

    # PENTING: gunakan payload= (bukan json_body=) biar nyambung dg _gw_post kamu
    return await _gw_post("/tiket-deposit", payload=payload, timeout_sec=25.0)


async def _gw_fetch_history(kode_reseller: str, limit: int) -> Dict[str, Any]:
    # history dari SQL Server via gateway_app
    return await _gw_get(
        "/tiket-deposit",
        params={"kode_reseller": _clean_kode_reseller(kode_reseller), "limit": int(limit)},
        timeout_sec=20.0,
    )

# ======================================================
# Ticket snapshot (SQLite)
# ======================================================
def _save_ticket_snapshot(
    kode_inbox: int,
    kode_reseller: str,
    amount: int,
    transfer_amount: Optional[int],
    bank_code: str,
    bank_name: str,
    account_name: str,
    account_no: str,
    pesan: str,
    expires_at: Optional[str],
    raw_json: Dict[str, Any],
):
    # ambil trxid dari gateway response (gateway_app mengirim trxid untuk retail)
    trxid = None
    try:
        trxid = (raw_json or {}).get("data", {}).get("trxid")
        if trxid is None:
            trxid = (raw_json or {}).get("trxid")
        if trxid is not None:
            trxid = int(trxid)
    except Exception:
        trxid = None

    # retail pay_code (biasanya belum ada di response awal)
    retail_pay_code = None
    retail_sn = None
    try:
        retail_pay_code = _extract_kode_bayar_from_pesan(pesan or "")
    except Exception:
        retail_pay_code = None

    conn = _db()
    _ensure_tables(conn)
    cur = conn.cursor()

    cur.execute(
        """
        INSERT OR REPLACE INTO deposit_ticket_snapshots
        (kode_inbox, kode_reseller, amount, transfer_amount, bank_code, bank_name, account_name, account_no, pesan, expires_at, created_at, raw_json,
         trxid, retail_pay_code, retail_sn, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?)
        """,
        (
            int(kode_inbox),
            _clean_kode_reseller(kode_reseller),
            int(amount),
            int(transfer_amount) if transfer_amount is not None else None,
            (bank_code or "").strip().upper(),
            (bank_name or "").strip(),
            (account_name or "").strip(),
            (account_no or "").strip(),
            (pesan or "").strip(),
            expires_at,
            iso(now_wib()),
            json.dumps(raw_json, ensure_ascii=False),

            trxid,
            retail_pay_code,
            retail_sn,
            iso(now_wib()),
        ),
    )
    conn.commit()
    conn.close()

def _get_ticket_snapshot(kode_inbox: int) -> Optional[Dict[str, Any]]:
    conn = _db()
    _ensure_tables(conn)
    cur = conn.cursor()
    row = cur.execute(
        """
        SELECT * FROM deposit_ticket_snapshots
        WHERE kode_inbox=?
        LIMIT 1
        """,
        (int(kode_inbox),),
    ).fetchone()
    conn.close()
    if not row:
        return None

    raw_json = None
    try:
        raw_json = json.loads(row["raw_json"] or "{}")
    except Exception:
        raw_json = {}

    return {
        "kode_inbox": row["kode_inbox"],
        "kode_reseller": row["kode_reseller"],
        "amount": row["amount"],
        "transfer_amount": row["transfer_amount"],
        "bank_code": row["bank_code"],
        "bank_name": row["bank_name"],
        "account_name": row["account_name"],
        "account_no": row["account_no"],
        "pesan": row["pesan"],
        "expires_at": row["expires_at"],
        "created_at": row["created_at"],

        # ✅ penting untuk retail callback
        "trxid": row["trxid"],
        "retail_pay_code": row["retail_pay_code"],
        "retail_sn": row["retail_sn"],
        "updated_at": row["updated_at"],

        "raw": raw_json,
    }

# =========================
# Change bank (update snapshot ONLY, no OtomaX)
# =========================

BANK_SWITCH_CODES = {"BCA", "BRI", "BSI", "MANDIRI", "BNI"}

def _update_ticket_bank_snapshot(kode_inbox: int, bank_code: str) -> bool:
    bank_code = (bank_code or "").strip().upper()
    if not bank_code or bank_code not in BANK_SWITCH_CODES:
        return False

    cfg = _bank_cfg(bank_code)
    bank_name = (cfg.get("bank") or bank_code).strip()
    account_name = (cfg.get("account_name") or "").strip()
    account_no = (cfg.get("account_no") or "").strip()

    conn = _db()
    _ensure_tables(conn)
    cur = conn.cursor()

    cur.execute(
        """
        UPDATE deposit_ticket_snapshots
        SET bank_code=?,
            bank_name=?,
            account_name=?,
            account_no=?,
            updated_at=?
        WHERE kode_inbox=?
        """,
        (
            bank_code,
            bank_name,
            account_name,
            account_no,
            iso(now_wib()),
            int(kode_inbox),
        ),
    )
    conn.commit()
    ok = (cur.rowcount or 0) > 0
    conn.close()
    return ok


@router.post("/api/{appkey}/deposit/ticket/{kode_inbox}/change-bank")
async def deposit_ticket_change_bank(appkey: str, req: Request, kode_inbox: int, body: Dict[str, Any]):
    """
    Ganti bank transfer TANPA bikin tiket ulang ke OtomaX.
    Hanya update kolom snapshot: bank_code, bank_name, account_name, account_no.
    """
    require_appkey(appkey)
    _ = _require_session(appkey, req)

    snap = _get_ticket_snapshot(int(kode_inbox))
    if not snap:
        return {
            "success": False,
            "message": "Snapshot tiket tidak ditemukan.",
            "kode_inbox": int(kode_inbox),
            "data": None,
        }

    # hanya boleh untuk tiket BANK (bukan retail)
    current_code = (snap.get("bank_code") or "").strip().upper()
    if _is_retail_method(current_code):
        return {
            "success": False,
            "message": "Tiket retail tidak bisa ganti bank.",
            "kode_inbox": int(kode_inbox),
            "data": None,
        }

    next_code = (body or {}).get("bank_code") or (body or {}).get("code") or ""
    next_code = str(next_code).strip().upper()

    if not next_code or next_code not in BANK_SWITCH_CODES:
        return {
            "success": False,
            "message": "Bank tidak valid. Pilih: BCA/BRI/BSI/MANDIRI/BNI",
            "kode_inbox": int(kode_inbox),
            "data": None,
        }

    ok = _update_ticket_bank_snapshot(int(kode_inbox), next_code)
    if not ok:
        return {
            "success": False,
            "message": "Gagal update snapshot bank.",
            "kode_inbox": int(kode_inbox),
            "data": None,
        }

    # return detail yang sudah fresh (mengikuti format /deposit/ticket/{kode_inbox})
    payload = await deposit_ticket_detail(appkey, req, int(kode_inbox))
    return {
        "success": True,
        "message": "Bank berhasil diganti.",
        "kode_inbox": int(kode_inbox),
        "data": (payload or {}).get("data"),
    }

# ======================================================
# History helpers (Gateway BANK + SQLite RETAIL)
# ======================================================

BANK_CODES = {"BCA", "BNI", "BRI", "BSI", "MANDIRI"}
RETAIL_CODES = {"ALFAMART", "INDOMARET"}

def _to_epoch(dt: Optional[datetime]) -> int:
    if not dt:
        return 0
    try:
        return int(dt.timestamp())
    except Exception:
        return 0

def _parse_dt_any(v: Any) -> Optional[datetime]:
    """
    Coba parse berbagai format waktu yang mungkin muncul dari:
    - gateway items (SQL Server)
    - sqlite snapshot (ISO)
    """
    if v is None:
        return None

    # epoch seconds/millis
    if isinstance(v, (int, float)):
        try:
            vv = float(v)
            if vv > 10_000_000_000:  # millis
                vv = vv / 1000.0
            return datetime.fromtimestamp(vv, tz=APP_TZ)
        except Exception:
            return None

    s = str(v).strip()
    if not s:
        return None

    # ISO (paling umum di sqlite kamu)
    try:
        dt = datetime.fromisoformat(s)
        # pastikan timezone
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=APP_TZ)
        return dt.astimezone(APP_TZ)
    except Exception:
        pass

    # format umum lainnya (kalau gateway ngasih string non-ISO)
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%d-%m-%Y %H:%M:%S",
        "%d/%m/%Y %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(s, fmt).replace(tzinfo=APP_TZ)
            return dt
        except Exception:
            continue

    return None

def _guess_item_dt(item: Dict[str, Any]) -> Optional[datetime]:
    """
    Ambil waktu dari item gateway dengan mencoba beberapa key umum.
    """
    if not isinstance(item, dict):
        return None

    for k in (
        # yang sudah ada
        "waktu", "created_at", "tanggal", "tgl", "date", "datetime", "time", "ts", "timestamp",
        "createdAt", "created", "waktu_transaksi", "tgl_transaksi",

        # ✅ tambahan umum dari SQL / OtomaX / gateway
        "tgl_inbox", "waktu_inbox", "tanggal_inbox",
        "tgl_input", "waktu_input",
        "inserted_at", "updated_at",
    ):
        v = item.get(k)
        if v:
            dt = _parse_dt_any(v)
            if dt:
                return dt

    return None


def _item_method_code(item: Dict[str, Any]) -> str:
    """
    Coba ambil method/bank code dari berbagai kemungkinan field gateway.
    Kalau tidak ketemu, return "" (nanti diperlakukan sebagai BANK).
    """
    if not isinstance(item, dict):
        return ""

    # ✅ prioritas field yang paling mungkin
    for k in (
        "method_code", "bank_code", "bank", "kode_bank", "payment_method", "metode",
        "bank_tujuan", "banktujuan", "bank_name", "nama_bank",
    ):
        v = item.get(k)
        if v:
            s = str(v).strip().upper()
            if s:
                return s

    # ✅ fallback: kadang ada string gabungan di pesan/keterangan
    for k in ("pesan", "keterangan", "remark", "note"):
        v = item.get(k)
        if v:
            s = str(v).upper()
            if "ALFAMART" in s or "ALFA" in s:
                return "ALFAMART"
            if "INDOMARET" in s or "INDO" in s:
                return "INDOMARET"
            for b in BANK_CODES:
                if b in s:
                    return b

    return ""

def _fetch_retail_history_sqlite(kode_reseller: str, limit: int) -> List[Dict[str, Any]]:
    """
    Ambil history RETAIL dari SQLite snapshot.
    WAJIB: hanya ALFAMART/INDOMARET (tidak ambil bank).
    """
    conn = _db()
    _ensure_tables(conn)
    cur = conn.cursor()

    rows = cur.execute(
        """
        SELECT
            kode_inbox, kode_reseller, amount, transfer_amount,
            bank_code, bank_name, account_name, account_no,
            pesan, expires_at, created_at, updated_at,
            trxid, retail_pay_code, retail_sn
        FROM deposit_ticket_snapshots
        WHERE kode_reseller = ?
          AND UPPER(COALESCE(bank_code,'')) IN ('ALFAMART','INDOMARET')
        ORDER BY COALESCE(updated_at, created_at) DESC
        LIMIT ?
        """,
        (_clean_kode_reseller(kode_reseller), int(limit)),
    ).fetchall()

    conn.close()

    items: List[Dict[str, Any]] = []
    for r in rows:
        method_code = (r["bank_code"] or "").strip().upper()
        store_name = (r["bank_name"] or "").strip() or ("Alfamart" if method_code == "ALFAMART" else "Indomaret")

        dt = _parse_dt_any(r["updated_at"] or r["created_at"])
        epoch = _to_epoch(dt)

        items.append({
            # fields penting utk FE kamu (minimal konsisten)
            "kode_inbox": r["kode_inbox"],
            "kode_reseller": r["kode_reseller"],
            "amount": r["amount"],
            "expires_at": r["expires_at"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],

            "payment_type": "RETAIL",
            "method_code": method_code,
            "bank_code": method_code,
            "bank_name": store_name,

            # info retail jika ada
            "trxid": r["trxid"],
            "retail_pay_code": r["retail_pay_code"],
            "retail_sn": r["retail_sn"],

            # untuk detail / debugging
            "pesan": r["pesan"],

            # meta
            "source": "sqlite_retail",
            "_sort_ts": epoch,
        })

    return items

def _update_ticket_snapshot_by_trxid(trxid: int, pesan: Optional[str], sn: Optional[str], raw_incoming: Dict[str, Any]) -> bool:
    trxid = int(trxid)
    pesan = (pesan or "").strip()
    sn = (sn or "").strip()

    pay_code = None
    try:
        pay_code = _extract_kode_bayar_from_pesan(sn or pesan)
    except Exception:
        pay_code = None

    conn = _db()
    _ensure_tables(conn)
    cur = conn.cursor()

    row = cur.execute(
        "SELECT kode_inbox, raw_json FROM deposit_ticket_snapshots WHERE trxid=? LIMIT 1",
        (trxid,),
    ).fetchone()

    if not row:
        conn.close()
        return False

    # merge raw_json
    merged = {}
    try:
        merged = json.loads(row["raw_json"] or "{}")
    except Exception:
        merged = {}
    merged["_incoming"] = raw_incoming
    if pesan:
        merged["_incoming_pesan"] = pesan
    if sn:
        merged["_incoming_sn"] = sn
    if pay_code:
        merged["_incoming_pay_code"] = pay_code

    cur.execute(
        """
        UPDATE deposit_ticket_snapshots
        SET pesan = COALESCE(NULLIF(?, ''), pesan),
            retail_sn = COALESCE(NULLIF(?, ''), retail_sn),
            retail_pay_code = COALESCE(NULLIF(?, ''), retail_pay_code),
            raw_json = ?,
            updated_at = ?
        WHERE trxid=?
        """,
        (
            pesan,
            sn,
            pay_code or "",
            json.dumps(merged, ensure_ascii=False),
            iso(now_wib()),
            trxid,
        ),
    )
    conn.commit()
    conn.close()
    return True


# ======================================================
# API Endpoints (AMAN: NO BYPASS LOGIN)
# ======================================================
@router.get("/api/{appkey}/deposit/methods")
async def deposit_methods(appkey: str, req: Request):
    require_appkey(appkey)
    sess = _require_session(appkey, req)

    base = str(req.base_url).rstrip("/")

    def icon(filename: str) -> str:
        return f"{base}/static/bank/{filename}"

    # ✅ QRIS status per agen dari qris.config
    agent_code = _kode_reseller_from_session(sess).strip().upper()
    qmap = _load_qris_config()
    qval = qmap.get(agent_code, "")
    qris_enabled = bool(qval)
    qris_url = _resolve_public_url(base, qval) if qris_enabled else ""

    return {
        "bank": [
            {"code": "BCA", "name": "Transfer Bank BCA", "icon_url": icon("bca.png")},
            {"code": "BNI", "name": "Transfer Bank BNI", "icon_url": icon("bni.png")},
            {"code": "BRI", "name": "Transfer Bank BRI", "icon_url": icon("bri.png")},
            {"code": "BSI", "name": "Transfer Bank BSI", "icon_url": icon("bsi.png")},
            {"code": "MANDIRI", "name": "Transfer Bank Mandiri", "icon_url": icon("mandiri.png")},
        ],
        "scan": [
            {
                "code": "QRIS",
                "name": "QRIS",
                "icon_url": icon("qris.png"),
                "enabled": qris_enabled,      # ✅ penting
                "qris_url": qris_url,         # ✅ url gambar QRIS (kalau aktif)
                "agent_code": agent_code,     # opsional (buat debug)
            }
        ],
        "va": [{"code": "VA_BCA", "name": "Virtual Account BCA", "icon_url": icon("bca.png")}],
        "retail": [
            {"code": "ALFAMART", "name": "Alfamart", "icon_url": icon("alfamart.png")},
            {"code": "INDOMARET", "name": "Indomaret", "icon_url": icon("indomaret.png")},
        ],
    }

@router.get("/api/{appkey}/deposit/balance")
async def deposit_balance(appkey: str, req: Request):
    """
    Load info reseller REAL dari gateway (SQL Server/OtomaX):
      gateway: GET /reseller?kode=...
    Return fields utk FE:
      - kode_reseller
      - nama
      - saldo
    """
    require_appkey(appkey)
    sess = _require_session(appkey, req)

    kode_reseller = _kode_reseller_from_session(sess)
    if not kode_reseller:
        raise HTTPException(status_code=400, detail="kode_reseller kosong di session.")

    gw = await _gw_fetch_reseller(kode_reseller)
    if not gw.get("success"):
        return {
            "success": False,
            "kode_reseller": kode_reseller,
            "nama": None,
            "saldo": 0,
            "balance": 0,
            "message": gw.get("message") or "Gagal ambil reseller dari gateway.",
        }

    data = gw.get("data") or {}
    saldo = data.get("saldo")
    nama = data.get("nama")

    return {
        "success": True,
        "kode_reseller": kode_reseller,
        "nama": nama,
        "saldo": saldo if saldo is not None else 0,
        # backward compat
        "balance": saldo if saldo is not None else 0,
        "source": "gateway",
    }


@router.get("/api/{appkey}/deposit/history")
async def deposit_history(appkey: str, req: Request, limit: int = 10):
    """
    ✅ History gabungan:
      1) Gateway/OtomaX (KHUSUS BANK)
      2) SQLite robihapos_deposit.db (KHUSUS RETAIL: ALFAMART/INDOMARET)

    Output: items sudah menyatu & diurutkan berdasarkan waktu (desc).
    """
    require_appkey(appkey)
    sess = _require_session(appkey, req)

    limit = max(1, min(int(limit), 200))
    kode_reseller = _kode_reseller_from_session(sess)
    if not kode_reseller:
        raise HTTPException(status_code=400, detail="kode_reseller kosong di session.")

    # -----------------------------
    # 1) ambil dari gateway (bank)
    # -----------------------------
    gw_payload = await _gw_fetch_history(kode_reseller, limit)
    gw_items = gw_payload.get("data") or gw_payload.get("items") or []
    if not isinstance(gw_items, list):
        gw_items = []

    bank_items: List[Dict[str, Any]] = []
    for it in gw_items:
        if not isinstance(it, dict):
            continue

        mc = _item_method_code(it)

        # ✅ kalau jelas retail → skip (retail hanya dari sqlite)
        if mc in RETAIL_CODES:
            continue

        # ✅ default: anggap BANK (karena sumber gateway memang utk bank)
        dt = _guess_item_dt(it)
        it2 = dict(it)
        it2["source"] = "gateway_sqlserver"
        it2["_sort_ts"] = _to_epoch(dt)

        # bantu FE: set method_code kalau kosong tapi ada bank_code/bank_name
        if not it2.get("method_code"):
            # kalau mc kosong pun gak masalah; FE masih bisa render minimal
            it2["method_code"] = mc or it2.get("bank_code") or it2.get("bank") or ""

        bank_items.append(it2)

    # --------------------------------
    # 2) ambil dari sqlite (retail)
    # --------------------------------
    retail_items = _fetch_retail_history_sqlite(kode_reseller, limit)

    # --------------------------------
    # 3) merge + dedupe + sort desc
    # --------------------------------
    merged: List[Dict[str, Any]] = []
    seen = set()

    # dedupe by kode_inbox jika ada
    for it in (bank_items + retail_items):
        kode_inbox = it.get("kode_inbox")
        key = f"inbox:{kode_inbox}" if kode_inbox is not None else None
        if key and key in seen:
            continue
        if key:
            seen.add(key)
        merged.append(it)

    merged.sort(key=lambda x: int(x.get("_sort_ts") or 0), reverse=True)

    # potong ke limit akhir (karena gabungan bisa > limit)
    merged = merged[:limit]

    # bersihkan field internal sort
    for it in merged:
        if isinstance(it, dict) and "_sort_ts" in it:
            it.pop("_sort_ts", None)

    return {
        "success": bool(gw_payload.get("success", True)),
        "count": len(merged),
        "kode_reseller": kode_reseller,
        "items": merged,
        "source": "merged_gateway_bank__sqlite_retail",
    }

@router.post("/api/{appkey}/deposit/request")
async def deposit_request(appkey: str, req: Request, body: Dict[str, Any] = Body(default={})):
    """
    Request tiket deposit via gateway (OtomaX InsertInbox).

    FE input:
      - amount (int)
      - method_code (str): BANK / ALFAMART / INDOMARET / dll

    BE -> Gateway (konsisten):
      - kode_reseller
      - jumlah
      - method_code
    (PIN, nomor terdaftar, dan format tiket/ALFA/INDO dibangun oleh gateway)

    Output utk FE:
      - payment_type: BANK / RETAIL
      - kode_inbox
      - expires_at
      - BANK: transfer_amount, payment_detail (rekening)
      - RETAIL: retail {store_code, store_name, pay_code, instruction}
    """
    require_appkey(appkey)
    sess = _require_session(appkey, req)

    # -----------------------
    # 1) amount
    # -----------------------
    try:
        amount = int(body.get("amount") or 0)
    except Exception:
        raise HTTPException(status_code=400, detail="amount harus angka.")
    if amount <= 0:
        raise HTTPException(status_code=400, detail="amount wajib > 0")

    kode_reseller = _kode_reseller_from_session(sess)
    if not kode_reseller:
        raise HTTPException(status_code=400, detail="kode_reseller kosong di session.")

    # -----------------------
    # 2) method_code (wajib)
    # -----------------------
    method_code = (body.get("method_code") or "").strip().upper()
    if not method_code:
        raise HTTPException(status_code=400, detail="method_code wajib diisi.")

    is_retail = _is_retail_method(method_code)  # ALFAMART/INDOMARET
    # bank list boleh kamu sesuaikan jika punya QRIS/VA dll
    is_bank = method_code in ("BCA", "BNI", "BRI", "BSI", "MANDIRI")

    if not is_retail and not is_bank:
        raise HTTPException(status_code=400, detail=f"method_code tidak dikenal: {method_code}")

    payment_type = "RETAIL" if is_retail else "BANK"

    # -----------------------
    # 3) reseller info (optional)
    # -----------------------
    reseller_info = {"kode_reseller": kode_reseller, "nama": None, "saldo": None}
    try:
        gw_r = await _gw_fetch_reseller(kode_reseller)
        if gw_r.get("success"):
            d = gw_r.get("data") or {}
            reseller_info["nama"] = d.get("nama")
            reseller_info["saldo"] = d.get("saldo")
    except Exception:
        pass

    # -----------------------
    # 4) call gateway (HANYA kode_reseller + jumlah + method_code)
    # -----------------------
    try:
        gw = await _gw_create_tiket_deposit(
            kode_reseller=kode_reseller,
            jumlah=amount,
            method_code=method_code,
            timeout=5,
        )
    except Exception as e:
        return {
            "success": False,
            "message": f"Gagal menghubungi gateway: {str(e)}",
            "agent": sess.get("agent_code"),
            "kode_reseller": kode_reseller,
            "reseller": reseller_info,
            "amount": amount,
            "expires_at": None,
            "kode_inbox": None,
            "payment_type": payment_type,
            "transfer_amount": None,
            "transfer_amount_text": None,
            "payment_detail": None,
            "retail": None,
        }

    ok = bool(gw.get("success"))
    gw_data = gw.get("data") or {}
    gw_otomax = gw_data.get("otomax") or {}
    kode_inbox = gw_otomax.get("kode_inbox")

    pesan_otomax = (gw_otomax.get("pesan") or "").strip()

    # standar expires 4 jam
    exp = now_wib() + timedelta(hours=4)
    expires_at = iso(exp)

    # -----------------------
    # 5) parse sesuai tipe
    # -----------------------
    transfer_amount = None
    transfer_amount_text = None
    pay_code = None

    if payment_type == "BANK":
        tf = _extract_transfer_amount_from_pesan(pesan_otomax)
        transfer_amount = tf.get("transfer_amount")
        transfer_amount_text = tf.get("transfer_amount_text")
    else:
        # Retail: ambil kode bayar dari pesan OtomaX (kalau format reply mendukung)
        try:
            pay_code = _extract_kode_bayar_from_pesan(pesan_otomax)
        except Exception:
            pay_code = None

    # -----------------------
    # 6) payment detail
    # -----------------------
    if payment_type == "RETAIL":
        meta = RETAIL_METHODS.get(method_code, {})
        store_name = meta.get("name") or method_code
        payment_detail = {
            "method_code": method_code,
            "bank": store_name,
            "account_name": "",
            "account_no": "",
        }
        retail = {
            "store_code": method_code,
            "store_name": store_name,
            # nomor terdaftar/pin dibangun gateway -> tidak dipaksa di FE/BE
            "registered_no": None,
            "pay_code": pay_code,
            "instruction": "Katakan ke kasir ingin bayar (retail) lalu berikan kode pembayaran.",
        }
        bank_code_for_snapshot = method_code
    else:
        # BANK: rekening tujuan dari env (boleh juga pilih via _pick_bank_code kalau pesan OtomaX mengandung petunjuk bank)
        bank_code = _pick_bank_code(method_code, pesan_otomax) or method_code
        cfg = _bank_cfg(bank_code)
        payment_detail = {
            "method_code": bank_code,
            "bank": cfg.get("bank") or bank_code,
            "account_name": cfg.get("account_name") or "",
            "account_no": cfg.get("account_no") or "",
        }
        retail = None
        bank_code_for_snapshot = bank_code

    # -----------------------
    # 7) snapshot (tetap simpan, retail pun boleh)
    # -----------------------
    if ok and kode_inbox:
        try:
            _save_ticket_snapshot(
                kode_inbox=int(kode_inbox),
                kode_reseller=kode_reseller,
                amount=amount,
                transfer_amount=transfer_amount,
                bank_code=bank_code_for_snapshot,
                bank_name=payment_detail.get("bank") or "",
                account_name=payment_detail.get("account_name") or "",
                account_no=payment_detail.get("account_no") or "",
                pesan=pesan_otomax,
                expires_at=expires_at,
                raw_json=gw,
            )
        except Exception:
            pass

    # -----------------------
    # 8) response
    # -----------------------
    return {
        "success": ok,
        "message": "Request tiket deposit dikirim ke OtomaX." if ok else (gw.get("message") or "Gagal request tiket deposit."),
        "agent": sess.get("agent_code"),
        "kode_reseller": kode_reseller,
        "reseller": reseller_info,

        "amount": amount,
        "expires_at": expires_at,
        "kode_inbox": int(kode_inbox) if kode_inbox is not None else None,

        "payment_type": payment_type,
        "payment_detail": payment_detail,

        # BANK fields
        "transfer_amount": transfer_amount,
        "transfer_amount_text": transfer_amount_text,
        "transfer_message": pesan_otomax or None,

        # RETAIL fields
        "retail": retail,

        # raw gateway (kalau FE butuh debug)
        "gateway": gw,
    }

@router.get("/api/{appkey}/deposit/ticket/{kode_inbox}")
async def deposit_ticket_detail(appkey: str, req: Request, kode_inbox: int):
    """
    Dipakai saat user klik item history (Open/Sukses/Gagal).
    History tetap dari SQL Server (gateway), tapi detail dibuka dari SQLite snapshot,
    karena create tiket kadang tidak mengembalikan `kode` tiket_deposit, namun selalu ada `kode_inbox`.

    Jika snapshot belum ada (mis. tiket lama sebelum fitur ini), FE bisa:
      - tetap tampilkan minimal info dari history
      - atau user buat tiket ulang.
    """
    require_appkey(appkey)
    _ = _require_session(appkey, req)

    snap = _get_ticket_snapshot(int(kode_inbox))
    if not snap:
        return {
            "success": False,
            "message": "Detail tiket belum tersimpan di internal. Coba buat tiket baru atau refresh.",
            "kode_inbox": int(kode_inbox),
            "data": None,
        }

    # refresh rekening dari env (biar kalau env berubah, ikut update tampilan)
    bank_code = (snap.get("bank_code") or "BCA").strip().upper()
    is_retail = _is_retail_method(bank_code)

    if is_retail:
        meta = RETAIL_METHODS.get(bank_code, {})
        store_name = meta.get("name") or bank_code

        # ✅ ambil pay_code dari kolom snapshot dulu (hasil update callback)
        pay_code = (snap.get("retail_pay_code") or "").strip() or None

        # fallback 1: raw merged oleh _update_ticket_snapshot_by_trxid
        if not pay_code:
            pay_code = snap.get("raw", {}).get("_incoming_pay_code")

        # fallback 2: ambil dari SN incoming (kadang berupa kalimat panjang)
        if not pay_code:
            sn_text = snap.get("raw", {}).get("_incoming", {}).get("trx", {}).get("sn")
            pay_code = _extract_kode_bayar_from_pesan(sn_text or "")

        # fallback 3: dari pesan snapshot
        if not pay_code:
            pay_code = _extract_kode_bayar_from_pesan(snap.get("pesan") or "")

        payment_detail = {
            "method_code": bank_code,
            "bank": store_name,
            "account_name": "",
            "account_no": "",
        }

        data = {
            "kode_inbox": snap["kode_inbox"],
            "kode_reseller": snap["kode_reseller"],
            "amount": snap["amount"],
            "expires_at": snap.get("expires_at"),
            "transfer_message": snap.get("pesan") or None,
            "method_code": bank_code,
            "payment_type": "RETAIL",
            "payment_detail": payment_detail,
            "retail": {
                "store_code": bank_code,
                "store_name": store_name,
                "pay_code": pay_code,
                "instruction": "Katakan ke kasir ingin bayar (retail) lalu berikan kode pembayaran.",
            },
            "created_at": snap.get("created_at"),
            "updated_at": snap.get("updated_at"),
            "trxid": snap.get("trxid"),
        }

        return {"success": True, "message": "OK", "kode_inbox": int(kode_inbox), "data": data}

    # BANK
    cfg = _bank_cfg(bank_code)
    payment_detail = {
        "method_code": bank_code,
        "bank": cfg.get("bank") or bank_code,
        "account_name": cfg.get("account_name") or (snap.get("account_name") or ""),
        "account_no": cfg.get("account_no") or (snap.get("account_no") or ""),
    }

    data = {
        "kode_inbox": snap["kode_inbox"],
        "kode_reseller": snap["kode_reseller"],
        "amount": snap["amount"],
        "transfer_amount": snap.get("transfer_amount"),
        "expires_at": snap.get("expires_at"),
        "transfer_message": snap.get("pesan") or None,
        "method_code": bank_code,
        "payment_type": "BANK",
        "payment_detail": payment_detail,
        "created_at": snap.get("created_at"),
    }

    return {"success": True, "message": "OK", "kode_inbox": int(kode_inbox), "data": data}


@router.post("/api/{appkey}/deposit/incoming")
async def deposit_incoming(appkey: str, req: Request):
    """
    Terima callback dari gateway_app/OtomaX forward (server-to-server).
    WAJIB signature (X-TS, X-NONCE, X-SIGN). TIDAK pakai session user.

    RETAIL (ALFA/INDO):
      - gunakan Refid#<trxid_internal> dari 'pesan' atau 'trx.sn'
      - update snapshot berdasarkan trxid_internal tsb
    """
    require_appkey(appkey)

    # ambil raw_body dulu untuk verifikasi signature yang presisi
    raw_body = await req.body()
    _verify_gateway_callback(req, raw_body)

    # parse JSON
    try:
        body: Dict[str, Any] = json.loads((raw_body or b"{}").decode("utf-8", errors="replace"))
        if not isinstance(body, dict):
            body = {"_raw": body}
    except Exception:
        body = {"_raw_text": (raw_body or b"").decode("utf-8", errors="replace")}

    pesan = (body.get("pesan") or "").strip()
    trx = body.get("trx") or {}
    sn = (trx.get("sn") or "").strip()

    # 1) Ambil trxid internal dari Refid#... (prioritas retail)
    refid = _extract_refid_from_text(sn) or _extract_refid_from_text(pesan)

    # fallback: kalau tidak ada Refid#... (kasus non-retail / kompatibilitas)
    if refid is None:
        try:
            refid = int(body.get("trxid")) if body.get("trxid") is not None else None
        except Exception:
            refid = None

    if refid is not None:
        try:
            ok = _update_ticket_snapshot_by_trxid(
                trxid=int(refid),
                pesan=pesan,
                sn=sn,
                raw_incoming=body,
            )
            if not ok:
                print(f"[deposit_incoming] snapshot NOT FOUND trxid={refid} (belum tersimpan di SQLite?)")
        except Exception as e:
            print(f"[deposit_incoming] update snapshot FAIL trxid={refid}: {e}")

    return {"success": True, "message": "OK"}
