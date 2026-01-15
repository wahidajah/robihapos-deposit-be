# app/db.py
import os
import sqlite3
from contextlib import contextmanager

DB_PATH = os.getenv("SQLITE_PATH", "deposit.db")

def _connect():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

@contextmanager
def get_db():
    conn = _connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_db():
    conn = _connect()
    cur = conn.cursor()

    # contoh tabel local untuk menyimpan cache / log transaksi deposit
    cur.execute("""
    CREATE TABLE IF NOT EXISTS deposit_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kode_reseller TEXT NOT NULL,
        waktu TEXT NOT NULL,
        kode TEXT,
        jumlah INTEGER NOT NULL,
        status TEXT NOT NULL,
        raw_json TEXT
    )
    """)

    conn.commit()
    conn.close()
