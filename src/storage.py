import sqlite3
import time
import os
import logging
from contextlib import contextmanager
from config import DB_PATH, REFRESH_TOKEN_TTL

logger = logging.getLogger(__name__)


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with get_db() as db:
        row = db.execute(
            "SELECT COUNT(*) FROM pragma_table_info('refresh_tokens') WHERE name='device_id'"
        ).fetchone()
        has_device_id = row[0] > 0

        if not has_device_id:
            existing = db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='refresh_tokens'"
            ).fetchone()
            if existing:
                logger.info("Migrating refresh_tokens table to include device_id...")
                db.execute("ALTER TABLE refresh_tokens RENAME TO refresh_tokens_old")
                db.execute('''
                    CREATE TABLE refresh_tokens (
                        common_name TEXT NOT NULL,
                        device_id   TEXT NOT NULL DEFAULT '',
                        refresh_token TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        PRIMARY KEY (common_name, device_id)
                    )
                ''')
                db.execute('''
                    INSERT INTO refresh_tokens (common_name, device_id, refresh_token, created_at, expires_at)
                    SELECT common_name, '', refresh_token, created_at, expires_at
                    FROM refresh_tokens_old
                ''')
                db.execute("DROP TABLE refresh_tokens_old")
                logger.info("Migration complete")
            else:
                db.execute('''
                    CREATE TABLE refresh_tokens (
                        common_name TEXT NOT NULL,
                        device_id   TEXT NOT NULL DEFAULT '',
                        refresh_token TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        PRIMARY KEY (common_name, device_id)
                    )
                ''')

    logger.info(f"Database initialized at {DB_PATH}")


def save_refresh_token(common_name: str, token: str, device_id: str = '', update_expiry: bool = True):
    now = int(time.time())
    with get_db() as db:
        if update_expiry:
            expires_at = now + REFRESH_TOKEN_TTL
        else:
            row = db.execute(
                "SELECT expires_at FROM refresh_tokens WHERE common_name = ? AND device_id = ?",
                (common_name, device_id)
            ).fetchone()
            expires_at = row[0] if row else now + REFRESH_TOKEN_TTL
        db.execute(
            "INSERT OR REPLACE INTO refresh_tokens (common_name, device_id, refresh_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (common_name, device_id, token, now, expires_at)
        )
    logger.info(f"Saved refresh token for {common_name} device={device_id!r}, expires in {expires_at - now}s")


def get_refresh_token(common_name: str, device_id: str = '') -> str | None:
    with get_db() as db:
        row = db.execute(
            "SELECT refresh_token, expires_at FROM refresh_tokens WHERE common_name = ? AND device_id = ?",
            (common_name, device_id)
        ).fetchone()
    if not row:
        logger.debug(f"No refresh token found for {common_name} device={device_id!r}")
        return None
    refresh_token, expires_at = row[0], row[1]
    if int(time.time()) > expires_at:
        logger.info(f"Refresh token expired for {common_name} device={device_id!r}, deleting")
        delete_refresh_token(common_name, device_id)
        return None
    logger.debug(f"Found valid refresh token for {common_name} device={device_id!r}")
    return refresh_token


def delete_refresh_token(common_name: str, device_id: str = ''):
    with get_db() as db:
        db.execute(
            "DELETE FROM refresh_tokens WHERE common_name = ? AND device_id = ?",
            (common_name, device_id)
        )
    logger.debug(f"Deleted refresh token for {common_name} device={device_id!r}")


def cleanup_expired():
    now = int(time.time())
    with get_db() as db:
        db.execute("DELETE FROM refresh_tokens WHERE expires_at < ?", (now,))
        deleted = db.execute("SELECT changes()").fetchone()[0]
    if deleted:
        logger.info(f"Cleaned up {deleted} expired refresh tokens")