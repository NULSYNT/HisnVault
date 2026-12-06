"""Encrypted SQLite vault persistence layer for HisnVault.

Security properties:
- Envelope Encryption (DEK Key Wrapping): A random 256-bit Data Encryption Key
  (DEK) encrypts credentials, notes, and the TOTP secret using AES-256-GCM with
  per-row AAD. The DEK is wrapped by the Master Password (via Argon2id with a
  separate kdf_salt) and also wrapped by each one-time Recovery Code so the
  owner can securely recover vault access if locked out or forgetting the master
  password, without ever storing plaintext keys on disk.
- Persistent Login Rate Limiting: Tracks failed master password attempts and
  lockout timestamps in SQLite so restarting the app cannot bypass lockout.
- Automatic Schema Migration: Safely upgrades older v1 hisnvault.db files.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import time
from typing import Any, Optional
import uuid

from ..config import (
    DEFAULT_DB_PATH,
    DEFAULT_SESSION_TIMEOUT_SECONDS,
    LOCKOUT_DURATION_SECONDS,
    MAX_LOGIN_ATTEMPTS,
)
from ..crypto.cipher import AESGCMCipher, DecryptionError
from ..crypto.kdf import KeyDerivationManager


class VaultDatabase:
    """Manages the local SQLite database and encrypted vault operations."""

    _ALLOWED_SETTINGS = frozenset(
        {"session_timeout", "owner_label", "theme", "language", "lockout_duration"}
    )
    _TOTP_AAD = "vault_meta:totp_secret"
    _DEK_MASTER_AAD = "vault_meta:wrapped_dek"

    def __init__(
        self,
        db_path: str | Path = DEFAULT_DB_PATH,
        kdf: Optional[KeyDerivationManager] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.kdf = kdf or KeyDerivationManager()
        self.init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    @staticmethod
    def _existing_columns(conn: sqlite3.Connection, table: str) -> set[str]:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
        return {row["name"] for row in rows}

    def init_schema(self) -> None:
        """Create required tables and migrate older schemas safely."""
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vault_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    master_password_hash TEXT NOT NULL,
                    kdf_salt TEXT NOT NULL,
                    totp_secret_enc TEXT NOT NULL,
                    wrapped_dek_enc TEXT DEFAULT NULL,
                    owner_label TEXT NOT NULL DEFAULT 'Vault Owner',
                    session_timeout INTEGER NOT NULL DEFAULT 900,
                    theme TEXT NOT NULL DEFAULT 'light',
                    language TEXT NOT NULL DEFAULT 'en',
                    lockout_duration INTEGER NOT NULL DEFAULT 300,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    lockout_until REAL NOT NULL DEFAULT 0,
                    lockout_count INTEGER NOT NULL DEFAULT 0,
                    post_lockout_fails INTEGER NOT NULL DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS recovery_codes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    slot_index INTEGER NOT NULL DEFAULT 0,
                    code_hash TEXT NOT NULL,
                    rec_salt TEXT DEFAULT NULL,
                    wrapped_dek_enc TEXT DEFAULT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS credentials (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    record_uid TEXT UNIQUE NOT NULL,
                    title TEXT NOT NULL,
                    username TEXT NOT NULL DEFAULT '',
                    password_enc TEXT NOT NULL,
                    url TEXT NOT NULL DEFAULT '',
                    notes_enc TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL DEFAULT 'Passwords',
                    is_favorite INTEGER NOT NULL DEFAULT 0,
                    custom_icon TEXT DEFAULT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    password_changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

            # Automatic non-destructive migrations for existing v1 databases
            meta_cols = self._existing_columns(conn, "vault_meta")
            for col, ddl in [
                ("wrapped_dek_enc", "TEXT DEFAULT NULL"),
                ("theme", "TEXT NOT NULL DEFAULT 'light'"),
                ("language", "TEXT NOT NULL DEFAULT 'en'"),
                ("lockout_duration", f"INTEGER NOT NULL DEFAULT {LOCKOUT_DURATION_SECONDS}"),
                ("failed_attempts", "INTEGER NOT NULL DEFAULT 0"),
                ("lockout_until", "REAL NOT NULL DEFAULT 0"),
                ("lockout_count", "INTEGER NOT NULL DEFAULT 0"),
                ("post_lockout_fails", "INTEGER NOT NULL DEFAULT 0"),
            ]:
                if col not in meta_cols:
                    conn.execute(f"ALTER TABLE vault_meta ADD COLUMN {col} {ddl}")

            rec_cols = self._existing_columns(conn, "recovery_codes")
            for col, ddl in [
                ("slot_index", "INTEGER NOT NULL DEFAULT 0"),
                ("rec_salt", "TEXT DEFAULT NULL"),
                ("wrapped_dek_enc", "TEXT DEFAULT NULL"),
            ]:
                if col not in rec_cols:
                    conn.execute(f"ALTER TABLE recovery_codes ADD COLUMN {col} {ddl}")

            cred_cols = self._existing_columns(conn, "credentials")
            if "custom_icon" not in cred_cols:
                conn.execute("ALTER TABLE credentials ADD COLUMN custom_icon TEXT DEFAULT NULL")
            if "password_changed_at" not in cred_cols:
                conn.execute("ALTER TABLE credentials ADD COLUMN password_changed_at TIMESTAMP")
                conn.execute("UPDATE credentials SET password_changed_at = updated_at WHERE password_changed_at IS NULL")

            conn.commit()

    def is_initialized(self) -> bool:
        """Return True if the vault has completed Master Password + 2FA setup."""
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM vault_meta WHERE id = 1").fetchone()
            return row is not None

    def get_meta(self) -> Optional[dict[str, Any]]:
        """Fetch vault metadata row as a dictionary."""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM vault_meta WHERE id = 1").fetchone()
            return dict(row) if row else None

    def _build_recovery_rows(
        self, recovery_codes: list[str], vault_dek: bytes
    ) -> list[tuple[int, str, str, str]]:
        """Hash each recovery code and wrap a copy of vault_dek for Master Password recovery."""
        rows: list[tuple[int, str, str, str]] = []
        for slot_idx, code in enumerate(recovery_codes, start=1):
            code_hash = self.kdf.hash_recovery_code(code)
            rec_salt = self.kdf.generate_kdf_salt()
            normalized = KeyDerivationManager._normalize_recovery_code(code)
            rec_kek = self.kdf.derive_vault_key(normalized, rec_salt)
            wrapped = AESGCMCipher.encrypt_bytes(
                vault_dek, rec_kek, associated_data=f"recovery:{slot_idx}:dek"
            )
            rows.append(
                (slot_idx, code_hash, base64.b64encode(rec_salt).decode("ascii"), wrapped)
            )
        return rows

    def initialize_vault(
        self,
        master_password: str,
        totp_secret: str,
        recovery_codes: list[str],
        owner_label: str = "Vault Owner",
        session_timeout: int = DEFAULT_SESSION_TIMEOUT_SECONDS,
        theme: str = "light",
        language: str = "en",
    ) -> bytes:
        """Initialize vault atomically with Argon2id auth, DEK wrapping, encrypted TOTP & recovery codes."""
        if self.is_initialized():
            raise RuntimeError("Vault is already initialized.")

        auth_hash = self.kdf.hash_master_password(master_password)
        kdf_salt = self.kdf.generate_kdf_salt()
        kek_master = self.kdf.derive_vault_key(master_password, kdf_salt)

        # Random 256-bit Data Encryption Key (DEK) wrapped by Master Password & each Recovery Code
        vault_dek = os.urandom(32)
        wrapped_dek = AESGCMCipher.encrypt_bytes(
            vault_dek, kek_master, associated_data=self._DEK_MASTER_AAD
        )
        totp_enc = AESGCMCipher.encrypt(
            totp_secret, vault_dek, associated_data=self._TOTP_AAD
        )
        recovery_rows = self._build_recovery_rows(recovery_codes, vault_dek)

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO vault_meta (
                    id, master_password_hash, kdf_salt, totp_secret_enc, wrapped_dek_enc,
                    owner_label, session_timeout, theme, language, lockout_duration
                ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    auth_hash,
                    base64.b64encode(kdf_salt).decode("ascii"),
                    totp_enc,
                    wrapped_dek,
                    owner_label.strip() or "Vault Owner",
                    int(session_timeout),
                    "dark" if theme == "dark" else "light",
                    "ar" if language == "ar" else "en",
                    LOCKOUT_DURATION_SECONDS,
                ),
            )
            conn.executemany(
                """
                INSERT INTO recovery_codes (slot_index, code_hash, rec_salt, wrapped_dek_enc, used)
                VALUES (?, ?, ?, ?, 0)
                """,
                recovery_rows,
            )
            conn.commit()

        return vault_dek

    def verify_master_password_and_derive_key(
        self, master_password: str
    ) -> Optional[bytes]:
        """Verify master password via Argon2id and unwrap (or derive) the 256-bit vault key."""
        meta = self.get_meta()
        if not meta:
            return None
        if not self.kdf.verify_master_password(meta["master_password_hash"], master_password):
            return None

        kdf_salt = base64.b64decode(meta["kdf_salt"].encode("ascii"))
        kek_master = self.kdf.derive_vault_key(master_password, kdf_salt)

        # Envelope-encrypted v2 vaults unwrap DEK; legacy v1 vaults use kek_master directly
        wrapped_dek = meta.get("wrapped_dek_enc")
        if wrapped_dek:
            return AESGCMCipher.decrypt_bytes(
                wrapped_dek, kek_master, associated_data=self._DEK_MASTER_AAD
            )
        return kek_master

    # ── Persistent Login Rate Limiting & Recovery Reset ────────────────────

    def get_lockout_status(self) -> dict[str, Any]:
        """Return persistent login lockout status and whether recovery should be suggested."""
        meta = self.get_meta()
        if not meta:
            return {
                "locked": False,
                "remaining_seconds": 0,
                "failed_attempts": 0,
                "attempts_left": MAX_LOGIN_ATTEMPTS,
                "lockout_count": 0,
                "post_lockout_fails": 0,
                "suggest_recovery": False,
            }

        now = time.time()
        lockout_until = float(meta.get("lockout_until") or 0)
        remaining = max(0, int(lockout_until - now))
        locked = remaining > 0
        failed = int(meta.get("failed_attempts") or 0)
        lockout_count = int(meta.get("lockout_count") or 0)
        post_fails = int(meta.get("post_lockout_fails") or 0)

        return {
            "locked": locked,
            "remaining_seconds": remaining,
            "failed_attempts": failed,
            "attempts_left": max(0, MAX_LOGIN_ATTEMPTS - failed),
            "lockout_count": lockout_count,
            "post_lockout_fails": post_fails,
            "suggest_recovery": (not locked) and lockout_count >= 1 and post_fails >= 1,
        }

    def record_failed_login(self) -> dict[str, Any]:
        """Record a failed master-password attempt and trigger persistent lockout at 5 tries."""
        meta = self.get_meta()
        if not meta:
            return self.get_lockout_status()

        failed = int(meta.get("failed_attempts") or 0) + 1
        lockout_count = int(meta.get("lockout_count") or 0)
        post_fails = int(meta.get("post_lockout_fails") or 0)
        duration = max(300, min(600, int(meta.get("lockout_duration") or LOCKOUT_DURATION_SECONDS)))

        if lockout_count >= 1:
            post_fails += 1

        lockout_until = 0.0
        if failed >= MAX_LOGIN_ATTEMPTS:
            lockout_until = time.time() + duration
            failed = 0
            lockout_count += 1
            post_fails = 0

        with self._connect() as conn:
            conn.execute(
                """
                UPDATE vault_meta
                SET failed_attempts = ?, lockout_until = ?, lockout_count = ?, post_lockout_fails = ?
                WHERE id = 1
                """,
                (failed, lockout_until, lockout_count, post_fails),
            )
            conn.commit()

        return self.get_lockout_status()

    def clear_failed_logins(self) -> None:
        """Reset rate-limiting counters after a successful authentication."""
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE vault_meta
                SET failed_attempts = 0, lockout_until = 0, lockout_count = 0, post_lockout_fails = 0
                WHERE id = 1
                """
            )
            conn.commit()

    def reset_master_password_with_recovery_code(
        self, recovery_code: str, new_master_password: str
    ) -> bytes:
        """Verify an unused recovery code, unwrap the vault DEK, and set a new Master Password."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, slot_index, code_hash, rec_salt, wrapped_dek_enc FROM recovery_codes WHERE used = 0"
            ).fetchall()

            matched = None
            for row in rows:
                if self.kdf.verify_recovery_code(row["code_hash"], recovery_code):
                    matched = row
                    break

            if matched is None:
                raise ValueError("Invalid or already-used recovery code.")
            if not matched["rec_salt"] or not matched["wrapped_dek_enc"]:
                raise ValueError(
                    "This older vault's recovery codes were created before key-wrapping was enabled. "
                    "Unlock once with your master password and rotate 2FA in Settings to enable Master Password recovery."
                )

            rec_salt = base64.b64decode(matched["rec_salt"].encode("ascii"))
            normalized = KeyDerivationManager._normalize_recovery_code(recovery_code)
            rec_kek = self.kdf.derive_vault_key(normalized, rec_salt)
            try:
                vault_dek = AESGCMCipher.decrypt_bytes(
                    matched["wrapped_dek_enc"],
                    rec_kek,
                    associated_data=f"recovery:{matched['slot_index']}:dek",
                )
            except DecryptionError as exc:
                raise ValueError("Could not unwrap vault key with this recovery code.") from exc

            new_auth_hash = self.kdf.hash_master_password(new_master_password)
            new_kdf_salt = self.kdf.generate_kdf_salt()
            new_kek_master = self.kdf.derive_vault_key(new_master_password, new_kdf_salt)
            new_wrapped_dek = AESGCMCipher.encrypt_bytes(
                vault_dek, new_kek_master, associated_data=self._DEK_MASTER_AAD
            )

            conn.execute(
                """
                UPDATE vault_meta
                SET master_password_hash = ?, kdf_salt = ?, wrapped_dek_enc = ?,
                    failed_attempts = 0, lockout_until = 0, lockout_count = 0, post_lockout_fails = 0
                WHERE id = 1
                """,
                (
                    new_auth_hash,
                    base64.b64encode(new_kdf_salt).decode("ascii"),
                    new_wrapped_dek,
                ),
            )
            conn.execute("UPDATE recovery_codes SET used = 1 WHERE id = ?", (matched["id"],))
            conn.commit()
            return vault_dek

    def verify_recovery_code_for_backup(self, code: str) -> Optional[int]:
        """Check if `code` matches an unused recovery code and return its slot number (1-5) without consuming it."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, slot_index, code_hash FROM recovery_codes WHERE used = 0 ORDER BY id ASC"
            ).fetchall()
            for idx, row in enumerate(rows, start=1):
                if self.kdf.verify_recovery_code(row["code_hash"], code):
                    return int(row["slot_index"]) if row["slot_index"] else idx
        return None

    def get_decrypted_totp_secret(self, vault_key: bytes) -> str:
        """Decrypt the stored TOTP secret using the active vault key."""
        meta = self.get_meta()
        if not meta:
            raise RuntimeError("Vault is not initialized.")
        return AESGCMCipher.decrypt(
            meta["totp_secret_enc"], vault_key, associated_data=self._TOTP_AAD
        )

    def consume_recovery_code(self, code: str) -> bool:
        """Verify an unused one-time recovery code (for 2FA bypass) and mark it consumed."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, code_hash FROM recovery_codes WHERE used = 0"
            ).fetchall()
            for row in rows:
                if self.kdf.verify_recovery_code(row["code_hash"], code):
                    conn.execute(
                        "UPDATE recovery_codes SET used = 1 WHERE id = ?",
                        (row["id"],),
                    )
                    conn.commit()
                    return True
        return False

    def remaining_recovery_codes(self) -> int:
        """Return count of unused recovery codes."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM recovery_codes WHERE used = 0"
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def update_setting(self, key: str, value: Any) -> None:
        """Update an allowlisted vault_meta setting safely."""
        if key not in self._ALLOWED_SETTINGS:
            raise ValueError(f"Setting '{key}' is not allowed.")
        with self._connect() as conn:
            if key == "session_timeout":
                conn.execute("UPDATE vault_meta SET session_timeout = ? WHERE id = 1", (int(value),))
            elif key == "owner_label":
                conn.execute(
                    "UPDATE vault_meta SET owner_label = ? WHERE id = 1",
                    (str(value).strip() or "Vault Owner",),
                )
            elif key == "theme":
                val = "dark" if str(value).lower() == "dark" else "light"
                conn.execute("UPDATE vault_meta SET theme = ? WHERE id = 1", (val,))
            elif key == "language":
                val = "ar" if str(value).lower() == "ar" else "en"
                conn.execute("UPDATE vault_meta SET language = ? WHERE id = 1", (val,))
            elif key == "lockout_duration":
                secs = max(300, min(600, int(value)))
                conn.execute("UPDATE vault_meta SET lockout_duration = ? WHERE id = 1", (secs,))
            conn.commit()

    def rotate_totp_secret(
        self, vault_key: bytes, new_secret: str, new_recovery_codes: list[str]
    ) -> None:
        """Encrypt a new TOTP secret and replace recovery codes (wrapping vault_key) atomically."""
        totp_enc = AESGCMCipher.encrypt(
            new_secret, vault_key, associated_data=self._TOTP_AAD
        )
        recovery_rows = self._build_recovery_rows(new_recovery_codes, vault_key)
        with self._connect() as conn:
            conn.execute(
                "UPDATE vault_meta SET totp_secret_enc = ? WHERE id = 1",
                (totp_enc,),
            )
            conn.execute("DELETE FROM recovery_codes")
            conn.executemany(
                """
                INSERT INTO recovery_codes (slot_index, code_hash, rec_salt, wrapped_dek_enc, used)
                VALUES (?, ?, ?, ?, 0)
                """,
                recovery_rows,
            )
            conn.commit()

    def rotate_master_password(
        self,
        current_password: str,
        new_password: str,
        current_vault_key: bytes,
    ) -> bytes:
        """Rotate master password & salts atomically. Upgrades legacy v1 vaults to DEK wrapping too."""
        meta = self.get_meta()
        if not meta or not self.kdf.verify_master_password(
            meta["master_password_hash"], current_password
        ):
            raise ValueError("Current master password is incorrect.")

        new_auth_hash = self.kdf.hash_master_password(new_password)
        new_kdf_salt = self.kdf.generate_kdf_salt()
        new_kek_master = self.kdf.derive_vault_key(new_password, new_kdf_salt)

        # If envelope-encrypted (v2), keep vault DEK stable so recovery codes stay valid,
        # OR re-encrypt rows if upgrading from legacy v1.
        if meta.get("wrapped_dek_enc"):
            new_wrapped_dek = AESGCMCipher.encrypt_bytes(
                current_vault_key, new_kek_master, associated_data=self._DEK_MASTER_AAD
            )
            with self._connect() as conn:
                conn.execute(
                    """
                    UPDATE vault_meta
                    SET master_password_hash = ?, kdf_salt = ?, wrapped_dek_enc = ?
                    WHERE id = 1
                    """,
                    (
                        new_auth_hash,
                        base64.b64encode(new_kdf_salt).decode("ascii"),
                        new_wrapped_dek,
                    ),
                )
                conn.commit()
            return current_vault_key

        # Legacy v1 upgrade path: generate fresh DEK and re-encrypt all entries atomically
        totp_plain = AESGCMCipher.decrypt(
            meta["totp_secret_enc"], current_vault_key, associated_data=self._TOTP_AAD
        )
        decrypted_rows = self.get_all_credentials(current_vault_key)
        new_dek = os.urandom(32)
        new_wrapped_dek = AESGCMCipher.encrypt_bytes(
            new_dek, new_kek_master, associated_data=self._DEK_MASTER_AAD
        )
        new_totp_enc = AESGCMCipher.encrypt(
            totp_plain, new_dek, associated_data=self._TOTP_AAD
        )

        with self._connect() as conn:
            for item in decrypted_rows:
                uid = item["record_uid"]
                pw_enc = AESGCMCipher.encrypt(
                    item["password"], new_dek, associated_data=f"cred:{uid}:password"
                )
                notes_enc = AESGCMCipher.encrypt(
                    item["notes"], new_dek, associated_data=f"cred:{uid}:notes"
                )
                conn.execute(
                    "UPDATE credentials SET password_enc = ?, notes_enc = ? WHERE id = ?",
                    (pw_enc, notes_enc, item["id"]),
                )
            conn.execute(
                """
                UPDATE vault_meta
                SET master_password_hash = ?, kdf_salt = ?, totp_secret_enc = ?, wrapped_dek_enc = ?
                WHERE id = 1
                """,
                (
                    new_auth_hash,
                    base64.b64encode(new_kdf_salt).decode("ascii"),
                    new_totp_enc,
                    new_wrapped_dek,
                ),
            )
            conn.commit()
        return new_dek

    # ── Credential CRUD ────────────────────────────────────────────────────

    @staticmethod
    def _utc_now_str() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    def add_credential(
        self,
        vault_key: bytes,
        title: str,
        username: str,
        password: str,
        url: str = "",
        notes: str = "",
        category: str = "Passwords",
        is_favorite: bool = False,
        custom_icon: Optional[str] = None,
    ) -> int:
        """Encrypt and insert a new credential entry."""
        record_uid = str(uuid.uuid4())
        now_ts = self._utc_now_str()
        pw_enc = AESGCMCipher.encrypt(
            password, vault_key, associated_data=f"cred:{record_uid}:password"
        )
        notes_enc = AESGCMCipher.encrypt(
            notes or "", vault_key, associated_data=f"cred:{record_uid}:notes"
        )
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO credentials (
                    record_uid, title, username, password_enc, url, notes_enc,
                    category, is_favorite, custom_icon, created_at, updated_at, password_changed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record_uid,
                    title.strip(),
                    username.strip(),
                    pw_enc,
                    url.strip(),
                    notes_enc,
                    category.strip() or "Passwords",
                    1 if is_favorite else 0,
                    custom_icon,
                    now_ts,
                    now_ts,
                    now_ts,
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def _decrypt_row(self, row: sqlite3.Row, vault_key: bytes) -> dict[str, Any]:
        uid = row["record_uid"]
        password = AESGCMCipher.decrypt(
            row["password_enc"], vault_key, associated_data=f"cred:{uid}:password"
        )
        notes = (
            AESGCMCipher.decrypt(
                row["notes_enc"], vault_key, associated_data=f"cred:{uid}:notes"
            )
            if row["notes_enc"]
            else ""
        )
        return {
            "id": row["id"],
            "record_uid": uid,
            "title": row["title"],
            "username": row["username"],
            "password": password,
            "url": row["url"],
            "notes": notes,
            "category": row["category"],
            "is_favorite": bool(row["is_favorite"]),
            "custom_icon": row["custom_icon"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "password_changed_at": row["password_changed_at"] or row["updated_at"],
        }

    def get_all_credentials(self, vault_key: bytes) -> list[dict[str, Any]]:
        """Retrieve and decrypt all stored credentials."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM credentials ORDER BY is_favorite DESC, LOWER(title) ASC"
            ).fetchall()
        return [self._decrypt_row(row, vault_key) for row in rows]

    def update_credential(
        self,
        vault_key: bytes,
        cred_id: int,
        title: str,
        username: str,
        password: str,
        url: str = "",
        notes: str = "",
        category: str = "Passwords",
        is_favorite: bool = False,
        custom_icon: Optional[str] = None,
    ) -> None:
        """Re-encrypt with fresh nonces and update credential; bumps password_changed_at only if password changed."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT record_uid, password_enc, password_changed_at, updated_at FROM credentials WHERE id = ?",
                (cred_id,),
            ).fetchone()
            if not row:
                raise KeyError(f"Credential id {cred_id} not found.")
            uid = row["record_uid"]
            old_password = AESGCMCipher.decrypt(
                row["password_enc"], vault_key, associated_data=f"cred:{uid}:password"
            )
            now_ts = self._utc_now_str()
            pw_changed_at = (
                now_ts
                if password != old_password
                else (row["password_changed_at"] or row["updated_at"] or now_ts)
            )

            pw_enc = AESGCMCipher.encrypt(
                password, vault_key, associated_data=f"cred:{uid}:password"
            )
            notes_enc = AESGCMCipher.encrypt(
                notes or "", vault_key, associated_data=f"cred:{uid}:notes"
            )
            conn.execute(
                """
                UPDATE credentials
                SET title = ?, username = ?, password_enc = ?, url = ?,
                    notes_enc = ?, category = ?, is_favorite = ?, custom_icon = ?,
                    updated_at = ?, password_changed_at = ?
                WHERE id = ?
                """,
                (
                    title.strip(),
                    username.strip(),
                    pw_enc,
                    url.strip(),
                    notes_enc,
                    category.strip() or "Passwords",
                    1 if is_favorite else 0,
                    custom_icon,
                    now_ts,
                    pw_changed_at,
                    cred_id,
                ),
            )
            conn.commit()

    def toggle_favorite(self, cred_id: int, is_favorite: bool) -> None:
        """Toggle favorite status for a credential."""
        with self._connect() as conn:
            conn.execute(
                "UPDATE credentials SET is_favorite = ? WHERE id = ?",
                (1 if is_favorite else 0, cred_id),
            )
            conn.commit()

    def delete_credential(self, cred_id: int) -> None:
        """Permanently delete a credential from SQLite."""
        with self._connect() as conn:
            conn.execute("DELETE FROM credentials WHERE id = ?", (cred_id,))
            conn.commit()

    def credential_exists(self, title: str, username: str) -> bool:
        """Check whether a credential with matching title and username exists."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM credentials WHERE LOWER(title) = LOWER(?) AND LOWER(username) = LOWER(?)",
                (title.strip(), username.strip()),
            ).fetchone()
            return row is not None
