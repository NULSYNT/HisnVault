"""Authenticated encryption using AES-256-GCM (NIST SP 800-38D).

Every encryption call generates a fresh 96-bit (12-byte) CSPRNG nonce and
supports Associated Authenticated Data (AAD) so ciphertext tampering or
swapping ciphertexts across database rows is automatically detected.
"""

from __future__ import annotations

import base64
import json
import os
from typing import Any, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .kdf import KeyDerivationManager


class DecryptionError(ValueError):
    """Raised when AES-GCM decryption fails due to wrong key, AAD, or tampering."""


class AESGCMCipher:
    """AES-256-GCM authenticated encryption wrapper."""

    VERSION_BYTE = b"\x01"
    NONCE_LENGTH = 12   # 96 bits (recommended by NIST SP 800-38D)
    TAG_LENGTH = 16     # 128-bit GMAC authentication tag
    KEY_LENGTH = 32     # 256-bit AES key

    @classmethod
    def _validate_key(cls, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) != cls.KEY_LENGTH:
            raise ValueError("AES-256-GCM requires a 32-byte (256-bit) key.")

    @classmethod
    def encrypt(
        cls,
        plaintext: str,
        key: bytes,
        associated_data: Optional[str] = None,
    ) -> str:
        """Encrypt UTF-8 plaintext into Base64(version || nonce || ciphertext || tag)."""
        cls._validate_key(key)
        nonce = os.urandom(cls.NONCE_LENGTH)
        aad = associated_data.encode("utf-8") if associated_data is not None else None
        aesgcm = AESGCM(bytes(key))
        ciphertext_and_tag = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad)
        payload = cls.VERSION_BYTE + nonce + ciphertext_and_tag
        return base64.b64encode(payload).decode("ascii")

    @classmethod
    def decrypt(
        cls,
        token: str,
        key: bytes,
        associated_data: Optional[str] = None,
    ) -> str:
        """Decrypt and authenticate Base64(version || nonce || ciphertext || tag)."""
        cls._validate_key(key)
        try:
            raw = base64.b64decode(token.encode("ascii"), validate=True)
        except Exception as exc:
            raise DecryptionError("Malformed Base64 ciphertext token.") from exc

        min_len = 1 + cls.NONCE_LENGTH + cls.TAG_LENGTH
        if len(raw) < min_len or raw[:1] != cls.VERSION_BYTE:
            raise DecryptionError("Unsupported or truncated ciphertext format.")

        nonce = raw[1 : 1 + cls.NONCE_LENGTH]
        ciphertext_and_tag = raw[1 + cls.NONCE_LENGTH :]
        aad = associated_data.encode("utf-8") if associated_data is not None else None

        aesgcm = AESGCM(bytes(key))
        try:
            plaintext_bytes = aesgcm.decrypt(nonce, ciphertext_and_tag, aad)
            return plaintext_bytes.decode("utf-8")
        except (InvalidTag, UnicodeDecodeError) as exc:
            raise DecryptionError(
                "Authentication failed: wrong key, mismatched AAD, or tampered data."
            ) from exc

    @classmethod
    def encrypt_bytes(
        cls,
        raw_bytes: bytes,
        key: bytes,
        associated_data: Optional[str] = None,
    ) -> str:
        """Encrypt raw key material (e.g. a 32-byte DEK) with AES-256-GCM."""
        return cls.encrypt(
            base64.b64encode(raw_bytes).decode("ascii"),
            key,
            associated_data=associated_data,
        )

    @classmethod
    def decrypt_bytes(
        cls,
        token: str,
        key: bytes,
        associated_data: Optional[str] = None,
    ) -> bytes:
        """Decrypt raw key material wrapped with encrypt_bytes."""
        b64_str = cls.decrypt(token, key, associated_data=associated_data)
        try:
            return base64.b64decode(b64_str.encode("ascii"), validate=True)
        except Exception as exc:
            raise DecryptionError("Corrupted wrapped key material.") from exc

    @classmethod
    def read_backup_metadata(cls, backup_json: str) -> dict[str, Any]:
        """Inspect non-secret backup envelope metadata (e.g., key_hint) before decryption."""
        try:
            envelope = json.loads(backup_json)
        except Exception as exc:
            raise DecryptionError("Backup file is not valid JSON.") from exc
        if envelope.get("format") != "hisnvault-backup" or envelope.get("version") != 1:
            raise DecryptionError("Not a valid HisnVault backup file.")
        return {
            "version": envelope.get("version"),
            "key_mode": envelope.get("key_mode", "custom"),
            "key_hint": envelope.get("key_hint", ""),
            "recovery_slot": envelope.get("recovery_slot"),
        }

    @classmethod
    def create_encrypted_backup(
        cls,
        records: list[dict],
        backup_password: str,
        kdf: Optional[KeyDerivationManager] = None,
        key_mode: str = "custom",
        key_hint: str = "",
        recovery_slot: Optional[int] = None,
    ) -> str:
        """Serialize records into a self-contained Argon2id + AES-256-GCM JSON backup.

        When `key_mode == 'recovery'`, the backup password is normalized (uppercase,
        dashes/spaces stripped) so formatting differences never block import, and a
        non-secret `key_hint` (e.g. 'Recovery Code #1') is bound to the GCM AAD.
        """
        kdf_mgr = kdf or KeyDerivationManager()
        secret_input = (
            KeyDerivationManager._normalize_recovery_code(backup_password)
            if key_mode == "recovery"
            else backup_password
        )
        salt = kdf_mgr.generate_kdf_salt()
        backup_key = kdf_mgr.derive_vault_key(secret_input, salt)
        plaintext = json.dumps(records, ensure_ascii=False)
        aad = f"hisnvault-backup-v1:{key_mode}:{recovery_slot or 0}"
        ciphertext = cls.encrypt(plaintext, backup_key, associated_data=aad)
        envelope: dict[str, Any] = {
            "format": "hisnvault-backup",
            "version": 1,
            "kdf": "argon2id",
            "cipher": "aes-256-gcm",
            "key_mode": key_mode,
            "key_hint": key_hint,
            "recovery_slot": recovery_slot,
            "salt": base64.b64encode(salt).decode("ascii"),
            "ciphertext": ciphertext,
        }
        return json.dumps(envelope, indent=2, ensure_ascii=False)

    @classmethod
    def open_encrypted_backup(
        cls,
        backup_json: str,
        backup_password: str,
        kdf: Optional[KeyDerivationManager] = None,
    ) -> list[dict]:
        """Decrypt and verify a self-contained HisnVault backup file."""
        try:
            envelope = json.loads(backup_json)
            if envelope.get("format") != "hisnvault-backup" or envelope.get("version") != 1:
                raise DecryptionError("Not a valid HisnVault v1 backup file.")
            salt = base64.b64decode(envelope["salt"].encode("ascii"), validate=True)
            ciphertext = envelope["ciphertext"]
            key_mode = envelope.get("key_mode")
            recovery_slot = envelope.get("recovery_slot")
        except DecryptionError:
            raise
        except Exception as exc:
            raise DecryptionError("Invalid backup envelope structure.") from exc

        kdf_mgr = kdf or KeyDerivationManager()
        secret_input = (
            KeyDerivationManager._normalize_recovery_code(backup_password)
            if key_mode == "recovery"
            else backup_password
        )
        backup_key = kdf_mgr.derive_vault_key(secret_input, salt)

        # Support both new mode-bound AAD and legacy v1 backups without key_mode
        aad = (
            f"hisnvault-backup-v1:{key_mode}:{recovery_slot or 0}"
            if key_mode is not None
            else "hisnvault-backup-v1"
        )
        plaintext = cls.decrypt(ciphertext, backup_key, associated_data=aad)
        data = json.loads(plaintext)
        if not isinstance(data, list):
            raise DecryptionError("Backup payload is not a list of credentials.")
        return data
