"""Argon2id password hashing and separate vault key derivation.

Security design:
- Authentication hash (`hash_master_password`) and vault encryption key
  (`derive_vault_key`) strictly use DIFFERENT random salts and separate Argon2id
  invocations. Knowing the stored authentication hash in SQLite NEVER reveals
  the AES-256-GCM encryption key.
"""

from __future__ import annotations

import os
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from argon2.low_level import hash_secret_raw


class KeyDerivationManager:
    """Memory-hard Argon2id hashing and key derivation (RFC 9106)."""

    def __init__(
        self,
        time_cost: int = 3,
        memory_cost: int = 65536,  # 64 MiB
        parallelism: int = 4,
        hash_len: int = 32,        # 256-bit key/hash
        salt_len: int = 16,        # 128-bit salt
    ) -> None:
        self.time_cost = time_cost
        self.memory_cost = memory_cost
        self.parallelism = parallelism
        self.hash_len = hash_len
        self.salt_len = salt_len

        self._hasher = PasswordHasher(
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=hash_len,
            salt_len=salt_len,
            type=Type.ID,
        )
        # Slightly lighter cost for verifying up to 5 recovery codes quickly
        # while still remaining memory-hard (16 MiB).
        self._recovery_hasher = PasswordHasher(
            time_cost=2,
            memory_cost=16384,
            parallelism=2,
            hash_len=32,
            salt_len=16,
            type=Type.ID,
        )

    def hash_master_password(self, password: str) -> str:
        """Hash the master password with Argon2id and a fresh CSPRNG salt."""
        if not password:
            raise ValueError("Master password cannot be empty.")
        return self._hasher.hash(password)

    def verify_master_password(self, stored_hash: str, password: str) -> bool:
        """Verify a master password in constant time against an Argon2id hash."""
        if not stored_hash or not password:
            return False
        try:
            return self._hasher.verify(stored_hash, password)
        except (VerifyMismatchError, InvalidHashError):
            return False

    def generate_kdf_salt(self) -> bytes:
        """Generate a fresh cryptographically random salt for vault key derivation."""
        return os.urandom(self.salt_len)

    def derive_vault_key(self, password: str, kdf_salt: bytes) -> bytes:
        """Derive a 256-bit (32-byte) AES key from the master password + kdf_salt.

        Uses a dedicated `kdf_salt` distinct from the authentication hash salt
        so the stored auth hash cannot be used as the encryption key.
        """
        if not password:
            raise ValueError("Password cannot be empty.")
        if not isinstance(kdf_salt, (bytes, bytearray)) or len(kdf_salt) < 16:
            raise ValueError("KDF salt must be at least 16 bytes.")

        return hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=bytes(kdf_salt),
            time_cost=self.time_cost,
            memory_cost=self.memory_cost,
            parallelism=self.parallelism,
            hash_len=self.hash_len,
            type=Type.ID,
        )

    @staticmethod
    def _normalize_recovery_code(code: str) -> str:
        """Normalize user input by uppercasing and removing spaces/dashes."""
        return code.strip().upper().replace("-", "").replace(" ", "")

    def hash_recovery_code(self, code: str) -> str:
        """Hash a one-time recovery code using Argon2id."""
        normalized = self._normalize_recovery_code(code)
        if not normalized:
            raise ValueError("Recovery code cannot be empty.")
        return self._recovery_hasher.hash(normalized)

    def verify_recovery_code(self, stored_hash: str, code: str) -> bool:
        """Verify a recovery code against its Argon2id hash."""
        normalized = self._normalize_recovery_code(code)
        if not stored_hash or not normalized:
            return False
        try:
            return self._recovery_hasher.verify(stored_hash, normalized)
        except (VerifyMismatchError, InvalidHashError):
            return False
