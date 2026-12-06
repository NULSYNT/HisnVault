"""Offline RFC 6238 TOTP (Google Authenticator) and recovery code utilities."""

from __future__ import annotations

import secrets
from PIL import Image
import pyotp
import qrcode


class TOTPManager:
    """Handles TOTP secret generation, QR rendering, verification, and recovery codes."""

    # Unambiguous uppercase alphanumeric set (excludes 0, O, 1, I, L)
    _RECOVERY_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

    @staticmethod
    def generate_secret() -> str:
        """Generate a 160-bit Base32 shared secret for TOTP."""
        return pyotp.random_base32()

    @staticmethod
    def get_provisioning_uri(
        secret: str,
        account_name: str = "Vault Owner",
        issuer_name: str = "HisnVault",
    ) -> str:
        """Build an otpauth:// URI compatible with Google Authenticator / Authy."""
        return pyotp.totp.TOTP(secret).provisioning_uri(
            name=account_name,
            issuer_name=issuer_name,
        )

    @staticmethod
    def generate_qr_image(uri: str, size: int = 200) -> Image.Image:
        """Render a crisp QR code PIL image for scanning with an authenticator app."""
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_M,
            box_size=8,
            border=2,
        )
        qr.add_data(uri)
        qr.make(fit=True)
        img = qr.make_image(fill_color="#121417", back_color="#FFFFFF").convert("RGB")
        return img.resize((size, size), Image.Resampling.NEAREST)

    @staticmethod
    def verify_code(secret: str, code: str, valid_window: int = 1) -> bool:
        """Verify a 6-digit TOTP code (allows +/- 1 time step for minor clock drift)."""
        clean = code.strip().replace(" ", "").replace("-", "")
        if len(clean) != 6 or not clean.isdigit():
            return False
        totp = pyotp.TOTP(secret)
        return bool(totp.verify(clean, valid_window=valid_window))

    @classmethod
    def generate_recovery_codes(cls, count: int = 5) -> list[str]:
        """Generate human-readable one-time recovery codes (format: XXXX-XXXX-XXXX)."""
        codes: list[str] = []
        for _ in range(count):
            groups = [
                "".join(secrets.choice(cls._RECOVERY_ALPHABET) for _ in range(4))
                for _ in range(3)
            ]
            codes.append("-".join(groups))
        return codes
