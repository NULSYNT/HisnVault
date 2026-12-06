"""Cryptographically secure password generation, strength analysis, and vault auditing."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
import math
import re
import secrets
import string

from ..config import COLORS, PASSWORD_EXPIRY_DAYS


@dataclass(frozen=True)
class StrengthReport:
    """Structured result of password strength evaluation."""

    score: int
    label: str
    color: str
    entropy_bits: float
    crack_time_hint: str
    feedback: list[str]


class PasswordTools:
    """CSPRNG password generator, entropy-aware strength analyzer, and vault auditor."""

    SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?"
    AMBIGUOUS = "0O1lI"

    # Small offline blocklist of ultra-common weak passwords/patterns
    COMMON_PASSWORDS = {
        "password", "123456", "12345678", "123456789", "qwerty", "abc123",
        "admin", "letmein", "welcome", "iloveyou", "monkey", "dragon",
        "football", "master", "passw0rd", "p@ssword", "p@ssw0rd", "qwerty123",
        "111111", "000000", "123123", "admin123", "root", "test1234",
    }

    SEQUENCES = (
        "abcdefghijklmnopqrstuvwxyz",
        "qwertyuiopasdfghjklzxcvbnm",
        "01234567890",
    )

    @classmethod
    def generate_password(
        cls,
        length: int = 16,
        include_uppercase: bool = True,
        include_lowercase: bool = True,
        include_digits: bool = True,
        include_symbols: bool = True,
        exclude_ambiguous: bool = True,
    ) -> str:
        """Generate a CSPRNG password guaranteeing at least one char per chosen class."""
        if length < 6 or length > 128:
            raise ValueError("Password length must be between 6 and 128 characters.")

        pools: list[str] = []
        if include_lowercase:
            pools.append(string.ascii_lowercase)
        if include_uppercase:
            pools.append(string.ascii_uppercase)
        if include_digits:
            pools.append(string.digits)
        if include_symbols:
            pools.append(cls.SYMBOLS)

        if not pools:
            raise ValueError("Select at least one character type.")

        if exclude_ambiguous:
            pools = [
                "".join(ch for ch in pool if ch not in cls.AMBIGUOUS)
                for pool in pools
            ]
            pools = [p for p in pools if p]
            if not pools:
                raise ValueError("No characters left after excluding ambiguous characters.")

        combined = "".join(pools)
        # Guarantee at least one character from each active character set
        chars = [secrets.choice(pool) for pool in pools]
        remaining = length - len(chars)
        if remaining > 0:
            chars.extend(secrets.choice(combined) for _ in range(remaining))
        else:
            chars = chars[:length]

        secrets.SystemRandom().shuffle(chars)
        return "".join(chars)

    @classmethod
    def _has_sequence(cls, password: str) -> bool:
        lower = password.lower()
        for seq in cls.SEQUENCES:
            for idx in range(len(seq) - 3):
                chunk = seq[idx : idx + 4]
                if chunk in lower or chunk[::-1] in lower:
                    return True
        return False

    @classmethod
    def calculate_entropy(cls, password: str) -> float:
        """Estimate effective password entropy in bits."""
        if not password:
            return 0.0
        pool_size = 0
        if re.search(r"[a-z]", password):
            pool_size += 26
        if re.search(r"[A-Z]", password):
            pool_size += 26
        if re.search(r"\d", password):
            pool_size += 10
        if re.search(r"[^a-zA-Z0-9]", password):
            pool_size += 32

        if pool_size == 0:
            return 0.0

        # Scale slightly by unique-character ratio to penalize repetition like "aaaaAAAA"
        unique_ratio = len(set(password)) / len(password)
        effective_len = len(password) * (0.4 + 0.6 * unique_ratio)
        return round(effective_len * math.log2(pool_size), 1)

    @staticmethod
    def _crack_time_hint(entropy_bits: float) -> str:
        """Human-readable estimate against an offline Argon2id attacker (~1,000 guesses/s)."""
        if entropy_bits < 28:
            return "Instant – minutes"
        if entropy_bits < 40:
            return "Hours – days"
        if entropy_bits < 55:
            return "Months – years"
        if entropy_bits < 72:
            return "Decades – centuries"
        return "Centuries+"

    @classmethod
    def check_strength(cls, password: str) -> StrengthReport:
        """Evaluate password strength (0–100) with entropy and actionable tips."""
        if not password:
            return StrengthReport(
                score=0,
                label="Very Weak",
                color=COLORS["weak"],
                entropy_bits=0.0,
                crack_time_hint="Instant",
                feedback=["Enter a password to check its strength."],
            )

        feedback: list[str] = []
        score = 0
        length = len(password)

        # Length scoring
        if length >= 16:
            score += 30
        elif length >= 12:
            score += 24
        elif length >= 8:
            score += 14
            feedback.append("Use 12+ characters for stronger protection.")
        else:
            score += 5
            feedback.append("Use at least 12 characters.")

        # Character class diversity
        has_lower = bool(re.search(r"[a-z]", password))
        has_upper = bool(re.search(r"[A-Z]", password))
        has_digit = bool(re.search(r"\d", password))
        has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

        if has_lower:
            score += 12
        else:
            feedback.append("Add lowercase letters (a–z).")

        if has_upper:
            score += 14
        else:
            feedback.append("Add uppercase letters (A–Z).")

        if has_digit:
            score += 14
        else:
            feedback.append("Add numbers (0–9).")

        if has_symbol:
            score += 18
        else:
            feedback.append("Add special symbols (!@#$%).")

        # Uniqueness bonus
        unique_ratio = len(set(password)) / length
        if unique_ratio >= 0.75 and length >= 8:
            score += 12
        elif unique_ratio < 0.5:
            score -= 10
            feedback.append("Avoid repeating the same characters.")

        # Penalties for common passwords or keyboard/alphabet sequences
        lower = password.lower()
        if lower in cls.COMMON_PASSWORDS:
            score = min(score, 15)
            feedback.insert(0, "This is a commonly breached password—do not use it.")
        elif cls._has_sequence(password):
            score -= 15
            feedback.append("Avoid predictable sequences (e.g. '1234', 'abcd', 'qwerty').")

        score = max(0, min(100, score))
        entropy = cls.calculate_entropy(password)

        if score >= 82 and entropy >= 60:
            label, color = "Strong", COLORS["strong"]
        elif score >= 65:
            label, color = "Good", COLORS["strong"]
        elif score >= 45:
            label, color = "Fair", COLORS["fair"]
        elif score >= 25:
            label, color = "Weak", COLORS["weak"]
        else:
            label, color = "Very Weak", COLORS["weak"]

        return StrengthReport(
            score=score,
            label=label,
            color=color,
            entropy_bits=entropy,
            crack_time_hint=cls._crack_time_hint(entropy),
            feedback=feedback,
        )

    @classmethod
    def audit_vault(cls, decrypted_entries: list[dict]) -> dict:
        """Compute Vault Security Health % and identify weak, reused, or outdated items."""
        total = len(decrypted_entries)
        if total == 0:
            return {
                "health_score": 100,
                "total": 0,
                "weak_items": [],
                "reused_items": [],
                "outdated_items": [],
                "strong_count": 0,
            }

        pw_counts = Counter(
            entry["password"] for entry in decrypted_entries if entry.get("password")
        )
        weak_items: list[dict] = []
        reused_items: list[dict] = []
        outdated_items: list[dict] = []
        score_sum = 0
        strong_count = 0
        cutoff = datetime.now() - timedelta(days=PASSWORD_EXPIRY_DAYS)

        for entry in decrypted_entries:
            pw = entry.get("password", "")
            report = cls.check_strength(pw)
            item_score = report.score

            if report.score < 65:
                weak_items.append({**entry, "report": report})
            else:
                strong_count += 1

            if pw and pw_counts[pw] > 1:
                reused_items.append({**entry, "reuse_count": pw_counts[pw], "report": report})
                item_score = max(0, item_score - 20)

            updated_str = entry.get("updated_at")
            if updated_str:
                try:
                    dt = datetime.strptime(updated_str.split(".")[0], "%Y-%m-%d %H:%M:%S")
                    if dt < cutoff:
                        outdated_items.append({**entry, "report": report})
                        item_score = max(0, item_score - 10)
                except ValueError:
                    pass

            score_sum += item_score

        health_score = round(score_sum / total)
        return {
            "health_score": max(0, min(100, health_score)),
            "total": total,
            "weak_items": weak_items,
            "reused_items": reused_items,
            "outdated_items": outdated_items,
            "strong_count": strong_count,
        }
