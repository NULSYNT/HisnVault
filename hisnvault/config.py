"""Brand design tokens, Light & Night themes ("Obsidian & Sandstone"), and constants."""

from __future__ import annotations

from pathlib import Path
import platform

# Branding
APP_NAME = "HisnVault"
SLOGAN_EN = "Your Digital Fortress for Every Password."
SLOGAN_AR = "حصنك الرقمي لكل كلمة مرور"

# Paths
BASE_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = BASE_DIR / "assets"
LOGO_PATH = ASSETS_DIR / "logo.png"
ICON_PNG_PATH = ASSETS_DIR / "logo_icon.png"
ICON_ICO_PATH = ASSETS_DIR / "logo_icon.ico"
DEFAULT_DB_PATH = BASE_DIR / "hisnvault.db"

# Balanced palettes — softened contrast in Light Mode + low-glare Night Mode
THEMES: dict[str, dict[str, str]] = {
    "light": {
        # Shell (softer warm slate instead of harsh pure black)
        "header_bg": "#242830",
        "header_input_bg": "#313742",
        "header_input_border": "#424957",
        "header_pill_bg": "#313742",
        "sidebar_bg": "#2B303A",
        "sidebar_hover": "#353B47",
        "sidebar_active": "#39404E",
        "sidebar_text": "#E2E6ED",
        "sidebar_muted": "#9CA3B2",
        "sidebar_divider": "#3D4452",

        # Warm Sandstone / Desert Bronze Accent
        "accent": "#AE8A62",
        "accent_hover": "#93724D",
        "accent_light": "#D4BC9E",
        "accent_soft": "#F3ECE3",

        # Soft Warm Workspace Canvas
        "canvas_bg": "#F2F0EB",
        "card_bg": "#FAF9F6",
        "card_border": "#DFDBD2",
        "card_hover_border": "#C5AC8E",
        "field_bg": "#F1EFEA",
        "subtle_btn_bg": "#EAE6DE",
        "subtle_btn_hover": "#DED8CD",
        "star_inactive": "#9CA3AF",
        "star_active": "#D97706",

        # Typography
        "text_primary": "#1F2329",
        "text_secondary": "#615E58",
        "text_on_dark": "#F4F6F9",
        "text_on_accent": "#FFFFFF",

        # Semantic Security Status
        "strong": "#1E7F55",
        "strong_bg": "#E4F2EB",
        "fair": "#B97A1F",
        "fair_bg": "#FBF0DC",
        "weak": "#C03936",
        "weak_bg": "#FBEAEA",
    },
    "dark": {
        # Low-glare Night Mode
        "header_bg": "#14171D",
        "header_input_bg": "#1F242E",
        "header_input_border": "#2E3542",
        "header_pill_bg": "#1F242E",
        "sidebar_bg": "#191D25",
        "sidebar_hover": "#232833",
        "sidebar_active": "#282E3B",
        "sidebar_text": "#DCE1EA",
        "sidebar_muted": "#8B93A4",
        "sidebar_divider": "#2A303D",

        # Warm Sandstone Accent
        "accent": "#BD9A72",
        "accent_hover": "#A5835B",
        "accent_light": "#D8C2A6",
        "accent_soft": "#2F2A24",

        # Dark Canvas & Elevated Cards
        "canvas_bg": "#1B1F27",
        "card_bg": "#232833",
        "card_border": "#323947",
        "card_hover_border": "#BD9A72",
        "field_bg": "#1B2028",
        "subtle_btn_bg": "#2C3240",
        "subtle_btn_hover": "#363E4F",
        "star_inactive": "#6B7280",
        "star_active": "#F59E0B",

        # Typography (soft off-white to avoid glare)
        "text_primary": "#E5E8EE",
        "text_secondary": "#9BA3B4",
        "text_on_dark": "#F0F3F8",
        "text_on_accent": "#14171D",

        # Semantic Security Status
        "strong": "#34B37E",
        "strong_bg": "#1B332A",
        "fair": "#E0A44B",
        "fair_bg": "#362B1A",
        "weak": "#E3635F",
        "weak_bg": "#381E20",
    },
}

# Active palette dictionary mutated in place when switching Light / Night Mode
COLORS: dict[str, str] = dict(THEMES["light"])


def apply_theme_palette(mode: str) -> str:
    """Switch active COLORS palette to 'light' or 'dark'."""
    normalized = "dark" if str(mode).lower() == "dark" else "light"
    COLORS.clear()
    COLORS.update(THEMES[normalized])
    return normalized


# Categories supported by the vault
CATEGORIES = [
    "Passwords",
    "Secure Notes",
    "Wi-Fi & Apps",
]

# Security defaults
MIN_MASTER_PASSWORD_LENGTH = 10
DEFAULT_SESSION_TIMEOUT_SECONDS = 900   # 15 minutes
CLIPBOARD_CLEAR_MS = 30_000             # 30 seconds
PASSWORD_EXPIRY_DAYS = 365              # Flag passwords older than 1 year
RECOVERY_CODE_COUNT = 5

# Login Rate-Limiting defaults
MAX_LOGIN_ATTEMPTS = 5                  # Block after 5 consecutive wrong attempts
LOCKOUT_DURATION_SECONDS = 300          # 5 minutes (configurable 5-10 min)
POST_LOCKOUT_RECOVERY_THRESHOLD = 2     # After lockout, offer recovery after 1-3 wrong tries


def get_ui_font_family() -> str:
    """Return a clean cross-platform sans-serif UI font."""
    system = platform.system()
    if system == "Windows":
        return "Segoe UI"
    if system == "Darwin":
        return "SF Pro Display"
    return "DejaVu Sans"


def get_mono_font_family() -> str:
    """Return a monospace font where 0/O and 1/l/I remain distinct."""
    system = platform.system()
    if system == "Windows":
        return "Consolas"
    if system == "Darwin":
        return "Menlo"
    return "DejaVu Sans Mono"
