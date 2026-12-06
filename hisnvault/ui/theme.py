"""Shared UI helpers, custom icons, offline badges, window icon helper, and strength meter."""

from __future__ import annotations

import base64
import hashlib
from io import BytesIO
from pathlib import Path
import platform
from typing import Optional

import customtkinter as ctk
from PIL import Image, ImageDraw, ImageTk

from ..config import (
    COLORS,
    ICON_ICO_PATH,
    ICON_PNG_PATH,
    LOGO_PATH,
    get_mono_font_family,
    get_ui_font_family,
)
from ..crypto.password_tools import PasswordTools, StrengthReport
from ..i18n import tr


# Curated offline brand accent colors & initials (zero network requests)
_KNOWN_BRANDS: dict[str, tuple[str, str]] = {
    "google": ("G", "#4285F4"),
    "gmail": ("M", "#EA4335"),
    "gamil": ("G", "#4285F4"),
    "github": ("GH", "#24292F"),
    "dropbox": ("DB", "#0061FF"),
    "outlook": ("O", "#0078D4"),
    "microsoft": ("MS", "#0078D4"),
    "linkedin": ("in", "#0A66C2"),
    "amazon": ("a", "#E68A00"),
    "apple": ("A", "#333336"),
    "facebook": ("f", "#1877F2"),
    "instagram": ("IG", "#D62976"),
    "twitter": ("X", "#1F2937"),
    "x.com": ("X", "#1F2937"),
    "netflix": ("N", "#D81F26"),
    "spotify": ("S", "#1AA34A"),
    "utas": ("UT", "#0F766E"),
    "wifi": ("Wi", "#4F46E5"),
    "wi-fi": ("Wi", "#4F46E5"),
}

_FALLBACK_PALETTE = [
    "#0F766E",
    "#2563EB",
    "#6D28D9",
    "#AE8A62",
    "#0369A1",
    "#B45309",
    "#BE185D",
    "#475569",
]


def apply_window_icon(window) -> None:
    """Apply the HisnVault icon cleanly on Windows (.ico) and Linux/macOS (.png)."""
    if platform.system() == "Windows" and ICON_ICO_PATH.exists():
        def _set_ico() -> None:
            try:
                if window.winfo_exists():
                    window.iconbitmap(str(ICON_ICO_PATH))
            except Exception:
                pass

        _set_ico()
        # CustomTkinter on Windows applies its own default icon ~200ms after init
        window.after(220, _set_ico)
    elif ICON_PNG_PATH.exists():
        try:
            img = Image.open(ICON_PNG_PATH)
            photo = ImageTk.PhotoImage(img)
            window._hisn_icon_ref = photo  # prevent garbage collection
            window.iconphoto(False, photo)
        except Exception:
            pass


def load_logo_image(size: int = 36) -> Optional[ctk.CTkImage]:
    """Load the processed transparent HisnVault logo as a CTkImage."""
    if not LOGO_PATH.exists():
        return None
    img = Image.open(LOGO_PATH).convert("RGBA")
    return ctk.CTkImage(light_image=img, dark_image=img, size=(size, size))


def encode_custom_icon(image_path: str | Path, size: int = 64) -> str:
    """Load an image file, crop/resize to a crisp square PNG, and Base64-encode it."""
    img = Image.open(image_path).convert("RGBA")
    # Center-crop to square
    w, h = img.size
    side = min(w, h)
    left = (w - side) // 2
    top = (h - side) // 2
    img = img.crop((left, top, left + side, top + side))
    img = img.resize((size, size), Image.Resampling.LANCZOS)

    # Apply subtle rounded corners mask
    mask = Image.new("L", (size, size), 0)
    draw = ImageDraw.Draw(mask)
    draw.rounded_rectangle([(0, 0), (size - 1, size - 1)], radius=max(8, size // 5), fill=255)
    img.putalpha(mask)

    buf = BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return base64.b64encode(buf.getvalue()).decode("ascii")


def decode_custom_icon(b64_data: Optional[str], size: int = 42) -> Optional[ctk.CTkImage]:
    """Decode a stored Base64 PNG icon into a CTkImage."""
    if not b64_data:
        return None
    try:
        raw = base64.b64decode(b64_data.encode("ascii"))
        img = Image.open(BytesIO(raw)).convert("RGBA")
        return ctk.CTkImage(light_image=img, dark_image=img, size=(size, size))
    except Exception:
        return None


def get_brand_badge(title: str, url: str = "") -> tuple[str, str]:
    """Return an offline (monogram_text, hex_color) pair for a credential card."""
    haystack = f"{title} {url}".lower()
    for keyword, badge in _KNOWN_BRANDS.items():
        if keyword in haystack:
            return badge

    clean = (title or "?").strip()
    words = [w for w in clean.split() if w]
    if len(words) >= 2:
        initials = (words[0][0] + words[1][0]).upper()
    else:
        initials = clean[:2].upper() if len(clean) >= 2 else clean.upper()

    digest = hashlib.sha256(clean.lower().encode("utf-8")).digest()
    color = _FALLBACK_PALETTE[digest[0] % len(_FALLBACK_PALETTE)]
    return initials, color


def create_avatar_widget(parent, title: str, url: str = "", custom_icon: Optional[str] = None, size: int = 42) -> ctk.CTkLabel:
    """Render either the user's optional custom icon or an offline monogram badge."""
    ui_font = get_ui_font_family()
    icon_img = decode_custom_icon(custom_icon, size=size)
    if icon_img is not None:
        lbl = ctk.CTkLabel(parent, image=icon_img, text="", width=size, height=size)
        lbl._icon_ref = icon_img
        return lbl

    initials, badge_color = get_brand_badge(title, url)
    return ctk.CTkLabel(
        parent,
        text=initials,
        width=size,
        height=size,
        corner_radius=max(8, size // 4),
        fg_color=badge_color,
        text_color="#FFFFFF",
        font=ctk.CTkFont(family=ui_font, size=max(12, size // 3), weight="bold"),
    )


class StrengthMeterWidget(ctk.CTkFrame):
    """Reusable live password strength bar with actionable guidance."""

    def __init__(self, master, show_feedback: bool = True, **kwargs) -> None:
        super().__init__(master, fg_color="transparent", **kwargs)
        self.show_feedback = show_feedback
        ui_font = get_ui_font_family()

        top_row = ctk.CTkFrame(self, fg_color="transparent")
        top_row.pack(fill="x")

        self.status_label = ctk.CTkLabel(
            top_row,
            text="Strength: —",
            font=ctk.CTkFont(family=ui_font, size=12, weight="bold"),
            text_color=COLORS["text_secondary"],
        )
        self.status_label.pack(side="left")

        self.hint_label = ctk.CTkLabel(
            top_row,
            text="",
            font=ctk.CTkFont(family=ui_font, size=11),
            text_color=COLORS["text_secondary"],
        )
        self.hint_label.pack(side="right")

        self.progress = ctk.CTkProgressBar(
            self,
            height=7,
            corner_radius=4,
            fg_color=COLORS["card_border"],
            progress_color=COLORS["weak"],
        )
        self.progress.set(0)
        self.progress.pack(fill="x", pady=(4, 2))

        self.feedback_label: Optional[ctk.CTkLabel] = None
        if show_feedback:
            self.feedback_label = ctk.CTkLabel(
                self,
                text="",
                font=ctk.CTkFont(family=ui_font, size=11),
                text_color=COLORS["text_secondary"],
                justify="left",
                anchor="w",
                wraplength=390,
            )
            self.feedback_label.pack(fill="x", pady=(2, 0))

    def update_password(self, password: str) -> StrengthReport:
        """Analyze password and refresh bar, score, and tips."""
        report = PasswordTools.check_strength(password)
        if not password:
            self.progress.set(0)
            self.progress.configure(progress_color=COLORS["card_border"])
            self.status_label.configure(text="Strength: —", text_color=COLORS["text_secondary"])
            self.hint_label.configure(text="")
            if self.feedback_label:
                self.feedback_label.configure(text="")
            return report

        self.progress.set(report.score / 100.0)
        self.progress.configure(progress_color=report.color)
        self.status_label.configure(
            text=f"{report.label} ({report.score}/100)",
            text_color=report.color,
        )
        self.hint_label.configure(text=report.crack_time_hint)
        if self.feedback_label:
            tip = "  •  ".join(report.feedback[:2]) if report.feedback else "Strong password!"
            self.feedback_label.configure(
                text=tip,
                text_color=COLORS["strong"] if not report.feedback else COLORS["text_secondary"],
            )
        return report


def make_password_entry_row(
    parent,
    placeholder: str = "Enter password",
    width: int = 260,
) -> tuple[ctk.CTkFrame, ctk.CTkEntry]:
    """Build a crisp password entry row with a Show/Hide toggle button."""
    ui_font = get_ui_font_family()
    mono_font = get_mono_font_family()

    row = ctk.CTkFrame(parent, fg_color="transparent")
    entry = ctk.CTkEntry(
        row,
        show="•",
        placeholder_text=placeholder,
        width=width,
        height=38,
        corner_radius=8,
        border_color=COLORS["card_border"],
        fg_color=COLORS["field_bg"],
        text_color=COLORS["text_primary"],
        font=ctk.CTkFont(family=mono_font, size=13),
    )
    entry.pack(side="left", fill="x", expand=True)

    def toggle() -> None:
        showing = entry.cget("show") == ""
        entry.configure(show="•" if showing else "")
        btn.configure(text=tr("show") if showing else tr("hide"))

    btn = ctk.CTkButton(
        row,
        text=tr("show"),
        width=60,
        height=38,
        corner_radius=8,
        fg_color=COLORS["subtle_btn_bg"],
        hover_color=COLORS["subtle_btn_hover"],
        text_color=COLORS["text_primary"],
        font=ctk.CTkFont(family=ui_font, size=12),
        command=toggle,
    )
    btn.pack(side="left", padx=(8, 0))
    return row, entry
