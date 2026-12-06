"""Resizable, scrollable dialogs for HisnVault: Add/Edit, Details, and Settings."""

from __future__ import annotations

from tkinter import filedialog, messagebox
from typing import Any, Callable, Optional

import customtkinter as ctk

from ..config import (
    CATEGORIES,
    COLORS,
    MIN_MASTER_PASSWORD_LENGTH,
    RECOVERY_CODE_COUNT,
    get_mono_font_family,
    get_ui_font_family,
)
from ..crypto.cipher import AESGCMCipher, DecryptionError
from ..crypto.password_tools import PasswordTools
from ..crypto.totp import TOTPManager
from ..i18n import tr
from ..storage.database import VaultDatabase
from .theme import (
    StrengthMeterWidget,
    apply_window_icon,
    create_avatar_widget,
    encode_custom_icon,
    make_password_entry_row,
)


def _fmt_ts(value: Optional[str]) -> str:
    """Format SQLite 'YYYY-MM-DD HH:MM:SS' neatly to 'YYYY-MM-DD  HH:MM'."""
    if not value:
        return "—"
    return str(value).split(".")[0][:16].replace(" ", "  ")


class CredentialDialog(ctk.CTkToplevel):
    """Resizable Add/Edit credential modal with live strength meter, generator & optional custom icon."""

    def __init__(
        self,
        master,
        db: VaultDatabase,
        vault_key: bytes,
        on_saved: Callable[[str], None],
        entry: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(master)
        self.db = db
        self.vault_key = vault_key
        self.on_saved = on_saved
        self.entry = entry
        self.ui_font = get_ui_font_family()
        self.mono_font = get_mono_font_family()
        self._custom_icon_b64: Optional[str] = entry.get("custom_icon") if entry else None

        is_edit = entry is not None
        self.title(
            f"{tr('edit_credential')} — HisnVault"
            if is_edit
            else f"{tr('add_credential')} — HisnVault"
        )
        self.geometry("540x680")
        self.minsize(460, 520)
        self.resizable(True, True)
        self.configure(fg_color=COLORS["canvas_bg"])
        self.transient(master)
        self.grab_set()
        apply_window_icon(self)

        self._build_form(is_edit)

    def _build_form(self, is_edit: bool) -> None:
        # Pinned footer at bottom (always visible regardless of window height)
        footer = ctk.CTkFrame(self, fg_color=COLORS["canvas_bg"], corner_radius=0)
        footer.pack(side="bottom", fill="x", padx=18, pady=(6, 16))

        ctk.CTkButton(
            footer,
            text=tr("cancel"),
            width=100,
            height=40,
            corner_radius=8,
            fg_color=COLORS["subtle_btn_bg"],
            hover_color=COLORS["subtle_btn_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=13),
            command=self.destroy,
        ).pack(side="left")

        ctk.CTkButton(
            footer,
            text=tr("save_changes") if is_edit else tr("save_credential"),
            height=40,
            corner_radius=8,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=13, weight="bold"),
            command=self._save,
        ).pack(side="right", fill="x", expand=True, padx=(10, 0))

        # Scrollable form body
        card = ctk.CTkScrollableFrame(
            self,
            fg_color=COLORS["card_bg"],
            border_width=1,
            border_color=COLORS["card_border"],
            corner_radius=12,
        )
        card.pack(fill="both", expand=True, padx=18, pady=(16, 6))

        ctk.CTkLabel(
            card,
            text=tr("edit_credential") if is_edit else tr("add_credential"),
            font=ctk.CTkFont(family=self.ui_font, size=19, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=16, pady=(10, 2))
        ctk.CTkLabel(
            card,
            text=tr("add_subtitle"),
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", padx=16, pady=(0, 12))

        def add_label(text: str) -> None:
            ctk.CTkLabel(
                card,
                text=text,
                font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
                text_color=COLORS["text_primary"],
            ).pack(anchor="w", padx=16, pady=(8, 4))

        # Title
        add_label(tr("field_title"))
        self.title_entry = ctk.CTkEntry(
            card,
            placeholder_text="e.g., Google, GitHub, UTAS Portal",
            height=38,
            corner_radius=8,
            border_color=COLORS["card_border"],
            fg_color=COLORS["field_bg"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=13),
        )
        self.title_entry.pack(fill="x", padx=16)

        # Optional Custom Icon picker
        add_label(tr("field_icon"))
        icon_row = ctk.CTkFrame(card, fg_color=COLORS["field_bg"], corner_radius=8)
        icon_row.pack(fill="x", padx=16)

        self._preview_holder = ctk.CTkFrame(icon_row, fg_color="transparent")
        self._preview_holder.pack(side="left", padx=10, pady=8)

        def refresh_icon_preview() -> None:
            for ch in self._preview_holder.winfo_children():
                ch.destroy()
            title_val = self.title_entry.get().strip() or (self.entry["title"] if self.entry else "A")
            av = create_avatar_widget(
                self._preview_holder, title_val, "", custom_icon=self._custom_icon_b64, size=36
            )
            av.pack()

        def pick_icon() -> None:
            path = filedialog.askopenfilename(
                parent=self,
                title="Choose Custom Icon",
                filetypes=[("Image Files", "*.png *.jpg *.jpeg *.webp *.ico *.bmp")],
            )
            if not path:
                return
            try:
                self._custom_icon_b64 = encode_custom_icon(path, size=64)
                refresh_icon_preview()
            except Exception as exc:
                messagebox.showerror("Invalid Image", f"Could not load icon: {exc}", parent=self)

        def clear_icon() -> None:
            self._custom_icon_b64 = None
            refresh_icon_preview()

        ctk.CTkButton(
            icon_row,
            text=tr("choose_icon"),
            height=32,
            corner_radius=7,
            fg_color=COLORS["card_bg"],
            hover_color=COLORS["accent_soft"],
            border_width=1,
            border_color=COLORS["card_border"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
            command=pick_icon,
        ).pack(side="left", padx=(4, 6), pady=8)

        ctk.CTkButton(
            icon_row,
            text=tr("clear_icon"),
            width=66,
            height=32,
            corner_radius=7,
            fg_color="transparent",
            hover_color=COLORS["subtle_btn_hover"],
            text_color=COLORS["text_secondary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
            command=clear_icon,
        ).pack(side="left", pady=8)

        # Username
        add_label(tr("field_username"))
        self.user_entry = ctk.CTkEntry(
            card,
            placeholder_text="e.g., name@example.com",
            height=38,
            corner_radius=8,
            border_color=COLORS["card_border"],
            fg_color=COLORS["field_bg"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=13),
        )
        self.user_entry.pack(fill="x", padx=16)

        # Password + Show/Hide + Inline Generate
        add_label(tr("field_password"))
        pw_container = ctk.CTkFrame(card, fg_color="transparent")
        pw_container.pack(fill="x", padx=16)

        self.pw_entry = ctk.CTkEntry(
            pw_container,
            show="•",
            placeholder_text="Enter or generate a strong password",
            height=38,
            corner_radius=8,
            border_color=COLORS["card_border"],
            fg_color=COLORS["field_bg"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.mono_font, size=13),
        )
        self.pw_entry.pack(side="left", fill="x", expand=True)

        def toggle_pw() -> None:
            showing = self.pw_entry.cget("show") == ""
            self.pw_entry.configure(show="•" if showing else "")
            show_btn.configure(text=tr("show") if showing else tr("hide"))

        show_btn = ctk.CTkButton(
            pw_container,
            text=tr("show"),
            width=56,
            height=38,
            corner_radius=8,
            fg_color=COLORS["subtle_btn_bg"],
            hover_color=COLORS["subtle_btn_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
            command=toggle_pw,
        )
        show_btn.pack(side="left", padx=(6, 0))

        def generate_inline() -> None:
            generated = PasswordTools.generate_password(length=16)
            self.pw_entry.delete(0, "end")
            self.pw_entry.insert(0, generated)
            self.pw_entry.configure(show="")
            show_btn.configure(text=tr("hide"))
            self.meter.update_password(generated)

        ctk.CTkButton(
            pw_container,
            text=tr("generate"),
            width=84,
            height=38,
            corner_radius=8,
            fg_color=COLORS["accent_soft"],
            hover_color=COLORS["accent_light"],
            text_color=COLORS["accent"],
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            command=generate_inline,
        ).pack(side="left", padx=(6, 0))

        self.meter = StrengthMeterWidget(card, show_feedback=True)
        self.meter.pack(fill="x", padx=16, pady=(6, 4))
        self.pw_entry.bind("<KeyRelease>", lambda _e: self.meter.update_password(self.pw_entry.get()))

        # URL
        add_label(tr("field_url"))
        self.url_entry = ctk.CTkEntry(
            card,
            placeholder_text="https://example.com",
            height=38,
            corner_radius=8,
            border_color=COLORS["card_border"],
            fg_color=COLORS["field_bg"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=13),
        )
        self.url_entry.pack(fill="x", padx=16)

        # Category + Favorite row
        meta_row = ctk.CTkFrame(card, fg_color="transparent")
        meta_row.pack(fill="x", padx=16, pady=(12, 4))

        cat_col = ctk.CTkFrame(meta_row, fg_color="transparent")
        cat_col.pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(
            cat_col,
            text=tr("field_category"),
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(0, 4))
        self.category_var = ctk.StringVar(value=CATEGORIES[0])
        ctk.CTkOptionMenu(
            cat_col,
            values=CATEGORIES,
            variable=self.category_var,
            height=36,
            corner_radius=8,
            fg_color=COLORS["subtle_btn_bg"],
            button_color=COLORS["accent"],
            button_hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
        ).pack(anchor="w", fill="x", padx=(0, 12))

        self.fav_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            meta_row,
            text=tr("mark_favorite"),
            variable=self.fav_var,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
        ).pack(side="right", pady=(20, 0))

        # Notes
        add_label(tr("field_notes"))
        self.notes_box = ctk.CTkTextbox(
            card,
            height=90,
            corner_radius=8,
            border_width=1,
            border_color=COLORS["card_border"],
            fg_color=COLORS["field_bg"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
        )
        self.notes_box.pack(fill="x", padx=16, pady=(0, 14))

        # Populate existing values
        if self.entry:
            self.title_entry.insert(0, self.entry.get("title", ""))
            self.user_entry.insert(0, self.entry.get("username", ""))
            self.pw_entry.insert(0, self.entry.get("password", ""))
            self.url_entry.insert(0, self.entry.get("url", ""))
            cat = self.entry.get("category", CATEGORIES[0])
            self.category_var.set(cat if cat in CATEGORIES else CATEGORIES[0])
            self.fav_var.set(bool(self.entry.get("is_favorite", False)))
            self.notes_box.insert("1.0", self.entry.get("notes", ""))
            self.meter.update_password(self.entry.get("password", ""))

        refresh_icon_preview()
        self.title_entry.focus()

    def _save(self) -> None:
        title = self.title_entry.get().strip()
        password = self.pw_entry.get()
        if not title or not password:
            messagebox.showerror(
                "Missing Fields",
                "Service name and Password are required.",
                parent=self,
            )
            return

        username = self.user_entry.get().strip()
        url = self.url_entry.get().strip()
        notes = self.notes_box.get("1.0", "end-1c").strip()
        category = self.category_var.get()
        is_fav = self.fav_var.get()

        if self.entry:
            self.db.update_credential(
                self.vault_key,
                self.entry["id"],
                title=title,
                username=username,
                password=password,
                url=url,
                notes=notes,
                category=category,
                is_favorite=is_fav,
                custom_icon=self._custom_icon_b64,
            )
            msg = f"Updated '{title}'."
        else:
            self.db.add_credential(
                self.vault_key,
                title=title,
                username=username,
                password=password,
                url=url,
                notes=notes,
                category=category,
                is_favorite=is_fav,
                custom_icon=self._custom_icon_b64,
            )
            msg = f"Saved '{title}' to vault."

        self.destroy()
        self.on_saved(msg)


class CredentialDetailDialog(ctk.CTkToplevel):
    """Resizable, scrollable credential inspector showing creation & password-change dates cleanly."""

    def __init__(
        self,
        master,
        entry: dict[str, Any],
        on_copy: Callable[[str, str], None],
        on_edit: Callable[[dict[str, Any]], None],
        on_delete: Callable[[dict[str, Any]], None],
    ) -> None:
        super().__init__(master)
        self.entry = entry
        self.ui_font = get_ui_font_family()
        self.mono_font = get_mono_font_family()

        self.title(f"{entry['title']} — HisnVault")
        self.geometry("520x590")
        self.minsize(440, 440)
        self.resizable(True, True)
        self.configure(fg_color=COLORS["canvas_bg"])
        self.transient(master)
        self.grab_set()
        apply_window_icon(self)

        # Pinned bottom action bar (never clipped!)
        actions = ctk.CTkFrame(self, fg_color=COLORS["canvas_bg"], corner_radius=0)
        actions.pack(side="bottom", fill="x", padx=18, pady=(6, 16))

        def do_delete() -> None:
            if messagebox.askyesno(
                "Confirm Delete",
                f"Permanently delete '{entry['title']}'?",
                parent=self,
            ):
                self.destroy()
                on_delete(entry)

        def do_edit() -> None:
            self.destroy()
            on_edit(entry)

        ctk.CTkButton(
            actions,
            text=tr("delete"),
            width=96,
            height=40,
            corner_radius=8,
            fg_color=COLORS["weak_bg"],
            hover_color="#FAD5D4",
            text_color=COLORS["weak"],
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            command=do_delete,
        ).pack(side="left")

        ctk.CTkButton(
            actions,
            text=tr("edit_credential_btn"),
            height=40,
            corner_radius=8,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=13, weight="bold"),
            command=do_edit,
        ).pack(side="right", fill="x", expand=True, padx=(12, 0))

        # Scrollable main card
        card = ctk.CTkScrollableFrame(
            self,
            fg_color=COLORS["card_bg"],
            border_width=1,
            border_color=COLORS["card_border"],
            corner_radius=12,
        )
        card.pack(fill="both", expand=True, padx=18, pady=(16, 6))

        # Header with custom icon or monogram badge
        header = ctk.CTkFrame(card, fg_color="transparent")
        header.pack(fill="x", padx=16, pady=(14, 10))

        avatar = create_avatar_widget(
            header,
            entry["title"],
            entry.get("url", ""),
            custom_icon=entry.get("custom_icon"),
            size=48,
        )
        avatar.pack(side="left")

        title_col = ctk.CTkFrame(header, fg_color="transparent")
        title_col.pack(side="left", padx=(14, 0), fill="x", expand=True)
        star = " ★" if entry.get("is_favorite") else ""
        ctk.CTkLabel(
            title_col,
            text=f"{entry['title']}{star}",
            font=ctk.CTkFont(family=self.ui_font, size=19, weight="bold"),
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x")
        ctk.CTkLabel(
            title_col,
            text=entry.get("category", "Passwords"),
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x")

        # Clean non-technical field rows
        def field_row(label: str, value: str, copy_label: Optional[str] = None) -> None:
            ctk.CTkLabel(
                card,
                text=label,
                font=ctk.CTkFont(family=self.ui_font, size=11, weight="bold"),
                text_color=COLORS["text_secondary"],
            ).pack(anchor="w", padx=16, pady=(10, 3))
            row = ctk.CTkFrame(card, fg_color=COLORS["field_bg"], corner_radius=8)
            row.pack(fill="x", padx=16)
            ctk.CTkLabel(
                row,
                text=value or "—",
                font=ctk.CTkFont(family=self.ui_font, size=13),
                text_color=COLORS["text_primary"],
                anchor="w",
            ).pack(side="left", padx=12, pady=9, fill="x", expand=True)
            if copy_label and value:
                ctk.CTkButton(
                    row,
                    text=tr("copy"),
                    width=56,
                    height=28,
                    corner_radius=6,
                    fg_color=COLORS["card_bg"],
                    hover_color=COLORS["accent_soft"],
                    text_color=COLORS["text_primary"],
                    font=ctk.CTkFont(family=self.ui_font, size=11),
                    command=lambda: on_copy(value, copy_label),
                ).pack(side="right", padx=6, pady=4)

        field_row(tr("field_username"), entry.get("username", ""), "Username")

        # Password field (clean label without technical jargon)
        pw = entry.get("password", "")
        report = PasswordTools.check_strength(pw)
        pw_hdr = ctk.CTkFrame(card, fg_color="transparent")
        pw_hdr.pack(fill="x", padx=16, pady=(10, 3))
        ctk.CTkLabel(
            pw_hdr,
            text=tr("field_password").replace(" *", ""),
            font=ctk.CTkFont(family=self.ui_font, size=11, weight="bold"),
            text_color=COLORS["text_secondary"],
        ).pack(side="left")
        ctk.CTkLabel(
            pw_hdr,
            text=f"{report.label} ({report.score}/100)",
            font=ctk.CTkFont(family=self.ui_font, size=11, weight="bold"),
            text_color=report.color,
        ).pack(side="right")

        pw_row = ctk.CTkFrame(card, fg_color=COLORS["field_bg"], corner_radius=8)
        pw_row.pack(fill="x", padx=16)
        revealed = {"state": False}
        pw_label = ctk.CTkLabel(
            pw_row,
            text="•" * min(max(len(pw), 8), 22),
            font=ctk.CTkFont(family=self.mono_font, size=13, weight="bold"),
            text_color=COLORS["text_primary"],
            anchor="w",
        )
        pw_label.pack(side="left", padx=12, pady=9, fill="x", expand=True)

        def toggle_reveal() -> None:
            revealed["state"] = not revealed["state"]
            pw_label.configure(
                text=pw if revealed["state"] else "•" * min(max(len(pw), 8), 22)
            )
            rev_btn.configure(text=tr("hide") if revealed["state"] else tr("show"))

        ctk.CTkButton(
            pw_row,
            text=tr("copy"),
            width=56,
            height=28,
            corner_radius=6,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=11, weight="bold"),
            command=lambda: on_copy(pw, "Password"),
        ).pack(side="right", padx=(4, 6), pady=4)

        rev_btn = ctk.CTkButton(
            pw_row,
            text=tr("show"),
            width=54,
            height=28,
            corner_radius=6,
            fg_color=COLORS["card_bg"],
            hover_color=COLORS["accent_soft"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=11),
            command=toggle_reveal,
        )
        rev_btn.pack(side="right", padx=2, pady=4)

        field_row(tr("field_url"), entry.get("url", ""), "URL")

        # Notes
        ctk.CTkLabel(
            card,
            text=tr("field_notes"),
            font=ctk.CTkFont(family=self.ui_font, size=11, weight="bold"),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", padx=16, pady=(10, 3))
        notes_box = ctk.CTkTextbox(
            card,
            height=82,
            corner_radius=8,
            fg_color=COLORS["field_bg"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
        )
        notes_box.insert("1.0", entry.get("notes", "") or tr("no_notes"))
        notes_box.configure(state="disabled")
        notes_box.pack(fill="x", padx=16)

        # Activity / History Metadata (Created, Last Updated, Password Last Changed)
        info_card = ctk.CTkFrame(
            card,
            fg_color=COLORS["field_bg"],
            border_width=1,
            border_color=COLORS["card_border"],
            corner_radius=8,
        )
        info_card.pack(fill="x", padx=16, pady=(14, 12))

        for lbl, val in [
            (tr("created_at"), _fmt_ts(entry.get("created_at"))),
            (tr("updated_at"), _fmt_ts(entry.get("updated_at"))),
            (tr("pw_changed_at"), _fmt_ts(entry.get("password_changed_at"))),
        ]:
            meta_line = ctk.CTkFrame(info_card, fg_color="transparent")
            meta_line.pack(fill="x", padx=12, pady=3)
            ctk.CTkLabel(
                meta_line,
                text=f"{lbl}:",
                font=ctk.CTkFont(family=self.ui_font, size=11, weight="bold"),
                text_color=COLORS["text_secondary"],
            ).pack(side="left")
            ctk.CTkLabel(
                meta_line,
                text=val,
                font=ctk.CTkFont(family=self.mono_font, size=11),
                text_color=COLORS["text_primary"],
            ).pack(side="right")


class SettingsDialog(ctk.CTkToplevel):
    """Resizable tabbed Settings modal: General (Night Mode + AR/EN), Security & 2FA, and Backup."""

    def __init__(
        self,
        master,
        db: VaultDatabase,
        vault_key: bytes,
        on_settings_changed: Callable[[Optional[bytes], str, bool], None],
    ) -> None:
        super().__init__(master)
        self.db = db
        self.vault_key = vault_key
        self.on_settings_changed = on_settings_changed
        self.ui_font = get_ui_font_family()
        self.mono_font = get_mono_font_family()
        self._qr_img: Optional[ctk.CTkImage] = None

        self.title(f"{tr('settings_title')} — HisnVault")
        self.geometry("580x610")
        self.minsize(500, 500)
        self.resizable(True, True)
        self.configure(fg_color=COLORS["canvas_bg"])
        self.transient(master)
        self.grab_set()
        apply_window_icon(self)

        self._build_ui()

    def _build_ui(self) -> None:
        meta = self.db.get_meta() or {}

        ctk.CTkLabel(
            self,
            text=tr("settings_title"),
            font=ctk.CTkFont(family=self.ui_font, size=20, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=22, pady=(16, 6))

        tabs = ctk.CTkTabview(
            self,
            fg_color=COLORS["card_bg"],
            segmented_button_selected_color=COLORS["accent"],
            segmented_button_selected_hover_color=COLORS["accent_hover"],
            segmented_button_unselected_color=COLORS["subtle_btn_bg"],
            text_color=COLORS["text_primary"],
            corner_radius=12,
        )
        tabs.pack(fill="both", expand=True, padx=18, pady=(4, 16))

        tab_general = tabs.add(tr("tab_general"))
        tab_security = tabs.add(tr("tab_security"))
        tab_backup = tabs.add(tr("tab_backup"))

        # ── Tab 1: General (Profile, Timeout, Lockout, Night Mode, Language) ──
        gen_scroll = ctk.CTkScrollableFrame(tab_general, fg_color="transparent")
        gen_scroll.pack(fill="both", expand=True)

        ctk.CTkLabel(
            gen_scroll,
            text=tr("profile_label"),
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=14, pady=(10, 4))
        owner_entry = ctk.CTkEntry(
            gen_scroll,
            height=38,
            corner_radius=8,
            border_color=COLORS["card_border"],
            fg_color=COLORS["field_bg"],
            text_color=COLORS["text_primary"],
        )
        owner_entry.insert(0, meta.get("owner_label", "Vault Owner"))
        owner_entry.pack(fill="x", padx=14)

        # Appearance (Light / Night Mode)
        ctk.CTkLabel(
            gen_scroll,
            text=tr("theme_label"),
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=14, pady=(14, 4))
        cur_theme_val = tr("night_mode") if meta.get("theme") == "dark" else tr("light_mode")
        theme_seg = ctk.CTkSegmentedButton(
            gen_scroll,
            values=[tr("light_mode"), tr("night_mode")],
            selected_color=COLORS["accent"],
            selected_hover_color=COLORS["accent_hover"],
            unselected_color=COLORS["subtle_btn_bg"],
            text_color=COLORS["text_primary"],
            height=36,
        )
        theme_seg.set(cur_theme_val)
        theme_seg.pack(anchor="w", padx=14)

        # Language (English / العربية)
        ctk.CTkLabel(
            gen_scroll,
            text=tr("language_label"),
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=14, pady=(14, 4))
        lang_seg = ctk.CTkSegmentedButton(
            gen_scroll,
            values=["English", "العربية"],
            selected_color=COLORS["accent"],
            selected_hover_color=COLORS["accent_hover"],
            unselected_color=COLORS["subtle_btn_bg"],
            text_color=COLORS["text_primary"],
            height=36,
        )
        lang_seg.set("العربية" if meta.get("language") == "ar" else "English")
        lang_seg.pack(anchor="w", padx=14)

        # Timers row
        timers_row = ctk.CTkFrame(gen_scroll, fg_color="transparent")
        timers_row.pack(fill="x", padx=14, pady=(14, 0))

        t_left = ctk.CTkFrame(timers_row, fg_color="transparent")
        t_left.pack(side="left", fill="x", expand=True, padx=(0, 8))
        ctk.CTkLabel(
            t_left,
            text=tr("timeout_label"),
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(0, 4))
        timeout_entry = ctk.CTkEntry(
            t_left,
            height=38,
            corner_radius=8,
            border_color=COLORS["card_border"],
            fg_color=COLORS["field_bg"],
            text_color=COLORS["text_primary"],
        )
        timeout_entry.insert(0, str(max(1, int(meta.get("session_timeout", 900)) // 60)))
        timeout_entry.pack(fill="x")

        t_right = ctk.CTkFrame(timers_row, fg_color="transparent")
        t_right.pack(side="right", fill="x", expand=True, padx=(8, 0))
        ctk.CTkLabel(
            t_right,
            text=tr("lockout_label"),
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(0, 4))
        lockout_var = ctk.StringVar(
            value=str(max(5, min(10, int(meta.get("lockout_duration", 300)) // 60)))
        )
        ctk.CTkOptionMenu(
            t_right,
            values=["5", "6", "7", "8", "9", "10"],
            variable=lockout_var,
            height=38,
            corner_radius=8,
            fg_color=COLORS["field_bg"],
            button_color=COLORS["accent"],
            button_hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_primary"],
        ).pack(fill="x")

        rem = self.db.remaining_recovery_codes()
        ctk.CTkLabel(
            gen_scroll,
            text=f"2FA: Active   •   Unused Recovery Codes: {rem}/{RECOVERY_CODE_COUNT}",
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["strong"] if rem >= 2 else COLORS["fair"],
        ).pack(anchor="w", padx=14, pady=(16, 12))

        def save_general() -> None:
            try:
                mins = int(timeout_entry.get().strip())
                if mins < 1 or mins > 240:
                    raise ValueError
            except ValueError:
                messagebox.showerror(
                    "Invalid Timeout",
                    "Enter an auto-lock timeout between 1 and 240 minutes.",
                    parent=self,
                )
                return
            chosen_theme = "dark" if theme_seg.get() == tr("night_mode") else "light"
            chosen_lang = "ar" if lang_seg.get() == "العربية" else "en"
            lock_mins = int(lockout_var.get())

            needs_ui_rebuild = (
                chosen_theme != meta.get("theme", "light")
                or chosen_lang != meta.get("language", "en")
            )
            self.db.update_setting("owner_label", owner_entry.get().strip())
            self.db.update_setting("session_timeout", mins * 60)
            self.db.update_setting("lockout_duration", lock_mins * 60)
            self.db.update_setting("theme", chosen_theme)
            self.db.update_setting("language", chosen_lang)
            self.destroy()
            self.on_settings_changed(None, "General settings saved.", needs_ui_rebuild)

        ctk.CTkButton(
            gen_scroll,
            text=tr("save_general"),
            height=40,
            corner_radius=8,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=13, weight="bold"),
            command=save_general,
        ).pack(fill="x", padx=14, pady=(4, 14))

        # ── Tab 2: Security & 2FA ──────────────────────────────────────────
        sec_scroll = ctk.CTkScrollableFrame(tab_security, fg_color="transparent")
        sec_scroll.pack(fill="both", expand=True)

        ctk.CTkLabel(
            sec_scroll,
            text=tr("change_master_title"),
            font=ctk.CTkFont(family=self.ui_font, size=14, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=12, pady=(8, 4))
        ctk.CTkLabel(
            sec_scroll,
            text=tr("change_master_desc"),
            font=ctk.CTkFont(family=self.ui_font, size=11),
            text_color=COLORS["text_secondary"],
            wraplength=460,
            justify="left",
        ).pack(anchor="w", padx=12, pady=(0, 8))

        cur_row, cur_entry = make_password_entry_row(sec_scroll, "Current master password")
        cur_row.pack(fill="x", padx=12, pady=(0, 8))
        new_row, new_entry = make_password_entry_row(sec_scroll, "New master password (min 10 chars)")
        new_row.pack(fill="x", padx=12, pady=(0, 6))
        pw_meter = StrengthMeterWidget(sec_scroll, show_feedback=False)
        pw_meter.pack(fill="x", padx=12, pady=(0, 8))
        new_entry.bind("<KeyRelease>", lambda _e: pw_meter.update_password(new_entry.get()))
        conf_row, conf_entry = make_password_entry_row(sec_scroll, "Confirm new master password")
        conf_row.pack(fill="x", padx=12, pady=(0, 10))

        def do_change_master() -> None:
            cur_pw = cur_entry.get()
            new_pw = new_entry.get()
            conf_pw = conf_entry.get()
            if len(new_pw) < MIN_MASTER_PASSWORD_LENGTH:
                messagebox.showerror(
                    "Too Short",
                    f"Use at least {MIN_MASTER_PASSWORD_LENGTH} characters.",
                    parent=self,
                )
                return
            if new_pw != conf_pw:
                messagebox.showerror("Mismatch", "New passwords do not match.", parent=self)
                return
            try:
                new_key = self.db.rotate_master_password(cur_pw, new_pw, self.vault_key)
            except Exception as exc:
                messagebox.showerror("Error", str(exc), parent=self)
                return
            self.vault_key = new_key
            self.destroy()
            self.on_settings_changed(new_key, "Master password updated.", False)

        ctk.CTkButton(
            sec_scroll,
            text=tr("update_master_btn"),
            height=38,
            corner_radius=8,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            command=do_change_master,
        ).pack(fill="x", padx=12, pady=(0, 18))

        ctk.CTkLabel(
            sec_scroll,
            text=tr("rotate_2fa_title"),
            font=ctk.CTkFont(family=self.ui_font, size=14, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=12, pady=(4, 4))
        ctk.CTkLabel(
            sec_scroll,
            text=tr("rotate_2fa_desc"),
            font=ctk.CTkFont(family=self.ui_font, size=11),
            text_color=COLORS["text_secondary"],
            wraplength=460,
            justify="left",
        ).pack(anchor="w", padx=12, pady=(0, 8))

        ctk.CTkButton(
            sec_scroll,
            text=tr("rotate_2fa_btn"),
            height=38,
            corner_radius=8,
            fg_color=COLORS["subtle_btn_bg"],
            hover_color=COLORS["subtle_btn_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            command=self._open_rotate_2fa_modal,
        ).pack(fill="x", padx=12, pady=(0, 12))

        # ── Tab 3: Backup (Recovery Code with Slot Hint OR Custom Passphrase) ──
        bak_scroll = ctk.CTkScrollableFrame(tab_backup, fg_color="transparent")
        bak_scroll.pack(fill="both", expand=True)

        ctk.CTkLabel(
            bak_scroll,
            text=tr("export_title"),
            font=ctk.CTkFont(family=self.ui_font, size=14, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=14, pady=(10, 4))
        ctk.CTkLabel(
            bak_scroll,
            text=tr("export_desc"),
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["text_secondary"],
            wraplength=460,
            justify="left",
        ).pack(anchor="w", padx=14, pady=(0, 10))

        export_mode = ctk.StringVar(value="recovery")
        ctk.CTkRadioButton(
            bak_scroll,
            text=tr("export_with_recovery"),
            variable=export_mode,
            value="recovery",
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
        ).pack(anchor="w", padx=14, pady=3)
        ctk.CTkRadioButton(
            bak_scroll,
            text=tr("export_with_custom"),
            variable=export_mode,
            value="custom",
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
        ).pack(anchor="w", padx=14, pady=(3, 10))

        exp_row, exp_pw = make_password_entry_row(
            bak_scroll, "Enter Recovery Code (XXXX-XXXX-XXXX) or custom passphrase"
        )
        exp_row.pack(fill="x", padx=14, pady=(0, 10))

        def export_backup() -> None:
            secret_text = exp_pw.get().strip()
            mode = export_mode.get()
            records = self.db.get_all_credentials(self.vault_key)
            if not records:
                messagebox.showinfo("Empty Vault", "There are no accounts to export yet.", parent=self)
                return

            key_hint = ""
            rec_slot: Optional[int] = None
            if mode == "recovery":
                slot = self.db.verify_recovery_code_for_backup(secret_text)
                if slot is None:
                    messagebox.showerror(
                        "Recovery Code Not Recognized",
                        "Please enter one of your valid unused Recovery Codes (e.g., Code #1).",
                        parent=self,
                    )
                    return
                rec_slot = slot
                key_hint = f"Use Recovery Code #{slot} from your saved HisnVault recovery sheet"
            else:
                if len(secret_text) < 8:
                    messagebox.showerror(
                        "Passphrase Too Short",
                        "Use at least 8 characters for a custom backup passphrase.",
                        parent=self,
                    )
                    return
                key_hint = "Use the custom backup passphrase you set when exporting"

            path = filedialog.asksaveasfilename(
                parent=self,
                title="Save Protected HisnVault Backup",
                defaultextension=".hisnvault",
                initialfile="hisnvault-backup.hisnvault",
                filetypes=[("HisnVault Backup", "*.hisnvault")],
            )
            if not path:
                return

            payload = AESGCMCipher.create_encrypted_backup(
                records,
                secret_text,
                kdf=self.db.kdf,
                key_mode=mode,
                key_hint=key_hint,
                recovery_slot=rec_slot,
            )
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(payload)

            hint_msg = f"\n\nSaved Hint: {key_hint}" if key_hint else ""
            self.on_settings_changed(None, "Backup exported successfully.", False)
            messagebox.showinfo(
                "Export Complete",
                f"Saved {len(records)} protected entries.{hint_msg}",
                parent=self,
            )

        ctk.CTkButton(
            bak_scroll,
            text=tr("export_btn"),
            height=38,
            corner_radius=8,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            command=export_backup,
        ).pack(fill="x", padx=14, pady=(0, 20))

        # Import section — shows hint from the selected .hisnvault file BEFORE asking for key!
        ctk.CTkLabel(
            bak_scroll,
            text=tr("import_title"),
            font=ctk.CTkFont(family=self.ui_font, size=14, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=14, pady=(4, 4))

        selected_file: dict[str, Optional[str]] = {"path": None, "raw": None}
        hint_banner = ctk.CTkLabel(
            bak_scroll,
            text="Select a .hisnvault file to view its key hint.",
            font=ctk.CTkFont(family=self.ui_font, size=12),
            fg_color=COLORS["field_bg"],
            text_color=COLORS["text_secondary"],
            corner_radius=8,
            padx=12,
            pady=8,
            wraplength=440,
            justify="left",
            anchor="w",
        )
        hint_banner.pack(fill="x", padx=14, pady=(4, 8))

        def pick_backup_file() -> None:
            path = filedialog.askopenfilename(
                parent=self,
                title="Open Protected HisnVault Backup",
                filetypes=[("HisnVault Backup", "*.hisnvault"), ("All Files", "*.*")],
            )
            if not path:
                return
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    raw = fh.read()
                info = AESGCMCipher.read_backup_metadata(raw)
            except Exception as exc:
                messagebox.showerror("Invalid File", str(exc), parent=self)
                return

            selected_file["path"] = path
            selected_file["raw"] = raw
            hint = info.get("key_hint") or "Enter the backup passphrase used during export."
            hint_banner.configure(
                text=f"Selected: {path.split('/')[-1].split(chr(92))[-1]}\nHint: {hint}",
                text_color=COLORS["accent"],
            )

        ctk.CTkButton(
            bak_scroll,
            text=tr("import_btn"),
            height=34,
            corner_radius=8,
            fg_color=COLORS["subtle_btn_bg"],
            hover_color=COLORS["subtle_btn_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
            command=pick_backup_file,
        ).pack(fill="x", padx=14, pady=(0, 8))

        imp_row, imp_pw = make_password_entry_row(bak_scroll, "Enter Recovery Code or backup passphrase")
        imp_row.pack(fill="x", padx=14, pady=(0, 8))

        def run_import() -> None:
            if not selected_file["raw"]:
                messagebox.showerror("No File Selected", "Choose a backup file first.", parent=self)
                return
            bpw = imp_pw.get().strip()
            if not bpw:
                messagebox.showerror("Missing Key", "Enter the recovery code or passphrase shown in the hint.", parent=self)
                return
            try:
                records = AESGCMCipher.open_encrypted_backup(
                    selected_file["raw"], bpw, kdf=self.db.kdf
                )
            except DecryptionError:
                messagebox.showerror(
                    "Import Failed",
                    "Incorrect recovery code/passphrase, or the backup file was modified.",
                    parent=self,
                )
                return

            added = 0
            skipped = 0
            for rec in records:
                title = str(rec.get("title", "")).strip()
                pw = str(rec.get("password", ""))
                user = str(rec.get("username", "")).strip()
                if not title or not pw or self.db.credential_exists(title, user):
                    skipped += 1
                    continue
                self.db.add_credential(
                    self.vault_key,
                    title=title,
                    username=user,
                    password=pw,
                    url=str(rec.get("url", "")),
                    notes=str(rec.get("notes", "")),
                    category=str(rec.get("category", "Passwords")),
                    is_favorite=bool(rec.get("is_favorite", False)),
                    custom_icon=rec.get("custom_icon"),
                )
                added += 1

            self.on_settings_changed(None, f"Imported {added} accounts ({skipped} skipped).", False)
            messagebox.showinfo(
                "Import Complete",
                f"Imported {added} new entries.\nSkipped {skipped} duplicates/invalid entries.",
                parent=self,
            )

        ctk.CTkButton(
            bak_scroll,
            text="Unlock & Import Backup",
            height=38,
            corner_radius=8,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            command=run_import,
        ).pack(fill="x", padx=14, pady=(0, 14))

    def _open_rotate_2fa_modal(self) -> None:
        win = ctk.CTkToplevel(self)
        win.title("Re-configure 2FA — HisnVault")
        win.geometry("450x560")
        win.minsize(400, 460)
        win.resizable(True, True)
        win.configure(fg_color=COLORS["card_bg"])
        win.transient(self)
        win.grab_set()
        apply_window_icon(win)

        scroll = ctk.CTkScrollableFrame(win, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=14, pady=14)

        meta = self.db.get_meta() or {}
        new_secret = TOTPManager.generate_secret()
        uri = TOTPManager.get_provisioning_uri(
            new_secret, account_name=meta.get("owner_label", "Vault Owner")
        )
        qr_pil = TOTPManager.generate_qr_image(uri, size=180)
        self._qr_img = ctk.CTkImage(light_image=qr_pil, dark_image=qr_pil, size=(180, 180))

        ctk.CTkLabel(
            scroll,
            text="Scan New Authenticator QR",
            font=ctk.CTkFont(family=self.ui_font, size=18, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(pady=(8, 6))
        ctk.CTkLabel(
            scroll,
            text="Scan with Google Authenticator and enter the 6-digit code to replace your 2FA & generate 5 new recovery codes.",
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["text_secondary"],
            wraplength=370,
            justify="center",
        ).pack(pady=(0, 12))

        qr_holder = ctk.CTkFrame(scroll, fg_color="#FFFFFF", corner_radius=10)
        qr_holder.pack(pady=6)
        ctk.CTkLabel(qr_holder, image=self._qr_img, text="").pack(padx=10, pady=10)

        ctk.CTkLabel(
            scroll,
            text=f"Key: {new_secret}",
            font=ctk.CTkFont(family=self.mono_font, size=11),
            text_color=COLORS["text_secondary"],
        ).pack(pady=(4, 12))

        code_entry = ctk.CTkEntry(
            scroll,
            placeholder_text="000000",
            width=180,
            height=42,
            justify="center",
            fg_color=COLORS["field_bg"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.mono_font, size=18, weight="bold"),
        )
        code_entry.pack(pady=(0, 12))

        def confirm_rotate() -> None:
            if not TOTPManager.verify_code(new_secret, code_entry.get()):
                messagebox.showerror("Invalid Code", "The 6-digit code did not match.", parent=win)
                return
            new_codes = TOTPManager.generate_recovery_codes(RECOVERY_CODE_COUNT)
            self.db.rotate_totp_secret(self.vault_key, new_secret, new_codes)
            formatted = "\n".join(f"Code #{i}: {c}" for i, c in enumerate(new_codes, 1))
            messagebox.showinfo(
                "2FA Updated — Save New Recovery Codes",
                f"Your 2FA authenticator has been updated!\n\nSave these 5 new recovery codes safely offline:\n\n{formatted}",
                parent=win,
            )
            win.destroy()
            self.on_settings_changed(None, "2FA secret & recovery codes updated.", False)

        ctk.CTkButton(
            scroll,
            text="Verify & Save New 2FA",
            height=40,
            width=220,
            corner_radius=8,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=13, weight="bold"),
            command=confirm_rotate,
        ).pack(pady=(4, 12))
