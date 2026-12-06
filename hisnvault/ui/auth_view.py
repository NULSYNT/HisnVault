"""Split-screen authentication and onboarding view with persistent rate limiting & recovery.

Flows:
1. First-run setup (mandatory 3-step onboarding):
   Step 1: Create Master Password (live strength meter, >= 10 chars)
   Step 2: Mandatory Authenticator App (TOTP) QR scan + 6-digit verification
   Step 3: Display & confirm saving 5 one-time recovery codes
2. Returning login (mandatory 2-step authentication + rate limiting):
   - 5 consecutive failed master password attempts lock the vault for 5-10 minutes
     (persisted in SQLite so restarting the app cannot bypass the block).
   - After a lockout, 1-3 failed master password attempts automatically prompt the
     user to reset access using one of their Recovery Codes.
"""

from __future__ import annotations

from tkinter import filedialog, messagebox
from typing import Callable, Optional

import customtkinter as ctk

from ..config import (
    APP_NAME,
    COLORS,
    MIN_MASTER_PASSWORD_LENGTH,
    RECOVERY_CODE_COUNT,
    SLOGAN_AR,
    SLOGAN_EN,
    get_mono_font_family,
    get_ui_font_family,
)
from ..crypto.totp import TOTPManager
from ..i18n import tr
from ..storage.database import VaultDatabase
from .theme import StrengthMeterWidget, load_logo_image, make_password_entry_row


class AuthView(ctk.CTkFrame):
    """Full-window Obsidian/Alabaster authentication & onboarding container."""

    def __init__(
        self,
        master,
        db: VaultDatabase,
        on_authenticated: Callable[[bytes, Optional[str]], None],
    ) -> None:
        super().__init__(master, fg_color=COLORS["canvas_bg"], corner_radius=0)
        self.db = db
        self.on_authenticated = on_authenticated
        self.ui_font = get_ui_font_family()
        self.mono_font = get_mono_font_family()

        self._pending_master_password: Optional[str] = None
        self._pending_owner_label: str = "Vault Owner"
        self._pending_totp_secret: Optional[str] = None
        self._pending_recovery_codes: list[str] = []
        self._pending_vault_key: Optional[bytes] = None
        self._qr_ctk_image: Optional[ctk.CTkImage] = None
        self._logo_img: Optional[ctk.CTkImage] = load_logo_image(124)
        self._lockout_job: Optional[str] = None

        self._build_split_shell()
        if self.db.is_initialized():
            self._show_login_step1()
        else:
            self._show_setup_step1()

    def _cancel_lockout_timer(self) -> None:
        if self._lockout_job is not None:
            try:
                self.after_cancel(self._lockout_job)
            except Exception:
                pass
            self._lockout_job = None

    def destroy(self) -> None:
        self._cancel_lockout_timer()
        super().destroy()

    def _build_split_shell(self) -> None:
        self.grid_columnconfigure(0, weight=40, uniform="auth")
        self.grid_columnconfigure(1, weight=60, uniform="auth")
        self.grid_rowconfigure(0, weight=1)

        # Left Brand Panel
        left = ctk.CTkFrame(self, fg_color=COLORS["header_bg"], corner_radius=0)
        left.grid(row=0, column=0, sticky="nsew")

        brand_box = ctk.CTkFrame(left, fg_color="transparent")
        brand_box.place(relx=0.5, rely=0.48, anchor="center")

        if self._logo_img is not None:
            ctk.CTkLabel(brand_box, image=self._logo_img, text="").pack(pady=(0, 14))

        ctk.CTkLabel(
            brand_box,
            text=APP_NAME,
            font=ctk.CTkFont(family=self.ui_font, size=32, weight="bold"),
            text_color=COLORS["text_on_dark"],
        ).pack()

        ctk.CTkLabel(
            brand_box,
            text=SLOGAN_EN,
            font=ctk.CTkFont(family=self.ui_font, size=13),
            text_color=COLORS["accent_light"],
            wraplength=300,
            justify="center",
        ).pack(pady=(8, 4))

        ctk.CTkLabel(
            brand_box,
            text=SLOGAN_AR,
            font=ctk.CTkFont(family=self.ui_font, size=13),
            text_color=COLORS["sidebar_muted"],
        ).pack(pady=(0, 22))

        badge = ctk.CTkFrame(
            brand_box,
            fg_color=COLORS["sidebar_bg"],
            border_width=1,
            border_color=COLORS["sidebar_divider"],
            corner_radius=16,
        )
        badge.pack()
        ctk.CTkLabel(
            badge,
            text=tr("app_subtitle"),
            font=ctk.CTkFont(family=self.ui_font, size=11),
            text_color=COLORS["sidebar_muted"],
            padx=16,
            pady=6,
        ).pack()

        # Right Auth Workspace
        self.right_panel = ctk.CTkFrame(self, fg_color=COLORS["canvas_bg"], corner_radius=0)
        self.right_panel.grid(row=0, column=1, sticky="nsew")

        self.card = ctk.CTkFrame(
            self.right_panel,
            fg_color=COLORS["card_bg"],
            border_width=1,
            border_color=COLORS["card_border"],
            corner_radius=14,
            width=460,
        )
        self.card.place(relx=0.5, rely=0.5, anchor="center")

    def _clear_card(self) -> None:
        self._cancel_lockout_timer()
        for child in self.card.winfo_children():
            child.destroy()

    def _render_step_pills(self, parent, steps: list[tuple[str, str]]) -> None:
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(pady=(0, 14))
        for idx, (label, state) in enumerate(steps):
            if idx > 0:
                ctk.CTkLabel(
                    row,
                    text="→",
                    font=ctk.CTkFont(family=self.ui_font, size=12),
                    text_color=COLORS["text_secondary"],
                ).pack(side="left", padx=5)

            if state == "done":
                bg, fg, prefix = COLORS["strong_bg"], COLORS["strong"], "✓ "
            elif state == "active":
                bg, fg, prefix = COLORS["accent_soft"], COLORS["accent"], ""
            else:
                bg, fg, prefix = COLORS["subtle_btn_bg"], COLORS["text_secondary"], ""

            ctk.CTkLabel(
                row,
                text=f"{prefix}{label}",
                font=ctk.CTkFont(
                    family=self.ui_font,
                    size=11,
                    weight="bold" if state != "todo" else "normal",
                ),
                fg_color=bg,
                text_color=fg,
                corner_radius=12,
                padx=10,
                pady=4,
            ).pack(side="left")

    # ── First-Run Setup Wizard ─────────────────────────────────────────────

    def _show_setup_step1(self) -> None:
        self._clear_card()
        inner = ctk.CTkFrame(self.card, fg_color="transparent", width=400)
        inner.pack(padx=32, pady=26, fill="both")

        self._render_step_pills(
            inner,
            [
                (tr("step_master"), "active"),
                (tr("step_setup_2fa"), "todo"),
                (tr("step_recovery"), "todo"),
            ],
        )

        ctk.CTkLabel(
            inner,
            text="Create Your Digital Fortress",
            font=ctk.CTkFont(family=self.ui_font, size=21, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack()
        ctk.CTkLabel(
            inner,
            text="Choose a strong master password to protect your vault on this device.",
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["text_secondary"],
            wraplength=380,
        ).pack(pady=(4, 14))

        ctk.CTkLabel(
            inner,
            text=tr("profile_label"),
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x", pady=(0, 4))
        owner_entry = ctk.CTkEntry(
            inner,
            placeholder_text="e.g., name@example.com",
            height=38,
            corner_radius=8,
            border_color=COLORS["card_border"],
            fg_color=COLORS["field_bg"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=13),
        )
        owner_entry.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(
            inner,
            text=f"{tr('master_pw_label')} (min {MIN_MASTER_PASSWORD_LENGTH} characters)",
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x", pady=(0, 4))
        pw_row, pw_entry = make_password_entry_row(inner, tr("master_pw_placeholder"))
        pw_row.pack(fill="x", pady=(0, 8))

        meter = StrengthMeterWidget(inner, show_feedback=True)
        meter.pack(fill="x", pady=(0, 10))
        pw_entry.bind("<KeyRelease>", lambda _e: meter.update_password(pw_entry.get()))

        ctk.CTkLabel(
            inner,
            text=tr("confirm_master_label"),
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x", pady=(0, 4))
        confirm_row, confirm_entry = make_password_entry_row(inner, "Re-enter master password")
        confirm_row.pack(fill="x", pady=(0, 10))

        err_label = ctk.CTkLabel(
            inner,
            text="",
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["weak"],
            wraplength=380,
        )
        err_label.pack(pady=(0, 10))

        def proceed() -> None:
            pw = pw_entry.get()
            confirm = confirm_entry.get()
            if len(pw) < MIN_MASTER_PASSWORD_LENGTH:
                err_label.configure(
                    text=f"Master password must be at least {MIN_MASTER_PASSWORD_LENGTH} characters."
                )
                return
            report = meter.update_password(pw)
            if report.score < 45:
                err_label.configure(
                    text="Master password is too weak. Add uppercase, numbers, or symbols."
                )
                return
            if pw != confirm:
                err_label.configure(text="Passwords do not match.")
                return

            self._pending_master_password = pw
            self._pending_owner_label = owner_entry.get().strip() or "Vault Owner"
            self._pending_totp_secret = TOTPManager.generate_secret()
            self._pending_recovery_codes = TOTPManager.generate_recovery_codes(RECOVERY_CODE_COUNT)
            self._show_setup_step2()

        confirm_entry.bind("<Return>", lambda _e: proceed())
        ctk.CTkButton(
            inner,
            text=tr("continue_2fa"),
            height=42,
            corner_radius=9,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=14, weight="bold"),
            command=proceed,
        ).pack(fill="x")
        pw_entry.focus()

    def _show_setup_step2(self) -> None:
        self._clear_card()
        inner = ctk.CTkFrame(self.card, fg_color="transparent", width=400)
        inner.pack(padx=32, pady=24, fill="both")

        self._render_step_pills(
            inner,
            [
                (tr("step_master"), "done"),
                (tr("step_setup_2fa"), "active"),
                (tr("step_recovery"), "todo"),
            ],
        )

        ctk.CTkLabel(
            inner,
            text="Link Authenticator App",
            font=ctk.CTkFont(family=self.ui_font, size=20, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack()
        ctk.CTkLabel(
            inner,
            text="Scan this QR code with Google Authenticator (or Authy), then enter the 6-digit code.",
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["text_secondary"],
            wraplength=380,
            justify="center",
        ).pack(pady=(4, 12))

        assert self._pending_totp_secret is not None
        uri = TOTPManager.get_provisioning_uri(
            self._pending_totp_secret, account_name=self._pending_owner_label
        )
        qr_pil = TOTPManager.generate_qr_image(uri, size=170)
        self._qr_ctk_image = ctk.CTkImage(light_image=qr_pil, dark_image=qr_pil, size=(170, 170))

        qr_box = ctk.CTkFrame(
            inner,
            fg_color="#FFFFFF",
            border_width=1,
            border_color=COLORS["card_border"],
            corner_radius=10,
        )
        qr_box.pack(pady=(0, 8))
        ctk.CTkLabel(qr_box, image=self._qr_ctk_image, text="").pack(padx=10, pady=10)

        key_row = ctk.CTkFrame(inner, fg_color=COLORS["field_bg"], corner_radius=8)
        key_row.pack(fill="x", pady=(0, 12))
        ctk.CTkLabel(
            key_row,
            text=f"Setup key:  {self._pending_totp_secret}",
            font=ctk.CTkFont(family=self.mono_font, size=11),
            text_color=COLORS["text_primary"],
        ).pack(side="left", padx=10, pady=6)

        def copy_secret() -> None:
            self.winfo_toplevel().clipboard_clear()
            self.winfo_toplevel().clipboard_append(self._pending_totp_secret or "")
            copy_btn.configure(text="Copied!")
            self.after(2000, lambda: copy_btn.configure(text=tr("copy")) if copy_btn.winfo_exists() else None)

        copy_btn = ctk.CTkButton(
            key_row,
            text=tr("copy"),
            width=56,
            height=26,
            corner_radius=6,
            fg_color=COLORS["card_bg"],
            hover_color=COLORS["accent_soft"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=11),
            command=copy_secret,
        )
        copy_btn.pack(side="right", padx=6, pady=4)

        code_entry = ctk.CTkEntry(
            inner,
            placeholder_text="000000",
            height=42,
            width=200,
            justify="center",
            corner_radius=8,
            border_color=COLORS["accent"],
            border_width=2,
            fg_color=COLORS["field_bg"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.mono_font, size=20, weight="bold"),
        )
        code_entry.pack(pady=(0, 8))

        err_label = ctk.CTkLabel(
            inner,
            text="",
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["weak"],
        )
        err_label.pack(pady=(0, 8))

        def verify_and_create() -> None:
            code = code_entry.get().strip()
            if not TOTPManager.verify_code(self._pending_totp_secret or "", code):
                err_label.configure(text="Invalid 6-digit code. Check your phone clock and try again.")
                return

            try:
                vault_key = self.db.initialize_vault(
                    master_password=self._pending_master_password or "",
                    totp_secret=self._pending_totp_secret or "",
                    recovery_codes=self._pending_recovery_codes,
                    owner_label=self._pending_owner_label,
                )
            except Exception as exc:
                err_label.configure(text=f"Vault setup failed: {exc}")
                return

            self._pending_master_password = None
            self._pending_vault_key = vault_key
            self._show_setup_step3()

        code_entry.bind("<Return>", lambda _e: verify_and_create())

        btn_row = ctk.CTkFrame(inner, fg_color="transparent")
        btn_row.pack(fill="x")
        ctk.CTkButton(
            btn_row,
            text=tr("back"),
            width=90,
            height=40,
            corner_radius=8,
            fg_color=COLORS["subtle_btn_bg"],
            hover_color=COLORS["subtle_btn_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=13),
            command=self._show_setup_step1,
        ).pack(side="left")

        ctk.CTkButton(
            btn_row,
            text="Verify & Create Vault",
            height=40,
            corner_radius=8,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=13, weight="bold"),
            command=verify_and_create,
        ).pack(side="right", fill="x", expand=True, padx=(10, 0))
        code_entry.focus()

    def _show_setup_step3(self) -> None:
        self._clear_card()
        inner = ctk.CTkFrame(self.card, fg_color="transparent", width=400)
        inner.pack(padx=32, pady=24, fill="both")

        self._render_step_pills(
            inner,
            [
                (tr("step_master"), "done"),
                (tr("step_setup_2fa"), "done"),
                (tr("step_recovery"), "active"),
            ],
        )

        ctk.CTkLabel(
            inner,
            text="Save Your 5 Recovery Codes",
            font=ctk.CTkFont(family=self.ui_font, size=20, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack()
        ctk.CTkLabel(
            inner,
            text="Keep these numbered codes safely offline. They unlock your vault if you lose your phone or forget your master password, and can also protect backups.",
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["text_secondary"],
            wraplength=390,
            justify="center",
        ).pack(pady=(6, 12))

        code_box = ctk.CTkFrame(
            inner,
            fg_color=COLORS["field_bg"],
            border_width=1,
            border_color=COLORS["card_border"],
            corner_radius=10,
        )
        code_box.pack(fill="x", pady=(0, 12))

        for idx, code in enumerate(self._pending_recovery_codes, start=1):
            ctk.CTkLabel(
                code_box,
                text=f"Code #{idx}:   {code}",
                font=ctk.CTkFont(family=self.mono_font, size=14, weight="bold"),
                text_color=COLORS["text_primary"],
            ).pack(pady=4)

        action_row = ctk.CTkFrame(inner, fg_color="transparent")
        action_row.pack(fill="x", pady=(0, 12))

        def copy_all() -> None:
            text = "\n".join(f"Code #{i}: {c}" for i, c in enumerate(self._pending_recovery_codes, 1))
            self.winfo_toplevel().clipboard_clear()
            self.winfo_toplevel().clipboard_append(text)
            copy_btn.configure(text="Copied!")

        def save_txt() -> None:
            path = filedialog.asksaveasfilename(
                title="Save HisnVault Recovery Codes",
                defaultextension=".txt",
                initialfile="HisnVault-Recovery-Codes.txt",
                filetypes=[("Text Files", "*.txt")],
            )
            if path:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("HisnVault Recovery Codes\n")
                    fh.write("Keep this file offline in a safe place.\n\n")
                    for idx, c in enumerate(self._pending_recovery_codes, start=1):
                        fh.write(f"Recovery Code #{idx}: {c}\n")
                messagebox.showinfo("Saved", "Recovery codes saved. Store them safely offline.")

        copy_btn = ctk.CTkButton(
            action_row,
            text="Copy All",
            height=34,
            corner_radius=8,
            fg_color=COLORS["subtle_btn_bg"],
            hover_color=COLORS["subtle_btn_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
            command=copy_all,
        )
        copy_btn.pack(side="left", expand=True, fill="x", padx=(0, 6))

        ctk.CTkButton(
            action_row,
            text="Save as .txt",
            height=34,
            corner_radius=8,
            fg_color=COLORS["subtle_btn_bg"],
            hover_color=COLORS["subtle_btn_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
            command=save_txt,
        ).pack(side="right", expand=True, fill="x", padx=(6, 0))

        ack_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            inner,
            text="I have saved my recovery codes in a safe place.",
            variable=ack_var,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
        ).pack(anchor="w", pady=(0, 14))

        def finish_setup() -> None:
            if not ack_var.get():
                messagebox.showwarning(
                    "Confirm Backup",
                    "Please check the box confirming you have saved your recovery codes.",
                )
                return
            key = self._pending_vault_key
            self._pending_vault_key = None
            self._pending_totp_secret = None
            self._pending_recovery_codes = []
            if key is not None:
                self.on_authenticated(key, "Vault created! Your digital fortress is ready.")

        ctk.CTkButton(
            inner,
            text="Open My Vault",
            height=42,
            corner_radius=9,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=14, weight="bold"),
            command=finish_setup,
        ).pack(fill="x")

    # ── Returning Login Flow (Rate-Limited + Post-Lockout Recovery) ────────

    def _show_login_step1(self) -> None:
        self._clear_card()
        self._pending_vault_key = None
        inner = ctk.CTkFrame(self.card, fg_color="transparent", width=400)
        inner.pack(padx=34, pady=30, fill="both")

        self._render_step_pills(
            inner,
            [
                (tr("step_master"), "active"),
                (tr("step_2fa"), "todo"),
            ],
        )

        meta = self.db.get_meta() or {}
        owner = meta.get("owner_label", "Vault Owner")

        ctk.CTkLabel(
            inner,
            text=tr("unlock_title"),
            font=ctk.CTkFont(family=self.ui_font, size=22, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack()
        ctk.CTkLabel(
            inner,
            text=tr("welcome_back", owner=owner),
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["text_secondary"],
            wraplength=360,
            justify="center",
        ).pack(pady=(6, 18))

        ctk.CTkLabel(
            inner,
            text=f"{tr('master_pw_label')}:",
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x", pady=(0, 6))
        pw_row, pw_entry = make_password_entry_row(inner, tr("master_pw_placeholder"))
        pw_row.pack(fill="x", pady=(0, 10))

        err_label = ctk.CTkLabel(
            inner,
            text="",
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["weak"],
            wraplength=370,
            justify="center",
        )
        err_label.pack(pady=(0, 10))

        continue_btn = ctk.CTkButton(
            inner,
            text=tr("continue_2fa"),
            height=42,
            corner_radius=9,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=14, weight="bold"),
        )
        continue_btn.pack(fill="x")

        recovery_btn = ctk.CTkButton(
            inner,
            text=tr("forgot_master_btn"),
            height=34,
            corner_radius=8,
            fg_color=COLORS["accent_soft"],
            hover_color=COLORS["subtle_btn_hover"],
            text_color=COLORS["accent"],
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            command=self._show_recovery_reset_view,
        )

        def refresh_lockout_ui() -> None:
            status = self.db.get_lockout_status()
            if status["locked"]:
                mins, secs = divmod(status["remaining_seconds"], 60)
                err_label.configure(
                    text=tr("account_locked", mm=f"{mins:02d}", ss=f"{secs:02d}"),
                    text_color=COLORS["weak"],
                )
                pw_entry.configure(state="disabled")
                continue_btn.configure(state="disabled")
                recovery_btn.pack_forget()
                self._lockout_job = self.after(1000, refresh_lockout_ui)
            else:
                self._cancel_lockout_timer()
                pw_entry.configure(state="normal")
                continue_btn.configure(state="normal")
                if status["suggest_recovery"]:
                    err_label.configure(
                        text=tr("wrong_master_post_lockout"),
                        text_color=COLORS["fair"],
                    )
                    if not recovery_btn.winfo_ismapped():
                        recovery_btn.pack(fill="x", pady=(12, 0))
                elif status["failed_attempts"] > 0:
                    err_label.configure(
                        text=tr("wrong_master_remaining", left=status["attempts_left"]),
                        text_color=COLORS["weak"],
                    )
                else:
                    err_label.configure(text="")

        def check_master() -> None:
            status = self.db.get_lockout_status()
            if status["locked"]:
                refresh_lockout_ui()
                return

            pw = pw_entry.get()
            if not pw:
                err_label.configure(text="Please enter your master password.")
                return

            vault_key = self.db.verify_master_password_and_derive_key(pw)
            if vault_key is None:
                pw_entry.delete(0, "end")
                self.db.record_failed_login()
                refresh_lockout_ui()
                return

            self.db.clear_failed_logins()
            self._pending_vault_key = vault_key
            self._show_login_step2()

        continue_btn.configure(command=check_master)
        pw_entry.bind("<Return>", lambda _e: check_master())
        refresh_lockout_ui()
        if not self.db.get_lockout_status()["locked"]:
            pw_entry.focus()

    def _show_recovery_reset_view(self) -> None:
        """Allow recovery after lockout/failed tries using one unused Recovery Code."""
        self._clear_card()
        inner = ctk.CTkFrame(self.card, fg_color="transparent", width=400)
        inner.pack(padx=32, pady=24, fill="both")

        ctk.CTkLabel(
            inner,
            text=tr("reset_master_title"),
            font=ctk.CTkFont(family=self.ui_font, size=19, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack()
        ctk.CTkLabel(
            inner,
            text=tr("reset_master_subtitle"),
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["text_secondary"],
            wraplength=380,
            justify="center",
        ).pack(pady=(6, 14))

        ctk.CTkLabel(
            inner,
            text=f"{tr('recovery_code_label')} ({self.db.remaining_recovery_codes()} left):",
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x", pady=(0, 4))
        code_entry = ctk.CTkEntry(
            inner,
            placeholder_text="XXXX-XXXX-XXXX",
            height=40,
            corner_radius=8,
            border_color=COLORS["accent"],
            fg_color=COLORS["field_bg"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.mono_font, size=14, weight="bold"),
        )
        code_entry.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(
            inner,
            text=tr("new_master_label"),
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x", pady=(0, 4))
        new_row, new_entry = make_password_entry_row(inner, "Enter new strong master password")
        new_row.pack(fill="x", pady=(0, 6))

        meter = StrengthMeterWidget(inner, show_feedback=False)
        meter.pack(fill="x", pady=(0, 10))
        new_entry.bind("<KeyRelease>", lambda _e: meter.update_password(new_entry.get()))

        ctk.CTkLabel(
            inner,
            text=tr("confirm_master_label"),
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x", pady=(0, 4))
        conf_row, conf_entry = make_password_entry_row(inner, "Confirm new master password")
        conf_row.pack(fill="x", pady=(0, 8))

        err_label = ctk.CTkLabel(
            inner,
            text="",
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["weak"],
            wraplength=380,
        )
        err_label.pack(pady=(0, 10))

        def do_reset() -> None:
            code = code_entry.get().strip()
            new_pw = new_entry.get()
            conf_pw = conf_entry.get()
            if not code:
                err_label.configure(text="Enter one of your unused recovery codes.")
                return
            if len(new_pw) < MIN_MASTER_PASSWORD_LENGTH:
                err_label.configure(
                    text=f"New master password must be at least {MIN_MASTER_PASSWORD_LENGTH} characters."
                )
                return
            if new_pw != conf_pw:
                err_label.configure(text="New passwords do not match.")
                return
            try:
                vault_key = self.db.reset_master_password_with_recovery_code(code, new_pw)
            except Exception as exc:
                err_label.configure(text=str(exc))
                return

            self.on_authenticated(
                vault_key,
                f"Master password reset! ({self.db.remaining_recovery_codes()} recovery codes remaining)",
            )

        btn_row = ctk.CTkFrame(inner, fg_color="transparent")
        btn_row.pack(fill="x")
        ctk.CTkButton(
            btn_row,
            text=tr("back"),
            width=86,
            height=40,
            corner_radius=8,
            fg_color=COLORS["subtle_btn_bg"],
            hover_color=COLORS["subtle_btn_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
            command=self._show_login_step1,
        ).pack(side="left")

        ctk.CTkButton(
            btn_row,
            text=tr("reset_and_unlock"),
            height=40,
            corner_radius=8,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            command=do_reset,
        ).pack(side="right", fill="x", expand=True, padx=(10, 0))
        code_entry.focus()

    def _show_login_step2(self, recovery_mode: bool = False) -> None:
        self._clear_card()
        inner = ctk.CTkFrame(self.card, fg_color="transparent", width=400)
        inner.pack(padx=34, pady=30, fill="both")

        self._render_step_pills(
            inner,
            [
                (tr("step_master"), "done"),
                (tr("step_2fa"), "active"),
            ],
        )

        if not recovery_mode:
            ctk.CTkLabel(
                inner,
                text=tr("twofa_title"),
                font=ctk.CTkFont(family=self.ui_font, size=21, weight="bold"),
                text_color=COLORS["text_primary"],
            ).pack()
            ctk.CTkLabel(
                inner,
                text=tr("twofa_subtitle"),
                font=ctk.CTkFont(family=self.ui_font, size=12),
                text_color=COLORS["text_secondary"],
            ).pack(pady=(6, 18))

            code_entry = ctk.CTkEntry(
                inner,
                placeholder_text="000 000",
                height=48,
                width=220,
                justify="center",
                corner_radius=10,
                border_color=COLORS["accent"],
                border_width=2,
                fg_color=COLORS["field_bg"],
                text_color=COLORS["text_primary"],
                font=ctk.CTkFont(family=self.mono_font, size=22, weight="bold"),
            )
            code_entry.pack(pady=(0, 10))
        else:
            remaining = self.db.remaining_recovery_codes()
            ctk.CTkLabel(
                inner,
                text="Recovery Code Unlock",
                font=ctk.CTkFont(family=self.ui_font, size=21, weight="bold"),
                text_color=COLORS["text_primary"],
            ).pack()
            ctk.CTkLabel(
                inner,
                text=f"Enter one of your unused backup codes ({remaining} remaining).",
                font=ctk.CTkFont(family=self.ui_font, size=12),
                text_color=COLORS["text_secondary"],
            ).pack(pady=(6, 18))

            code_entry = ctk.CTkEntry(
                inner,
                placeholder_text="XXXX-XXXX-XXXX",
                height=44,
                width=260,
                justify="center",
                corner_radius=10,
                border_color=COLORS["accent"],
                border_width=2,
                fg_color=COLORS["field_bg"],
                text_color=COLORS["text_primary"],
                font=ctk.CTkFont(family=self.mono_font, size=16, weight="bold"),
            )
            code_entry.pack(pady=(0, 10))

        err_label = ctk.CTkLabel(
            inner,
            text="",
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["weak"],
            wraplength=360,
        )
        err_label.pack(pady=(0, 12))

        def verify_second_factor() -> None:
            if self._pending_vault_key is None:
                self._show_login_step1()
                return

            entered = code_entry.get().strip()
            if not recovery_mode:
                try:
                    secret = self.db.get_decrypted_totp_secret(self._pending_vault_key)
                except Exception:
                    err_label.configure(text="Could not verify authenticator code.")
                    return
                if not TOTPManager.verify_code(secret, entered):
                    err_label.configure(text="Invalid 6-digit code. Please try again.")
                    code_entry.delete(0, "end")
                    return
                key = self._pending_vault_key
                self._pending_vault_key = None
                self.on_authenticated(key, None)
            else:
                if not self.db.consume_recovery_code(entered):
                    err_label.configure(text="Invalid or already-used recovery code.")
                    return
                left_cnt = self.db.remaining_recovery_codes()
                key = self._pending_vault_key
                self._pending_vault_key = None
                self.on_authenticated(
                    key,
                    f"Unlocked via recovery code ({left_cnt} left). Re-configure 2FA in Settings if needed.",
                )

        code_entry.bind("<Return>", lambda _e: verify_second_factor())

        ctk.CTkButton(
            inner,
            text=tr("unlock_btn"),
            height=42,
            corner_radius=9,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=14, weight="bold"),
            command=verify_second_factor,
        ).pack(fill="x", pady=(0, 14))

        links = ctk.CTkFrame(inner, fg_color="transparent")
        links.pack(fill="x")

        ctk.CTkButton(
            links,
            text=tr("back"),
            width=75,
            height=28,
            fg_color="transparent",
            hover_color=COLORS["subtle_btn_bg"],
            text_color=COLORS["text_secondary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
            command=self._show_login_step1,
        ).pack(side="left")

        alt_text = tr("use_auth_code") if recovery_mode else tr("use_recovery_code")
        ctk.CTkButton(
            links,
            text=alt_text,
            height=28,
            fg_color="transparent",
            hover_color=COLORS["accent_soft"],
            text_color=COLORS["accent"],
            font=ctk.CTkFont(family=self.ui_font, size=12, underline=True),
            command=lambda: self._show_login_step2(recovery_mode=not recovery_mode),
        ).pack(side="right")

        code_entry.focus()
