"""Main HisnVault desktop application with auto-lock dialog cleanup, Light/Night mode, and AR/EN support."""

from __future__ import annotations

from pathlib import Path
import tkinter as tk
from typing import Any, Optional

import customtkinter as ctk

from ..config import (
    APP_NAME,
    CATEGORIES,
    CLIPBOARD_CLEAR_MS,
    COLORS,
    DEFAULT_DB_PATH,
    DEFAULT_SESSION_TIMEOUT_SECONDS,
    apply_theme_palette,
    get_mono_font_family,
    get_ui_font_family,
)
from ..crypto.password_tools import PasswordTools
from ..i18n import set_language, tr
from ..storage.database import VaultDatabase
from .auth_view import AuthView
from .dialogs import CredentialDetailDialog, CredentialDialog, SettingsDialog
from .theme import (
    StrengthMeterWidget,
    apply_window_icon,
    create_avatar_widget,
    load_logo_image,
)


class HisnVaultApp:
    """Main desktop controller for HisnVault Password Storage System."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db = VaultDatabase(db_path=db_path)

        # Load persisted theme & language before creating widgets
        meta = self.db.get_meta() or {}
        theme_mode = apply_theme_palette(meta.get("theme", "light"))
        set_language(meta.get("language", "en"))
        ctk.set_appearance_mode(theme_mode)

        self.root = ctk.CTk()
        self.root.title(f"{APP_NAME} — Password Storage System")
        self.root.geometry("1180x740")
        self.root.minsize(920, 600)
        self.root.configure(fg_color=COLORS["canvas_bg"])
        apply_window_icon(self.root)

        self.ui_font = get_ui_font_family()
        self.mono_font = get_mono_font_family()

        # Session state
        self._vault_key: Optional[bytes] = None
        self._credentials: list[dict[str, Any]] = []
        self._session_timeout: int = DEFAULT_SESSION_TIMEOUT_SECONDS
        self._remaining_seconds: int = DEFAULT_SESSION_TIMEOUT_SECONDS
        self._timer_job: Optional[str] = None
        self._clipboard_job: Optional[str] = None
        self._toast_job: Optional[str] = None
        self._open_dialogs: list[ctk.CTkToplevel] = []

        # Dashboard view state
        self._active_nav: str = "All Items"
        self._view_mode: str = "grid"
        self._sort_key: str = "name"  # "name" | "recent" | "weak"
        self._search_query: str = ""
        self._logo_small: Optional[ctk.CTkImage] = load_logo_image(34)

        # Container refs
        self._container: Optional[ctk.CTkFrame] = None
        self._nav_buttons: dict[str, tuple[ctk.CTkFrame, ctk.CTkFrame, ctk.CTkButton]] = {}
        self._health_badge: Optional[ctk.CTkLabel] = None
        self._lock_pill_btn: Optional[ctk.CTkButton] = None
        self._search_entry: Optional[ctk.CTkEntry] = None
        self._workspace: Optional[ctk.CTkFrame] = None
        self._fab_btn: Optional[ctk.CTkButton] = None
        self._toast_label: Optional[ctk.CTkLabel] = None

        self.root.bind_all("<Key>", self._reset_idle_timer, add="+")
        self.root.bind_all("<Button-1>", self._reset_idle_timer, add="+")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._show_auth_screen()

    def _apply_saved_preferences(self) -> None:
        """Apply persisted theme and language from SQLite."""
        meta = self.db.get_meta() or {}
        mode = apply_theme_palette(meta.get("theme", "light"))
        set_language(meta.get("language", "en"))
        ctk.set_appearance_mode(mode)
        self.root.configure(fg_color=COLORS["canvas_bg"])

    def _close_all_dialogs(self) -> None:
        """Security critical: immediately close all open modal/child windows on vault lock."""
        for dlg in list(self._open_dialogs):
            try:
                if dlg.winfo_exists():
                    dlg.grab_release()
                    dlg.destroy()
            except Exception:
                pass
        self._open_dialogs.clear()

        # Belt-and-suspenders: destroy any stray tk.Toplevel children (e.g. nested 2FA modal)
        for child in list(self.root.winfo_children()):
            if isinstance(child, tk.Toplevel):
                try:
                    child.grab_release()
                    child.destroy()
                except Exception:
                    pass

    def _register_dialog(self, dlg: ctk.CTkToplevel) -> None:
        self._open_dialogs.append(dlg)

    # ── Authentication Lifecycle ───────────────────────────────────────────

    def _clear_root(self) -> None:
        if self._container is not None:
            self._container.destroy()
            self._container = None
        self._nav_buttons.clear()
        self._fab_btn = None
        self._toast_label = None
        self._search_entry = None

    def _show_auth_screen(self) -> None:
        self._stop_session_timer()
        self._close_all_dialogs()
        self._clear_root()
        self._container = AuthView(
            self.root,
            db=self.db,
            on_authenticated=self._on_authenticated,
        )
        self._container.pack(fill="both", expand=True)

    def _on_authenticated(self, vault_key: bytes, welcome_toast: Optional[str]) -> None:
        self._vault_key = vault_key
        self._apply_saved_preferences()
        meta = self.db.get_meta() or {}
        self._session_timeout = int(meta.get("session_timeout", DEFAULT_SESSION_TIMEOUT_SECONDS))
        self._remaining_seconds = self._session_timeout

        self._build_dashboard()
        self._reload_credentials()
        self._start_session_timer()
        if welcome_toast:
            self.show_toast(welcome_toast)

    def lock_vault(self) -> None:
        """Close ALL open dialogs, wipe clipboard & memory key, and return to login screen."""
        self._close_all_dialogs()
        try:
            self.root.clipboard_clear()
        except Exception:
            pass
        self._vault_key = None
        self._credentials = []
        self._search_query = ""
        self._show_auth_screen()

    def _start_session_timer(self) -> None:
        self._stop_session_timer()
        self._remaining_seconds = self._session_timeout
        self._tick_session_timer()

    def _stop_session_timer(self) -> None:
        if self._timer_job is not None:
            try:
                self.root.after_cancel(self._timer_job)
            except Exception:
                pass
            self._timer_job = None

    def _reset_idle_timer(self, _event=None) -> None:
        if self._vault_key is not None:
            self._remaining_seconds = self._session_timeout

    def _tick_session_timer(self) -> None:
        if self._vault_key is None:
            return
        if self._remaining_seconds <= 0:
            self.lock_vault()
            return
        mins, secs = divmod(self._remaining_seconds, 60)
        if self._lock_pill_btn and self._lock_pill_btn.winfo_exists():
            self._lock_pill_btn.configure(text=f"🔒  {tr('lock_vault')}  •  {mins:02d}:{secs:02d}")
        self._remaining_seconds -= 1
        self._timer_job = self.root.after(1000, self._tick_session_timer)

    # ── Dashboard Shell (Balanced Header + Sidebar + Workspace) ────────────

    def _build_dashboard(self) -> None:
        self._clear_root()
        shell = ctk.CTkFrame(self.root, fg_color=COLORS["canvas_bg"], corner_radius=0)
        shell.pack(fill="both", expand=True)
        self._container = shell

        # 1. Top Header Bar
        header = ctk.CTkFrame(shell, fg_color=COLORS["header_bg"], height=60, corner_radius=0)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)

        brand_left = ctk.CTkFrame(header, fg_color="transparent")
        brand_left.pack(side="left", padx=(18, 10))
        if self._logo_small:
            ctk.CTkLabel(brand_left, image=self._logo_small, text="").pack(side="left", padx=(0, 10))
        ctk.CTkLabel(
            brand_left,
            text=APP_NAME,
            font=ctk.CTkFont(family=self.ui_font, size=19, weight="bold"),
            text_color=COLORS["text_on_dark"],
        ).pack(side="left")

        # Centered search bar (no empty StringVar so placeholder renders crisply!)
        search_holder = ctk.CTkFrame(header, fg_color="transparent")
        search_holder.place(relx=0.5, rely=0.5, anchor="center")
        self._search_entry = ctk.CTkEntry(
            search_holder,
            placeholder_text=tr("search_placeholder"),
            width=380,
            height=36,
            corner_radius=18,
            fg_color=COLORS["header_input_bg"],
            border_color=COLORS["header_input_border"],
            border_width=1,
            text_color=COLORS["text_on_dark"],
            placeholder_text_color=COLORS["sidebar_muted"],
            font=ctk.CTkFont(family=self.ui_font, size=13),
        )
        if self._search_query:
            self._search_entry.insert(0, self._search_query)
        self._search_entry.pack()
        self._search_entry.bind("<KeyRelease>", self._on_search_key)

        # Single non-duplicated Lock Vault + countdown button in the top-right header
        self._lock_pill_btn = ctk.CTkButton(
            header,
            text=f"🔒  {tr('lock_vault')}",
            height=34,
            corner_radius=17,
            fg_color=COLORS["header_pill_bg"],
            hover_color=COLORS["sidebar_hover"],
            border_width=1,
            border_color=COLORS["header_input_border"],
            text_color=COLORS["accent_light"],
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            command=self.lock_vault,
        )
        self._lock_pill_btn.pack(side="right", padx=18)

        # 2. Body: Left Sidebar + Right Workspace
        body = ctk.CTkFrame(shell, fg_color=COLORS["canvas_bg"], corner_radius=0)
        body.pack(fill="both", expand=True)

        sidebar = ctk.CTkFrame(body, fg_color=COLORS["sidebar_bg"], width=228, corner_radius=0)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        self._build_sidebar(sidebar)

        self._workspace = ctk.CTkFrame(body, fg_color=COLORS["canvas_bg"], corner_radius=0)
        self._workspace.pack(side="right", fill="both", expand=True)

        # Floating '+' Action Button
        self._fab_btn = ctk.CTkButton(
            self._workspace,
            text="+",
            width=54,
            height=54,
            corner_radius=27,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=26, weight="bold"),
            command=self._open_add_dialog,
        )
        self._fab_btn.place(relx=0.965, rely=0.94, anchor="se")

        # Non-blocking Toast Banner
        self._toast_label = ctk.CTkLabel(
            self._workspace,
            text="",
            fg_color=COLORS["header_bg"],
            text_color=COLORS["accent_light"],
            corner_radius=18,
            padx=18,
            pady=8,
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
        )

    def _on_search_key(self, _event=None) -> None:
        if self._search_entry is not None:
            self._search_query = self._search_entry.get().strip()
        self._render_workspace()

    def _build_sidebar(self, sidebar: ctk.CTkFrame) -> None:
        nav_top = ctk.CTkFrame(sidebar, fg_color="transparent")
        nav_top.pack(fill="x", pady=(14, 0))

        def add_nav_item(key: str, icon: str, label: str, parent=nav_top, with_badge: bool = False) -> None:
            row = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=8)
            row.pack(fill="x", padx=10, pady=2)

            indicator = ctk.CTkFrame(row, width=4, height=34, fg_color="transparent", corner_radius=2)
            indicator.pack(side="left", padx=(0, 6))

            btn = ctk.CTkButton(
                row,
                text=f"  {icon}   {label}",
                anchor="w",
                height=38,
                corner_radius=8,
                fg_color="transparent",
                hover_color=COLORS["sidebar_hover"],
                text_color=COLORS["sidebar_text"],
                font=ctk.CTkFont(family=self.ui_font, size=13),
                command=lambda k=key: self._select_nav(k),
            )
            btn.pack(side="left", fill="x", expand=True)

            if with_badge:
                self._health_badge = ctk.CTkLabel(
                    row,
                    text="100%",
                    fg_color=COLORS["strong"],
                    text_color="#FFFFFF",
                    corner_radius=10,
                    padx=8,
                    pady=2,
                    font=ctk.CTkFont(family=self.ui_font, size=11, weight="bold"),
                )
                self._health_badge.pack(side="right", padx=(0, 6))

            self._nav_buttons[key] = (row, indicator, btn)

        add_nav_item("All Items", "⌂", tr("all_items"))
        add_nav_item("Favorites", "★", tr("favorites"))
        add_nav_item("Passwords", "🔒", tr("passwords"))
        add_nav_item("Secure Notes", "📄", tr("secure_notes"))
        add_nav_item("Wi-Fi & Apps", "📶", tr("wifi_apps"))

        ctk.CTkFrame(sidebar, height=1, fg_color=COLORS["sidebar_divider"]).pack(
            fill="x", padx=18, pady=14
        )

        nav_tools = ctk.CTkFrame(sidebar, fg_color="transparent")
        nav_tools.pack(fill="x")
        add_nav_item("Security Health", "🛡", tr("security_health"), parent=nav_tools, with_badge=True)
        add_nav_item("Password Generator", "⚡", tr("password_generator"), parent=nav_tools)

        # Bottom pinned Settings only (Lock Vault stays uniquely in top-right header!)
        bottom = ctk.CTkFrame(sidebar, fg_color="transparent")
        bottom.pack(side="bottom", fill="x", pady=16)

        ctk.CTkFrame(bottom, height=1, fg_color=COLORS["sidebar_divider"]).pack(
            fill="x", padx=18, pady=(0, 10)
        )

        ctk.CTkButton(
            bottom,
            text=f"  ⚙   {tr('settings')}",
            anchor="w",
            height=38,
            corner_radius=8,
            fg_color="transparent",
            hover_color=COLORS["sidebar_hover"],
            text_color=COLORS["sidebar_text"],
            font=ctk.CTkFont(family=self.ui_font, size=13),
            command=self._open_settings_dialog,
        ).pack(fill="x", padx=14, pady=2)

        self._highlight_active_nav()

    def _highlight_active_nav(self) -> None:
        for key, (row, indicator, btn) in self._nav_buttons.items():
            active = key == self._active_nav
            row.configure(fg_color=COLORS["sidebar_active"] if active else "transparent")
            indicator.configure(fg_color=COLORS["accent_light"] if active else "transparent")
            btn.configure(
                text_color=COLORS["accent_light"] if active else COLORS["sidebar_text"],
                font=ctk.CTkFont(
                    family=self.ui_font, size=13, weight="bold" if active else "normal"
                ),
            )

    def _select_nav(self, key: str) -> None:
        self._active_nav = key
        self._highlight_active_nav()
        self._render_workspace()

    def _nav_display_title(self, key: str) -> str:
        mapping = {
            "All Items": tr("all_items"),
            "Favorites": tr("favorites"),
            "Passwords": tr("passwords"),
            "Secure Notes": tr("secure_notes"),
            "Wi-Fi & Apps": tr("wifi_apps"),
        }
        return mapping.get(key, key)

    # ── Data Reload & Audit ────────────────────────────────────────────────

    def _reload_credentials(self) -> None:
        if self._vault_key is None:
            return
        self._credentials = self.db.get_all_credentials(self._vault_key)
        self._update_health_badge()
        self._render_workspace()

    def _update_health_badge(self) -> None:
        audit = PasswordTools.audit_vault(self._credentials)
        score = audit["health_score"]
        if self._health_badge and self._health_badge.winfo_exists():
            color = (
                COLORS["strong"]
                if score >= 80
                else (COLORS["fair"] if score >= 55 else COLORS["weak"])
            )
            self._health_badge.configure(text=f"{score}%", fg_color=color)

    # ── Workspace Renderer ─────────────────────────────────────────────────

    def _render_workspace(self) -> None:
        if self._workspace is None:
            return
        for child in self._workspace.winfo_children():
            if child in (self._fab_btn, self._toast_label):
                continue
            child.destroy()

        if self._active_nav == "Security Health":
            self._set_fab_visible(False)
            self._render_security_health_view()
        elif self._active_nav == "Password Generator":
            self._set_fab_visible(False)
            self._render_generator_view()
        else:
            self._set_fab_visible(True)
            self._render_vault_items_view()

        if self._fab_btn:
            self._fab_btn.lift()
        if self._toast_label:
            self._toast_label.lift()

    def _set_fab_visible(self, visible: bool) -> None:
        if not self._fab_btn:
            return
        if visible:
            self._fab_btn.place(relx=0.965, rely=0.94, anchor="se")
        else:
            self._fab_btn.place_forget()

    def _filtered_credentials(self) -> list[dict[str, Any]]:
        query = self._search_query.lower()
        items = list(self._credentials)

        if self._active_nav == "Favorites":
            items = [e for e in items if e.get("is_favorite")]
        elif self._active_nav in CATEGORIES:
            items = [e for e in items if e.get("category") == self._active_nav]

        if query:
            items = [
                e
                for e in items
                if query in e.get("title", "").lower()
                or query in e.get("username", "").lower()
                or query in e.get("url", "").lower()
                or query in e.get("category", "").lower()
            ]

        if self._sort_key == "name":
            items.sort(key=lambda e: e.get("title", "").lower())
        elif self._sort_key == "recent":
            items.sort(key=lambda e: str(e.get("updated_at", "")), reverse=True)
        elif self._sort_key == "weak":
            items.sort(key=lambda e: PasswordTools.check_strength(e.get("password", "")).score)

        return items

    def _render_vault_items_view(self) -> None:
        assert self._workspace is not None
        items = self._filtered_credentials()

        top = ctk.CTkFrame(self._workspace, fg_color="transparent")
        top.pack(fill="x", padx=26, pady=(20, 10))

        ctk.CTkLabel(
            top,
            text=f"{self._nav_display_title(self._active_nav)} ({len(items)})",
            font=ctk.CTkFont(family=self.ui_font, size=21, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(side="left")

        controls = ctk.CTkFrame(top, fg_color="transparent")
        controls.pack(side="right")

        toggle_frame = ctk.CTkFrame(
            controls,
            fg_color=COLORS["card_bg"],
            border_width=1,
            border_color=COLORS["card_border"],
            corner_radius=8,
        )
        toggle_frame.pack(side="left", padx=(0, 10))

        ctk.CTkButton(
            toggle_frame,
            text=f"⊞ {tr('grid')}",
            width=68,
            height=32,
            corner_radius=6,
            fg_color=COLORS["accent"] if self._view_mode == "grid" else "transparent",
            hover_color=COLORS["accent_hover"] if self._view_mode == "grid" else COLORS["subtle_btn_bg"],
            text_color=COLORS["text_on_accent"] if self._view_mode == "grid" else COLORS["text_secondary"],
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            command=lambda: self._set_view_mode("grid"),
        ).pack(side="left", padx=2, pady=2)

        ctk.CTkButton(
            toggle_frame,
            text=f"☰ {tr('list')}",
            width=68,
            height=32,
            corner_radius=6,
            fg_color=COLORS["accent"] if self._view_mode == "list" else "transparent",
            hover_color=COLORS["accent_hover"] if self._view_mode == "list" else COLORS["subtle_btn_bg"],
            text_color=COLORS["text_on_accent"] if self._view_mode == "list" else COLORS["text_secondary"],
            font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
            command=lambda: self._set_view_mode("list"),
        ).pack(side="left", padx=2, pady=2)

        sort_labels = {
            "name": tr("sort_name"),
            "recent": tr("sort_recent"),
            "weak": tr("sort_weak"),
        }
        reverse_sort = {v: k for k, v in sort_labels.items()}
        sort_var = ctk.StringVar(value=sort_labels[self._sort_key])

        def on_sort(choice: str) -> None:
            self._sort_key = reverse_sort.get(choice, "name")
            self._render_workspace()

        ctk.CTkOptionMenu(
            controls,
            values=list(sort_labels.values()),
            variable=sort_var,
            height=36,
            width=160,
            corner_radius=8,
            fg_color=COLORS["card_bg"],
            button_color=COLORS["subtle_btn_bg"],
            button_hover_color=COLORS["accent_soft"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=12),
            command=on_sort,
        ).pack(side="left")

        scroll = ctk.CTkScrollableFrame(self._workspace, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 12))

        if not items:
            self._render_empty_state(scroll)
            return

        if self._active_nav == "All Items" and not self._search_query:
            favs = [e for e in items if e.get("is_favorite")]
            others = [e for e in items if not e.get("is_favorite")]
            if favs:
                self._render_section_label(scroll, f"{tr('favorites')} ({len(favs)})")
                self._render_collection(scroll, favs)
            if others:
                self._render_section_label(scroll, f"{tr('other_items')} ({len(others)})")
                self._render_collection(scroll, others)
        else:
            self._render_collection(scroll, items)

    def _set_view_mode(self, mode: str) -> None:
        self._view_mode = mode
        self._render_workspace()

    def _render_section_label(self, parent, text: str) -> None:
        ctk.CTkLabel(
            parent,
            text=text,
            font=ctk.CTkFont(family=self.ui_font, size=13, weight="bold"),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", padx=6, pady=(10, 6))

    def _render_collection(self, parent, items: list[dict[str, Any]]) -> None:
        if self._view_mode == "list":
            for entry in items:
                self._create_list_row(parent, entry)
            return

        grid = ctk.CTkFrame(parent, fg_color="transparent")
        grid.pack(fill="x", pady=(0, 10))
        for col in range(3):
            grid.grid_columnconfigure(col, weight=1, uniform="cards")

        for idx, entry in enumerate(items):
            r, c = divmod(idx, 3)
            card = self._create_grid_card(grid, entry)
            card.grid(row=r, column=c, sticky="nsew", padx=7, pady=7)

    def _create_grid_card(self, parent, entry: dict[str, Any]) -> ctk.CTkFrame:
        card = ctk.CTkFrame(
            parent,
            fg_color=COLORS["card_bg"],
            border_width=1,
            border_color=COLORS["card_border"],
            corner_radius=12,
        )

        top = ctk.CTkFrame(card, fg_color="transparent")
        top.pack(fill="x", padx=14, pady=(14, 10))

        avatar = create_avatar_widget(
            top,
            entry["title"],
            entry.get("url", ""),
            custom_icon=entry.get("custom_icon"),
            size=42,
        )
        avatar.pack(side="left")

        text_col = ctk.CTkFrame(top, fg_color="transparent")
        text_col.pack(side="left", padx=(10, 4), fill="x", expand=True)

        title_text = entry["title"]
        if len(title_text) > 18:
            title_text = title_text[:17] + "…"
        ctk.CTkLabel(
            text_col,
            text=title_text,
            font=ctk.CTkFont(family=self.ui_font, size=14, weight="bold"),
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x")

        user_text = entry.get("username") or entry.get("category", "")
        if len(user_text) > 22:
            user_text = user_text[:21] + "…"
        ctk.CTkLabel(
            text_col,
            text=user_text,
            font=ctk.CTkFont(family=self.ui_font, size=11),
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x")

        # High-visibility favorite star button
        is_fav = bool(entry.get("is_favorite"))
        ctk.CTkButton(
            top,
            text="★" if is_fav else "☆",
            width=30,
            height=30,
            corner_radius=8,
            fg_color=COLORS["accent_soft"] if is_fav else "transparent",
            hover_color=COLORS["subtle_btn_bg"],
            text_color=COLORS["star_active"] if is_fav else COLORS["star_inactive"],
            font=ctk.CTkFont(size=18, weight="bold"),
            command=lambda e=entry: self._toggle_fav(e),
        ).pack(side="right", anchor="n")

        bottom = ctk.CTkFrame(card, fg_color="transparent")
        bottom.pack(fill="x", padx=14, pady=(0, 12))

        report = PasswordTools.check_strength(entry.get("password", ""))
        ctk.CTkLabel(
            bottom,
            text=f"● {report.label}",
            font=ctk.CTkFont(family=self.ui_font, size=11, weight="bold"),
            text_color=report.color,
        ).pack(side="left")

        ctk.CTkButton(
            bottom,
            text=tr("view"),
            width=58,
            height=28,
            corner_radius=7,
            fg_color=COLORS["subtle_btn_bg"],
            hover_color=COLORS["subtle_btn_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=11, weight="bold"),
            command=lambda e=entry: self._open_detail_dialog(e),
        ).pack(side="right")

        ctk.CTkButton(
            bottom,
            text=tr("copy"),
            width=58,
            height=28,
            corner_radius=7,
            fg_color=COLORS["accent_soft"],
            hover_color=COLORS["accent_light"],
            text_color=COLORS["accent"],
            font=ctk.CTkFont(family=self.ui_font, size=11, weight="bold"),
            command=lambda e=entry: self._copy_secret(e["password"], f"{e['title']} password"),
        ).pack(side="right", padx=(0, 6))

        return card

    def _create_list_row(self, parent, entry: dict[str, Any]) -> None:
        row = ctk.CTkFrame(
            parent,
            fg_color=COLORS["card_bg"],
            border_width=1,
            border_color=COLORS["card_border"],
            corner_radius=10,
        )
        row.pack(fill="x", padx=6, pady=4)

        avatar = create_avatar_widget(
            row,
            entry["title"],
            entry.get("url", ""),
            custom_icon=entry.get("custom_icon"),
            size=36,
        )
        avatar.pack(side="left", padx=(12, 10), pady=10)

        info = ctk.CTkFrame(row, fg_color="transparent")
        info.pack(side="left", fill="x", expand=True)
        star = " ★" if entry.get("is_favorite") else ""
        ctk.CTkLabel(
            info,
            text=f"{entry['title']}{star}",
            font=ctk.CTkFont(family=self.ui_font, size=13, weight="bold"),
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x")
        ctk.CTkLabel(
            info,
            text=f"{entry.get('username') or 'No username'}  •  {entry.get('category', 'Passwords')}",
            font=ctk.CTkFont(family=self.ui_font, size=11),
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x")

        report = PasswordTools.check_strength(entry.get("password", ""))
        ctk.CTkLabel(
            row,
            text=f"● {report.label}",
            font=ctk.CTkFont(family=self.ui_font, size=11, weight="bold"),
            text_color=report.color,
        ).pack(side="left", padx=12)

        ctk.CTkButton(
            row,
            text=tr("view"),
            width=60,
            height=30,
            corner_radius=7,
            fg_color=COLORS["subtle_btn_bg"],
            hover_color=COLORS["subtle_btn_hover"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.ui_font, size=11, weight="bold"),
            command=lambda e=entry: self._open_detail_dialog(e),
        ).pack(side="right", padx=(0, 12))

        ctk.CTkButton(
            row,
            text=tr("copy"),
            width=60,
            height=30,
            corner_radius=7,
            fg_color=COLORS["accent_soft"],
            hover_color=COLORS["accent_light"],
            text_color=COLORS["accent"],
            font=ctk.CTkFont(family=self.ui_font, size=11, weight="bold"),
            command=lambda e=entry: self._copy_secret(e["password"], f"{e['title']} password"),
        ).pack(side="right", padx=6)

    def _render_empty_state(self, parent) -> None:
        box = ctk.CTkFrame(
            parent,
            fg_color=COLORS["card_bg"],
            border_width=1,
            border_color=COLORS["card_border"],
            corner_radius=14,
        )
        box.pack(fill="x", padx=40, pady=48)

        title = "No matching credentials" if self._search_query else tr("empty_title")
        subtitle = (
            f"No entries matched '{self._search_query}'."
            if self._search_query
            else tr("empty_subtitle")
        )

        ctk.CTkLabel(
            box,
            text=title,
            font=ctk.CTkFont(family=self.ui_font, size=19, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(pady=(34, 6))
        ctk.CTkLabel(
            box,
            text=subtitle,
            font=ctk.CTkFont(family=self.ui_font, size=13),
            text_color=COLORS["text_secondary"],
            wraplength=420,
        ).pack(pady=(0, 20))

        if not self._search_query:
            ctk.CTkButton(
                box,
                text=tr("add_first_btn"),
                height=42,
                corner_radius=9,
                fg_color=COLORS["accent"],
                hover_color=COLORS["accent_hover"],
                text_color=COLORS["text_on_accent"],
                font=ctk.CTkFont(family=self.ui_font, size=13, weight="bold"),
                command=self._open_add_dialog,
            ).pack(pady=(0, 34))

    # ── Security Health Audit View ─────────────────────────────────────────

    def _render_security_health_view(self) -> None:
        assert self._workspace is not None
        audit = PasswordTools.audit_vault(self._credentials)

        scroll = ctk.CTkScrollableFrame(self._workspace, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=26, pady=20)

        ctk.CTkLabel(
            scroll,
            text=tr("health_title"),
            font=ctk.CTkFont(family=self.ui_font, size=21, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")
        ctk.CTkLabel(
            scroll,
            text=tr("health_subtitle"),
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(2, 16))

        kpi_row = ctk.CTkFrame(scroll, fg_color="transparent")
        kpi_row.pack(fill="x", pady=(0, 18))
        for col in range(4):
            kpi_row.grid_columnconfigure(col, weight=1, uniform="kpi")

        score = audit["health_score"]
        score_color = (
            COLORS["strong"] if score >= 80 else (COLORS["fair"] if score >= 55 else COLORS["weak"])
        )
        kpis = [
            (tr("kpi_health"), f"{score}%", score_color),
            (tr("kpi_strong"), str(audit["strong_count"]), COLORS["strong"]),
            (tr("kpi_weak"), str(len(audit["weak_items"])), COLORS["weak"] if audit["weak_items"] else COLORS["strong"]),
            (tr("kpi_reused"), str(len(audit["reused_items"])), COLORS["fair"] if audit["reused_items"] else COLORS["strong"]),
        ]
        for idx, (lbl, val, colr) in enumerate(kpis):
            c = ctk.CTkFrame(
                kpi_row,
                fg_color=COLORS["card_bg"],
                border_width=1,
                border_color=COLORS["card_border"],
                corner_radius=12,
            )
            c.grid(row=0, column=idx, sticky="nsew", padx=6)
            ctk.CTkLabel(
                c,
                text=lbl,
                font=ctk.CTkFont(family=self.ui_font, size=11, weight="bold"),
                text_color=COLORS["text_secondary"],
            ).pack(anchor="w", padx=16, pady=(14, 2))
            ctk.CTkLabel(
                c,
                text=val,
                font=ctk.CTkFont(family=self.ui_font, size=28, weight="bold"),
                text_color=colr,
            ).pack(anchor="w", padx=16, pady=(0, 14))

        def render_issue_group(heading: str, rows: list[dict], reason_fn) -> None:
            if not rows:
                return
            ctk.CTkLabel(
                scroll,
                text=heading,
                font=ctk.CTkFont(family=self.ui_font, size=15, weight="bold"),
                text_color=COLORS["text_primary"],
            ).pack(anchor="w", pady=(10, 6))
            for item in rows:
                card = ctk.CTkFrame(
                    scroll,
                    fg_color=COLORS["card_bg"],
                    border_width=1,
                    border_color=COLORS["card_border"],
                    corner_radius=10,
                )
                card.pack(fill="x", pady=4)
                left = ctk.CTkFrame(card, fg_color="transparent")
                left.pack(side="left", padx=14, pady=10)
                ctk.CTkLabel(
                    left,
                    text=item["title"],
                    font=ctk.CTkFont(family=self.ui_font, size=13, weight="bold"),
                    text_color=COLORS["text_primary"],
                    anchor="w",
                ).pack(anchor="w")
                ctk.CTkLabel(
                    left,
                    text=reason_fn(item),
                    font=ctk.CTkFont(family=self.ui_font, size=11),
                    text_color=COLORS["weak"],
                    anchor="w",
                ).pack(anchor="w")

                ctk.CTkButton(
                    card,
                    text=tr("fix_password"),
                    width=114,
                    height=32,
                    corner_radius=8,
                    fg_color=COLORS["accent"],
                    hover_color=COLORS["accent_hover"],
                    text_color=COLORS["text_on_accent"],
                    font=ctk.CTkFont(family=self.ui_font, size=12, weight="bold"),
                    command=lambda e=item: self._open_edit_dialog(e),
                ).pack(side="right", padx=14)

        render_issue_group(
            tr("kpi_weak"),
            audit["weak_items"],
            lambda i: f"{i['report'].label} ({i['report'].score}/100) — {', '.join(i['report'].feedback[:2])}",
        )
        render_issue_group(
            tr("kpi_reused"),
            audit["reused_items"],
            lambda i: f"Used on {i['reuse_count']} accounts. Use a unique password for each service.",
        )
        render_issue_group(
            "Outdated Passwords (> 1 Year)",
            audit["outdated_items"],
            lambda i: f"Last changed {str(i.get('password_changed_at', ''))[:10]}. Consider updating.",
        )

        if not (audit["weak_items"] or audit["reused_items"] or audit["outdated_items"]):
            ok = ctk.CTkFrame(scroll, fg_color=COLORS["strong_bg"], corner_radius=12)
            ok.pack(fill="x", pady=12)
            ctk.CTkLabel(
                ok,
                text=tr("all_healthy"),
                font=ctk.CTkFont(family=self.ui_font, size=13, weight="bold"),
                text_color=COLORS["strong"],
            ).pack(padx=18, pady=18)

    # ── Dedicated Password Generator View ──────────────────────────────────

    def _render_generator_view(self) -> None:
        assert self._workspace is not None
        wrapper = ctk.CTkScrollableFrame(self._workspace, fg_color="transparent")
        wrapper.pack(fill="both", expand=True, padx=26, pady=20)

        ctk.CTkLabel(
            wrapper,
            text=tr("gen_title"),
            font=ctk.CTkFont(family=self.ui_font, size=21, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")
        ctk.CTkLabel(
            wrapper,
            text=tr("gen_subtitle"),
            font=ctk.CTkFont(family=self.ui_font, size=12),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(2, 16))

        card = ctk.CTkFrame(
            wrapper,
            fg_color=COLORS["card_bg"],
            border_width=1,
            border_color=COLORS["card_border"],
            corner_radius=14,
        )
        card.pack(fill="x")

        out_row = ctk.CTkFrame(card, fg_color="transparent")
        out_row.pack(fill="x", padx=22, pady=(22, 10))

        output_entry = ctk.CTkEntry(
            out_row,
            height=48,
            corner_radius=10,
            border_color=COLORS["accent"],
            border_width=2,
            fg_color=COLORS["field_bg"],
            text_color=COLORS["text_primary"],
            font=ctk.CTkFont(family=self.mono_font, size=18, weight="bold"),
        )
        output_entry.pack(side="left", fill="x", expand=True)

        ctk.CTkButton(
            out_row,
            text=tr("copy"),
            width=84,
            height=48,
            corner_radius=10,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["text_on_accent"],
            font=ctk.CTkFont(family=self.ui_font, size=13, weight="bold"),
            command=lambda: self._copy_secret(output_entry.get(), "Generated password"),
        ).pack(side="left", padx=(10, 0))

        meter = StrengthMeterWidget(card, show_feedback=True)
        meter.pack(fill="x", padx=22, pady=(4, 16))

        len_row = ctk.CTkFrame(card, fg_color="transparent")
        len_row.pack(fill="x", padx=22)
        len_var = ctk.IntVar(value=18)
        len_label = ctk.CTkLabel(
            len_row,
            text="Length: 18 characters",
            font=ctk.CTkFont(family=self.ui_font, size=13, weight="bold"),
            text_color=COLORS["text_primary"],
        )
        len_label.pack(side="left")

        up_var = ctk.BooleanVar(value=True)
        low_var = ctk.BooleanVar(value=True)
        dig_var = ctk.BooleanVar(value=True)
        sym_var = ctk.BooleanVar(value=True)
        amb_var = ctk.BooleanVar(value=True)

        def regenerate(_val=None) -> None:
            length = int(len_var.get())
            len_label.configure(text=f"Length: {length} characters")
            try:
                pw = PasswordTools.generate_password(
                    length=length,
                    include_uppercase=up_var.get(),
                    include_lowercase=low_var.get(),
                    include_digits=dig_var.get(),
                    include_symbols=sym_var.get(),
                    exclude_ambiguous=amb_var.get(),
                )
            except ValueError as exc:
                output_entry.delete(0, "end")
                meter.update_password("")
                self.show_toast(str(exc))
                return
            output_entry.delete(0, "end")
            output_entry.insert(0, pw)
            meter.update_password(pw)

        ctk.CTkSlider(
            card,
            from_=8,
            to=64,
            number_of_steps=56,
            variable=len_var,
            button_color=COLORS["accent"],
            button_hover_color=COLORS["accent_hover"],
            progress_color=COLORS["accent"],
            command=regenerate,
        ).pack(fill="x", padx=22, pady=(8, 18))

        opts = ctk.CTkFrame(card, fg_color="transparent")
        opts.pack(fill="x", padx=22, pady=(0, 18))

        for txt, var in [
            ("Uppercase (A–Z)", up_var),
            ("Lowercase (a–z)", low_var),
            ("Numbers (0–9)", dig_var),
            ("Symbols (!@#$...)", sym_var),
            ("Exclude ambiguous characters (0, O, 1, l, I)", amb_var),
        ]:
            ctk.CTkCheckBox(
                opts,
                text=txt,
                variable=var,
                fg_color=COLORS["accent"],
                hover_color=COLORS["accent_hover"],
                text_color=COLORS["text_primary"],
                font=ctk.CTkFont(family=self.ui_font, size=13),
                command=regenerate,
            ).pack(anchor="w", pady=4)

        ctk.CTkButton(
            card,
            text=tr("gen_new"),
            height=42,
            corner_radius=9,
            fg_color=COLORS["header_bg"],
            hover_color=COLORS["sidebar_active"],
            text_color=COLORS["accent_light"],
            font=ctk.CTkFont(family=self.ui_font, size=13, weight="bold"),
            command=regenerate,
        ).pack(fill="x", padx=22, pady=(4, 22))

        regenerate()

    # ── Actions & Modals ───────────────────────────────────────────────────

    def _open_add_dialog(self) -> None:
        if self._vault_key is None:
            return
        dlg = CredentialDialog(
            self.root,
            db=self.db,
            vault_key=self._vault_key,
            on_saved=self._after_mutation,
        )
        self._register_dialog(dlg)

    def _open_edit_dialog(self, entry: dict[str, Any]) -> None:
        if self._vault_key is None:
            return
        dlg = CredentialDialog(
            self.root,
            db=self.db,
            vault_key=self._vault_key,
            entry=entry,
            on_saved=self._after_mutation,
        )
        self._register_dialog(dlg)

    def _open_detail_dialog(self, entry: dict[str, Any]) -> None:
        dlg = CredentialDetailDialog(
            self.root,
            entry=entry,
            on_copy=self._copy_secret,
            on_edit=self._open_edit_dialog,
            on_delete=self._delete_entry,
        )
        self._register_dialog(dlg)

    def _open_settings_dialog(self) -> None:
        if self._vault_key is None:
            return

        def on_changed(new_key: Optional[bytes], msg: str, needs_ui_rebuild: bool) -> None:
            if new_key is not None:
                self._vault_key = new_key
            meta = self.db.get_meta() or {}
            self._session_timeout = int(meta.get("session_timeout", DEFAULT_SESSION_TIMEOUT_SECONDS))
            self._remaining_seconds = self._session_timeout
            if needs_ui_rebuild:
                self._apply_saved_preferences()
                self._build_dashboard()
            self._reload_credentials()
            self.show_toast(msg)

        dlg = SettingsDialog(
            self.root,
            db=self.db,
            vault_key=self._vault_key,
            on_settings_changed=on_changed,
        )
        self._register_dialog(dlg)

    def _after_mutation(self, msg: str) -> None:
        self._reload_credentials()
        self.show_toast(msg)

    def _toggle_fav(self, entry: dict[str, Any]) -> None:
        self.db.toggle_favorite(entry["id"], not entry.get("is_favorite"))
        self._reload_credentials()

    def _delete_entry(self, entry: dict[str, Any]) -> None:
        self.db.delete_credential(entry["id"])
        self._reload_credentials()
        self.show_toast(f"Deleted '{entry['title']}'.")

    def _copy_secret(self, value: str, label: str) -> None:
        if not value:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        if self._clipboard_job is not None:
            try:
                self.root.after_cancel(self._clipboard_job)
            except Exception:
                pass
        secs = CLIPBOARD_CLEAR_MS // 1000
        self.show_toast(f"{label} copied — clipboard clears in {secs}s.")
        self._clipboard_job = self.root.after(CLIPBOARD_CLEAR_MS, self._clear_clipboard_safe)

    def _clear_clipboard_safe(self) -> None:
        try:
            self.root.clipboard_clear()
            self.show_toast("Clipboard cleared automatically.")
        except Exception:
            pass
        self._clipboard_job = None

    def show_toast(self, message: str) -> None:
        if not self._toast_label or not self._toast_label.winfo_exists():
            return
        if self._toast_job is not None:
            try:
                self.root.after_cancel(self._toast_job)
            except Exception:
                pass
        self._toast_label.configure(text=message)
        self._toast_label.place(relx=0.5, rely=0.95, anchor="s")
        self._toast_label.lift()
        self._toast_job = self.root.after(
            4000,
            lambda: self._toast_label.place_forget()
            if self._toast_label and self._toast_label.winfo_exists()
            else None,
        )

    def _on_close(self) -> None:
        self._stop_session_timer()
        self._close_all_dialogs()
        self._vault_key = None
        self.root.destroy()

    def run(self) -> None:
        """Start the Tkinter event loop."""
        self.root.mainloop()
