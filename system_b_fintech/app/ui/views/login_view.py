"""
Login View Component
Provides role-persona selector, credential input, and authentication integration.
"""

import tkinter as tk
from tkinter import ttk
from typing import Callable, Optional
import os
import sys

from app.ui.theme import Theme
from app.controllers.auth_controller import AuthController, SessionData

# Safe loader for synthetic demo credentials
try:
    from seed_fintech_data import get_demo_credentials
except ImportError:
    # Fallback to direct environment lookup if seed script path not resolved
    def get_demo_credentials():
        return {
            "admin": os.environ.get("ETP_DEMO_ADMIN_PASSWORD", "DemoAdmin2026!#"),
            "ops": os.environ.get("ETP_DEMO_OPS_PASSWORD", "DemoOps2026!#"),
            "compliance": os.environ.get("ETP_DEMO_COMPLIANCE_PASSWORD", "DemoAnalyst2026!#"),
            "customer": os.environ.get("ETP_DEMO_CUSTOMER_PASSWORD", "DemoCustomer2026!#"),
        }

class LoginView(tk.Frame):
    def __init__(self, parent, auth_controller: AuthController, on_login_success: Callable[[SessionData], None], **kwargs):
        super().__init__(parent, bg=Theme.BG_MAIN, **kwargs)
        self.auth = auth_controller
        self.on_login_success = on_login_success
        self.client_ip = "127.0.0.1"

        self.demo_personas = {
            "alice (Customer - Alice Vance)": ("alice", "customer"),
            "bob (Customer - Bob Vance)": ("bob", "customer"),
            "charlie (Customer - Pending KYC)": ("charlie", "customer"),
            "david_flagged (Customer - AML Alert)": ("david_flagged", "customer"),
            "ops_sarah (Operations Specialist)": ("ops_sarah", "ops"),
            "analyst (Compliance Analyst)": ("analyst", "compliance"),
            "admin (System Administrator)": ("admin", "admin"),
        }

        self.show_password_var = tk.BooleanVar(value=False)
        self.build_ui()

    def build_ui(self):
        # Center container
        center_box = tk.Frame(self, bg=Theme.BG_MAIN)
        center_box.place(relx=0.5, rely=0.5, anchor=tk.CENTER)

        # Main Login Card
        card = tk.Frame(
            center_box,
            bg=Theme.BG_CARD,
            padx=36,
            pady=32,
            highlightthickness=1,
            highlightbackground=Theme.BORDER_COLOR
        )
        card.pack()

        # Logo / Brand Header
        lbl_logo = tk.Label(
            card,
            text="🏦 TrustBank FinTech Terminal",
            font=Theme.FONT_TITLE_LARGE,
            bg=Theme.BG_CARD,
            fg=Theme.ACCENT_PRIMARY
        )
        lbl_logo.pack(pady=(0, 4))

        lbl_sub = tk.Label(
            card,
            text="Enterprise Trust Platform — Phase 15 Multi-Role Workspace",
            font=Theme.FONT_SMALL,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_SECONDARY
        )
        lbl_sub.pack(pady=(0, 20))

        # Error banner (hidden by default)
        self.err_frame = tk.Frame(card, bg=Theme.DANGER_BG, padx=12, pady=8, highlightthickness=1, highlightbackground=Theme.DANGER)
        self.lbl_err = tk.Label(self.err_frame, text="", font=Theme.FONT_SMALL, bg=Theme.DANGER_BG, fg=Theme.DANGER)
        self.lbl_err.pack()

        # Persona Quick Selector (Development / Demo tool)
        lbl_selector = tk.Label(
            card,
            text="DEVELOPMENT PERSONA SELECTOR:",
            font=Theme.FONT_BADGE,
            bg=Theme.BG_CARD,
            fg=Theme.WARNING
        )
        lbl_selector.pack(anchor=tk.W, pady=(4, 2))

        self.persona_var = tk.StringVar(value="-- Select Persona or Enter Below --")
        persona_menu = ttk.Combobox(
            card,
            textvariable=self.persona_var,
            values=["-- Manual Credential Entry --"] + list(self.demo_personas.keys()),
            state="readonly",
            font=Theme.FONT_BODY,
            width=36
        )
        persona_menu.pack(fill=tk.X, pady=(0, 16))
        persona_menu.bind("<<ComboboxSelected>>", self.on_persona_selected)

        # Username Input
        lbl_user = tk.Label(card, text="Username:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY)
        lbl_user.pack(anchor=tk.W, pady=(4, 2))

        self.ent_user = tk.Entry(
            card,
            font=Theme.FONT_BODY,
            bg=Theme.BG_INPUT,
            fg=Theme.TEXT_PRIMARY,
            insertbackground=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground=Theme.BORDER_COLOR,
            width=36
        )
        self.ent_user.pack(fill=tk.X, ipady=6, pady=(0, 12))

        # Password Input
        lbl_pwd = tk.Label(card, text="Password:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY)
        lbl_pwd.pack(anchor=tk.W, pady=(4, 2))

        self.ent_pwd = tk.Entry(
            card,
            show="•",
            font=Theme.FONT_BODY,
            bg=Theme.BG_INPUT,
            fg=Theme.TEXT_PRIMARY,
            insertbackground=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground=Theme.BORDER_COLOR,
            width=36
        )
        self.ent_pwd.pack(fill=tk.X, ipady=6, pady=(0, 6))

        # Show password toggle & IP note
        toggle_frame = tk.Frame(card, bg=Theme.BG_CARD)
        toggle_frame.pack(fill=tk.X, pady=(0, 16))

        chk_show = tk.Checkbutton(
            toggle_frame,
            text="Show password",
            variable=self.show_password_var,
            command=self.toggle_password,
            font=Theme.FONT_SMALL,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_SECONDARY,
            selectcolor=Theme.BG_INPUT,
            activebackground=Theme.BG_CARD,
            activeforeground=Theme.TEXT_PRIMARY
        )
        chk_show.pack(side=tk.LEFT)

        lbl_ip = tk.Label(
            toggle_frame,
            text=f"Client IP: {self.client_ip}",
            font=Theme.FONT_SMALL,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_DIM
        )
        lbl_ip.pack(side=tk.RIGHT)

        # Login Submit Button
        btn_login = tk.Button(
            card,
            text="Sign In to Terminal",
            command=self.execute_login,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.ACCENT_PRIMARY,
            fg=Theme.TEXT_INVERSE,
            activebackground=Theme.ACCENT_HOVER,
            activeforeground=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            cursor="hand2",
            pady=8
        )
        btn_login.pack(fill=tk.X, pady=(8, 12))

        # Security footer
        lbl_sec = tk.Label(
            card,
            text="🔒 Protected by PBKDF2-HMAC-SHA256 & Session Lifecycle Engine",
            font=Theme.FONT_SMALL,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_DIM
        )
        lbl_sec.pack()

        # Keyboard enter bind
        self.ent_pwd.bind("<Return>", lambda e: self.execute_login())
        self.ent_user.bind("<Return>", lambda e: self.execute_login())

    def on_persona_selected(self, event=None):
        selected = self.persona_var.get()
        if selected in self.demo_personas:
            uname, tier = self.demo_personas[selected]
            creds = get_demo_credentials()
            pwd = creds.get(tier, "")
            self.ent_user.delete(0, tk.END)
            self.ent_user.insert(0, uname)
            self.ent_pwd.delete(0, tk.END)
            self.ent_pwd.insert(0, pwd)
            self.hide_error()

    def toggle_password(self):
        if self.show_password_var.get():
            self.ent_pwd.config(show="")
        else:
            self.ent_pwd.config(show="•")

    def show_error(self, message: str):
        self.lbl_err.config(text=f"⚠️ {message}")
        self.err_frame.pack(fill=tk.X, pady=(0, 14), before=self.ent_user)

    def hide_error(self):
        self.err_frame.pack_forget()

    def execute_login(self):
        username = self.ent_user.get().strip()
        password = self.ent_pwd.get()

        if not username or not password:
            self.show_error("Please enter both username and password.")
            return

        success, session_data, msg = self.auth.authenticate(username, password, client_ip=self.client_ip)
        if success and session_data is not None:
            self.hide_error()
            self.on_login_success(session_data)
        else:
            self.show_error(msg)
