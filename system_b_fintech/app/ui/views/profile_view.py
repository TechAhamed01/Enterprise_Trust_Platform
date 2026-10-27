"""
Customer Profile & KYC Management View
Allows customers to view and update permitted contact information,
view verified identity status, and safely simulate identity document submission.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Callable
from datetime import datetime

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.customer_controller import CustomerController

class ProfileView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        super().__init__(
            parent,
            title="Customer Profile & KYC Verification",
            subtitle="Manage contact details and submit identity verification documents safely",
            icon="👤",
            **kwargs
        )
        self.session = session
        self.controller = CustomerController()

        self.build_ui()
        self.load_profile_data()
        self.load_kyc_data()

    def build_ui(self):
        # Two-column layout
        container = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        container.pack(fill=tk.BOTH, expand=True)

        left_col = tk.Frame(container, bg=Theme.BG_MAIN)
        left_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 16))

        right_col = tk.Frame(container, bg=Theme.BG_MAIN, width=420)
        right_col.pack(side=tk.RIGHT, fill=tk.BOTH, expand=False)

        # -------------------------------------------------------------
        # Left Column: Profile Card & Document Submission
        # -------------------------------------------------------------
        # 1. Contact Information Card
        card_profile = self.create_card(left_col, padding=20)
        card_profile.pack(fill=tk.X, pady=(0, 16))

        tk.Label(
            card_profile,
            text="Personal & Contact Information",
            font=Theme.FONT_TITLE,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_PRIMARY
        ).pack(anchor=tk.W, pady=(0, 4))

        tk.Label(
            card_profile,
            text="Keep your residential address and contact number up to date for account notifications.",
            font=Theme.FONT_SMALL,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_SECONDARY
        ).pack(anchor=tk.W, pady=(0, 16))

        self.lbl_profile_status = tk.Label(card_profile, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_profile_status.pack(anchor=tk.W, pady=(0, 8))

        # Email (Read-Only)
        tk.Label(card_profile, text="Email Address (Login Identity - Immutable):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_email = tk.Entry(card_profile, font=Theme.FONT_BODY, bg=Theme.BG_CARD_ALT, fg=Theme.TEXT_DIM, relief=tk.FLAT, bd=0)
        self.ent_email.pack(fill=tk.X, ipady=6, pady=(0, 10))
        self.ent_email.config(state="readonly")

        # Full Name
        tk.Label(card_profile, text="Legal Full Name:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_name = tk.Entry(card_profile, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, insertbackground=Theme.TEXT_PRIMARY, relief=tk.FLAT)
        self.ent_name.pack(fill=tk.X, ipady=6, pady=(0, 10))

        # Phone Number
        tk.Label(card_profile, text="Phone Number:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_phone = tk.Entry(card_profile, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, insertbackground=Theme.TEXT_PRIMARY, relief=tk.FLAT)
        self.ent_phone.pack(fill=tk.X, ipady=6, pady=(0, 10))

        # Residential Address
        tk.Label(card_profile, text="Residential Address:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_address = tk.Entry(card_profile, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, insertbackground=Theme.TEXT_PRIMARY, relief=tk.FLAT)
        self.ent_address.pack(fill=tk.X, ipady=6, pady=(0, 16))

        # Save Button
        btn_save = tk.Button(
            card_profile,
            text="💾 Save Contact Updates",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.ACCENT_PRIMARY,
            fg=Theme.TEXT_INVERSE,
            activebackground=Theme.ACCENT_HOVER,
            activeforeground=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=16,
            pady=8,
            cursor="hand2",
            command=self.save_profile
        )
        btn_save.pack(anchor=tk.W)

        # 2. Document Submission Card (Simulated KYC Upload)
        card_submit = self.create_card(left_col, padding=20)
        card_submit.pack(fill=tk.X)

        tk.Label(
            card_submit,
            text="Simulate KYC Document Submission",
            font=Theme.FONT_TITLE,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_PRIMARY
        ).pack(anchor=tk.W, pady=(0, 4))

        tk.Label(
            card_submit,
            text="Upload government-issued identification for compliance verification.",
            font=Theme.FONT_SMALL,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_SECONDARY
        ).pack(anchor=tk.W, pady=(0, 14))

        self.lbl_kyc_submit_status = tk.Label(card_submit, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_kyc_submit_status.pack(anchor=tk.W, pady=(0, 8))

        # Doc Type Dropdown
        tk.Label(card_submit, text="Document Type:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.doc_type_var = tk.StringVar(value="PASSPORT")
        cb_doc_type = ttk.Combobox(
            card_submit,
            textvariable=self.doc_type_var,
            values=["PASSPORT", "NATIONAL_ID", "DRIVING_LICENSE", "PAN_CARD", "VOTER_ID"],
            state="readonly",
            font=Theme.FONT_BODY
        )
        cb_doc_type.pack(fill=tk.X, pady=(0, 10))

        # Doc Number
        tk.Label(card_submit, text="Document Reference Number:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_doc_num = tk.Entry(card_submit, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, insertbackground=Theme.TEXT_PRIMARY, relief=tk.FLAT)
        self.ent_doc_num.pack(fill=tk.X, ipady=6, pady=(0, 16))

        btn_submit_doc = tk.Button(
            card_submit,
            text="📤 Submit Document for Verification",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.SUCCESS,
            fg=Theme.TEXT_INVERSE,
            activebackground="#94E2D5",
            activeforeground=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=16,
            pady=8,
            cursor="hand2",
            command=self.submit_kyc
        )
        btn_submit_doc.pack(anchor=tk.W)

        # -------------------------------------------------------------
        # Right Column: KYC Status & History
        # -------------------------------------------------------------
        card_kyc_status = self.create_card(right_col, padding=20)
        card_kyc_status.pack(fill=tk.BOTH, expand=True)

        tk.Label(
            card_kyc_status,
            text="Identity Verification Status",
            font=Theme.FONT_TITLE,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_PRIMARY
        ).pack(anchor=tk.W, pady=(0, 4))

        # Status badge frame
        self.status_badge_frame = tk.Frame(card_kyc_status, bg=Theme.BG_CARD)
        self.status_badge_frame.pack(fill=tk.X, pady=(8, 16))

        self.lbl_kyc_badge = tk.Label(
            self.status_badge_frame,
            text=" PENDING VERIFICATION ",
            font=Theme.FONT_TITLE,
            bg=Theme.WARNING_BG,
            fg=Theme.WARNING,
            padx=12,
            pady=6,
            highlightthickness=1,
            highlightbackground=Theme.WARNING
        )
        self.lbl_kyc_badge.pack(anchor=tk.W)

        tk.Label(
            card_kyc_status,
            text="Submitted Documents History:",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_PRIMARY
        ).pack(anchor=tk.W, pady=(12, 6))

        # KYC records table
        table_frame = tk.Frame(card_kyc_status, bg=Theme.BG_CARD)
        table_frame.pack(fill=tk.BOTH, expand=True)

        columns = ("type", "number", "status")
        self.tree_kyc = ttk.Treeview(table_frame, columns=columns, show="headings", height=8)
        self.tree_kyc.heading("type", text="Type")
        self.tree_kyc.heading("number", text="Document Number")
        self.tree_kyc.heading("status", text="Status")

        self.tree_kyc.column("type", width=100)
        self.tree_kyc.column("number", width=140)
        self.tree_kyc.column("status", width=90)
        self.tree_kyc.pack(fill=tk.BOTH, expand=True)

    def load_profile_data(self):
        """Loads customer profile fields from the database."""
        try:
            profile = self.controller.get_profile(self.session)
            self.ent_email.config(state="normal")
            self.ent_email.delete(0, tk.END)
            self.ent_email.insert(0, profile.get("email") or "")
            self.ent_email.config(state="readonly")

            self.ent_name.delete(0, tk.END)
            self.ent_name.insert(0, profile.get("full_name") or "")

            self.ent_phone.delete(0, tk.END)
            self.ent_phone.insert(0, profile.get("phone_number") or "")

            self.ent_address.delete(0, tk.END)
            self.ent_address.insert(0, profile.get("address") or "")
        except Exception as e:
            self.lbl_profile_status.config(text=f"Error loading profile: {e}", fg=Theme.DANGER)

    def load_kyc_data(self):
        """Loads submitted KYC records and updates the status indicator."""
        try:
            records = self.controller.get_kyc_status(self.session)

            for item in self.tree_kyc.get_children():
                self.tree_kyc.delete(item)

            overall_status = "PENDING"
            for r in records:
                st = r.get("status") or "PENDING"
                if st == "VERIFIED":
                    overall_status = "VERIFIED"
                self.tree_kyc.insert("", tk.END, values=(
                    r.get("document_type"),
                    r.get("document_number"),
                    st
                ))

            if overall_status == "VERIFIED":
                self.lbl_kyc_badge.config(
                    text=" ● VERIFIED IDENTITY ",
                    bg=Theme.SUCCESS_BG,
                    fg=Theme.SUCCESS,
                    highlightbackground=Theme.SUCCESS
                )
            else:
                self.lbl_kyc_badge.config(
                    text=" ● PENDING COMPLIANCE REVIEW ",
                    bg=Theme.WARNING_BG,
                    fg=Theme.WARNING,
                    highlightbackground=Theme.WARNING
                )
        except Exception as e:
            self.lbl_kyc_submit_status.config(text=f"Error loading KYC records: {e}", fg=Theme.DANGER)

    def save_profile(self):
        """Saves updated profile contact fields."""
        name = self.ent_name.get()
        phone = self.ent_phone.get()
        addr = self.ent_address.get()

        try:
            self.controller.update_profile(self.session, full_name=name, phone_number=phone, address=addr)
            self.lbl_profile_status.config(text="✓ Profile contact details updated successfully.", fg=Theme.SUCCESS)
        except Exception as e:
            self.lbl_profile_status.config(text=f"Error: {e}", fg=Theme.DANGER)

    def submit_kyc(self):
        """Submits document reference for simulated verification."""
        doc_type = self.doc_type_var.get()
        doc_num = self.ent_doc_num.get()

        try:
            self.controller.submit_kyc_document(self.session, document_type=doc_type, document_number=doc_num)
            self.lbl_kyc_submit_status.config(text=f"✓ Document '{doc_num}' submitted successfully.", fg=Theme.SUCCESS)
            self.ent_doc_num.delete(0, tk.END)
            self.load_kyc_data()
        except Exception as e:
            self.lbl_kyc_submit_status.config(text=f"Error: {e}", fg=Theme.DANGER)
