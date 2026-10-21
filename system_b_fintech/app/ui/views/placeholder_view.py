"""
Placeholder View Component
Clearly represents upcoming FinTech modules in adherence to project integrity guidelines.
Distinguishes implemented modules from planned subphase deliverables.
"""

import tkinter as tk
from tkinter import ttk
from typing import List, Callable, Optional
from app.ui.theme import Theme
from app.ui.views.base_view import BaseView

class PlaceholderView(BaseView):
    def __init__(
        self,
        parent,
        module_name: str,
        subphase_id: str,
        description: str,
        connected_tables: List[str],
        planned_features: List[str],
        on_back_callback: Optional[Callable[[], None]] = None,
        **kwargs
    ):
        super().__init__(
            parent,
            title=module_name,
            subtitle=f"{subphase_id} | Architectural Specification Ready",
            icon="🚧",
            **kwargs
        )
        self.module_name = module_name
        self.subphase_id = subphase_id
        self.description = description
        self.connected_tables = connected_tables
        self.planned_features = planned_features
        self.on_back_callback = on_back_callback
        self.build_content()

    def build_content(self):
        # Notice Banner
        banner = tk.Frame(
            self.content_container,
            bg=Theme.WARNING_BG,
            padx=16,
            pady=12,
            highlightthickness=1,
            highlightbackground=Theme.WARNING
        )
        banner.pack(fill=tk.X, pady=(0, 20))

        lbl_alert = tk.Label(
            banner,
            text=f"📌 WORKSPACE NOTICE: {self.subphase_id.upper()} PENDING SEPARATE IMPLEMENTATION",
            font=Theme.FONT_SUBTITLE,
            bg=Theme.WARNING_BG,
            fg=Theme.WARNING
        )
        lbl_alert.pack(anchor=tk.W)

        lbl_sub = tk.Label(
            banner,
            text="This module interface is structurally anchored to the shell and backed by seeded database tables, but full transaction workflows will be unlocked in its dedicated Phase 15 subphase.",
            font=Theme.FONT_BODY,
            bg=Theme.WARNING_BG,
            fg=Theme.TEXT_SECONDARY
        )
        lbl_sub.pack(anchor=tk.W, pady=(4, 0))

        # Main Info Card
        card = self.create_card()
        card.pack(fill=tk.BOTH, expand=True)

        lbl_desc_title = tk.Label(
            card,
            text="Module Scope & Purpose",
            font=Theme.FONT_SUBTITLE,
            bg=Theme.BG_CARD,
            fg=Theme.ACCENT_PRIMARY
        )
        lbl_desc_title.pack(anchor=tk.W, pady=(0, 6))

        lbl_desc = tk.Label(
            card,
            text=self.description,
            font=Theme.FONT_BODY,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_PRIMARY,
            justify=tk.LEFT,
            wraplength=650
        )
        lbl_desc.pack(anchor=tk.W, pady=(0, 16))

        # Schema & Tables Section
        lbl_tbl_title = tk.Label(
            card,
            text="Connected PostgreSQL Schema Tables",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_SECONDARY
        )
        lbl_tbl_title.pack(anchor=tk.W, pady=(0, 6))

        tbl_box = tk.Frame(card, bg=Theme.BG_CARD)
        tbl_box.pack(anchor=tk.W, pady=(0, 16))

        for tbl in self.connected_tables:
            pill = tk.Label(
                tbl_box,
                text=f" 🗄️ {tbl} ",
                font=Theme.FONT_MONO,
                bg=Theme.BG_CARD_ALT,
                fg=Theme.INFO,
                padx=8,
                pady=4,
                highlightthickness=1,
                highlightbackground=Theme.BORDER_COLOR
            )
            pill.pack(side=tk.LEFT, padx=(0, 8))

        # Planned Features List
        lbl_feat_title = tk.Label(
            card,
            text="Planned Capabilities for this Subphase:",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_SECONDARY
        )
        lbl_feat_title.pack(anchor=tk.W, pady=(0, 8))

        feat_box = tk.Frame(card, bg=Theme.BG_CARD)
        feat_box.pack(anchor=tk.W, fill=tk.X)

        for feat in self.planned_features:
            row = tk.Frame(feat_box, bg=Theme.BG_CARD)
            row.pack(anchor=tk.W, pady=3)
            bullet = tk.Label(row, text="▸", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.ACCENT_PRIMARY)
            bullet.pack(side=tk.LEFT, padx=(0, 8))
            lbl_f = tk.Label(row, text=feat, font=Theme.FONT_BODY, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY)
            lbl_f.pack(side=tk.LEFT)

        # Back Button if callback provided
        if self.on_back_callback:
            btn_back = tk.Button(
                card,
                text="← Return to Dashboard",
                command=self.on_back_callback,
                font=Theme.FONT_BODY,
                bg=Theme.BG_CARD_ALT,
                fg=Theme.TEXT_SECONDARY,
                activebackground=Theme.BG_CARD_HOVER,
                activeforeground=Theme.TEXT_PRIMARY,
                relief=tk.FLAT,
                cursor="hand2",
                padx=14,
                pady=6
            )
            btn_back.pack(anchor=tk.W, pady=(24, 0))
