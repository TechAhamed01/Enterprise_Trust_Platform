"""
Base View Component
Provides standard framing, headers, breadcrumbs, and styling helpers for all views.
"""

import tkinter as tk
from tkinter import ttk
from typing import Optional, Callable
from app.ui.theme import Theme

class BaseView(ttk.Frame):
    def __init__(self, parent, title: str, subtitle: str = "", icon: str = "•", **kwargs):
        super().__init__(parent, style='Main.TFrame', **kwargs)
        self.title_text = title
        self.subtitle_text = subtitle
        self.icon_symbol = icon
        self.build_header()
        self.content_container = ttk.Frame(self, style='Main.TFrame')
        self.content_container.pack(fill=tk.BOTH, expand=True, padx=24, pady=16)

    def build_header(self):
        header_frame = tk.Frame(self, bg=Theme.BG_MAIN)
        header_frame.pack(fill=tk.X, padx=24, pady=(20, 8))

        # Title line with Icon
        title_box = tk.Frame(header_frame, bg=Theme.BG_MAIN)
        title_box.pack(side=tk.LEFT, fill=tk.Y)

        lbl_icon = tk.Label(
            title_box,
            text=f"{self.icon_symbol} ",
            font=(Theme.FONT_FAMILY, 16),
            bg=Theme.BG_MAIN,
            fg=Theme.ACCENT_PRIMARY
        )
        lbl_icon.pack(side=tk.LEFT)

        lbl_title = tk.Label(
            title_box,
            text=self.title_text,
            font=Theme.FONT_TITLE_LARGE,
            bg=Theme.BG_MAIN,
            fg=Theme.TEXT_PRIMARY
        )
        lbl_title.pack(side=tk.LEFT)

        if self.subtitle_text:
            lbl_sub = tk.Label(
                header_frame,
                text=self.subtitle_text,
                font=Theme.FONT_BODY,
                bg=Theme.BG_MAIN,
                fg=Theme.TEXT_SECONDARY
            )
            lbl_sub.pack(side=tk.LEFT, padx=(16, 0), pady=(4, 0))

        # Right-aligned header action container (e.g. Refresh button)
        self.header_actions = tk.Frame(header_frame, bg=Theme.BG_MAIN)
        self.header_actions.pack(side=tk.RIGHT, fill=tk.Y)

        # Bottom subtle separator line
        sep = tk.Frame(self, height=1, bg=Theme.BORDER_COLOR)
        sep.pack(fill=tk.X, padx=24, pady=(6, 12))

    def create_card(self, parent: Optional[tk.Widget] = None, padding: int = 16, **kwargs) -> tk.Frame:
        """Helper to create a standard FinTech card container."""
        container = parent if parent is not None else self.content_container
        card = tk.Frame(container, bg=Theme.BG_CARD, padx=padding, pady=padding, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR, **kwargs)
        return card

    def create_stat_pill(self, parent: tk.Widget, label: str, value: str, color: str = Theme.ACCENT_PRIMARY, subtext: str = "") -> tk.Frame:
        """Helper to render a standardized metric pill/card."""
        card = tk.Frame(parent, bg=Theme.BG_CARD, padx=16, pady=14, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR)
        
        lbl_title = tk.Label(card, text=label.upper(), font=Theme.FONT_BADGE, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY)
        lbl_title.pack(anchor=tk.W)

        lbl_val = tk.Label(card, text=value, font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=color)
        lbl_val.pack(anchor=tk.W, pady=(4, 2))

        if subtext:
            lbl_sub = tk.Label(card, text=subtext, font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_DIM)
            lbl_sub.pack(anchor=tk.W)

        return card
