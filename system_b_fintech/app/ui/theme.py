"""
FinTech Terminal Theme & Design System
Centralized palette, typography, role badges, and ttk styling definitions.
"""

from typing import Dict, Any

class Theme:
    # --- Background Colors ---
    BG_MAIN = "#11111B"         # Deep obsidian main background
    BG_CARD = "#1E1E2E"         # Sleek navy card surface
    BG_CARD_HOVER = "#26283D"   # Interactive card hover
    BG_CARD_ALT = "#181825"     # Darker nested containers
    BG_SIDEBAR = "#181825"      # Sidebar container
    BG_HEADER = "#181825"       # Top header bar
    BG_INPUT = "#313244"        # Input fields and dropdowns
    BORDER_COLOR = "#313244"    # Card & section borders
    BORDER_SUBTLE = "#45475A"   # Active borders / focus rings

    # --- Accent & Status Colors ---
    ACCENT_PRIMARY = "#89B4FA"   # Electric Indigo / Blue
    ACCENT_HOVER = "#B4BEFE"     # Light Indigo
    SUCCESS = "#A6E3A1"          # Soft Emerald green
    SUCCESS_BG = "#1A2E1D"       # Subtle green pill bg
    WARNING = "#F9E2AF"          # Amber gold
    WARNING_BG = "#332810"       # Subtle amber pill bg
    DANGER = "#F38BA8"           # Coral Crimson red
    DANGER_BG = "#33151D"        # Subtle red pill bg
    INFO = "#74C7EC"             # Sapphire cyan
    PURPLE = "#CBA6F7"           # Electric Violet / Admin
    PURPLE_BG = "#2A1D3D"        # Subtle purple pill bg

    # --- Typography Colors ---
    TEXT_PRIMARY = "#CDD6F4"     # Crisp white / frost text
    TEXT_SECONDARY = "#A6ADC8"   # Muted silver secondary text
    TEXT_MUTED = "#A6ADC8"       # Alias for muted secondary text
    TEXT_DIM = "#6C7086"         # Darkened captions and placeholders
    TEXT_INVERSE = "#11111B"     # Dark text on light buttons

    # --- Font Specifications ---
    FONT_FAMILY = "Segoe UI"
    FONT_FAMILY_MONO = "Consolas"

    FONT_TITLE_LARGE = (FONT_FAMILY, 20, "bold")
    FONT_TITLE = (FONT_FAMILY, 16, "bold")
    FONT_SUBTITLE = (FONT_FAMILY, 12, "bold")
    FONT_BODY = (FONT_FAMILY, 11)
    FONT_BODY_BOLD = (FONT_FAMILY, 11, "bold")
    FONT_SMALL = (FONT_FAMILY, 9)
    FONT_BADGE = (FONT_FAMILY, 9, "bold")
    FONT_MONO = (FONT_FAMILY_MONO, 10)
    FONT_MONO_BOLD = (FONT_FAMILY_MONO, 10, "bold")

    # --- Role Badge Configurations ---
    ROLE_BADGES: Dict[str, Dict[str, str]] = {
        "Customer": {
            "fg": SUCCESS,
            "bg": SUCCESS_BG,
            "label": "CUSTOMER",
            "icon": "👤"
        },
        "Operations": {
            "fg": WARNING,
            "bg": WARNING_BG,
            "label": "OPERATIONS",
            "icon": "⚙️"
        },
        "Administrator": {
            "fg": PURPLE,
            "bg": PURPLE_BG,
            "label": "ADMINISTRATOR",
            "icon": "🛡️"
        },
        "Compliance": {
            "fg": DANGER,
            "bg": DANGER_BG,
            "label": "COMPLIANCE",
            "icon": "⚖️"
        }
    }

    @classmethod
    def get_role_badge_config(cls, role_name: str) -> Dict[str, str]:
        """Returns styling colors and label for a role badge."""
        return cls.ROLE_BADGES.get(role_name, {
            "fg": cls.ACCENT_PRIMARY,
            "bg": cls.BG_CARD_ALT,
            "label": role_name.upper() if role_name else "USER",
            "icon": "👤"
        })

    @classmethod
    def apply_ttk_styles(cls, style):
        """Configures ttk styles for consistent terminal appearance."""
        try:
            style.theme_use('clam')
        except Exception:
            pass

        # Global Frame
        style.configure('Main.TFrame', background=cls.BG_MAIN)
        style.configure('Sidebar.TFrame', background=cls.BG_SIDEBAR)
        style.configure('Header.TFrame', background=cls.BG_HEADER)
        style.configure('Card.TFrame', background=cls.BG_CARD, relief='flat')
        style.configure('CardAlt.TFrame', background=cls.BG_CARD_ALT, relief='flat')

        # Global Labels
        style.configure('TLabel', background=cls.BG_MAIN, foreground=cls.TEXT_PRIMARY, font=cls.FONT_BODY)
        style.configure('Header.TLabel', background=cls.BG_HEADER, foreground=cls.TEXT_PRIMARY, font=cls.FONT_TITLE)
        style.configure('CardTitle.TLabel', background=cls.BG_CARD, foreground=cls.TEXT_PRIMARY, font=cls.FONT_SUBTITLE)
        style.configure('CardText.TLabel', background=cls.BG_CARD, foreground=cls.TEXT_SECONDARY, font=cls.FONT_BODY)
        style.configure('Muted.TLabel', background=cls.BG_MAIN, foreground=cls.TEXT_DIM, font=cls.FONT_SMALL)

        # Buttons
        style.configure('Primary.TButton',
                        font=cls.FONT_BODY_BOLD,
                        background=cls.ACCENT_PRIMARY,
                        foreground=cls.TEXT_INVERSE,
                        borderwidth=0,
                        padding=(14, 8))
        style.map('Primary.TButton',
                  background=[('active', cls.ACCENT_HOVER), ('disabled', cls.BORDER_COLOR)])

        style.configure('Success.TButton',
                        font=cls.FONT_BODY_BOLD,
                        background=cls.SUCCESS,
                        foreground=cls.TEXT_INVERSE,
                        borderwidth=0,
                        padding=(14, 8))
        style.map('Success.TButton',
                  background=[('active', '#94E2D5'), ('disabled', cls.BORDER_COLOR)])

        style.configure('Danger.TButton',
                        font=cls.FONT_BODY_BOLD,
                        background=cls.DANGER_BG,
                        foreground=cls.DANGER,
                        borderwidth=1,
                        padding=(12, 6))
        style.map('Danger.TButton',
                  background=[('active', cls.DANGER), ('active', cls.TEXT_INVERSE)])

        # Entry fields
        style.configure('TEntry',
                        fieldbackground=cls.BG_INPUT,
                        foreground=cls.TEXT_PRIMARY,
                        insertcolor=cls.TEXT_PRIMARY,
                        font=cls.FONT_BODY,
                        borderwidth=0)

        # Treeview (Data tables)
        style.configure("Treeview",
                        background=cls.BG_CARD,
                        foreground=cls.TEXT_PRIMARY,
                        fieldbackground=cls.BG_CARD,
                        font=cls.FONT_BODY,
                        rowheight=30,
                        borderwidth=0)
        style.configure("Treeview.Heading",
                        background=cls.BG_SIDEBAR,
                        foreground=cls.ACCENT_PRIMARY,
                        font=cls.FONT_BODY_BOLD,
                        borderwidth=0,
                        padding=6)
        style.map("Treeview",
                  background=[('selected', cls.BG_CARD_HOVER)],
                  foreground=[('selected', cls.ACCENT_PRIMARY)])
