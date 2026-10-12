import tkinter as tk
from tkinter import messagebox, ttk
from app.controllers.account_controller import AccountController

class ProfessionalFinTechApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Enterprise Trust Platform - FinTech Terminal")
        self.geometry("800x600")
        self.configure(bg="#1E1E2E")
        
        self.controller = AccountController()
        # Seed test data
        try:
            self.controller.seed_test_accounts()
        except Exception as e:
            print("Seeding failed:", e)

        self.setup_styles()
        self.build_ui()
        self.refresh_balances()

    def setup_styles(self):
        style = ttk.Style(self)
        style.theme_use('clam')
        style.configure('TFrame', background="#1E1E2E")
        style.configure('TLabel', background="#1E1E2E", foreground="#CDD6F4", font=("Segoe UI", 12))
        style.configure('Header.TLabel', font=("Segoe UI", 24, "bold"), foreground="#89B4FA")
        style.configure('Card.TFrame', background="#313244", relief="flat")
        
        style.configure('TButton', font=("Segoe UI", 12, "bold"), background="#A6E3A1", foreground="#11111B", padding=10)
        style.map('TButton', background=[('active', '#94E2D5')])
        
        style.configure('TEntry', fieldbackground="#45475A", foreground="#CDD6F4", font=("Segoe UI", 12), borderwidth=0)

    def build_ui(self):
        main_frame = ttk.Frame(self, padding=40)
        main_frame.pack(fill=tk.BOTH, expand=True)

        header = ttk.Label(main_frame, text="TrustBank Operational Terminal", style='Header.TLabel')
        header.pack(pady=(0, 30))
        
        # Balances Card
        bal_card = ttk.Frame(main_frame, style='Card.TFrame', padding=20)
        bal_card.pack(fill=tk.X, pady=10)
        
        self.lbl_acc1 = ttk.Label(bal_card, text="ACC1023 Balance: $0.00", font=("Segoe UI", 14, "bold"))
        self.lbl_acc1.pack(side=tk.LEFT, padx=20)
        
        self.lbl_acc2 = ttk.Label(bal_card, text="ACC2045 Balance: $0.00", font=("Segoe UI", 14, "bold"))
        self.lbl_acc2.pack(side=tk.RIGHT, padx=20)

        # Transfer Card
        tx_card = ttk.Frame(main_frame, style='Card.TFrame', padding=20)
        tx_card.pack(fill=tk.X, pady=30)
        
        ttk.Label(tx_card, text="Internal Transfer", font=("Segoe UI", 16, "bold"), foreground="#F9E2AF").pack(pady=(0, 20))
        
        form_frame = ttk.Frame(tx_card)
        form_frame.pack()
        
        ttk.Label(form_frame, text="Amount ($):").grid(row=0, column=0, padx=10, pady=10, sticky="e")
        self.ent_amount = ttk.Entry(form_frame, width=20)
        self.ent_amount.grid(row=0, column=1, padx=10, pady=10)
        self.ent_amount.insert(0, "5000.00")
        
        btn_transfer = ttk.Button(tx_card, text="Execute Transfer", command=self.execute_transfer)
        btn_transfer.pack(pady=20)

    def refresh_balances(self):
        try:
            b1 = self.controller.get_balance("ACC1023")
            b2 = self.controller.get_balance("ACC2045")
            self.lbl_acc1.config(text=f"ACC1023 Balance: ${b1:,.2f}")
            self.lbl_acc2.config(text=f"ACC2045 Balance: ${b2:,.2f}")
        except Exception as e:
            messagebox.showerror("Database Error", str(e))

    def execute_transfer(self):
        try:
            amount = float(self.ent_amount.get())
            tx_id = self.controller.transfer_funds("ACC1023", "ACC2045", amount)
            self.refresh_balances()
            messagebox.showinfo("Success", f"Transfer of ${amount:,.2f} completed successfully.\nTransaction ID: {tx_id}")
        except Exception as e:
            messagebox.showerror("Transfer Failed", str(e))
