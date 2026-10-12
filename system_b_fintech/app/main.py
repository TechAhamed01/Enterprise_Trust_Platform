import sys
import os

# Ensure system_b_fintech is in the PYTHONPATH so we can import 'app'
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.ui.main_window import ProfessionalFinTechApp

def run():
    app = ProfessionalFinTechApp()
    app.mainloop()

if __name__ == "__main__":
    run()
