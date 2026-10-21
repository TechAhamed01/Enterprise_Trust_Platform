# Enterprise Trust Platform (ETP)

> **Zero-Trust Cryptographic Ledger & Anti-Tamper Security Core for FinTech Banking Applications**  
> **Current Status:** Phases 1–14 Completed & Verified | Phase 15 Subphases 15.1 – 15.5 Completed & Verified  

---

## Quick Navigation & Authoritative Documentation

- 📖 **[Phase 15 Manual Testing Runbook](file:///c:/Enterprise-Trust-Platform/docs/PHASE15_MANUAL_TESTING_GUIDE.md)**: Beginner-friendly, step-by-step instructions for launching the FinTech application, testing all 7 demo personas, verifying role-based navigation, executing automated tests, and running safe read-only SQL queries.
- 🏛️ **[Architecture & Mentor Presentation Guide](file:///c:/Enterprise-Trust-Platform/docs/README.md)**: System overview, 4-terminal live demonstration runbook, and cryptographic integrity explanations.
- 🗺️ **[Development Status & 16-Phase Roadmap](file:///c:/Enterprise-Trust-Platform/docs/DEVELOPMENT_STATUS.md)**: Current active subphase deliverables, test metrics, and architectural constraints.

---

## Quick Start (Windows PowerShell)

### 1. Start Infrastructure Containers
```powershell
docker compose up -d
```
*Ensures `etp_postgres` (Port 5433) and `etp_redis` (Port 6379) are running.*

### 2. Activate Virtual Environment
```powershell
.\venv\Scripts\Activate.ps1
```

### 3. Launch the FinTech Desktop Application (System B)
```powershell
.\venv\Scripts\python system_b_fintech\app\main.py
```
*Opens the modern TrustBank FinTech Terminal with Development Persona Selector.*

### 4. Run Automated Regression Test Suite
```powershell
.\venv\Scripts\python scripts/run_phase15_verification.py
```
*Executes all 54 unit and integration tests across the repository with environment pre-checks.*

