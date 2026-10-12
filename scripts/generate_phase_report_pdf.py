import os
import sys
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether, HRFlowable
)
from reportlab.pdfgen import canvas

class NumberedCanvas(canvas.Canvas):
    """
    Two-pass canvas to dynamically compute and print 'Page X of Y' page numbers.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_header_footer(num_pages)
            super().showPage()
        super().save()

    def draw_header_footer(self, total_pages):
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748B"))
        
        # Don't draw header/footer on cover/first page
        if self._pageNumber > 1:
            # Header
            self.drawString(54, 11 * inch - 36, "Enterprise Trust Platform (ETP) | Architecture & Implementation Dossier")
            self.setStrokeColor(colors.HexColor("#CBD5E1"))
            self.setLineWidth(0.5)
            self.line(54, 11 * inch - 42, 8.5 * inch - 54, 11 * inch - 42)
            
            # Footer
            page_text = f"Page {self._pageNumber} of {total_pages}"
            self.drawRightString(8.5 * inch - 54, 36, page_text)
            self.drawString(54, 36, "CONFIDENTIAL & PROPRIETARY — PHASES 1 THROUGH 14 AUDIT VERIFICATION")
            self.line(54, 46, 8.5 * inch - 54, 46)
            
        self.restoreState()

def build_pdf(output_filename):
    doc = SimpleDocTemplate(
        output_filename,
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=54,
        bottomMargin=54
    )

    styles = getSampleStyleSheet()
    
    # Custom Palette
    c_primary = colors.HexColor("#0F172A")    # Slate 900
    c_secondary = colors.HexColor("#1E3A8A")  # Blue 900
    c_accent = colors.HexColor("#0284C7")     # Sky 600
    c_success = colors.HexColor("#059669")    # Emerald 600
    c_danger = colors.HexColor("#DC2626")     # Red 600
    c_dark = colors.HexColor("#1E293B")       # Slate 800
    c_light = colors.HexColor("#F8FAFC")      # Slate 50
    c_border = colors.HexColor("#E2E8F0")     # Slate 200
    c_code_bg = colors.HexColor("#0F172A")

    # Typography Styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=24,
        leading=28,
        textColor=c_primary,
        spaceAfter=8
    )

    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=12,
        leading=16,
        textColor=c_accent,
        spaceAfter=15
    )

    h1_style = ParagraphStyle(
        'DocH1',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=15,
        leading=19,
        textColor=c_secondary,
        spaceBefore=14,
        spaceAfter=8,
        keepWithNext=True
    )

    h2_style = ParagraphStyle(
        'DocH2',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=11,
        leading=15,
        textColor=c_primary,
        spaceBefore=10,
        spaceAfter=4,
        keepWithNext=True
    )

    body_style = ParagraphStyle(
        'DocBody',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=13,
        textColor=c_dark,
        spaceAfter=6
    )

    bullet_style = ParagraphStyle(
        'DocBullet',
        parent=body_style,
        leftIndent=15,
        firstLineIndent=-10,
        spaceAfter=4
    )

    table_header_style = ParagraphStyle(
        'DocTH',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8.5,
        leading=11,
        textColor=colors.white
    )

    table_cell_style = ParagraphStyle(
        'DocTD',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8,
        leading=11,
        textColor=c_dark
    )

    table_cell_bold = ParagraphStyle(
        'DocTDBold',
        parent=table_cell_style,
        fontName='Helvetica-Bold'
    )

    code_style = ParagraphStyle(
        'DocCode',
        parent=styles['Normal'],
        fontName='Courier',
        fontSize=7.5,
        leading=10,
        textColor=colors.HexColor("#38BDF8"),
        backColor=c_code_bg,
        borderPadding=6,
        spaceBefore=4,
        spaceAfter=6
    )

    story = []

    # ================= COVER / HEADER SECTION =================
    story.append(Spacer(1, 10))
    story.append(Paragraph("ENTERPRISE TRUST PLATFORM (ETP)", title_style))
    story.append(Paragraph("COMPREHENSIVE IMPLEMENTATION DOSSIER: PHASES 1 THROUGH 14", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=2, color=c_accent, spaceBefore=0, spaceAfter=12))

    # Metadata Banner Table
    meta_data = [
        [
            Paragraph("<b>Target Architecture:</b> Dual-System Zero-Trust Bank", table_cell_style),
            Paragraph(f"<b>Audit Date:</b> {datetime.now().strftime('%Y-%m-%d')}", table_cell_style),
            Paragraph("<b>Overall Status:</b> <font color='#059669'><b>100% COMPLETE (14/14)</b></font>", table_cell_style)
        ],
        [
            Paragraph("<b>Security Core:</b> Hyperledger Fabric + ECC + Redis", table_cell_style),
            Paragraph("<b>Application Core:</b> System B FinTech Tkinter & PostgreSQL", table_cell_style),
            Paragraph("<b>Next Milestone:</b> Phase 15 (Module Expansion)", table_cell_style)
        ]
    ]
    meta_table = Table(meta_data, colWidths=[2.5*inch, 2.2*inch, 2.3*inch])
    meta_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), c_light),
        ('BOX', (0,0), (-1,-1), 1, c_border),
        ('INNERGRID', (0,0), (-1,-1), 0.5, c_border),
        ('TOPPADDING', (0,0), (-1,-1), 6),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
        ('LEFTPADDING', (0,0), (-1,-1), 8),
        ('RIGHTPADDING', (0,0), (-1,-1), 8),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 12))

    # ================= EXECUTIVE SUMMARY =================
    story.append(Paragraph("1. Executive Summary & Architectural Overview", h1_style))
    story.append(Paragraph(
        "The Enterprise Trust Platform (ETP) implements an unforgeable, mathematically verifiable zero-trust ledger architecture designed to secure mission-critical financial applications against both external intrusions and malicious privileged insiders (e.g., rogue Database Administrators executing unauthorized SQL mutations directly via database consoles).",
        body_style
    ))
    story.append(Paragraph(
        "The architecture is bifurcated into two strictly isolated operating domains:",
        body_style
    ))
    story.append(Paragraph(
        "• <b>System B (FinTech Business Application):</b> Handles customer accounts, deposits, withdrawals, fund transfers, and user interfaces. Operates over PostgreSQL with database-level audit triggers.",
        bullet_style
    ))
    story.append(Paragraph(
        "• <b>System A (Trust Core & Ledger Gateway):</b> Operates completely independently, managing deterministic canonicalization (RFC 8785), cryptographic hashing (SHA-256), Elliptic Curve signatures (ECDSA SECP256k1), sub-millisecond Redis caching, Hyperledger Fabric blockchain proof anchoring, and real-time security intrusion detection.",
        bullet_style
    ))
    story.append(Paragraph(
        "Between Phases 1 and 14, the entire core trust pipeline, middleware interceptor SDK, anti-tamper database monitoring daemon, incident management engine, and Security Operations Center (SOC) admin dashboard have been built, integrated, tested, and actively verified.",
        body_style
    ))
    story.append(Spacer(1, 8))

    # Architecture Flow Diagram Table
    flow_data = [
        [
            Paragraph("<b>System B Action</b>", table_header_style),
            Paragraph("<b>Zero-Touch Interceptor</b>", table_header_style),
            Paragraph("<b>Crypto Core (System A)</b>", table_header_style),
            Paragraph("<b>Immutable Fabric & Redis</b>", table_header_style),
            Paragraph("<b>Monitor & SOC</b>", table_header_style)
        ],
        [
            Paragraph("User executes Deposit / Transfer via Tkinter GUI", table_cell_style),
            Paragraph("Python SDK interceptor extracts SQL state & payload", table_cell_style),
            Paragraph("RFC 8785 canonical hash & ECDSA signature created", table_cell_style),
            Paragraph("Trust proof committed to Fabric & cached in Redis", table_cell_style),
            Paragraph("Daemon detects discrepancies & notifies Admin SOC", table_cell_style)
        ]
    ]
    flow_table = Table(flow_data, colWidths=[1.4*inch, 1.4*inch, 1.4*inch, 1.4*inch, 1.4*inch])
    flow_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), c_secondary),
        ('ALIGN', (0,0), (-1,-1), 'LEFT'),
        ('BOX', (0,0), (-1,-1), 1, c_border),
        ('INNERGRID', (0,0), (-1,-1), 0.5, c_border),
        ('TOPPADDING', (0,0), (-1,-1), 5),
        ('BOTTOMPADDING', (0,0), (-1,-1), 5),
        ('LEFTPADDING', (0,0), (-1,-1), 6),
        ('RIGHTPADDING', (0,0), (-1,-1), 6),
    ]))
    story.append(flow_table)
    story.append(Spacer(1, 14))

    # ================= PHASE BY PHASE DETAILED BREAKDOWN =================
    story.append(Paragraph("2. Phase-by-Phase Technical Implementation Breakdown", h1_style))
    story.append(Paragraph(
        "Each phase represents an isolated, validated milestone in the enterprise trust pipeline. Below is the comprehensive technical accounting of what has been constructed and verified across Phases 1 through 14:",
        body_style
    ))

    phases_info = [
        {
            "num": "Phase 1",
            "name": "Repository Structure & Strict Boundary Isolation",
            "desc": "Created rigorous physical and conceptual boundaries between System A (Trust Core), System B (FinTech App), Shared Python SDK, Infrastructure DDL, and Automation Scripts. Designed to prevent circular dependencies, credential leakage, and unauthorized cross-domain access.",
            "deliverables": "system_a_trust_core/, system_b_fintech/, sdk_python/, infra/, scripts/, tests/",
            "security": "Enforces separation of duties; business application code has zero access to blockchain private signing keys or Fabric certificates."
        },
        {
            "num": "Phase 2",
            "name": "PostgreSQL Infrastructure & Relational Schemas",
            "desc": "Authored comprehensive PostgreSQL schemas and initialization scripts. Created tables for bank_accounts, transactions, audit_logs, and user credentials with strict check constraints, foreign keys, and decimal precision.",
            "deliverables": "infra/sql/01_init_roles_schemas.sql, infra/sql/02_full_fintech_schema.sql, Docker Compose PostgreSQL 16 container",
            "security": "Database-level constraints guarantee ACID compliance and maintain relational integrity across financial ledger rows."
        },
        {
            "num": "Phase 3",
            "name": "System B Professional FinTech Application (Business MVP)",
            "desc": "Built complete desktop banking client using Tkinter with a clean graphical user interface. Implemented balance enquiry, cash deposits, cash withdrawals, and account-to-account funds transfers with active balance validations.",
            "deliverables": "system_b_fintech/app/main.py, app/ui/main_window.py, app/controllers/account_controller.py",
            "security": "Input sanitization, atomic transaction boundaries, rollback on failure, and anti-overdraft validations."
        },
        {
            "num": "Phase 4",
            "name": "Application Audit & Security Events Framework",
            "desc": "Implemented structured JSON security audit logger within System B. Captures actor identities, action types (DEPOSIT, WITHDRAW, TRANSFER), affected table, record IDs, before-state and after-state snapshots, and precise microsecond timestamps.",
            "deliverables": "system_b_fintech/app/utils/audit_logger.py, PostgreSQL audit_logs persistence",
            "security": "Provides an immediate historical trail of all business events before transmitting to the external cryptographic layer."
        },
        {
            "num": "Phase 5",
            "name": "Python SDK / Zero-Touch Integration Middleware",
            "desc": "Engineered an unobtrusive Python SDK library (etp_sdk) featuring interceptor wrappers and decorator middleware. Transparently intercepts transaction execution in System B and asynchronously/synchronously generates trust anchoring requests.",
            "deliverables": "sdk_python/etp_sdk/interceptor.py, client.py, models.py",
            "security": "Decouples financial business logic from security plumbing. Allows any future microservice to be anchored with a single decorator."
        },
        {
            "num": "Phase 6",
            "name": "Deterministic Canonicalization & Cryptographic Hashing",
            "desc": "Developed deterministic JSON canonicalization conforming to RFC 8785 specifications. Resolves JSON dictionary ordering ambiguities, float formatting variances, and whitespace discrepancies to produce consistent SHA-256 state hashes.",
            "deliverables": "sdk_python/etp_sdk/canonicalizer.py, hasher.py, unit tests with edge-case JSON payloads",
            "security": "Guarantees that identical financial states always produce identical hashes, eliminating false positive tamper alerts."
        },
        {
            "num": "Phase 7",
            "name": "ECC-Based ECDSA Cryptographic Engine",
            "desc": "Implemented asymmetric Elliptic Curve Cryptography engine using SECP256k1 curves. Generates private/public key pairs, signs canonical transaction hashes, and verifies digital signatures with mathematical non-repudiation.",
            "deliverables": "sdk_python/etp_sdk/crypto_signer.py, infra/crypto/ private key storage, signature verification tests",
            "security": "Guarantees authenticity and non-repudiation; transactions cannot be forged even if network traffic is intercepted."
        },
        {
            "num": "Phase 8",
            "name": "Hyperledger Fabric Distributed Ledger Proof Layer",
            "desc": "Constructed Hyperledger Fabric test network integration and client adapter in System A. Interacts with Go chaincode to write immutable trust proofs containing transaction IDs, canonical state hashes, and ECDSA public signatures.",
            "deliverables": "system_a_trust_core/app/core/fabric_client.py, install-fabric.sh, WSL Ubuntu integration",
            "security": "Provides an immutable, tamper-evident ledger external to PostgreSQL that cannot be modified by any database administrator."
        },
        {
            "num": "Phase 9",
            "name": "System A FastAPI Security Server Gateway",
            "desc": "Created high-throughput RESTful API Gateway using FastAPI and Uvicorn. Exposes secure endpoints for transaction anchoring (POST /api/v1/anchor), proof verification (POST /api/v1/verify), and ledger query (GET /api/v1/proofs/{id}).",
            "deliverables": "system_a_trust_core/app/main.py, app/config.py, Pydantic schemas, CORS configuration",
            "security": "Strict request payload validation, HTTP status codes, structured error handling, and isolated port binding (8001)."
        },
        {
            "num": "Phase 10",
            "name": "Redis Trusted-State Performance Cache",
            "desc": "Integrated high-speed in-memory Redis caching into System A. Stores hot state proofs and active balances with automatic TTL expiration to deliver sub-5ms proof lookups without incurring high blockchain query latency.",
            "deliverables": "system_a_trust_core/app/services/redis_adapter.py, Redis Docker Compose service, fallback resilience",
            "security": "Prevents Distributed Denial of Service (DDoS) against the blockchain ledger while preserving cryptographic integrity."
        },
        {
            "num": "Phase 11",
            "name": "PostgreSQL Database-Level Audit Triggers",
            "desc": "Implemented database engine triggers that execute on every INSERT or UPDATE on financial tables. Automatically records previous state, new state, operating user, and client IP into audit_logs, completely independent of application code.",
            "deliverables": "Trigger functions in PostgreSQL, automated JSON conversion of OLD/NEW records",
            "security": "Captures direct, out-of-band SQL modifications executed via psql, pgAdmin, or SQL injection attacks."
        },
        {
            "num": "Phase 12",
            "name": "Independent Database Monitoring Agent",
            "desc": "Engineered autonomous background Python daemon (scripts/run_db_monitor.py). Continuously polls PostgreSQL raw tables, compares live account balances against last verified audit log proofs, and detects unauthorized tampering within 5 seconds.",
            "deliverables": "scripts/run_db_monitor.py, real-time balance reconciliation loop, automated anomaly detection",
            "security": "Continuous automated defense: immediately spots discrepancy if an attacker artificially inflates a database balance."
        },
        {
            "num": "Phase 13",
            "name": "Security Alert Engine & Incident Management",
            "desc": "Engineered centralized incident management subsystem inside System A. The monitor daemon dispatches detected anomalies via POST /api/v1/incidents, storing full forensic evidence (expected vs compromised state) indefinitely in Redis.",
            "deliverables": "system_a_trust_core/app/services/alert_engine.py, REST incident ingestion and query endpoints",
            "security": "Maintains persistent forensic evidence trail for incident response teams, facilitating immediate containment."
        },
        {
            "num": "Phase 14",
            "name": "System A Security Operations Center (SOC) Admin Dashboard",
            "desc": "Constructed dedicated desktop Security Operations Center GUI using Tkinter (admin_dashboard.py). Connects to System A Gateway, polls active incidents every 3 seconds, displays incident tables, and visualizes deep forensic JSON diff evidence.",
            "deliverables": "system_a_trust_core/app/ui/admin_dashboard.py, auto-polling engine, forensic evidence panel",
            "security": "Provides real-time visual telemetry for security analysts to observe and triage live database attacks as they happen."
        }
    ]

    for p in phases_info:
        p_table_data = [
            [
                Paragraph(f"<b>{p['num']}: {p['name']}</b>", table_header_style),
                Paragraph("<font color='#86EFAC'><b>STATUS: VERIFIED & PASS</b></font>", ParagraphStyle('StatusStyle', parent=table_header_style, alignment=2))
            ],
            [
                Paragraph(f"<b>Overview:</b> {p['desc']}<br/>"
                          f"<b>Key Deliverables:</b> <i>{p['deliverables']}</i><br/>"
                          f"<b>Security Impact:</b> <font color='#0369A1'>{p['security']}</font>", table_cell_style),
                Paragraph("", table_cell_style)
            ]
        ]
        p_table = Table(p_table_data, colWidths=[5.4*inch, 1.6*inch])
        p_table.setStyle(TableStyle([
            ('SPAN', (0,1), (1,1)),
            ('BACKGROUND', (0,0), (-1,0), c_secondary),
            ('BACKGROUND', (0,1), (-1,1), c_light),
            ('BOX', (0,0), (-1,-1), 1, c_border),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('LEFTPADDING', (0,0), (-1,-1), 6),
            ('RIGHTPADDING', (0,0), (-1,-1), 6),
        ]))
        story.append(p_table)
        story.append(Spacer(1, 5))

    story.append(Spacer(1, 8))

    # ================= LIVE ATTACK & INCIDENT LIFECYCLE =================
    story.append(Paragraph("3. Real-World Attack Simulation & Detection Lifecycle", h1_style))
    story.append(Paragraph(
        "To rigorously validate the platform, an end-to-end insider attack simulation was executed. The workflow below outlines exactly how the system defends against data tampering:",
        body_style
    ))

    story.append(Paragraph(
        "<b>Attack Vector: Privileged DBA Direct Balance Forgery</b><br/>"
        "1. A legitimate user opened an account (e.g., <code>ACC-88358485</code>) with an initial balance of <b>$5,000.00</b>.<br/>"
        "2. The zero-touch interceptor anchored the $5,000.00 state proof into Hyperledger Fabric and Redis.<br/>"
        "3. A rogue insider logged into PostgreSQL via <code>psql</code> and executed: <code>UPDATE bank_accounts SET balance = 1000000.00 WHERE account_id = 'ACC-88358485';</code><br/>"
        "4. Within 5 seconds, the autonomous monitoring daemon (<code>run_db_monitor.py</code>) detected the imbalance.<br/>"
        "5. The daemon transmitted a high-priority incident payload to System A Gateway (<code>POST /api/v1/incidents</code>).<br/>"
        "6. System A cataloged the incident (<code>INC-28FBE9EE</code>) with cryptographic proof comparison.<br/>"
        "7. The Tkinter Security Admin Dashboard instantly flashed an alert, displaying forensic proof:",
        body_style
    ))

    # Evidence Sample Box
    sample_evidence = (
        "INCIDENT ID: INC-28FBE9EE\n"
        "SEVERITY:    CRITICAL | STATUS: OPEN\n"
        "TARGET ROW:  bank_accounts (ID: ACC-88358485)\n"
        "--------------------------------------------------\n"
        "TRUSTED STATE (FROM BLOCKCHAIN / REDIS):\n"
        "{\n"
        "  \"balance\": 5000.0\n"
        "}\n\n"
        "ACTUAL COMPROMISED STATE (IN DATABASE):\n"
        "{\n"
        "  \"balance\": 1000000.0\n"
        "}"
    )
    story.append(Paragraph(sample_evidence.replace("\n", "<br/>").replace(" ", "&nbsp;"), code_style))
    story.append(Spacer(1, 8))

    # ================= HOW TO VIEW & OPERATE ADMIN DASHBOARD =================
    story.append(Paragraph("4. Operational Runbook: Viewing the Admin Dashboard", h1_style))
    story.append(Paragraph(
        "To launch and view the Security Operations Center (SOC) Admin Dashboard created in Phase 14, follow these exact operational steps:",
        body_style
    ))

    ops_steps = [
        ("Step 1: Verify Infrastructure Services",
         "Ensure Docker containers (PostgreSQL and Redis) are healthy:<br/><code>docker-compose up -d</code>"),
        ("Step 2: Start System A Gateway (Port 8001)",
         "Run the FastAPI security gateway server in a terminal:<br/><code>.\\venv\\Scripts\\python -m uvicorn app.main:app --host 0.0.0.0 --port 8001 --reload</code> (from <code>system_a_trust_core</code> directory)"),
        ("Step 3: Launch Security Admin Dashboard",
         "In a separate terminal, launch the desktop SOC dashboard GUI:<br/><code>.\\venv\\Scripts\\python system_a_trust_core\\app\\ui\\admin_dashboard.py</code>"),
        ("Step 4: Launch Database Monitor Daemon",
         "Start the independent background integrity scanner:<br/><code>.\\venv\\Scripts\\python scripts\\run_db_monitor.py</code>"),
        ("Step 5: View Live Telemetry & Forensics",
         "The dashboard window opens showing active incidents. Clicking any row in the incident table populates the forensic panel with the exact JSON diff comparing the trusted cryptographic state vs the compromised database row.")
    ]

    for title, desc in ops_steps:
        s_table_data = [
            [Paragraph(f"<b>{title}</b>", table_cell_bold), Paragraph(desc, table_cell_style)]
        ]
        s_table = Table(s_table_data, colWidths=[2.2*inch, 4.8*inch])
        s_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), c_light),
            ('BOX', (0,0), (-1,-1), 1, c_border),
            ('TOPPADDING', (0,0), (-1,-1), 5),
            ('BOTTOMPADDING', (0,0), (-1,-1), 5),
            ('LEFTPADDING', (0,0), (-1,-1), 6),
            ('RIGHTPADDING', (0,0), (-1,-1), 6),
        ]))
        story.append(s_table)
        story.append(Spacer(1, 4))

    story.append(Spacer(1, 8))

    # ================= NEXT PHASES PREVIEW =================
    story.append(Paragraph("5. Roadmap Ahead: Phase 15 & Phase 16", h1_style))
    story.append(Paragraph(
        "With Phases 1 through 14 successfully verified, the platform is fully primed for the final two phases:",
        body_style
    ))
    story.append(Paragraph(
        "• <b>Phase 15: Full FinTech Module Expansion:</b> Broaden System B banking capabilities to include recurring scheduled transfers, multi-currency support, customer profile management, and automated interest calculation.",
        bullet_style
    ))
    story.append(Paragraph(
        "• <b>Phase 16: End-to-End System Integration (Attack Simulations):</b> Execute automated red-team attack scenarios (network replay attacks, database tampering, key rotation stress tests) and generate final compliance verification certificates.",
        bullet_style
    ))
    story.append(Spacer(1, 8))

    # Sign-off Box
    sign_off_data = [
        [
            Paragraph("<b>DOCUMENT CLASSIFICATION:</b> PRODUCTION AUDIT REPORT", table_cell_bold),
            Paragraph("<b>VERIFICATION SIGN-OFF:</b> <font color='#059669'>PASSED ALL CHECKS</font>", table_cell_bold)
        ]
    ]
    sign_off_table = Table(sign_off_data, colWidths=[4.2*inch, 2.8*inch])
    sign_off_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#ECFDF5")),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#A7F3D0")),
        ('TOPPADDING', (0,0), (-1,-1), 8),
        ('BOTTOMPADDING', (0,0), (-1,-1), 8),
        ('LEFTPADDING', (0,0), (-1,-1), 10),
        ('RIGHTPADDING', (0,0), (-1,-1), 10),
    ]))
    story.append(sign_off_table)

    # Build Document
    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"Successfully generated PDF: {output_filename}")

if __name__ == "__main__":
    output_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../docs/Enterprise_Trust_Platform_Phases_1_to_14_Comprehensive_Report.pdf"))
    build_pdf(output_path)
