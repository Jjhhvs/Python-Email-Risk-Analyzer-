# Email Risk Analyzer

A beginner-friendly Python cybersecurity project that inspects email headers, authentication records, URLs, social-engineering keywords, and attachment indicators to detect phishing and email spoofing threats.

---

## Features

1. **Email Header Analysis (`email.parser`)**
   - Parses raw `.eml` and `.txt` emails safely without opening links or executing attachments.
   - Extracts `From`, `Reply-To`, `Return-Path`, `Subject`, `Date`, and `Received` routing hops.
   - Detects display-name spoofing, `Reply-To` / `Return-Path` domain mismatches, and suspicious or lookalike sender domains.
   - Evaluates **SPF**, **DKIM**, and **DMARC** headers — and explicitly marks missing authentication data as **`UNKNOWN`** instead of falsely assuming failure.

2. **Email Body & Threat Analysis (`re` + `html.parser`)**
   - Extracts plain-text and HTML links, displaying all URLs in **defanged** (`hxxp://`) format.
   - Detects misleading `<a href="...">` links where anchor text hides a different destination domain, raw IP links, URL shorteners, and lookalike domains.
   - Scans for urgent/threatening social-engineering phrases (`"Verify immediately"`, `"Your account is blocked"`, `"You won a prize"`, `"Click here"`, `"Urgent action required"`, etc.).
   - Flags dangerous attachment extensions (`.docm`, `.exe`, `.bat`, `.vbs`, `.zip`, `.html`, etc.) in both MIME headers and body text.

3. **Transparent Risk Scoring (`0–100`)**
   - `0 – 29`: **LOW RISK**
   - `30 – 64`: **MEDIUM RISK**
   - `65 – 100`: **HIGH RISK**
   - Provides itemized point deductions, plain-English explanations, and a final security recommendation.

4. **PDF Security Audit Report (`reportlab`)**
   - Generates a formatted PDF Security Audit Report saved in `reports/` and downloadable directly from the UI.

5. **Clean Web UI & CLI**
   - Drag-and-drop or browse to upload `.eml` / `.txt` files, test built-in samples, or paste raw email text.
   - Also supports terminal/CLI execution for quick batch inspection.

---

## Project Structure

```text
Email-Risk-Analyzer/
│
├── main.py                # Local Web UI (http.server) & CLI entry point
├── email_analyzer.py      # Email header, auth (SPF/DKIM/DMARC), URL, keyword & attachment parser
├── risk_scoring.py        # 0-100 risk score calculator, classification & recommendations
├── report_generator.py    # ReportLab PDF Security Audit Report generator
├── requirements.txt       # Python dependencies (reportlab)
├── README.md              # Project documentation & Windows setup guide
├── sample_emails/
│   ├── phishing_email.eml # Realistic safe phishing test fixture
│   └── genuine_email.eml  # Legitimate email test fixture
└── reports/               # Generated PDF security audit reports
```

---

## How to Run on Windows (Step-by-Step)

1. **Open Command Prompt or PowerShell** and navigate into the project folder:
   ```powershell
   cd Email-Risk-Analyzer
   ```

2. **(Optional, recommended) Create and activate a virtual environment:**
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```

3. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

4. **Launch the Web Dashboard:**
   ```powershell
   python main.py
   ```
   Your browser will open automatically at `http://127.0.0.1:8050`.
   - Click **Analyze Phishing Sample** or **Analyze Genuine Sample**, or upload your own `.eml` / `.txt` file.
   - Click **Generate & Download PDF Report** to save and download the Security Audit Report.

5. **Optional — Run from Command Line (CLI Mode):**
   ```powershell
   python main.py --analyze sample_emails/phishing_email.eml --pdf
   python main.py --analyze sample_emails/genuine_email.eml --pdf
   ```
   Generated PDF files are saved inside the `reports/` directory.

---

## Security & Safety Note

This tool performs **100% passive static inspection**. It never fetches URLs, renders remote images, or saves/executes email attachments.
