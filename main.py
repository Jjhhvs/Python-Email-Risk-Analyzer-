"""
main.py
-------
Entry point and beginner-friendly Web + CLI interface for Email Risk Analyzer.

Run without arguments to start the local web dashboard:
    python main.py

Or analyze an email directly from the terminal:
    python main.py --analyze sample_emails/phishing_email.eml --pdf
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import threading
from typing import Any
import webbrowser

from email_analyzer import analyze_email_bytes, analyze_email_file
from report_generator import REPORTLAB_AVAILABLE, generate_pdf_report
from risk_scoring import evaluate_email


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SAMPLE_DIR = os.path.join(BASE_DIR, "sample_emails")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Email Risk Analyzer</title>
  <style>
    :root {
      --bg: #0f172a;
      --surface: #1e293b;
      --surface-alt: #0b1220;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --low: #16a34a;
      --medium: #d97706;
      --high: #dc2626;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
      background: linear-gradient(180deg, #0b1220 0%, #0f172a 100%);
      color: var(--text);
      min-height: 100vh;
      line-height: 1.5;
    }
    .container {
      max-width: 1060px;
      margin: 0 auto;
      padding: 28px 20px 56px;
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
      margin-bottom: 24px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
    }
    h1 {
      margin: 0;
      font-size: 1.65rem;
      letter-spacing: -0.02em;
    }
    .subtitle {
      margin: 4px 0 0;
      color: var(--muted);
      font-size: 0.92rem;
    }
    .pill {
      background: rgba(56, 189, 248, 0.14);
      color: var(--accent);
      border: 1px solid rgba(56, 189, 248, 0.35);
      padding: 6px 12px;
      border-radius: 999px;
      font-size: 0.8rem;
      font-weight: 600;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px;
      margin-bottom: 18px;
      box-shadow: 0 8px 24px rgba(0, 0, 0, 0.25);
    }
    .card h2 {
      margin: 0 0 12px;
      font-size: 1.08rem;
      color: #e2e8f0;
    }
    .upload-zone {
      border: 2px dashed #475569;
      border-radius: 10px;
      padding: 22px;
      text-align: center;
      background: rgba(15, 23, 42, 0.55);
      transition: border-color 0.2s, background 0.2s;
      cursor: pointer;
    }
    .upload-zone.dragover {
      border-color: var(--accent);
      background: rgba(56, 189, 248, 0.08);
    }
    .btn-row {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 14px;
      align-items: center;
    }
    button {
      border: none;
      border-radius: 8px;
      padding: 10px 16px;
      font-size: 0.9rem;
      font-weight: 600;
      cursor: pointer;
      transition: transform 0.08s, opacity 0.15s;
    }
    button:active { transform: translateY(1px); }
    button:disabled { opacity: 0.5; cursor: not-allowed; }
    .btn-primary { background: var(--accent); color: #082f49; }
    .btn-secondary { background: #334155; color: var(--text); }
    .btn-danger { background: rgba(220, 38, 38, 0.2); color: #fca5a5; border: 1px solid rgba(220, 38, 38, 0.45); }
    .btn-safe { background: rgba(22, 163, 74, 0.2); color: #86efac; border: 1px solid rgba(22, 163, 74, 0.45); }
    .btn-pdf { background: #22c55e; color: #052e16; }
    textarea {
      width: 100%;
      min-height: 110px;
      margin-top: 12px;
      background: var(--surface-alt);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px;
      font-family: Consolas, monospace;
      font-size: 0.82rem;
      resize: vertical;
    }
    .hidden { display: none; }
    .score-banner {
      display: grid;
      grid-template-columns: 220px 1fr;
      gap: 18px;
      align-items: center;
    }
    @media (max-width: 700px) {
      .score-banner { grid-template-columns: 1fr; }
    }
    .score-box {
      text-align: center;
      padding: 18px;
      border-radius: 10px;
      color: #fff;
    }
    .risk-LOW { background: linear-gradient(135deg, #15803d, #16a34a); }
    .risk-MEDIUM { background: linear-gradient(135deg, #b45309, #d97706); }
    .risk-HIGH { background: linear-gradient(135deg, #991b1b, #dc2626); }
    .score-num { font-size: 2.2rem; font-weight: 800; line-height: 1.1; }
    .score-label { font-size: 0.92rem; font-weight: 700; letter-spacing: 0.05em; margin-top: 4px; }
    .meter-track {
      height: 10px;
      background: var(--surface-alt);
      border-radius: 999px;
      overflow: hidden;
      margin: 10px 0;
      border: 1px solid var(--border);
    }
    .meter-fill { height: 100%; transition: width 0.35s ease; }
    .auth-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 12px;
    }
    @media (max-width: 700px) {
      .auth-grid { grid-template-columns: 1fr; }
    }
    .auth-card {
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
    }
    .auth-status {
      display: inline-block;
      padding: 2px 9px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 700;
      margin-left: 6px;
    }
    .st-PASS { background: rgba(22, 163, 74, 0.22); color: #86efac; }
    .st-FAIL, .st-SOFTFAIL { background: rgba(220, 38, 38, 0.22); color: #fca5a5; }
    .st-UNKNOWN { background: rgba(148, 163, 184, 0.2); color: #cbd5e1; }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.88rem;
    }
    th, td {
      text-align: left;
      padding: 9px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
      word-break: break-word;
    }
    th { color: var(--muted); font-weight: 600; width: 150px; }
    .finding-item {
      background: var(--surface-alt);
      border-left: 4px solid var(--medium);
      padding: 11px 14px;
      border-radius: 6px;
      margin-bottom: 10px;
    }
    .finding-HIGH { border-left-color: var(--high); }
    .finding-MEDIUM { border-left-color: var(--medium); }
    .muted { color: var(--muted); font-size: 0.86rem; }
    .status-msg { margin-top: 10px; font-size: 0.88rem; color: var(--accent); }
    code {
      background: rgba(15, 23, 42, 0.8);
      padding: 2px 6px;
      border-radius: 4px;
      font-size: 0.83rem;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Email Risk Analyzer</h1>
        <p class="subtitle">Static Phishing, Spoofing, Authentication &amp; Threat Inspection Dashboard</p>
      </div>
      <span class="pill">Passive Inspection Only &bull; Links Never Opened</span>
    </header>

    <section class="card">
      <h2>1. Select or Upload an Email (.eml or .txt)</h2>
      <div id="dropZone" class="upload-zone">
        <p style="margin:0 0 8px;"><strong>Drag &amp; drop an .eml or .txt file here</strong> or click to browse</p>
        <input id="fileInput" type="file" accept=".eml,.txt" class="hidden" />
        <button type="button" class="btn-primary" id="browseBtn">Choose Email File</button>
      </div>

      <div class="btn-row">
        <span class="muted">Quick Test Samples:</span>
        <button type="button" class="btn-danger" data-sample="phishing_email.eml">Analyze Phishing Sample</button>
        <button type="button" class="btn-safe" data-sample="genuine_email.eml">Analyze Genuine Sample</button>
        <button type="button" class="btn-secondary" id="togglePasteBtn">Paste Raw Email Text</button>
      </div>

      <div id="pasteBox" class="hidden">
        <textarea id="rawTextInput" placeholder="Paste raw email headers and body here (.eml or .txt format)..."></textarea>
        <div class="btn-row">
          <button type="button" class="btn-primary" id="analyzeTextBtn">Analyze Pasted Text</button>
        </div>
      </div>

      <div id="statusMsg" class="status-msg"></div>
    </section>

    <section id="resultsSection" class="hidden">
      <div class="card">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:14px;">
          <h2 style="margin:0;">2. Risk Score &amp; Security Verdict (<span id="analyzedFileName"></span>)</h2>
          <button type="button" class="btn-pdf" id="downloadPdfBtn">Generate &amp; Download PDF Report</button>
        </div>
        <div class="score-banner">
          <div id="scoreBox" class="score-box risk-LOW">
            <div class="score-num" id="scoreValue">0 / 100</div>
            <div class="score-label" id="riskLevelLabel">LOW RISK</div>
          </div>
          <div>
            <div class="meter-track"><div id="meterFill" class="meter-fill"></div></div>
            <p id="summaryText" style="margin:6px 0 8px;"></p>
            <p style="margin:0;"><strong>Recommendation:</strong> <span id="recommendationText"></span></p>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>3. Email Authentication (SPF, DKIM, DMARC)</h2>
        <div class="auth-grid" id="authGrid"></div>
        <p id="authNotes" class="muted" style="margin:10px 0 0;"></p>
      </div>

      <div class="card">
        <h2>4. Header &amp; Spoofing Inspection</h2>
        <table id="headerTable"></table>
      </div>

      <div class="card">
        <h2>5. Detected Threats &amp; Explanations</h2>
        <div id="findingsList"></div>
      </div>

      <div class="card">
        <h2>6. Extracted URLs (Defanged) &amp; Attachments</h2>
        <div id="urlsContainer"></div>
        <div id="attachmentsContainer" style="margin-top:14px;"></div>
      </div>
    </section>
  </div>

  <script>
    let currentAnalysis = null;

    const dropZone = document.getElementById("dropZone");
    const fileInput = document.getElementById("fileInput");
    const browseBtn = document.getElementById("browseBtn");
    const statusMsg = document.getElementById("statusMsg");
    const pasteBox = document.getElementById("pasteBox");

    function escapeHtml(text) {
      const div = document.createElement("div");
      div.textContent = text == null ? "" : String(text);
      return div.innerHTML;
    }

    browseBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      fileInput.click();
    });
    dropZone.addEventListener("click", () => fileInput.click());

    dropZone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropZone.classList.add("dragover");
    });
    dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
    dropZone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropZone.classList.remove("dragover");
      if (e.dataTransfer.files.length > 0) {
        handleFile(e.dataTransfer.files[0]);
      }
    });

    fileInput.addEventListener("change", () => {
      if (fileInput.files.length > 0) {
        handleFile(fileInput.files[0]);
      }
    });

    document.getElementById("togglePasteBtn").addEventListener("click", () => {
      pasteBox.classList.toggle("hidden");
    });

    document.querySelectorAll("[data-sample]").forEach((btn) => {
      btn.addEventListener("click", () => analyzeSample(btn.getAttribute("data-sample")));
    });

    document.getElementById("analyzeTextBtn").addEventListener("click", async () => {
      const rawText = document.getElementById("rawTextInput").value;
      if (!rawText.trim()) {
        statusMsg.textContent = "Please paste email content before analyzing.";
        return;
      }
      await postAnalyze({ filename: "pasted_email.txt", raw_text: rawText });
    });

    function handleFile(file) {
      const lower = file.name.toLowerCase();
      if (!lower.endsWith(".eml") && !lower.endsWith(".txt")) {
        statusMsg.textContent = "Please choose a .eml or .txt file.";
        return;
      }
      const reader = new FileReader();
      reader.onload = async () => {
        const bytes = new Uint8Array(reader.result);
        let binary = "";
        for (let i = 0; i < bytes.length; i++) {
          binary += String.fromCharCode(bytes[i]);
        }
        const contentBase64 = btoa(binary);
        await postAnalyze({ filename: file.name, content_base64: contentBase64 });
      };
      reader.readAsArrayBuffer(file);
    }

    async function analyzeSample(sampleName) {
      await postAnalyze({ sample_name: sampleName });
    }

    async function postAnalyze(payload) {
      statusMsg.textContent = "Analyzing email safely...";
      try {
        const res = await fetch("/api/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (!res.ok) {
          statusMsg.textContent = "Error: " + (data.error || "Analysis failed.");
          return;
        }
        currentAnalysis = data;
        renderResults(data);
        statusMsg.textContent = "Analysis complete for " + data.filename;
      } catch (err) {
        statusMsg.textContent = "Request failed: " + err.message;
      }
    }

    function renderResults(data) {
      document.getElementById("resultsSection").classList.remove("hidden");
      document.getElementById("analyzedFileName").textContent = data.filename;

      const risk = data.risk;
      const headers = data.headers;
      const body = data.body;

      const levelShort = risk.risk_level.split(" ")[0]; // LOW / MEDIUM / HIGH
      const scoreBox = document.getElementById("scoreBox");
      scoreBox.className = "score-box risk-" + levelShort;
      document.getElementById("scoreValue").textContent = risk.score + " / 100";
      document.getElementById("riskLevelLabel").textContent = risk.risk_level;

      const meterFill = document.getElementById("meterFill");
      meterFill.style.width = risk.score + "%";
      meterFill.style.background =
        levelShort === "HIGH" ? "#dc2626" : levelShort === "MEDIUM" ? "#d97706" : "#16a34a";

      document.getElementById("summaryText").textContent = risk.summary;
      document.getElementById("recommendationText").textContent = risk.recommendation;

      // Auth cards
      const authGrid = document.getElementById("authGrid");
      authGrid.innerHTML = ["spf", "dkim", "dmarc"].map((proto) => {
        const item = headers.authentication[proto];
        const cls = item.status === "PASS" ? "st-PASS" : (item.status === "FAIL" || item.status === "SOFTFAIL") ? "st-FAIL" : "st-UNKNOWN";
        return `
          <div class="auth-card">
            <div><strong>${proto.toUpperCase()}</strong><span class="auth-status ${cls}">${escapeHtml(item.status)}</span></div>
            <p class="muted" style="margin:8px 0 0;">${escapeHtml(item.detail)}</p>
          </div>
        `;
      }).join("");
      document.getElementById("authNotes").textContent = (risk.notes || []).join(" ");

      // Headers table
      const rows = [
        ["From", headers.from_raw],
        ["Reply-To", headers.reply_to_raw + (headers.reply_to_mismatch ? "  [MISMATCH]" : "")],
        ["Return-Path", headers.return_path_raw + (headers.return_path_mismatch ? "  [MISMATCH]" : "")],
        ["To", headers.to],
        ["Subject", headers.subject],
        ["Date", headers.date],
        ["Received Hops", `${headers.received_count} hop(s)` + (headers.received_ips.length ? ` (IPs: ${headers.received_ips.join(", ")})` : "")],
      ];
      document.getElementById("headerTable").innerHTML = rows.map(
        ([k, v]) => `<tr><th>${escapeHtml(k)}</th><td>${escapeHtml(v)}</td></tr>`
      ).join("");

      // Findings
      const findingsEl = document.getElementById("findingsList");
      if (!risk.findings.length) {
        findingsEl.innerHTML = `<p class="muted" style="margin:0;">No phishing or spoofing indicators were detected.</p>`;
      } else {
        findingsEl.innerHTML = risk.findings.map((f) => `
          <div class="finding-item finding-${escapeHtml(f.severity)}">
            <div><strong>[${escapeHtml(f.category)}] ${escapeHtml(f.title)}</strong> <span class="muted">(+${f.points} pts &bull; ${escapeHtml(f.severity)})</span></div>
            <div class="muted" style="margin-top:4px;">${escapeHtml(f.explanation)}</div>
          </div>
        `).join("");
      }

      // Defanged URLs (never rendered as clickable links)
      const urlsEl = document.getElementById("urlsContainer");
      if (!body.urls.length) {
        urlsEl.innerHTML = `<p class="muted">No HTTP/HTTPS links detected in the email body.</p>`;
      } else {
        const urlRows = body.urls.map((u) => `
          <tr>
            <td><code>${escapeHtml(u.defanged_url)}</code></td>
            <td><strong>${u.is_suspicious ? "SUSPICIOUS" : "CLEAN"}</strong></td>
            <td>${escapeHtml(u.flags.length ? u.flags.join("; ") : "No suspicious pattern detected")}</td>
          </tr>
        `).join("");
        urlsEl.innerHTML = `<table><tr><th>Defanged URL</th><th>Status</th><th>Details</th></tr>${urlRows}</table>`;
      }

      // Attachments
      const attEl = document.getElementById("attachmentsContainer");
      if (!body.attachments.length) {
        attEl.innerHTML = `<p class="muted" style="margin:0;"><strong>Attachments:</strong> None detected.</p>`;
      } else {
        const items = body.attachments.map(
          (a) => `<li><code>${escapeHtml(a.filename)}</code> — ${escapeHtml(a.source)} (Risk: <strong>${escapeHtml(a.risk)}</strong>)</li>`
        ).join("");
        attEl.innerHTML = `<div><strong>Attachments / File References:</strong><ul style="margin:6px 0 0 18px;">${items}</ul></div>`;
      }
    }

    document.getElementById("downloadPdfBtn").addEventListener("click", async () => {
      if (!currentAnalysis) return;
      statusMsg.textContent = "Generating PDF Security Audit Report...";
      try {
        const res = await fetch("/api/report", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(currentAnalysis),
        });
        if (!res.ok) {
          const err = await res.json();
          statusMsg.textContent = "PDF generation failed: " + (err.error || res.statusText);
          return;
        }
        const blob = await res.blob();
        const savedPath = res.headers.get("X-Report-Filename") || "security_audit_report.pdf";
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = savedPath;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);
        statusMsg.textContent = "PDF report downloaded and saved to reports/" + savedPath;
      } catch (err) {
        statusMsg.textContent = "PDF download failed: " + err.message;
      }
    });
  </script>
</body>
</html>
"""


def _safe_report_filename(source_filename: str) -> str:
    """Create a sanitized timestamped PDF filename inside reports/."""
    stem = os.path.splitext(os.path.basename(source_filename or "email"))[0]
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", stem).strip("_") or "email"
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"audit_report_{cleaned}_{stamp}.pdf"


class EmailAnalyzerHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving the Email Risk Analyzer UI and JSON/PDF APIs."""

    def log_message(self, format: str, *args: Any) -> None:
        # Keep terminal output clean and beginner-friendly
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 10 * 1024 * 1024:
            raise ValueError("Request body is empty or exceeds 10 MB limit.")
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        if self.path in {"/", "/index.html"}:
            body = HTML_PAGE.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok", "reportlab": REPORTLAB_AVAILABLE})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:
        if self.path == "/api/analyze":
            try:
                payload = self._read_json_body()
                sample_name = payload.get("sample_name")
                if sample_name:
                    safe_name = os.path.basename(sample_name)
                    sample_path = os.path.join(SAMPLE_DIR, safe_name)
                    if not os.path.isfile(sample_path):
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Sample '{safe_name}' not found."})
                        return
                    analysis = analyze_email_file(sample_path)
                elif "content_base64" in payload:
                    raw_bytes = base64.b64decode(payload["content_base64"])
                    filename = os.path.basename(payload.get("filename") or "uploaded_email.eml")
                    analysis = analyze_email_bytes(raw_bytes, filename=filename)
                elif "raw_text" in payload:
                    filename = os.path.basename(payload.get("filename") or "pasted_email.txt")
                    analysis = analyze_email_bytes(
                        str(payload["raw_text"]).encode("utf-8", errors="replace"),
                        filename=filename,
                    )
                else:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No email data provided."})
                    return

                evaluated = evaluate_email(analysis)
                self._send_json(HTTPStatus.OK, evaluated)
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if self.path == "/api/report":
            try:
                report_data = self._read_json_body()
                os.makedirs(REPORTS_DIR, exist_ok=True)
                pdf_name = _safe_report_filename(report_data.get("filename", "email"))
                pdf_path = os.path.join(REPORTS_DIR, pdf_name)
                generate_pdf_report(report_data, pdf_path)

                with open(pdf_path, "rb") as fh:
                    pdf_bytes = fh.read()

                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Disposition", f'attachment; filename="{pdf_name}"')
                self.send_header("X-Report-Filename", pdf_name)
                self.send_header("Content-Length", str(len(pdf_bytes)))
                self.end_headers()
                self.wfile.write(pdf_bytes)
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})


def run_cli_analysis(file_path: str, create_pdf: bool = False) -> int:
    """Analyze a single email file in the terminal and optionally save a PDF report."""
    if not os.path.isfile(file_path):
        print(f"[ERROR] File not found: {file_path}")
        return 1

    evaluated = evaluate_email(analyze_email_file(file_path))
    headers = evaluated["headers"]
    auth = headers["authentication"]
    risk = evaluated["risk"]

    print("=" * 68)
    print(f"Email Risk Analyzer — Result for: {evaluated['filename']}")
    print("=" * 68)
    print(f"From        : {headers['from_raw']}")
    print(f"Reply-To    : {headers['reply_to_raw']}")
    print(f"Return-Path : {headers['return_path_raw']}")
    print(f"Subject     : {headers['subject']}")
    print(f"Auth        : SPF={auth['spf']['status']} | DKIM={auth['dkim']['status']} | DMARC={auth['dmarc']['status']}")
    print("-" * 68)
    print(f"Risk Score  : {risk['score']} / 100  ({risk['risk_level']})")
    print(f"Summary     : {risk['summary']}")
    print(f"Action      : {risk['recommendation']}")
    if risk["findings"]:
        print("\nDetected Threats:")
        for idx, f in enumerate(risk["findings"], start=1):
            print(f"  {idx}. [{f['category']}] {f['title']} (+{f['points']} pts)")
            print(f"     {f['explanation']}")

    if create_pdf:
        os.makedirs(REPORTS_DIR, exist_ok=True)
        pdf_name = _safe_report_filename(evaluated["filename"])
        pdf_path = os.path.join(REPORTS_DIR, pdf_name)
        generate_pdf_report(evaluated, pdf_path)
        print(f"\nPDF Report saved to: {pdf_path}")

    return 0


def start_web_server(host: str = "127.0.0.1", port: int = 8050, open_browser: bool = True) -> None:
    """Start the local HTTP dashboard server."""
    server = ThreadingHTTPServer((host, port), EmailAnalyzerHandler)
    url = f"http://{host}:{port}"
    print(f"Email Risk Analyzer is running at {url}")
    print("Press Ctrl+C to stop the server.")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Email Risk Analyzer.")
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Email Risk Analyzer — Phishing & Header Security Scanner")
    parser.add_argument("--analyze", metavar="FILE", help="Analyze an .eml or .txt file in CLI mode")
    parser.add_argument("--pdf", action="store_true", help="Generate a PDF report when using --analyze")
    parser.add_argument("--port", type=int, default=8050, help="Web UI port (default: 8050)")
    parser.add_argument("--no-browser", action="store_true", help="Do not automatically open the browser")
    args = parser.parse_args()

    if args.analyze:
        raise SystemExit(run_cli_analysis(args.analyze, create_pdf=args.pdf))

    start_web_server(port=args.port, open_browser=not args.no_browser)


if __name__ == "__main__":
    main()
