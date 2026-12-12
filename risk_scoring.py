"""
risk_scoring.py
---------------
Risk scoring and classification engine for Email Risk Analyzer.

Evaluates header spoofing cues, SPF/DKIM/DMARC outcomes, URL threats,
urgent keywords, and risky attachments to produce a 0-100 risk score,
a clear classification (LOW RISK / MEDIUM RISK / HIGH RISK), itemized
reasons, and actionable security recommendations.
"""

from __future__ import annotations

from typing import Any


def classify_risk(score: int) -> str:
    """Map a 0-100 numeric score to LOW RISK, MEDIUM RISK, or HIGH RISK."""
    if score >= 65:
        return "HIGH RISK"
    if score >= 30:
        return "MEDIUM RISK"
    return "LOW RISK"


def _build_recommendation(risk_level: str, findings: list[dict[str, Any]]) -> str:
    """Generate a tailored final security recommendation for the audit report."""
    has_auth_fail = any(f["category"] == "Authentication" for f in findings)
    has_bad_url = any(f["category"] == "Suspicious Links" for f in findings)
    has_bad_attach = any(f["category"] == "Attachments" for f in findings)

    if risk_level == "HIGH RISK":
        actions = [
            "Do NOT click any links, reply to the sender, or open any attachments.",
            "Report this message as phishing to your IT/Security team and delete it from your inbox.",
        ]
        if has_auth_fail:
            actions.append("Sender authentication (SPF/DKIM/DMARC) failed, strongly indicating spoofing.")
        if has_bad_attach:
            actions.append("Treat referenced or attached files as potentially malicious payloads.")
        return " ".join(actions)

    if risk_level == "MEDIUM RISK":
        actions = [
            "Treat this email with caution and verify the sender through an independent, trusted channel.",
            "Avoid clicking embedded links directly; navigate manually to the official website instead.",
        ]
        if has_bad_url:
            actions.append("Inspect all URLs carefully before taking any action.")
        return " ".join(actions)

    return (
        "No significant phishing indicators were detected. Standard email hygiene still applies: "
        "confirm unexpected requests or attachments before acting."
    )


def calculate_risk_score(analysis: dict[str, Any]) -> dict[str, Any]:
    """
    Compute a transparent 0-100 risk score and detailed findings breakdown
    from the output of `email_analyzer.analyze_email_bytes`.
    """
    headers = analysis["headers"]
    body = analysis["body"]
    auth = headers["authentication"]

    findings: list[dict[str, Any]] = []
    score = 0

    def add_finding(category: str, severity: str, points: int, title: str, explanation: str) -> None:
        nonlocal score
        score += points
        findings.append({
            "category": category,
            "severity": severity,
            "points": points,
            "title": title,
            "explanation": explanation,
        })

    # 1. Authentication checks (only penalize explicit FAIL/SOFTFAIL; UNKNOWN adds 0)
    auth_penalties = {
        "spf": {"FAIL": 14, "SOFTFAIL": 8, "PERMERROR": 5},
        "dkim": {"FAIL": 14, "PERMERROR": 5},
        "dmarc": {"FAIL": 18, "PERMERROR": 5},
    }
    for proto in ("spf", "dkim", "dmarc"):
        status = auth[proto]["status"]
        pts = auth_penalties[proto].get(status, 0)
        if pts > 0:
            add_finding(
                "Authentication",
                "HIGH" if status == "FAIL" else "MEDIUM",
                pts,
                f"{proto.upper()} Authentication {status}",
                auth[proto]["detail"],
            )

    # 2. Header & Spoofing checks
    if headers["display_name_spoof"]:
        add_finding(
            "Sender & Headers",
            "HIGH",
            18,
            "Display Name Spoofing Detected",
            headers["display_name_reason"],
        )

    if headers["return_path_mismatch"]:
        add_finding(
            "Sender & Headers",
            "MEDIUM",
            10,
            "Return-Path Domain Mismatch",
            (
                f"Return-Path domain '{headers['return_path_domain']}' differs from "
                f"From domain '{headers['from_domain']}'."
            ),
        )

    if headers["reply_to_mismatch"]:
        add_finding(
            "Sender & Headers",
            "MEDIUM",
            12,
            "Reply-To Domain Mismatch",
            (
                f"Replies are routed to '{headers['reply_to_domain']}' instead of "
                f"the sender domain '{headers['from_domain']}'."
            ),
        )

    if headers["sender_domain_flags"]:
        add_finding(
            "Sender & Headers",
            "HIGH",
            14,
            "Suspicious Sender Domain",
            f"Sender domain '{headers['from_domain']}' flagged: " + "; ".join(headers["sender_domain_flags"]),
        )

    # 3. Suspicious URL checks (capped so one category does not distort the scale)
    url_points = 0
    for url_info in body["urls"]:
        if not url_info["is_suspicious"]:
            continue
        pts = 0
        if url_info["is_misleading"]:
            pts += 18
        if url_info["is_ip_url"]:
            pts += 18
        if any("typosquatted" in f.lower() or "impersonates" in f.lower() for f in url_info["flags"]):
            pts += 15
        if any("shortener" in f.lower() or "high-risk tld" in f.lower() for f in url_info["flags"]):
            pts += 10
        if any("unencrypted http" in f.lower() or "userinfo" in f.lower() for f in url_info["flags"]):
            pts += 8
        pts = min(max(pts, 8), 15)
        remaining = max(0, 35 - url_points)
        applied = min(pts, remaining)
        url_points += applied
        if applied > 0 or len(body["urls"]) <= 5:
            add_finding(
                "Suspicious Links",
                "HIGH" if pts >= 15 else "MEDIUM",
                applied,
                f"Suspicious URL: {url_info['defanged_url']}",
                "; ".join(url_info["flags"]),
            )

    # 4. Urgent / Social Engineering Keyword checks (capped at 20 points)
    keyword_matches = body["keyword_matches"]
    if keyword_matches:
        kw_points = min(20, len(keyword_matches) * 5)
        matched_names = ", ".join(f"\"{k['indicator']}\"" for k in keyword_matches)
        add_finding(
            "Social Engineering",
            "MEDIUM" if len(keyword_matches) < 3 else "HIGH",
            kw_points,
            f"Urgent / Threatening Language ({len(keyword_matches)} indicators)",
            f"Detected high-pressure phishing phrases: {matched_names}.",
        )

    # 5. Suspicious Attachment checks (capped at 22 points)
    attach_points = 0
    for att in body["attachments"]:
        if att["risk"] == "HIGH":
            pts = 18
        elif att["risk"] == "MEDIUM":
            pts = 10
        else:
            pts = 0
        remaining = max(0, 22 - attach_points)
        applied = min(pts, remaining)
        attach_points += applied
        if applied > 0:
            add_finding(
                "Attachments",
                att["risk"],
                applied,
                f"Risky Attachment ({att['filename']})",
                f"File '{att['filename']}' ({att['source']}) uses potentially dangerous extension '{att['extension']}'.",
            )

    final_score = max(0, min(100, score))
    risk_level = classify_risk(final_score)
    recommendation = _build_recommendation(risk_level, findings)

    # Informational notes when authentication headers are absent (never penalized)
    notes: list[str] = []
    unknown_auth = [p.upper() for p in ("spf", "dkim", "dmarc") if auth[p]["status"] == "UNKNOWN"]
    if unknown_auth:
        notes.append(
            f"Authentication headers for {', '.join(unknown_auth)} were missing and recorded as UNKNOWN (not treated as failed)."
        )

    if not findings:
        summary = "No phishing, spoofing, or malicious content indicators were detected in this email."
    else:
        top_titles = ", ".join(f["title"] for f in findings[:3])
        summary = (
            f"Classified as {risk_level} ({final_score}/100) based on {len(findings)} detected "
            f"security indicator(s), including: {top_titles}."
        )

    return {
        "score": final_score,
        "risk_level": risk_level,
        "findings": findings,
        "notes": notes,
        "summary": summary,
        "recommendation": recommendation,
    }


def evaluate_email(analysis: dict[str, Any]) -> dict[str, Any]:
    """Convenience wrapper combining raw analysis and risk scoring into one dictionary."""
    scoring = calculate_risk_score(analysis)
    return {
        **analysis,
        "risk": scoring,
    }
