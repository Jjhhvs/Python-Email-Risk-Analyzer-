"""
email_analyzer.py
-----------------
Static email analysis module for Email Risk Analyzer.

Uses Python's built-in `email.parser`, `re`, `html.parser`, `urllib.parse`,
and `ipaddress` modules to safely inspect raw `.eml` and `.txt` emails without
ever opening external URLs or executing/downloading attachments.
"""

from __future__ import annotations

from email import policy
from email.parser import BytesParser, Parser
from email.utils import parseaddr
from html.parser import HTMLParser
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse


# Common suspicious or frequently abused top-level domains in phishing campaigns
SUSPICIOUS_TLDS = {
    "xyz", "top", "ru", "tk", "ml", "ga", "cf", "gq",
    "click", "zip", "work", "cam", "loan", "buzz", "surf", "rest",
}

# Known URL shorteners that hide the final destination
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc",
}

# Well-known brands frequently impersonated in display names or lookalike domains
BRAND_DOMAINS = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
    "google": {"google.com", "gmail.com", "accounts.google.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk"},
    "github": {"github.com"},
    "netflix": {"netflix.com"},
    "chase": {"chase.com"},
    "bank of america": {"bankofamerica.com"},
    "citibank": {"citi.com", "citibank.com"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com"},
}

# Typosquatted / homoglyph brand patterns commonly seen in phishing domains
LOOKALIKE_PATTERNS = [
    (re.compile(r"paypa[1l]|p[a@]ypa[l1]", re.IGNORECASE), "paypal"),
    (re.compile(r"rnicrosoft|micr0soft|micros0ft", re.IGNORECASE), "microsoft"),
    (re.compile(r"g00gle|go0gle|goog1e", re.IGNORECASE), "google"),
    (re.compile(r"amaz0n|arnazon", re.IGNORECASE), "amazon"),
    (re.compile(r"app1e|appie", re.IGNORECASE), "apple"),
    (re.compile(r"faceb00k|netf1ix", re.IGNORECASE), "brand lookalike"),
]

# Urgent, threatening, or social-engineering phrases
URGENT_PHRASES = [
    ("Verify immediately", re.compile(r"\bverify\s+immediately\b", re.IGNORECASE)),
    ("Your account is blocked", re.compile(r"\byour\s+account\s+(?:is|has\s+been)\s+(?:blocked|suspended|locked|disabled)\b", re.IGNORECASE)),
    ("You won a prize", re.compile(r"\byou\s+(?:have\s+)?won\s+(?:a\s+)?prize\b", re.IGNORECASE)),
    ("Click here", re.compile(r"\bclick\s+here\b", re.IGNORECASE)),
    ("Urgent action required", re.compile(r"\b(?:urgent|immediate)\s+action\s+required\b", re.IGNORECASE)),
    ("Confirm your password", re.compile(r"\b(?:confirm|verify|update)\s+your\s+(?:password|credentials|pin|ssn)\b", re.IGNORECASE)),
    ("Account closure threat", re.compile(r"\b(?:permanently\s+frozen|account\s+will\s+be\s+(?:closed|terminated)|within\s+24\s+hours)\b", re.IGNORECASE)),
    ("Unusual login alert", re.compile(r"\bunusual\s+(?:login|sign-in)\s+activity\b", re.IGNORECASE)),
    ("Update payment details", re.compile(r"\bupdate\s+your\s+(?:payment|billing)\b", re.IGNORECASE)),
]

# Dangerous attachment file extensions
HIGH_RISK_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".ps1", ".hta", ".msi", ".iso", ".img", ".lnk", ".jar",
    ".docm", ".xlsm", ".pptm", ".html", ".htm",
}
MEDIUM_RISK_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar"}

# Regex to find HTTP/HTTPS URLs in plain text
URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)

# Regex to find filenames with risky extensions mentioned in body text
MENTIONED_FILE_REGEX = re.compile(
    r"\b([A-Za-z0-9_.\-]{1,60}\.(?:exe|scr|bat|cmd|vbs|js|ps1|hta|msi|iso|img|lnk|jar|docm|xlsm|pptm|zip|rar|7z|html|htm))\b",
    re.IGNORECASE,
)


class _SimpleHTMLInspector(HTMLParser):
    """Safely extracts visible text and <a href> links from HTML email bodies."""

    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self.text_parts: list[str] = []
        self.links: list[tuple[str, str]] = []
        self._current_href: str | None = None
        self._current_anchor_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in {"script", "style"}:
            self._skip_depth += 1
        elif tag_lower == "a":
            attr_dict = dict(attrs)
            href = (attr_dict.get("href") or "").strip()
            self._current_href = href
            self._current_anchor_parts = []

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower in {"script", "style"} and self._skip_depth > 0:
            self._skip_depth -= 1
        elif tag_lower == "a" and self._current_href is not None:
            anchor_text = " ".join("".join(self._current_anchor_parts).split())
            self.links.append((self._current_href, anchor_text))
            self._current_href = None
            self._current_anchor_parts = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        self.text_parts.append(data)
        if self._current_href is not None:
            self._current_anchor_parts.append(data)


def defang_url(url: str) -> str:
    """Return a non-clickable representation of a URL for safe display/reports."""
    defanged = re.sub(r"^http", "hxxp", url, flags=re.IGNORECASE)
    return defanged.replace(".", "[.]", 1)


def _extract_domain(email_address: str) -> str:
    """Extract lowercase domain part from an email address."""
    if "@" not in email_address:
        return ""
    return email_address.split("@", 1)[1].strip().lower().strip(">")


def _root_domain(domain: str) -> str:
    """Approximate organizational domain (last two labels, handling common 2-part ccTLDs)."""
    clean = domain.lower().strip(".")
    parts = clean.split(".")
    if len(parts) <= 2:
        return clean
    if parts[-1] in {"uk", "in", "au", "jp"} and parts[-2] in {"co", "org", "ac", "gov"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _domains_align(domain_a: str, domain_b: str) -> bool:
    """Return True if two domains share the same root organizational domain."""
    if not domain_a or not domain_b:
        return False
    return _root_domain(domain_a) == _root_domain(domain_b)


def _is_ip_address(host: str) -> bool:
    """Return True if the given hostname is a raw IPv4 or IPv6 literal."""
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _inspect_domain_flags(domain: str) -> list[str]:
    """Check a domain name for suspicious TLDs, punycode, or brand typosquatting."""
    flags: list[str] = []
    if not domain:
        return flags

    if _is_ip_address(domain):
        flags.append("Uses raw IP address instead of a domain name")
        return flags

    labels = domain.lower().split(".")
    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        flags.append(f"Uses high-risk TLD (.{tld})")

    if any(label.startswith("xn--") for label in labels):
        flags.append("Contains Punycode (possible IDN homograph attack)")

    if domain in URL_SHORTENERS:
        flags.append("Uses a URL shortener that masks the destination")

    root = _root_domain(domain)
    for pattern, brand_key in LOOKALIKE_PATTERNS:
        official = BRAND_DOMAINS.get(brand_key, set())
        if root not in official and pattern.search(domain):
            target_label = next(iter(sorted(official))) if official else brand_key
            flags.append(f"Possible typosquatted domain impersonating {target_label}")
            break

    # Flag domains combining a well-known brand keyword with phishing action words
    for brand, official_domains in BRAND_DOMAINS.items():
        brand_token = brand.replace(" ", "")
        if brand_token in domain and _root_domain(domain) not in official_domains:
            if any(word in domain for word in ("verify", "secure", "login", "account", "update", "support", "alert")):
                flags.append(f"Impersonates '{brand}' in an unofficial domain ({domain})")
                break

    if domain.count("-") >= 3:
        flags.append("Excessive hyphens in domain name")

    return flags


def parse_authentication_results(msg: Any) -> dict[str, dict[str, str]]:
    """
    Parse SPF, DKIM, and DMARC verification results from email headers.

    IMPORTANT: Missing authentication headers are explicitly marked as UNKNOWN
    rather than assumed to be FAIL.
    """
    results = {
        "spf": {"status": "UNKNOWN", "detail": "No SPF result found in email headers."},
        "dkim": {"status": "UNKNOWN", "detail": "No DKIM verification result found in email headers."},
        "dmarc": {"status": "UNKNOWN", "detail": "No DMARC verification result found in email headers."},
    }

    auth_headers = msg.get_all("Authentication-Results", []) + msg.get_all("ARC-Authentication-Results", [])
    combined_auth = " ; ".join(" ".join(str(h).split()) for h in auth_headers)

    # Check SPF in Authentication-Results first, then Received-SPF
    spf_match = re.search(
        r"\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b([^;]*)",
        combined_auth,
        re.IGNORECASE,
    )
    if spf_match:
        status = spf_match.group(1).upper()
        extra = spf_match.group(2).strip()
        results["spf"] = {
            "status": status,
            "detail": f"Authentication-Results reported spf={status.lower()} {extra}".strip(),
        }
    else:
        received_spf = msg.get_all("Received-SPF", [])
        if received_spf:
            first_spf = " ".join(str(received_spf[0]).split())
            rspf_match = re.match(r"^(pass|fail|softfail|neutral|none|temperror|permerror)\b", first_spf, re.IGNORECASE)
            if rspf_match:
                status = rspf_match.group(1).upper()
                results["spf"] = {
                    "status": status,
                    "detail": f"Received-SPF header reported {first_spf[:140]}",
                }

    # Check DKIM in Authentication-Results; if missing, keep UNKNOWN even if DKIM-Signature exists
    dkim_match = re.search(
        r"\bdkim=(pass|fail|softfail|neutral|none|temperror|permerror)\b([^;]*)",
        combined_auth,
        re.IGNORECASE,
    )
    if dkim_match:
        status = dkim_match.group(1).upper()
        extra = dkim_match.group(2).strip()
        results["dkim"] = {
            "status": status,
            "detail": f"Authentication-Results reported dkim={status.lower()} {extra}".strip(),
        }
    elif msg.get("DKIM-Signature"):
        results["dkim"] = {
            "status": "UNKNOWN",
            "detail": "DKIM-Signature header is present, but no verification result was recorded in Authentication-Results.",
        }

    # Check DMARC in Authentication-Results
    dmarc_match = re.search(
        r"\bdmarc=(pass|fail|bestguesspass|none|temperror|permerror)\b([^;]*)",
        combined_auth,
        re.IGNORECASE,
    )
    if dmarc_match:
        status = dmarc_match.group(1).upper()
        extra = dmarc_match.group(2).strip()
        results["dmarc"] = {
            "status": status,
            "detail": f"Authentication-Results reported dmarc={status.lower()} {extra}".strip(),
        }

    return results


def analyze_headers(msg: Any) -> dict[str, Any]:
    """Extract and inspect email routing, sender, reply-to, return-path, and spoofing cues."""
    from_raw = str(msg.get("From", "")).strip()
    from_name, from_email = parseaddr(from_raw)
    from_email = from_email.lower()
    from_domain = _extract_domain(from_email)

    reply_to_raw = str(msg.get("Reply-To", "")).strip()
    _, reply_to_email = parseaddr(reply_to_raw)
    reply_to_email = reply_to_email.lower()
    reply_to_domain = _extract_domain(reply_to_email)

    return_path_raw = str(msg.get("Return-Path", "")).strip()
    _, return_path_email = parseaddr(return_path_raw)
    return_path_email = return_path_email.lower()
    return_path_domain = _extract_domain(return_path_email)

    received_raw = [" ".join(str(r).split()) for r in msg.get_all("Received", [])]
    received_ips: list[str] = []
    for hop in received_raw:
        for ip in re.findall(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", hop):
            if ip not in received_ips:
                received_ips.append(ip)

    # Check for display-name spoofing (e.g., an email address or brand inside display name)
    display_name_spoof = False
    display_name_reason = ""
    embedded_emails = re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", from_name)
    if embedded_emails and from_domain:
        for emb in embedded_emails:
            emb_domain = _extract_domain(emb)
            if emb_domain and not _domains_align(emb_domain, from_domain):
                display_name_spoof = True
                display_name_reason = (
                    f"Display name contains '{emb}' while actual sender address is '{from_email}'."
                )
                break

    if not display_name_spoof and from_name and from_domain:
        lower_name = from_name.lower()
        for brand, official_domains in BRAND_DOMAINS.items():
            if brand in lower_name and _root_domain(from_domain) not in official_domains:
                display_name_spoof = True
                display_name_reason = (
                    f"Display name '{from_name}' claims brand '{brand.title()}', "
                    f"but actual domain is '{from_domain}'."
                )
                break

    return_path_mismatch = bool(
        from_domain and return_path_domain and not _domains_align(from_domain, return_path_domain)
    )
    reply_to_mismatch = bool(
        from_domain and reply_to_domain and not _domains_align(from_domain, reply_to_domain)
    )
    sender_domain_flags = _inspect_domain_flags(from_domain)

    return {
        "from_raw": from_raw or "Not Present",
        "from_name": from_name or "Not Present",
        "from_email": from_email or "Not Present",
        "from_domain": from_domain or "",
        "to": str(msg.get("To", "Not Present")).strip() or "Not Present",
        "subject": str(msg.get("Subject", "No Subject")).strip() or "No Subject",
        "date": str(msg.get("Date", "Not Present")).strip() or "Not Present",
        "message_id": str(msg.get("Message-ID", "Not Present")).strip() or "Not Present",
        "reply_to_raw": reply_to_raw or "Not Present",
        "reply_to_email": reply_to_email or "",
        "reply_to_domain": reply_to_domain or "",
        "return_path_raw": return_path_raw or "Not Present",
        "return_path_email": return_path_email or "",
        "return_path_domain": return_path_domain or "",
        "received_count": len(received_raw),
        "received_headers": received_raw,
        "received_ips": received_ips,
        "return_path_mismatch": return_path_mismatch,
        "reply_to_mismatch": reply_to_mismatch,
        "display_name_spoof": display_name_spoof,
        "display_name_reason": display_name_reason,
        "sender_domain_flags": sender_domain_flags,
        "authentication": parse_authentication_results(msg),
    }


def _extract_body_and_attachments(msg: Any) -> dict[str, Any]:
    """Safely extract plain text, HTML links, and attachment metadata from MIME parts."""
    plain_chunks: list[str] = []
    html_chunks: list[str] = []
    attachments: list[dict[str, str]] = []

    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.is_multipart():
            continue

        content_disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        content_type = (part.get_content_type() or "application/octet-stream").lower()

        # Record attachments safely without decoding or saving binary payloads
        if content_disposition == "attachment" or filename:
            fname = str(filename or "unnamed_attachment").strip()
            ext_match = re.search(r"(\.[A-Za-z0-9]{1,8})$", fname)
            ext = ext_match.group(1).lower() if ext_match else ""
            if ext in HIGH_RISK_EXTENSIONS:
                risk_level = "HIGH"
            elif ext in MEDIUM_RISK_EXTENSIONS:
                risk_level = "MEDIUM"
            else:
                risk_level = "LOW"
            attachments.append({
                "filename": fname,
                "extension": ext or "none",
                "content_type": content_type,
                "source": "MIME Attachment Header",
                "risk": risk_level,
            })
            continue

        # Safely extract text content
        try:
            payload_text = part.get_content()
            if isinstance(payload_text, bytes):
                payload_text = payload_text.decode("utf-8", errors="replace")
        except Exception:
            raw_payload = part.get_payload(decode=True)
            if isinstance(raw_payload, bytes):
                payload_text = raw_payload.decode("utf-8", errors="replace")
            else:
                payload_text = str(part.get_payload() or "")

        if content_type == "text/html":
            html_chunks.append(payload_text)
        elif content_type.startswith("text/"):
            plain_chunks.append(payload_text)

    html_inspector = _SimpleHTMLInspector()
    for html_str in html_chunks:
        html_inspector.feed(html_str)

    combined_text = "\n".join(plain_chunks + [" ".join(html_inspector.text_parts)])
    return {
        "combined_text": combined_text.strip(),
        "plain_text": "\n".join(plain_chunks).strip(),
        "html_links": html_inspector.links,
        "attachments": attachments,
    }


def analyze_body(msg: Any, subject: str) -> dict[str, Any]:
    """Scan email body for suspicious URLs, misleading links, urgent keywords, and attachments."""
    extracted = _extract_body_and_attachments(msg)
    combined_text = extracted["combined_text"]
    attachments = extracted["attachments"]
    seen_filenames = {att["filename"].lower() for att in attachments}

    # Detect suspicious attachment filenames mentioned in email body text
    for match in MENTIONED_FILE_REGEX.finditer(combined_text):
        fname = match.group(1).strip()
        if fname.lower() in seen_filenames:
            continue
        seen_filenames.add(fname.lower())
        ext_match = re.search(r"(\.[A-Za-z0-9]{1,8})$", fname)
        ext = ext_match.group(1).lower() if ext_match else ""
        risk_level = "HIGH" if ext in HIGH_RISK_EXTENSIONS else "MEDIUM"
        attachments.append({
            "filename": fname,
            "extension": ext or "none",
            "content_type": "mentioned-in-body",
            "source": "Mentioned in Email Body",
            "risk": risk_level,
        })

    # Inspect URLs from HTML <a href> and plain text
    url_records: dict[str, dict[str, Any]] = {}

    def _register_url(raw_url: str, anchor_text: str = "") -> None:
        cleaned_url = raw_url.strip().rstrip(".,;)>]")
        if not cleaned_url.lower().startswith(("http://", "https://")):
            return

        parsed = urlparse(cleaned_url)
        host = (parsed.hostname or "").lower()
        flags = list(_inspect_domain_flags(host))

        if "@" in (parsed.netloc or ""):
            flags.append("Contains '@' userinfo obfuscation in URL")

        if parsed.scheme.lower() == "http" and any(
            kw in cleaned_url.lower() for kw in ("login", "signin", "verify", "account", "password", "update", "bank")
        ):
            flags.append("Uses unencrypted HTTP for sensitive verification/login path")

        # Check misleading link: anchor text displays a different domain/URL than the actual href
        misleading = False
        if anchor_text:
            anchor_url_match = URL_REGEX.search(anchor_text)
            anchor_domain_match = re.search(r"\b([a-z0-9.-]+\.[a-z]{2,})\b", anchor_text, re.IGNORECASE)
            displayed_host = ""
            if anchor_url_match:
                displayed_host = (urlparse(anchor_url_match.group(0)).hostname or "").lower()
            elif anchor_domain_match:
                displayed_host = anchor_domain_match.group(1).lower()

            if displayed_host and host and not _domains_align(displayed_host, host):
                misleading = True
                flags.append(
                    f"Misleading link: displays '{displayed_host}' but actually points to '{host}'"
                )

        if cleaned_url not in url_records:
            url_records[cleaned_url] = {
                "url": cleaned_url,
                "defanged_url": defang_url(cleaned_url),
                "domain": host,
                "anchor_text": anchor_text,
                "is_misleading": misleading,
                "is_ip_url": _is_ip_address(host) if host else False,
                "flags": flags,
                "is_suspicious": len(flags) > 0,
            }
        elif flags:
            existing_flags = set(url_records[cleaned_url]["flags"])
            for f in flags:
                if f not in existing_flags:
                    url_records[cleaned_url]["flags"].append(f)
            url_records[cleaned_url]["is_suspicious"] = True
            url_records[cleaned_url]["is_misleading"] = url_records[cleaned_url]["is_misleading"] or misleading

    for href, anchor_text in extracted["html_links"]:
        _register_url(href, anchor_text)

    for match in URL_REGEX.finditer(combined_text):
        _register_url(match.group(0), "")

    # Scan subject + body for urgent or threatening social engineering keywords
    keyword_matches: list[dict[str, str]] = []
    search_targets = [("Subject", subject), ("Body", combined_text)]
    for label, pattern in URGENT_PHRASES:
        found_locations: list[str] = []
        matched_snippet = ""
        for loc, text_val in search_targets:
            m = pattern.search(text_val)
            if m:
                found_locations.append(loc)
                if not matched_snippet:
                    matched_snippet = m.group(0)
        if found_locations:
            keyword_matches.append({
                "indicator": label,
                "matched_text": matched_snippet,
                "location": " & ".join(found_locations),
            })

    preview = " ".join(combined_text.split())
    if len(preview) > 600:
        preview = preview[:600] + "..."

    return {
        "body_preview": preview or "(Empty body)",
        "urls": list(url_records.values()),
        "suspicious_url_count": sum(1 for u in url_records.values() if u["is_suspicious"]),
        "keyword_matches": keyword_matches,
        "attachments": attachments,
        "suspicious_attachment_count": sum(1 for a in attachments if a["risk"] in {"HIGH", "MEDIUM"}),
    }


def analyze_email_bytes(raw_bytes: bytes, filename: str = "uploaded_email.eml") -> dict[str, Any]:
    """
    Parse raw email bytes (.eml or .txt) and return complete static analysis results.
    """
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    headers = analyze_headers(msg)
    body = analyze_body(msg, headers["subject"])

    return {
        "filename": filename,
        "headers": headers,
        "body": body,
    }


def analyze_email_file(file_path: str) -> dict[str, Any]:
    """Read an .eml or .txt file from disk and run static email analysis."""
    import os

    with open(file_path, "rb") as fh:
        raw_bytes = fh.read()
    return analyze_email_bytes(raw_bytes, filename=os.path.basename(file_path))


def analyze_email_text(raw_text: str, filename: str = "pasted_email.txt") -> dict[str, Any]:
    """Parse raw email text and run static email analysis."""
    return analyze_email_bytes(raw_text.encode("utf-8", errors="replace"), filename=filename)
