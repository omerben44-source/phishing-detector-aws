"""
Core Email Phishing Detection Engine.

Uses only the Python standard library so the detection logic is fast, portable,
stateless, and easy to unit-test independently of the web framework or database.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from typing import Any
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Reference Threat Intelligence Lists
# ---------------------------------------------------------------------------

HIGH_RISK_TLDS: frozenset[str] = frozenset(
    {
        "xyz",
        "top",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "ru",
        "click",
        "zip",
        "mov",
        "work",
        "loan",
        "buzz",
        "pw",
        "cc",
        "su",
    }
)

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rb.gy",
        "cutt.ly",
        "shorturl.at",
        "tiny.cc",
    }
)

# Brand display keyword -> legitimate root domains
KNOWN_BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "office.com", "live.com", "outlook.com"),
    "google": ("google.com", "gmail.com"),
    "amazon": ("amazon.com", "aws.amazon.com", "amazonaws.com"),
    "apple": ("apple.com", "icloud.com"),
    "netflix": ("netflix.com",),
    "chase": ("chase.com", "jpmchase.com"),
    "bank of america": ("bankofamerica.com", "bofa.com"),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "linkedin": ("linkedin.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "dropbox": ("dropbox.com",),
    "github": ("github.com",),
    "stripe": ("stripe.com",),
    "upwind": ("upwind.io",),
}

PROTECTED_DOMAINS: tuple[str, ...] = tuple(
    sorted({domain for domains in KNOWN_BRANDS.values() for domain in domains})
)

DANGEROUS_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".scr",
        ".js",
        ".jse",
        ".vbs",
        ".vbe",
        ".bat",
        ".cmd",
        ".ps1",
        ".msi",
        ".iso",
        ".img",
        ".hta",
        ".lnk",
        ".pif",
        ".com",
        ".jar",
    }
)

SUSPICIOUS_ARCHIVE_OR_MACRO_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".docm",
        ".xlsm",
        ".pptm",
        ".zip",
        ".rar",
        ".7z",
        ".cab",
    }
)

DOCUMENT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".txt",
        ".jpg",
        ".jpeg",
        ".png",
        ".csv",
    }
)

SUSPICIOUS_WORDING_CATEGORIES: dict[str, tuple[str, ...]] = {
    "urgency": (
        "urgent",
        "immediately",
        "within 24 hours",
        "within 48 hours",
        "act now",
        "action required",
        "final notice",
        "final warning",
        "expires today",
        "last chance",
        "respond immediately",
        "time sensitive",
    ),
    "fear_or_threat": (
        "account suspended",
        "account locked",
        "unauthorized access",
        "unusual activity",
        "will be terminated",
        "permanently closed",
        "legal action",
        "has been compromised",
        "limited access",
        "suspended permanently",
    ),
    "credential_harvesting": (
        "verify your account",
        "confirm your identity",
        "update your password",
        "reset your password",
        "click here to verify",
        "confirm your credentials",
        "validate your account",
        "re-activate your account",
        "sign in to confirm",
        "enter your password",
    ),
    "financial_request": (
        "wire transfer",
        "bank details",
        "gift card",
        "overdue invoice",
        "payment failed",
        "billing information",
        "credit card details",
        "social security",
        "tax refund",
        "crypto wallet",
        "update your payment",
    ),
}

# Regex patterns
URL_REGEX = re.compile(r"https?://[^\s<>'\"()\[\]]+", re.IGNORECASE)
HREF_REGEX = re.compile(
    r"<a\b[^>]*href=[\"'](https?://[^\"']+)[\"'][^>]*>(.*?)</a>",
    re.IGNORECASE | re.DOTALL,
)
PLAIN_ATTACHMENT_HEADER_REGEX = re.compile(
    r"^\s*(?:attachment|attached(?:\s+file)?)\s*:\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
FILENAME_MENTION_REGEX = re.compile(
    r"\b([A-Za-z0-9_\-\.]+\.(?:exe|scr|js|jse|vbs|vbe|bat|cmd|ps1|msi|iso|img|hta|lnk|pif|jar|docm|xlsm|pptm))\b",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass
class Indicator:
    """Single detected phishing indicator with category, severity, and weight."""

    category: str  # links | sender | wording | attachment
    severity: str  # low | medium | high | critical
    points: int
    title: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    """Structured output of scanning an email."""

    sender: str
    subject: str
    risk_score: int
    verdict: str  # Low | Medium | High
    is_phishing: bool
    summary: str
    indicators: list[Indicator] = field(default_factory=list)
    extracted_urls: list[str] = field(default_factory=list)
    detected_attachments: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sender": self.sender,
            "subject": self.subject,
            "risk_score": self.risk_score,
            "verdict": self.verdict,
            "is_phishing": self.is_phishing,
            "summary": self.summary,
            "indicators": [ind.to_dict() for ind in self.indicators],
            "extracted_urls": self.extracted_urls,
            "detected_attachments": self.detected_attachments,
        }


# ---------------------------------------------------------------------------
# Helper Functions
# ---------------------------------------------------------------------------


def levenshtein_distance(a: str, b: str) -> int:
    """Compute exact Levenshtein edit distance between two strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev_row = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        curr_row = [i]
        for j, char_b in enumerate(b, start=1):
            insert_cost = curr_row[j - 1] + 1
            delete_cost = prev_row[j] + 1
            sub_cost = prev_row[j - 1] + (0 if char_a == char_b else 1)
            curr_row.append(min(insert_cost, delete_cost, sub_cost))
        prev_row = curr_row
    return prev_row[-1]


def _normalize_homoglyphs(domain: str) -> str:
    """Normalize common ASCII lookalike substitutions (e.g., paypa1 -> paypal, rn -> m)."""
    normalized = domain.lower()
    replacements = (
        ("0", "o"),
        ("1", "l"),
        ("3", "e"),
        ("5", "s"),
        ("rn", "m"),
        ("vv", "w"),
    )
    for src, dst in replacements:
        normalized = normalized.replace(src, dst)
    return normalized


def _extract_root_domain(host: str) -> str:
    """Extract the registrable-like root domain (e.g., mail.paypal.com -> paypal.com)."""
    host = host.lower().strip().strip(".")
    if ":" in host:
        host = host.split(":", 1)[0]
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    # Handle common 2-level ccTLDs like .co.uk, .co.il, .com.au
    if len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "ac"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_ip_address(host: str) -> bool:
    """Return True if host is a literal IPv4 or IPv6 address."""
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _domain_matches_brand(domain: str, legitimate_domains: tuple[str, ...]) -> bool:
    """Return True if domain equals or is a subdomain of any legitimate domain."""
    domain = domain.lower().strip(".")
    for legit in legitimate_domains:
        if domain == legit or domain.endswith(f".{legit}"):
            return True
    return False


def _find_typosquatting_match(domain: str) -> str | None:
    """
    Detect whether `domain` is a lookalike / typosquatted variant of a protected brand domain.
    Returns the impersonated legitimate domain if matched, else None.
    """
    if not domain or "." not in domain:
        return None
    root = _extract_root_domain(domain)
    if root in PROTECTED_DOMAINS or domain in PROTECTED_DOMAINS:
        return None

    root_label = root.split(".", 1)[0]
    norm_root = _normalize_homoglyphs(root)
    norm_label = _normalize_homoglyphs(root_label)

    for legit in PROTECTED_DOMAINS:
        legit_label = legit.split(".", 1)[0]
        # Exact match after homoglyph normalization (e.g., paypa1.com, rnicrosoft.com)
        if norm_root == legit or (
            norm_label == legit_label and root != legit
        ):
            return legit

        # Check Levenshtein distance on domain label (skip very short names like 'dhl' to avoid false positives)
        if len(legit_label) >= 5:
            dist_full = levenshtein_distance(root, legit)
            dist_label = levenshtein_distance(root_label, legit_label)
            if 1 <= dist_full <= 2 or (1 <= dist_label <= 1):
                return legit

        # Brand keyword (or homoglyph variant) embedded in a lookalike domain
        # (e.g., paypal-security-verify.com, rnicrosoft-invoices.top, paypa1-verify.xyz)
        if (
            len(legit_label) >= 5
            and (legit_label in root_label or legit_label in norm_label)
            and root != legit
        ):
            return legit

    return None


# ---------------------------------------------------------------------------
# Email Parser
# ---------------------------------------------------------------------------


@dataclass
class ParsedEmail:
    raw_text: str
    from_header: str
    reply_to: str
    return_path: str
    subject: str
    text_body: str
    html_body: str
    mime_attachments: list[str]


def parse_email_content(raw_email: str) -> ParsedEmail:
    """
    Parse raw .eml or .txt email content into headers, text/HTML bodies, and attachments.
    Gracefully handles informal plain-text emails that lack full RFC 5322 MIME formatting.
    """
    msg = Parser(policy=policy.default).parsestr(raw_email)

    from_header = str(msg.get("From", "") or "").strip()
    reply_to = str(msg.get("Reply-To", "") or "").strip()
    return_path = str(msg.get("Return-Path", "") or "").strip()
    subject = str(msg.get("Subject", "") or "").strip()

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            content_disposition = str(part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            if filename:
                attachments.append(filename.strip())
                continue
            if content_disposition == "attachment":
                continue

            content_type = part.get_content_type()
            try:
                payload = part.get_content()
            except Exception:
                raw_payload = part.get_payload(decode=True)
                payload = (
                    raw_payload.decode("utf-8", errors="replace")
                    if isinstance(raw_payload, bytes)
                    else str(part.get_payload() or "")
                )

            if isinstance(payload, str):
                if content_type == "text/html":
                    html_parts.append(payload)
                elif content_type == "text/plain":
                    text_parts.append(payload)
    else:
        content_type = msg.get_content_type()
        filename = msg.get_filename()
        if filename:
            attachments.append(filename.strip())
        try:
            payload = msg.get_content()
        except Exception:
            payload = str(msg.get_payload() or "")
        if isinstance(payload, str):
            if content_type == "text/html":
                html_parts.append(payload)
            else:
                text_parts.append(payload)

    # Fallback: if input had no standard header/body blank line separation, keep raw_email searchable
    text_body = "\n".join(text_parts).strip()
    html_body = "\n".join(html_parts).strip()
    if not text_body and not html_body:
        text_body = raw_email

    # Also detect informal "Attachment: filename.ext" headers inside plain-text files
    for match in PLAIN_ATTACHMENT_HEADER_REGEX.finditer(raw_email):
        candidate = match.group(1).strip().strip("\"'")
        # Support comma-separated attachment listings
        for item in candidate.split(","):
            clean_item = item.strip()
            if clean_item and clean_item not in attachments:
                attachments.append(clean_item)

    return ParsedEmail(
        raw_text=raw_email,
        from_header=from_header,
        reply_to=reply_to,
        return_path=return_path,
        subject=subject,
        text_body=text_body,
        html_body=html_body,
        mime_attachments=attachments,
    )


# ---------------------------------------------------------------------------
# Indicator Analyzers
# ---------------------------------------------------------------------------


def _analyze_sender(parsed: ParsedEmail) -> list[Indicator]:
    indicators: list[Indicator] = []

    if not parsed.from_header:
        indicators.append(
            Indicator(
                category="sender",
                severity="low",
                points=10,
                title="Missing Sender Header",
                detail="Email does not contain a standard 'From' header.",
            )
        )
        return indicators

    display_name, email_addr = parseaddr(parsed.from_header)
    email_addr = email_addr.lower().strip()
    display_lower = display_name.lower().strip()

    if "@" not in email_addr:
        indicators.append(
            Indicator(
                category="sender",
                severity="medium",
                points=15,
                title="Malformed Sender Address",
                detail=f"Could not parse a valid email address from From header: '{parsed.from_header}'.",
            )
        )
        return indicators

    sender_domain = email_addr.split("@", 1)[1].strip()

    # 1. Display-name vs. sender domain mismatch for known brands
    for brand_keyword, legit_domains in KNOWN_BRANDS.items():
        if brand_keyword in display_lower and not _domain_matches_brand(
            sender_domain, legit_domains
        ):
            indicators.append(
                Indicator(
                    category="sender",
                    severity="high",
                    points=25,
                    title="Display Name / Domain Mismatch (Brand Impersonation)",
                    detail=(
                        f"Display name '{display_name}' references '{brand_keyword}', "
                        f"but actual sender domain is '{sender_domain}' "
                        f"(expected {', '.join(legit_domains)})."
                    ),
                )
            )
            break

    # 2. Display name contains a different email address
    embedded_email_match = re.search(
        r"[\w.+-]+@([\w-]+\.[\w.-]+)", display_lower
    )
    if embedded_email_match:
        embedded_domain = embedded_email_match.group(1)
        if _extract_root_domain(embedded_domain) != _extract_root_domain(sender_domain):
            indicators.append(
                Indicator(
                    category="sender",
                    severity="high",
                    points=22,
                    title="Spoofed Email Address in Display Name",
                    detail=(
                        f"Display name embeds '{embedded_email_match.group(0)}' "
                        f"while actual sender is '{email_addr}'."
                    ),
                )
            )

    # 3. Typosquatting / lookalike domain detection
    impersonated = _find_typosquatting_match(sender_domain)
    if impersonated:
        indicators.append(
            Indicator(
                category="sender",
                severity="critical",
                points=28,
                title="Lookalike / Typosquatted Sender Domain",
                detail=(
                    f"Sender domain '{sender_domain}' closely resembles legitimate "
                    f"domain '{impersonated}'."
                ),
            )
        )

    # 4. High-risk TLD on sender domain
    tld = sender_domain.rsplit(".", 1)[-1] if "." in sender_domain else ""
    if tld in HIGH_RISK_TLDS:
        indicators.append(
            Indicator(
                category="sender",
                severity="medium",
                points=12,
                title="High-Risk Sender TLD",
                detail=f"Sender domain '{sender_domain}' uses high-risk TLD '.{tld}'.",
            )
        )

    # 5. Reply-To domain mismatch
    if parsed.reply_to:
        _, reply_addr = parseaddr(parsed.reply_to)
        if "@" in reply_addr:
            reply_domain = reply_addr.lower().split("@", 1)[1].strip()
            if _extract_root_domain(reply_domain) != _extract_root_domain(sender_domain):
                indicators.append(
                    Indicator(
                        category="sender",
                        severity="medium",
                        points=15,
                        title="Reply-To Domain Mismatch",
                        detail=(
                            f"From domain '{sender_domain}' differs from "
                            f"Reply-To domain '{reply_domain}'."
                        ),
                    )
                )

    return indicators


def _analyze_links(parsed: ParsedEmail) -> tuple[list[Indicator], list[str]]:
    indicators: list[Indicator] = []
    combined = f"{parsed.text_body}\n{parsed.html_body}"

    raw_urls = URL_REGEX.findall(combined)
    # Clean trailing punctuation often attached in prose
    cleaned_urls: list[str] = []
    seen_urls: set[str] = set()
    for url in raw_urls:
        clean = url.rstrip(".,;:!?)>]}")
        if clean not in seen_urls:
            seen_urls.add(clean)
            cleaned_urls.append(clean)

    # Check HTML <a href="..."> visible text vs actual destination mismatch
    for href, anchor_inner in HREF_REGEX.findall(parsed.html_body):
        visible_text = re.sub(r"<[^>]+>", "", anchor_inner).strip()
        if visible_text.lower().startswith(("http://", "https://")):
            vis_host = _extract_root_domain(urlparse(visible_text).hostname or "")
            href_host = _extract_root_domain(urlparse(href).hostname or "")
            if vis_host and href_host and vis_host != href_host:
                indicators.append(
                    Indicator(
                        category="links",
                        severity="high",
                        points=22,
                        title="Deceptive Hyperlink (Anchor Mismatch)",
                        detail=(
                            f"Link text displays '{visible_text}' but actually "
                            f"points to '{href}'."
                        ),
                    )
                )

    # Track which link indicator types we've already scored heavily to prevent runaway scores
    flagged_http = False
    flagged_ip = False
    flagged_tld = False
    flagged_shortener = False
    flagged_lookalike = False
    flagged_obfuscated = False

    for url in cleaned_urls:
        parsed_url = urlparse(url)
        scheme = (parsed_url.scheme or "").lower()
        hostname = (parsed_url.hostname or "").lower()
        netloc = parsed_url.netloc or ""

        if not hostname:
            continue

        # 1. Raw IP address in URL
        if _is_ip_address(hostname):
            indicators.append(
                Indicator(
                    category="links",
                    severity="high",
                    points=25 if not flagged_ip else 5,
                    title="Raw IP Address in URL",
                    detail=f"URL uses an IP address instead of a domain name: '{url}'.",
                )
            )
            flagged_ip = True
            continue

        # 2. Obfuscated URL ('@' trick, punycode xn--, or excessive subdomains >= 4 dots)
        if "@" in netloc or "xn--" in hostname or hostname.count(".") >= 4:
            indicators.append(
                Indicator(
                    category="links",
                    severity="high",
                    points=18 if not flagged_obfuscated else 5,
                    title="Obfuscated or Deceptive URL Structure",
                    detail=f"URL contains suspicious structure (punycode, '@' userinfo, or excessive subdomains): '{url}'.",
                )
            )
            flagged_obfuscated = True

        # 3. URL Shortener
        root_domain = _extract_root_domain(hostname)
        if hostname in URL_SHORTENERS or root_domain in URL_SHORTENERS:
            indicators.append(
                Indicator(
                    category="links",
                    severity="medium",
                    points=12 if not flagged_shortener else 4,
                    title="URL Shortener Detected",
                    detail=f"Shortened link hides the true destination: '{url}'.",
                )
            )
            flagged_shortener = True

        # 4. High-risk / uncommon TLD
        tld = hostname.rsplit(".", 1)[-1] if "." in hostname else ""
        if tld in HIGH_RISK_TLDS:
            indicators.append(
                Indicator(
                    category="links",
                    severity="medium",
                    points=15 if not flagged_tld else 5,
                    title="High-Risk TLD in URL",
                    detail=f"URL uses uncommon/high-risk TLD '.{tld}': '{url}'.",
                )
            )
            flagged_tld = True

        # 5. Typosquatted / lookalike brand domain in URL
        impersonated = _find_typosquatting_match(hostname)
        if impersonated:
            indicators.append(
                Indicator(
                    category="links",
                    severity="high",
                    points=20 if not flagged_lookalike else 5,
                    title="Lookalike Brand Domain in Link",
                    detail=(
                        f"Link host '{hostname}' impersonates legitimate domain "
                        f"'{impersonated}': '{url}'."
                    ),
                )
            )
            flagged_lookalike = True

        # 6. Unencrypted HTTP link
        if scheme == "http":
            indicators.append(
                Indicator(
                    category="links",
                    severity="low",
                    points=8 if not flagged_http else 2,
                    title="Unencrypted HTTP Link",
                    detail=f"Link does not use HTTPS encryption: '{url}'.",
                )
            )
            flagged_http = True

    return indicators, cleaned_urls


def _analyze_wording(parsed: ParsedEmail) -> list[Indicator]:
    indicators: list[Indicator] = []
    # Strip HTML tags so we scan readable content cleanly
    plain_html = re.sub(r"<[^>]+>", " ", parsed.html_body)
    searchable = f"{parsed.subject}\n{parsed.text_body}\n{plain_html}".lower()

    total_wording_points = 0
    max_wording_points = 30

    category_labels = {
        "urgency": ("Urgency / Time-Pressure Language", "medium", 8),
        "fear_or_threat": ("Fear / Account Threat Language", "high", 10),
        "credential_harvesting": ("Credential Harvesting Language", "high", 12),
        "financial_request": ("Suspicious Financial Request", "medium", 10),
    }

    for cat_key, phrases in SUSPICIOUS_WORDING_CATEGORIES.items():
        matched = [p for p in phrases if p in searchable]
        if matched:
            title, severity, base_pts = category_labels[cat_key]
            # Extra points if multiple distinct phrases in same category appear
            pts = min(base_pts + (len(matched) - 1) * 2, base_pts + 4)
            remaining = max_wording_points - total_wording_points
            awarded = min(pts, max(remaining, 0))
            total_wording_points += awarded

            indicators.append(
                Indicator(
                    category="wording",
                    severity=severity,
                    points=awarded,
                    title=title,
                    detail=f"Matched phishing phrase(s): {', '.join(repr(m) for m in matched[:5])}.",
                )
            )

    return indicators


def _analyze_attachments(parsed: ParsedEmail) -> tuple[list[Indicator], list[str]]:
    indicators: list[Indicator] = []
    found_files: list[str] = list(parsed.mime_attachments)

    # Also catch explicit dangerous filenames mentioned in body text (e.g., invoice.pdf.exe)
    for match in FILENAME_MENTION_REGEX.finditer(parsed.raw_text):
        fname = match.group(1)
        if fname not in found_files:
            found_files.append(fname)

    for filename in found_files:
        lower_name = filename.lower().strip()
        # Extract all extension segments (e.g. invoice.pdf.exe -> ['.pdf', '.exe'])
        parts = lower_name.split(".")
        if len(parts) < 2:
            continue
        last_ext = f".{parts[-1]}"
        prev_ext = f".{parts[-2]}" if len(parts) >= 3 else ""

        # 1. Double extension masquerading (e.g. invoice.pdf.exe)
        if prev_ext in DOCUMENT_EXTENSIONS and last_ext in DANGEROUS_EXTENSIONS:
            indicators.append(
                Indicator(
                    category="attachment",
                    severity="critical",
                    points=30,
                    title="Double-Extension Masqueraded Attachment",
                    detail=(
                        f"Attachment '{filename}' disguises an executable/script "
                        f"('{last_ext}') behind a document extension ('{prev_ext}')."
                    ),
                )
            )
        # 2. Direct dangerous executable/script extension
        elif last_ext in DANGEROUS_EXTENSIONS:
            indicators.append(
                Indicator(
                    category="attachment",
                    severity="high",
                    points=25,
                    title="Dangerous Attachment Extension",
                    detail=f"Attachment '{filename}' has high-risk executable/script extension '{last_ext}'.",
                )
            )
        # 3. Macro-enabled Office file or archive
        elif last_ext in SUSPICIOUS_ARCHIVE_OR_MACRO_EXTENSIONS:
            indicators.append(
                Indicator(
                    category="attachment",
                    severity="low",
                    points=10,
                    title="Potentially Risky Archive or Macro Attachment",
                    detail=f"Attachment '{filename}' uses archive/macro extension '{last_ext}' often used to deliver payloads.",
                )
            )

    return indicators, found_files


# ---------------------------------------------------------------------------
# Public Entry Point
# ---------------------------------------------------------------------------


def analyze_email(raw_email: str) -> ScanResult:
    """
    Analyze raw email text (.eml or .txt) and return a weighted phishing ScanResult.
    """
    if not raw_email or not raw_email.strip():
        raise ValueError("Email content cannot be empty.")

    parsed = parse_email_content(raw_email)

    indicators: list[Indicator] = []
    indicators.extend(_analyze_sender(parsed))

    link_indicators, extracted_urls = _analyze_links(parsed)
    indicators.extend(link_indicators)

    indicators.extend(_analyze_wording(parsed))

    attachment_indicators, detected_attachments = _analyze_attachments(parsed)
    indicators.extend(attachment_indicators)

    risk_score = min(100, sum(ind.points for ind in indicators))

    if risk_score >= 60:
        verdict = "High"
        is_phishing = True
        summary = (
            f"HIGH RISK ({risk_score}/100) — Likely Phishing Attempt. "
            f"Detected {len(indicators)} indicator(s). Do not click links or open attachments."
        )
    elif risk_score >= 30:
        verdict = "Medium"
        is_phishing = True
        summary = (
            f"MEDIUM RISK ({risk_score}/100) — Suspicious Email. "
            f"Detected {len(indicators)} indicator(s). Verify sender independently before acting."
        )
    else:
        verdict = "Low"
        is_phishing = False
        summary = (
            f"LOW RISK ({risk_score}/100) — Likely Legitimate. "
            f"Detected {len(indicators)} minor or no indicator(s)."
        )

    return ScanResult(
        sender=parsed.from_header or "(unknown sender)",
        subject=parsed.subject or "(no subject)",
        risk_score=risk_score,
        verdict=verdict,
        is_phishing=is_phishing,
        summary=summary,
        indicators=indicators,
        extracted_urls=extracted_urls,
        detected_attachments=detected_attachments,
    )
