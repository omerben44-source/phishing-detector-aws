"""
CLI interface for the Email Phishing Detector.

Usage:
    python -m app.cli samples/phishing_paypal_spoof.eml
    python -m app.cli samples/phishing_paypal_spoof.eml --json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from app.detector import analyze_email


def format_report(result_dict: dict, filename: str) -> str:
    lines = [
        "=" * 72,
        f"EMAIL PHISHING SCAN REPORT: {filename}",
        "=" * 72,
        f"Sender     : {result_dict['sender']}",
        f"Subject    : {result_dict['subject']}",
        f"Risk Score : {result_dict['risk_score']} / 100",
        f"Verdict    : {result_dict['verdict'].upper()} RISK",
        f"Summary    : {result_dict['summary']}",
        "-" * 72,
    ]

    indicators = result_dict["indicators"]
    if not indicators:
        lines.append("Detected Indicators: None")
    else:
        lines.append(f"Detected Indicators ({len(indicators)}):")
        for idx, ind in enumerate(indicators, start=1):
            lines.append(
                f"  {idx}. [{ind['severity'].upper()} | +{ind['points']} pts] "
                f"({ind['category']}) {ind['title']}"
            )
            lines.append(f"     -> {ind['detail']}")

    if result_dict["extracted_urls"]:
        lines.append("-" * 72)
        lines.append(f"Extracted URLs ({len(result_dict['extracted_urls'])}):")
        for url in result_dict["extracted_urls"]:
            lines.append(f"  - {url}")

    if result_dict["detected_attachments"]:
        lines.append("-" * 72)
        lines.append(
            f"Detected Attachments ({len(result_dict['detected_attachments'])}):"
        )
        for att in result_dict["detected_attachments"]:
            lines.append(f"  - {att}")

    lines.append("=" * 72)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan an email file (.eml or .txt) for phishing indicators."
    )
    parser.add_argument(
        "email_file",
        type=Path,
        help="Path to the .eml or .txt email file to analyze.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output the scan result as formatted JSON.",
    )
    args = parser.parse_args(argv)

    if not args.email_file.exists():
        print(f"Error: File not found: {args.email_file}", file=sys.stderr)
        return 1

    raw_content = args.email_file.read_text(encoding="utf-8", errors="replace")
    result = analyze_email(raw_content)
    result_dict = result.to_dict()

    if args.as_json:
        print(json.dumps(result_dict, indent=2))
    else:
        print(format_report(result_dict, str(args.email_file)))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
