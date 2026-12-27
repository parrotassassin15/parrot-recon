#!/usr/bin/env python3
"""
Parrot Recon - Email Notification Dispatcher
Sends executive completion summaries and findings reports via any SMTP server
(STARTTLS, SMTPS/SSL, or plain) with optional Mailgun API fallback.
Uses Python standard library only (no pip dependencies required).
"""

import argparse
import base64
import os
import smtplib
import ssl
import sys
import urllib.error
import urllib.request
from email import encoders
from email.mime.base import MIMEBase
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText


def build_fallback_body(domain, scan_type, status, results_dir):
    return f"""Parrot Recon Scan Completed
Target Domain: {domain}
Scan Type:     {scan_type}
Status:        {status}
Results Dir:   {results_dir}

Full scan artifacts and reports are available in the results directory.
"""


def send_smtp_message(
    host,
    port,
    to_email,
    subject,
    text_body,
    from_address,
    username=None,
    password=None,
    tls_mode="starttls",
    html_body=None,
    attachment_path=None,
):
    msg = MIMEMultipart("mixed")
    msg["From"] = from_address
    msg["To"] = to_email
    msg["Subject"] = subject

    alt = MIMEMultipart("alternative")
    alt.attach(MIMEText(text_body, "plain", "utf-8"))
    if html_body:
        alt.attach(MIMEText(html_body, "html", "utf-8"))
    msg.attach(alt)

    if attachment_path and os.path.isfile(attachment_path):
        filename = os.path.basename(attachment_path)
        try:
            with open(attachment_path, "rb") as f:
                part = MIMEBase("application", "octet-stream")
                part.set_payload(f.read())
            encoders.encode_base64(part)
            part.add_header("Content-Disposition", f'attachment; filename="{filename}"')
            msg.attach(part)
        except Exception as e:
            print(f"[!] Warning: Could not attach {attachment_path}: {e}", file=sys.stderr)

    mode = (tls_mode or "starttls").strip().lower()
    ctx = ssl.create_default_context()
    try:
        if mode == "ssl" or (mode == "auto" and int(port) == 465):
            with smtplib.SMTP_SSL(host, int(port), timeout=30, context=ctx) as server:
                if username and password:
                    server.login(username, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, int(port), timeout=30) as server:
                server.ehlo()
                if mode != "none":
                    server.starttls(context=ctx)
                    server.ehlo()
                if username and password:
                    server.login(username, password)
                server.send_message(msg)
        return True, f"Sent via SMTP ({host}:{port})"
    except Exception as e:
        return False, str(e)


def send_mailgun_message(api_key, mailgun_domain, to_email, subject, text_body, html_body=None, attachment_path=None, region="us"):
    base_host = "api.eu.mailgun.net" if region.lower() == "eu" else "api.mailgun.net"
    endpoint = f"https://{base_host}/v3/{mailgun_domain}/messages"

    from_address = os.environ.get("SMTP_FROM") or os.environ.get("MAILGUN_FROM", f"Parrot Recon <recon@{mailgun_domain}>")

    boundary = f"----ParrotReconBoundary{os.urandom(16).hex()}"
    parts = []

    def add_field(name, value):
        parts.append(f"--{boundary}\r\n".encode("utf-8"))
        parts.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode("utf-8"))
        parts.append(f"{value}\r\n".encode("utf-8"))

    add_field("from", from_address)
    add_field("to", to_email)
    add_field("subject", subject)
    add_field("text", text_body)

    if html_body:
        add_field("html", html_body)

    if attachment_path and os.path.isfile(attachment_path):
        filename = os.path.basename(attachment_path)
        try:
            with open(attachment_path, "rb") as f:
                file_bytes = f.read()
            parts.append(f"--{boundary}\r\n".encode("utf-8"))
            parts.append(f'Content-Disposition: form-data; name="attachment"; filename="{filename}"\r\n'.encode("utf-8"))
            parts.append(b"Content-Type: application/octet-stream\r\n\r\n")
            parts.append(file_bytes)
            parts.append(b"\r\n")
        except Exception as e:
            print(f"[!] Warning: Could not attach {attachment_path}: {e}", file=sys.stderr)

    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    payload = b"".join(parts)

    auth_str = f"api:{api_key}"
    auth_b64 = base64.b64encode(auth_str.encode("utf-8")).decode("utf-8")

    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={
            "Authorization": f"Basic {auth_b64}",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "User-Agent": "Parrot-Recon-Mailer/2.1",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp_data = resp.read().decode("utf-8")
            status_code = resp.getcode()
            if status_code in (200, 201):
                return True, resp_data
            return False, f"HTTP {status_code}: {resp_data}"
    except urllib.error.HTTPError as e:
        error_body = e.read().decode("utf-8", errors="replace")
        return False, f"HTTP Error {e.code}: {e.reason} ({error_body})"
    except urllib.error.URLError as e:
        return False, f"Network Error: {e.reason}"
    except Exception as e:
        return False, str(e)


def main():
    parser = argparse.ArgumentParser(description="Send Parrot Recon completion notifications via SMTP or Mailgun")
    parser.add_argument("-d", "--domain", default=os.environ.get("RECON_DOMAIN", "target"), help="Scanned target domain")
    parser.add_argument("-t", "--scan-type", default=os.environ.get("RECON_TYPE", "ALL"), help="Scan type executed (WEB, API, ALL)")
    parser.add_argument("-s", "--status", default="Completed", help="Scan status")
    parser.add_argument("-m", "--to", default=os.environ.get("MAIL_TO") or os.environ.get("MAILGUN_TO"), help="Recipient email address")
    parser.add_argument("--smtp-host", default=os.environ.get("SMTP_HOST"), help="SMTP server hostname")
    parser.add_argument("--smtp-port", type=int, default=int(os.environ.get("SMTP_PORT", "587")), help="SMTP port (default: 587)")
    parser.add_argument("--smtp-user", default=os.environ.get("SMTP_USER"), help="SMTP username")
    parser.add_argument("--smtp-pass", default=os.environ.get("SMTP_PASS"), help="SMTP password")
    parser.add_argument("--smtp-from", default=os.environ.get("SMTP_FROM") or os.environ.get("MAILGUN_FROM"), help="From email address")
    parser.add_argument("--smtp-tls", default=os.environ.get("SMTP_TLS", "starttls"), choices=["starttls", "ssl", "none", "auto"], help="SMTP TLS mode")
    parser.add_argument("-k", "--api-key", default=os.environ.get("MAILGUN_API_KEY"), help="Optional Mailgun API Key")
    parser.add_argument("-g", "--mailgun-domain", default=os.environ.get("MAILGUN_DOMAIN"), help="Optional Mailgun sending domain")
    parser.add_argument("-r", "--region", default=os.environ.get("MAILGUN_REGION", "us"), choices=["us", "eu"], help="Mailgun region (us or eu)")
    parser.add_argument("--summary-file", help="Path to Markdown summary report file")
    parser.add_argument("--html-file", help="Path to HTML summary report file")
    parser.add_argument("--results-dir", default="results", help="Results directory path")
    parser.add_argument("--dry-run", action="store_true", help="Print email details without sending")

    args = parser.parse_args()

    to_addr = args.to
    if not to_addr:
        print("[-] Error: No recipient email specified (use -m or set MAIL_TO / MAILGUN_TO)", file=sys.stderr)
        sys.exit(1)

    use_smtp = bool(args.smtp_host)
    use_mailgun = bool(args.api_key and args.mailgun_domain)

    if not use_smtp and not use_mailgun and not args.dry_run:
        print("[-] Error: No mail transport configured.", file=sys.stderr)
        print("    Set SMTP_HOST (plus optional SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM, SMTP_TLS)", file=sys.stderr)
        print("    or set MAILGUN_API_KEY and MAILGUN_DOMAIN.", file=sys.stderr)
        sys.exit(1)

    subject = f"[Parrot Recon] Scan Finished: {args.domain} ({args.scan_type.upper()})"

    text_body = ""
    attachment_path = None
    if args.summary_file and os.path.isfile(args.summary_file):
        try:
            with open(args.summary_file, "r", encoding="utf-8", errors="replace") as f:
                text_body = f.read()
            attachment_path = args.summary_file
        except Exception as e:
            text_body = f"Failed to read summary file: {e}\n"

    if not text_body:
        text_body = build_fallback_body(args.domain, args.scan_type, args.status, args.results_dir)

    html_body = None
    if args.html_file and os.path.isfile(args.html_file):
        try:
            with open(args.html_file, "r", encoding="utf-8", errors="replace") as f:
                html_body = f.read()
        except Exception:
            html_body = None

    from_addr = args.smtp_from or (args.smtp_user if args.smtp_user and "@" in args.smtp_user else f"Parrot Recon <recon@{args.domain}>")

    if args.dry_run:
        print("[*] --- DRY RUN EMAIL PREVIEW ---")
        print(f"Transport: {'SMTP ' + str(args.smtp_host) + ':' + str(args.smtp_port) if use_smtp else 'Mailgun'}")
        print(f"From:      {from_addr}")
        print(f"To:        {to_addr}")
        print(f"Subject:   {subject}")
        print(f"Attachment: {attachment_path}")
        print("Body Snippet:")
        print("\n".join(text_body.splitlines()[:15]))
        print("[*] --- END DRY RUN ---")
        sys.exit(0)

    if use_smtp:
        print(f"[*] Sending scan completion notification to {to_addr} via SMTP ({args.smtp_host}:{args.smtp_port})...")
        success, detail = send_smtp_message(
            host=args.smtp_host,
            port=args.smtp_port,
            to_email=to_addr,
            subject=subject,
            text_body=text_body,
            from_address=from_addr,
            username=args.smtp_user,
            password=args.smtp_pass,
            tls_mode=args.smtp_tls,
            html_body=html_body,
            attachment_path=attachment_path,
        )
    else:
        print(f"[*] Sending scan completion notification to {to_addr} via Mailgun ({args.mailgun_domain})...")
        success, detail = send_mailgun_message(
            api_key=args.api_key,
            mailgun_domain=args.mailgun_domain,
            to_email=to_addr,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            attachment_path=attachment_path,
            region=args.region,
        )

    if success:
        print(f"[+] Email successfully dispatched to {to_addr}")
        sys.exit(0)
    else:
        print(f"[-] Failed to dispatch email: {detail}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
