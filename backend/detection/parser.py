"""
Sentrix Detection - Email Parser

Turns raw email text (either full .eml-style text with headers, or just
plain pasted body text with no headers at all) into a structured
dictionary the rest of the detection engine can work with.

Uses Python's built-in `email` library - no extra dependency needed.

Stage 5 addition: also extracts the full list of "Received:" headers (in
original order) and a handful of other identifying headers (Reply-To,
Return-Path, Message-ID, Date, User-Agent/X-Mailer), for use by
forensics.py. Nothing about the existing Stage 3/4 fields changes.
"""

from email import message_from_string
from email.utils import parseaddr

# If none of these headers are found anywhere in the input, we assume the
# user pasted plain body text only (no real headers) rather than a full
# email. This matters later for honestly reporting SPF/DKIM/DMARC as
# "unavailable" instead of guessing.
HEADER_INDICATORS = ["from", "to", "subject", "received", "date", "message-id"]


def parse_email(raw_email: str) -> dict:
    """
    Parses raw email text into a structured dictionary:

    {
        "subject": str,
        "sender_raw": str,        # the full raw "From" header value
        "sender_name": str,       # display name, e.g. "PayPal Support"
        "sender_address": str,    # e.g. "security@example.com"
        "body": str,              # plain text body content
        "headers": dict,          # all headers found, lowercased keys
        "has_headers": bool,      # False if input looked like body-only text
        "received_headers": list, # Stage 5: raw "Received:" header values, in order
        "headers_extra": dict     # Stage 5: Reply-To, Return-Path, Message-ID, Date, User-Agent
    }

    This never raises on malformed input - worst case, fields come back
    empty and has_headers is False, which downstream code treats honestly
    (e.g. "we have no evidence to check authentication").
    """
    message = message_from_string(raw_email or "")

    # Some headers (like "Received") appear many times in one email. A plain
    # dictionary would keep only the last one, so we join repeated headers
    # together instead of overwriting them.
    headers = {}
    for key, value in message.items():
        key = key.lower()
        value = str(value)
        headers[key] = f"{headers[key]}\n{value}" if key in headers else value
    has_headers = any(key in headers for key in HEADER_INDICATORS)

    subject = headers.get("subject", "")
    sender_raw = headers.get("from", "")
    sender_name, sender_address = parseaddr(sender_raw)

    body = _extract_body(message)

    # If nothing was recognized as a header at all, the entire input was
    # likely just plain body text (no "From:"/"Subject:" lines etc).
    # In that case, treat the whole raw input as the body.
    if not has_headers and not body.strip():
        body = raw_email or ""

    # --- Stage 5: Received-header chain, in original order ---
    # get_all() (unlike get(), and unlike the merged `headers` dict above)
    # returns every occurrence of a repeated header as a separate list
    # entry, in the order they appeared - exactly what forensics.py needs.
    # Returns None if the header is absent at all, so we fall back to [].
    received_headers = message.get_all("Received") or []
    received_headers = [str(value) for value in received_headers]

    # --- Stage 5: other identifying headers ---
    # message.get() safely returns None if a header is missing - we
    # convert that to "" so callers never have to check for None.
    headers_extra = {
        "from": sender_raw,
        "reply_to": message.get("Reply-To") or "",
        "return_path": message.get("Return-Path") or "",
        "message_id": message.get("Message-ID") or "",
        "date": message.get("Date") or "",
        "user_agent": message.get("User-Agent") or message.get("X-Mailer") or "",
    }

    return {
        "subject": subject,
        "sender_raw": sender_raw,
        "sender_name": sender_name,
        "sender_address": sender_address,
        "body": body,
        "headers": headers,
        "has_headers": has_headers,
        "received_headers": received_headers,
        "headers_extra": headers_extra,
    }


def _extract_body(message) -> str:
    """
    Pulls plain-text body content out of a parsed email.Message object.
    Handles both simple (single-part) and multipart messages (e.g. an
    email with both a text and HTML version).
    """
    if message.is_multipart():
        text_parts = []
        for part in message.walk():
            if part.get_content_type() == "text/plain":
                payload = part.get_payload(decode=True)
                if payload:
                    text_parts.append(
                        payload.decode(part.get_content_charset() or "utf-8", errors="ignore")
                    )
        return "\n".join(text_parts)

    payload = message.get_payload(decode=True)
    if payload:
        return payload.decode(message.get_content_charset() or "utf-8", errors="ignore")

    # get_payload(decode=True) returns None for messages with no real
    # MIME structure (e.g. plain pasted text with no headers) - fall back
    # to the undecoded payload in that case.
    fallback = message.get_payload()
    return fallback if isinstance(fallback, str) else ""