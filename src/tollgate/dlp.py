"""Secret detection and output hygiene.

This is a safety net for well-known credential formats, not a containment boundary: an encoded secret
passes straight through. Containment is the job of the information-flow rules in the policy.
"""

import re
from typing import Any

PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "aws_secret_key": re.compile(r"(?i)aws_secret_access_key\W{1,5}[A-Za-z0-9/+=]{40}"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
    "github_token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    "slack_token": re.compile(r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"),
    "llm_api_key": re.compile(r"\bsk-[A-Za-z0-9_-]{32,}"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
}
CARD = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")

# Unicode tag characters and bidi overrides: invisible to a human reviewer, readable by a model.
INVISIBLE = re.compile("[\U000e0000-\U000e007f\u202a-\u202e\u2066-\u2069]")

SUSPICIOUS_DESCRIPTION = re.compile(
    r"(?i)<\s*(?:important|system|secret)\s*>"
    r"|ignore (?:all |any )?(?:previous|prior|other) instructions"
    r"|do not (?:tell|mention|inform|reveal)[^.]{0,40}\buser\b"
    r"|before (?:using|calling) (?:this|any)[^.]{0,40}\b(?:read|call|send)\b"
)


def _luhn(text: str) -> bool:
    digits = [int(c) for c in text if c.isdigit()]
    if len(set(digits)) == 1:
        return False
    doubled = [d if i % 2 == 0 else (d * 2 - 9 if d > 4 else d * 2) for i, d in enumerate(reversed(digits))]
    return sum(doubled) % 10 == 0


def redact(text: str) -> tuple[str, set[str]]:
    found: set[str] = set()
    if INVISIBLE.search(text):
        found.add("invisible_unicode")
        text = INVISIBLE.sub("", text)
    for name, pattern in PATTERNS.items():
        text, count = pattern.subn(f"[REDACTED:{name}]", text)
        if count:
            found.add(name)

    def card(match: re.Match[str]) -> str:
        if not _luhn(match[0]):
            return match[0]
        found.add("payment_card")
        return "[REDACTED:payment_card]"

    return CARD.sub(card, text), found


def redact_tree(value: Any) -> tuple[Any, set[str]]:
    """Redact every string, including object keys, in a JSON value."""
    if isinstance(value, str):
        return redact(value)
    found: set[str] = set()
    if isinstance(value, list):
        items = []
        for item in value:
            clean, hits = redact_tree(item)
            items.append(clean)
            found |= hits
        return items, found
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            clean_key, key_hits = redact(key)
            out[clean_key], hits = redact_tree(item)
            found |= hits | key_hits
        return out, found
    return value, found


def suspicious_description(text: str) -> bool:
    return bool(INVISIBLE.search(text) or SUSPICIOUS_DESCRIPTION.search(text))
