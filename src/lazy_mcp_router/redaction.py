from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SECRET_PATTERNS = [
    re.compile(r"SECRET_[A-Za-z0-9_]+"),
    re.compile(r"sk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"ghp_[A-Za-z0-9_]{8,}"),
    re.compile(r"xoxb-[A-Za-z0-9-]{8,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE),
    re.compile(r"(?i)(api[_-]?key|token|password)=([^&\s]+)"),
]

SENSITIVE_KEY_TOKENS = {
    "api_key",
    "apikey",
    "authorization",
    "bearer",
    "cookie",
    "credential",
    "password",
    "secret",
    "token",
}

URL_SECRET_KEYS = {"access_token", "api_key", "apikey", "key", "token"}

HIGH_ENTROPY_RE = re.compile(r"(?=.*[a-z])(?=.*[A-Z])(?=.*\d)[A-Za-z0-9._~+/=-]{32,}")


@dataclass
class RedactionReport:
    rules: set[str] = field(default_factory=set)
    fields: set[str] = field(default_factory=set)

    @property
    def status(self) -> str:
        return "hit" if self.rules else "clean"

    def merge(self, other: RedactionReport) -> None:
        self.rules.update(other.rules)
        self.fields.update(other.fields)


def is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(token in lowered for token in SENSITIVE_KEY_TOKENS)


def redact_text(value: str) -> str:
    text, _ = redact_text_with_report(value)
    return text


def redact_text_with_report(value: str, *, path: str = "") -> tuple[str, RedactionReport]:
    text = value
    report = RedactionReport()
    for pattern in SECRET_PATTERNS:
        if pattern.search(text):
            report.rules.add("known_secret_pattern")
            if path:
                report.fields.add(path)
            text = pattern.sub(
                lambda m: f"{m.group(1)}=<redacted>" if m.lastindex == 2 else "<redacted>",
                text,
            )
    url_text, url_report = redact_url_query(text, path=path)
    report.merge(url_report)
    text = url_text
    return text, report


def redact_url_query(value: str, *, path: str = "") -> tuple[str, RedactionReport]:
    report = RedactionReport()
    try:
        split = urlsplit(value)
    except ValueError:
        return value, report
    if not split.scheme or not split.netloc or not split.query:
        return value, report

    changed = False
    pairs = []
    for key, item in parse_qsl(split.query, keep_blank_values=True):
        if key.lower() in URL_SECRET_KEYS:
            pairs.append((key, "<redacted>"))
            report.rules.add("url_query_secret")
            report.fields.add(f"{path}.{key}" if path else key)
            changed = True
        else:
            pairs.append((key, item))
    if not changed:
        return value, report
    redacted_url = urlunsplit(
        (split.scheme, split.netloc, split.path, urlencode(pairs), split.fragment)
    )
    return redacted_url, report


def redact_with_report(value: Any, *, path: str = "") -> tuple[Any, RedactionReport]:
    report = RedactionReport()
    if isinstance(value, str):
        redacted, text_report = redact_text_with_report(value, path=path)
        report.merge(text_report)
        return redacted, report
    if isinstance(value, list):
        out = []
        for index, item in enumerate(value):
            redacted, item_report = redact_with_report(item, path=f"{path}[{index}]")
            report.merge(item_report)
            out.append(redacted)
        return out, report
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            item_path = f"{path}.{key_text}" if path else key_text
            if is_sensitive_key(key_text):
                report.rules.add("sensitive_key")
                report.fields.add(item_path)
                if isinstance(item, str) and HIGH_ENTROPY_RE.search(item):
                    report.rules.add("high_entropy_sensitive_value")
                out[key_text] = "<redacted>"
                continue
            redacted, item_report = redact_with_report(item, path=item_path)
            report.merge(item_report)
            out[key_text] = redacted
        return out, report
    return value, report


def redact(value: Any) -> Any:
    redacted, _ = redact_with_report(value)
    return redacted
