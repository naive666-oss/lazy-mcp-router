from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from collections import deque
from dataclasses import asdict
from pathlib import Path
from typing import Any

from lazy_mcp_router.models import AuditEvent
from lazy_mcp_router.redaction import redact_text, redact_with_report


def payload_hash(value: Any) -> str | None:
    if value is None:
        return None
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return f"sha256:{hashlib.sha256(payload.encode('utf-8')).hexdigest()}"


def short_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]


class AuditLog:
    def __init__(
        self,
        path: Path | None = None,
        *,
        memory_limit: int = 200,
        max_disk_receipts: int = 5000,
        max_file_bytes: int | None = None,
        file_mode: str = "600",
    ) -> None:
        self.path = path
        self.memory_limit = memory_limit
        self.max_disk_receipts = max_disk_receipts
        self.max_file_bytes = max_file_bytes
        self.file_mode = file_mode
        self.session_id = self._new_session_id()
        self.events: deque[AuditEvent] = deque(maxlen=memory_limit)
        self._by_id: dict[str, AuditEvent] = {}
        self._total_count = 0
        self._disk_count = 0
        self._log_full = False
        self._lock = threading.RLock()

    @property
    def log_enabled(self) -> bool:
        return self.path is not None

    @property
    def log_full(self) -> bool:
        return self._log_full

    @property
    def disk_count(self) -> int:
        return self._disk_count

    @property
    def count(self) -> int:
        return self._total_count

    def record(self, event: AuditEvent) -> AuditEvent:
        receipt = self._to_receipt(event)
        with self._lock:
            self.events.append(receipt)
            self._total_count += 1
            self._by_id = {item.receipt_id or "": item for item in self.events}
            self._write_jsonl(receipt)
        return receipt

    def recent(self, limit: int = 20) -> list[dict]:
        with self._lock:
            return [asdict(event) for event in list(self.events)[-limit:]]

    def get(self, receipt_id: str) -> dict | None:
        with self._lock:
            event = self._by_id.get(receipt_id)
        return asdict(event) if event else None

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "receipt_count": self._total_count,
                "receipt_memory_count": len(self.events),
                "receipt_log_enabled": self.log_enabled,
                "receipt_log_full": self._log_full,
                "receipt_disk_count": self._disk_count,
                "receipt_log_path": str(self.path) if self.path else None,
                "session_id": self.session_id,
            }

    def _to_receipt(self, event: AuditEvent) -> AuditEvent:
        detail = event.detail
        input_value = detail.get("input") if isinstance(detail, dict) else None
        output_value = detail.get("output") if isinstance(detail, dict) else None
        _, input_report = redact_with_report(input_value, path="input")
        _, output_report = redact_with_report(output_value, path="output")
        failure_reason = self._safe_failure_reason(event.failure_reason)
        _, failure_report = redact_with_report(failure_reason, path="failure_reason")

        rules = set(event.redaction_rules)
        fields = set(event.redacted_fields)
        for report in (input_report, output_report, failure_report):
            rules.update(report.rules)
            fields.update(report.fields)

        receipt_id = event.receipt_id or self._new_receipt_id(event)
        return AuditEvent(
            kind=event.kind,
            backend_id=event.backend_id,
            status=event.status,
            receipt_id=receipt_id,
            session_id=event.session_id or self.session_id,
            tool_id=event.tool_id,
            risk=event.risk,
            policy_decision=event.policy_decision,
            policy_reason=event.policy_reason,
            schema_hash=event.schema_hash,
            input_hash=event.input_hash or payload_hash(input_value),
            output_hash=event.output_hash or payload_hash(output_value),
            redaction_status="hit" if rules else event.redaction_status,
            redaction_rules=sorted(rules),
            redacted_fields=sorted(fields),
            failure_reason=failure_reason,
            latency_ms=event.latency_ms,
            pid=event.pid,
            detail={},
            ts=event.ts,
        )

    def _safe_failure_reason(self, value: str | None) -> str | None:
        if value is None:
            return None
        return redact_text(value)[:240]

    def _new_session_id(self) -> str:
        now_ms = int(time.time() * 1000)
        return f"router_{now_ms}_{secrets.token_hex(3)}"

    def _new_receipt_id(self, event: AuditEvent) -> str:
        now_ms = int(time.time() * 1000)
        seed = f"{self.session_id}:{event.kind}:{event.backend_id}:{event.tool_id}:{event.ts}"
        return f"evt_{now_ms}_{short_hash(seed)[:6]}"

    def _write_jsonl(self, receipt: AuditEvent) -> None:
        if not self.path or self._log_full:
            return
        if self._disk_count >= self.max_disk_receipts:
            self._log_full = True
            return
        encoded = json.dumps(asdict(receipt), ensure_ascii=False, sort_keys=True) + "\n"
        if self._would_exceed_file_limit(len(encoded.encode("utf-8"))):
            self._log_full = True
            return
        mode = self._file_mode_int()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8", opener=_opener(mode)) as fh:
            fh.write(encoded)
        self._chmod_receipt_file(mode)
        self._disk_count += 1

    def _would_exceed_file_limit(self, next_bytes: int) -> bool:
        if self.max_file_bytes is None or self.max_file_bytes <= 0:
            return False
        try:
            current_bytes = self.path.stat().st_size if self.path else 0
        except OSError:
            current_bytes = 0
        return current_bytes + next_bytes > self.max_file_bytes

    def _file_mode_int(self) -> int:
        try:
            mode = int(self.file_mode, 8)
        except ValueError:
            mode = 0o600
        return mode or 0o600

    def _chmod_receipt_file(self, mode: int) -> None:
        if self.path is None:
            return
        try:
            self.path.chmod(mode)
        except OSError:
            self._log_full = True


def _opener(mode: int):
    def open_with_mode(path: str, flags: int) -> int:
        return os.open(path, flags, mode)

    return open_with_mode
