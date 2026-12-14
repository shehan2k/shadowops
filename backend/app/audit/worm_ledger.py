from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any
import uuid

GENESIS_HASH = "0" * 64


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(
    prev_hash: str,
    seq: int,
    timestamp: str,
    event_type: str,
    payload_json: str,
) -> str:
    material = f"{prev_hash}|{seq}|{timestamp}|{event_type}|{payload_json}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


class WormAuditLedger:
    """Append-only, SHA-256 hash-chained audit log for ShadowOps state & agent decisions."""

    def __init__(self, ledger_path: str | Path) -> None:
        self.path = Path(ledger_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.touch(exist_ok=True)

    def _read_entries(self) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                raw = line.strip()
                if raw:
                    entries.append(json.loads(raw))
        return entries

    def append(
        self,
        event_type: str,
        payload: dict[str, Any],
        actor: str = "shadowops-soc",
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        payload_json = canonical_json(payload)
        timestamp = datetime.now(timezone.utc).isoformat()
        event_id = str(uuid.uuid4())
        corr_id = correlation_id or event_id

        with self.path.open("a+", encoding="utf-8") as fh:
            fh.seek(0)
            lines = [ln.strip() for ln in fh if ln.strip()]
            if lines:
                last = json.loads(lines[-1])
                seq = int(last["seq"]) + 1
                prev_hash = str(last["entry_hash"])
            else:
                seq = 1
                prev_hash = GENESIS_HASH

            entry_hash = compute_entry_hash(
                prev_hash=prev_hash,
                seq=seq,
                timestamp=timestamp,
                event_type=event_type,
                payload_json=payload_json,
            )

            record = {
                "seq": seq,
                "event_id": event_id,
                "correlation_id": corr_id,
                "timestamp": timestamp,
                "actor": actor,
                "event_type": event_type,
                "payload": json.loads(payload_json),
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            }

            fh.seek(0, 2)
            fh.write(canonical_json(record) + "\n")
            fh.flush()

        return record

    def verify_chain(self) -> tuple[bool, list[str]]:
        """Validate sequence numbering, prev_hash links, and SHA-256 digests."""
        errors: list[str] = []
        entries = self._read_entries()
        expected_prev = GENESIS_HASH

        for idx, entry in enumerate(entries, start=1):
            seq = entry.get("seq")
            if seq != idx:
                errors.append(f"Line {idx}: expected seq={idx}, got {seq}")

            prev_hash = entry.get("prev_hash")
            if prev_hash != expected_prev:
                errors.append(
                    f"Seq {seq}: prev_hash mismatch (expected {expected_prev}, got {prev_hash})"
                )

            payload_json = canonical_json(entry.get("payload", {}))
            recomputed = compute_entry_hash(
                prev_hash=str(prev_hash),
                seq=int(seq),
                timestamp=str(entry.get("timestamp", "")),
                event_type=str(entry.get("event_type", "")),
                payload_json=payload_json,
            )

            if recomputed != entry.get("entry_hash"):
                errors.append(
                    f"Seq {seq}: entry_hash tampered (expected {recomputed}, got {entry.get('entry_hash')})"
                )

            expected_prev = str(entry.get("entry_hash", ""))

        return (len(errors) == 0, errors)