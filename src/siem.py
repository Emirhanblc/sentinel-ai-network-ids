"""ECS-compatible JSONL output and optional webhook delivery."""

from __future__ import annotations

import json
import logging
import os
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

LOGGER = logging.getLogger(__name__)
DEFAULT_SIEM_LOG_PATH = "logs/siem_alerts.jsonl"
_WRITE_LOCK = threading.Lock()


def _utc_timestamp(value: datetime | str) -> str:
    parsed = value if isinstance(value, datetime) else datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")


def build_ecs_alert(
    *,
    timestamp: datetime | str,
    predicted_class: str,
    severity: str,
    alert_status: str,
    triage_reason: str,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    transport: str,
    network_bytes: int,
    mitre_tactic: str | None,
    mitre_technique_id: str | None,
    mitre_technique_name: str | None,
    confidence: float,
    threshold: float,
) -> dict[str, Any]:
    """Build one Sentinel alert using Elastic Common Schema field groups."""
    return {
        "@timestamp": _utc_timestamp(timestamp),
        "event": {
            "kind": "alert",
            "category": ["network", "intrusion_detection"],
            "action": predicted_class,
            "severity": severity,
            "outcome": alert_status,
        },
        "source": {"ip": src_ip, "port": src_port},
        "destination": {"ip": dst_ip, "port": dst_port},
        "network": {"transport": transport.casefold(), "bytes": network_bytes},
        "threat": {
            "framework": "MITRE ATT&CK",
            "tactic": {"name": mitre_tactic},
            "technique": {"id": mitre_technique_id, "name": mitre_technique_name},
        },
        "sentinel": {
            "confidence": round(float(confidence), 4),
            "threshold": float(threshold),
            "model_version": "v2.0",
            "triage_reason": triage_reason,
        },
    }


def append_jsonl(payload: dict[str, Any], path: str | Path | None = None) -> Path:
    """Append a complete ECS payload as one UTF-8 JSON line."""
    target = Path(path or os.getenv("SIEM_LOG_PATH", DEFAULT_SIEM_LOG_PATH))
    target.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    with _WRITE_LOCK, target.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(line + "\n")
    return target


def _post_webhook(url: str, payload: dict[str, Any], timeout: float) -> None:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if not 200 <= response.status < 300:
                raise RuntimeError(f"HTTP {response.status}")
    except (OSError, RuntimeError, TimeoutError, urllib.error.URLError) as exc:
        LOGGER.warning("SIEM webhook delivery failed: %s", exc)


def dispatch_webhook(
    payload: dict[str, Any],
    url: str | None = None,
    *,
    timeout: float = 2.0,
) -> None:
    """Deliver an alert off the inference path when a webhook is configured."""
    target = (url if url is not None else os.getenv("SIEM_WEBHOOK_URL", "")).strip()
    if not target:
        return
    threading.Thread(
        target=_post_webhook,
        args=(target, payload, timeout),
        name="sentinel-siem-webhook",
        daemon=True,
    ).start()
