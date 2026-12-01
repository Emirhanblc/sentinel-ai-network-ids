"""Detection enrichment, confidence, and alert-triage helpers."""

from __future__ import annotations

import math
import os
import threading
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class MitreMapping:
    technique_id: str | None
    technique_name: str | None
    tactic: str | None
    base_severity: str


@dataclass(frozen=True)
class AlertTriage:
    alert_status: str
    severity: str
    triage_reason: str


@dataclass(frozen=True)
class FPMitigationConfig:
    """Environment-backed, auditable false-positive mitigation policy."""

    local_discovery_filter_enabled: bool = True
    window_seconds: float = 10.0
    ddos_min_hits: int = 3
    portscan_min_distinct_ports: int = 3

    @classmethod
    def from_env(cls) -> FPMitigationConfig:
        return cls(
            local_discovery_filter_enabled=_env_bool(
                "FP_LOCAL_DISCOVERY_FILTER_ENABLED", True
            ),
            window_seconds=_env_float("FP_WINDOW_SECONDS", 10.0, minimum=0.1),
            ddos_min_hits=_env_int("DDOS_MIN_HITS_IN_WINDOW", 3, minimum=1),
            portscan_min_distinct_ports=_env_int(
                "PORTSCAN_MIN_DISTINCT_PORTS", 3, minimum=1
            ),
        )


@dataclass
class _WindowEvent:
    observed_at: float
    dst_port: int


class SlidingWindowTracker:
    """Track recent model hits by source and class without retaining packet payloads."""

    def __init__(self, window_seconds: float = 10.0) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.window_seconds = window_seconds
        self._events: dict[tuple[str, str], deque[_WindowEvent]] = defaultdict(deque)
        self._lock = threading.Lock()

    def observe(
        self,
        src_ip: str,
        predicted_class: str,
        dst_port: int,
        observed_at: float,
    ) -> tuple[int, int]:
        with self._lock:
            key = (src_ip, _normalized_label(predicted_class))
            events = self._events[key]
            events.append(_WindowEvent(observed_at, dst_port))
            cutoff = observed_at - self.window_seconds
            while events and events[0].observed_at < cutoff:
                events.popleft()
            if len(self._events) > 4096:
                self._prune(cutoff)
            return len(events), len({event.dst_port for event in events})

    def reset(self) -> None:
        """Clear all state so tests and benchmark runs are deterministic."""
        with self._lock:
            self._events.clear()

    def _prune(self, cutoff: float) -> None:
        stale = [
            key
            for key, events in self._events.items()
            if not events or events[-1].observed_at < cutoff
        ]
        for key in stale:
            del self._events[key]


_DDOS = MitreMapping("T1498", "Network Denial of Service", "Impact", "critical")
_PORT_SCAN = MitreMapping("T1046", "Network Service Discovery", "Discovery", "medium")
_BRUTE_FORCE = MitreMapping("T1110", "Brute Force", "Credential Access", "high")
_BENIGN = MitreMapping(None, None, None, "info")
_UNKNOWN = MitreMapping("T0000", "Unclassified Anomaly", "Unknown", "medium")

_MAPPINGS = {
    "ddos": _DDOS,
    "portscan": _PORT_SCAN,
    "bruteforce": _BRUTE_FORCE,
    "temiz": _BENIGN,
    "benign": _BENIGN,
    "clean": _BENIGN,
    "normal": _BENIGN,
}

_LOCAL_DISCOVERY_MULTICAST = {
    ("224.0.0.251", 5353),
    ("239.255.255.250", 1900),
}
_LOCAL_BROADCAST_PORTS = {137, 138, 5353, 57621}


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().casefold() not in {"0", "false", "no", "off"}


def _env_float(name: str, default: float, *, minimum: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except ValueError:
        return default
    return value if math.isfinite(value) and value >= minimum else default


def _env_int(name: str, default: int, *, minimum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        return default
    return value if value >= minimum else default


def _normalized_label(label: str) -> str:
    return "".join(character for character in label.strip().casefold() if character.isalnum())


def mitre_for_label(label: str) -> MitreMapping:
    """Return ATT&CK metadata for model labels and supported aliases."""
    return _MAPPINGS.get(_normalized_label(label), _UNKNOWN)


def is_benign(label: str) -> bool:
    return mitre_for_label(label) == _BENIGN


def is_local_discovery(packet: Any) -> bool:
    """Recognize narrow, configurable local discovery patterns."""
    protocol = str(_packet_value(packet, "protocol", "")).upper()
    dst_ip = str(_packet_value(packet, "dst_ip", ""))
    dst_port = int(_packet_value(packet, "dst_port", -1))
    if protocol != "UDP":
        return False
    if (dst_ip, dst_port) in _LOCAL_DISCOVERY_MULTICAST:
        return True
    return dst_ip.endswith(".255") and dst_port in _LOCAL_BROADCAST_PORTS


def _packet_value(packet: Any, key: str, default: Any) -> Any:
    if isinstance(packet, dict):
        return packet.get(key, default)
    return getattr(packet, key, default)


def triage_prediction(
    label: str,
    confidence: float,
    threshold: float,
    *,
    packet: Any | None = None,
    tracker: SlidingWindowTracker | None = None,
    config: FPMitigationConfig | None = None,
    observed_at: float = 0.0,
) -> AlertTriage:
    """Apply confidence, protocol FP filtering, and optional stateful corroboration."""
    mapping = mitre_for_label(label)
    if mapping == _BENIGN:
        return AlertTriage("benign", "info", "model_classified_benign")

    if packet is None:
        if confidence < threshold:
            return AlertTriage("needs_review", "low", "low_confidence_below_threshold")
        return AlertTriage("confirmed", mapping.base_severity, "confirmed_ml_confidence")

    policy = config or FPMitigationConfig.from_env()
    if policy.local_discovery_filter_enabled and is_local_discovery(packet):
        return AlertTriage("suppressed_fp", "info", "benign_local_multicast_noise")

    hits = distinct_ports = 0
    if tracker is not None and _normalized_label(label) in {"ddos", "portscan"}:
        hits, distinct_ports = tracker.observe(
            str(_packet_value(packet, "src_ip", "")),
            label,
            int(_packet_value(packet, "dst_port", 0)),
            observed_at,
        )

    if confidence < threshold:
        if (
            tracker is not None
            and _normalized_label(label) == "portscan"
            and distinct_ports >= policy.portscan_min_distinct_ports
        ):
            return AlertTriage("confirmed", mapping.base_severity, "confirmed_ml_and_behavior")
        return AlertTriage("needs_review", "low", "low_confidence_below_threshold")

    if tracker is not None:
        if _normalized_label(label) == "ddos" and hits < policy.ddos_min_hits:
            return AlertTriage("needs_review", "low", "transient_spike_uncorroborated")
        if (
            _normalized_label(label) == "portscan"
            and distinct_ports < policy.portscan_min_distinct_ports
        ):
            return AlertTriage("needs_review", "low", "insufficient_distinct_ports")

    return AlertTriage("confirmed", mapping.base_severity, "confirmed_ml_and_behavior")


def prediction_confidence(model: Any, frame: Any, predicted_label: str) -> float:
    """Return the predicted class probability, preserving old models safely."""
    predict_proba = getattr(model, "predict_proba", None)
    if not callable(predict_proba):
        return 1.0
    try:
        probabilities = list(predict_proba(frame)[0])
        classes = list(getattr(model, "classes_", ()))
        if classes and predicted_label in classes:
            confidence = float(probabilities[classes.index(predicted_label)])
        else:
            confidence = float(max(probabilities))
        if not math.isfinite(confidence):
            return 1.0
        return round(min(1.0, max(0.0, confidence)), 4)
    except Exception:
        return 1.0
