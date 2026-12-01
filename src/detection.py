"""Detection enrichment, confidence, and alert-triage helpers."""

from __future__ import annotations

import math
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


def _normalized_label(label: str) -> str:
    return "".join(character for character in label.strip().casefold() if character.isalnum())


def mitre_for_label(label: str) -> MitreMapping:
    """Return ATT&CK metadata for model labels and supported aliases."""
    return _MAPPINGS.get(_normalized_label(label), _UNKNOWN)


def is_benign(label: str) -> bool:
    return mitre_for_label(label) == _BENIGN


def triage_prediction(label: str, confidence: float, threshold: float) -> AlertTriage:
    """Apply the v2.0 confidence policy to a model prediction."""
    mapping = mitre_for_label(label)
    if mapping == _BENIGN:
        return AlertTriage(alert_status="benign", severity="info")
    if confidence >= threshold:
        return AlertTriage(alert_status="confirmed", severity=mapping.base_severity)
    return AlertTriage(alert_status="needs_review", severity="low")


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
