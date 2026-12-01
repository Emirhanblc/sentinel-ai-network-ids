import pytest

from src.detection import mitre_for_label, triage_prediction


@pytest.mark.parametrize(
    ("label", "technique_id", "technique_name", "tactic", "severity"),
    [
        ("DDoS", "T1498", "Network Denial of Service", "Impact", "critical"),
        ("Port Scan", "T1046", "Network Service Discovery", "Discovery", "medium"),
        ("PortScan", "T1046", "Network Service Discovery", "Discovery", "medium"),
        ("Brute Force", "T1110", "Brute Force", "Credential Access", "high"),
        ("BruteForce", "T1110", "Brute Force", "Credential Access", "high"),
        ("Temiz", None, None, None, "info"),
        ("Benign", None, None, None, "info"),
        ("Clean", None, None, None, "info"),
        ("Normal", None, None, None, "info"),
        ("Unexpected Attack", "T0000", "Unclassified Anomaly", "Unknown", "medium"),
    ],
)
def test_mitre_mapping(
    label: str,
    technique_id: str | None,
    technique_name: str | None,
    tactic: str | None,
    severity: str,
) -> None:
    mapping = mitre_for_label(label)
    assert mapping.technique_id == technique_id
    assert mapping.technique_name == technique_name
    assert mapping.tactic == tactic
    assert mapping.base_severity == severity


def test_confidence_threshold_triage() -> None:
    at_threshold = triage_prediction("DDoS", confidence=0.80, threshold=0.80)
    below_threshold = triage_prediction("DDoS", confidence=0.7999, threshold=0.80)
    benign = triage_prediction("Temiz", confidence=0.2, threshold=0.80)

    assert (at_threshold.alert_status, at_threshold.severity) == ("confirmed", "critical")
    assert (below_threshold.alert_status, below_threshold.severity) == ("needs_review", "low")
    assert (benign.alert_status, benign.severity) == ("benign", "info")
