from pathlib import Path

import pytest

from scripts.benchmark_fp import REPORT_PATH, evaluate
from src.detection import (
    FPMitigationConfig,
    SlidingWindowTracker,
    mitre_for_label,
    triage_prediction,
)


@pytest.fixture()
def policy() -> FPMitigationConfig:
    return FPMitigationConfig(
        local_discovery_filter_enabled=True,
        window_seconds=10.0,
        ddos_min_hits=3,
        portscan_min_distinct_ports=3,
    )


def packet(**overrides: object) -> dict[str, object]:
    record: dict[str, object] = {
        "timestamp": "2026-12-01T09:00:00Z",
        "protocol": "TCP",
        "src_ip": "10.1.1.177",
        "dst_ip": "2.17.229.65",
        "src_port": 53124,
        "dst_port": 80,
        "packet_size": 1500,
        "send_rate": 500.0,
        "syn": False,
        "ack": True,
    }
    record.update(overrides)
    return record


def test_isolated_outbound_http_spike_is_not_confirmed_ddos(
    policy: FPMitigationConfig,
) -> None:
    tracker = SlidingWindowTracker(policy.window_seconds)
    result = triage_prediction(
        "DDoS",
        0.97,
        0.80,
        packet=packet(),
        tracker=tracker,
        config=policy,
        observed_at=1.0,
    )

    assert result.alert_status == "needs_review"
    assert result.severity == "low"
    assert result.triage_reason == "transient_spike_uncorroborated"


@pytest.mark.parametrize(
    ("dst_ip", "dst_port"),
    [("224.0.0.251", 5353), ("239.255.255.250", 1900)],
)
def test_local_discovery_is_audited_and_suppressed(
    policy: FPMitigationConfig,
    dst_ip: str,
    dst_port: int,
) -> None:
    result = triage_prediction(
        "Port Scan",
        0.97,
        0.80,
        packet=packet(protocol="UDP", dst_ip=dst_ip, dst_port=dst_port),
        tracker=SlidingWindowTracker(policy.window_seconds),
        config=policy,
        observed_at=1.0,
    )

    assert result.alert_status == "suppressed_fp"
    assert result.severity == "info"
    assert result.triage_reason == "benign_local_multicast_noise"


def test_true_attacks_remain_confirmed_with_mitre_ids(policy: FPMitigationConfig) -> None:
    tracker = SlidingWindowTracker(policy.window_seconds)
    ddos_results = [
        triage_prediction(
            "DDoS",
            0.97,
            0.80,
            packet=packet(src_ip="198.51.100.40", src_port=41000 + index),
            tracker=tracker,
            config=policy,
            observed_at=float(index),
        )
        for index in range(3)
    ]
    assert ddos_results[-1].alert_status == "confirmed"
    assert mitre_for_label("DDoS").technique_id == "T1498"

    tracker.reset()
    scan_results = [
        triage_prediction(
            "Port Scan",
            0.97,
            0.80,
            packet=packet(
                src_ip="203.0.113.25",
                dst_ip="10.20.0.20",
                dst_port=dst_port,
                packet_size=40,
                send_rate=2000.0,
            ),
            tracker=tracker,
            config=policy,
            observed_at=float(index),
        )
        for index, dst_port in enumerate((7, 10, 15))
    ]
    assert scan_results[-1].alert_status == "confirmed"
    assert mitre_for_label("Port Scan").technique_id == "T1046"

    brute_force = triage_prediction(
        "Brute Force",
        0.97,
        0.80,
        packet=packet(dst_port=22, packet_size=80, send_rate=5.0),
        tracker=tracker,
        config=policy,
        observed_at=20.0,
    )
    assert brute_force.alert_status == "confirmed"
    assert mitre_for_label("Brute Force").technique_id == "T1110"


def test_tracker_reset_removes_corroboration_state(policy: FPMitigationConfig) -> None:
    tracker = SlidingWindowTracker(policy.window_seconds)
    for observed_at in (1.0, 2.0):
        triage_prediction(
            "DDoS",
            0.97,
            0.80,
            packet=packet(),
            tracker=tracker,
            config=policy,
            observed_at=observed_at,
        )
    tracker.reset()
    result = triage_prediction(
        "DDoS",
        0.97,
        0.80,
        packet=packet(),
        tracker=tracker,
        config=policy,
        observed_at=3.0,
    )
    assert result.triage_reason == "transient_spike_uncorroborated"


def test_benchmark_runs_and_writes_valid_metrics(tmp_path: Path) -> None:
    report_path = tmp_path / "fp_analysis_report.md"
    original_report = REPORT_PATH.read_text(encoding="utf-8") if REPORT_PATH.is_file() else None

    metrics = evaluate(report_path=report_path)

    assert metrics["total_benign"] >= 150
    assert metrics["baseline_fp"] > 0
    assert 0 <= metrics["mitigated_fp"] <= metrics["baseline_fp"]
    assert 0.0 <= metrics["after_fpr"] <= metrics["before_fpr"] <= 100.0
    assert metrics["baseline_causes"]
    assert all(result["mitigated"] for result in metrics["attacks"].values())
    assert report_path.is_file()
    assert "`triage_reason`" in report_path.read_text(encoding="utf-8")
    if original_report is not None:
        assert REPORT_PATH.read_text(encoding="utf-8") == original_report
