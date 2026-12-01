import json

from src.siem import append_jsonl, build_ecs_alert


def test_siem_jsonl_writer_produces_valid_ecs_line(tmp_path) -> None:
    payload = build_ecs_alert(
        timestamp="2026-12-01T09:00:00Z",
        predicted_class="DDoS",
        severity="critical",
        alert_status="confirmed",
        triage_reason="confirmed_ml_and_behavior",
        src_ip="10.0.0.8",
        src_port=54321,
        dst_ip="10.0.0.10",
        dst_port=443,
        transport="TCP",
        network_bytes=1500,
        mitre_tactic="Impact",
        mitre_technique_id="T1498",
        mitre_technique_name="Network Denial of Service",
        confidence=0.94234,
        threshold=0.80,
    )
    output = append_jsonl(payload, tmp_path / "nested" / "alerts.jsonl")

    lines = output.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    decoded = json.loads(lines[0])
    assert decoded["@timestamp"] == "2026-12-01T09:00:00Z"
    assert decoded["event"] == {
        "kind": "alert",
        "category": ["network", "intrusion_detection"],
        "action": "DDoS",
        "severity": "critical",
        "outcome": "confirmed",
    }
    assert decoded["source"] == {"ip": "10.0.0.8", "port": 54321}
    assert decoded["destination"] == {"ip": "10.0.0.10", "port": 443}
    assert decoded["network"] == {"transport": "tcp", "bytes": 1500}
    assert decoded["threat"]["technique"]["id"] == "T1498"
    assert decoded["sentinel"] == {
        "confidence": 0.9423,
        "threshold": 0.8,
        "model_version": "v2.0",
        "triage_reason": "confirmed_ml_and_behavior",
    }
