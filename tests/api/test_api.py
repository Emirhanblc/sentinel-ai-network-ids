import json
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, inspect, select, text

from src.api.database import Base, SessionLocal, engine
from src.api.main import app, migrate_existing_database
from src.api.models import Traffic


class DummyModel:
    def __init__(self, label: str) -> None:
        self.label = label

    def predict(self, frame):
        return [self.label]


class ProbabilisticModel(DummyModel):
    classes_ = ["DDoS", "Port Scan", "Temiz"]

    def __init__(self, label: str, probabilities: list[float]) -> None:
        super().__init__(label)
        self.probabilities = probabilities

    def predict_proba(self, frame):
        return [self.probabilities]


@pytest.fixture()
def client() -> Iterator[TestClient]:
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Path(os.environ["SIEM_LOG_PATH"]).unlink(missing_ok=True)
    with TestClient(app) as test_client:
        yield test_client


def packet() -> dict[str, object]:
    return {
        "timestamp": "2026-10-26T10:00:00Z",
        "protocol": "TCP",
        "src_ip": "10.0.0.10",
        "dst_ip": "10.0.0.20",
        "src_port": 50000,
        "dst_port": 22,
        "packet_size": 60,
        "send_rate": 15.0,
        "syn": True,
        "ack": False,
    }


def test_health_uses_fallback_when_trained_model_is_missing(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["ready"] is True
    assert response.json()["model"] == "fallback"
    assert response.json()["database"] == "reachable"


def test_invalid_request_is_422_and_not_stored(client: TestClient) -> None:
    app.state.model = DummyModel("Temiz")
    payload = packet()
    del payload["src_ip"]
    response = client.post("/predict", json=payload)

    assert response.status_code == 422
    with SessionLocal() as session:
        assert session.scalar(select(func.count()).select_from(Traffic)) == 0


def test_threat_creates_traffic_and_alert(client: TestClient) -> None:
    app.state.model = DummyModel("Port Scan")
    responses = []
    for dst_port in (7, 10, 15):
        payload = packet()
        payload["dst_port"] = dst_port
        responses.append(client.post("/predict", json=payload))
    response = responses[-1]

    assert response.status_code == 200
    assert response.json()["verdict"] == "Tehdit"
    assert response.json()["confidence"] == 1.0
    assert response.json()["severity"] == "medium"
    assert response.json()["alert_status"] == "confirmed"
    assert response.json()["triage_reason"] == "confirmed_ml_and_behavior"
    assert response.json()["mitre_technique_id"] == "T1046"
    assert len(client.get("/traffic").json()) == 3
    assert len(client.get("/alerts").json()) == 3
    exported = client.get("/siem/export").json()
    assert exported[0]["event"]["action"] == "Port Scan"
    assert exported[0]["network"]["transport"] == "tcp"
    lines = Path(os.environ["SIEM_LOG_PATH"]).read_text(encoding="utf-8").splitlines()
    written = json.loads(lines[-1])
    assert written["event"]["kind"] == "alert"
    assert written["threat"]["technique"]["id"] == "T1046"
    assert written["sentinel"]["triage_reason"] == "confirmed_ml_and_behavior"


def test_low_confidence_threat_needs_review(client: TestClient) -> None:
    app.state.model = ProbabilisticModel("DDoS", [0.72, 0.08, 0.20])
    response = client.post("/predict", json=packet())

    assert response.status_code == 200
    assert response.json()["confidence"] == 0.72
    assert response.json()["severity"] == "low"
    assert response.json()["alert_status"] == "needs_review"
    assert response.json()["triage_reason"] == "low_confidence_below_threshold"
    alert = client.get("/alerts").json()[0]
    assert alert["mitre_tactic"] == "Impact"


def test_metrics_returns_training_report(client: TestClient, tmp_path, monkeypatch) -> None:
    path = tmp_path / "metrics.json"
    path.write_text('{"accuracy": 0.9889, "labels": ["Temiz"]}', encoding="utf-8")
    monkeypatch.setattr("src.api.main.METRICS_PATH", path)

    response = client.get("/metrics")
    assert response.status_code == 200
    assert response.json()["accuracy"] == 0.9889
    assert response.json()["labels"] == ["Temiz"]


def test_metrics_missing_file_is_404(client: TestClient, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("src.api.main.METRICS_PATH", tmp_path / "missing.json")
    response = client.get("/metrics")
    assert response.status_code == 404


def test_clean_filter_and_limit_validation(client: TestClient) -> None:
    app.state.model = DummyModel("Temiz")
    client.post("/predict", json=packet())

    rows = client.get("/traffic?verdict=Temiz&limit=1")
    assert rows.status_code == 200 and len(rows.json()) == 1
    assert client.get("/traffic?limit=501").status_code == 422
    assert client.get("/alerts").json() == []


def test_existing_alert_table_is_migrated_idempotently(client: TestClient) -> None:
    with engine.begin() as connection:
        connection.execute(text("DROP TABLE alerts"))
        connection.execute(
            text(
                """
                CREATE TABLE alerts (
                    id INTEGER PRIMARY KEY,
                    traffic_id INTEGER NOT NULL,
                    captured_at DATETIME NOT NULL,
                    label VARCHAR(32) NOT NULL,
                    src_ip VARCHAR(45) NOT NULL,
                    dst_ip VARCHAR(45) NOT NULL,
                    dst_port INTEGER NOT NULL
                )
                """
            )
        )

    migrate_existing_database()
    migrate_existing_database()

    columns = {column["name"] for column in inspect(engine).get_columns("alerts")}
    assert {
        "confidence",
        "severity",
        "alert_status",
        "triage_reason",
        "mitre_tactic",
        "mitre_technique_id",
        "mitre_technique_name",
    } <= columns
