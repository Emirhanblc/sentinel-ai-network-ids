"""FastAPI tabanlı IDS karar ve kayıt servisi."""

from __future__ import annotations

import json
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from time import monotonic
from typing import Annotated, Literal

import joblib
from fastapi import Depends, FastAPI, HTTPException, Query
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from src.api.database import Base, SessionLocal, engine
from src.api.models import Alert, Traffic
from src.api.schemas import AlertResponse, PacketFeatures, PredictionResponse, TrafficResponse
from src.detection import (
    FPMitigationConfig,
    SlidingWindowTracker,
    is_benign,
    mitre_for_label,
    prediction_confidence,
    triage_prediction,
)
from src.detection.fallback import FallbackTrafficModel
from src.detection.features import model_frame
from src.siem import append_jsonl, build_ecs_alert, dispatch_webhook

MODEL_PATH = Path(os.getenv("MODEL_PATH", "models/model.pkl"))
METRICS_PATH = Path(os.getenv("METRICS_PATH", "models/metrics.json"))
LOGGER = logging.getLogger(__name__)


def _confidence_threshold() -> float:
    try:
        threshold = float(os.getenv("ALERT_CONFIDENCE_THRESHOLD", "0.80"))
    except ValueError:
        return 0.80
    return threshold if 0.0 <= threshold <= 1.0 else 0.80


ALERT_CONFIDENCE_THRESHOLD = _confidence_threshold()
FP_MITIGATION_CONFIG = FPMitigationConfig.from_env()
TRIAGE_TRACKER = SlidingWindowTracker(FP_MITIGATION_CONFIG.window_seconds)

_ALERT_COLUMN_MIGRATIONS = {
    "confidence": "DOUBLE PRECISION NOT NULL DEFAULT 1.0",
    "severity": "VARCHAR(16) NOT NULL DEFAULT 'medium'",
    "alert_status": "VARCHAR(16) NOT NULL DEFAULT 'confirmed'",
    "triage_reason": "VARCHAR(64) NOT NULL DEFAULT 'legacy_unclassified'",
    "mitre_tactic": "VARCHAR(32)",
    "mitre_technique_id": "VARCHAR(16)",
    "mitre_technique_name": "VARCHAR(128)",
}


def get_session():
    with SessionLocal() as session:
        yield session


def _rows(session: Session, statement):
    try:
        return list(session.scalars(statement))
    except SQLAlchemyError as exc:
        raise HTTPException(status_code=503, detail="Veritabanı hazır değil.") from exc


def database_ready() -> bool:
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return True
    except SQLAlchemyError:
        return False


def migrate_existing_database() -> None:
    """Add v2.0 alert fields without replacing an existing database volume."""
    existing = {column["name"] for column in inspect(engine).get_columns("alerts")}
    missing = {
        name: definition
        for name, definition in _ALERT_COLUMN_MIGRATIONS.items()
        if name not in existing
    }
    if not missing:
        return
    with engine.begin() as connection:
        for name, definition in missing.items():
            connection.execute(text(f"ALTER TABLE alerts ADD COLUMN {name} {definition}"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.model = None
    app.state.model_mode = "unavailable"
    app.state.model_error = None
    TRIAGE_TRACKER.reset()
    try:
        app.state.model = joblib.load(MODEL_PATH)
        app.state.model_mode = "trained"
    except Exception as exc:
        app.state.model = FallbackTrafficModel()
        app.state.model_mode = "fallback"
        app.state.model_error = (
            f"{type(exc).__name__}: eğitilmiş model yüklenemedi; demo modeli kullanılıyor"
        )
    try:
        Base.metadata.create_all(engine)
        migrate_existing_database()
    except SQLAlchemyError:
        pass
    yield


app = FastAPI(title="Yapay Zeka Destekli IDS", version="2.0.0", lifespan=lifespan)


@app.get("/metrics")
def metrics() -> dict[str, object]:
    if not METRICS_PATH.is_file():
        raise HTTPException(status_code=404, detail="Eğitim metrikleri bulunamadı.")
    try:
        payload = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=500, detail="Metrik dosyası okunamadı.") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=500, detail="Metrik dosyası geçersiz.")
    return payload


@app.get("/health")
def health() -> dict[str, object]:
    model_ok = app.state.model is not None
    db_ok = database_ready()
    return {
        "status": "ready" if model_ok and db_ok else "not_ready",
        "ready": model_ok and db_ok,
        "model": app.state.model_mode if model_ok else "unavailable",
        "database": "reachable" if db_ok else "unreachable",
        "detail": app.state.model_error,
    }


@app.post("/predict", response_model=PredictionResponse)
def predict(packet: PacketFeatures, session: Session = Depends(get_session)) -> PredictionResponse:
    if app.state.model is None:
        raise HTTPException(status_code=503, detail="Model hazır değil.")
    try:
        frame = model_frame(packet.model_dump())
        label = str(app.state.model.predict(frame)[0])
        confidence = prediction_confidence(app.state.model, frame, label)
    except Exception as exc:
        raise HTTPException(status_code=500, detail="Model çıkarımı başarısız.") from exc
    mapping = mitre_for_label(label)
    triage = triage_prediction(
        label,
        confidence,
        ALERT_CONFIDENCE_THRESHOLD,
        packet=packet,
        tracker=TRIAGE_TRACKER,
        config=FP_MITIGATION_CONFIG,
        observed_at=monotonic(),
    )
    verdict: Literal["Temiz", "Tehdit"] = "Temiz" if is_benign(label) else "Tehdit"
    traffic = Traffic(
        captured_at=packet.timestamp,
        protocol=packet.protocol,
        src_ip=str(packet.src_ip),
        dst_ip=str(packet.dst_ip),
        src_port=packet.src_port,
        dst_port=packet.dst_port,
        packet_size=packet.packet_size,
        send_rate=packet.send_rate,
        syn=packet.syn,
        ack=packet.ack,
        verdict=verdict,
        label=label,
    )
    try:
        session.add(traffic)
        session.flush()
        if verdict == "Tehdit":
            session.add(
                Alert(
                    traffic_id=traffic.id,
                    captured_at=packet.timestamp,
                    label=label,
                    src_ip=str(packet.src_ip),
                    dst_ip=str(packet.dst_ip),
                    dst_port=packet.dst_port,
                    confidence=confidence,
                    severity=triage.severity,
                    alert_status=triage.alert_status,
                    triage_reason=triage.triage_reason,
                    mitre_tactic=mapping.tactic,
                    mitre_technique_id=mapping.technique_id,
                    mitre_technique_name=mapping.technique_name,
                )
            )
        session.commit()
    except SQLAlchemyError as exc:
        session.rollback()
        raise HTTPException(status_code=503, detail="Veritabanı hazır değil.") from exc
    if verdict == "Tehdit":
        payload = build_ecs_alert(
            timestamp=packet.timestamp,
            predicted_class=label,
            severity=triage.severity,
            alert_status=triage.alert_status,
            triage_reason=triage.triage_reason,
            src_ip=str(packet.src_ip),
            src_port=packet.src_port,
            dst_ip=str(packet.dst_ip),
            dst_port=packet.dst_port,
            transport=packet.protocol,
            network_bytes=packet.packet_size,
            mitre_tactic=mapping.tactic,
            mitre_technique_id=mapping.technique_id,
            mitre_technique_name=mapping.technique_name,
            confidence=confidence,
            threshold=ALERT_CONFIDENCE_THRESHOLD,
        )
        try:
            append_jsonl(payload)
        except OSError as exc:
            LOGGER.warning("SIEM JSONL write failed: %s", exc)
        dispatch_webhook(payload)
    return PredictionResponse(
        verdict=verdict,
        label=label,
        id=traffic.id,
        confidence=confidence,
        severity=triage.severity,
        alert_status=triage.alert_status,
        triage_reason=triage.triage_reason,
        mitre_tactic=mapping.tactic,
        mitre_technique_id=mapping.technique_id,
        mitre_technique_name=mapping.technique_name,
    )


@app.get("/traffic", response_model=list[TrafficResponse])
def traffic(
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    verdict: Literal["Temiz", "Tehdit"] | None = None,
    session: Session = Depends(get_session),
) -> list[Traffic]:
    statement = select(Traffic)
    if verdict is not None:
        statement = statement.where(Traffic.verdict == verdict)
    return _rows(session, statement.order_by(Traffic.captured_at.desc()).limit(limit))


@app.get("/alerts", response_model=list[AlertResponse])
def alerts(
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    session: Session = Depends(get_session),
) -> list[Alert]:
    statement = select(Alert).order_by(Alert.captured_at.desc()).limit(limit)
    return _rows(session, statement)


@app.get("/siem/export")
def siem_export(
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    session: Session = Depends(get_session),
) -> list[dict[str, object]]:
    statement = (
        select(Alert, Traffic)
        .join(Traffic, Alert.traffic_id == Traffic.id)
        .order_by(Alert.captured_at.desc())
        .limit(limit)
    )
    try:
        rows = session.execute(statement).all()
    except SQLAlchemyError as exc:
        raise HTTPException(status_code=503, detail="Veritabanı hazır değil.") from exc
    return [
        build_ecs_alert(
            timestamp=alert.captured_at,
            predicted_class=alert.label,
            severity=alert.severity,
            alert_status=alert.alert_status,
            triage_reason=alert.triage_reason,
            src_ip=alert.src_ip,
            src_port=traffic.src_port,
            dst_ip=alert.dst_ip,
            dst_port=alert.dst_port,
            transport=traffic.protocol,
            network_bytes=traffic.packet_size,
            mitre_tactic=alert.mitre_tactic,
            mitre_technique_id=alert.mitre_technique_id,
            mitre_technique_name=alert.mitre_technique_name,
            confidence=alert.confidence,
            threshold=ALERT_CONFIDENCE_THRESHOLD,
        )
        for alert, traffic in rows
    ]
