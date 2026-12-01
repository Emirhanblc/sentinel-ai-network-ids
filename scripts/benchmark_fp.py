"""Capture benign host traffic and benchmark raw ML against v2.0 triage."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from simulator.main import generate_payloads  # noqa: E402
from src.detection import (  # noqa: E402
    FPMitigationConfig,
    SlidingWindowTracker,
    is_benign,
    triage_prediction,
)
from src.detection.fallback import FallbackTrafficModel  # noqa: E402
from src.detection.features import MODEL_FEATURES  # noqa: E402

CAPTURE_SAMPLE = ROOT / "data" / "samples" / "real_benign_sample.jsonl"
BUILTIN_SAMPLE = ROOT / "data" / "samples" / "sample_benign_baseline.jsonl"
REPORT_PATH = ROOT / "docs" / "reports" / "fp_analysis_report.md"
MODEL_PATH = ROOT / "models" / "model.pkl"
THRESHOLD = 0.80
DEFAULT_MAX_SAMPLES = 3000
PROGRESS_INTERVAL = 500


def _progress(message: str) -> None:
    print(f"[benchmark] {message}", file=sys.stderr, flush=True)


def _read_jsonl(path: Path, max_samples: int) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            value = json.loads(line)
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{line_number} is not a JSON object")
            records.append(value)
            if len(records) >= max_samples:
                break
    return records


def _load_model() -> tuple[Any, str]:
    if MODEL_PATH.is_file():
        try:
            relative_path = MODEL_PATH.relative_to(ROOT).as_posix()
            return joblib.load(MODEL_PATH), f"trained artifact `{relative_path}`"
        except Exception:
            pass
    return FallbackTrafficModel(), "deterministic fallback classifier"


def _predict_batch(
    model: Any,
    records: list[dict[str, Any]],
) -> list[tuple[str, float]]:
    """Run model inference once for all records and return label/confidence pairs."""
    rows = [
        {
            "dst_port": int(record["dst_port"]),
            "packet_size": float(record["packet_size"]),
            "send_rate": float(record["send_rate"]),
            "syn": int(bool(record["syn"])),
            "ack": int(bool(record["ack"])),
        }
        for record in records
    ]
    frame = pd.DataFrame(rows, columns=MODEL_FEATURES)
    labels = [str(label) for label in model.predict(frame)]
    predict_proba = getattr(model, "predict_proba", None)
    if not callable(predict_proba):
        return [(label, 1.0) for label in labels]
    probability_rows = list(predict_proba(frame))
    classes = list(getattr(model, "classes_", ()))
    predictions: list[tuple[str, float]] = []
    for label, probabilities in zip(labels, probability_rows, strict=True):
        values = list(probabilities)
        confidence = values[classes.index(label)] if label in classes else max(values)
        predictions.append((label, float(confidence)))
    return predictions


def _observed_at(record: dict[str, Any], fallback: float) -> float:
    raw = record.get("timestamp")
    if isinstance(raw, str) and raw.strip():
        try:
            return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
    return float(fallback)


def _resolve_dataset(dataset: Path | None) -> Path:
    if dataset is not None:
        path = dataset if dataset.is_absolute() else ROOT / dataset
        if not path.is_file():
            raise FileNotFoundError(f"Dataset not found: {path}")
        return path
    if not BUILTIN_SAMPLE.is_file():
        raise FileNotFoundError(
            f"Tracked baseline dataset missing: {BUILTIN_SAMPLE}. "
            "Pass --dataset to evaluate a custom capture."
        )
    return BUILTIN_SAMPLE


def evaluate(
    max_samples: int = DEFAULT_MAX_SAMPLES,
    *,
    dataset: Path | None = None,
    report_path: Path | None = None,
) -> dict[str, Any]:
    if max_samples <= 0:
        raise ValueError("max_samples must be positive")
    sample_path = _resolve_dataset(dataset)
    output_path = report_path if report_path is not None else REPORT_PATH
    _progress(f"Loading up to {max_samples} benign records from {sample_path.name}...")
    benign_records = _read_jsonl(sample_path, max_samples)
    if not benign_records:
        raise ValueError(f"No benign records found in {sample_path}")
    _progress(f"Loaded {len(benign_records)} benign records.")

    _progress("Loading model...")
    model, model_description = _load_model()
    attacks = [
        (scenario, record)
        for scenario, record in generate_payloads(datetime(2026, 12, 1, 9, 30, tzinfo=UTC))
        if scenario != "Benign"
    ]
    all_records = benign_records + [record for _, record in attacks]
    _progress(f"Running one batch prediction for {len(all_records)} records...")
    all_predictions = _predict_batch(model, all_records)
    benign_predictions = all_predictions[: len(benign_records)]
    attack_predictions = all_predictions[len(benign_records) :]
    _progress("Batch prediction complete; applying stateful triage...")

    config = FPMitigationConfig()
    tracker = SlidingWindowTracker(config.window_seconds)
    baseline_causes: Counter[str] = Counter()
    mitigated_outcomes: Counter[str] = Counter()
    baseline_fp = 0
    mitigated_fp = 0

    for index, (record, prediction) in enumerate(
        zip(benign_records, benign_predictions, strict=True),
        1,
    ):
        label, confidence = prediction
        # Raw ML: every non-benign predict() output BEFORE threshold/filter/window.
        raw_fp = not is_benign(label)
        if raw_fp:
            baseline_fp += 1
        triage = triage_prediction(
            label,
            confidence,
            THRESHOLD,
            packet=record,
            tracker=tracker,
            config=config,
            observed_at=_observed_at(record, float(index - 1)),
        )
        mitigated_outcomes[triage.triage_reason] += 1
        if raw_fp:
            baseline_causes[triage.triage_reason] += 1
        if triage.alert_status == "confirmed":
            mitigated_fp += 1
        if index % PROGRESS_INTERVAL == 0 or index == len(benign_records):
            _progress(f"Triaged benign records: {index}/{len(benign_records)}")

    attack_results: dict[str, dict[str, bool]] = {}
    tracker.reset()
    for index, ((scenario, record), prediction) in enumerate(
        zip(attacks, attack_predictions, strict=True)
    ):
        label, confidence = prediction
        result = attack_results.setdefault(scenario, {"baseline": False, "mitigated": False})
        result["baseline"] |= not is_benign(label)
        triage = triage_prediction(
            label,
            confidence,
            THRESHOLD,
            packet=record,
            tracker=tracker,
            config=config,
            observed_at=_observed_at(record, float(index)),
        )
        result["mitigated"] |= triage.alert_status == "confirmed" and label == scenario
    _progress(f"Triaged {len(attacks)} synthetic attack records.")

    total = len(benign_records)
    before_fpr = (baseline_fp / total * 100.0) if total else 0.0
    after_fpr = (mitigated_fp / total * 100.0) if total else 0.0
    reduction = ((before_fpr - after_fpr) / before_fpr * 100.0) if before_fpr else 0.0
    metrics = {
        "sample_path": sample_path.relative_to(ROOT).as_posix()
        if sample_path.is_relative_to(ROOT)
        else sample_path.as_posix(),
        "model": model_description,
        "total_benign": total,
        "baseline_fp": baseline_fp,
        "mitigated_fp": mitigated_fp,
        "before_fpr": before_fpr,
        "after_fpr": after_fpr,
        "reduction": reduction,
        "baseline_causes": dict(sorted(baseline_causes.items())),
        "mitigated_outcomes": dict(sorted(mitigated_outcomes.items())),
        "attacks": attack_results,
    }
    report = _format_report(metrics)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report, encoding="utf-8")
    print(report)
    print(f"\nReport written to {output_path}")
    return metrics


def _format_report(metrics: dict[str, Any]) -> str:
    lines = [
        "# False Positive Analysis Report",
        "",
        "Generated reproducibly by `python scripts/benchmark_fp.py --evaluate`.",
        "",
        f"- Benign dataset: `{metrics['sample_path']}`",
        f"- Model: {metrics['model']}",
        f"- Confidence threshold: {THRESHOLD:.2f}",
        "",
        "## Before vs After",
        "",
        "| Metric | Raw ML | ML + Triage |",
        "|---|---:|---:|",
        f"| Total benign traffic events | {metrics['total_benign']} | {metrics['total_benign']} |",
        f"| Confirmed false positives | {metrics['baseline_fp']} | {metrics['mitigated_fp']} |",
        f"| False positive rate | {metrics['before_fpr']:.2f}% | {metrics['after_fpr']:.2f}% |",
        f"| FPR reduction | - | {metrics['reduction']:.2f}% |",
        "",
        "## False Positive Root Causes",
        "",
        "Raw ML false positives grouped by the v2.0 `triage_reason` that handled them.",
        "",
        "| `triage_reason` | Events |",
        "|---|---:|",
    ]
    lines.extend(
        f"| `{reason}` | {count} |" for reason, count in metrics["baseline_causes"].items()
    )
    lines.extend(
        [
            "",
            "## Mitigated Triage Outcomes",
            "",
            "| `triage_reason` | Events |",
            "|---|---:|",
        ]
    )
    lines.extend(
        f"| `{reason}` | {count} |" for reason, count in metrics["mitigated_outcomes"].items()
    )
    lines.extend(
        [
            "",
            "## Attack Scenario Detection Recall",
            "",
            "A scenario is detected when at least one event in its realistic burst is confirmed.",
            "",
            "| Scenario | Raw ML | ML + Triage |",
            "|---|---:|---:|",
        ]
    )
    for scenario, result in metrics["attacks"].items():
        before = "100.00%" if result["baseline"] else "0.00%"
        after = "100.00%" if result["mitigated"] else "0.00%"
        lines.append(f"| {scenario} | {before} | {after} |")
    return "\n".join(lines) + "\n"


def _anonymous_ip(address: str, *, preserve_broadcast: bool = False) -> str:
    digest = hashlib.sha256(address.encode("utf-8")).digest()
    final_octet = 255 if preserve_broadcast else max(1, min(254, digest[1]))
    return f"10.254.{digest[0]}.{final_octet}"


def capture(seconds: int, iface: str | None) -> int:
    try:
        from scapy.all import IP, TCP, UDP, sniff
    except ImportError as exc:
        raise RuntimeError(
            "Scapy is required only for capture mode; install it with `pip install scapy`."
        ) from exc

    from src.sniffer import PacketRateTracker, extract_features

    tracker = PacketRateTracker()
    records: list[dict[str, Any]] = []

    def handle(packet: Any) -> None:
        features = extract_features(packet, tracker)
        if features is None:
            return
        dst_ip = str(features["dst_ip"])
        if dst_ip not in {"224.0.0.251", "239.255.255.250"}:
            features["dst_ip"] = _anonymous_ip(dst_ip, preserve_broadcast=dst_ip.endswith(".255"))
        features["src_ip"] = _anonymous_ip(str(features["src_ip"]))
        features["capture_label"] = "benign"
        records.append(features)

    sniff(
        iface=iface,
        filter="ip and (tcp or udp)",
        prn=handle,
        store=False,
        timeout=seconds,
        lfilter=lambda packet: packet.haslayer(IP)
        and (packet.haslayer(TCP) or packet.haslayer(UDP)),
    )
    CAPTURE_SAMPLE.parent.mkdir(parents=True, exist_ok=True)
    with CAPTURE_SAMPLE.open("w", encoding="utf-8", newline="\n") as stream:
        for record in records:
            stream.write(json.dumps(record, separators=(",", ":")) + "\n")
    print(f"Captured {len(records)} anonymized records to {CAPTURE_SAMPLE}")
    return len(records)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--capture-seconds", type=int, metavar="N")
    modes.add_argument("--evaluate", action="store_true")
    parser.add_argument("--iface", help="Optional Scapy interface for capture mode")
    parser.add_argument(
        "--dataset",
        type=Path,
        help=(
            "Optional JSONL capture to evaluate instead of the tracked baseline "
            f"({BUILTIN_SAMPLE.relative_to(ROOT).as_posix()})"
        ),
    )
    parser.add_argument(
        "--max-samples",
        type=int,
        default=DEFAULT_MAX_SAMPLES,
        help=f"Maximum benign records evaluated (default: {DEFAULT_MAX_SAMPLES})",
    )
    args = parser.parse_args()
    if args.capture_seconds is not None and args.capture_seconds <= 0:
        parser.error("--capture-seconds must be positive")
    if args.max_samples <= 0:
        parser.error("--max-samples must be positive")
    if args.dataset is not None and args.capture_seconds is not None:
        parser.error("--dataset is only valid with --evaluate")
    return args


def main() -> int:
    args = parse_args()
    if args.evaluate:
        evaluate(args.max_samples, dataset=args.dataset)
    else:
        capture(args.capture_seconds, args.iface)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
