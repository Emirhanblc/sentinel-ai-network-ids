# False Positive Analysis Report

Generated reproducibly by `python scripts/benchmark_fp.py --evaluate`.

- Benign dataset: `data/samples/sample_benign_baseline.jsonl`
- Model: trained artifact `models/model.pkl`
- Confidence threshold: 0.80

## Before vs After

| Metric | Raw ML | ML + Triage |
|---|---:|---:|
| Total benign traffic events | 165 | 165 |
| Confirmed false positives | 36 | 0 |
| False positive rate | 21.82% | 0.00% |
| FPR reduction | - | 100.00% |

## False Positive Root Causes

Raw ML false positives grouped by the v2.0 `triage_reason` that handled them.

| `triage_reason` | Events |
|---|---:|
| `low_confidence_below_threshold` | 17 |
| `transient_spike_uncorroborated` | 19 |

## Mitigated Triage Outcomes

| `triage_reason` | Events |
|---|---:|
| `low_confidence_below_threshold` | 17 |
| `model_classified_benign` | 129 |
| `transient_spike_uncorroborated` | 19 |

## Attack Scenario Detection Recall

A scenario is detected when at least one event in its realistic burst is confirmed.

| Scenario | Raw ML | ML + Triage |
|---|---:|---:|
| DDoS | 100.00% | 100.00% |
| Port Scan | 100.00% | 100.00% |
| Brute Force | 100.00% | 100.00% |
