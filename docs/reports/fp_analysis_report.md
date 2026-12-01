# False Positive Analysis Report

Generated reproducibly by `python scripts/benchmark_fp.py --evaluate`.

- Benign dataset: `data/samples/real_benign_sample.jsonl`
- Model: trained artifact `models/model.pkl`
- Confidence threshold: 0.80

## Before vs After

| Metric | Raw ML | ML + Triage |
|---|---:|---:|
| Total benign traffic events | 3 | 3 |
| Confirmed false positives | 0 | 0 |
| False positive rate | 0.00% | 0.00% |
| FPR reduction | - | 0.00% |

## False Positive Root Causes

| Raw ML root cause | Events |
|---|---:|

## Mitigated Triage Outcomes

| `triage_reason` | Events |
|---|---:|
| `model_classified_benign` | 3 |

## Attack Scenario Detection Recall

A scenario is detected when at least one event in its realistic burst is confirmed.

| Scenario | Raw ML | ML + Triage |
|---|---:|---:|
| DDoS | 100.00% | 100.00% |
| Port Scan | 100.00% | 100.00% |
| Brute Force | 100.00% | 100.00% |
