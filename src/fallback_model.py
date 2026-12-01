"""Deterministic demo classifier used when the trained artifact is unavailable."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


class FallbackTrafficModel:
    """Small sklearn-compatible classifier for fresh-clone demo environments."""

    classes_ = ("Brute Force", "DDoS", "Port Scan", "Temiz")

    @staticmethod
    def _label(row: Mapping[str, Any]) -> str:
        dst_port = int(row["dst_port"])
        packet_size = float(row["packet_size"])
        send_rate = float(row["send_rate"])

        if dst_port in {20, 21, 22, 23, 3389} and packet_size <= 300 and send_rate <= 100:
            return "Brute Force"
        if packet_size >= 1000 and send_rate >= 10:
            return "DDoS"
        if packet_size <= 200 and send_rate >= 1000:
            return "Port Scan"
        return "Temiz"

    def predict(self, frame: Any) -> list[str]:
        return [self._label(row) for row in frame.to_dict(orient="records")]

    def predict_proba(self, frame: Any) -> list[list[float]]:
        probabilities: list[list[float]] = []
        for label in self.predict(frame):
            row = [0.01] * len(self.classes_)
            row[self.classes_.index(label)] = 0.97
            probabilities.append(row)
        return probabilities
