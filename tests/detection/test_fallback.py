import pytest

from src.detection.fallback import FallbackTrafficModel
from src.detection.features import model_frame


@pytest.mark.parametrize(
    ("features", "expected"),
    [
        (
            {
                "dst_port": 443,
                "packet_size": 500,
                "send_rate": 10,
                "syn": False,
                "ack": True,
            },
            "Temiz",
        ),
        (
            {
                "dst_port": 80,
                "packet_size": 1500,
                "send_rate": 500,
                "syn": False,
                "ack": False,
            },
            "DDoS",
        ),
        (
            {
                "dst_port": 7,
                "packet_size": 24,
                "send_rate": 92369,
                "syn": False,
                "ack": False,
            },
            "Port Scan",
        ),
        (
            {
                "dst_port": 22,
                "packet_size": 80,
                "send_rate": 5,
                "syn": False,
                "ack": False,
            },
            "Brute Force",
        ),
    ],
)
def test_fallback_model_covers_all_ids_classes(
    features: dict[str, object], expected: str
) -> None:
    model = FallbackTrafficModel()
    frame = model_frame(features)

    assert model.predict(frame) == [expected]
    probabilities = model.predict_proba(frame)[0]
    assert probabilities[model.classes_.index(expected)] == 0.97
    assert sum(probabilities) == pytest.approx(1.0)
