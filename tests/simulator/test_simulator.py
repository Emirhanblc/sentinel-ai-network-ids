from datetime import UTC, datetime

from simulator import main as simulator
from src.api.schemas import PacketFeatures
from src.detection.fallback import FallbackTrafficModel
from src.detection.features import model_frame


def test_generated_payloads_validate_and_cover_all_profiles() -> None:
    observed_at = datetime(2026, 12, 1, 9, 30, tzinfo=UTC)
    generated = simulator.generate_payloads(observed_at)

    profiles = [profile for profile, _ in generated]
    assert list(dict.fromkeys(profiles)) == list(simulator.PROFILE_ORDER)
    assert profiles.count("Benign") >= 2
    assert profiles.count("DDoS") >= 3
    assert profiles.count("Port Scan") >= 3
    assert profiles.count("Brute Force") >= 3
    model = FallbackTrafficModel()
    predicted: set[str] = set()
    for _, payload in generated:
        validated = PacketFeatures.model_validate(payload)
        predicted.add(model.predict(model_frame(validated.model_dump()))[0])

    assert predicted == {"Temiz", "DDoS", "Port Scan", "Brute Force"}


def test_once_mode_waits_sends_one_batch_and_exits_zero(monkeypatch) -> None:
    calls: list[tuple[str, str]] = []
    monkeypatch.setenv("IDS_API_URL", "http://ids.test:8000")
    monkeypatch.setenv("SIMULATION_MODE", "once")
    monkeypatch.setattr(
        simulator,
        "wait_for_api",
        lambda url: calls.append(("wait", url)),
    )
    monkeypatch.setattr(
        simulator,
        "send_batch",
        lambda url: calls.append(("send", url)),
    )

    assert simulator.main() == 0
    assert calls == [
        ("wait", "http://ids.test:8000"),
        ("send", "http://ids.test:8000"),
    ]
