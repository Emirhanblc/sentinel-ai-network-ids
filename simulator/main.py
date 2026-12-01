"""Send realistic synthetic traffic through the complete IDS pipeline."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime
from time import sleep
from typing import Any

DEFAULT_API_URL = "http://127.0.0.1:8000"
PROFILE_ORDER = ("Benign", "DDoS", "Port Scan", "Brute Force")

_PROFILE_FEATURES: dict[str, dict[str, Any]] = {
    "Benign": {
        "protocol": "TCP",
        "src_ip": "10.20.0.10",
        "dst_ip": "10.20.0.20",
        "src_port": 53124,
        "dst_port": 443,
        "packet_size": 500,
        "send_rate": 10.0,
        "syn": False,
        "ack": True,
    },
    "DDoS": {
        "protocol": "TCP",
        "src_ip": "198.51.100.40",
        "dst_ip": "10.20.0.20",
        "src_port": 41000,
        "dst_port": 80,
        "packet_size": 1500,
        "send_rate": 500.0,
        "syn": False,
        "ack": False,
    },
    "Port Scan": {
        "protocol": "TCP",
        "src_ip": "203.0.113.25",
        "dst_ip": "10.20.0.20",
        "src_port": 46000,
        "dst_port": 7,
        "packet_size": 24,
        "send_rate": 92369.0,
        "syn": False,
        "ack": False,
    },
    "Brute Force": {
        "protocol": "TCP",
        "src_ip": "192.0.2.55",
        "dst_ip": "10.20.0.20",
        "src_port": 52000,
        "dst_port": 22,
        "packet_size": 80,
        "send_rate": 5.0,
        "syn": False,
        "ack": False,
    },
}

_PROFILE_VARIANTS: dict[str, tuple[dict[str, Any], ...]] = {
    "Benign": (
        {},
        {
            "protocol": "UDP",
            "src_ip": "10.20.0.11",
            "src_port": 54000,
            "dst_port": 53,
            "packet_size": 90,
            "send_rate": 5.0,
            "syn": False,
            "ack": False,
        },
    ),
    "DDoS": (
        {},
        {"src_ip": "198.51.100.41", "src_port": 41001, "packet_size": 1480, "send_rate": 750.0},
        {"src_ip": "198.51.100.42", "src_port": 41002, "packet_size": 1440, "send_rate": 900.0},
    ),
    "Port Scan": (
        {},
        {"dst_port": 10, "packet_size": 88, "send_rate": 1493.0},
        {"dst_port": 15, "packet_size": 22, "send_rate": 1065.0, "syn": True},
    ),
    "Brute Force": (
        {},
        {"src_port": 52001, "dst_port": 21, "packet_size": 80, "send_rate": 5.0},
        {"src_port": 52002, "dst_port": 22, "packet_size": 100, "send_rate": 20.0},
    ),
}


def generate_payloads(timestamp: datetime | None = None) -> list[tuple[str, dict[str, Any]]]:
    """Return a deterministic batch with normal traffic and multi-packet attack patterns."""
    observed_at = (timestamp or datetime.now(UTC)).astimezone(UTC).isoformat()
    return [
        (
            name,
            {
                "timestamp": observed_at,
                **_PROFILE_FEATURES[name],
                **variant,
            },
        )
        for name in PROFILE_ORDER
        for variant in _PROFILE_VARIANTS[name]
    ]


def _request_json(
    url: str,
    *,
    payload: dict[str, Any] | None = None,
    timeout: float = 5.0,
) -> tuple[int, Any]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method="POST" if data else "GET",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read().decode("utf-8")
        return response.status, json.loads(body)


def wait_for_api(api_url: str, attempts: int = 40, delay: float = 2.0) -> None:
    """Wait until the API reports both its model and database as ready."""
    health_url = f"{api_url.rstrip('/')}/health"
    for attempt in range(1, attempts + 1):
        try:
            status, body = _request_json(health_url, timeout=3.0)
            if status == 200 and body.get("ready") is True:
                print(
                    f"API ready (model={body.get('model')}, database={body.get('database')})",
                    flush=True,
                )
                return
        except (OSError, TimeoutError, ValueError, urllib.error.URLError):
            pass
        print(f"Waiting for API ({attempt}/{attempts})...", flush=True)
        sleep(delay)
    raise RuntimeError(f"API did not become ready: {health_url}")


def send_batch(api_url: str) -> None:
    predict_url = f"{api_url.rstrip('/')}/predict"
    for profile, payload in generate_payloads():
        status, result = _request_json(predict_url, payload=payload)
        if status != 200:
            raise RuntimeError(f"{profile} request failed with HTTP {status}")
        confidence = float(result["confidence"])
        mitre_id = result.get("mitre_technique_id") or "-"
        print(
            f"{profile:<12} -> predicted={result['label']:<12} "
            f"confidence={confidence:.2%} mitre={mitre_id:<6} "
            f"status={result['alert_status']}",
            flush=True,
        )


def main() -> int:
    api_url = os.getenv("IDS_API_URL", DEFAULT_API_URL)
    mode = os.getenv("SIMULATION_MODE", "continuous").strip().casefold()
    try:
        interval = float(os.getenv("SIMULATION_INTERVAL", "1.5"))
    except ValueError:
        print("SIMULATION_INTERVAL must be a number.", file=sys.stderr)
        return 2
    if mode not in {"continuous", "once"} or interval < 0:
        print("SIMULATION_MODE must be 'continuous' or 'once'; interval must be non-negative.")
        return 2

    try:
        wait_for_api(api_url)
        if mode == "once":
            send_batch(api_url)
            return 0
        while True:
            send_batch(api_url)
            sleep(interval)
    except KeyboardInterrupt:
        print("Simulation stopped.", flush=True)
        return 0
    except (OSError, RuntimeError, TimeoutError, ValueError, urllib.error.URLError) as exc:
        print(f"Simulation failed: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
