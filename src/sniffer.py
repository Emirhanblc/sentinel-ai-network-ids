"""Documented capture entry point. Implementation: src.capture.sniffer."""

from src.capture.sniffer import (
    PacketRateTracker,
    TrafficCounters,
    build_handler,
    extract_features,
    format_features,
    main,
    parse_args,
    run_sniffer,
    send_http,
)

__all__ = [
    "PacketRateTracker",
    "TrafficCounters",
    "build_handler",
    "extract_features",
    "format_features",
    "main",
    "parse_args",
    "run_sniffer",
    "send_http",
]

if __name__ == "__main__":
    main()
