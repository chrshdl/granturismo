#!/usr/bin/env python3
"""Gran Turismo 7 telemetry -> NDJSON proxy.

Reads the encrypted UDP telemetry stream from a PlayStation via
:class:`granturismo.Feed`, decodes each packet, and re-emits it as one JSON
object per line ("NDJSON") to a UDP target.  Intended to run under systemd on
the instrument-cluster appliance.

Configuration comes from CLI flags or the matching environment variables:
    --ps-ip / GT_PS_IP                IP of the PlayStation (required)
    --jsonl-output / GT_JSONL_OUTPUT  udp://HOST:PORT sink (default localhost)
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from granturismo import Feed

_DEFAULT_OUTPUT = "udp://127.0.0.1:5600"


def parse_udp_url(url: str) -> tuple[str, int]:
    """Parse ``udp://HOST:PORT`` (the ``udp://`` scheme is optional)."""
    if "://" not in url:
        url = "udp://" + url
    parsed = urlparse(url)
    if parsed.scheme.lower() != "udp" or not parsed.hostname or not parsed.port:
        raise ValueError(f"invalid UDP URL {url!r}; expected udp://HOST:PORT")
    return parsed.hostname, int(parsed.port)


def to_jsonable(obj: Any) -> Any:
    """Recursively convert a packet (nested dataclasses) to JSON-safe data."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {k: to_jsonable(v) for k, v in dataclasses.asdict(obj).items()}
    if isinstance(obj, (list, tuple)):
        return [to_jsonable(v) for v in obj]
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v) for k, v in obj.items()}
    return obj


def load_car_table() -> dict:
    """The per-car engine table bundled with the package.

    Maintained here — it is GT7 data keyed by GT7 car ids — and shipped
    inside the tarball (build_tarball copytrees the whole package). The
    cluster keeps its own historical copy only as a fallback for feeds
    older than this one. Missing or unreadable → empty table → frames
    simply carry no engine object, which the protocol allows.
    """
    try:
        import granturismo

        path = Path(granturismo.__file__).resolve().parent / "data" / "cars.json"
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


# The four keys PROTOCOL.md §3.5.5 defines for the wire `engine` object.
# The table also holds name and redline_rpm; neither belongs on the wire
# (the redline travels live as rpm_alert.max, straight from the game).
_ENGINE_KEYS = ("max_power_kw", "max_power_rpm", "max_torque_nm", "max_torque_rpm")

# GT7 groups whose cars are purpose-built racers: BOP'd, restricted, and driven
# to the rev limiter because their power curves stay flat to it. The receiver
# synthesizes a torque curve from two peak points, which cannot tell these
# apart from a peaky road car that genuinely wants an early upshift — so we
# tell it, as `engine.power_to_limiter`. GRB (rally) and GRN (road) are
# deliberately absent; they run the mid-range.
_FLAT_POWER_CATEGORIES = frozenset({"GR1", "GR2", "GR3", "GR4", "GRX"})


def attach_engine(payload: dict, table: dict) -> dict:
    """Add the wire `engine` object when the car is in the table.

    Consumes GT7's own group tag (Packet C, offset 364) if the packet carried
    one, and drops it: the protocol is game-agnostic, so what crosses the wire
    is the behavioural bit a receiver can act on, not PD's product taxonomy.
    A table row may set `power_to_limiter` itself to override the group — the
    right place to record a road car that happens to pull to its limiter.
    """
    category = payload.pop("car_category", None)
    spec = table.get(str(payload.get("car_id")))
    if spec and all(k in spec for k in _ENGINE_KEYS):
        engine = {k: spec[k] for k in _ENGINE_KEYS}
        flat = spec.get("power_to_limiter")
        if flat is None:
            flat = category in _FLAT_POWER_CATEGORIES
        if flat:
            engine["power_to_limiter"] = True
        payload["engine"] = engine
    return payload


def conform_payload(payload: dict) -> dict:
    """Map GT7's raw conventions onto the wire protocol's, in place.

    The cluster's wire contract (Revokyte Telemetry Protocol v1,
    ``docs/PROTOCOL.md`` in the revokyte repo) differs from GT7's raw
    encoding in two places:

    - **Gear:** GT7 reports neutral as nibble 15, which ``Packet`` decodes
      to ``None`` — but the wire convention is ``-1``, and a ``null`` gear
      makes the cluster reject the *whole frame*, freezing every gauge for
      as long as the car is in neutral.
    - **Pedals:** GT7 reports bytes 0–255; the wire wants fractions 0.0–1.0.

    ``suggested_gear`` stays as decoded: it is not a protocol field, so the
    cluster ignores it either way.
    """
    if payload.get("current_gear") is None:
        payload["current_gear"] = -1
    for pedal in ("throttle", "brake"):
        value = payload.get(pedal)
        if isinstance(value, int) and not isinstance(value, bool):
            payload[pedal] = round(value / 255.0, 4)
    return payload


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="GT7 UDP -> NDJSON proxy")
    parser.add_argument("--ps-ip", default=os.environ.get("GT_PS_IP"),
                        help="PlayStation IP address (or GT_PS_IP)")
    parser.add_argument("--jsonl-output",
                        default=os.environ.get("GT_JSONL_OUTPUT", _DEFAULT_OUTPUT),
                        help="udp://HOST:PORT sink (or GT_JSONL_OUTPUT)")
    parser.add_argument("--get-latest-timeout", type=float, default=0.05,
                        help="seconds to wait for a fresh packet each loop")
    # Paused frames are forwarded by default: the protocol's liveness rule
    # (PROTOCOL.md §2.4) grants a paused game a 10 s staleness allowance,
    # but only if the cluster actually *receives* frames flagged paused —
    # going silent instead trips the 1 s "No signal" banner on every pause.
    parser.add_argument("--skip-paused", action="store_true",
                        help="drop frames while the game is paused "
                             "(pre-protocol behavior)")
    parser.add_argument("--include-paused", action="store_true",
                        help=argparse.SUPPRESS)  # deprecated: now the default
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if not args.ps_ip:
        sys.stderr.write("--ps-ip (or GT_PS_IP) is required\n")
        return 2

    host, port = parse_udp_url(args.jsonl_output)
    print(f"[proxy] {args.ps_ip} -> udp://{host}:{port}", flush=True)

    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())

    sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sent = 0
    car_table = load_car_table()
    with Feed(args.ps_ip) as feed:
        while not stop.is_set():
            packet = feed.get_latest(timeout=args.get_latest_timeout)
            if packet is None:
                continue
            if packet.flags.paused and args.skip_paused:
                continue

            payload = attach_engine(conform_payload(to_jsonable(packet)), car_table)
            payload.setdefault("received_time", time.time())
            line = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
            sink.sendto(line, (host, port))

            sent += 1
            # if sent == 1 or sent % 1000 == 0:
            #     print(f"[proxy] forwarded {sent} packets", flush=True)

    sink.close()
    print(f"[proxy] stopped after {sent} packets", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
