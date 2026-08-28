"""Wire-conformance tests for the NDJSON proxy.

The emitted payload must conform to the Revokyte Telemetry Protocol v1
(``docs/PROTOCOL.md`` + ``docs/telemetry-frame.v1.schema.json`` in the
revokyte repo). ``tests/vendor/`` carries a copy of the schema and its
stdlib validator (both from revokyte, MIT-0/CC0 — update them together
when the protocol revs), pinning the contract the same way assettocorsa's
``test_proxy.py`` pins the field list.

``conform_payload`` is where GT7's raw conventions get mapped onto the
protocol's; the cases pinned here are the ones where the two disagree
(field-confirmed: gear nibble 15 = neutral, pedals are bytes).
"""

import importlib.util
import json
import struct
import time
from pathlib import Path

from granturismo.model.packet import Packet
from tests.helpers import build_packet_buffer
from tests.vendor import validate as conformance

_SCHEMA = json.loads(
    (Path(__file__).parent / "vendor" / "telemetry-frame.v1.schema.json")
    .read_text(encoding="utf-8")
)


def _load_proxy():
    path = Path(__file__).parent.parent / "src" / "proxy.py"
    spec = importlib.util.spec_from_file_location("gt_proxy", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


proxy = _load_proxy()


def _payload(buffer: bytearray) -> dict:
    packet = Packet.from_bytes(buffer, received_time=time.time())
    return proxy.conform_payload(proxy.to_jsonable(packet))


def test_emitted_payload_conforms_to_protocol_v1():
    payload = _payload(build_packet_buffer())
    assert conformance.validate_frame(payload, _SCHEMA) == []


def test_neutral_gear_is_minus_one_not_null():
    """GT7 encodes neutral as nibble 15 -> Packet.current_gear None. On the
    wire that must become -1: a null gear makes the cluster drop the whole
    frame, freezing every gauge for as long as the car sits in neutral."""
    b = build_packet_buffer()
    b[144] = (4 << 4) | 0x0F  # suggested=4, current=neutral
    payload = _payload(b)
    assert payload["current_gear"] == -1
    assert conformance.validate_frame(payload, _SCHEMA) == []


def test_reverse_and_forward_gears_pass_through():
    for nibble, wire in ((0, 0), (1, 1), (6, 6)):
        b = build_packet_buffer()
        b[144] = nibble
        assert _payload(b)["current_gear"] == wire


def test_pedals_are_normalized_to_fractions():
    """GT7 reports pedal bytes 0-255; the protocol wants 0.0-1.0."""
    b = build_packet_buffer()
    struct.pack_into("<B", b, 145, 255)  # throttle floored
    struct.pack_into("<B", b, 146, 0)    # brake released
    payload = _payload(b)
    assert payload["throttle"] == 1.0
    assert payload["brake"] == 0.0

    b[145], b[146] = 51, 204  # 20% / 80%
    payload = _payload(b)
    assert payload["throttle"] == 0.2
    assert payload["brake"] == 0.8


def test_conform_payload_is_idempotent():
    """The heartbeat/replay path may serialize the same dict twice."""
    payload = _payload(build_packet_buffer())
    assert proxy.conform_payload(dict(payload)) == payload


def test_known_car_gets_an_engine_object():
    """cars.json lives in this repo now (it is GT7 data keyed by GT7 ids);
    the proxy attaches the wire `engine` object per PROTOCOL.md §3.5.5 so
    the cluster's shift-point calculation stops depending on its own copy."""
    table = proxy.load_car_table()
    assert table, "bundled data/cars.json failed to load"

    b = build_packet_buffer()
    struct.pack_into("<I", b, 292, 24)  # 180SX Type X '96
    payload = proxy.attach_engine(_payload(b), table)

    assert payload["engine"] == {
        "max_power_kw": 151,
        "max_power_rpm": 6000,
        "max_torque_nm": 274,
        "max_torque_rpm": 4000,
    }
    # name and redline stay off the wire: rpm_alert.max carries the live
    # redline straight from the game.
    assert "name" not in payload["engine"]
    assert conformance.validate_frame(payload, _SCHEMA) == []


def test_unknown_car_omits_engine():
    table = proxy.load_car_table()
    b = build_packet_buffer()
    struct.pack_into("<I", b, 292, 999999)
    payload = proxy.attach_engine(_payload(b), table)
    assert "engine" not in payload
    assert conformance.validate_frame(payload, _SCHEMA) == []


def _c_payload(buffer: bytearray, category: bytes) -> dict:
    buffer = bytearray(buffer)
    buffer.extend(bytearray(368 - len(buffer)))
    buffer[348:352] = (-1).to_bytes(4, "little", signed=True)
    buffer[364:368] = category
    return _payload(buffer)


def test_a_race_group_sets_power_to_limiter():
    """GT7's group tag says what its two peak-power numbers cannot: whether the
    engine holds power to the limiter. Gr.1-4 and Gr.X cars are BOP'd racers
    and do, so the receiver may target the limiter instead of synthesizing an
    early upshift out of a curve it had to guess."""
    table = proxy.load_car_table()
    b = build_packet_buffer()
    struct.pack_into("<I", b, 292, 24)
    payload = proxy.attach_engine(_c_payload(b, b"GR3\x00"), table)

    assert payload["engine"]["power_to_limiter"] is True
    # PD's taxonomy is GT7-specific; the wire protocol is not.
    assert "car_category" not in payload
    assert conformance.validate_frame(payload, _SCHEMA) == []


def test_a_road_group_leaves_power_to_limiter_absent():
    """Gr.N (road) and Gr.B (rally) run the mid-range, so the receiver's power
    curve stays in charge. Absent, never false — omit-never-null."""
    table = proxy.load_car_table()
    b = build_packet_buffer()
    struct.pack_into("<I", b, 292, 24)
    for category in (b"GRN\x00", b"GRB\x00", b"\x00\x00\x00\x00"):
        payload = proxy.attach_engine(_c_payload(b, category), table)
        assert "power_to_limiter" not in payload["engine"], category
        assert conformance.validate_frame(payload, _SCHEMA) == []


def test_a_table_row_can_override_the_group():
    """A road car that does pull to its limiter is recorded in the table, not
    worked around in the receiver."""
    b = build_packet_buffer()
    struct.pack_into("<I", b, 292, 24)
    table = {
        "24": {
            "max_power_kw": 151,
            "max_power_rpm": 6000,
            "max_torque_nm": 274,
            "max_torque_rpm": 4000,
            "power_to_limiter": True,
        }
    }
    payload = proxy.attach_engine(_c_payload(b, b"GRN\x00"), table)
    assert payload["engine"]["power_to_limiter"] is True
