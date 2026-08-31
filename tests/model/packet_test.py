import math

import pytest

from granturismo.model.packet import Packet
from tests.helpers import build_packet_buffer


def test_rejects_invalid_magic():
    buffer = build_packet_buffer()
    buffer[0:4] = b"XXXX"
    with pytest.raises(ValueError):
        Packet.from_bytes(buffer, received_time=0.0)


def test_parses_known_buffer():
    packet = Packet.from_bytes(build_packet_buffer(), received_time=123.5)

    assert packet.packet_id == 12345
    assert packet.received_time == 123.5
    assert packet.car_id == 42

    assert packet.position.x == 1.0 and packet.position.z == 3.0
    assert packet.velocity.y == 5.0
    assert packet.rotation.pitch == pytest.approx(0.1)
    assert packet.orientation == 0.5
    assert packet.angular_velocity.z == 9.0

    assert packet.lap_count == 2
    assert packet.laps_in_race == 10
    assert packet.best_lap_time == 90000
    assert packet.last_lap_time == 95000
    assert packet.time_of_day == 3600000

    assert packet.pre_race_position == 3
    assert packet.num_cars_at_pre_race == 16
    assert packet.rpm_alert.min == 7000
    assert packet.rpm_alert.max == 8000
    assert packet.car_max_speed == 300

    assert packet.current_gear == 3
    assert packet.suggested_gear == 4
    assert packet.throttle == 200
    assert packet.brake == 100

    assert packet.engine_rpm == 5000.0
    assert packet.car_speed == pytest.approx(55.5)
    assert packet.gear_ratios == pytest.approx([3.5, 2.5, 1.8, 1.3, 1.0, 0.8])


def test_flags_decode_to_correct_bits():
    flags = Packet.from_bytes(build_packet_buffer(), 0.0).flags
    assert flags.car_on_track is True
    assert flags.in_gear is True
    assert flags.has_turbo is True
    assert flags.paused is False
    assert flags.loading_or_processing is False
    assert flags.tcs_active is False


def test_wheel_physics_are_derived_from_rotation_speed():
    fl = Packet.from_bytes(build_packet_buffer(), 0.0).wheels.front_left
    # front-left: rotation speed 10 rad/s, radius 0.30 m, suspension 0.40
    assert fl.radius == pytest.approx(0.30)
    assert fl.suspension_height == pytest.approx(0.40)
    assert fl.temperature == 80.0
    assert fl.rps == pytest.approx(10.0 / (2 * math.pi))
    assert fl.ground_speed == pytest.approx(0.30 * 10.0)


def test_none_sentinels():
    buffer = build_packet_buffer()
    # 0xFFFFFFFF best/last lap, 0xFFFF lap counts, nibble 0xF gears
    buffer[120:124] = (0xFFFFFFFF).to_bytes(4, "little")
    buffer[116:118] = (0xFFFF).to_bytes(2, "little")
    buffer[144] = 0xFF  # both gear nibbles == 0xF
    packet = Packet.from_bytes(buffer, 0.0)
    assert packet.best_lap_time is None
    assert packet.lap_count is None
    assert packet.current_gear is None
    assert packet.suggested_gear is None


def test_position_and_car_count_are_independent_int16s():
    """Offsets 132 and 134 are two separate fields, not one packed u32.

    Reading them as a u32 and splitting it with ``>> 4`` / ``& 0xFF`` made the
    two derivations overlap in the low byte, so the car count reported the
    position. Distinct values here would collide under that scheme.
    """
    buffer = build_packet_buffer()
    buffer[132:134] = (2).to_bytes(2, "little")
    buffer[134:136] = (20).to_bytes(2, "little")
    packet = Packet.from_bytes(buffer, 0.0)
    assert packet.pre_race_position == 2
    assert packet.num_cars_at_pre_race == 20


def test_position_and_car_count_sentinels():
    """Both fields carry -1 (0xFFFF) when the game has nothing to report."""
    buffer = build_packet_buffer()
    buffer[132:136] = (0xFFFFFFFF).to_bytes(4, "little")
    packet = Packet.from_bytes(buffer, 0.0)
    assert packet.pre_race_position is None
    assert packet.num_cars_at_pre_race is None


def _c_format_buffer(category: bytes = b"GR3\x00") -> bytearray:
    """A 368-byte Packet C buffer: the A-format body plus the C tail."""
    buffer = build_packet_buffer()
    buffer.extend(bytearray(368 - len(buffer)))
    buffer[348:352] = (-1).to_bytes(4, "little", signed=True)  # no timed lap
    buffer[364:368] = category
    return buffer


def test_car_category_is_read_from_the_c_packet_tail():
    """GT7's own group tag, the last four bytes of the 368-byte C packet
    (Nenkai/PDTools#18). NUL-terminated ASCII, one of GR1/GR2/GR3/GR4/GRB/
    GRN/GRX."""
    assert Packet.from_bytes(_c_format_buffer(b"GR3\x00"), 0.0).car_category == "GR3"
    assert Packet.from_bytes(_c_format_buffer(b"GRB\x00"), 0.0).car_category == "GRB"


def test_car_category_is_none_when_the_game_does_not_group_the_car():
    """Road cars are not known to report a tag, so blank must read as absent
    rather than as an empty-string category."""
    assert Packet.from_bytes(_c_format_buffer(b"\x00\x00\x00\x00"), 0.0).car_category is None


def test_car_category_is_none_on_a_pre_c_packet():
    """The field does not exist below 368 bytes; parsing must stay
    length-tolerant rather than reading past the buffer."""
    assert Packet.from_bytes(build_packet_buffer(), 0.0).car_category is None
