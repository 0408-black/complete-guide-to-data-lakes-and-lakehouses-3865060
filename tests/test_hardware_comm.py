import struct
import unittest

from hardware_comm import (
    JointCommand,
    JointProtocolParser,
    StatusMode,
    WorkMode,
    crc_ccitt,
)


class TestHardwareCommProtocol(unittest.TestCase):
    def test_crc_roundtrip(self):
        data14 = bytes(
            [0xFD, 0xEE, 0x10, 0x00, 0x80, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00]
        )
        c = crc_ccitt(0x0000, data14)
        packet = data14 + struct.pack("<H", c)
        self.assertEqual(crc_ccitt(0x0000, packet[:14]), struct.unpack("<H", packet[14:16])[0])

    def test_encode_command_length_and_crc(self):
        p = JointProtocolParser()
        cmd = JointCommand(
            motor_id=1,
            status_mode=StatusMode.FOC,
            work_mode=WorkMode.POSITION,
            target_torque_nm=0.0,
            target_velocity_rads=0.0,
            target_position_rad=1.57,
            kp=5.0,
            ki=0.0,
        )
        enc = p.encode_command(cmd)
        self.assertEqual(len(enc), 17)
        frame_crc = struct.unpack("<H", enc[15:17])[0]
        calc_crc = crc_ccitt(0x0000, enc[0:15])
        self.assertEqual(frame_crc, calc_crc)

    def test_negative_torque_off_by_one_fixed(self):
        # -1/256 should encode to 0xFFFF in 16-bit two's complement with scale=256
        p = JointProtocolParser()
        cmd = JointCommand(
            motor_id=0,
            status_mode=StatusMode.FOC,
            work_mode=WorkMode.TORQUE,
            target_torque_nm=-(1.0 / 256.0),
        )
        enc = p.encode_command(cmd)
        torque_raw = struct.unpack("<H", enc[3:5])[0]
        self.assertEqual(torque_raw, 0xFFFF)

    def test_feedback_parse(self):
        p = JointProtocolParser()

        # Build a synthetic feedback packet (14 bytes + CRC)
        header = bytes([0xFD, 0xEE])
        mode = bytes([0x10])  # status=1, motor=0
        torque = struct.pack("<H", 0xFF80)  # -128 => -0.5 N.m with scale 1/256
        velocity = struct.pack("<H", 0x0000)
        position = struct.pack("<I", 0x00000000)
        reserved = bytes([0x00, 0x00, 0x00])

        data14 = header + mode + torque + velocity + position + reserved
        crc = crc_ccitt(0x0000, data14)
        packet = data14 + struct.pack("<H", crc)

        p.feed_data(packet)
        fb = p.try_parse_feedback()
        self.assertIsNotNone(fb)
        assert fb is not None
        self.assertAlmostEqual(fb.actual_torque_nm, -0.5, places=6)
        self.assertEqual(fb.motor_id, 0)
        self.assertEqual(fb.status_mode, 1)


if __name__ == "__main__":
    unittest.main()

