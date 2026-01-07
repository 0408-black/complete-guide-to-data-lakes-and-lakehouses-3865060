"""
hardware_comm.py - 机器人关节硬件通信核心模块

负责与下位机（关节驱动器）的底层字节级通信，包括：
- 串口连接/重连（基于 pyserial）
- 协议打包/解包（粘包处理、帧头同步）
- CRC-CCITT 校验
- 基本通信统计与可观测性

设计目标
--------
1) 协议解析与传输层解耦：`JointProtocolParser` 不依赖串口；便于迁移到 CAN/UDP 等。
2) 面向推广：默认行为安全、接口稳定、可单元测试（无需真实硬件也能验证核心逻辑）。

注意
----
当前协议的“指令帧”在既定 15 字节数据区内没有 `work_mode` 字段位置，因此 `JointCommand.work_mode`
目前仅用于上层语义表达/日志记录，不会被编码进字节流。若你的下位机协议实际需要工作模式，请在
不破坏兼容性的前提下扩展协议（例如使用预留字节、或升级帧版本号）。
"""

from __future__ import annotations

import logging
import struct
import threading
import time
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Dict, List, Optional, Tuple

try:
    import serial  # type: ignore
    import serial.tools.list_ports  # type: ignore
except Exception:  # pragma: no cover - 允许在无 pyserial 环境下导入（便于纯解析测试）
    serial = None  # type: ignore


__all__ = [
    "CommunicationConfig",
    "HardwareCommError",
    "ConnectionError",
    "ProtocolError",
    "ValidationError",
    "StatusMode",
    "WorkMode",
    "JointCommand",
    "JointFeedback",
    "CommunicationStats",
    "JointProtocolParser",
    "JointSerialDriver",
    "JointCommunicationManager",
    "crc_ccitt",
]

__version__ = "0.2.0"


# 日志配置（库代码不主动改 root logger）
logger = logging.getLogger(__name__)
if not logger.handlers:
    _handler = logging.StreamHandler()
    _formatter = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
    _handler.setFormatter(_formatter)
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)


# ===================== 配置与异常 =====================
@dataclass(frozen=True)
class CommunicationConfig:
    """通信配置"""

    baudrate: int = 115200
    read_timeout: float = 0.01  # 串口读超时（秒）
    write_timeout: float = 0.5  # 串口写超时（秒）
    max_buffer_size: int = 1024
    auto_reconnect: bool = True
    reconnect_delay: float = 1.0
    retry_count: int = 3

    @classmethod
    def from_dict(cls, config_dict: Dict[str, Any]) -> "CommunicationConfig":
        return cls(**{k: v for k, v in config_dict.items() if k in cls.__dataclass_fields__})


class HardwareCommError(Exception):
    """硬件通信模块基础异常类"""


class ConnectionError(HardwareCommError):
    """连接相关异常"""


class ProtocolError(HardwareCommError):
    """协议解析相关异常"""


class ValidationError(HardwareCommError):
    """数据验证相关异常"""


# ===================== 枚举 =====================
class StatusMode(IntEnum):
    """状态模式枚举"""

    LOCKED = 0
    FOC = 1
    ENCODER_CAL = 2


class WorkMode(IntEnum):
    """工作模式枚举（当前协议未编码该字段，保留给上层语义）"""

    POSITION = 0
    VELOCITY = 1
    DAMPING = 2
    TORQUE = 3
    ZERO_TORQUE = 4
    FORCE_POSITION = 5


# ===================== CRC校验工具函数 =====================
_CRC_CCITT_TABLE = [
    0x0000,
    0x1189,
    0x2312,
    0x329B,
    0x4624,
    0x57AD,
    0x6536,
    0x74BF,
    0x8C48,
    0x9DC1,
    0xAF5A,
    0xBED3,
    0xCA6C,
    0xDBE5,
    0xE97E,
    0xF8F7,
    0x1081,
    0x0108,
    0x3393,
    0x221A,
    0x56A5,
    0x472C,
    0x75B7,
    0x643E,
    0x9CC9,
    0x8D40,
    0xBFDB,
    0xAE52,
    0xDAED,
    0xCB64,
    0xF9FF,
    0xE876,
    0x2102,
    0x308B,
    0x0210,
    0x1399,
    0x6726,
    0x76AF,
    0x4434,
    0x55BD,
    0xAD4A,
    0xBCC3,
    0x8E58,
    0x9FD1,
    0xEB6E,
    0xFAE7,
    0xC87C,
    0xD9F5,
    0x3183,
    0x200A,
    0x1291,
    0x0318,
    0x77A7,
    0x662E,
    0x54B5,
    0x453C,
    0xBDCB,
    0xAC42,
    0x9ED9,
    0x8F50,
    0xFBEF,
    0xEA66,
    0xD8FD,
    0xC974,
    0x4204,
    0x538D,
    0x6116,
    0x709F,
    0x0420,
    0x15A9,
    0x2732,
    0x36BB,
    0xCE4C,
    0xDFC5,
    0xED5E,
    0xFCD7,
    0x8868,
    0x99E1,
    0xAB7A,
    0xBAF3,
    0x5285,
    0x430C,
    0x7197,
    0x601E,
    0x14A1,
    0x0528,
    0x37B3,
    0x263A,
    0xDECD,
    0xCF44,
    0xFDDF,
    0xEC56,
    0x98E9,
    0x8960,
    0xBBFB,
    0xAA72,
    0x6306,
    0x728F,
    0x4014,
    0x519D,
    0x2522,
    0x34AB,
    0x0630,
    0x17B9,
    0xEF4E,
    0xFEC7,
    0xCC5C,
    0xDDD5,
    0xA96A,
    0xB8E3,
    0x8A78,
    0x9BF1,
    0x7387,
    0x620E,
    0x5095,
    0x411C,
    0x35A3,
    0x242A,
    0x16B1,
    0x0738,
    0xFFCF,
    0xEE46,
    0xDCDD,
    0xCD54,
    0xB9EB,
    0xA862,
    0x9AF9,
    0x8B70,
    0x8408,
    0x9581,
    0xA71A,
    0xB693,
    0xC22C,
    0xD3A5,
    0xE13E,
    0xF0B7,
    0x0840,
    0x19C9,
    0x2B52,
    0x3ADB,
    0x4E64,
    0x5FED,
    0x6D76,
    0x7CFF,
    0x9489,
    0x8500,
    0xB79B,
    0xA612,
    0xD2AD,
    0xC324,
    0xF1BF,
    0xE036,
    0x18C1,
    0x0948,
    0x3BD3,
    0x2A5A,
    0x5EE5,
    0x4F6C,
    0x7DF7,
    0x6C7E,
    0xA50A,
    0xB483,
    0x8618,
    0x9791,
    0xE32E,
    0xF2A7,
    0xC03C,
    0xD1B5,
    0x2942,
    0x38CB,
    0x0A50,
    0x1BD9,
    0x6F66,
    0x7EEF,
    0x4C74,
    0x5DFD,
    0xB58B,
    0xA402,
    0x9699,
    0x8710,
    0xF3AF,
    0xE226,
    0xD0BD,
    0xC134,
    0x39C3,
    0x284A,
    0x1AD1,
    0x0B58,
    0x7FE7,
    0x6E6E,
    0x5CF5,
    0x4D7C,
    0xC60C,
    0xD785,
    0xE51E,
    0xF497,
    0x8028,
    0x91A1,
    0xA33A,
    0xB2B3,
    0x4A44,
    0x5BCD,
    0x6956,
    0x78DF,
    0x0C60,
    0x1DE9,
    0x2F72,
    0x3EFB,
    0xD68D,
    0xC704,
    0xF59F,
    0xE416,
    0x90A9,
    0x8120,
    0xB3BB,
    0xA232,
    0x5AC5,
    0x4B4C,
    0x79D7,
    0x685E,
    0x1CE1,
    0x0D68,
    0x3FF3,
    0x2E7A,
    0xE70E,
    0xF687,
    0xC41C,
    0xD595,
    0xA12A,
    0xB0A3,
    0x8238,
    0x93B1,
    0x6B46,
    0x7ACF,
    0x4854,
    0x59DD,
    0x2D62,
    0x3CEB,
    0x0E70,
    0x1FF9,
    0xF78F,
    0xE606,
    0xD49D,
    0xC514,
    0xB1AB,
    0xA022,
    0x92B9,
    0x8330,
    0x7BC7,
    0x6A4E,
    0x58D5,
    0x495C,
    0x3DE3,
    0x2C6A,
    0x1EF1,
    0x0F78,
]


def _crc_ccitt_byte(crc: int, c: int) -> int:
    return (crc >> 8) ^ _CRC_CCITT_TABLE[(crc ^ c) & 0xFF]


def crc_ccitt(crc: int, buffer: bytes) -> int:
    """计算整个字节缓冲区的CRC-CCITT校验值（16位）"""
    for byte in buffer:
        crc = _crc_ccitt_byte(crc, byte) & 0xFFFF
    return crc


# ===================== 数据模型 =====================
@dataclass
class JointCommand:
    """发送给关节的指令数据模型"""

    motor_id: int = 0  # 0-15
    status_mode: int | StatusMode = StatusMode.LOCKED
    work_mode: int | WorkMode = WorkMode.POSITION  # 当前协议未编码该字段
    target_torque_nm: float = 0.0
    target_velocity_rads: float = 0.0
    target_position_rad: float = 0.0
    kp: float = 0.0
    ki: float = 0.0

    def validate(self) -> None:
        if not (0 <= int(self.motor_id) <= 15):
            raise ValidationError(f"电机ID必须在0-15之间，当前值: {self.motor_id}")

        status = int(self.status_mode)
        if not (0 <= status <= 2):
            raise ValidationError(f"状态模式必须在0-2之间，当前值: {self.status_mode}")

        work = int(self.work_mode)
        if not (0 <= work <= 5):
            raise ValidationError(f"工作模式必须在0-5之间，当前值: {self.work_mode}")

        if not (-100.0 <= self.target_torque_nm <= 100.0):
            logger.warning("转矩值超出建议范围(-100~100 N.m): %s", self.target_torque_nm)

        if not (-100.0 <= self.target_velocity_rads <= 100.0):
            logger.warning("速度值超出建议范围(-100~100 rad/s): %s", self.target_velocity_rads)

        if not (-10.0 <= self.target_position_rad <= 10.0):
            logger.warning("位置值超出建议范围(-10~10 rad): %s", self.target_position_rad)

        if not (0.0 <= self.kp <= 100.0):
            logger.warning("Kp值超出建议范围(0~100): %s", self.kp)

        if not (0.0 <= self.ki <= 100.0):
            logger.warning("Ki值超出建议范围(0~100): %s", self.ki)


@dataclass
class JointFeedback:
    """从关节接收的反馈数据模型"""

    timestamp: float
    actual_torque_nm: float
    actual_velocity_rads: float
    actual_position_rad: float
    raw_packet: bytes = b""
    motor_id: int = 0
    status_mode: int = 0

    def is_valid(self) -> bool:
        return (
            -1000.0 <= self.actual_torque_nm <= 1000.0
            and -1000.0 <= self.actual_velocity_rads <= 1000.0
            and -1000.0 <= self.actual_position_rad <= 1000.0
        )


@dataclass
class CommunicationStats:
    """通信统计信息"""

    bytes_sent: int = 0
    bytes_received: int = 0
    commands_sent: int = 0
    feedbacks_received: int = 0
    crc_errors: int = 0
    parse_errors: int = 0
    connection_errors: int = 0
    last_send_time: float = 0.0
    last_receive_time: float = 0.0

    def reset(self) -> None:
        self.bytes_sent = 0
        self.bytes_received = 0
        self.commands_sent = 0
        self.feedbacks_received = 0
        self.crc_errors = 0
        self.parse_errors = 0
        self.connection_errors = 0
        self.last_send_time = 0.0
        self.last_receive_time = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "commands_sent": self.commands_sent,
            "feedbacks_received": self.feedbacks_received,
            "crc_errors": self.crc_errors,
            "parse_errors": self.parse_errors,
            "connection_errors": self.connection_errors,
            "last_send_time": self.last_send_time,
            "last_receive_time": self.last_receive_time,
        }


# ===================== 协议解析器 =====================
class JointProtocolParser:
    """
    关节通信协议解析器
    - encode: JointCommand -> bytes
    - decode: bytes -> JointFeedback
    """

    CMD_HEADER = bytes([0xFE, 0xEE])
    FB_HEADER = bytes([0xFD, 0xEE])
    CMD_PACKET_SIZE = 17  # 15 bytes data + 2 bytes CRC
    FB_PACKET_SIZE = 16  # 14 bytes data + 2 bytes CRC

    PI = 3.141592653589793
    SCALE_FACTOR = 6.33

    def __init__(self, max_buffer_size: int = 1024):
        self._raw_buffer = bytearray()
        self._max_buffer_size = max_buffer_size
        self._lock = threading.Lock()

        # parser-level counters（通过 get_and_reset_error_counters() 汇总到 manager）
        self._crc_errors = 0
        self._parse_errors = 0

    def encode_command(self, cmd: JointCommand) -> bytes:
        cmd.validate()

        mode_byte = ((int(cmd.status_mode) & 0x0F) << 4) | (int(cmd.motor_id) & 0x0F)

        torque_raw = self._float_to_u16_twos_complement(cmd.target_torque_nm, scale=256.0)
        velocity_raw = self._float_to_u16_twos_complement(
            cmd.target_velocity_rads, scale=256.0 / (2 * self.PI) * self.SCALE_FACTOR
        )
        position_raw = self._float_to_u32_twos_complement(
            cmd.target_position_rad, scale=32768.0 / (2 * self.PI) * self.SCALE_FACTOR
        )

        kp_raw = int(cmd.kp * 1280) & 0xFFFF
        ki_raw = int(cmd.ki * 1280) & 0xFFFF

        data = bytearray()
        data.extend(self.CMD_HEADER)  # 0-1
        data.append(mode_byte)  # 2
        data.extend(struct.pack("<H", torque_raw))  # 3-4
        data.extend(struct.pack("<H", velocity_raw))  # 5-6
        data.extend(struct.pack("<I", position_raw))  # 7-10
        data.extend(struct.pack("<H", kp_raw))  # 11-12
        data.extend(struct.pack("<H", ki_raw))  # 13-14

        crc_value = crc_ccitt(0x0000, data)
        data.extend(struct.pack("<H", crc_value))  # 15-16

        logger.debug(
            "编码指令: ID=%s status=%s work=%s T=%.3f W=%.3f P=%.3f CRC=0x%04X",
            cmd.motor_id,
            int(cmd.status_mode),
            int(cmd.work_mode),
            cmd.target_torque_nm,
            cmd.target_velocity_rads,
            cmd.target_position_rad,
            crc_value,
        )
        return bytes(data)

    def feed_data(self, new_data: bytes) -> None:
        with self._lock:
            if len(self._raw_buffer) + len(new_data) > self._max_buffer_size:
                logger.warning(
                    "缓冲区即将溢出，当前大小:%s 新数据:%s 最大:%s",
                    len(self._raw_buffer),
                    len(new_data),
                    self._max_buffer_size,
                )
                keep_size = min(self._max_buffer_size // 2, len(self._raw_buffer))
                self._raw_buffer = self._raw_buffer[-keep_size:]
            self._raw_buffer.extend(new_data)

    def try_parse_feedback(self) -> Optional[JointFeedback]:
        """尝试解析一个反馈包；成功返回 JointFeedback，否则返回 None。"""
        feedbacks = self.try_parse_feedbacks(max_packets=1)
        return feedbacks[0] if feedbacks else None

    def try_parse_feedbacks(self, max_packets: int = 32) -> List[JointFeedback]:
        """
        尝试从缓冲区解析多个反馈包（适合高频读取场景）
        返回解析到的所有反馈包（可能为空）。
        """
        out: List[JointFeedback] = []
        with self._lock:
            for _ in range(max_packets):
                if len(self._raw_buffer) < self.FB_PACKET_SIZE:
                    break

                header_index = self._find_packet_start(self._raw_buffer)
                if header_index < 0:
                    # 保留最后 1 字节，防止截断帧头
                    if len(self._raw_buffer) > 1:
                        del self._raw_buffer[0 : len(self._raw_buffer) - 1]
                    break

                if header_index > 0:
                    del self._raw_buffer[0:header_index]
                    if len(self._raw_buffer) < self.FB_PACKET_SIZE:
                        break

                packet = bytes(self._raw_buffer[0 : self.FB_PACKET_SIZE])

                if not self._verify_crc(packet):
                    self._crc_errors += 1
                    logger.debug("CRC校验失败，丢弃1字节并继续同步")
                    # 丢弃 1 字节更稳健，避免错过重叠帧头
                    del self._raw_buffer[0:1]
                    continue

                try:
                    fb = self._decode_feedback_packet(packet)
                except Exception as e:
                    self._parse_errors += 1
                    logger.warning("解析反馈数据包失败: %s", e)
                    del self._raw_buffer[0 : self.FB_PACKET_SIZE]
                    continue

                del self._raw_buffer[0 : self.FB_PACKET_SIZE]
                out.append(fb)

        return out

    def clear_buffer(self) -> None:
        with self._lock:
            self._raw_buffer.clear()

    def get_buffer_size(self) -> int:
        with self._lock:
            return len(self._raw_buffer)

    def get_and_reset_error_counters(self) -> Tuple[int, int]:
        """返回 (crc_errors, parse_errors)，并把计数清零（便于 manager 做增量统计）。"""
        with self._lock:
            ce, pe = self._crc_errors, self._parse_errors
            self._crc_errors = 0
            self._parse_errors = 0
            return ce, pe

    # ---------- 私有方法 ----------
    @staticmethod
    def _float_to_u16_twos_complement(value: float, scale: float) -> int:
        if abs(value) < 1e-12:
            return 0
        raw = int(abs(value) * scale)
        raw = min(raw, 0x7FFF)
        if value < 0:
            return (0x10000 - raw) & 0xFFFF
        return raw & 0xFFFF

    @staticmethod
    def _float_to_u32_twos_complement(value: float, scale: float) -> int:
        if abs(value) < 1e-12:
            return 0
        raw = int(abs(value) * scale)
        raw = min(raw, 0x7FFFFFFF)
        if value < 0:
            return (0x100000000 - raw) & 0xFFFFFFFF
        return raw & 0xFFFFFFFF

    @staticmethod
    def _u16_twos_complement_to_float(raw: int, scale: float) -> float:
        signed = raw - 0x10000 if (raw & 0x8000) else raw
        return float(signed) * scale

    @staticmethod
    def _u32_twos_complement_to_float(raw: int, scale: float) -> float:
        signed = raw - 0x100000000 if (raw & 0x80000000) else raw
        return float(signed) * scale

    def _find_packet_start(self, buffer: bytearray) -> int:
        return buffer.find(self.FB_HEADER)

    def _verify_crc(self, packet: bytes) -> bool:
        if len(packet) != self.FB_PACKET_SIZE:
            return False
        if packet[0:2] != self.FB_HEADER:
            return False
        calculated_crc = crc_ccitt(0x0000, packet[0:14])
        packet_crc = struct.unpack("<H", packet[14:16])[0]
        return calculated_crc == packet_crc

    def _decode_feedback_packet(self, packet: bytes) -> JointFeedback:
        mode_byte = packet[2]
        motor_id = mode_byte & 0x0F
        status_mode = (mode_byte >> 4) & 0x0F

        raw_torque = struct.unpack("<H", packet[3:5])[0]
        raw_velocity = struct.unpack("<H", packet[5:7])[0]
        raw_position = struct.unpack("<I", packet[7:11])[0]

        actual_torque = self._u16_twos_complement_to_float(raw_torque, 1.0 / 256.0)
        actual_velocity = self._u16_twos_complement_to_float(
            raw_velocity, (2 * self.PI) / (256.0 * self.SCALE_FACTOR)
        )
        actual_position = self._u32_twos_complement_to_float(
            raw_position, (2 * self.PI) / (32768.0 * self.SCALE_FACTOR)
        )

        return JointFeedback(
            timestamp=time.time(),
            actual_torque_nm=actual_torque,
            actual_velocity_rads=actual_velocity,
            actual_position_rad=actual_position,
            raw_packet=packet,
            motor_id=motor_id,
            status_mode=status_mode,
        )


# ===================== 串口驱动 =====================
class JointSerialDriver:
    """
    关节串口通信驱动
    - 仅提供字节级 send/read
    - 支持自动重连
    - 支持可停止的心跳线程
    """

    def __init__(self, config: Optional[CommunicationConfig] = None):
        self.config = config or CommunicationConfig()
        self._serial: Any = None
        self._is_connected = False
        self._lock = threading.Lock()
        self._reconnect_attempts = 0
        self._last_error_time = 0.0
        self._last_connection_params: Optional[Dict[str, Any]] = None

        self._heartbeat_thread: Optional[threading.Thread] = None
        self._heartbeat_running = False
        self._heartbeat_interval = 1.0
        self._heartbeat_payload: bytes = b""

    @property
    def is_connected(self) -> bool:
        with self._lock:
            return bool(self._is_connected and self._serial is not None and getattr(self._serial, "is_open", False))

    def scan_available_ports(self) -> List[Dict[str, str]]:
        if serial is None:
            raise ConnectionError("未安装 pyserial，无法扫描串口。请先安装依赖：pip install pyserial")
        ports: List[Dict[str, str]] = []
        try:
            for p in serial.tools.list_ports.comports():  # type: ignore[attr-defined]
                ports.append(
                    {
                        "port": p.device,
                        "description": p.description or "N/A",
                        "manufacturer": getattr(p, "manufacturer", None) or "N/A",
                    }
                )
        except Exception as e:
            logger.error("扫描串口失败: %s", e)
        return ports

    def connect(
        self,
        port: str,
        baudrate: Optional[int] = None,
        timeout: Optional[float] = None,
        write_timeout: Optional[float] = None,
    ) -> bool:
        """连接到指定串口（成功 True / 失败 False）。"""
        if serial is None:
            raise ConnectionError("未安装 pyserial，无法连接串口。请先安装依赖：pip install pyserial")

        baudrate = self.config.baudrate if baudrate is None else baudrate
        timeout = self.config.read_timeout if timeout is None else timeout
        write_timeout = self.config.write_timeout if write_timeout is None else write_timeout

        if self.is_connected:
            self.disconnect()

        try:
            with self._lock:
                self._serial = serial.Serial(  # type: ignore[misc]
                    port=port,
                    baudrate=baudrate,
                    bytesize=serial.EIGHTBITS,  # type: ignore[attr-defined]
                    parity=serial.PARITY_NONE,  # type: ignore[attr-defined]
                    stopbits=serial.STOPBITS_ONE,  # type: ignore[attr-defined]
                    timeout=timeout,
                    write_timeout=write_timeout,
                )
                self._is_connected = True
                self._reconnect_attempts = 0
                self._last_connection_params = {
                    "port": port,
                    "baudrate": baudrate,
                    "timeout": timeout,
                    "write_timeout": write_timeout,
                }
            logger.info("成功连接到串口: %s, 波特率: %s", port, baudrate)
            return True
        except Exception as e:
            with self._lock:
                self._is_connected = False
                self._serial = None
                self._last_error_time = time.time()
            logger.error("连接串口失败: %s", e)
            return False

    def disconnect(self) -> None:
        self.stop_heartbeat()
        with self._lock:
            if self._serial is not None and getattr(self._serial, "is_open", False):
                try:
                    self._serial.close()
                except Exception as e:
                    logger.warning("断开串口时出错: %s", e)
            self._serial = None
            self._is_connected = False

    def ensure_connected(self) -> bool:
        if self.is_connected:
            return True
        if not self.config.auto_reconnect:
            return False

        now = time.time()
        if now - self._last_error_time < self.config.reconnect_delay:
            return False

        if not self._last_connection_params:
            return False
        return self._reconnect()

    def _reconnect(self) -> bool:
        if self._reconnect_attempts >= self.config.retry_count:
            return False

        self._reconnect_attempts += 1
        logger.info("尝试重连 (%s/%s)", self._reconnect_attempts, self.config.retry_count)
        ok = self.connect(**self._last_connection_params)
        if not ok:
            time.sleep(self.config.reconnect_delay)
        return ok

    def send_bytes(self, data: bytes) -> int:
        if not self.is_connected:
            raise ConnectionError("串口未连接，无法发送数据")
        try:
            with self._lock:
                n = int(self._serial.write(data))
            return n
        except Exception as e:
            logger.error("发送数据失败: %s", e)
            with self._lock:
                self._is_connected = False
                self._last_error_time = time.time()
            return -1

    def read_bytes(self, size: int = -1) -> bytes:
        if not self.is_connected:
            raise ConnectionError("串口未连接，无法读取数据")
        try:
            with self._lock:
                if size == -1:
                    return bytes(self._serial.read_all())
                return bytes(self._serial.read(size))
        except Exception as e:
            logger.error("读取数据失败: %s", e)
            with self._lock:
                self._is_connected = False
                self._last_error_time = time.time()
            return b""

    def flush_buffers(self) -> None:
        with self._lock:
            if self._serial is None or not getattr(self._serial, "is_open", False):
                return
            try:
                self._serial.reset_input_buffer()
                self._serial.reset_output_buffer()
            except Exception as e:
                logger.warning("清空缓冲区时出错: %s", e)

    def start_heartbeat(self, interval: float = 1.0, payload: bytes = b"") -> None:
        """
        启动心跳线程（可选 payload）。
        - 默认 payload 为空：尽量做到“无侵入”。
        - 若你的下位机需要特定心跳帧，可传入 payload。
        """
        self._heartbeat_interval = max(0.05, float(interval))
        self._heartbeat_payload = payload
        if self._heartbeat_running:
            return
        self._heartbeat_running = True
        self._heartbeat_thread = threading.Thread(target=self._heartbeat_worker, daemon=True, name="SerialHeartbeat")
        self._heartbeat_thread.start()

    def stop_heartbeat(self) -> None:
        self._heartbeat_running = False
        t = self._heartbeat_thread
        if t and t.is_alive():
            t.join(timeout=1.0)
        self._heartbeat_thread = None

    def _heartbeat_worker(self) -> None:
        while self._heartbeat_running:
            time.sleep(self._heartbeat_interval)
            if not self.is_connected:
                continue
            try:
                # 优先尝试非侵入式探测：访问属性/写入空字节（不同平台行为略有差异）
                with self._lock:
                    _ = getattr(self._serial, "in_waiting", 0)
                    if self._heartbeat_payload:
                        self._serial.write(self._heartbeat_payload)
                    else:
                        self._serial.write(b"")
            except Exception:
                logger.warning("心跳检测失败，连接可能已断开")
                with self._lock:
                    self._is_connected = False
                    self._last_error_time = time.time()

    def __enter__(self) -> "JointSerialDriver":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        self.disconnect()
        return False


# ===================== 高级通信管理器 =====================
class JointCommunicationManager:
    """组合协议解析器与串口驱动，提供更友好的接口与统计信息。"""

    def __init__(self, config: Optional[CommunicationConfig] = None, max_buffer_size: int = 1024):
        self.driver = JointSerialDriver(config=config)
        self.parser = JointProtocolParser(max_buffer_size=max_buffer_size)
        self._stats = CommunicationStats()
        self._last_feedback_time = 0.0
        self._lock = threading.Lock()

    def connect(self, port: str, baudrate: Optional[int] = None, timeout: Optional[float] = None) -> bool:
        return self.driver.connect(port=port, baudrate=baudrate, timeout=timeout)

    def disconnect(self) -> None:
        self.driver.disconnect()
        self.parser.clear_buffer()

    def flush_buffers(self) -> None:
        self.driver.flush_buffers()
        self.parser.clear_buffer()

    def send_command(self, cmd: JointCommand) -> bool:
        if not self.driver.is_connected and not self.driver.ensure_connected():
            with self._lock:
                self._stats.connection_errors += 1
            return False

        try:
            cmd_bytes = self.parser.encode_command(cmd)
        except ValidationError:
            with self._lock:
                self._stats.parse_errors += 1
            return False

        n = self.driver.send_bytes(cmd_bytes)
        if n != len(cmd_bytes):
            with self._lock:
                self._stats.connection_errors += 1
            return False

        with self._lock:
            self._stats.commands_sent += 1
            self._stats.bytes_sent += n
            self._stats.last_send_time = time.time()
        return True

    def receive_feedback(self) -> Optional[JointFeedback]:
        if not self.driver.is_connected and not self.driver.ensure_connected():
            return None

        raw = self.driver.read_bytes()
        if raw:
            with self._lock:
                self._stats.bytes_received += len(raw)
            self.parser.feed_data(raw)

        feedbacks = self.parser.try_parse_feedbacks()
        crc_err, parse_err = self.parser.get_and_reset_error_counters()
        if crc_err or parse_err:
            with self._lock:
                self._stats.crc_errors += crc_err
                self._stats.parse_errors += parse_err

        if not feedbacks:
            return None

        last = feedbacks[-1]
        with self._lock:
            self._stats.feedbacks_received += len(feedbacks)
            self._stats.last_receive_time = time.time()
            self._last_feedback_time = self._stats.last_receive_time

        if not last.is_valid():
            logger.warning(
                "反馈数据超出合理范围: T=%.3f W=%.3f P=%.3f",
                last.actual_torque_nm,
                last.actual_velocity_rads,
                last.actual_position_rad,
            )
        return last

    def get_connection_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "connected": self.driver.is_connected,
                "last_feedback_time": self._last_feedback_time,
                "buffer_size": self.parser.get_buffer_size(),
                "stats": self._stats.to_dict(),
            }

    def get_stats(self) -> CommunicationStats:
        with self._lock:
            return CommunicationStats(**self._stats.to_dict())

    def reset_stats(self) -> None:
        with self._lock:
            self._stats.reset()

    def __enter__(self) -> "JointCommunicationManager":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        self.disconnect()
        return False


# ===================== 模块自测试（纯逻辑） =====================
if __name__ == "__main__":
    logger.setLevel(logging.DEBUG)
    print("=== hardware_comm.py 自测试（纯逻辑） ===")

    # 1) CRC
    test_data = bytes([0xFD, 0xEE, 0x10, 0x00, 0x80, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00])
    c = crc_ccitt(0x0000, test_data)
    print("CRC:", hex(c))

    # 2) 编码命令长度与 CRC
    p = JointProtocolParser()
    cmd = JointCommand(motor_id=1, status_mode=StatusMode.FOC, work_mode=WorkMode.POSITION, target_position_rad=1.57, kp=5.0)
    enc = p.encode_command(cmd)
    print("CMD len:", len(enc), "CRC ok:", struct.unpack("<H", enc[15:17])[0] == crc_ccitt(0x0000, enc[0:15]))

