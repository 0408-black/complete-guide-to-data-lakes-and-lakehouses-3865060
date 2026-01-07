"""
hardware_comm.py - 机器人关节硬件通信核心模块

负责与下位机（关节驱动器）的所有底层字节级通信，包括串口连接、协议打包/解包、CRC校验。

说明：
- 本模块将“协议编码/解码”(JointProtocolParser) 与 “串口收发”(JointSerialDriver) 解耦。
- JointCommunicationManager 提供更易用的高级接口与统计信息。
"""

from __future__ import annotations

import logging
import struct
import threading
import time
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Dict, List, Optional

import serial
import serial.tools.list_ports


@dataclass
class CommunicationConfig:
    """通信配置"""

    baudrate: int = 115200
    timeout: float = 0.1
    read_timeout: float = 0.01  # 独立的读超时（预留；pyserial 主要用 timeout）
    write_timeout: float = 0.5  # 独立的写超时
    max_buffer_size: int = 1024
    auto_reconnect: bool = True
    reconnect_delay: float = 1.0
    retry_count: int = 3

    @classmethod
    def from_dict(cls, config_dict: Dict[str, Any]) -> "CommunicationConfig":
        return cls(**{k: v for k, v in config_dict.items() if k in cls.__dataclass_fields__})


# 日志配置
logger = logging.getLogger(__name__)
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


# 自定义异常类
class HardwareCommError(Exception):
    """硬件通信模块基础异常类"""


class ConnectionError(HardwareCommError):
    """连接相关异常"""


class ProtocolError(HardwareCommError):
    """协议解析相关异常"""


class ValidationError(HardwareCommError):
    """数据验证相关异常"""


# 枚举类型定义
class StatusMode(IntEnum):
    """状态模式枚举"""

    LOCKED = 0  # 锁定
    FOC = 1  # FOC模式
    ENCODER_CAL = 2  # 编码器校准


class WorkMode(IntEnum):
    """工作模式枚举"""

    POSITION = 0  # 位置模式
    VELOCITY = 1  # 速度模式
    DAMPING = 2  # 阻尼模式
    TORQUE = 3  # 力矩模式
    ZERO_TORQUE = 4  # 零力矩模式
    FORCE_POSITION = 5  # 力位混合模式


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
    """计算单个字节的CRC-CCITT校验值"""
    return (crc >> 8) ^ _CRC_CCITT_TABLE[(crc ^ c) & 0xFF]


def crc_ccitt(crc: int, buffer: bytes) -> int:
    """
    计算整个字节缓冲区的CRC-CCITT校验值

    Args:
        crc: 初始值，通常为0x0000
        buffer: 待计算的数据字节

    Returns:
        16位CRC校验值
    """
    for byte in buffer:
        crc = _crc_ccitt_byte(crc, byte) & 0xFFFF
    return crc


# ===================== 数据模型定义 =====================
@dataclass
class JointCommand:
    """发送给关节的指令数据模型"""

    motor_id: int = 0  # 电机ID (0-15)
    status_mode: int = 0  # 状态模式 (0:锁定, 1:FOC, 2:编码器校准)
    work_mode: int = 0  # 工作模式 (0:位置, 1:速度, 2:阻尼, 3:力矩, 4:零力矩, 5:力位混合)
    target_torque_nm: float = 0.0  # 目标转矩 (N.m)
    target_velocity_rads: float = 0.0  # 目标速度 (rad/s)
    target_position_rad: float = 0.0  # 目标位置 (rad)
    kp: float = 0.0  # 位置环比例系数
    ki: float = 0.0  # 速度环积分系数 (原代码中的Kw)

    def validate(self) -> None:
        """
        验证指令数据的有效性

        Raises:
            ValidationError: 如果数据无效
        """
        if not (0 <= self.motor_id <= 15):
            raise ValidationError(f"电机ID必须在0-15之间，当前值: {self.motor_id}")

        if not (0 <= self.status_mode <= 2):
            raise ValidationError(f"状态模式必须在0-2之间，当前值: {self.status_mode}")

        if not (0 <= self.work_mode <= 5):
            raise ValidationError(f"工作模式必须在0-5之间，当前值: {self.work_mode}")

        if not (-100.0 <= self.target_torque_nm <= 100.0):
            logger.warning(f"转矩值超出建议范围(-100~100 N.m): {self.target_torque_nm}")

        if not (-100.0 <= self.target_velocity_rads <= 100.0):
            logger.warning(f"速度值超出建议范围(-100~100 rad/s): {self.target_velocity_rads}")

        if not (-10.0 <= self.target_position_rad <= 10.0):
            logger.warning(f"位置值超出建议范围(-10~10 rad): {self.target_position_rad}")

        if self.kp < 0 or self.kp > 100.0:
            logger.warning(f"Kp值超出建议范围(0~100): {self.kp}")

        if self.ki < 0 or self.ki > 100.0:
            logger.warning(f"Ki值超出建议范围(0~100): {self.ki}")


@dataclass
class JointFeedback:
    """从关节接收的反馈数据模型"""

    timestamp: float  # 时间戳
    actual_torque_nm: float  # 实际转矩 (N.m)
    actual_velocity_rads: float  # 实际速度 (rad/s)
    actual_position_rad: float  # 实际位置 (rad)
    raw_packet: bytes = b""  # 原始数据包，用于调试
    motor_id: int = 0  # 电机ID（从反馈包中解析）
    status_mode: int = 0  # 状态模式（从反馈包中解析）

    def is_valid(self) -> bool:
        """检查反馈数据是否在合理范围内"""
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
        """重置所有统计信息"""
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
        """转换为字典格式"""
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
    职责：负责协议字节的打包(编码)和解包(解码)，完全独立于通信方式
    """

    # 协议常量
    CMD_HEADER = bytes([0xFE, 0xEE])  # 指令帧头
    FB_HEADER = bytes([0xFD, 0xEE])  # 反馈帧头
    CMD_PACKET_SIZE = 17  # 指令数据包大小（字节）：15字节数据 + 2字节CRC
    FB_PACKET_SIZE = 16  # 反馈数据包大小（字节）：14字节数据 + 2字节CRC
    PI = 3.141592653589793
    SCALE_FACTOR = 6.33  # 原代码中的缩放因子

    def __init__(self, max_buffer_size: int = 1024):
        """
        初始化解析器

        Args:
            max_buffer_size: 最大缓冲区大小（字节），防止内存溢出
        """
        self._raw_buffer = bytearray()  # 原始数据缓冲区，用于处理粘包
        self._max_buffer_size = max_buffer_size
        self._lock = threading.Lock()  # 线程安全锁

    def encode_command(self, cmd: JointCommand) -> bytes:
        """
        将JointCommand对象编码为下位机可识别的字节指令

        Args:
            cmd: 关节指令对象

        Returns:
            符合协议的字节串，包含帧头、数据和CRC校验

        Raises:
            ValidationError: 如果指令数据无效
        """
        cmd.validate()

        # 1. 模式字节：高4位状态模式，低4位电机ID
        mode_byte = ((cmd.status_mode & 0x0F) << 4) | (cmd.motor_id & 0x0F)

        # 2. 转换浮点数为原始整数值
        torque_raw = self._float_to_signed_16bit(cmd.target_torque_nm, scale=256.0, max_value=0x7FFF)
        velocity_raw = self._float_to_signed_16bit(
            cmd.target_velocity_rads,
            scale=256.0 / (2 * self.PI) * self.SCALE_FACTOR,
            max_value=0x7FFF,
        )
        position_raw = self._float_to_signed_32bit(
            cmd.target_position_rad,
            scale=32768.0 / (2 * self.PI) * self.SCALE_FACTOR,
            max_value=0x7FFFFFFF,
        )

        # 参数转换（2字节无符号）
        kp_raw = int(cmd.kp * 1280) & 0xFFFF
        ki_raw = int(cmd.ki * 1280) & 0xFFFF

        # 3. 构建数据部分（不含CRC，共15字节）
        data = bytearray()
        data.extend(self.CMD_HEADER)  # 0-1: 帧头
        data.append(mode_byte)  # 2: 模式
        data.extend(struct.pack("<H", torque_raw))  # 3-4: 转矩
        data.extend(struct.pack("<H", velocity_raw))  # 5-6: 速度
        data.extend(struct.pack("<I", position_raw))  # 7-10: 位置
        data.extend(struct.pack("<H", kp_raw))  # 11-12: Kp
        data.extend(struct.pack("<H", ki_raw))  # 13-14: Ki

        # 4. 计算并添加CRC校验（校验前15字节数据）
        crc_value = crc_ccitt(0x0000, data)
        data.extend(struct.pack("<H", crc_value))  # 15-16: CRC (总共17字节)

        logger.debug(
            "编码指令: ID=%s, status=%s, work=%s, T=%.3fN.m, W=%.3frad/s, P=%.3frad, CRC=0x%04X",
            cmd.motor_id,
            cmd.status_mode,
            cmd.work_mode,
            cmd.target_torque_nm,
            cmd.target_velocity_rads,
            cmd.target_position_rad,
            crc_value,
        )

        return bytes(data)

    def feed_data(self, new_data: bytes) -> None:
        """
        喂入新接收的原始字节到缓冲区

        Args:
            new_data: 从串口读取的新数据
        """
        if not new_data:
            return
        with self._lock:
            # 检查缓冲区大小限制
            if len(self._raw_buffer) + len(new_data) > self._max_buffer_size:
                logger.warning(
                    "缓冲区即将溢出，当前大小: %s, 新数据: %s, 最大: %s",
                    len(self._raw_buffer),
                    len(new_data),
                    self._max_buffer_size,
                )
                # 保留最后一部分数据，防止截断帧头
                keep_size = min(self._max_buffer_size // 2, len(self._raw_buffer))
                self._raw_buffer = self._raw_buffer[-keep_size:]

            self._raw_buffer.extend(new_data)

    def try_parse_feedback(self) -> Optional[JointFeedback]:
        """
        尝试从缓冲区解析一个完整的反馈数据包

        Returns:
            如果解析成功返回JointFeedback对象，否则返回None
        """
        with self._lock:
            if len(self._raw_buffer) < self.FB_PACKET_SIZE:
                return None

            header_index = self._find_packet_start(self._raw_buffer)
            if header_index == -1:
                # 没有找到有效帧头，清除无效数据（保留最后1字节防止截断帧头）
                if len(self._raw_buffer) > 1:
                    del self._raw_buffer[0 : len(self._raw_buffer) - 1]
                return None

            if header_index > 0:
                logger.debug("丢弃 %s 字节无效数据", header_index)
                del self._raw_buffer[0:header_index]

            if len(self._raw_buffer) < self.FB_PACKET_SIZE:
                return None

            packet = bytes(self._raw_buffer[0 : self.FB_PACKET_SIZE])

            if not self._verify_crc(packet):
                logger.warning("CRC校验失败，丢弃数据包")
                # 丢弃帧头继续查找（避免卡死在同一位置）
                del self._raw_buffer[0:2]
                return None

            try:
                feedback = self._decode_feedback_packet(packet)
            except Exception as e:
                logger.error("解析反馈数据包失败: %s", e)
                del self._raw_buffer[0 : self.FB_PACKET_SIZE]
                return None

            del self._raw_buffer[0 : self.FB_PACKET_SIZE]
            return feedback

    def clear_buffer(self) -> None:
        """清空内部缓冲区"""
        with self._lock:
            self._raw_buffer.clear()
            logger.debug("缓冲区已清空")

    def get_buffer_size(self) -> int:
        """获取当前缓冲区大小"""
        with self._lock:
            return len(self._raw_buffer)

    # ---------- 私有方法 ----------
    def _float_to_signed_16bit(self, value: float, scale: float, max_value: int) -> int:
        """将浮点数转换为16位有符号整数（两补码）表示"""
        if abs(value) < 1e-6:
            return 0

        raw = int(abs(value) * scale)
        raw = min(raw, max_value)

        if value < 0:
            raw = (0x10000 - raw) & 0xFFFF

        return raw & 0xFFFF

    def _float_to_signed_32bit(self, value: float, scale: float, max_value: int) -> int:
        """将浮点数转换为32位有符号整数（两补码）表示"""
        if abs(value) < 1e-6:
            return 0

        raw = int(abs(value) * scale)
        raw = min(raw, max_value)

        if value < 0:
            raw = (0x100000000 - raw) & 0xFFFFFFFF

        return raw & 0xFFFFFFFF

    def _find_packet_start(self, buffer: bytearray) -> int:
        """在缓冲区中查找反馈数据包帧头的起始位置"""
        for i in range(len(buffer) - 1):
            if buffer[i] == self.FB_HEADER[0] and buffer[i + 1] == self.FB_HEADER[1]:
                return i
        return -1

    def _verify_crc(self, packet: bytes) -> bool:
        """验证反馈数据包的CRC校验码"""
        if len(packet) < self.FB_PACKET_SIZE:
            return False

        calculated_crc = crc_ccitt(0x0000, packet[0:14])
        packet_crc = struct.unpack("<H", packet[14:16])[0]
        return calculated_crc == packet_crc

    def _decode_feedback_packet(self, packet: bytes) -> JointFeedback:
        """解码反馈数据包为JointFeedback对象"""
        if len(packet) != self.FB_PACKET_SIZE:
            raise ProtocolError(f"反馈包长度错误: {len(packet)} != {self.FB_PACKET_SIZE}")

        mode_byte = packet[2]
        motor_id = mode_byte & 0x0F
        status_mode = (mode_byte >> 4) & 0x0F

        raw_torque = struct.unpack("<H", packet[3:5])[0]
        raw_velocity = struct.unpack("<H", packet[5:7])[0]
        raw_position = struct.unpack("<I", packet[7:11])[0]

        actual_torque = self._signed_16bit_to_float(raw_torque, 1.0 / 256.0)
        actual_velocity = self._signed_16bit_to_float(raw_velocity, (2 * self.PI) / (256.0 * self.SCALE_FACTOR))
        actual_position = self._signed_32bit_to_float(raw_position, (2 * self.PI) / (32768.0 * self.SCALE_FACTOR))

        return JointFeedback(
            timestamp=time.time(),
            actual_torque_nm=actual_torque,
            actual_velocity_rads=actual_velocity,
            actual_position_rad=actual_position,
            raw_packet=packet,
            motor_id=motor_id,
            status_mode=status_mode,
        )

    def _signed_16bit_to_float(self, raw: int, scale: float) -> float:
        """将16位有符号整数（两补码）转换为浮点数"""
        if raw & 0x8000:
            raw = raw - 0x10000
        return float(raw) * scale

    def _signed_32bit_to_float(self, raw: int, scale: float) -> float:
        """将32位有符号整数（两补码）转换为浮点数"""
        if raw & 0x80000000:
            raw = raw - 0x100000000
        return float(raw) * scale


# ===================== 串口驱动 =====================
class JointSerialDriver:
    """
    关节串口通信驱动
    职责：管理串口连接，提供字节级的发送和接收接口
    支持上下文管理器（with语句）
    """

    def __init__(self, config: Optional[CommunicationConfig] = None):
        self._serial: Optional[serial.Serial] = None
        self._is_connected = False
        self._lock = threading.Lock()
        self.config = config or CommunicationConfig()
        self._reconnect_attempts = 0
        self._last_error_time = 0.0
        self._last_connection_params: Optional[Dict[str, Any]] = None

        self._heartbeat_thread: Optional[threading.Thread] = None
        self._heartbeat_interval: float = 1.0
        self._heartbeat_running = False

    def start_heartbeat(self, interval: float = 1.0) -> None:
        """启动心跳检测线程（仅做“写0字节”探测，不实际发送有效负载）"""
        if self._heartbeat_running:
            return
        self._heartbeat_interval = interval
        self._heartbeat_running = True
        self._heartbeat_thread = threading.Thread(target=self._heartbeat_worker, daemon=True, name="SerialHeartbeat")
        self._heartbeat_thread.start()

    def stop_heartbeat(self, join_timeout: float = 0.5) -> None:
        """停止心跳线程"""
        self._heartbeat_running = False
        t = self._heartbeat_thread
        if t and t.is_alive():
            t.join(timeout=join_timeout)
        self._heartbeat_thread = None

    def _heartbeat_worker(self) -> None:
        while self._heartbeat_running:
            time.sleep(self._heartbeat_interval)
            if not self.is_connected:
                continue
            try:
                with self._lock:
                    if self._serial is None or not self._serial.is_open:
                        self._is_connected = False
                        continue
                    # 写入空字节（pyserial 会直接返回0；若底层断开通常会抛异常）
                    self._serial.write(b"")
            except Exception as e:
                logger.warning("心跳检测失败，连接可能已断开: %s", e)
                self._is_connected = False
                self._last_error_time = time.time()

    @property
    def is_connected(self) -> bool:
        """返回当前连接状态"""
        return self._is_connected and self._serial is not None and self._serial.is_open

    def scan_available_ports(self) -> List[Dict[str, str]]:
        """扫描系统可用的串口"""
        ports: List[Dict[str, str]] = []
        try:
            for port_info in serial.tools.list_ports.comports():
                ports.append(
                    {
                        "port": port_info.device,
                        "description": port_info.description or "N/A",
                        "manufacturer": getattr(port_info, "manufacturer", None) or "N/A",
                    }
                )
        except Exception as e:
            logger.error("扫描串口失败: %s", e)
        return ports

    def connect(self, port: str, baudrate: Optional[int] = None, timeout: Optional[float] = None) -> bool:
        """
        连接到指定串口

        Args:
            port: 串口名称，如 'COM3' 或 '/dev/ttyUSB0'
            baudrate: 波特率（默认使用 config.baudrate）
            timeout: 读超时时间（默认使用 config.timeout）
        """
        baud = self.config.baudrate if baudrate is None else baudrate
        tout = self.config.timeout if timeout is None else timeout

        # 记录连接参数用于重连（即使本次连接失败，也应保存）
        self._last_connection_params = {"port": port, "baudrate": baud, "timeout": tout}

        if self.is_connected:
            logger.warning("串口已连接，先断开当前连接: %s", port)
            self.disconnect()

        try:
            with self._lock:
                self._serial = serial.Serial(
                    port=port,
                    baudrate=baud,
                    bytesize=serial.EIGHTBITS,
                    parity=serial.PARITY_NONE,
                    stopbits=serial.STOPBITS_ONE,
                    timeout=tout,
                    write_timeout=self.config.write_timeout,
                )
                self._is_connected = True
                self._reconnect_attempts = 0
            logger.info("成功连接到串口: %s, 波特率: %s", port, baud)
            return True
        except serial.SerialException as e:
            logger.error("连接串口失败 (SerialException): %s", e)
            self._is_connected = False
            self._last_error_time = time.time()
            return False
        except Exception as e:
            logger.error("连接串口失败 (未知错误): %s", e)
            self._is_connected = False
            self._last_error_time = time.time()
            return False

    def disconnect(self) -> None:
        """断开串口连接"""
        self.stop_heartbeat()
        with self._lock:
            if self._serial and self._serial.is_open:
                try:
                    self._serial.close()
                    logger.info("串口已断开")
                except Exception as e:
                    logger.error("断开串口时出错: %s", e)
            self._is_connected = False
            self._serial = None

    def ensure_connected(self) -> bool:
        """确保连接状态，必要时重连"""
        if self.is_connected:
            return True
        if not self.config.auto_reconnect:
            return False

        current_time = time.time()
        if current_time - self._last_error_time < self.config.reconnect_delay:
            return False

        if self._last_connection_params:
            return self._reconnect()
        return False

    def _reconnect(self) -> bool:
        if self._reconnect_attempts >= self.config.retry_count:
            return False

        logger.info("尝试重连 (%s/%s)", self._reconnect_attempts + 1, self.config.retry_count)
        assert self._last_connection_params is not None
        success = self.connect(**self._last_connection_params)
        if success:
            self._reconnect_attempts = 0
        else:
            self._reconnect_attempts += 1
            time.sleep(self.config.reconnect_delay)
        return success

    def send_bytes(self, data: bytes) -> int:
        """
        发送字节数据到串口

        Returns:
            实际发送的字节数，发送失败返回-1
        """
        if not self.is_connected and not self.ensure_connected():
            raise ConnectionError("串口未连接，无法发送数据")

        try:
            with self._lock:
                if self._serial is None:
                    raise ConnectionError("串口对象为空")
                bytes_sent = self._serial.write(data)
            logger.debug("发送 %s 字节数据", bytes_sent)
            return bytes_sent
        except serial.SerialTimeoutException as e:
            logger.error("发送数据超时: %s", e)
            self._last_error_time = time.time()
            return -1
        except serial.SerialException as e:
            logger.error("发送数据失败 (SerialException): %s", e)
            self._is_connected = False
            self._last_error_time = time.time()
            return -1
        except Exception as e:
            logger.error("发送数据失败 (未知错误): %s", e)
            self._last_error_time = time.time()
            return -1

    def read_bytes(self, size: int = -1) -> bytes:
        """
        从串口读取字节数据

        Args:
            size: 要读取的字节数，-1表示读取所有可用数据
        """
        if not self.is_connected and not self.ensure_connected():
            raise ConnectionError("串口未连接，无法读取数据")

        try:
            with self._lock:
                if self._serial is None:
                    raise ConnectionError("串口对象为空")
                data = self._serial.read_all() if size == -1 else self._serial.read(size)
            if data:
                logger.debug("读取 %s 字节数据", len(data))
            return data
        except serial.SerialException as e:
            logger.error("读取数据失败: %s", e)
            self._is_connected = False
            self._last_error_time = time.time()
            return b""
        except Exception as e:
            logger.error("读取数据失败 (未知错误): %s", e)
            self._last_error_time = time.time()
            return b""

    def flush_buffers(self) -> None:
        """清空串口输入输出缓冲区"""
        with self._lock:
            if self._serial and self._serial.is_open:
                try:
                    self._serial.reset_input_buffer()
                    self._serial.reset_output_buffer()
                    logger.debug("串口缓冲区已清空")
                except Exception as e:
                    logger.warning("清空缓冲区时出错: %s", e)

    def __enter__(self) -> "JointSerialDriver":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        self.disconnect()
        return False


# ===================== 高级通信管理器 =====================
class JointCommunicationManager:
    """
    关节通信管理器（高级封装）
    职责：组合协议解析器和串口驱动，提供更友好的接口
    支持上下文管理器（with语句）
    """

    def __init__(self, max_buffer_size: int = 1024, config: Optional[CommunicationConfig] = None):
        self.driver = JointSerialDriver(config=config)
        self.parser = JointProtocolParser(max_buffer_size=max_buffer_size)
        self._last_feedback_time = 0.0
        self._stats = CommunicationStats()
        self._lock = threading.Lock()

    def send_command(self, cmd: JointCommand) -> bool:
        """发送关节指令"""
        if not self.driver.is_connected and not self.driver.ensure_connected():
            logger.error("未连接到关节，无法发送指令")
            with self._lock:
                self._stats.connection_errors += 1
            return False

        try:
            cmd_bytes = self.parser.encode_command(cmd)
            bytes_sent = self.driver.send_bytes(cmd_bytes)

            if bytes_sent == len(cmd_bytes):
                with self._lock:
                    self._stats.commands_sent += 1
                    self._stats.bytes_sent += bytes_sent
                    self._stats.last_send_time = time.time()
                logger.debug("指令发送成功: ID=%s", cmd.motor_id)
                return True

            logger.warning("指令发送不完整: 期望 %s 字节, 实际发送 %s 字节", len(cmd_bytes), bytes_sent)
            with self._lock:
                self._stats.connection_errors += 1
            return False
        except ValidationError as e:
            logger.error("指令验证失败: %s", e)
            with self._lock:
                self._stats.parse_errors += 1
            return False
        except Exception as e:
            logger.error("发送指令时发生未知错误: %s", e)
            with self._lock:
                self._stats.connection_errors += 1
            return False

    def receive_feedback(self, timeout_ms: int = 100) -> Optional[JointFeedback]:
        """
        尝试接收并解析关节反馈

        Args:
            timeout_ms: 等待数据的超时时间（毫秒，当前未使用，保留用于未来扩展）
        """
        if not self.driver.is_connected and not self.driver.ensure_connected():
            return None

        try:
            raw_data = self.driver.read_bytes()
            if raw_data:
                with self._lock:
                    self._stats.bytes_received += len(raw_data)

                self.parser.feed_data(raw_data)

                feedback = None
                while True:
                    parsed = self.parser.try_parse_feedback()
                    if parsed is None:
                        break
                    feedback = parsed

                if feedback:
                    with self._lock:
                        self._stats.feedbacks_received += 1
                        self._stats.last_receive_time = time.time()
                        self._last_feedback_time = time.time()

                    if not feedback.is_valid():
                        logger.warning(
                            "反馈数据超出合理范围: T=%.3f, W=%.3f, P=%.3f",
                            feedback.actual_torque_nm,
                            feedback.actual_velocity_rads,
                            feedback.actual_position_rad,
                        )

                    return feedback

            return None
        except Exception as e:
            logger.error("接收反馈时发生错误: %s", e)
            with self._lock:
                self._stats.parse_errors += 1
            return None

    def get_connection_status(self) -> Dict[str, Any]:
        """获取当前连接状态信息"""
        with self._lock:
            return {
                "connected": self.driver.is_connected,
                "last_feedback_time": self._last_feedback_time,
                "buffer_size": self.parser.get_buffer_size(),
                "stats": self._stats.to_dict(),
            }

    def get_stats(self) -> CommunicationStats:
        """获取通信统计信息（副本）"""
        with self._lock:
            return CommunicationStats(**self._stats.to_dict())

    def reset_stats(self) -> None:
        """重置通信统计信息"""
        with self._lock:
            self._stats.reset()
        logger.info("通信统计信息已重置")

    def connect(self, port: str, baudrate: Optional[int] = None, timeout: Optional[float] = None) -> bool:
        """连接到指定串口（便捷方法）"""
        return self.driver.connect(port=port, baudrate=baudrate, timeout=timeout)

    def disconnect(self) -> None:
        """断开串口连接（便捷方法）"""
        self.driver.disconnect()
        self.parser.clear_buffer()

    def flush_buffers(self) -> None:
        """清空所有缓冲区（便捷方法）"""
        self.driver.flush_buffers()
        self.parser.clear_buffer()

    def __enter__(self) -> "JointCommunicationManager":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        self.disconnect()
        return False


# ===================== 模块自测试代码 =====================
if __name__ == "__main__":
    """
    模块自测试：当直接运行此文件时，执行简单的功能测试
    用法: python hardware_comm.py
    """

    print("=== hardware_comm.py 模块自测试 ===")
    logger.setLevel(logging.DEBUG)

    # 测试1: CRC校验功能
    print("\n1. 测试CRC校验功能...")
    test_data = bytes([0xFE, 0xEE, 0x10, 0x00, 0x80, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00])
    calculated_crc = crc_ccitt(0x0000, test_data)
    print(f"  测试数据: {test_data.hex()}")
    print(f"  计算出的CRC: 0x{calculated_crc:04X}")

    test_data_with_crc = test_data + struct.pack("<H", calculated_crc)
    test_crc = crc_ccitt(0x0000, test_data_with_crc[0:14])
    extracted_crc = struct.unpack("<H", test_data_with_crc[14:16])[0]
    print(f"  CRC验证结果: {'通过' if test_crc == extracted_crc else '失败'}")

    # 测试2: 协议编码和验证
    print("\n2. 测试协议编码和验证...")
    parser = JointProtocolParser()
    cmd = JointCommand(motor_id=1, status_mode=1, work_mode=0, target_position_rad=1.57, kp=5.0)

    try:
        cmd.validate()
        print("  [OK] 指令验证通过")
    except ValidationError as e:
        print(f"  [FAIL] 指令验证失败: {e}")

    encoded = parser.encode_command(cmd)
    print(f"  指令编码成功，长度: {len(encoded)} 字节")
    print(f"  编码结果 (十六进制): {encoded.hex(' ', 1)}")

    encoded_crc = struct.unpack("<H", encoded[15:17])[0]
    encoded_calc_crc = crc_ccitt(0x0000, encoded[0:15])
    print(
        f"  编码CRC验证: {'通过' if encoded_crc == encoded_calc_crc else '失败'} "
        f"(帧中: 0x{encoded_crc:04X}, 计算: 0x{encoded_calc_crc:04X})"
    )

    # 测试3: 串口扫描
    print("\n3. 测试串口扫描...")
    driver = JointSerialDriver()
    ports = driver.scan_available_ports()
    if ports:
        print(f"  发现 {len(ports)} 个串口:")
        for i, port_info in enumerate(ports):
            print(f"    {i + 1}. {port_info['port']}: {port_info.get('description', '无描述')}")
    else:
        print("  未发现可用串口")

    # 测试4: 上下文管理器
    print("\n4. 测试上下文管理器...")
    with JointSerialDriver() as test_driver:
        print(f"  串口连接状态: {test_driver.is_connected}")
    print("  上下文管理器测试完成（应自动断开连接）")

    # 测试5: 模拟反馈解析
    print("\n5. 测试反馈解析（带完整CRC计算）...")

    feedback_header = bytes([0xFD, 0xEE])
    mode_byte = 0x10

    sim_torque_nm = -0.5
    sim_velocity_rads = 1.57
    sim_position_rad = 3.14

    PI = 3.141592653589793
    SCALE_FACTOR = 6.33

    def float_to_signed_16bit(value: float, scale: float, max_val: int = 0x7FFF) -> int:
        if abs(value) < 1e-6:
            return 0
        raw = int(abs(value) * scale)
        raw = min(raw, max_val)
        if value < 0:
            raw = (0x10000 - raw) & 0xFFFF
        return raw & 0xFFFF

    def float_to_signed_32bit(value: float, scale: float, max_val: int = 0x7FFFFFFF) -> int:
        if abs(value) < 1e-6:
            return 0
        raw = int(abs(value) * scale)
        raw = min(raw, max_val)
        if value < 0:
            raw = (0x100000000 - raw) & 0xFFFFFFFF
        return raw & 0xFFFFFFFF

    torque_raw = float_to_signed_16bit(sim_torque_nm, 256.0)
    velocity_raw = float_to_signed_16bit(sim_velocity_rads, 256.0 / (2 * PI) * SCALE_FACTOR)
    position_raw = float_to_signed_32bit(sim_position_rad, 32768.0 / (2 * PI) * SCALE_FACTOR)

    feedback_data = bytearray()
    feedback_data.extend(feedback_header)  # 0-1: 帧头
    feedback_data.append(mode_byte)  # 2: 模式
    feedback_data.extend(struct.pack("<H", torque_raw))  # 3-4: 转矩
    feedback_data.extend(struct.pack("<H", velocity_raw))  # 5-6: 速度
    feedback_data.extend(struct.pack("<I", position_raw))  # 7-10: 位置
    feedback_data.extend(bytes([0x00, 0x00, 0x00]))  # 11-13: 预留（3字节）

    feedback_crc = crc_ccitt(0x0000, feedback_data)
    complete_feedback = feedback_data + struct.pack("<H", feedback_crc)

    print("  模拟反馈包构造完成:")
    print(f"    CRC值: 0x{feedback_crc:04X}")
    print(f"    完整数据包 (十六进制): {complete_feedback.hex(' ', 1)}")

    parser2 = JointProtocolParser()
    parser2.feed_data(complete_feedback)
    feedback = parser2.try_parse_feedback()

    if feedback:
        print("  反馈解析成功:")
        print(f"    电机ID: {feedback.motor_id}, 状态模式: {feedback.status_mode}")
        print(f"    实际转矩: {feedback.actual_torque_nm:.3f} N.m (误差: {abs(feedback.actual_torque_nm - sim_torque_nm):.6f})")
        print(f"    实际速度: {feedback.actual_velocity_rads:.3f} rad/s (误差: {abs(feedback.actual_velocity_rads - sim_velocity_rads):.6f})")
        print(f"    实际位置: {feedback.actual_position_rad:.3f} rad (误差: {abs(feedback.actual_position_rad - sim_position_rad):.6f})")

        # 注意：由于协议里采用整数定点量化（并且使用 int() 截断），速度/转矩存在 1 LSB 量化误差。
        torque_tol = 1.0 / 256.0 + 1e-9
        vel_tol = (2 * PI) / (256.0 * SCALE_FACTOR) + 1e-9
        pos_tol = (2 * PI) / (32768.0 * SCALE_FACTOR) + 1e-9
        if (
            abs(feedback.actual_torque_nm - sim_torque_nm) <= torque_tol
            and abs(feedback.actual_velocity_rads - sim_velocity_rads) <= vel_tol
            and abs(feedback.actual_position_rad - sim_position_rad) <= pos_tol
        ):
            print("  [OK] 转换精度测试通过（允许 1 LSB 量化误差）!")
        else:
            print("  [WARN] 转换精度测试未通过，请检查转换系数/量化方式")
    else:
        print("  [FAIL] 反馈解析失败")

    # 测试6: 通信管理器统计信息
    print("\n6. 测试通信管理器统计信息...")
    manager = JointCommunicationManager()
    test_cmd = JointCommand(motor_id=0, status_mode=1, work_mode=0)
    manager.send_command(test_cmd)  # 会失败因为没有连接，但会记录统计
    stats = manager.get_stats()
    print(f"  统计信息: {stats.to_dict()}")

    print("\n=== 自测试完成 ===")
    print("提示: 要连接真实硬件测试，请使用 JointCommunicationManager")
    print("      示例: with JointCommunicationManager() as manager:")
    print("                manager.connect('COM3', 115200)")
    print("                manager.send_command(cmd)")

