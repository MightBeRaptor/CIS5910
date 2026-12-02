import socket
import struct
from src.common.exceptions import FramingError

HEADER_FORMAT = "!I"  # 4-byte unsigned integer, network (big-endian) byte order
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAX_FRAME_SIZE = 10 * 1024 * 1024  # 10 MB sanity ceiling to prevent memory exhaustion if header is mutated


def send_frame(sock: socket.socket, payload: bytes) -> int:
    """
    Prepends a 4-byte big-endian length header and sends the complete frame.
    Returns the total number of wire bytes transmitted (header + payload).
    """
    payload_len = len(payload)
    if payload_len > MAX_FRAME_SIZE:
        raise FramingError(f"Payload size ({payload_len} B) exceeds MAX_FRAME_SIZE.")

    header = struct.pack(HEADER_FORMAT, payload_len)
    frame = header + payload
    sock.sendall(frame)
    return len(frame)


def recv_frame(sock: socket.socket) -> bytes:
    """
    Reads the 4-byte length prefix and blocks until the entire frame payload arrives.
    Returns the raw payload bytes (excluding the 4-byte header).
    """
    raw_header = _recv_exact(sock, HEADER_SIZE)
    if not raw_header:
        raise EOFError("Socket closed cleanly by remote peer before frame header.")

    (payload_len,) = struct.unpack(HEADER_FORMAT, raw_header)
    if payload_len > MAX_FRAME_SIZE:
        raise FramingError(
            f"Declared frame length ({payload_len} B) exceeds MAX_FRAME_SIZE ({MAX_FRAME_SIZE} B). "
            "Possible MitM header corruption."
        )

    if payload_len == 0:
        return b""

    return _recv_exact(sock, payload_len)


def _recv_exact(sock: socket.socket, num_bytes: int) -> bytes:
    """Helper that reads exactly `num_bytes` from the socket stream."""
    buffer = bytearray()
    while len(buffer) < num_bytes:
        try:
            chunk = sock.recv(num_bytes - len(buffer))
        except ConnectionResetError as e:
            raise FramingError("Connection reset by peer during frame read.") from e

        if not chunk:
            if len(buffer) == 0:
                return b""
            raise FramingError(
                f"Stream closed prematurely: expected {num_bytes} bytes, got {len(buffer)} bytes."
            )
        buffer.extend(chunk)
    return bytes(buffer)