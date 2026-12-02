import select
import socket
import threading
from enum import StrEnum
from typing import Optional
from src.common import (
    FramingError,
    MessageType,
    WireMessage,
    recv_frame,
    send_frame,
)


class AttackMode(StrEnum):
    PASS_THROUGH = "PASS_THROUGH"          # Clean relay (baseline telemetry)
    MUTATE_PAYLOAD = "MUTATE_PAYLOAD"      # Alters signed payload content in flight
    MUTATE_SIGNATURE = "MUTATE_SIGNATURE"  # Flips a byte inside the detached signature
    TAMPER_NONCE = "TAMPER_NONCE"          # Mutates the challenge nonce in AUTH_RESPONSE


class AdversaryProxy:
    """
    Standalone TCP Man-in-the-Middle (MitM) interceptor sitting between Alice
    and Bob. Relays 4-byte framed WireMessages and applies surgical mutations
    based on the configured AttackMode.
    """

    def __init__(
        self,
        listen_host: str = "127.0.0.1",
        listen_port: int = 9000,
        target_host: str = "127.0.0.1",
        target_port: int = 9001,
        attack_mode: AttackMode | str = AttackMode.PASS_THROUGH,
        target_msg_type: MessageType = MessageType.BASIS_ANNOUNCE,
        socket_timeout: float = 5.0,
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.target_host = target_host
        self.target_port = target_port
        self.attack_mode = AttackMode(attack_mode)
        self.target_msg_type = (
            MessageType.AUTH_RESPONSE
            if self.attack_mode == AttackMode.TAMPER_NONCE
            else target_msg_type
        )
        self.socket_timeout = socket_timeout
        self.frames_intercepted: int = 0
        self.frames_mutated: int = 0

    def _mutate_frame(self, raw_frame: bytes) -> bytes:
        """
        Deserializes a WireMessage, applies the active attack strategy if it
        matches `target_msg_type`, and re-serializes it cleanly.
        """
        if self.attack_mode == AttackMode.PASS_THROUGH:
            return raw_frame

        msg = WireMessage.from_wire_bytes(raw_frame)
        if msg.msg_type != self.target_msg_type:
            return raw_frame

        if self.attack_mode == AttackMode.MUTATE_PAYLOAD:
            # Flip a basis bit if targeting BASIS_ANNOUNCE, else inject a payload mutation
            if "alice_bases" in msg.payload and msg.payload["alice_bases"]:
                msg.payload["alice_bases"][0] ^= 1
            else:
                msg.payload["mitm_injected"] = True
            self.frames_mutated += 1

        elif self.attack_mode == AttackMode.MUTATE_SIGNATURE:
            if msg.signature_hex:
                sig_bytes = bytearray(bytes.fromhex(msg.signature_hex))
                sig_bytes[len(sig_bytes) // 2] ^= 0xFF
                msg.signature_hex = bytes(sig_bytes).hex()
                self.frames_mutated += 1

        elif self.attack_mode == AttackMode.TAMPER_NONCE:
            nonce_hex = msg.payload.get("nonce_hex", "")
            if nonce_hex:
                nonce_bytes = bytearray(bytes.fromhex(nonce_hex))
                nonce_bytes[0] ^= 0xFF
                msg.payload["nonce_hex"] = bytes(nonce_bytes).hex()
                self.frames_mutated += 1

        return msg.to_wire_bytes()

    def serve_once(self, ready_event: Optional[threading.Event] = None) -> None:
        """
        Accepts one connection from Alice, opens a relay connection to Bob,
        and forwards framed messages bidirectionally until either peer closes.
        """
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((self.listen_host, self.listen_port))
            server.listen(1)
            server.settimeout(self.socket_timeout)

            if ready_event is not None:
                ready_event.set()

            try:
                alice_sock, _ = server.accept()
            except socket.timeout:
                return

            bob_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                bob_sock.connect((self.target_host, self.target_port))
                self._relay_loop(alice_sock, bob_sock)
            finally:
                alice_sock.close()
                bob_sock.close()

    def _relay_loop(
        self, alice_sock: socket.socket, bob_sock: socket.socket
    ) -> None:
        """Bidirectionally forwards 4-byte framed messages until EOF or abort."""
        sockets = [alice_sock, bob_sock]
        while True:
            readable, _, _ = select.select(sockets, [], [], self.socket_timeout)
            if not readable:
                break

            for src_sock in readable:
                dst_sock = bob_sock if src_sock is alice_sock else alice_sock
                try:
                    raw_frame = recv_frame(src_sock)
                except (EOFError, FramingError, OSError):
                    return

                self.frames_intercepted += 1

                # Only apply MitM mutations to Alice -> Bob frames
                if src_sock is alice_sock:
                    raw_frame = self._mutate_frame(raw_frame)

                try:
                    send_frame(dst_sock, raw_frame)
                except (FramingError, OSError):
                    return