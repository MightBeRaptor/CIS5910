import socket
from src.common import MessageType, WireMessage, recv_frame, send_frame


def test_wire_message_framing_roundtrip():
    # Create a connected local socket pair
    sock_a, sock_b = socket.socketpair()
    try:
        original = WireMessage(
            msg_type=MessageType.BASIS_ANNOUNCE,
            sender="ALICE",
            algo="ML-DSA-65",
            payload={"bases": [0, 1, 1, 0, 1], "session_id": "test-001"},
            pubkey_hex=b"fake_public_key_bytes".hex(),
            signature_hex=(b"fake_lattice_signature_bytes" * 120).hex(),  # ~6.7KB hex string
        )

        wire_bytes = original.to_wire_bytes()
        bytes_sent = send_frame(sock_a, wire_bytes)

        received_raw = recv_frame(sock_b)
        reconstructed = WireMessage.from_wire_bytes(received_raw)

        assert bytes_sent == len(wire_bytes) + 4
        assert reconstructed.msg_type == MessageType.BASIS_ANNOUNCE
        assert reconstructed.algo == "ML-DSA-65"
        assert reconstructed.payload["bases"] == [0, 1, 1, 0, 1]
        assert reconstructed.canonical_bytes() == original.canonical_bytes()
        assert reconstructed.signature_hex == original.signature_hex
    finally:
        sock_a.close()
        sock_b.close()