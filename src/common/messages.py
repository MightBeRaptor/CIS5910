import json
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Dict, Optional


class MessageType(StrEnum):
    # --- Phase 1: Classical Channel Authentication Handshake ---
    HELLO = "HELLO"  # Alice -> Bob: proposes algorithm & sends public key
    CHALLENGE = "CHALLENGE"  # Bob -> Alice: 32-byte random nonce + Bob's public key
    AUTH_RESPONSE = "AUTH_RESPONSE"  # Alice -> Bob: signs (nonce + handshake transcript)
    AUTH_RESULT = "AUTH_RESULT"  # Bob -> Alice: confirms authentication status

    # --- Phase 2: Simulated Quantum Transmission & Authenticated Sifting ---
    QUANTUM_SEND = "QUANTUM_SEND"  # Simulates quantum photon states sent to Bob
    BASIS_ANNOUNCE = "BASIS_ANNOUNCE"  # Alice <-> Bob: authenticated basis reconciliation
    SAMPLE_REVEAL = "SAMPLE_REVEAL"  # Alice <-> Bob: authenticated check-bits for QBER
    SESSION_COMPLETE = "SESSION_COMPLETE"  # Final sifted key confirmation or QBER abort
    ERROR = "ERROR"


@dataclass
class WireMessage:
    msg_type: MessageType
    sender: str
    algo: str
    payload: Dict[str, Any] = field(default_factory=dict)
    signature_hex: Optional[str] = None
    pubkey_hex: Optional[str] = None

    def canonical_bytes(self) -> bytes:
        """
        Produces the deterministic byte representation of the message content
        (excluding `signature_hex`) to be signed by `AuthEngine.sign()` and
        verified by `AuthEngine.verify()`.
        """
        signing_envelope = {
            "msg_type": str(self.msg_type),
            "sender": self.sender,
            "algo": self.algo,
            "pubkey_hex": self.pubkey_hex,
            "payload": self.payload,
        }
        return json.dumps(
            signing_envelope, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")

    @property
    def signature_bytes(self) -> bytes:
        """Helper to decode the attached hex signature back to raw bytes."""
        return bytes.fromhex(self.signature_hex) if self.signature_hex else b""

    @property
    def pubkey_bytes(self) -> bytes:
        """Helper to decode the attached hex public key back to raw bytes."""
        return bytes.fromhex(self.pubkey_hex) if self.pubkey_hex else b""

    def to_wire_bytes(self) -> bytes:
        """Serializes the complete WireMessage (including signature) to UTF-8 JSON bytes."""
        wire_dict = {
            "msg_type": str(self.msg_type),
            "sender": self.sender,
            "algo": self.algo,
            "payload": self.payload,
            "signature_hex": self.signature_hex,
            "pubkey_hex": self.pubkey_hex,
        }
        return json.dumps(wire_dict, separators=(",", ":")).encode("utf-8")

    @classmethod
    def from_wire_bytes(cls, data: bytes) -> "WireMessage":
        """Deserializes raw UTF-8 JSON frame bytes back into a WireMessage instance."""
        decoded = json.loads(data.decode("utf-8"))
        return cls(
            msg_type=MessageType(decoded["msg_type"]),
            sender=decoded["sender"],
            algo=decoded["algo"],
            payload=decoded.get("payload", {}),
            signature_hex=decoded.get("signature_hex"),
            pubkey_hex=decoded.get("pubkey_hex"),
        )