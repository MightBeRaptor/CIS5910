import secrets
import socket
from typing import Optional
from src.common import (
    AuthenticationError,
    MessageType,
    ProtocolStateError,
    QBERThresholdError,
    WireMessage,
    recv_frame,
    send_frame,
)
from src.crypto import get_engine
from src.qkd import (
    DEFAULT_QBER_THRESHOLD,
    compute_qber_and_distill,
    extract_sifted_bits,
    find_matching_basis_indices,
    generate_random_bases,
    simulate_quantum_transmission,
)
from src.telemetry import TelemetryRecorder


class BobNode:
    """
    Receiver (Server) node that listens for Alice, issues a 32-byte non-replay
    challenge, verifies digital signatures on all classical sifting frames,
    and checks the BB84 QBER threshold.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 9001,
        channel_noise: float = 0.0,
        eve_intercept_ratio: float = 0.0,
        qber_threshold: float = DEFAULT_QBER_THRESHOLD,
        recorder: Optional[TelemetryRecorder] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.channel_noise = channel_noise
        self.eve_intercept_ratio = eve_intercept_ratio
        self.qber_threshold = qber_threshold
        self.recorder = recorder or TelemetryRecorder()
        self.derived_key: bytes = b""

    def _send(self, sock: socket.socket, msg: WireMessage) -> None:
        wire_bytes = msg.to_wire_bytes()
        sent = send_frame(sock, wire_bytes)
        self.recorder.add_wire_bytes(sent)

    def _recv(self, sock: socket.socket) -> WireMessage:
        raw = recv_frame(sock)
        self.recorder.add_wire_bytes(len(raw) + 4)
        return WireMessage.from_wire_bytes(raw)

    def handle_single_session(self, conn: socket.socket) -> None:
        """Executes one complete authenticated QKD session with an incoming client."""
        # --- Step 1: Receive HELLO from Alice ---
        hello_msg = self._recv(conn)
        if hello_msg.msg_type != MessageType.HELLO:
            raise ProtocolStateError(f"Expected HELLO, got {hello_msg.msg_type}")

        algo_name = hello_msg.algo
        alice_pubkey = hello_msg.pubkey_bytes
        engine = get_engine(algo_name)

        with self.recorder.measure("keygen_ms"):
            bob_pub, bob_priv = engine.generate_keys()
        self.recorder.record_footprint(pubkey_bytes=len(bob_pub))

        # --- Step 2: Send 32-byte non-replay CHALLENGE to Alice ---
        nonce = secrets.token_bytes(32)
        challenge_msg = WireMessage(
            msg_type=MessageType.CHALLENGE,
            sender="BOB",
            algo=algo_name,
            payload={"nonce_hex": nonce.hex()},
            pubkey_hex=bob_pub.hex(),
        )
        with self.recorder.measure("sign_ms"):
            sig = engine.sign(challenge_msg.canonical_bytes(), bob_priv)
        challenge_msg.signature_hex = sig.hex()
        self.recorder.record_footprint(signature_bytes=len(sig))
        self._send(conn, challenge_msg)

        # --- Step 3: Receive & Verify AUTH_RESPONSE from Alice ---
        auth_resp = self._recv(conn)
        if auth_resp.msg_type != MessageType.AUTH_RESPONSE:
            raise ProtocolStateError(f"Expected AUTH_RESPONSE, got {auth_resp.msg_type}")

        with self.recorder.measure("verify_ms"):
            sig_valid = engine.verify(
                auth_resp.canonical_bytes(), auth_resp.signature_bytes, alice_pubkey
            )
        returned_nonce_hex = auth_resp.payload.get("nonce_hex", "")

        if not sig_valid or returned_nonce_hex != nonce.hex():
            abort_msg = WireMessage(
                msg_type=MessageType.AUTH_RESULT,
                sender="BOB",
                algo=algo_name,
                payload={"authenticated": False, "reason": "AUTH_FAILURE"},
            )
            self._send(conn, abort_msg)
            self.recorder.current.auth_passed = False
            self.recorder.current.session_aborted = True
            self.recorder.current.abort_reason = "AUTH_FAILURE"
            raise AuthenticationError("Bob rejected Alice's challenge response signature.")

        # --- Step 4: Confirm AUTH_RESULT ---
        self.recorder.current.auth_passed = True
        auth_ok_msg = WireMessage(
            msg_type=MessageType.AUTH_RESULT,
            sender="BOB",
            algo=algo_name,
            payload={"authenticated": True, "reason": "NONE"},
        )
        with self.recorder.measure("sign_ms"):
            auth_ok_sig = engine.sign(auth_ok_msg.canonical_bytes(), bob_priv)
        auth_ok_msg.signature_hex = auth_ok_sig.hex()
        self._send(conn, auth_ok_msg)

        # --- Step 5: Receive Quantum States & Signed BASIS_ANNOUNCE from Alice ---
        q_msg = self._recv(conn)
        if q_msg.msg_type != MessageType.BASIS_ANNOUNCE:
            raise ProtocolStateError(f"Expected BASIS_ANNOUNCE, got {q_msg.msg_type}")

        with self.recorder.measure("verify_ms"):
            basis_sig_ok = engine.verify(
                q_msg.canonical_bytes(), q_msg.signature_bytes, alice_pubkey
            )
        if not basis_sig_ok:
            self._send_error(conn, algo_name, "AUTH_FAILURE_BASIS_ANNOUNCE")
            self.recorder.current.session_aborted = True
            self.recorder.current.abort_reason = "AUTH_FAILURE"
            raise AuthenticationError("Tampered signature on Alice's BASIS_ANNOUNCE.")

        alice_bits = q_msg.payload["quantum_bits"]
        alice_bases = q_msg.payload["alice_bases"]
        raw_len = len(alice_bases)
        self.recorder.current.raw_bits_len = raw_len

        # Simulate Bob's quantum detector measurement and basis matching
        bob_bases = generate_random_bases(raw_len)
        bob_measured = simulate_quantum_transmission(
            alice_bits=alice_bits,
            alice_bases=alice_bases,
            bob_bases=bob_bases,
            channel_noise=self.channel_noise,
            eve_intercept_ratio=self.eve_intercept_ratio,
        )
        matching_indices = find_matching_basis_indices(alice_bases, bob_bases)
        bob_sifted = extract_sifted_bits(bob_measured, matching_indices)

        # --- Step 6: Send Signed Matching Basis Indices to Alice ---
        basis_reply = WireMessage(
            msg_type=MessageType.BASIS_ANNOUNCE,
            sender="BOB",
            algo=algo_name,
            payload={"matching_indices": matching_indices},
        )
        with self.recorder.measure("sign_ms"):
            reply_sig = engine.sign(basis_reply.canonical_bytes(), bob_priv)
        basis_reply.signature_hex = reply_sig.hex()
        self._send(conn, basis_reply)

        # --- Step 7: Receive Signed SAMPLE_REVEAL from Alice & Check QBER ---
        sample_msg = self._recv(conn)
        if sample_msg.msg_type != MessageType.SAMPLE_REVEAL:
            raise ProtocolStateError(f"Expected SAMPLE_REVEAL, got {sample_msg.msg_type}")

        with self.recorder.measure("verify_ms"):
            sample_sig_ok = engine.verify(
                sample_msg.canonical_bytes(), sample_msg.signature_bytes, alice_pubkey
            )
        if not sample_sig_ok:
            self._send_error(conn, algo_name, "AUTH_FAILURE_SAMPLE_REVEAL")
            self.recorder.current.session_aborted = True
            self.recorder.current.abort_reason = "AUTH_FAILURE"
            raise AuthenticationError("Tampered signature on Alice's SAMPLE_REVEAL.")

        raw_sample_map = sample_msg.payload["sample_map"]
        peer_sample = {int(k): int(v) for k, v in raw_sample_map.items()}

        try:
            qber, final_bits, derived_key = compute_qber_and_distill(
                local_sifted_bits=bob_sifted,
                peer_sample_bits=peer_sample,
                qber_threshold=self.qber_threshold,
                raise_on_threshold=True,
            )
        except QBERThresholdError as exc:
            self.recorder.current.qber = exc.qber
            self.recorder.current.session_aborted = True
            self.recorder.current.abort_reason = "QBER_EXCEEDED"
            abort_complete = WireMessage(
                msg_type=MessageType.SESSION_COMPLETE,
                sender="BOB",
                algo=algo_name,
                payload={
                    "status": "ABORTED_QBER",
                    "qber": exc.qber,
                    "sifted_key_len": 0,
                },
            )
            with self.recorder.measure("sign_ms"):
                ab_sig = engine.sign(abort_complete.canonical_bytes(), bob_priv)
            abort_complete.signature_hex = ab_sig.hex()
            self._send(conn, abort_complete)
            raise

        # --- Step 8: Send Signed SESSION_COMPLETE Confirmation ---
        self.derived_key = derived_key
        self.recorder.current.qber = qber
        self.recorder.current.sifted_key_len = len(final_bits)

        complete_msg = WireMessage(
            msg_type=MessageType.SESSION_COMPLETE,
            sender="BOB",
            algo=algo_name,
            payload={
                "status": "SUCCESS",
                "qber": qber,
                "sifted_key_len": len(final_bits),
            },
        )
        with self.recorder.measure("sign_ms"):
            comp_sig = engine.sign(complete_msg.canonical_bytes(), bob_priv)
        complete_msg.signature_hex = comp_sig.hex()
        self._send(conn, complete_msg)

    def _send_error(self, sock: socket.socket, algo: str, reason: str) -> None:
        err_msg = WireMessage(
            msg_type=MessageType.ERROR,
            sender="BOB",
            algo=algo,
            payload={"reason": reason},
        )
        self._send(sock, err_msg)

    def serve_once(self, ready_event=None) -> None:
        """Binds to port, accepts exactly one session, and closes cleanly."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((self.host, self.port))
            server.listen(1)
            if ready_event is not None:
                ready_event.set()
            conn, _ = server.accept()
            with conn:
                try:
                    self.handle_single_session(conn)
                except (AuthenticationError, QBERThresholdError, ProtocolStateError) as e:
                    # Expected security enforcement aborts; recorded in telemetry
                    pass
                except (EOFError, ConnectionResetError, BrokenPipeError):
                    # Peer dropped after abort frame
                    pass