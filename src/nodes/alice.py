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
    generate_random_bases,
    generate_random_bits,
    select_qber_sample,
)
from src.telemetry import TelemetryRecorder, TrialMetrics


class AliceNode:
    """
    Transmitter (Client) node that initiates the session, negotiates the
    cryptographic algorithm, signs authentication challenges and BB84 sifting
    messages, and collects end-to-end trial telemetry.
    """

    def __init__(
        self,
        target_host: str = "127.0.0.1",
        target_port: int = 9001,
        algorithm: str = "ML-DSA-44",
        raw_bits_len: int = 1024,
        qber_threshold: float = DEFAULT_QBER_THRESHOLD,
        recorder: Optional[TelemetryRecorder] = None,
    ) -> None:
        self.target_host = target_host
        self.target_port = target_port
        self.algorithm = algorithm
        self.raw_bits_len = raw_bits_len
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

    def run_session(
        self, trial_id: int = 1, attack_mode: str = "PASS_THROUGH"
    ) -> TrialMetrics:
        """
        Connects to Bob (or the MitM proxy), runs the full authenticated BB84
        exchange, and returns the populated TrialMetrics for this run.
        """
        self.recorder.start_trial(
            trial_id=trial_id,
            algorithm=self.algorithm,
            attack_mode=attack_mode,
            raw_bits_len=self.raw_bits_len,
        )
        engine = get_engine(self.algorithm)

        try:
            with self.recorder.measure("total_session_ms"):
                # --- Key Generation ---
                with self.recorder.measure("keygen_ms"):
                    alice_pub, alice_priv = engine.generate_keys()
                self.recorder.record_footprint(pubkey_bytes=len(alice_pub))

                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.connect((self.target_host, self.target_port))

                    # --- Phase 1: Classical Channel Authentication Handshake ---
                    with self.recorder.measure("handshake_rtt_ms"):
                        # 1. Send HELLO with Alice's public key
                        hello_msg = WireMessage(
                            msg_type=MessageType.HELLO,
                            sender="ALICE",
                            algo=self.algorithm,
                            payload={"protocol": "BB84_AUTH_V1"},
                            pubkey_hex=alice_pub.hex(),
                        )
                        self._send(sock, hello_msg)

                        # 2. Receive Bob's signed CHALLENGE + public key
                        challenge_msg = self._recv(sock)
                        if challenge_msg.msg_type != MessageType.CHALLENGE:
                            raise ProtocolStateError(
                                f"Expected CHALLENGE, got {challenge_msg.msg_type}"
                            )
                        bob_pubkey = challenge_msg.pubkey_bytes

                        with self.recorder.measure("verify_ms"):
                            challenge_ok = engine.verify(
                                challenge_msg.canonical_bytes(),
                                challenge_msg.signature_bytes,
                                bob_pubkey,
                            )
                        if not challenge_ok:
                            self.recorder.current.auth_passed = False
                            self.recorder.current.session_aborted = True
                            self.recorder.current.abort_reason = "AUTH_FAILURE"
                            raise AuthenticationError(
                                "Alice rejected Bob's CHALLENGE signature."
                            )

                        # 3. Sign Bob's 32-byte nonce and send AUTH_RESPONSE
                        nonce_hex = challenge_msg.payload["nonce_hex"]
                        auth_resp = WireMessage(
                            msg_type=MessageType.AUTH_RESPONSE,
                            sender="ALICE",
                            algo=self.algorithm,
                            payload={"nonce_hex": nonce_hex},
                        )
                        with self.recorder.measure("sign_ms"):
                            resp_sig = engine.sign(
                                auth_resp.canonical_bytes(), alice_priv
                            )
                        auth_resp.signature_hex = resp_sig.hex()
                        self.recorder.record_footprint(signature_bytes=len(resp_sig))
                        self._send(sock, auth_resp)

                        # 4. Receive Bob's AUTH_RESULT
                        auth_result = self._recv(sock)
                        if auth_result.msg_type == MessageType.ERROR or not auth_result.payload.get(
                            "authenticated", False
                        ):
                            self.recorder.current.auth_passed = False
                            self.recorder.current.session_aborted = True
                            self.recorder.current.abort_reason = "AUTH_FAILURE"
                            raise AuthenticationError(
                                "Bob rejected Alice's authentication response."
                            )

                        with self.recorder.measure("verify_ms"):
                            res_sig_ok = engine.verify(
                                auth_result.canonical_bytes(),
                                auth_result.signature_bytes,
                                bob_pubkey,
                            )
                        if not res_sig_ok:
                            self.recorder.current.auth_passed = False
                            self.recorder.current.session_aborted = True
                            self.recorder.current.abort_reason = "AUTH_FAILURE"
                            raise AuthenticationError(
                                "Tampered signature on Bob's AUTH_RESULT."
                            )

                        self.recorder.current.auth_passed = True

                    # --- Phase 2: Authenticated BB84 Sifting & Reconciliation ---
                    with self.recorder.measure("sifting_time_ms"):
                        alice_bits = generate_random_bits(self.raw_bits_len)
                        alice_bases = generate_random_bases(self.raw_bits_len)

                        # 5. Send Quantum states + signed BASIS_ANNOUNCE
                        basis_msg = WireMessage(
                            msg_type=MessageType.BASIS_ANNOUNCE,
                            sender="ALICE",
                            algo=self.algorithm,
                            payload={
                                "quantum_bits": alice_bits,
                                "alice_bases": alice_bases,
                            },
                        )
                        with self.recorder.measure("sign_ms"):
                            b_sig = engine.sign(basis_msg.canonical_bytes(), alice_priv)
                        basis_msg.signature_hex = b_sig.hex()
                        self._send(sock, basis_msg)

                        # 6. Receive Bob's signed matching basis indices
                        bob_basis_reply = self._recv(sock)
                        if bob_basis_reply.msg_type == MessageType.ERROR:
                            self.recorder.current.session_aborted = True
                            self.recorder.current.abort_reason = "AUTH_FAILURE"
                            raise AuthenticationError(
                                f"Bob aborted during basis announce: {bob_basis_reply.payload}"
                            )

                        with self.recorder.measure("verify_ms"):
                            reply_ok = engine.verify(
                                bob_basis_reply.canonical_bytes(),
                                bob_basis_reply.signature_bytes,
                                bob_pubkey,
                            )
                        if not reply_ok:
                            self.recorder.current.session_aborted = True
                            self.recorder.current.abort_reason = "AUTH_FAILURE"
                            raise AuthenticationError(
                                "Tampered signature on Bob's matching basis indices."
                            )

                        matching_indices = bob_basis_reply.payload["matching_indices"]
                        alice_sifted = extract_sifted_bits(alice_bits, matching_indices)

                        # 7. Select 20% check bits and send signed SAMPLE_REVEAL
                        _, sample_map = select_qber_sample(
                            alice_sifted, sample_fraction=0.20
                        )
                        # JSON keys must be strings
                        str_sample_map = {str(k): v for k, v in sample_map.items()}
                        sample_msg = WireMessage(
                            msg_type=MessageType.SAMPLE_REVEAL,
                            sender="ALICE",
                            algo=self.algorithm,
                            payload={"sample_map": str_sample_map},
                        )
                        with self.recorder.measure("sign_ms"):
                            s_sig = engine.sign(
                                sample_msg.canonical_bytes(), alice_priv
                            )
                        sample_msg.signature_hex = s_sig.hex()
                        self._send(sock, sample_msg)

                        # 8. Receive Bob's signed SESSION_COMPLETE
                        complete_msg = self._recv(sock)
                        if complete_msg.msg_type == MessageType.ERROR:
                            self.recorder.current.session_aborted = True
                            self.recorder.current.abort_reason = "AUTH_FAILURE"
                            raise AuthenticationError(
                                f"Bob aborted during sample reveal: {complete_msg.payload}"
                            )

                        with self.recorder.measure("verify_ms"):
                            comp_ok = engine.verify(
                                complete_msg.canonical_bytes(),
                                complete_msg.signature_bytes,
                                bob_pubkey,
                            )
                        if not comp_ok:
                            self.recorder.current.session_aborted = True
                            self.recorder.current.abort_reason = "AUTH_FAILURE"
                            raise AuthenticationError(
                                "Tampered signature on Bob's SESSION_COMPLETE message."
                            )

                        status = complete_msg.payload.get("status")
                        reported_qber = float(complete_msg.payload.get("qber", 0.0))
                        self.recorder.current.qber = reported_qber

                        if status == "ABORTED_QBER":
                            self.recorder.current.session_aborted = True
                            self.recorder.current.abort_reason = "QBER_EXCEEDED"
                            raise QBERThresholdError(
                                qber=reported_qber, threshold=self.qber_threshold
                            )

                        # Distill Alice's matching final secret key
                        _, final_bits, derived_key = compute_qber_and_distill(
                            local_sifted_bits=alice_sifted,
                            peer_sample_bits=sample_map,
                            qber_threshold=self.qber_threshold,
                            raise_on_threshold=False,
                        )
                        self.derived_key = derived_key
                        self.recorder.current.sifted_key_len = len(final_bits)

        finally:
            self.recorder.end_trial()

        return self.recorder.current