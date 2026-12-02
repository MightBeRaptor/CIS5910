import pytest
from src.crypto import list_supported_algorithms, get_engine
from src.telemetry import TelemetryRecorder, metrics_to_dataframe


@pytest.mark.parametrize("algo_name", list_supported_algorithms())
def test_crypto_engine_sign_verify_and_tamper(algo_name: str) -> None:
    engine = get_engine(algo_name)
    pub, priv = engine.generate_keys()

    message = b"BB84_BASIS_RECONCILIATION_PAYLOAD_NONCE_987654321"
    signature = engine.sign(message, priv)

    # 1. Legitimate signature must verify
    assert engine.verify(message, signature, pub) is True

    # 2. Mutated payload (MitM payload tamper) must fail verification
    tampered_msg = b"BB84_BASIS_RECONCILIATION_PAYLOAD_NONCE_000000000"
    assert engine.verify(tampered_msg, signature, pub) is False

    # 3. Mutated signature (MitM signature bit-flip) must fail verification
    tampered_sig = bytearray(signature)
    tampered_sig[len(tampered_sig) // 2] ^= 0xFF
    assert engine.verify(message, bytes(tampered_sig), pub) is False


if __name__ == "__main__":
    recorder = TelemetryRecorder()
    sample_msg = b"CIS5910_BENCHMARK_CHALLENGE_PAYLOAD" * 8

    for idx, algo in enumerate(list_supported_algorithms(), start=1):
        eng = get_engine(algo)
        recorder.start_trial(trial_id=idx, algorithm=algo)

        with recorder.measure("keygen_ms"):
            pub_k, priv_k = eng.generate_keys()

        with recorder.measure("sign_ms"):
            sig = eng.sign(sample_msg, priv_k)

        with recorder.measure("verify_ms"):
            ok = eng.verify(sample_msg, sig, pub_k)

        assert ok is True
        recorder.record_footprint(pubkey_bytes=len(pub_k), signature_bytes=len(sig))
        recorder.current.auth_passed = ok
        recorder.end_trial()

    df = metrics_to_dataframe(recorder.records)
    cols = ["algorithm", "keygen_ms", "sign_ms", "verify_ms", "pubkey_bytes", "signature_bytes"]
    print("\nAll 4 Crypto Engines Verified! Baseline Telemetry Snapshot:")
    print(df[cols].to_string(index=False))