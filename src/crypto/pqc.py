from typing import Tuple
import oqs
from src.crypto.base import AuthEngine


class _LibOQSSignatureEngine(AuthEngine):
    """Base wrapper around liboqs.Signature with NIST -> legacy name fallback."""

    def __init__(self, canonical_name: str, primary_mech: str, fallback_mech: str) -> None:
        self._name = canonical_name
        enabled = oqs.get_enabled_sig_mechanisms()
        if primary_mech in enabled:
            self.mechanism = primary_mech
        elif fallback_mech in enabled:
            self.mechanism = fallback_mech
        else:
            raise RuntimeError(
                f"Neither '{primary_mech}' nor fallback '{fallback_mech}' is enabled "
                f"in the linked liboqs build."
            )

    @property
    def name(self) -> str:
        return self._name

    def generate_keys(self) -> Tuple[bytes, bytes]:
        with oqs.Signature(self.mechanism) as signer:
            pub_key: bytes = signer.generate_keypair()
            priv_key: bytes = signer.export_secret_key()
            return pub_key, priv_key

    def sign(self, message: bytes, private_key: bytes) -> bytes:
        with oqs.Signature(self.mechanism, secret_key=private_key) as signer:
            signature: bytes = signer.sign(message)
            return signature

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        if not signature or not public_key:
            return False
        try:
            with oqs.Signature(self.mechanism) as verifier:
                return bool(verifier.verify(message, signature, public_key))
        except Exception:
            # Any length mismatch or C-level verification failure returns False
            return False


class MLDSA44Engine(_LibOQSSignatureEngine):
    """NIST FIPS 204 ML-DSA-44 (Security Level 2; Dilithium2 fallback)."""

    def __init__(self) -> None:
        super().__init__(
            canonical_name="ML-DSA-44",
            primary_mech="ML-DSA-44",
            fallback_mech="Dilithium2",
        )


class MLDSA65Engine(_LibOQSSignatureEngine):
    """NIST FIPS 204 ML-DSA-65 (Security Level 3; Dilithium3 fallback)."""

    def __init__(self) -> None:
        super().__init__(
            canonical_name="ML-DSA-65",
            primary_mech="ML-DSA-65",
            fallback_mech="Dilithium3",
        )