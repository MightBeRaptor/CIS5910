from abc import ABC, abstractmethod
from typing import Tuple


class AuthEngine(ABC):
    """
    Abstract Strategy interface for classical and post-quantum digital
    signature schemes used to authenticate the BB84 classical channel.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Canonical identifier for the algorithm (e.g., 'ML-DSA-44')."""
        pass

    @abstractmethod
    def generate_keys(self) -> Tuple[bytes, bytes]:
        """
        Generates a fresh asymmetric keypair.
        Returns:
            Tuple[bytes, bytes]: (public_key_bytes, private_key_bytes)
        """
        pass

    @abstractmethod
    def sign(self, message: bytes, private_key: bytes) -> bytes:
        """
        Computes a detached digital signature over `message`.
        Returns:
            bytes: Raw signature bytes.
        """
        pass

    @abstractmethod
    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        """
        Verifies a detached signature against `message` and `public_key`.
        Must return False (and never raise an unhandled exception) if the
        signature or message has been tampered with.
        """
        pass