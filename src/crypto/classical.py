from typing import Tuple
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_der_private_key,
    load_der_public_key,
)
from src.crypto.base import AuthEngine


class RSA2048Engine(AuthEngine):
    """RSA-2048 signature engine using PSS padding and SHA-256."""

    @property
    def name(self) -> str:
        return "RSA-2048"

    def generate_keys(self) -> Tuple[bytes, bytes]:
        priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_bytes = priv_key.public_key().public_bytes(
            encoding=Encoding.DER,
            format=PublicFormat.SubjectPublicKeyInfo,
        )
        priv_bytes = priv_key.private_bytes(
            encoding=Encoding.DER,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=NoEncryption(),
        )
        return pub_bytes, priv_bytes

    def sign(self, message: bytes, private_key: bytes) -> bytes:
        loaded_key = load_der_private_key(private_key, password=None)
        if not isinstance(loaded_key, rsa.RSAPrivateKey):
            raise TypeError("Expected an RSA private key.")
        return loaded_key.sign(
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        try:
            loaded_pub = load_der_public_key(public_key)
            if not isinstance(loaded_pub, rsa.RSAPublicKey):
                return False
            loaded_pub.verify(
                signature,
                message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False


class ECDSAP256Engine(AuthEngine):
    """ECDSA P-256 (secp256r1) signature engine with SHA-256."""

    @property
    def name(self) -> str:
        return "ECDSA-P256"

    def generate_keys(self) -> Tuple[bytes, bytes]:
        priv_key = ec.generate_private_key(ec.SECP256R1())
        pub_bytes = priv_key.public_key().public_bytes(
            encoding=Encoding.DER,
            format=PublicFormat.SubjectPublicKeyInfo,
        )
        priv_bytes = priv_key.private_bytes(
            encoding=Encoding.DER,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=NoEncryption(),
        )
        return pub_bytes, priv_bytes

    def sign(self, message: bytes, private_key: bytes) -> bytes:
        loaded_key = load_der_private_key(private_key, password=None)
        if not isinstance(loaded_key, ec.EllipticCurvePrivateKey):
            raise TypeError("Expected an ECDSA private key.")
        return loaded_key.sign(message, ec.ECDSA(hashes.SHA256()))

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        try:
            loaded_pub = load_der_public_key(public_key)
            if not isinstance(loaded_pub, ec.EllipticCurvePublicKey):
                return False
            loaded_pub.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False