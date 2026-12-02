from typing import Dict, List, Type
from src.crypto.base import AuthEngine
from src.crypto.classical import ECDSAP256Engine, RSA2048Engine
from src.crypto.pqc import MLDSA44Engine, MLDSA65Engine

ENGINES: Dict[str, Type[AuthEngine]] = {
    "RSA-2048": RSA2048Engine,
    "ECDSA-P256": ECDSAP256Engine,
    "ML-DSA-44": MLDSA44Engine,
    "ML-DSA-65": MLDSA65Engine,
}


def get_engine(algorithm_name: str) -> AuthEngine:
    """Instantiates and returns the requested AuthEngine strategy."""
    if algorithm_name not in ENGINES:
        supported = ", ".join(ENGINES.keys())
        raise ValueError(
            f"Unsupported algorithm '{algorithm_name}'. Supported: [{supported}]"
        )
    return ENGINES[algorithm_name]()


def list_supported_algorithms() -> List[str]:
    """Returns the ordered list of all registered algorithm identifiers."""
    return list(ENGINES.keys())