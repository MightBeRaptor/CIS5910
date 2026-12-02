import hashlib
import secrets
from dataclasses import dataclass
from typing import Dict, List, Tuple
from src.common.exceptions import QBERThresholdError

# Basis constants: 0 = Rectilinear (+), 1 = Diagonal (x)
RECTILINEAR = 0
DIAGONAL = 1
BASIS_SYMBOLS = {RECTILINEAR: "+", DIAGONAL: "x"}

DEFAULT_QBER_THRESHOLD = 0.11  # ~11% theoretical security bound for BB84


@dataclass
class BB84SiftingResult:
    """Holds the reconciled indices, check-bit QBER, and final distilled key."""
    raw_length: int
    matching_indices: List[int]
    sifted_length: int
    sample_size: int
    qber: float
    final_key_bits: List[int]
    final_key_bytes: bytes


def generate_random_bits(n: int) -> List[int]:
    """Generates `n` cryptographically secure random bits (0 or 1)."""
    if n <= 0:
        raise ValueError("Bit length `n` must be positive.")
    return [secrets.randbelow(2) for _ in range(n)]


def generate_random_bases(n: int) -> List[int]:
    """Generates `n` random basis choices: 0 (+) or 1 (x)."""
    if n <= 0:
        raise ValueError("Basis length `n` must be positive.")
    return [secrets.randbelow(2) for _ in range(n)]


def simulate_quantum_transmission(
    alice_bits: List[int],
    alice_bases: List[int],
    bob_bases: List[int],
    channel_noise: float = 0.0,
    eve_intercept_ratio: float = 0.0,
) -> List[int]:
    """
    Simulates photon transmission over the quantum channel and Bob's measurement.

    Args:
        alice_bits: Raw bits prepared by Alice.
        alice_bases: Preparation bases chosen by Alice (0 or 1).
        bob_bases: Measurement bases independently chosen by Bob (0 or 1).
        channel_noise: Natural optical fiber depolarization probability [0.0, 1.0].
        eve_intercept_ratio: Fraction of photons intercepted & resent by Eve [0.0, 1.0].
                             Full intercept-resend (1.0) induces ~25% QBER on sifted bits.

    Returns:
        List[int]: Classical bit outcomes measured by Bob's detectors.
    """
    if not (len(alice_bits) == len(alice_bases) == len(bob_bases)):
        raise ValueError("alice_bits, alice_bases, and bob_bases must have equal length.")

    rng = secrets.SystemRandom()
    bob_measured_bits: List[int] = []

    for a_bit, a_basis, b_basis in zip(alice_bits, alice_bases, bob_bases):
        current_bit = a_bit
        current_basis = a_basis

        # 1. Optional Eavesdropper (Eve) Intercept-Resend Attack on Quantum Channel
        if eve_intercept_ratio > 0.0 and rng.random() < eve_intercept_ratio:
            eve_basis = secrets.randbelow(2)
            # If Eve guesses the wrong basis, her measurement randomizes the state
            eve_measured_bit = current_bit if (eve_basis == current_basis) else secrets.randbelow(2)
            # Eve resends a new photon prepared in her chosen basis
            current_bit = eve_measured_bit
            current_basis = eve_basis

        # 2. Bob's Quantum Measurement
        if b_basis == current_basis:
            # Matching basis: deterministic measurement outcome
            measured = current_bit
        else:
            # Incompatible basis (+ vs x): quantum superposition collapses with 50/50 probability
            measured = secrets.randbelow(2)

        # 3. Natural Optical Channel Noise (bit-flip probability)
        if channel_noise > 0.0 and rng.random() < channel_noise:
            measured ^= 1

        bob_measured_bits.append(measured)

    return bob_measured_bits


def find_matching_basis_indices(alice_bases: List[int], bob_bases: List[int]) -> List[int]:
    """Returns the indices where Alice and Bob chose the exact same basis."""
    if len(alice_bases) != len(bob_bases):
        raise ValueError("Basis lists must be of equal length.")
    return [i for i, (a_b, b_b) in enumerate(zip(alice_bases, bob_bases)) if a_b == b_b]


def extract_sifted_bits(raw_bits: List[int], matching_indices: List[int]) -> List[int]:
    """Filters `raw_bits` down to only the indices where bases matched."""
    return [raw_bits[i] for i in matching_indices]


def select_qber_sample(
    sifted_bits: List[int],
    sample_fraction: float = 0.20,
) -> Tuple[List[int], Dict[int, int]]:
    """
    Selects a random subset of indices from the sifted key to reveal over the
    authenticated classical channel for QBER estimation.

    Returns:
        Tuple[List[int], Dict[int, int]]:
            - sample_indices: Sorted list of chosen positions within `sifted_bits`
            - sample_map: Dict mapping {sifted_index: bit_value}
    """
    n_sifted = len(sifted_bits)
    if n_sifted == 0:
        return [], {}

    sample_count = max(1, int(round(n_sifted * sample_fraction)))
    rng = secrets.SystemRandom()
    chosen_indices = sorted(rng.sample(range(n_sifted), k=min(sample_count, n_sifted)))
    sample_map = {idx: sifted_bits[idx] for idx in chosen_indices}
    return chosen_indices, sample_map


def compute_qber_and_distill(
    local_sifted_bits: List[int],
    peer_sample_bits: Dict[int, int],
    qber_threshold: float = DEFAULT_QBER_THRESHOLD,
    raise_on_threshold: bool = True,
) -> Tuple[float, List[int], bytes]:
    """
    Compares revealed check bits against local sifted bits to compute the QBER,
    discards the revealed check bits, and hashes/packs the remaining secret bits.

    Args:
        local_sifted_bits: Local node's sifted bit array.
        peer_sample_bits: Dict of {sifted_index: bit_value} revealed by the peer.
        qber_threshold: Maximum tolerated error rate (default 0.11 / 11%).
        raise_on_threshold: If True, raises QBERThresholdError when QBER > threshold.

    Returns:
        Tuple[float, List[int], bytes]: (qber, final_unrevealed_bits, sha256_derived_key)
    """
    if not peer_sample_bits:
        raise ValueError("Cannot estimate QBER with an empty sample set.")

    mismatches = 0
    for idx_Key, peer_bit in peer_sample_bits.items():
        idx = int(idx_Key)
        if local_sifted_bits[idx] != peer_bit:
            mismatches += 1

    qber = mismatches / len(peer_sample_bits)

    if raise_on_threshold and qber > qber_threshold:
        raise QBERThresholdError(qber=qber, threshold=qber_threshold)

    # Discard sacrificed check bits so only unrevealed bits remain in the final key
    revealed_set = {int(k) for k in peer_sample_bits.keys()}
    final_bits = [
        bit for i, bit in enumerate(local_sifted_bits) if i not in revealed_set
    ]

    derived_key = derive_symmetric_key(final_bits)
    return qber, final_bits, derived_key


def derive_symmetric_key(bits: List[int]) -> bytes:
    """
    Packs a list of reconciled bits into bytes and applies SHA-256 privacy
    amplification to yield a uniform 256-bit (32-byte) symmetric key.
    """
    if not bits:
        return b""
    bit_string = "".join(str(b) for b in bits).encode("ascii")
    return hashlib.sha256(bit_string).digest()