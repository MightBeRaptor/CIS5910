import pytest
from src.common.exceptions import QBERThresholdError
from src.qkd import (
    compute_qber_and_distill,
    extract_sifted_bits,
    find_matching_basis_indices,
    generate_random_bases,
    generate_random_bits,
    select_qber_sample,
    simulate_quantum_transmission,
)


def test_bb84_clean_channel_reconciliation() -> None:
    raw_len = 2048
    alice_bits = generate_random_bits(raw_len)
    alice_bases = generate_random_bases(raw_len)
    bob_bases = generate_random_bases(raw_len)

    # 0% noise, 0% eavesdropping
    bob_measured = simulate_quantum_transmission(
        alice_bits, alice_bases, bob_bases, channel_noise=0.0, eve_intercept_ratio=0.0
    )

    matching_idx = find_matching_basis_indices(alice_bases, bob_bases)
    # Basis match should be roughly 50% (between 40% and 60% for N=2048)
    assert 0.40 * raw_len <= len(matching_idx) <= 0.60 * raw_len

    alice_sifted = extract_sifted_bits(alice_bits, matching_idx)
    bob_sifted = extract_sifted_bits(bob_measured, matching_idx)

    # Select 20% check bits for QBER verification
    _, sample_map = select_qber_sample(alice_sifted, sample_fraction=0.20)

    qber_bob, bob_final_bits, bob_key = compute_qber_and_distill(bob_sifted, sample_map)
    qber_alice, alice_final_bits, alice_key = compute_qber_and_distill(alice_sifted, sample_map)

    assert qber_bob == 0.0
    assert qber_alice == 0.0
    assert alice_final_bits == bob_final_bits
    assert alice_key == bob_key
    assert len(alice_key) == 32  # 256-bit key


def test_bb84_eve_intercept_triggers_qber_abort() -> None:
    raw_len = 2048
    alice_bits = generate_random_bits(raw_len)
    alice_bases = generate_random_bases(raw_len)
    bob_bases = generate_random_bases(raw_len)

    # Eve intercepts 100% of photons (theoretical QBER ~25% > 11% threshold)
    bob_measured = simulate_quantum_transmission(
        alice_bits, alice_bases, bob_bases, channel_noise=0.0, eve_intercept_ratio=1.0
    )

    matching_idx = find_matching_basis_indices(alice_bases, bob_bases)
    alice_sifted = extract_sifted_bits(alice_bits, matching_idx)
    bob_sifted = extract_sifted_bits(bob_measured, matching_idx)

    _, sample_map = select_qber_sample(alice_sifted, sample_fraction=0.25)

    with pytest.raises(QBERThresholdError) as exc_info:
        compute_qber_and_distill(bob_sifted, sample_map, qber_threshold=0.11)

    assert exc_info.value.qber > 0.11


if __name__ == "__main__":
    test_bb84_clean_channel_reconciliation()
    test_bb84_eve_intercept_triggers_qber_abort()
    print("BB84 QKD Protocol tests (clean reconciliation & Eve QBER abort) passed!")