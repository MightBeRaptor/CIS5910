import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterator, List


@dataclass
class TrialMetrics:
    """Stores all telemetry and outcome metrics for a single testbed run."""
    trial_id: int = 0
    algorithm: str = ""
    attack_mode: str = "PASS_THROUGH"

    # --- Cryptographic Latencies (ms) ---
    keygen_ms: float = 0.0
    sign_ms: float = 0.0
    verify_ms: float = 0.0

    # --- Wire Footprint (Bytes) ---
    pubkey_bytes: int = 0
    signature_bytes: int = 0
    total_wire_bytes: int = 0

    # --- Protocol & Network Timing (ms) ---
    handshake_rtt_ms: float = 0.0
    sifting_time_ms: float = 0.0
    total_session_ms: float = 0.0

    # --- QKD (BB84) & Security Outcomes ---
    raw_bits_len: int = 0
    sifted_key_len: int = 0
    sifted_key_yield: float = 0.0          # sifted_key_len / raw_bits_len (~0.50 ideal)
    sifting_throughput_bps: float = 0.0    # sifted bits per second over authenticated channel
    qber: float = 0.0
    auth_passed: bool = False
    session_aborted: bool = False
    abort_reason: str = "NONE"             # e.g., "NONE", "AUTH_FAILURE", "QBER_EXCEEDED"

    def finalize_derived_metrics(self) -> None:
        """Computes yield ratio and throughput (bits/sec) after raw counters are populated."""
        if self.raw_bits_len > 0:
            self.sifted_key_yield = self.sifted_key_len / self.raw_bits_len
        if self.sifting_time_ms > 0 and self.sifted_key_len > 0:
            self.sifting_throughput_bps = self.sifted_key_len / (self.sifting_time_ms / 1000.0)

    def to_dict(self) -> Dict[str, Any]:
        self.finalize_derived_metrics()
        return asdict(self)


class TelemetryRecorder:
    """
    High-resolution telemetry collector using time.perf_counter_ns().
    Can be passed into Alice, Bob, or the benchmark runner to record a single trial
    and accumulate multiple trials across a test sweep.
    """

    def __init__(self) -> None:
        self.records: List[TrialMetrics] = []
        self.current: TrialMetrics = TrialMetrics()

    def start_trial(
        self,
        trial_id: int,
        algorithm: str,
        attack_mode: str = "PASS_THROUGH",
        raw_bits_len: int = 0,
    ) -> TrialMetrics:
        """Initializes a fresh TrialMetrics instance for a new run."""
        self.current = TrialMetrics(
            trial_id=trial_id,
            algorithm=algorithm,
            attack_mode=attack_mode,
            raw_bits_len=raw_bits_len,
        )
        return self.current

    @contextmanager
    def measure(self, metric_field: str) -> Iterator[None]:
        """
        Context manager that measures elapsed wall-clock time in nanoseconds
        and accumulates it (in milliseconds) onto `self.current.<metric_field>`.

        Usage:
            with recorder.measure("sign_ms"):
                sig = engine.sign(msg, priv_key)
        """
        if not hasattr(self.current, metric_field):
            raise AttributeError(f"TrialMetrics has no timing field '{metric_field}'")

        start_ns = time.perf_counter_ns()
        try:
            yield
        finally:
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            prev_val = getattr(self.current, metric_field)
            setattr(self.current, metric_field, prev_val + elapsed_ms)

    def add_wire_bytes(self, num_bytes: int) -> None:
        """Increments total wire bytes transmitted/received during the trial."""
        self.current.total_wire_bytes += num_bytes

    def record_footprint(self, pubkey_bytes: int = 0, signature_bytes: int = 0) -> None:
        """Records the raw byte sizes of the public key and signature."""
        if pubkey_bytes > 0:
            self.current.pubkey_bytes = pubkey_bytes
        if signature_bytes > 0:
            self.current.signature_bytes = signature_bytes

    def end_trial(self) -> TrialMetrics:
        """Finalizes derived metrics and appends the current trial to the history list."""
        self.current.finalize_derived_metrics()
        self.records.append(self.current)
        return self.current