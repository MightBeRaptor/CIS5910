class TestbedError(Exception):
    """Base exception for all QKD-PQC testbed errors."""
    pass


class FramingError(TestbedError):
    """Raised when a TCP stream frame is truncated, malformed, or exceeds size limits."""
    pass


class AuthenticationError(TestbedError):
    """Raised when a digital signature fails verification or a challenge nonce mismatches."""
    pass


class QBERThresholdError(TestbedError):
    """Raised when the Quantum Bit Error Rate exceeds the safe threshold (~11%)."""
    def __init__(self, qber: float, threshold: float = 0.11):
        self.qber = qber
        self.threshold = threshold
        super().__init__(
            f"QKD Aborted: QBER ({qber:.2%}) exceeded security threshold ({threshold:.2%})."
        )


class ProtocolStateError(TestbedError):
    """Raised when an unexpected message type is received out of sequence."""
    pass