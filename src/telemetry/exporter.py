from pathlib import Path
from typing import List, cast
import pandas as pd
import matplotlib.pyplot as plt
from src.telemetry.recorder import TrialMetrics


def metrics_to_dataframe(records: List[TrialMetrics]) -> pd.DataFrame:
    """Converts a list of TrialMetrics objects into a pandas DataFrame."""
    if not records:
        return pd.DataFrame()
    return pd.DataFrame([r.to_dict() for r in records])


def summarize_by_algorithm(df: pd.DataFrame) -> pd.DataFrame:
    """
    Groups trial records by (algorithm, attack_mode) and computes mean, median,
    and std for key latency and footprint metrics.
    """
    if df.empty:
        return df

    target_cols = [
        "keygen_ms",
        "sign_ms",
        "verify_ms",
        "handshake_rtt_ms",
        "pubkey_bytes",
        "signature_bytes",
        "total_wire_bytes",
        "sifting_throughput_bps",
        "qber",
    ]
    existing_cols = [c for c in target_cols if c in df.columns]

    summary = (
        df.groupby(["algorithm", "attack_mode"], as_index=False)[existing_cols]
        .agg(["mean", "median", "std"])
        .round(4)
    )
    return cast(pd.DataFrame, summary)


def export_to_csv(records: List[TrialMetrics], output_path: str | Path) -> Path:
    """Saves raw trial telemetry to a CSV file and returns the resolved path."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    df = metrics_to_dataframe(records)
    df.to_csv(path, index=False)
    return path


def plot_crypto_comparison(df: pd.DataFrame, output_dir: str | Path = "results") -> None:
    """
    Generates two publication-style comparison plots from baseline (PASS_THROUGH) runs:
      1. Latency comparison (Keygen, Sign, Verify in ms)
      2. Wire footprint comparison (Public Key vs. Signature size in Bytes)
    """
    if df.empty:
        return

    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    baseline = df[df["attack_mode"] == "PASS_THROUGH"]
    if baseline.empty:
        baseline = df

    # 1. Latency Bar Chart
    latency_means = (
        baseline.groupby("algorithm")[["keygen_ms", "sign_ms", "verify_ms"]]
        .mean()
    )
    ax1 = latency_means.plot(
        kind="bar",
        figsize=(9, 5),
        rot=0,
        title="Classical vs. PQC Cryptographic Latency (Mean ms)",
    )
    ax1.set_ylabel("Latency (ms)")
    ax1.set_xlabel("Algorithm")
    ax1.grid(axis="y", linestyle="--", alpha=0.6)
    plt.tight_layout()
    plt.savefig(out_path / "crypto_latency_comparison.png", dpi=300)
    plt.close()

    # 2. Wire Footprint Bar Chart
    size_means = (
        baseline.groupby("algorithm")[["pubkey_bytes", "signature_bytes"]]
        .mean()
    )
    ax2 = size_means.plot(
        kind="bar",
        figsize=(9, 5),
        rot=0,
        title="Classical vs. PQC Wire Footprint (Bytes)",
    )
    ax2.set_ylabel("Size (Bytes)")
    ax2.set_xlabel("Algorithm")
    ax2.grid(axis="y", linestyle="--", alpha=0.6)
    plt.tight_layout()
    plt.savefig(out_path / "wire_footprint_comparison.png", dpi=300)
    plt.close()