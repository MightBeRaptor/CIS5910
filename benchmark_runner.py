import argparse
import threading
from typing import List
from src.adversary import AdversaryProxy, AttackMode
from src.common.exceptions import AuthenticationError, QBERThresholdError
from src.crypto import list_supported_algorithms
from src.nodes import AliceNode, BobNode
from src.telemetry import (
    TelemetryRecorder,
    export_to_csv,
    metrics_to_dataframe,
    plot_crypto_comparison,
    summarize_by_algorithm,
)

BASE_PORT = 9500

SCENARIOS = [
    ("BASELINE", AttackMode.PASS_THROUGH, 0.0, 0.0),
    ("TAMPER_PAYLOAD", AttackMode.MUTATE_PAYLOAD, 0.0, 0.0),
    ("TAMPER_SIG", AttackMode.MUTATE_SIGNATURE, 0.0, 0.0),
    ("EVE_QBER", AttackMode.PASS_THROUGH, 0.0, 1.0),  # Full Eve intercept-resend
]


def run_trial(
    trial_id: int,
    algo: str,
    scenario_name: str,
    attack_mode: AttackMode,
    channel_noise: float,
    eve_ratio: float,
    raw_bits: int,
    recorder: TelemetryRecorder,
    port_offset: int,
) -> None:
    bob_port = BASE_PORT + (port_offset * 2)
    proxy_port = bob_port + 1

    bob_ready = threading.Event()
    proxy_ready = threading.Event()

    bob = BobNode(
        port=bob_port,
        channel_noise=channel_noise,
        eve_intercept_ratio=eve_ratio,
        recorder=recorder,
    )
    proxy = AdversaryProxy(
        listen_port=proxy_port,
        target_port=bob_port,
        attack_mode=attack_mode,
    )

    t_bob = threading.Thread(target=bob.serve_once, args=(bob_ready,), daemon=True)
    t_proxy = threading.Thread(target=proxy.serve_once, args=(proxy_ready,), daemon=True)

    t_bob.start()
    bob_ready.wait()
    t_proxy.start()
    proxy_ready.wait()

    alice = AliceNode(
        target_port=proxy_port,
        algorithm=algo,
        raw_bits_len=raw_bits,
        recorder=recorder,
    )

    try:
        alice.run_session(trial_id=trial_id, attack_mode=scenario_name)
    except (AuthenticationError, QBERThresholdError):
        pass
    finally:
        t_proxy.join(timeout=1.0)
        t_bob.join(timeout=1.0)


def main():
    parser = argparse.ArgumentParser(description="CIS5910 QKD-PQC Empirical Benchmark Runner")
    parser.add_argument("--trials", type=int, default=10, help="Trials per algorithm/scenario pair")
    parser.add_argument("--bits", type=int, default=2048, help="Raw BB84 bitstream length")
    parser.add_argument("--out-csv", type=str, default="results/benchmark_data.csv")
    args = parser.parse_args()

    recorder = TelemetryRecorder()
    algorithms = list_supported_algorithms()
    total_runs = len(algorithms) * len(SCENARIOS) * args.trials

    print(f"🚀 Starting Benchmark Sweep: {len(algorithms)} Algorithms x {len(SCENARIOS)} Scenarios x {args.trials} Trials ({total_runs} total)")

    trial_counter = 1
    port_offset = 0

    for algo in algorithms:
        for scenario_name, attack_mode, noise, eve in SCENARIOS:
            print(f"  -> Running {algo} | Scenario: {scenario_name} ({args.trials} runs)...")
            for _ in range(args.trials):
                run_trial(
                    trial_id=trial_counter,
                    algo=algo,
                    scenario_name=scenario_name,
                    attack_mode=attack_mode,
                    channel_noise=noise,
                    eve_ratio=eve,
                    raw_bits=args.bits,
                    recorder=recorder,
                    port_offset=port_offset % 500,
                )
                trial_counter += 1
                port_offset += 1

    df = metrics_to_dataframe(recorder.records)
    csv_path = export_to_csv(recorder.records, args.out_csv)
    print(f"\n📁 Raw data saved to: {csv_path}")

    print("\n📊 Aggregated Benchmark Summary (Mean):")
    summary = summarize_by_algorithm(df)
    print(summary)

    plot_crypto_comparison(df, output_dir="results")
    print("\n📈 Saved comparison plots to 'results/' directory.")


if __name__ == "__main__":
    main()