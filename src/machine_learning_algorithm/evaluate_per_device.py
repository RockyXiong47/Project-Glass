"""Train and test the per-device models on Zeek conn.log files.

Trains on benign traffic (for CICIDS2017, Monday), scores another log (an
attack day, such as Friday), and reports how many time windows were flagged.

Usage, from the project's top folder:
    py -m src.machine_learning_algorithm.evaluate_per_device monday\\conn.log friday\\conn.log
    py -m src.machine_learning_algorithm.evaluate_per_device monday\\conn.log friday\\conn.log --cicids
    py -m src.machine_learning_algorithm.evaluate_per_device monday\\conn.log friday\\conn.log --model ocsvm

--model iso_forest (default) uses PerDeviceIsoForest. --model ocsvm uses
Rocky's MLReferenceModel3 (one-class SVM per device).

--cicids labels each window with the CICIDS2017 attack schedule (a window
counts as an attack if any of its connections is) and uses 192.168.10.0/24,
the dataset's victim network, as the home network.
"""

import argparse
import sys
from collections import Counter

from src.machine_learning_algorithm.cicids_labels import (
    BENIGN,
    UTC_OFFSET_HOURS,
    label_records,
)
from src.machine_learning_algorithm.features import build_windows
from src.machine_learning_algorithm.MLReference3 import MLReferenceModel3
from src.machine_learning_algorithm.per_device_iso_forest import PerDeviceIsoForest
from src.machine_learning_algorithm.train import detection_report, load_connections
from src.parser_exporter.zeek_to_traffic import (
    DEFAULT_HOME_NETWORKS,
    records_to_traffic,
)

CICIDS_HOME_NETWORK = "192.168.10.0/24"


def build_model(name, window_seconds, min_windows):
    """Create an untrained per-device model by name ("iso_forest" or "ocsvm")."""
    if name == "ocsvm":
        return MLReferenceModel3(window_seconds=window_seconds, min_windows=min_windows)
    return PerDeviceIsoForest(window_seconds=window_seconds, min_windows=min_windows)


def window_labels(traffic, labels, window_seconds):
    """Label each (device, window_start) window.

    A window gets the most common attack among its connections, or BENIGN if
    none of them is an attack.

    Args:
        traffic: TrafficObjects.
        labels: Attack name or BENIGN for each TrafficObject, in the same order.
        window_seconds: Window length, the same as the model's.

    Returns:
        A dictionary of {(device, window_start): label}.
    """
    label_of = {id(t): label for t, label in zip(traffic, labels)}
    result = {}
    for key, items in build_windows(traffic, window_seconds).items():
        attacks = Counter(label_of[id(t)] for t in items if label_of[id(t)] != BENIGN)
        result[key] = attacks.most_common(1)[0][0] if attacks else BENIGN
    return result


def main(argv=None):
    """Run the command-line tool.

    Returns:
        The exit code: 0 for success, or 1 if there was nothing to train on.
    """
    parser = argparse.ArgumentParser(
        description="Train and test the per-device models."
    )
    parser.add_argument("train_log", help="Zeek conn.log with benign traffic")
    parser.add_argument("test_log", help="Zeek conn.log to score")
    parser.add_argument(
        "--model", choices=["iso_forest", "ocsvm"], default="iso_forest"
    )
    parser.add_argument(
        "--cicids", action="store_true", help="label with the CICIDS2017 schedule"
    )
    parser.add_argument(
        "--home-net",
        action="append",
        help="home network in CIDR form; repeat for more (default: any private address)",
    )
    parser.add_argument(
        "--window", type=int, default=60, help="window length in seconds"
    )
    parser.add_argument(
        "--min-windows", type=int, default=20, help="windows per device baseline"
    )
    parser.add_argument("--utc-offset", type=float, default=UTC_OFFSET_HOURS)
    args = parser.parse_args(argv)

    home = args.home_net or ([CICIDS_HOME_NETWORK] if args.cicids else DEFAULT_HOME_NETWORKS)

    try:
        train_records, _ = load_connections(args.train_log)
        test_records, _ = load_connections(args.test_log)
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    train_traffic = records_to_traffic(train_records, home_networks=home)
    test_traffic = records_to_traffic(test_records, home_networks=home)

    model = build_model(args.model, args.window, args.min_windows)
    try:
        trained = model.train(train_traffic)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    if not trained and args.model == "ocsvm":
        print("error: no device had enough windows for a baseline", file=sys.stderr)
        return 1

    home_text = ", ".join(home) if home else "any private address"
    print(f"Model: {args.model}, {args.window}-second windows, home network {home_text}")
    print(
        f"Trained baselines for {len(trained)} devices from {len(train_traffic)} connections"
    )

    scores = model.score(test_traffic)
    if not scores:
        print("error: no test windows could be scored", file=sys.stderr)
        return 1
    flagged = sum(s.is_anomaly for s in scores)
    print(
        f"Scored {len(scores)} windows in {args.test_log}; flagged {flagged / len(scores):.1%}"
    )

    if args.cicids:
        labels = label_records(test_records, args.utc_offset)
        by_window = window_labels(test_traffic, labels, args.window)
        window_label_list = [by_window[(s.device_name, s.window_start)] for s in scores]
        predictions = [-1 if s.is_anomaly else 1 for s in scores]
        print(f"\n{'Windows':<26}{'Count':>8}{'Flagged':>10}")
        for label, count, share in detection_report(window_label_list, predictions):
            print(f"{label:<26}{count:>8}{share:>10.1%}")
        if all(label == BENIGN for label in window_label_list):
            print("\nNo attacks matched the schedule. Check that this is an attack day")
            print("and try a different --utc-offset if the times don't line up.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
