"""Train the per-device model on a Zeek conn.log and save it for the app.

The app (ViewModel -> AnomalyScorer) loads the saved model at startup and scores
live traffic with it. Train on traffic you trust to be normal: for CICIDS2017
that's Monday; at home, a day or more of ordinary use.

Usage, from the project's top folder:
    py -m src.machine_learning_algorithm.train_per_device monday\\conn.log
    py -m src.machine_learning_algorithm.train_per_device monday\\conn.log --model iso_forest
    py -m src.machine_learning_algorithm.train_per_device conn.log --home-net 192.168.1.0/24

--model ocsvm (default) is Rocky's MLReferenceModel3; iso_forest is PerDeviceIsoForest,
which also scores devices it has no baseline for, using a shared model.

Devices are named the same way as in the running app (by IP, or by DHCP name when a
resolver is used), so train on logs from the network the app will watch.
"""

import argparse
import sys

from src.machine_learning_algorithm.anomaly_scorer import save_model
from src.machine_learning_algorithm.evaluate_per_device import build_model
from src.machine_learning_algorithm.train import load_connections
from src.parser_exporter.zeek_to_traffic import (
    DEFAULT_HOME_NETWORKS,
    records_to_traffic,
)


def main(argv=None):
    """Run the command-line tool.

    Returns:
        The exit code: 0 for success, or 1 if nothing could be trained.
    """
    parser = argparse.ArgumentParser(description="Train and save the per-device model.")
    parser.add_argument(
        "train_log", help="Zeek conn.log with normal traffic (TSV or JSON)"
    )
    parser.add_argument("--model", choices=["ocsvm", "iso_forest"], default="ocsvm")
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
    args = parser.parse_args(argv)

    try:
        records, bad = load_connections(args.train_log)
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    traffic = records_to_traffic(
        records, home_networks=args.home_net or DEFAULT_HOME_NETWORKS
    )
    model = build_model(args.model, args.window, args.min_windows)
    try:
        trained = model.train(traffic)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    if not trained and args.model == "ocsvm":
        print(
            f"error: no device had {args.min_windows} windows of traffic; "
            "use a longer log or a smaller --min-windows",
            file=sys.stderr,
        )
        return 1

    path = save_model(model)
    print(
        f"Trained {args.model} on {len(traffic)} connections ({bad} bad lines skipped)"
    )
    print(
        f"Baselines for {len(trained)} devices: {', '.join(sorted(trained)) or 'none'}"
    )
    print(f"Saved model to {path}")
    print("The app loads it the next time it starts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
