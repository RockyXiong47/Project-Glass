"""Train an anomaly detection model on Zeek conn.log files.

Train on benign traffic (for CICIDS2017, Monday's conn.log), then optionally
check how much of another log gets flagged (for example, an attack day).

Usage, from the project's top folder:
    py -m src.machine_learning_algorithm.train monday_conn.log
    py -m src.machine_learning_algorithm.train monday_conn.log --test wednesday_conn.log
    py -m src.machine_learning_algorithm.train monday_conn.log --model iso_forest
    py -m src.machine_learning_algorithm.train monday_conn.log --test friday_conn.log --cicids

--cicids labels the test log with the CICIDS2017 attack schedule and reports how
much of each attack the model caught.

Large logs: --max-train limits how many connections are used for training,
since the SVM gets slow beyond a few tens of thousands of rows.
"""

import argparse
import sys
from collections import Counter

import numpy as np

from src.machine_learning_algorithm.cicids_labels import (
    BENIGN,
    UTC_OFFSET_HOURS,
    label_records,
)
from src.machine_learning_algorithm.connection_features import (
    extract_features,
    is_connection,
)
from src.machine_learning_algorithm.MLAlgorithm import O_C_SVM, Iso_Forest
from src.parser_exporter import zeek_parser

MODELS = {"ocsvm": O_C_SVM, "iso_forest": Iso_Forest}


def load_connections(path):
    """Parse a Zeek log and keep only its connection records.

    Args:
        path: The Zeek conn.log file (tab-separated or JSON).

    Returns:
        A tuple of (records, bad_line_count). Timestamps are in UTC.
    """
    with open(path, encoding="utf-8", errors="replace") as handle:
        records, bad_lines = zeek_parser.parse_lines(handle, use_utc=True)
    return [record for record in records if is_connection(record)], len(bad_lines)


def load_features(path):
    """Parse a Zeek log and turn its connections into a feature matrix.

    Returns:
        A tuple of (features, bad_line_count).
    """
    records, bad = load_connections(path)
    return extract_features(records), bad


def detection_report(labels, predictions):
    """Summarize how much of each attack, and of benign traffic, was flagged.

    Args:
        labels: Attack name or "BENIGN" for each connection.
        predictions: 1 (normal) or -1 (anomaly) for each connection.

    Returns:
        A list of (label, connections, flagged_share) tuples, benign first.
    """
    totals = Counter(labels)
    flagged = Counter(label for label, p in zip(labels, predictions) if p == -1)
    order = sorted(totals, key=lambda label: (label != BENIGN, label))
    return [(label, totals[label], flagged[label] / totals[label]) for label in order]


def sample_rows(X, limit, seed=42):
    """Pick at most `limit` random rows from X, without repeats."""
    if limit is None or len(X) <= limit:
        return X
    rows = np.random.default_rng(seed).choice(len(X), size=limit, replace=False)
    return X[rows]


def main(argv=None):
    """Run the command-line tool.

    Returns:
        The exit code: 0 for success, or 1 if there was nothing to train on.
    """
    parser = argparse.ArgumentParser(description="Train an anomaly model on Zeek logs.")
    parser.add_argument("train_log", help="Zeek conn.log with benign traffic")
    parser.add_argument("--test", help="Zeek conn.log to check after training")
    parser.add_argument("--model", choices=sorted(MODELS), default="ocsvm")
    parser.add_argument(
        "--cicids",
        action="store_true",
        help="label the test log with the CICIDS2017 attack schedule",
    )
    parser.add_argument(
        "--utc-offset",
        type=float,
        default=UTC_OFFSET_HOURS,
        help="time zone of the CICIDS2017 schedule (default: -3, Atlantic Daylight Time)",
    )
    parser.add_argument(
        "--max-train",
        type=int,
        default=50000,
        help="most connections to train on (default: 50000)",
    )
    args = parser.parse_args(argv)

    try:
        X_train, bad = load_features(args.train_log)
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    if len(X_train) == 0:
        print(f"error: no connections found in {args.train_log}", file=sys.stderr)
        return 1

    X_train = sample_rows(X_train, args.max_train)
    model = MODELS[args.model]().train(X_train)
    path = model.export_model()
    train_flagged = np.mean(model.predict(X_train) == -1)
    print(
        f"Trained {args.model} on {len(X_train)} connections ({bad} bad lines skipped)"
    )
    print(f"Flagged {train_flagged:.1%} of the training traffic")
    print(f"Saved model to {path}")

    if args.test:
        try:
            test_records, bad = load_connections(args.test)
        except OSError as error:
            print(f"error: {error}", file=sys.stderr)
            return 1
        if not test_records:
            print(f"error: no connections found in {args.test}", file=sys.stderr)
            return 1
        predictions = model.predict(extract_features(test_records))
        test_flagged = np.mean(predictions == -1)
        print(
            f"Flagged {test_flagged:.1%} of {len(test_records)} connections in {args.test}"
        )

        if args.cicids:
            labels = label_records(test_records, args.utc_offset)
            print(f"\n{'Traffic':<26}{'Connections':>12}{'Flagged':>10}")
            for label, count, share in detection_report(labels, predictions):
                print(f"{label:<26}{count:>12}{share:>10.1%}")
            if all(label == BENIGN for label in labels):
                print(
                    "\nNo attacks matched the schedule. Check that this is an attack day"
                )
                print("and try a different --utc-offset if the times don't line up.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
