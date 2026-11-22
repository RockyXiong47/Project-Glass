import argparse
from pathlib import Path

from src.view.View import View
from src.view.ViewModel import ViewModel


def main():
    parser = argparse.ArgumentParser(description="Project Glass")
    parser.add_argument("--zeek-dir", required=True, type=Path,
                        help="folder Zeek writes its JSON logs to (conn.log, dhcp.log)")
    parser.add_argument("--snort-dir", required=True, type=Path,
                        help="folder Snort 3 writes alert_json.txt to")
    parser.add_argument("--zeek-interval", type=float, default=1.0, help="seconds between Zeek polls")
    parser.add_argument("--snort-interval", type=float, default=1.0, help="seconds between Snort polls")
    args = parser.parse_args()

    view_model = ViewModel(args.zeek_dir, args.zeek_interval, args.snort_dir, args.snort_interval)
    view = View(view_model)
    view_model.start_background_polling()
    view.mainloop()


if __name__ == "__main__":
    main()
