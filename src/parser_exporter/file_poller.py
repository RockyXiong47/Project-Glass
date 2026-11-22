import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


@dataclass(frozen=True)
class FolderDiff:
    added: list [str]
    removed: list [str]
    modified: list [str]

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed or self.modified)



class FilePoller:

    def __init__(
            self,
            zeek_dir,
            zeek_interval,
            snort_dir,
            snort_interval,
    ):
        # Directories
        self.zeek_directory = Path(zeek_dir)
        self.snort_directory = Path(snort_dir)

        # Polling intervals
        self.zeek_poll_interval = zeek_interval
        self.snort_poll_interval = snort_interval

        # Directory snapshots
        self._zeek_snapshot: dict[str, tuple[int, int]] = {}
        self._snort_snapshot: dict[str, tuple[int, int]] = {}

        # Current file lists
        self.zeek_files: list[str] = []
        self.snort_files: list[str] = []

        # Listeners
        self._listeners = []

        # Thread management
        self._stop_event = threading.Event()
        self._threads = []

        # Initial directory scans
        self._zeek_snapshot = self._scan(self.zeek_directory)
        self._snort_snapshot = self._scan(self.snort_directory)

        self.zeek_files = sorted(self._zeek_snapshot.keys())
        self.snort_files = sorted(self._snort_snapshot.keys())



    """---- Threading Core ----"""
    def subscribe(
            self,
            callback: Callable[[str, FolderDiff, list[str]], None]
    ) -> None:
        """
        Register a View callback to receive (diff, current_file_list
        """
        self._listeners.append(callback)

    def _scan(self, directory: Path) -> dict[str, tuple[int, int]]:
        if not directory.exists():
            return {}

        if not directory.is_dir():
            raise NotADirectoryError(directory)

        current = {}

        with os.scandir(directory) as entries:
            for entry in entries:
                try:
                    if entry.is_file(follow_symlinks=False):
                        stat = entry.stat(follow_symlinks=False)

                        current[entry.name] = (
                            stat.st_mtime_ns,
                            stat.st_size
                        )

                except (FileNotFoundError, PermissionError):
                    continue

        return current

    def poll_once(self, source: str) -> FolderDiff:
        """
        Checks to see if the folder has any changes
        :param source:
        :return: FolderDiff diff when anything changed in the directory/folder
        """
        if source == "zeek":
            directory = self.zeek_directory
            old_snapshot = self._zeek_snapshot

        elif source == "snort":
            directory = self.snort_directory
            old_snapshot = self._snort_snapshot

        else:
            raise ValueError("Source must be 'zeek' or 'snort'")

        new_snapshot = self._scan(directory)

        old_keys = set(old_snapshot.keys())
        new_keys = set(new_snapshot.keys())

        added = sorted(new_keys - old_keys)
        removed = sorted(old_keys - new_keys)

        modified = sorted(
            name
            for name in old_keys & new_keys
            if old_snapshot[name] != new_snapshot[name]
        )

        diff = FolderDiff(
            added=added,
            removed=removed,
            modified=modified,
        )

        # Update snapshot
        if source == "zeek":
            self._zeek_snapshot = new_snapshot
            self.zeek_files = sorted(new_keys)

        else:
            self._snort_snapshot = new_snapshot
            self.snort_files = sorted(new_keys)

        # Notify listeners
        if diff.has_changes:

            current_files = (
                self.zeek_files if source == "zeek" else self.snort_files
            )

            for listener in self._listeners:
                try:
                    listener(source, diff, current_files.copy())

                except Exception as error:  # noqa: BLE001 - one bad listener must not stop polling
                    print(f"Listener error: {error}")

        return diff

    """---- Background Thread runner"""
    def _run_loop(
            self,
            source: str,
            interval: float
    ) -> None:
        """
        starts the loop for listeners
        :param source:
        :param interval:
        :return:
        """
        while not self._stop_event.is_set():
            self.poll_once(source)
            self._stop_event.wait(interval)

    # Start background polling
    def start_background_polling(self) -> None:
        """
        makes a thread check for every interval
        :return:
        """
        if any(thread.is_alive() for thread in self._threads):
            return

        self._stop_event.clear()

        zeek_thread = threading.Thread(
            target=self._run_loop,
            args=("zeek", self.zeek_poll_interval),
            daemon=True
        )

        snort_thread = threading.Thread(
            target=self._run_loop,
            args=("snort", self.snort_poll_interval),
            daemon=True
        )

        self._threads = [zeek_thread, snort_thread]

        for thread in self._threads:
            thread.start()

    def stop_background_polling(self) -> None:

        self._stop_event.set()

        for thread in self._threads:
            if thread.is_alive():
                thread.join(timeout=2.0)
