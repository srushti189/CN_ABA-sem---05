"""Append simple, timestamped decisions to a log file."""
from datetime import datetime, timezone
from pathlib import Path


class RequestLogger:
    def __init__(self, filename: str):
        self.path = Path(filename)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, decision: str, method: str, host: str, path: str, reason: str) -> None:
        timestamp = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        # Keep each event on one line and avoid accidental log-line injection.
        safe_reason = reason.replace("\n", " ").replace("\r", " ")
        with self.path.open("a", encoding="utf-8") as log_file:
            log_file.write(f"{timestamp} | {decision} | {method} | {host}{path} | {safe_reason}\n")
