
from pathlib import Path


MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB


def read_log_file(file_path):
    """Read a local security log file safely."""

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError("Log file does not exist.")

    if not path.is_file():
        raise ValueError("Provided path is not a file.")

    if path.suffix.lower() != ".log":
        raise ValueError("Only .log files are supported.")

    if path.stat().st_size > MAX_FILE_SIZE:
        raise ValueError("Log file exceeds the 10 MB limit.")

    with path.open("r", encoding="utf-8", errors="replace") as file:
        return [
            line.strip()
            for line in file
            if line.strip()
        ]
