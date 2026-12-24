import time
import os


class LogIngestor:
    """
    Reads logs from files inside log_dir. Supports batch reading and tailing (simulated stream).
    """

    def __init__(self, log_dir):
        self.log_dir = log_dir

    def _resolve_safe_path(self, filename):
        if not isinstance(filename, str) or not filename or "\x00" in filename:
            raise ValueError("Invalid log filename")
        base_dir = os.path.realpath(self.log_dir)
        candidate = os.path.realpath(os.path.join(base_dir, filename))
        if os.path.commonpath([base_dir, candidate]) != base_dir or candidate == base_dir:
            raise ValueError(f"Log path escapes configured directory: {filename}")
        return candidate

    def fetch_logs(self, filename, tail=False):
        """
        Yields raw log lines from a file contained within log_dir.
        """
        filepath = self._resolve_safe_path(filename)
        if not os.path.isfile(filepath):
            return

        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            # Move to end if tailing existing file initially
            if tail:
                f.seek(0, 2)

            while True:
                line = f.readline()
                if not line:
                    if tail:
                        time.sleep(0.1)
                        continue
                    else:
                        break
                yield line
