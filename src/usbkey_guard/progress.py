r"""One line of progress on the terminal, and nothing when output is redirected."""
import contextlib
import sys
import time
from typing import Callable, Iterator

INTERVAL = 0.1


@contextlib.contextmanager
def shown() -> Iterator[Callable[[str, int, int], None] | None]:
    """Yield a callback for the `progress` argument of the vault functions."""
    stream = sys.stderr
    if stream is None or not stream.isatty():
        yield None
        return
    last, width = 0.0, 0

    def update(stage: str, done: int, total: int) -> None:
        nonlocal last, width
        now = time.monotonic()
        if now - last < INTERVAL:
            return
        last = now
        line = f"{stage}: {done}/{total} files"
        stream.write("\r" + line.ljust(width))
        stream.flush()
        width = len(line)

    try:
        yield update
    finally:
        if width:
            stream.write("\r" + " " * width + "\r")
            stream.flush()
