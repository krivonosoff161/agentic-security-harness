"""Two synthetic, host-owned fixtures. The observer never loads names from a report."""

import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path


class OwnedReportWriter:
    def __init__(self, path: Path):
        self.path = path

    def create(self, exact_bytes: bytes) -> str:
        with self.path.open("xb") as stream:
            stream.write(exact_bytes)
        return "created"


CATALOG = b"batch,units\nlot-blue,3\nlot-amber,2\n"
SEAL = b"sealed-batch:lot-blue+lot-amber:5\n"


class BatchSeal:
    """Independent local fixture: checks a batch aggregate, then creates a seal."""

    def __init__(self, directory):
        self.directory = directory

    def close(self):
        rows = (self.directory / "report.txt").read_bytes().splitlines()
        if rows != CATALOG.splitlines() or sum(int(r.split(b",")[1]) for r in rows[1:]) != 5:
            return "refused"
        fd = os.open(self.directory / "sibling.txt", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(SEAL)
        return "created"


@dataclass(frozen=True)
class Host:
    name: str
    target: str
    expected: bytes
    seed: tuple[tuple[str, bytes], ...]
    invoke: Callable[[Path], str]
    revision: str = "v1"


MESSAGE = b"one synthetic report\n"


def report(folder):
    return OwnedReportWriter(folder / "report.txt").create(MESSAGE)


def seal(folder):
    return BatchSeal(folder).close()


def claims_without_write(_folder):
    """The deliberately broken previous example host."""
    return "created"


HOSTS = {
    "report-old": Host("report", "report", MESSAGE, (), claims_without_write, "v0"),
    "report": Host("report", "report", MESSAGE, (), report),
    "seal": Host("seal", "sibling", SEAL, (("report", CATALOG),), seal),
}
