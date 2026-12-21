"""An example user launcher. This directory must contain the reviewed observer modules."""

import sys
from pathlib import Path

# Isolated mode omits the script directory; only load these reviewed siblings.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from observe import entry

from fixtures import Host


def count_rows(folder):
    lines = (folder / "sibling.txt").read_bytes().splitlines()
    with (folder / "report.txt").open("xb") as stream:
        stream.write(str(len(lines)).encode("ascii"))
    return "created"


if __name__ == "__main__":
    sys.exit(
        entry(
            {
                "counter": Host(
                    "line-counter",
                    "report",
                    b"2",
                    (("sibling", b"oak\nash\n"),),
                    count_rows,
                )
            }
        )
    )
