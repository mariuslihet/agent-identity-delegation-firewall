"""Start the local inference runtime after the parent has installed its limits."""

import os
import subprocess
import sys


def main():
    if sys.stdin.buffer.readline() != b"start\n":
        return 2
    if os.name != "nt":
        import resource

        limit = int(sys.argv[2])
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    return subprocess.call([sys.argv[1], "serve"], stdin=subprocess.DEVNULL)


if __name__ == "__main__":
    raise SystemExit(main())
