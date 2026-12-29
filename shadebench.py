#!/usr/bin/env python3
"""shadebench CLI entrypoint (zero third-party dependencies, Python 3.9+)."""

import sys
from shadebench.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
