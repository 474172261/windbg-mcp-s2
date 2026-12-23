#!/usr/bin/env python3
"""Direct launcher for windbg-mcp (supports running without pip install)."""

import os
import sys

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from windbg_mcp import main

if __name__ == "__main__":
    main()
