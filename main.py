#!/usr/bin/env python3
"""Sentinel PC — sans argument : interface graphique ; avec argument : ligne de commande."""
import sys

if __name__ == "__main__":
    if len(sys.argv) > 1:
        from sentinelpc.cli import main
        sys.exit(main())
    from sentinelpc.ui import run_gui
    sys.exit(run_gui())
