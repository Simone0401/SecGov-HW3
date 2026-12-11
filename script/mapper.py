"""Compatibility entry point for the Task 3 mapper."""

from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from script.task3.mapper import main


if __name__ == "__main__":
    main()
