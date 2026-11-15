"""`python -I -m bastionlx ...`: mismo CLI que el script instalado (scripts/bastionlx)."""
import sys

from bastionlx.cli import main

if __name__ == "__main__":
    sys.exit(main())
