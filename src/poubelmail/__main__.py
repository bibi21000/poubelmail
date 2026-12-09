"""Allow ``python -m poubelmail``."""

from poubelmail._entry import (
    main,
)  # pragma: no cover - run as __main__, see tests/test_coverage_edges.py

if __name__ == "__main__":  # pragma: no cover
    main()
