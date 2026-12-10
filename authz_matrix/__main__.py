"""Permite: python3 -m authz_matrix --config ... --authorized"""
from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
