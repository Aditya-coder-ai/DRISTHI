#!/usr/bin/env python3
"""Bootstrap CLI to mint a live tenant-scoped Workspace API Key directly against the DB.

Usage:
    python scripts/create_workspace_key.py --tenant-id tenant-apex-001 --label "Local Admin"

The raw key is printed ONCE to stdout and is never persisted in plaintext.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT", "1")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.core.exceptions import ResourceNotFoundException
from backend.app.database.connection import SessionLocal
from backend.app.services.api_keys import create_workspace_api_key


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Mint a tenant-scoped DRISHTI workspace API key (raw key printed once)."
    )
    parser.add_argument(
        "--tenant-id",
        required=True,
        help="Target tenant ID (must already exist in the tenants table).",
    )
    parser.add_argument(
        "--label",
        default=None,
        help="Optional short human-readable description (e.g., 'Local Admin').",
    )
    args = parser.parse_args(argv)

    db = SessionLocal()
    try:
        record, raw_key = create_workspace_api_key(
            db,
            tenant_id=args.tenant_id,
            label=args.label,
        )
    except ResourceNotFoundException as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Error creating workspace API key: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()

    print(f"Created workspace API key (id={record.id}, tenant_id={record.tenant_id}, prefix={record.key_prefix})")
    print("Store this key securely — it will not be shown again:")
    print(raw_key)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
