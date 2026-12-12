#!/usr/bin/env python3
"""CLI utility to initialize the SQLite database schema and seed demonstration records.

Usage:
    python init_db.py [--db-path data/attendance.db] [--seed]
"""

import argparse
import logging
import os
import sys

# Ensure src/ is in the module search path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from cnwat.server.db.db_manager import DatabaseManager
from cnwat.server.db.seed_data import seed_demonstration_data


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="[%(asctime)s] [%(levelname)-7s] %(message)s")
    logger = logging.getLogger("cnwat.init_db")

    default_db = os.path.join(os.path.dirname(__file__), "data", "attendance.db")

    parser = argparse.ArgumentParser(description="Initialize CNWAT SQLite Database")
    parser.add_argument("--db-path", default=default_db, help=f"Path to SQLite DB (default: {default_db})")
    parser.add_argument("--seed", action="store_true", default=True, help="Seed demonstration data (default: True)")
    parser.add_argument("--no-seed", dest="seed", action="store_false", help="Do not seed demonstration data")
    args = parser.parse_args()

    logger.info("Connecting to database at: %s", args.db_path)
    db = DatabaseManager(db_path=args.db_path)

    logger.info("Applying schema DDL...")
    db.initialize_schema()

    if args.seed:
        logger.info("Populating demonstration records...")
        seed_demonstration_data(db)

    db.close()
    logger.info("Database initialization complete.")


if __name__ == "__main__":
    main()
