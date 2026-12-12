#!/usr/bin/env python3
"""Entry point for CNWAT Teacher Server (Phase 1).

Usage:
    python run_server.py [--host 0.0.0.0] [--port 8550] [--max-clients 100]
"""

import argparse
import configparser
import logging
import os
import sys

# Ensure src/ is in the module search path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from cnwat.server.server_core import CNWATServer


def setup_logging(level_name: str = "INFO") -> None:
    """Configure structured console logging."""
    level = getattr(logging, level_name.upper(), logging.INFO)
    log_format = "[%(asctime)s] [%(levelname)-7s] [%(name)s] %(message)s"
    date_format = "%Y-%m-%d %H:%M:%S"
    logging.basicConfig(level=level, format=log_format, datefmt=date_format)


def load_config(config_path: str) -> configparser.ConfigParser:
    """Load configuration from INI file if available."""
    config = configparser.ConfigParser()
    if os.path.exists(config_path):
        config.read(config_path)
    return config


def main() -> None:
    config_default_path = os.path.join(os.path.dirname(__file__), "config", "server_config.ini")
    config = load_config(config_default_path)

    default_host = config.get("server", "host", fallback="0.0.0.0")
    default_port = config.getint("server", "port", fallback=8550)
    default_max_clients = config.getint("server", "max_clients", fallback=100)
    default_log_level = config.get("server", "log_level", fallback="INFO")

    parser = argparse.ArgumentParser(description="CNWAT Temporal Attendance - Teacher Server (Step 4)")
    parser.add_argument("--host", default=default_host, help=f"Host/IP to bind (default: {default_host})")
    parser.add_argument("--port", type=int, default=default_port, help=f"Port to listen on (default: {default_port})")
    parser.add_argument("--max-clients", type=int, default=default_max_clients, help="Maximum concurrent clients")
    parser.add_argument("--log-level", default=default_log_level, help="Log level (DEBUG, INFO, WARNING, ERROR)")
    parser.add_argument("--db-path", default=os.path.join(os.path.dirname(__file__), "data", "attendance.db"), help="Path to SQLite database")
    parser.add_argument("--session-id", default=None, help="Lecture Session ID to activate (e.g. SESS-DEMO-01)")
    parser.add_argument("--epoch-interval", type=float, default=60.0, help="Periodic presence verification interval in seconds (default: 60)")
    parser.add_argument("--probe-timeout", type=float, default=5.0, help="Presence probe challenge response timeout in seconds (default: 5.0)")
    parser.add_argument("--no-db", action="store_true", help="Run in legacy in-memory mode without database validation")
    args = parser.parse_args()

    setup_logging(args.log_level)
    logger = logging.getLogger("cnwat.server.main")

    session_controller = None
    presence_engine = None
    if not args.no_db and os.path.exists(args.db_path):
        from cnwat.server.db.db_manager import DatabaseManager
        from cnwat.server.session_controller import SessionController

        logger.info("Attaching SQLite Database at %s", args.db_path)
        db = DatabaseManager(db_path=args.db_path)
        session_controller = SessionController(db)

        if args.session_id:
            logger.info("Activating session: %s", args.session_id)
            session_controller.start_session(args.session_id)
        else:
            active_sess = session_controller.get_active_session()
            if active_sess:
                logger.info("Found currently active session: %s", active_sess.session_id)

    logger.info("Initializing CNWAT Teacher Server...")
    server = CNWATServer(
        host=args.host,
        port=args.port,
        max_clients=args.max_clients,
        session_controller=session_controller,
    )

    if session_controller is not None:
        from cnwat.server.presence_engine import PresenceEngine

        presence_engine = PresenceEngine(
            server=server,
            session_controller=session_controller,
            epoch_interval_sec=args.epoch_interval,
            probe_timeout_sec=args.probe_timeout,
        )
        if session_controller.get_active_session():
            presence_engine.start()


    try:
        server.start()
    except KeyboardInterrupt:
        logger.info("Shutdown requested by user (SIGINT/Ctrl+C).")
    finally:
        server.stop()
        logger.info("Server process terminated cleanly.")


if __name__ == "__main__":
    main()
