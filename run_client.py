#!/usr/bin/env python3
"""Entry point for CNWAT Student Client (Phase 1).

Usage:
    python run_client.py --student-id STU001 [--host 127.0.0.1] [--port 8550] [--name "Alice"]
"""

import argparse
import configparser
import logging
import os
import sys

# Ensure src/ is in the module search path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from cnwat.client.client_core import CNWATClient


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
    config_default_path = os.path.join(os.path.dirname(__file__), "config", "client_config.ini")
    config = load_config(config_default_path)

    default_host = config.get("client", "server_host", fallback="127.0.0.1")
    default_port = config.getint("client", "server_port", fallback=8550)
    default_timeout = config.getfloat("client", "timeout", fallback=10.0)
    default_log_level = config.get("client", "log_level", fallback="INFO")

    parser = argparse.ArgumentParser(description="CNWAT Temporal Attendance - Student Client (Step 2)")
    parser.add_argument("--student-id", required=True, help="Unique Student Roll/Identifier (e.g. STU101)")
    parser.add_argument("--name", default="Student Machine", help="Human-readable student name/workstation")
    parser.add_argument("--host", default=default_host, help=f"Teacher Server IP (default: {default_host})")
    parser.add_argument("--port", type=int, default=default_port, help=f"Teacher Server Port (default: {default_port})")
    parser.add_argument("--timeout", type=float, default=default_timeout, help="Connection timeout in seconds")
    parser.add_argument("--log-level", default=default_log_level, help="Log level (DEBUG, INFO, WARNING, ERROR)")
    parser.add_argument("--session-id", default=None, help="Target Lecture Session ID (e.g. SESS-DEMO-01)")
    parser.add_argument(
        "--wifi-profile",
        default="ROOM301",
        choices=["ROOM301", "ROOM402", "CANTEEN", "LIBRARY", "EXTERNAL_HOTSPOT"],
        help="Simulated Wi-Fi presence profile (default: ROOM301)",
    )
    parser.add_argument("--real-wifi", action="store_true", help="Detect actual Windows Wi-Fi connection")
    parser.add_argument("--bssid", default=None, help="Custom simulated Wi-Fi BSSID override")
    parser.add_argument("--mac", default=None, help="Simulated device MAC address (e.g. AA:BB:CC:11:22:33)")
    parser.add_argument("--secret", default=None, help="Shared student secret key for HMAC challenge-response authentication")
    args = parser.parse_args()

    setup_logging(args.log_level)
    logger = logging.getLogger("cnwat.client.main")

    from cnwat.client.wifi_detector import SIMULATED_PROFILES

    bssid = args.bssid
    profile_name = f"SIMULATED:{args.wifi_profile}"
    ssid = "CAMPUS_WIFI"
    if not bssid and args.wifi_profile in SIMULATED_PROFILES:
        prof = SIMULATED_PROFILES[args.wifi_profile]
        bssid = prof["bssid"]
        ssid = prof["ssid"]
        profile_name = prof["profile_name"]

    if args.real_wifi:
        logger.info("Using REAL Windows Wi-Fi detection.")
    else:
        logger.info("Using simulated Wi-Fi profile: %s (BSSID: %s, SSID: %s)", profile_name, bssid, ssid)

    client = CNWATClient(
        host=args.host,
        port=args.port,
        student_id=args.student_id,
        client_name=args.name,
        timeout=args.timeout,
        session_id=args.session_id,
        mac_address=args.mac,
        simulated_bssid=bssid,
        simulated_ssid=ssid,
        simulated_profile=profile_name,
        real_wifi=args.real_wifi,
    )

    if not client.connect():
        logger.error("Could not establish connection to %s:%d. Exiting.", args.host, args.port)
        sys.exit(1)

    if args.secret:
        logger.info("Initiating HMAC-SHA256 cryptographic challenge-response authentication...")
    success, message = client.register(secret_key=args.secret)
    if not success:
        logger.error("Authentication/Registration failed: %s. Exiting.", message)
        client.disconnect(reason="Registration failed")
        sys.exit(1)

    # Listen until user terminates (Ctrl+C)
    client.wait_forever()


if __name__ == "__main__":
    main()
