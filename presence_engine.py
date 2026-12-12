"""Periodic Presence Verification Engine for CNWAT Temporal Attendance Server.

Manages configurable recurring presence verification epochs, issues cryptographic
challenge-response probes to connected student workstations, measures latency,
verifies physical classroom presence evidence via simulated Wi-Fi AP association,
handles timeouts safely, and records fine-grained temporal presence telemetry in SQLite.
"""

import logging
import threading
import time
from typing import TYPE_CHECKING, Any, Dict, Optional

from ..common.message_types import (
    MSG_PROBE_REQ,
    MSG_PROBE_RESP,
    PROBE_STATUS_DISCONNECTED,
    PROBE_STATUS_TIMEOUT,
    PROBE_STATUS_VALID,
)

if TYPE_CHECKING:
    from .server_core import CNWATServer
    from .session_controller import SessionController

logger = logging.getLogger("cnwat.server.presence")


class PresenceEngine:
    """Orchestrates periodic presence verification challenges across active sessions."""

    def __init__(
        self,
        server: "CNWATServer",
        session_controller: "SessionController",
        epoch_interval_sec: float = 60.0,
        probe_timeout_sec: float = 5.0,
    ):
        """Initialize presence verification engine.

        Args:
            server: The listening TCP server instance managing active student handlers.
            session_controller: Session and attendance validation controller.
            epoch_interval_sec: Interval in seconds between recurring presence checks (default 60s).
            probe_timeout_sec: Timeout in seconds for student response before marking TIMEOUT.
        """
        self.server = server
        self.session_controller = session_controller
        self.epoch_interval_sec = float(epoch_interval_sec)
        self.probe_timeout_sec = float(probe_timeout_sec)

        self._is_running = False
        self._current_epoch_index = 0
        self._scheduler_thread: Optional[threading.Thread] = None
        self._epoch_lock = threading.Lock()
        self._stop_event = threading.Event()

        # Nonce -> pending probe state dict
        self._pending_lock = threading.Lock()
        self._pending_probes: Dict[str, Dict[str, Any]] = {}

        # Wire cross-references
        self.server.presence_engine = self
        self.session_controller.presence_engine = self

    def set_interval(self, interval_sec: float) -> None:
        """Dynamically configure the presence verification interval."""
        self.epoch_interval_sec = float(interval_sec)
        logger.info("Presence verification interval updated to %.2fs", self.epoch_interval_sec)

    def set_probe_timeout(self, timeout_sec: float) -> None:
        """Dynamically configure the response timeout for presence challenges."""
        self.probe_timeout_sec = float(timeout_sec)
        logger.info("Presence probe response timeout updated to %.2fs", self.probe_timeout_sec)

    def start(self) -> None:
        """Start recurring background presence scheduling."""
        if self._is_running:
            return

        self._is_running = True
        self._stop_event.clear()
        self._scheduler_thread = threading.Thread(
            target=self._scheduler_loop,
            name="PresenceEngine-Scheduler",
            daemon=True,
        )
        self._scheduler_thread.start()
        logger.info(
            "PresenceEngine started (Interval: %.1fs, Timeout: %.1fs)",
            self.epoch_interval_sec,
            self.probe_timeout_sec,
        )

    def stop(self) -> None:
        """Cleanly halt background presence scheduling."""
        if not self._is_running:
            return

        self._is_running = False
        self._stop_event.set()
        if self._scheduler_thread and self._scheduler_thread.is_alive():
            self._scheduler_thread.join(timeout=1.0)
            self._scheduler_thread = None
        logger.info("PresenceEngine stopped cleanly.")

    def _scheduler_loop(self) -> None:
        """Background thread executing recurring presence epochs."""
        logger.info("PresenceEngine scheduler loop active.")
        while self._is_running:
            # Responsive wait: wakes immediately when stop() is called
            stopped = self._stop_event.wait(timeout=self.epoch_interval_sec)
            if stopped or not self._is_running:
                break

            session = self.session_controller.get_active_session()
            if session and session.status == "ACTIVE":
                try:
                    self.trigger_epoch()
                except Exception as err:
                    logger.error("Error executing presence epoch: %s", err, exc_info=True)
            else:
                logger.debug("No active session in scheduler; skipping presence check.")

    def trigger_epoch(self, epoch_index: Optional[int] = None) -> Dict[str, Any]:
        """Execute a presence verification epoch for all currently connected students.

        Can be called by the scheduler or directly/synchronously by tests.

        Returns:
            Dictionary summarizing epoch results and student telemetry.
        """
        # Prevent overlapping epochs
        with self._epoch_lock:
            session = self.session_controller.get_active_session()
            if not session or session.status != "ACTIVE":
                logger.warning("Presence verification skipped: no ACTIVE session.")
                return {
                    "status": "SKIPPED",
                    "reason": "SESSION_NOT_ACTIVE",
                    "session_id": session.session_id if session else None,
                }

            session_id = session.session_id

            if epoch_index is None:
                self._current_epoch_index += 1
                current_epoch = self._current_epoch_index
            else:
                current_epoch = epoch_index
                self._current_epoch_index = max(self._current_epoch_index, current_epoch)

            logger.info("Beginning presence epoch %d for active session '%s'...", current_epoch, session_id)

            # Discover authenticated connected students
            handlers_by_student = self.server.get_authenticated_handlers()
            if not handlers_by_student:
                logger.info("Presence epoch %d: no connected students found.", current_epoch)
                return {
                    "status": "COMPLETED",
                    "session_id": session_id,
                    "epoch_index": current_epoch,
                    "probed_count": 0,
                    "successful_count": 0,
                    "failed_count": 0,
                    "results": {},
                }

            # Filter out students who already have evidence for this epoch (prevent duplicate records)
            eligible_students = {}
            for student_id, handler in handlers_by_student.items():
                existing = self.session_controller.attendance_repo.get_evidence_by_epoch(
                    session_id=session_id,
                    student_id=student_id,
                    epoch_index=current_epoch,
                )
                if existing is not None:
                    logger.info("Presence epoch %d: evidence already exists for student '%s', skipping duplicate.", current_epoch, student_id)
                    continue
                eligible_students[student_id] = handler

            if not eligible_students:
                return {
                    "status": "COMPLETED",
                    "session_id": session_id,
                    "epoch_index": current_epoch,
                    "probed_count": 0,
                    "successful_count": 0,
                    "failed_count": 0,
                    "results": {},
                }

            # Issue cryptographic challenges and transmit PROBE_REQ in parallel
            pending_epoch_probes: Dict[str, Dict[str, Any]] = {}

            for student_id, handler in eligible_students.items():
                mac_addr = getattr(handler, "mac_address", None)
                # Create cryptographic challenge bound to student, session, and device
                ok, status_code, challenge_payload = self.session_controller.create_auth_challenge(
                    student_id=student_id,
                    session_id=session_id,
                    mac_address=mac_addr,
                    ttl_seconds=self.probe_timeout_sec + 5.0,
                    allow_existing=True,
                )
                if not ok or not challenge_payload:
                    logger.warning(
                        "Failed to generate challenge for student '%s' in epoch %d: %s",
                        student_id,
                        current_epoch,
                        status_code,
                    )
                    self.session_controller.record_missed_probe(
                        session_id=session_id,
                        student_id=student_id,
                        epoch_index=current_epoch,
                        reason=status_code,
                    )
                    continue

                nonce = challenge_payload["challenge_nonce"]
                pending_info = {
                    "event": threading.Event(),
                    "response": None,
                    "sent_time": time.time(),
                    "resp_time": None,
                    "student_id": student_id,
                    "epoch_index": current_epoch,
                    "nonce": nonce,
                    "mac_address": mac_addr,
                }

                with self._pending_lock:
                    self._pending_probes[nonce] = pending_info
                pending_epoch_probes[nonce] = pending_info

                probe_req = {
                    "type": MSG_PROBE_REQ,
                    "session_id": session_id,
                    "student_id": student_id,
                    "epoch_index": current_epoch,
                    "challenge_nonce": nonce,
                    "timestamp": pending_info["sent_time"],
                }

                sent = handler.send_probe(probe_req)
                if not sent:
                    logger.warning("Failed to send PROBE_REQ to student '%s' (socket dropped)", student_id)
                    with self._pending_lock:
                        self._pending_probes.pop(nonce, None)
                    pending_epoch_probes.pop(nonce, None)
                    self.session_controller.record_missed_probe(
                        session_id=session_id,
                        student_id=student_id,
                        epoch_index=current_epoch,
                        reason=PROBE_STATUS_DISCONNECTED,
                    )

            # Concurrent bounded wait for all student probe responses
            start_wait = time.time()
            for nonce, pending in pending_epoch_probes.items():
                elapsed = time.time() - start_wait
                remaining = max(0.001, self.probe_timeout_sec - elapsed)
                pending["event"].wait(timeout=remaining)

            # Evaluate probe responses and record telemetry
            epoch_results: Dict[str, Dict[str, Any]] = {}
            successful_count = 0
            failed_count = 0

            for nonce, pending in pending_epoch_probes.items():
                with self._pending_lock:
                    self._pending_probes.pop(nonce, None)

                student_id = pending["student_id"]

                if pending["event"].is_set() and pending["response"] is not None:
                    resp = pending["response"]
                    latency_ms = max(0.1, (pending["resp_time"] - pending["sent_time"]) * 1000.0)

                    is_valid, probe_status, msg = self.session_controller.validate_presence_probe(
                        student_id=student_id,
                        session_id=session_id,
                        epoch_index=current_epoch,
                        challenge_nonce=nonce,
                        signature=resp.get("signature", ""),
                        mac_address=resp.get("mac_address") or pending.get("mac_address"),
                        bssid=resp.get("bssid"),
                        ssid=resp.get("ssid"),
                        signal_strength_dbm=resp.get("signal_strength_dbm"),
                        response_latency_ms=latency_ms,
                        is_simulated=resp.get("is_simulated", True),
                        simulation_profile=resp.get("simulation_profile", "SIMULATED"),
                    )

                    if is_valid:
                        successful_count += 1
                    else:
                        failed_count += 1

                    epoch_results[student_id] = {
                        "valid": is_valid,
                        "status": probe_status,
                        "latency_ms": round(latency_ms, 2),
                        "message": msg,
                    }
                else:
                    # Timeout / Missed response
                    latency_ms = self.probe_timeout_sec * 1000.0
                    failed_count += 1
                    self.session_controller.record_missed_probe(
                        session_id=session_id,
                        student_id=student_id,
                        epoch_index=current_epoch,
                        reason=PROBE_STATUS_TIMEOUT,
                        latency_ms=latency_ms,
                    )
                    epoch_results[student_id] = {
                        "valid": False,
                        "status": PROBE_STATUS_TIMEOUT,
                        "latency_ms": round(latency_ms, 2),
                        "message": "Probe response timed out",
                    }

            logger.info(
                "Completed presence epoch %d: %d probed (%d valid, %d failed/timed out)",
                current_epoch,
                len(pending_epoch_probes),
                successful_count,
                failed_count,
            )

            return {
                "status": "COMPLETED",
                "session_id": session_id,
                "epoch_index": current_epoch,
                "probed_count": len(pending_epoch_probes),
                "successful_count": successful_count,
                "failed_count": failed_count,
                "results": epoch_results,
            }

    def on_probe_response(self, msg: Dict[str, Any]) -> None:
        """Callback invoked by ClientHandler worker thread when PROBE_RESP is received."""
        challenge_nonce = msg.get("challenge_nonce")
        if not challenge_nonce:
            logger.warning("Received PROBE_RESP without challenge_nonce")
            return

        with self._pending_lock:
            pending = self._pending_probes.get(challenge_nonce)
            if pending is not None:
                pending["response"] = msg
                pending["resp_time"] = time.time()
                pending["event"].set()
                logger.debug(
                    "Resolved pending probe for student '%s' (Nonce: %s)",
                    pending["student_id"],
                    challenge_nonce[:8],
                )
            else:
                logger.debug("Received PROBE_RESP for unknown or expired nonce: %s", challenge_nonce[:8])
