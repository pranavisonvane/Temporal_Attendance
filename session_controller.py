"""Session Controller and Attendance Validation Module for CNWAT Teacher Server."""

import datetime
import logging
from typing import Any, Dict, Optional, Tuple

from ..common.crypto_utils import verify_auth_hmac
from ..common.message_types import (
    REASON_CANTEEN_AP_REJECTED,
    REASON_CHALLENGE_ALREADY_USED,
    REASON_CHALLENGE_NOT_FOUND,
    REASON_DEVICE_MISMATCH,
    REASON_DUPLICATE_ATTENDANCE,
    REASON_EXPIRED_CHALLENGE,
    REASON_INVALID_SIGNATURE,
    REASON_INVALID_STUDENT,
    REASON_LIBRARY_AP_REJECTED,
    REASON_REPLAY_ATTACK,
    REASON_SESSION_MISMATCH,
    REASON_SESSION_NOT_ACTIVE,
    REASON_SESSION_NOT_FOUND,
    REASON_UNKNOWN_AP,
    REASON_UNTRUSTED_DEVICE,
    REASON_WRONG_CLASSROOM_AP,
)
from .challenge_manager import ChallengeManager
from .db.db_manager import DatabaseManager
from .db.models import AttendanceRecord, AttendanceSession, WifiPresenceEvidence
from .db.repositories import (
    AccessPointRepository,
    AttendanceRepository,
    ClassroomRepository,
    SessionRepository,
    StudentRepository,
)

logger = logging.getLogger("cnwat.server.session")


class SessionController:
    """Controls lecture attendance sessions and enforces presence validation."""

    def __init__(self, db: DatabaseManager, challenge_ttl_seconds: float = 30.0):
        self.db = db
        self.session_repo = SessionRepository(db)
        self.classroom_repo = ClassroomRepository(db)
        self.ap_repo = AccessPointRepository(db)
        self.student_repo = StudentRepository(db)
        self.attendance_repo = AttendanceRepository(db)
        self.challenge_manager = ChallengeManager(default_ttl_seconds=challenge_ttl_seconds)

        self._active_session_id: Optional[str] = None
        self.presence_engine: Optional[Any] = None
        self._sync_active_session()

    def attach_presence_engine(self, engine: Any) -> None:
        """Attach a periodic presence engine to this session controller."""
        self.presence_engine = engine

    def set_epoch_interval(self, session_id: str, interval_sec: int) -> bool:
        """Update presence-check interval for a session."""
        ok = self.session_repo.update_interval(session_id, interval_sec)
        if ok and self.presence_engine:
            self.presence_engine.set_interval(interval_sec)
        return ok

    def _sync_active_session(self) -> None:
        """Find if any session is already marked ACTIVE in DB."""
        sessions = self.session_repo.list_all()
        for s in sessions:
            if s.status == "ACTIVE":
                self._active_session_id = s.session_id
                logger.info("Synchronized active session: %s", s.session_id)
                break

    def create_session(
        self,
        session_id: str,
        subject_code: str,
        classroom_id: str,
        target_bssid: Optional[str] = None,
        epoch_interval_sec: int = 60,
    ) -> AttendanceSession:
        """Create a new lecture session.

        If target_bssid is not explicitly given, automatically maps the primary
        access point configured for the specified classroom.
        """
        classroom = self.classroom_repo.get_by_id(classroom_id)
        if not classroom:
            raise ValueError(f"Classroom '{classroom_id}' does not exist.")

        if not target_bssid:
            aps = self.ap_repo.get_by_classroom(classroom_id)
            if aps:
                target_bssid = aps[0].bssid
                logger.info("Auto-mapped primary AP '%s' (%s) to classroom '%s'", aps[0].ap_name, target_bssid, classroom_id)

        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        session = AttendanceSession(
            session_id=session_id,
            subject_code=subject_code,
            classroom_id=classroom_id,
            target_bssid=target_bssid,
            start_time=now_str,
            epoch_interval_sec=epoch_interval_sec,
            status="CREATED",
        )
        self.session_repo.create(session)
        logger.info("Created attendance session '%s' for subject '%s' in '%s'", session_id, subject_code, classroom_id)
        return session

    def start_session(self, session_id: str) -> bool:
        """Activate a session to begin accepting student attendance."""
        session = self.session_repo.get_by_id(session_id)
        if not session:
            logger.warning("Cannot start non-existent session '%s'", session_id)
            return False

        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.session_repo.update_status(session_id, "ACTIVE")
        self._active_session_id = session_id
        logger.info("Session '%s' is now ACTIVE.", session_id)
        if self.presence_engine:
            self.presence_engine.start()
        return True

    def pause_session(self, session_id: str) -> bool:
        """Temporarily pause a session (rejects new check-ins)."""
        ok = self.session_repo.update_status(session_id, "PAUSED")
        if ok and self._active_session_id == session_id:
            self._active_session_id = None
        if self.presence_engine:
            self.presence_engine.stop()
        logger.info("Session '%s' status updated to PAUSED.", session_id)
        return ok

    def end_session(self, session_id: str) -> bool:
        """Conclude a lecture session and record final timestamp."""
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ok = self.session_repo.update_status(session_id, "ENDED", end_time=now_str)
        if ok and self._active_session_id == session_id:
            self._active_session_id = None
        if self.presence_engine:
            self.presence_engine.stop()
        logger.info("Session '%s' concluded (status: ENDED).", session_id)
        return ok

    def get_active_session(self) -> Optional[AttendanceSession]:
        """Return the currently active session, or None."""
        if not self._active_session_id:
            return None
        return self.session_repo.get_by_id(self._active_session_id)

    def is_session_active(self, session_id: str) -> bool:
        session = self.session_repo.get_by_id(session_id)
        return session is not None and session.status == "ACTIVE"

    def create_auth_challenge(
        self,
        student_id: str,
        session_id: Optional[str] = None,
        mac_address: Optional[str] = None,
        ttl_seconds: Optional[float] = None,
        allow_existing: bool = False,
    ) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """Issue an unpredictable cryptographic challenge bound to student, session, and optional device.

        Returns (success: bool, status_code: str, payload: Optional[dict]).
        """
        target_session_id = session_id or self._active_session_id
        if not target_session_id:
            logger.warning("Challenge request rejected: no session ID provided and no active session.")
            return False, REASON_SESSION_NOT_FOUND, None

        session = self.session_repo.get_by_id(target_session_id)
        if not session:
            logger.warning("Challenge request rejected: session '%s' does not exist.", target_session_id)
            return False, REASON_SESSION_NOT_FOUND, None

        if session.status != "ACTIVE":
            logger.warning("Challenge request rejected: session '%s' is not active (Status: %s).", target_session_id, session.status)
            return False, REASON_SESSION_NOT_ACTIVE, None

        student = self.student_repo.get_by_id(student_id)
        if not student:
            logger.warning("Challenge request rejected: student '%s' is not registered.", student_id)
            return False, REASON_INVALID_STUDENT, None

        if mac_address:
            devices = self.student_repo.get_devices_for_student(student_id)
            if devices:
                matching = [d for d in devices if d.mac_address.upper() == mac_address.strip().upper()]
                if not matching or not matching[0].is_trusted:
                    logger.warning("Challenge request rejected: device MAC '%s' untrusted for student '%s'.", mac_address, student_id)
                    return False, REASON_UNTRUSTED_DEVICE, None

        if not allow_existing:
            existing_record = self.attendance_repo.get_record(target_session_id, student_id)
            if existing_record and existing_record.auth_status == "AUTHENTICATED":
                logger.warning("Challenge request rejected: student '%s' already recorded in '%s'.", student_id, target_session_id)
                return False, REASON_DUPLICATE_ATTENDANCE, None

        entry = self.challenge_manager.create_challenge(
            student_id=student_id,
            session_id=target_session_id,
            mac_address=mac_address,
            ttl_seconds=ttl_seconds,
        )

        challenge_payload = {
            "challenge_nonce": entry.challenge_nonce,
            "session_id": entry.session_id,
            "student_id": entry.student_id,
            "expires_in": entry.expires_at - entry.created_at,
            "expires_at": entry.expires_at,
        }
        return True, "CHALLENGE_ISSUED", challenge_payload

    def validate_auth_response(
        self,
        student_id: str,
        session_id: str,
        challenge_nonce: str,
        signature: str,
        mac_address: Optional[str] = None,
        bssid: Optional[str] = None,
        ssid: Optional[str] = None,
        signal_strength_dbm: Optional[float] = None,
        is_simulated: bool = True,
        simulation_profile: str = "SIMULATED",
    ) -> Tuple[bool, str, str]:
        """Verify HMAC challenge response, enforce one-time usage, check physical location, and record attendance."""
        student = self.student_repo.get_by_id(student_id)
        if not student:
            logger.warning("Auth response rejected: student '%s' not registered.", student_id)
            return False, REASON_INVALID_STUDENT, f"Student '{student_id}' is not registered."

        # 1. Validate challenge state (one-time usage, expiration, session/student/device binding)
        ok, reason, entry = self.challenge_manager.validate_and_consume(
            challenge_nonce=challenge_nonce,
            student_id=student_id,
            session_id=session_id,
            mac_address=mac_address,
        )
        if not ok:
            return False, reason, f"Challenge validation failed: {reason}"

        # 2. Verify HMAC-SHA256 signature using student's secret_key (never sent over network)
        is_sig_valid = verify_auth_hmac(
            secret_key=student.secret_key,
            student_id=student_id,
            session_id=session_id,
            mac_address=mac_address,
            challenge_nonce=challenge_nonce,
            provided_signature=signature,
        )
        if not is_sig_valid:
            logger.warning("Cryptographic verification failed: invalid HMAC signature from student '%s'", student_id)
            return (
                False,
                REASON_INVALID_SIGNATURE,
                "HMAC-SHA256 signature verification failed (incorrect secret or tampered payload)",
            )

        # 3. Location and attendance verification
        return self.validate_and_record_attendance(
            student_id=student_id,
            session_id=session_id,
            mac_address=mac_address,
            bssid=bssid,
            ssid=ssid,
            signal_strength_dbm=signal_strength_dbm,
            is_simulated=is_simulated,
            simulation_profile=simulation_profile,
        )

    def validate_and_record_attendance(
        self,
        student_id: str,
        session_id: Optional[str] = None,
        mac_address: Optional[str] = None,
        bssid: Optional[str] = None,
        ssid: Optional[str] = None,
        signal_strength_dbm: Optional[float] = None,
        is_simulated: bool = True,
        simulation_profile: str = "SIMULATED",
        enforce_device_registration: bool = False,
    ) -> Tuple[bool, str, str]:
        """Validate an attendance attempt against the active session and classroom AP.

        Returns: (is_approved: bool, rejection_reason_or_status: str, detail_message: str)
        """
        # 1. Resolve Target Session
        target_session_id = session_id or self._active_session_id
        if not target_session_id:
            logger.warning("Attendance attempt rejected: no session ID provided and no active session.")
            return False, REASON_SESSION_NOT_FOUND, "No active attendance session found"

        session = self.session_repo.get_by_id(target_session_id)
        if not session:
            logger.warning("Attendance attempt rejected: session '%s' does not exist.", target_session_id)
            return False, REASON_SESSION_NOT_FOUND, f"Session '{target_session_id}' not found"

        # 2. Check Session Status
        if session.status != "ACTIVE":
            logger.warning("Attendance attempt rejected: session '%s' is in state '%s'.", target_session_id, session.status)
            return False, REASON_SESSION_NOT_ACTIVE, f"Session '{target_session_id}' is not active (Status: {session.status})"

        # 3. Check Student Registration
        student = self.student_repo.get_by_id(student_id)
        if not student:
            logger.warning("Attendance attempt rejected: student '%s' is not registered.", student_id)
            return False, REASON_INVALID_STUDENT, f"Student '{student_id}' is not registered in the system"

        # 4. Check Registered Devices (if enforced or if device MAC provided)
        if mac_address:
            devices = self.student_repo.get_devices_for_student(student_id)
            if enforce_device_registration or devices:
                matching = [d for d in devices if d.mac_address.upper() == mac_address.upper()]
                if not matching or not matching[0].is_trusted:
                    logger.warning("Attendance attempt rejected: device MAC '%s' not trusted for '%s'.", mac_address, student_id)
                    return False, REASON_UNTRUSTED_DEVICE, f"Device MAC '{mac_address}' is untrusted or unregistered for student '{student_id}'"

        # 5. Prevent Duplicate Attendance Record
        existing_record = self.attendance_repo.get_record(target_session_id, student_id)
        if existing_record and existing_record.auth_status == "AUTHENTICATED":
            logger.warning("Duplicate attendance rejected: student '%s' already recorded in '%s'.", student_id, target_session_id)
            return False, REASON_DUPLICATE_ATTENDANCE, f"Attendance already recorded for student '{student_id}' in this session"

        # 6. Check Access Point & BSSID Verification
        if not bssid:
            logger.warning("Attendance attempt rejected: missing BSSID.")
            return False, REASON_UNKNOWN_AP, "Missing Wi-Fi BSSID information"

        ap = self.ap_repo.get_by_bssid(bssid)
        if not ap:
            logger.warning("Attendance attempt rejected: unknown campus BSSID '%s'.", bssid)
            return False, REASON_UNKNOWN_AP, f"Unrecognized campus access point BSSID: {bssid}"

        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Specific Check: Canteen AP (out of classroom)
        if ap.ap_name == "AP-CANTEEN" or (not ap.is_authorized_classroom and "CANTEEN" in ap.ap_name.upper()):
            self._log_evidence(
                session_id=target_session_id,
                student_id=student_id,
                bssid=bssid,
                ssid=ssid or ap.ssid,
                signal_strength=signal_strength_dbm,
                matched=False,
                is_simulated=is_simulated,
                profile=simulation_profile,
                status="CANTEEN_MISMATCH",
            )
            logger.warning("Attendance rejected for '%s': connected to Canteen AP (%s).", student_id, bssid)
            return False, REASON_CANTEEN_AP_REJECTED, "Connection rejected: connected to Campus Canteen AP outside classroom"

        # Specific Check: Library AP (out of classroom)
        if ap.ap_name == "AP-LIBRARY" or (not ap.is_authorized_classroom and "LIBRARY" in ap.ap_name.upper()):
            self._log_evidence(
                session_id=target_session_id,
                student_id=student_id,
                bssid=bssid,
                ssid=ssid or ap.ssid,
                signal_strength=signal_strength_dbm,
                matched=False,
                is_simulated=is_simulated,
                profile=simulation_profile,
                status="LIBRARY_MISMATCH",
            )
            logger.warning("Attendance rejected for '%s': connected to Library AP (%s).", student_id, bssid)
            return False, REASON_LIBRARY_AP_REJECTED, "Connection rejected: connected to Central Library AP outside classroom"

        # Check Classroom Mapping: Does AP belong to the session's classroom?
        if ap.classroom_id != session.classroom_id:
            self._log_evidence(
                session_id=target_session_id,
                student_id=student_id,
                bssid=bssid,
                ssid=ssid or ap.ssid,
                signal_strength=signal_strength_dbm,
                matched=False,
                is_simulated=is_simulated,
                profile=simulation_profile,
                status="WRONG_CLASSROOM_MISMATCH",
            )
            logger.warning("Attendance rejected for '%s': connected to '%s' (%s), expected classroom '%s'.", student_id, ap.ap_name, ap.classroom_id, session.classroom_id)
            return False, REASON_WRONG_CLASSROOM_AP, f"Connected to AP in {ap.classroom_id or 'non-classroom area'}; session requires classroom {session.classroom_id}"

        # 7. Verification Succeeded! Record Attendance & Telemetry
        self.attendance_repo.get_or_create_record(target_session_id, student_id, first_seen=now_str)
        self.attendance_repo.update_record_evidence(
            target_session_id,
            student_id,
            auth_status="AUTHENTICATED",
            last_seen=now_str,
            total_epochs_evaluated=1,
            successful_presence_count=1,
            bssid_match_count=1,
            final_status="PRESENT",
        )

        self._log_evidence(
            session_id=target_session_id,
            student_id=student_id,
            bssid=bssid,
            ssid=ssid or ap.ssid,
            signal_strength=signal_strength_dbm,
            matched=True,
            is_simulated=is_simulated,
            profile=simulation_profile,
            status="VALID",
        )

        logger.info("Attendance approved for student '%s' in session '%s' (BSSID: %s / %s).", student_id, target_session_id, bssid, ap.ap_name)
        return True, "APPROVED", f"Attendance validated for {student.full_name} in {session.classroom_id}"

    def _log_evidence(
        self,
        session_id: str,
        student_id: str,
        bssid: str,
        ssid: str,
        signal_strength: Optional[float],
        matched: bool,
        is_simulated: bool,
        profile: str,
        status: str,
    ) -> None:
        """Helper to log presence evidence with explicit SIMULATED label."""
        self.attendance_repo.record_wifi_evidence(
            WifiPresenceEvidence(
                session_id=session_id,
                student_id=student_id,
                epoch_index=0,
                observed_bssid=bssid,
                observed_ssid=ssid,
                signal_strength_dbm=signal_strength or -50.0,
                is_bssid_matched=matched,
                is_simulated=is_simulated,
                simulation_profile=profile if is_simulated else "REAL_WINDOWS_WIFI",
                response_latency_ms=10.0,
                probe_status=status,
            )
        )

    def validate_presence_probe(
        self,
        student_id: str,
        session_id: str,
        epoch_index: int,
        challenge_nonce: str,
        signature: str,
        mac_address: Optional[str] = None,
        bssid: Optional[str] = None,
        ssid: Optional[str] = None,
        signal_strength_dbm: Optional[float] = None,
        response_latency_ms: float = 0.0,
        is_simulated: bool = True,
        simulation_profile: str = "SIMULATED",
    ) -> Tuple[bool, str, str]:
        """Validate recurring presence challenge response for an active session.

        Enforces:
        1. Active session status
        2. Registered student status
        3. Challenge nonce valid, unexpired, bound, and unused
        4. Valid HMAC-SHA256 signature using student secret key
        5. Access Point BSSID validation against assigned classroom

        Returns (is_approved: bool, status_code: str, message: str).
        """
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # 1. Resolve and verify active session
        session = self.session_repo.get_by_id(session_id)
        if not session or session.status != "ACTIVE":
            logger.warning("Presence probe rejected: session '%s' is not ACTIVE", session_id)
            return False, REASON_SESSION_NOT_ACTIVE, f"Session '{session_id}' is not active"

        # 2. Check Student
        student = self.student_repo.get_by_id(student_id)
        if not student:
            logger.warning("Presence probe rejected: student '%s' not registered", student_id)
            return False, REASON_INVALID_STUDENT, f"Student '{student_id}' not found"

        # 3. Validate and consume challenge nonce
        ok_nonce, reason_nonce, entry = self.challenge_manager.validate_and_consume(
            challenge_nonce=challenge_nonce,
            student_id=student_id,
            session_id=session_id,
            mac_address=mac_address,
        )
        if not ok_nonce:
            self._record_probe_failure(
                session_id=session_id,
                student_id=student_id,
                epoch_index=epoch_index,
                bssid=bssid or "UNKNOWN",
                ssid=ssid or "UNKNOWN",
                signal_strength=signal_strength_dbm,
                latency_ms=response_latency_ms,
                reason=reason_nonce,
                profile=simulation_profile,
                is_simulated=is_simulated,
            )
            return False, reason_nonce, f"Challenge validation failed: {reason_nonce}"

        # 4. Verify HMAC-SHA256 signature
        is_sig_valid = verify_auth_hmac(
            secret_key=student.secret_key,
            student_id=student_id,
            session_id=session_id,
            mac_address=mac_address,
            challenge_nonce=challenge_nonce,
            provided_signature=signature,
        )
        if not is_sig_valid:
            logger.warning("Presence probe failed: invalid HMAC signature for '%s'", student_id)
            self._record_probe_failure(
                session_id=session_id,
                student_id=student_id,
                epoch_index=epoch_index,
                bssid=bssid or "UNKNOWN",
                ssid=ssid or "UNKNOWN",
                signal_strength=signal_strength_dbm,
                latency_ms=response_latency_ms,
                reason=REASON_INVALID_SIGNATURE,
                profile=simulation_profile,
                is_simulated=is_simulated,
            )
            return False, REASON_INVALID_SIGNATURE, "Invalid cryptographic HMAC signature"

        # 5. Check Wi-Fi Access Point Evidence
        if not bssid:
            self._record_probe_failure(
                session_id=session_id,
                student_id=student_id,
                epoch_index=epoch_index,
                bssid="UNKNOWN",
                ssid="UNKNOWN",
                signal_strength=signal_strength_dbm,
                latency_ms=response_latency_ms,
                reason=REASON_UNKNOWN_AP,
                profile=simulation_profile,
                is_simulated=is_simulated,
            )
            return False, REASON_UNKNOWN_AP, "Missing Wi-Fi BSSID information"

        ap = self.ap_repo.get_by_bssid(bssid)
        if not ap:
            self._record_probe_failure(
                session_id=session_id,
                student_id=student_id,
                epoch_index=epoch_index,
                bssid=bssid,
                ssid=ssid or "UNKNOWN",
                signal_strength=signal_strength_dbm,
                latency_ms=response_latency_ms,
                reason=REASON_UNKNOWN_AP,
                profile=simulation_profile,
                is_simulated=is_simulated,
            )
            return False, REASON_UNKNOWN_AP, f"Unrecognized campus access point BSSID: {bssid}"

        # Canteen AP check
        if ap.ap_name == "AP-CANTEEN" or (not ap.is_authorized_classroom and "CANTEEN" in ap.ap_name.upper()):
            self._record_probe_failure(
                session_id=session_id,
                student_id=student_id,
                epoch_index=epoch_index,
                bssid=bssid,
                ssid=ssid or ap.ssid,
                signal_strength=signal_strength_dbm,
                latency_ms=response_latency_ms,
                reason="CANTEEN_MISMATCH",
                profile=simulation_profile,
                is_simulated=is_simulated,
                is_bssid_mismatch=True,
            )
            return False, REASON_CANTEEN_AP_REJECTED, "Student connected to Canteen AP outside classroom"

        # Library AP check
        if ap.ap_name == "AP-LIBRARY" or (not ap.is_authorized_classroom and "LIBRARY" in ap.ap_name.upper()):
            self._record_probe_failure(
                session_id=session_id,
                student_id=student_id,
                epoch_index=epoch_index,
                bssid=bssid,
                ssid=ssid or ap.ssid,
                signal_strength=signal_strength_dbm,
                latency_ms=response_latency_ms,
                reason="LIBRARY_MISMATCH",
                profile=simulation_profile,
                is_simulated=is_simulated,
                is_bssid_mismatch=True,
            )
            return False, REASON_LIBRARY_AP_REJECTED, "Student connected to Library AP outside classroom"

        # Classroom match check
        if ap.classroom_id != session.classroom_id:
            self._record_probe_failure(
                session_id=session_id,
                student_id=student_id,
                epoch_index=epoch_index,
                bssid=bssid,
                ssid=ssid or ap.ssid,
                signal_strength=signal_strength_dbm,
                latency_ms=response_latency_ms,
                reason="WRONG_CLASSROOM_MISMATCH",
                profile=simulation_profile,
                is_simulated=is_simulated,
                is_bssid_mismatch=True,
            )
            return False, REASON_WRONG_CLASSROOM_AP, f"Connected to AP in {ap.classroom_id}; expected {session.classroom_id}"

        # 6. Success: Both HMAC and Classroom AP valid!
        self._record_probe_success(
            session_id=session_id,
            student_id=student_id,
            epoch_index=epoch_index,
            bssid=bssid,
            ssid=ssid or ap.ssid,
            signal_strength=signal_strength_dbm,
            latency_ms=response_latency_ms,
            profile=simulation_profile,
        )
        return True, "VALID", f"Presence confirmed for student {student_id} in {session.classroom_id}"

    def record_missed_probe(
        self,
        session_id: str,
        student_id: str,
        epoch_index: int,
        reason: str = "TIMEOUT",
        latency_ms: float = 0.0,
    ) -> None:
        """Record missed response or timeout without falsely claiming physical permanent absence."""
        self._record_probe_failure(
            session_id=session_id,
            student_id=student_id,
            epoch_index=epoch_index,
            bssid="UNKNOWN",
            ssid="UNKNOWN",
            signal_strength=0.0,
            latency_ms=latency_ms,
            reason=reason,
            profile="SIMULATED:MISSED",
            is_bssid_mismatch=False,
        )

    @staticmethod
    def _evaluate_attendance_status(successful: int, total: int) -> str:
        """Calculate temporal attendance classification from epoch ratio."""
        if total <= 0:
            return "ABSENT"
        ratio = successful / total
        if ratio >= 0.75:
            return "PRESENT"
        if ratio >= 0.40:
            return "PARTIAL"
        return "ABSENT"

    def _record_probe_failure(
        self,
        session_id: str,
        student_id: str,
        epoch_index: int,
        bssid: str,
        ssid: str,
        signal_strength: Optional[float],
        latency_ms: float,
        reason: str,
        profile: str,
        is_bssid_mismatch: bool = False,
        is_simulated: bool = True,
    ) -> None:
        """Record evidence and update attendance counters for a failed check."""
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sim_profile = (profile if profile.startswith("SIMULATED") else f"SIMULATED:{profile}") if is_simulated else "REAL_WINDOWS_WIFI"
        self.attendance_repo.record_wifi_evidence(
            WifiPresenceEvidence(
                session_id=session_id,
                student_id=student_id,
                epoch_index=epoch_index,
                observed_bssid=bssid,
                observed_ssid=ssid,
                signal_strength_dbm=signal_strength or -50.0,
                is_bssid_matched=False,
                is_simulated=is_simulated,
                simulation_profile=sim_profile,
                response_latency_ms=latency_ms,
                probe_status=reason,
            )
        )
        record = self.attendance_repo.get_or_create_record(session_id, student_id, first_seen=now_str)
        new_total = record.total_epochs_evaluated + 1
        new_missed = record.missed_presence_count + 1
        new_bssid_mismatch = record.bssid_mismatch_count + (1 if is_bssid_mismatch else 0)
        new_status = self._evaluate_attendance_status(record.successful_presence_count, new_total)
        self.attendance_repo.update_record_evidence(
            session_id,
            student_id,
            total_epochs_evaluated=new_total,
            missed_presence_count=new_missed,
            bssid_mismatch_count=new_bssid_mismatch,
            final_status=new_status,
        )

    def _record_probe_success(
        self,
        session_id: str,
        student_id: str,
        epoch_index: int,
        bssid: str,
        ssid: str,
        signal_strength: Optional[float],
        latency_ms: float,
        profile: str,
        is_simulated: bool = True,
    ) -> None:
        """Record evidence and update attendance counters for a successful check."""
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sim_profile = (profile if profile.startswith("SIMULATED") else f"SIMULATED:{profile}") if is_simulated else "REAL_WINDOWS_WIFI"
        self.attendance_repo.record_wifi_evidence(
            WifiPresenceEvidence(
                session_id=session_id,
                student_id=student_id,
                epoch_index=epoch_index,
                observed_bssid=bssid,
                observed_ssid=ssid,
                signal_strength_dbm=signal_strength or -50.0,
                is_bssid_matched=True,
                is_simulated=is_simulated,
                simulation_profile=sim_profile,
                response_latency_ms=latency_ms,
                probe_status="VALID",
            )
        )
        record = self.attendance_repo.get_or_create_record(session_id, student_id, first_seen=now_str)
        new_total = record.total_epochs_evaluated + 1
        new_success = record.successful_presence_count + 1
        new_bssid_match = record.bssid_match_count + 1
        old_avg = record.avg_response_latency_ms or 0.0
        new_avg = ((old_avg * record.total_epochs_evaluated) + latency_ms) / new_total

        new_status = self._evaluate_attendance_status(new_success, new_total)
        self.attendance_repo.update_record_evidence(
            session_id,
            student_id,
            total_epochs_evaluated=new_total,
            successful_presence_count=new_success,
            bssid_match_count=new_bssid_match,
            avg_response_latency_ms=round(new_avg, 2),
            last_seen=now_str,
            final_status=new_status,
        )

