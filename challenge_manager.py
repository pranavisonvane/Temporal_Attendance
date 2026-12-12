"""Server-side challenge lifecycle and replay prevention manager."""

import logging
import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from ..common.crypto_utils import generate_challenge_nonce
from ..common.message_types import (
    REASON_CHALLENGE_ALREADY_USED,
    REASON_CHALLENGE_NOT_FOUND,
    REASON_DEVICE_MISMATCH,
    REASON_EXPIRED_CHALLENGE,
    REASON_INVALID_STUDENT,
    REASON_SESSION_MISMATCH,
)

logger = logging.getLogger("cnwat.server.challenge")


@dataclass
class ChallengeEntry:
    challenge_nonce: str
    student_id: str
    session_id: str
    mac_address: Optional[str]
    created_at: float
    expires_at: float
    is_used: bool = False


class ChallengeManager:
    """Tracks issued challenges, enforces TTL expiration, and rejects replayed or reused nonces."""

    def __init__(self, default_ttl_seconds: float = 30.0):
        self.default_ttl = default_ttl_seconds
        self._lock = threading.Lock()
        self._challenges: Dict[str, ChallengeEntry] = {}

    def create_challenge(
        self,
        student_id: str,
        session_id: str,
        mac_address: Optional[str] = None,
        ttl_seconds: Optional[float] = None,
    ) -> ChallengeEntry:
        """Generate and store an unpredictable, high-entropy challenge nonce bound to identity and session."""
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl
        now = time.time()
        nonce = generate_challenge_nonce()

        normalized_mac = mac_address.strip().upper() if mac_address else None

        entry = ChallengeEntry(
            challenge_nonce=nonce,
            student_id=student_id.strip(),
            session_id=session_id.strip(),
            mac_address=normalized_mac,
            created_at=now,
            expires_at=now + ttl,
            is_used=False,
        )

        with self._lock:
            self._challenges[nonce] = entry

        logger.info(
            "Issued challenge for student '%s' (Session: %s, TTL: %.1fs, Nonce: %s...)",
            student_id,
            session_id,
            ttl,
            nonce[:8],
        )
        return entry

    def validate_and_consume(
        self,
        challenge_nonce: str,
        student_id: str,
        session_id: str,
        mac_address: Optional[str] = None,
    ) -> Tuple[bool, str, Optional[ChallengeEntry]]:
        """Validate challenge state, enforce one-time usage, and check binding constraints.

        Returns (is_valid: bool, status_reason: str, entry: Optional[ChallengeEntry]).
        """
        now = time.time()
        with self._lock:
            entry = self._challenges.get(challenge_nonce)
            if not entry:
                logger.warning("Challenge validation failed: Nonce not found (%s...)", challenge_nonce[:8])
                return False, REASON_CHALLENGE_NOT_FOUND, None

            # 1. Replay prevention: Check if already consumed
            if entry.is_used:
                logger.warning(
                    "Replay attack rejected: challenge nonce %s... already consumed for student '%s'",
                    challenge_nonce[:8],
                    entry.student_id,
                )
                return False, REASON_CHALLENGE_ALREADY_USED, entry

            # 2. Expiration check
            if now > entry.expires_at:
                logger.warning(
                    "Expired challenge rejected: nonce %s... expired %.2fs ago",
                    challenge_nonce[:8],
                    now - entry.expires_at,
                )
                return False, REASON_EXPIRED_CHALLENGE, entry

            # 3. Binding check: Student ID
            if entry.student_id != student_id.strip():
                logger.warning(
                    "Binding mismatch: challenge issued for '%s' but presented by '%s'",
                    entry.student_id,
                    student_id,
                )
                return False, REASON_INVALID_STUDENT, entry

            # 4. Binding check: Session ID
            if entry.session_id != session_id.strip():
                logger.warning(
                    "Binding mismatch: challenge issued for session '%s' but presented for '%s'",
                    entry.session_id,
                    session_id,
                )
                return False, REASON_SESSION_MISMATCH, entry

            # 5. Binding check: Device MAC (if bound during issuance)
            if entry.mac_address and mac_address:
                if entry.mac_address.upper() != mac_address.strip().upper():
                    logger.warning(
                        "Binding mismatch: challenge bound to MAC '%s' but presented by '%s'",
                        entry.mac_address,
                        mac_address,
                    )
                    return False, REASON_DEVICE_MISMATCH, entry

            # Mark consumed immediately (one-time use)
            entry.is_used = True

        logger.info("Challenge %s... successfully verified and consumed for student '%s'", challenge_nonce[:8], student_id)
        return True, "OK", entry

    def cleanup_expired(self) -> int:
        """Remove entries that expired more than 5 minutes ago."""
        threshold = time.time() - 300.0
        with self._lock:
            to_delete = [n for n, e in self._challenges.items() if e.expires_at < threshold]
            for n in to_delete:
                del self._challenges[n]
            return len(to_delete)
