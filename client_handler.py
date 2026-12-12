"""Thread-per-client communication handler for CNWAT Server."""

import logging
import socket
import threading
import time
from typing import TYPE_CHECKING, Any, Dict, Optional

from ..common.message_types import (
    MSG_AUTH_ACK,
    MSG_AUTH_CHALLENGE,
    MSG_AUTH_NACK,
    MSG_AUTH_RESP,
    MSG_CHALLENGE_REQ,
    MSG_DISCONNECT_ACK,
    MSG_DISCONNECT_REQ,
    MSG_ERROR,
    MSG_JOIN_ACK,
    MSG_JOIN_NACK,
    MSG_JOIN_REQ,
    MSG_PROBE_ACK,
    MSG_PROBE_REQ,
    MSG_PROBE_RESP,
)
from ..common.protocol import recv_framed_message, send_framed_message

if TYPE_CHECKING:
    from .server_core import CNWATServer

logger = logging.getLogger("cnwat.server.handler")


class ClientHandler(threading.Thread):
    """Worker thread managing framed TCP socket lifecycle for a single connected client."""

    def __init__(
        self,
        server: "CNWATServer",
        client_sock: socket.socket,
        client_addr: tuple,
        handler_id: str,
    ):
        super().__init__(name=f"Handler-{handler_id}", daemon=True)
        self.server = server
        self.sock = client_sock
        self.addr = client_addr
        self.handler_id = handler_id
        self.student_id: Optional[str] = None
        self.mac_address: Optional[str] = None
        self.connected_at = time.time()
        self.is_running = True
        self.is_graceful_exit = False
        self._send_lock = threading.Lock()

    def send_probe(self, probe_payload: Dict[str, Any]) -> bool:
        """Thread-safe transmission of probe challenge request to client."""
        with self._send_lock:
            return send_framed_message(self.sock, probe_payload)

    def run(self) -> None:
        """Main receive loop for the client."""
        logger.info("[%s] Handler thread started for %s:%d", self.handler_id, self.addr[0], self.addr[1])
        try:
            while self.is_running and self.server.is_running:
                msg = recv_framed_message(self.sock)
                if msg is None:
                    # Remote peer closed socket or network dropped abruptly
                    if not self.is_graceful_exit:
                        logger.warning(
                            "[%s] Peer closed connection abruptly or network dropped (Student: %s, Addr: %s:%d)",
                            self.handler_id,
                            self.student_id or "UNREGISTERED",
                            self.addr[0],
                            self.addr[1],
                        )
                    break

                self._dispatch_message(msg)

        except Exception as err:
            logger.error("[%s] Unexpected exception in client handler: %s", self.handler_id, err, exc_info=True)
        finally:
            self._cleanup()

    def _dispatch_message(self, msg: Dict[str, Any]) -> None:
        """Process incoming framed message according to its type."""
        msg_type = msg.get("type")
        logger.debug("[%s] Received message type: %s", self.handler_id, msg_type)

        if msg_type == MSG_JOIN_REQ:
            self._handle_join_req(msg)
        elif msg_type == MSG_CHALLENGE_REQ:
            self._handle_challenge_req(msg)
        elif msg_type == MSG_AUTH_RESP:
            self._handle_auth_resp(msg)
        elif msg_type == MSG_PROBE_RESP:
            self._handle_probe_resp(msg)
        elif msg_type == MSG_DISCONNECT_REQ:
            self._handle_disconnect_req(msg)
        else:
            logger.warning("[%s] Unknown message type: %s", self.handler_id, msg_type)
            with self._send_lock:
                send_framed_message(
                    self.sock,
                    {"type": MSG_ERROR, "error_code": "UNKNOWN_MSG_TYPE", "message": f"Unsupported type: {msg_type}"},
                )

    def _handle_probe_resp(self, msg: Dict[str, Any]) -> None:
        """Process incoming presence probe response from client."""
        logger.debug("[%s] Received PROBE_RESP for student '%s'", self.handler_id, msg.get("student_id"))
        engine = getattr(self.server, "presence_engine", None)
        if engine is not None:
            engine.on_probe_response(msg)
        else:
            logger.warning("[%s] PROBE_RESP received but no presence engine configured on server", self.handler_id)


    def _handle_join_req(self, msg: Dict[str, Any]) -> None:
        """Process client registration request."""
        student_id = msg.get("student_id")
        client_name = msg.get("client_name", "Anonymous")

        if not student_id or not isinstance(student_id, str):
            logger.warning("[%s] JOIN_REQ rejected: missing or invalid student_id", self.handler_id)
            send_framed_message(
                self.sock,
                {
                    "type": MSG_JOIN_NACK,
                    "reason": "Missing or invalid student_id",
                    "timestamp": time.time(),
                },
            )
            return

        # If server has an active session controller, enforce attendance validation rules
        if getattr(self.server, "session_controller", None) is not None:
            if msg.get("signature") and msg.get("challenge_nonce"):
                is_approved, rejection_code, detail_msg = self.server.session_controller.validate_auth_response(
                    student_id=student_id,
                    session_id=msg.get("session_id") or "",
                    challenge_nonce=msg.get("challenge_nonce"),
                    signature=msg.get("signature"),
                    mac_address=msg.get("mac_address"),
                    bssid=msg.get("bssid"),
                    ssid=msg.get("ssid"),
                    signal_strength_dbm=msg.get("signal_strength_dbm"),
                    is_simulated=msg.get("is_simulated", True),
                    simulation_profile=msg.get("simulation_profile", "SIMULATED"),
                )
            else:
                is_approved, rejection_code, detail_msg = self.server.session_controller.validate_and_record_attendance(
                    student_id=student_id,
                    session_id=msg.get("session_id"),
                    mac_address=msg.get("mac_address"),
                    bssid=msg.get("bssid"),
                    ssid=msg.get("ssid"),
                    signal_strength_dbm=msg.get("signal_strength_dbm"),
                    is_simulated=msg.get("is_simulated", True),
                    simulation_profile=msg.get("simulation_profile", "SIMULATED"),
                )
            if not is_approved:
                send_framed_message(
                    self.sock,
                    {
                        "type": MSG_JOIN_NACK,
                        "reason": rejection_code,
                        "message": detail_msg,
                        "timestamp": time.time(),
                    },
                )
                logger.warning("[%s] Attendance rejected for '%s': [%s] %s", self.handler_id, student_id, rejection_code, detail_msg)
                return

        success, reason = self.server.register_client(self, student_id, client_name)
        if success:
            self.student_id = student_id
            self.mac_address = msg.get("mac_address")
            response = {
                "type": MSG_JOIN_ACK,
                "status": "ACCEPTED",
                "assigned_id": self.handler_id,
                "student_id": self.student_id,
                "session_id": msg.get("session_id"),
                "server_time": time.time(),
                "message": f"Welcome {student_id}, attendance validated and connection established.",
            }
            send_framed_message(self.sock, response)
            logger.info(
                "[%s] Successfully registered student '%s' from %s:%d",
                self.handler_id,
                self.student_id,
                self.addr[0],
                self.addr[1],
            )
        else:
            send_framed_message(
                self.sock,
                {
                    "type": MSG_JOIN_NACK,
                    "reason": reason,
                    "timestamp": time.time(),
                },
            )
            logger.warning("[%s] Registration rejected for '%s': %s", self.handler_id, student_id, reason)

    def _handle_challenge_req(self, msg: Dict[str, Any]) -> None:
        """Process cryptographic challenge request."""
        student_id = msg.get("student_id")
        session_id = msg.get("session_id")
        mac_address = msg.get("mac_address")
        ttl_seconds = msg.get("ttl_seconds")

        if not student_id or not isinstance(student_id, str):
            logger.warning("[%s] CHALLENGE_REQ rejected: missing or invalid student_id", self.handler_id)
            send_framed_message(
                self.sock,
                {
                    "type": MSG_AUTH_NACK,
                    "reason": "Missing or invalid student_id",
                    "timestamp": time.time(),
                },
            )
            return

        controller = getattr(self.server, "session_controller", None)
        if controller is not None:
            ok, status_code, payload = controller.create_auth_challenge(
                student_id=student_id,
                session_id=session_id,
                mac_address=mac_address,
                ttl_seconds=ttl_seconds,
            )
            if ok and payload:
                send_framed_message(
                    self.sock,
                    {
                        "type": MSG_AUTH_CHALLENGE,
                        "status": "CHALLENGE_ISSUED",
                        "challenge_nonce": payload["challenge_nonce"],
                        "session_id": payload["session_id"],
                        "student_id": payload["student_id"],
                        "expires_in": payload["expires_in"],
                        "timestamp": time.time(),
                    },
                )
            else:
                send_framed_message(
                    self.sock,
                    {
                        "type": MSG_AUTH_NACK,
                        "reason": status_code,
                        "message": f"Failed to issue challenge: {status_code}",
                        "timestamp": time.time(),
                    },
                )
        else:
            from ..common.crypto_utils import generate_challenge_nonce

            nonce = generate_challenge_nonce()
            send_framed_message(
                self.sock,
                {
                    "type": MSG_AUTH_CHALLENGE,
                    "status": "CHALLENGE_ISSUED",
                    "challenge_nonce": nonce,
                    "session_id": session_id or "STANDALONE",
                    "student_id": student_id,
                    "expires_in": 30.0,
                    "timestamp": time.time(),
                },
            )

    def _handle_auth_resp(self, msg: Dict[str, Any]) -> None:
        """Process response to cryptographic challenge."""
        student_id = msg.get("student_id")
        session_id = msg.get("session_id")
        challenge_nonce = msg.get("challenge_nonce")
        signature = msg.get("signature")
        mac_address = msg.get("mac_address")
        bssid = msg.get("bssid")
        ssid = msg.get("ssid")
        signal_strength_dbm = msg.get("signal_strength_dbm")
        is_simulated = msg.get("is_simulated", True)
        simulation_profile = msg.get("simulation_profile", "SIMULATED")
        client_name = msg.get("client_name", "Student Workstation")

        if not student_id or not challenge_nonce or not signature:
            logger.warning("[%s] AUTH_RESP rejected: missing required fields", self.handler_id)
            send_framed_message(
                self.sock,
                {
                    "type": MSG_AUTH_NACK,
                    "reason": "MISSING_AUTH_FIELDS",
                    "message": "student_id, challenge_nonce, and signature are required",
                    "timestamp": time.time(),
                },
            )
            return

        controller = getattr(self.server, "session_controller", None)
        if controller is not None:
            is_approved, rejection_code, detail_msg = controller.validate_auth_response(
                student_id=student_id,
                session_id=session_id or "",
                challenge_nonce=challenge_nonce,
                signature=signature,
                mac_address=mac_address,
                bssid=bssid,
                ssid=ssid,
                signal_strength_dbm=signal_strength_dbm,
                is_simulated=is_simulated,
                simulation_profile=simulation_profile,
            )
            if not is_approved:
                send_framed_message(
                    self.sock,
                    {
                        "type": MSG_AUTH_NACK,
                        "reason": rejection_code,
                        "message": detail_msg,
                        "timestamp": time.time(),
                    },
                )
                logger.warning(
                    "[%s] Challenge authentication rejected for '%s': [%s] %s",
                    self.handler_id,
                    student_id,
                    rejection_code,
                    detail_msg,
                )
                return

        success, reason = self.server.register_client(self, student_id, client_name)
        if success:
            self.student_id = student_id
            self.mac_address = mac_address
            response = {
                "type": MSG_AUTH_ACK,
                "status": "ACCEPTED",
                "assigned_id": self.handler_id,
                "student_id": self.student_id,
                "session_id": session_id,
                "server_time": time.time(),
                "message": f"Welcome {student_id}, cryptographic authentication verified.",
            }
            send_framed_message(self.sock, response)
            logger.info(
                "[%s] Successfully authenticated student '%s' via HMAC challenge response",
                self.handler_id,
                self.student_id,
            )
        else:
            send_framed_message(
                self.sock,
                {
                    "type": MSG_AUTH_NACK,
                    "reason": reason,
                    "message": f"Registration rejected: {reason}",
                    "timestamp": time.time(),
                },
            )
            logger.warning("[%s] Registration rejected for '%s': %s", self.handler_id, student_id, reason)

    def _handle_disconnect_req(self, msg: Dict[str, Any]) -> None:
        """Process graceful client disconnection."""
        reason = msg.get("reason", "Normal Exit")
        logger.info(
            "[%s] Client requested graceful disconnect (Student: %s, Reason: %s)",
            self.handler_id,
            self.student_id or "UNREGISTERED",
            reason,
        )
        self.is_graceful_exit = True

        # Send acknowledgment before teardown
        send_framed_message(
            self.sock,
            {
                "type": MSG_DISCONNECT_ACK,
                "status": "CONFIRMED",
                "timestamp": time.time(),
            },
        )
        self.is_running = False

    def close(self) -> None:
        """Forcefully shut down this handler and socket."""
        self.is_running = False
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        finally:
            self.sock.close()

    def _cleanup(self) -> None:
        """Finalize teardown and unregister with server."""
        self.is_running = False
        try:
            self.sock.close()
        except OSError:
            pass
        self.server.unregister_client(self, graceful=self.is_graceful_exit)
        logger.info("[%s] Handler terminated and cleaned up", self.handler_id)
