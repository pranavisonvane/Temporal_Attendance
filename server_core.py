"""Teacher/Server Core Module.

Manages the listening TCP socket, accepts client connections, and delegates
them to dedicated ClientHandler worker threads.
"""

import logging
import socket
import threading
import uuid
from typing import Any, Dict, Optional, Tuple

from .client_handler import ClientHandler

logger = logging.getLogger("cnwat.server.core")


class CNWATServer:
    """Threaded TCP Server for the CNWAT Temporal Attendance system."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 8550,
        max_clients: int = 100,
        socket_timeout: Optional[float] = 1.0,
        session_controller: Optional[Any] = None,
        presence_engine: Optional[Any] = None,
    ):
        self.host = host
        self.port = port
        self.max_clients = max_clients
        self.socket_timeout = socket_timeout
        self.session_controller = session_controller
        self.presence_engine = presence_engine

        self._server_socket: Optional[socket.socket] = None
        self.is_running = False

        # Thread-safe registry of active connections
        self._lock = threading.Lock()
        self.active_handlers: Dict[str, ClientHandler] = {}  # handler_id -> handler
        self.active_students: Dict[str, str] = {}  # student_id -> handler_id

    def start(self) -> None:
        """Initialize the listening socket and enter the connection accept loop."""
        self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        try:
            self._server_socket.bind((self.host, self.port))
            self._server_socket.listen(self.max_clients)
            # Timeout allows periodic checking of is_running flag during accept
            self._server_socket.settimeout(self.socket_timeout)
            self.is_running = True
            logger.info("CNWAT Teacher Server listening on %s:%d (Max clients: %d)", self.host, self.port, self.max_clients)
        except OSError as err:
            logger.error("Failed to bind server socket to %s:%d - %s", self.host, self.port, err)
            self.stop()
            raise

        self._accept_loop()

    def _accept_loop(self) -> None:
        """Loop accepting incoming TCP connections."""
        while self.is_running:
            try:
                assert self._server_socket is not None
                client_sock, client_addr = self._server_socket.accept()
            except socket.timeout:
                # Normal timeout to check self.is_running
                continue
            except OSError:
                # Socket closed during shutdown
                break

            with self._lock:
                current_count = len(self.active_handlers)
                if current_count >= self.max_clients:
                    logger.warning("Rejecting connection from %s:%d - Server full (%d/%d)", client_addr[0], client_addr[1], current_count, self.max_clients)
                    try:
                        client_sock.close()
                    except OSError:
                        pass
                    continue

                handler_id = f"cli_{uuid.uuid4().hex[:8]}"
                handler = ClientHandler(
                    server=self,
                    client_sock=client_sock,
                    client_addr=client_addr,
                    handler_id=handler_id,
                )
                self.active_handlers[handler_id] = handler

            logger.info("Accepted incoming connection from %s:%d -> Assigned %s", client_addr[0], client_addr[1], handler_id)
            handler.start()

    def register_client(self, handler: ClientHandler, student_id: str, client_name: str) -> Tuple[bool, str]:
        """Thread-safe registration of student credentials to a connection handler.

        Enforces single-active-connection per student_id in Phase 1.
        """
        with self._lock:
            if student_id in self.active_students:
                existing_id = self.active_students[student_id]
                return False, f"Student '{student_id}' is already actively connected on {existing_id}"

            self.active_students[student_id] = handler.handler_id
            return True, "Registration approved"

    def unregister_client(self, handler: ClientHandler, graceful: bool = True) -> None:
        """Thread-safe removal of a client handler upon disconnection."""
        with self._lock:
            self.active_handlers.pop(handler.handler_id, None)
            if handler.student_id and self.active_students.get(handler.student_id) == handler.handler_id:
                self.active_students.pop(handler.student_id, None)
            count = len(self.active_handlers)

        status_desc = "Graceful disconnect" if graceful else "Unexpected drop"
        logger.info(
            "Client unregistered [%s] (Student: %s) - %s. Active connections: %d",
            handler.handler_id,
            handler.student_id or "UNREGISTERED",
            status_desc,
            count,
        )

    def get_connected_count(self) -> int:
        """Return count of currently connected clients."""
        with self._lock:
            return len(self.active_handlers)

    def get_handler_for_student(self, student_id: str) -> Optional[ClientHandler]:
        """Look up active ClientHandler for a given student_id."""
        with self._lock:
            handler_id = self.active_students.get(student_id)
            if handler_id:
                return self.active_handlers.get(handler_id)
            return None

    def get_authenticated_handlers(self) -> Dict[str, ClientHandler]:
        """Return dict of student_id -> ClientHandler for all registered active connections."""
        with self._lock:
            result = {}
            for student_id, handler_id in self.active_students.items():
                handler = self.active_handlers.get(handler_id)
                if handler and handler.is_running:
                    result[student_id] = handler
            return result

    def stop(self) -> None:
        """Stop listening and cleanly terminate all connected client handlers."""
        if not self.is_running and self._server_socket is None:
            return

        logger.info("Stopping CNWAT Server...")
        self.is_running = False

        if self.presence_engine:
            self.presence_engine.stop()

        if self._server_socket:
            try:
                self._server_socket.close()
            except OSError:
                pass
            self._server_socket = None

        with self._lock:
            handlers = list(self.active_handlers.values())

        for handler in handlers:
            handler.close()

        logger.info("CNWAT Server stopped cleanly. All client connections closed.")
