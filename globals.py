# ==================== globals.py ====================

import socket
import threading
import getpass

# -------------------- Apex socket + locking --------------------
apex_socket = None
apex_lock = threading.Lock()

# -------------------- Geo-cache --------------------
geo_cache = {}

# -------------------- Current user --------------------
current_user = getpass.getuser()

# -------------------- FIM baseline snapshot --------------------
baseline_snapshot = {}

# -------------------- Per-process network stats --------------------
prev_proc_stats = {}

# -------------------- Monitoring toggle --------------------
class MonitoringFlag:
    """Thread-safe boolean flag controlling continuous monitoring."""
    def __init__(self):
        self._flag = True
        self._lock = threading.Lock()

    def get(self):
        with self._lock:
            return self._flag

    def set(self, value: bool):
        with self._lock:
            self._flag = value


monitoring = MonitoringFlag()

# -------------------- UI reference (PyQt TextArea) --------------------
# This stays in globals so all modules can use it without circular imports.
text_area = None
# -------------------- Port to PID mapping --------------------
# Shared map for network enrichment (TCP/UDP port -> PID)
LOCAL_PORT_PID_MAP = {}
