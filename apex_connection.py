# ==================== apex_connection.py ====================

import socket
import ssl
import json
import time
import threading
import uuid
import platform
import requests

from datetime import datetime

import importlib
import os
import sys


# Robust imports: try package-qualified module names first, then fall back
def _try_import(names):
    for n in names:
        try:
            return importlib.import_module(n)
        except Exception:
            continue
    return None


# Load config module (Sealx_agent.config or config)
_config_mod = _try_import(["Sealx_agent.config", "config"])
if _config_mod is None:
    # Ensure parent dir is on sys.path and retry
    sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
    _config_mod = _try_import(["Sealx_agent.config", "config"])
if _config_mod is None:
    raise ImportError("Could not import config module (Sealx_agent.config or config)")

APEX_HOST = getattr(_config_mod, "APEX_HOST")
APEX_PORT = getattr(_config_mod, "APEX_PORT")
AUTH_KEY = getattr(_config_mod, "AUTH_KEY")


# Load globals module (Sealx_agent.globals or globals)
_globals_mod = _try_import(["Sealx_agent.globals", "globals"])
if _globals_mod is None:
    sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
    _globals_mod = _try_import(["Sealx_agent.globals", "globals"])

if _globals_mod is None:
    # Fallback placeholder with minimal attributes used by this module
    class _FallbackGlobals:
        apex_socket = None
        apex_lock = threading.Lock()

    g = _FallbackGlobals()
    apex_socket = g.apex_socket
    apex_lock = g.apex_lock
else:
    g = _globals_mod
    apex_socket = getattr(_globals_mod, "apex_socket", None)
    apex_lock = getattr(_globals_mod, "apex_lock", threading.Lock())


# -------------------- HELPER --------------------

def get_public_ip():
    try:
        return requests.get("https://api.ipify.org").text.strip()
    except:
        return "Unavailable"


# ==================== CONNECT TO APEX (TLS) ====================

def connect_to_apex():
    """Establish secure TLS connection to Apex server with enhanced diagnostics."""
    try_ports = [(APEX_HOST, APEX_PORT)]

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # Allow self-signed certificates

    for host, port in try_ports:
        try:
            # Step 1: Resolve hostname/IP for diagnostics
            try:
                resolved_ip = socket.gethostbyname(host)
                print(f"[TLS] Resolved {host} → {resolved_ip}")
            except socket.gaierror as dns_err:
                print(f"[TLS] ❌ DNS resolution failed for '{host}': {dns_err}")
                print(f"[TLS]    → Check: 1) Hostname/IP is correct, 2) DNS settings, 3) Network connectivity")
                continue

            print(f"[TLS] Connecting securely to {host}:{port}...")

            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw.settimeout(10)

            wrapped = context.wrap_socket(raw, server_hostname=host)
            wrapped.connect((host, port))

            # Remove timeout after connect
            try:
                wrapped.settimeout(None)
            except:
                pass

            # Enable TCP keepalive
            try:
                wrapped.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except:
                pass

            # Disable Nagle
            try:
                wrapped.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except:
                pass

            g.apex_socket = wrapped

            print(f"[TLS] ✓ Secure connection established → Apex server")

            # Identify
            local_ip = socket.gethostbyname(socket.gethostname())
            public_ip = get_public_ip()

            ident = {
                "type": "IDENTIFY",
                "id": str(uuid.UUID(int=uuid.getnode())),
                "hostname": socket.gethostname(),
                "system": platform.system(),
                "release": platform.release(),
                "local_ip": local_ip,
                "public_ip": public_ip,
                "auth_key": AUTH_KEY
            }

            send_to_apex(ident)
            return True

        except socket.timeout:
            print(f"[TLS] ❌ Connection timeout to {host}:{port} (10s)")
            print(f"[TLS]    → Check: 1) Firewall/port forwarding, 2) Server is running, 3) Network connectivity")
            g.apex_socket = None

        except ConnectionRefusedError:
            print(f"[TLS] ❌ Connection refused by {host}:{port}")
            print(f"[TLS]    → Check: 1) Server running, 2) Port is correct, 3) Firewall allowing traffic")
            g.apex_socket = None

        except ssl.SSLError as ssl_err:
            print(f"[TLS] ❌ SSL/TLS error: {ssl_err}")
            print(f"[TLS]    → Check: 1) Certificate validity, 2) TLS 1.2+ support")
            g.apex_socket = None

        except OSError as os_err:
            print(f"[TLS] ❌ Network error: {os_err}")
            print(f"[TLS]    → Check: 1) Network connectivity, 2) IP address reachable")
            g.apex_socket = None

        except Exception as e:
            print(f"[TLS] ❌ Unexpected error: {type(e).__name__}: {e}")
            g.apex_socket = None

    return False


# ==================== AUTO-RECONNECT ====================

def reconnect_to_apex():
    """Periodic reconnection logic with exponential backoff.
    
    Implements exponential backoff to avoid hammering the server on persistent failures.
    - Initial backoff: 1 second
    - Max backoff: 5 minutes
    - Backoff multiplier: 2.0x per failure (capped at max)
    """
    import random
    backoff_sec = 1.0
    max_backoff_sec = 300.0  # 5 minutes
    
    while True:
        if g.apex_socket is None:
            print(f"[INFO] Attempting to reconnect to Apex in {backoff_sec:.1f}s...")
            time.sleep(backoff_sec)
            
            success = connect_to_apex()
            if success:
                backoff_sec = 1.0
                print("[INFO] Reconnection successful")
            else:
                jitter = random.uniform(0, 0.1 * backoff_sec)
                backoff_sec = min(backoff_sec * 2.0, max_backoff_sec) + jitter
                print(f"[INFO] Reconnection failed; next retry in {backoff_sec:.1f}s")
        else:
            backoff_sec = 1.0
            time.sleep(5)


# ==================== SEND TO APEX ====================

def send_to_apex(entry):
    """Thread-safe JSON sender to Apex."""
    if g.apex_socket is None:
        return

    try:
        with apex_lock:
            msg = json.dumps(entry) + "\n"
            g.apex_socket.sendall(msg.encode('utf-8'))

    except Exception as e:
        print(f"[ERROR] Send failed: {e}")
        g.apex_socket = None


# ==================== LISTEN FOR COMMANDS ====================

try:
    from Sealx_agent.command_handler import handle_command
except ImportError:
    from command_handler import handle_command


def listen_for_commands():
    """TLS-safe command listener. No timeouts. No makefile()."""
    buffer = ""

    while True:
        if g.apex_socket is None:
            time.sleep(3)
            continue

        try:
            chunk = g.apex_socket.recv(4096)

            if not chunk:
                print("[COMMAND] Apex disconnected.")
                g.apex_socket = None
                continue

            buffer += chunk.decode('utf-8', errors='ignore')

            while '\n' in buffer:
                line, buffer = buffer.split('\n', 1)
                line = line.strip()
                if not line:
                    continue

                try:
                    cmd = json.loads(line)
                    if cmd.get("command"):
                        print(f"[COMMAND] ← {cmd['command']}")
                        threading.Thread(
                            target=handle_command,
                            args=(cmd["command"],),
                            daemon=True
                        ).start()
                except json.JSONDecodeError as e:
                    print(f"[COMMAND] Bad JSON: {e}")

        except (ssl.SSLError, ConnectionResetError, OSError) as e:
            print(f"[COMMAND] Connection issue: {e}")
            g.apex_socket = None
            continue

        except Exception as e:
            print(f"[COMMAND] Error: {e}")
            g.apex_socket = None
            continue
