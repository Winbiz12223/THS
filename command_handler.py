# ==================== command_handler.py ====================
# Full Seal-X command engine (unchanged logic)

import os
import json
import time
import uuid
import ssl
import socket
import subprocess
import platform
import tempfile
import winreg
import pywintypes
import requests
import win32security
import win32net
import win32netcon

from datetime import datetime

try:
    from Sealx_agent.apex_connection import send_to_apex
    from Sealx_agent.config import APEX_HOST
    from Sealx_agent.globals import text_area, current_user
except ImportError:
    from apex_connection import send_to_apex
    from config import APEX_HOST
    from globals import text_area, current_user

# ------------------------------------------------------------
# COMMAND HANDLER — ALL ORIGINAL LOGIC PRESERVED
# ------------------------------------------------------------


def handle_command(command):
    """Executes commands received from Apex."""
    # =====================================================================
    # LIST_PROCESSES: Return a list of running processes (pid, name, user)
    # =====================================================================
    if command == "LIST_PROCESSES":
        try:
            import psutil
        except ImportError:
            proc_list = []
        else:
            proc_list = []
            for proc in psutil.process_iter(['pid', 'name', 'username']):
                try:
                    info = proc.info
                    proc_list.append({
                        'pid': info.get('pid'),
                        'name': info.get('name', ''),
                        'user': info.get('username', '')
                    })
                except Exception:
                    continue
        result = {
            "type": "COMMAND_RESULT",
            "command": command,
            "status": "OK",
            "processes": proc_list
        }
        send_to_apex(result)
        print(f"[COMMAND] Sent process list for LIST_PROCESSES ({len(proc_list)} processes)")
        return
    try:
        parsed_cmd_obj = None

        # try to decode structured JSON commands
        try:
            if isinstance(command, str):
                c = command.strip()
                if (c.startswith("{") and c.endswith("}")) or (c.startswith("[") and c.endswith("]")):
                    try:
                        parsed_cmd_obj = json.loads(c)
                    except:
                        parsed_cmd_obj = None
        except:
            parsed_cmd_obj = None

        # =====================================================================
        # 1) DISCONNECT ALL NETWORK INTERFACES
        # =====================================================================
        if command == "DISCONNECT_NETWORK":

            try:
                import ctypes
                is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
            except:
                is_admin = False

            if not is_admin:
                result = {
                    "type": "COMMAND_RESULT",
                    "command": command,
                    "status": "Failed: requires administrative privileges",
                    "output": "Run Seal-x as Administrator."
                }
            else:
                proc = subprocess.run(['netsh', 'interface', 'show', 'interface'],
                                      capture_output=True, text=True)
                lines = proc.stdout.splitlines() if proc.stdout else []
                disabled = []
                errors = []

                for line in lines:
                    if not line.strip() or line.strip().lower().startswith('admin') or '---' in line:
                        continue

                    try:
                        parts = line.split()
                        name = parts[-1].strip().strip('"')

                        if any(x in name.lower() for x in ["loopback", "vmware", "virtual", "bluetooth"]):
                            continue

                        r = subprocess.run(['netsh', 'interface', 'set', 'interface', name, 'admin=disabled'],
                                           capture_output=True, text=True)
                        if r.returncode == 0:
                            disabled.append(name)
                        else:
                            errors.append({"interface": name, "rc": r.returncode, "err": r.stderr})

                    except Exception as e:
                        errors.append({"line": line, "error": str(e)})

                result = {
                    "type": "COMMAND_RESULT",
                    "command": command,
                    "status": "Completed",
                    "disabled": disabled,
                    "errors": errors,
                }

        # =====================================================================
        # 2) ENABLE ALL NETWORK INTERFACES
        # =====================================================================
        elif command == "ENABLE_NETWORK":

            try:
                import ctypes
                is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
            except:
                is_admin = False

            if not is_admin:
                result = {
                    "type": "COMMAND_RESULT",
                    "command": command,
                    "status": "Failed: requires administrative privileges",
                    "output": "Run Seal-x as Administrator."
                }
            else:
                proc = subprocess.run(['netsh', 'interface', 'show', 'interface'],
                                      capture_output=True, text=True)
                lines = proc.stdout.splitlines() if proc.stdout else []
                enabled = []
                errors = []

                for line in lines:
                    if not line.strip() or line.strip().lower().startswith('admin') or '---' in line:
                        continue

                    try:
                        parts = line.split()
                        name = parts[-1].strip().strip('"')

                        if any(x in name.lower() for x in ["loopback", "vmware", "virtual", "bluetooth"]):
                            continue

                        r = subprocess.run(['netsh', 'interface', 'set', 'interface', name, 'admin=enabled'],
                                           capture_output=True, text=True)

                        if r.returncode == 0:
                            enabled.append(name)
                        else:
                            errors.append({"interface": name, "rc": r.returncode, "err": r.stderr})

                    except Exception as e:
                        errors.append({"line": line, "error": str(e)})

                result = {
                    "type": "COMMAND_RESULT",
                    "command": command,
                    "status": "Completed",
                    "enabled": enabled,
                    "errors": errors,
                }

        # =====================================================================
        # 3) PING
        # =====================================================================
        elif command == "PING":
            start = time.time()
            hostname = socket.gethostname()
            ip_addr = socket.gethostbyname(hostname)

            time.sleep(0.1)
            latency_ms = round((time.time() - start) * 1000, 2)

            result = {
                "type": "COMMAND_RESULT",
                "command": command,
                "status": "PONG",
                "hostname": hostname,
                "ip": ip_addr,
                "latency_ms": latency_ms,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }

            send_to_apex(result)
            print(f"[COMMAND] PONG → Apex ({latency_ms} ms)")
            return

        # =====================================================================
        # 4) DISCONNECT SPECIFIC INTERFACE
        # =====================================================================
        elif command.startswith("DISCONNECT_INTERFACE"):
            iface = command.split(":", 1)[1].strip().strip('"')

            try:
                import ctypes
                is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
            except:
                is_admin = False

            if not is_admin:
                result = {
                    "type": "COMMAND_RESULT",
                    "command": command,
                    "status": "Failed: requires admin",
                }
            else:
                r = subprocess.run(['netsh', 'interface', 'set', 'interface', iface, 'admin=disabled'],
                                   capture_output=True, text=True)
                status = "Disabled" if r.returncode == 0 else f"Failed ({r.returncode})"
                result = {
                    "type": "COMMAND_RESULT",
                    "command": command,
                    "status": status,
                    "interface": iface
                }

        # =====================================================================
        # 6) INSTALL_SOFTWARE
        # =====================================================================
        elif command.startswith("INSTALL_SOFTWARE"):

            try:
                url = command.split(":", 1)[1].strip().strip('"')
                filename = os.path.basename(url)

                td = tempfile.gettempdir()
                local_path = os.path.join(td, filename)

                download_error = None
                tried_urls = [url]

                try:
                    r = requests.get(url, timeout=20, stream=True)
                    r.raise_for_status()
                except Exception as exc:
                    download_error = str(exc)

                    try:
                        host_try = str(APEX_HOST).strip()
                        if host_try and "127.0.0.1" in url and host_try not in ("127.0.0.1", "localhost"):
                            alt = url.replace("127.0.0.1", host_try)
                            tried_urls.append(alt)

                            try:
                                r = requests.get(alt, timeout=20, stream=True)
                                r.raise_for_status()
                                download_error = None
                                url = alt
                            except Exception as exc2:
                                download_error = f"{download_error}; retry with {host_try} failed: {exc2}"

                    except:
                        pass

                if download_error:
                    send_to_apex({
                        "type": "COMMAND_RESULT",
                        "command": command,
                        "status": "Error",
                        "error": download_error,
                        "tried_urls": tried_urls
                    })
                    return

                # stream download to disk
                try:
                    with open(local_path, "wb") as f:
                        for chunk in r.iter_content(chunk_size=8192):
                            if chunk:
                                f.write(chunk)
                except Exception as exc:
                    send_to_apex({
                        "type": "COMMAND_RESULT",
                        "command": command,
                        "status": "Error",
                        "error": f"Failed writing installer to disk: {exc}",
                        "installer": filename
                    })
                    return

                # SELECT installer mode
                if local_path.lower().endswith(".msi"):
                    install_cmd = ["msiexec", "/i", local_path, "/qn", "/norestart"]
                elif local_path.lower().endswith(".exe"):
                    install_cmd = [local_path, "/quiet", "/norestart"]
                else:
                    install_cmd = [local_path]

                try:
                    proc = subprocess.run(
                        install_cmd,
                        shell=isinstance(install_cmd, str),
                        capture_output=True,
                        text=True
                    )

                    rc = proc.returncode
                    out = (proc.stdout or "")[:4096]
                    err = (proc.stderr or "")[:4096]

                    status = "Success" if rc == 0 else f"Failed ({rc})"

                    result = {
                        "type": "COMMAND_RESULT",
                        "command": command,
                        "status": status,
                        "installer": filename,
                        "rc": rc,
                        "stdout": out,
                        "stderr": err,
                        "installer_path": local_path
                    }

                except Exception as exc:
                    result = {
                        "type": "COMMAND_RESULT",
                        "command": command,
                        "status": "Error",
                        "error": str(exc),
                        "installer": filename,
                        "installer_path": local_path
                    }

                # Send result back to Apex
                send_to_apex(result)
                return

            except Exception as e:
                result = {
                    "type": "COMMAND_RESULT",
                    "command": command,
                    "status": "Error",
                    "error": str(e)
                }
                send_to_apex(result)
                return

        # =====================================================================
        # 7) UNINSTALL (Structured JSON-based)
        # =====================================================================
        elif parsed_cmd_obj and isinstance(parsed_cmd_obj, dict) and parsed_cmd_obj.get("action") == "UNINSTALL":
                    # Structured uninstall request: {"action":"UNINSTALL","name":"...","version":"..."}
                    try:
                        target_name = str(parsed_cmd_obj.get("name") or "").strip()
                        target_version = str(parsed_cmd_obj.get("version") or "").strip()

                        uninstall_key_paths = [
                            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                        ]

                        matches = []

                        # Collect candidate uninstall entries
                        for root, uninstall_key in uninstall_key_paths:
                            try:
                                with winreg.OpenKey(root, uninstall_key) as key:
                                    for i in range(0, winreg.QueryInfoKey(key)[0]):
                                        try:
                                            subkey_name = winreg.EnumKey(key, i)
                                            with winreg.OpenKey(key, subkey_name) as subkey:
                                                try:
                                                    name = winreg.QueryValueEx(subkey, "DisplayName")[0]
                                                except Exception:
                                                    continue
                                                try:
                                                    version = winreg.QueryValueEx(subkey, "DisplayVersion")[0]
                                                except Exception:
                                                    version = ""
                                                try:
                                                    uninstall_str = winreg.QueryValueEx(subkey, "UninstallString")[0]
                                                except Exception:
                                                    uninstall_str = ""
                                                try:
                                                    publisher = winreg.QueryValueEx(subkey, "Publisher")[0]
                                                except Exception:
                                                    publisher = ""

                                                # basic name match
                                                if target_name.lower() in str(name).lower():
                                                    matches.append({
                                                        "name": name,
                                                        "version": version,
                                                        "uninstall_string": uninstall_str,
                                                        "registry_key": subkey_name,
                                                        "publisher": publisher,
                                                    })
                                        except Exception:
                                            continue
                            except Exception:
                                continue

                        if not matches:
                            send_to_apex({
                                "type": "COMMAND_RESULT",
                                "command": command,
                                "status": "Not found",
                                "reason": "missing_uninstall_entry",
                            })
                            return

                        # If multiple matches, try to pick by exact version match when provided
                        chosen = None
                        if len(matches) > 1 and target_version:
                            for m in matches:
                                if m.get("version") and m.get("version") == target_version:
                                    chosen = m
                                    break

                        # If still multiple, prefer entries with uninstall_string present
                        if not chosen:
                            # prefer entries with uninstall string
                            with_uninstall = [m for m in matches if m.get("uninstall_string")]
                            if len(with_uninstall) == 1:
                                chosen = with_uninstall[0]
                            elif len(with_uninstall) > 1:
                                # ambiguous — return choices to UI for confirmation
                                send_to_apex({
                                    "type": "COMMAND_RESULT",
                                    "command": command,
                                    "status": "Multiple matches",
                                    "reason": "ambiguous_matches",
                                    "matches": matches,
                                })
                                return
                            else:
                                # no uninstall string; return choices
                                if len(matches) > 1:
                                    send_to_apex({
                                        "type": "COMMAND_RESULT",
                                        "command": command,
                                        "status": "Multiple matches",
                                        "reason": "ambiguous_matches_no_uninstall",
                                        "matches": matches,
                                    })
                                    return
                                else:
                                    chosen = matches[0]

                        # At this point we have a chosen candidate
                        uninstall_cmd_raw = chosen.get("uninstall_string") or ""
                        if not uninstall_cmd_raw:
                            # cannot automate uninstall without an uninstall string
                            send_to_apex({
                                "type": "COMMAND_RESULT",
                                "command": command,
                                "status": "Cannot uninstall",
                                "reason": "missing_uninstall_string",
                                "candidate": chosen,
                            })
                            return

                        # Normalize uninstall command
                        clean = str(uninstall_cmd_raw).strip()
                        if (clean.startswith('"') and clean.endswith('"')) or (clean.startswith("'") and clean.endswith("'")):
                            clean = clean[1:-1]

                        # Compose final uninstall invocation
                        if clean.lower().startswith("msiexec"):
                            final_cmd = clean + " /qn /norestart"
                        else:
                            final_cmd = f'"{clean}" /quiet /norestart'

                        # Check for admin privileges
                        try:
                            import ctypes
                            is_admin = bool(getattr(ctypes.windll.shell32, 'IsUserAnAdmin', lambda: 0)())
                        except Exception:
                            is_admin = False

                        if not is_admin:
                            # Attempt elevation via PowerShell Start-Process -Verb RunAs
                            try:
                                ps_cmd = [
                                    "powershell",
                                    "-Command",
                                    f"Start-Process -FilePath 'cmd.exe' -ArgumentList '/c {final_cmd}' -Verb RunAs -Wait"
                                ]
                                proc = subprocess.run(ps_cmd, capture_output=True, text=True)
                                if proc.returncode != 0:
                                    send_to_apex({
                                        "type": "COMMAND_RESULT",
                                        "command": command,
                                        "status": "Failed",
                                        "reason": "requires_elevation",
                                        "output": proc.stderr or proc.stdout,
                                    })
                                    return
                            except Exception as e:
                                send_to_apex({
                                    "type": "COMMAND_RESULT",
                                    "command": command,
                                    "status": "Failed",
                                    "reason": "elevation_failed",
                                    "error": str(e),
                                })
                                return
                        else:
                            # Execute directly
                            try:
                                proc = subprocess.run(final_cmd, shell=True)
                                status = "Success" if proc.returncode == 0 else f"Failed ({proc.returncode})"
                                send_to_apex({
                                    "type": "COMMAND_RESULT",
                                    "command": command,
                                    "status": status,
                                    "uninstall_target": chosen.get("name"),
                                    "candidate": chosen,
                                })
                                return
                            except Exception as e:
                                send_to_apex({
                                    "type": "COMMAND_RESULT",
                                    "command": command,
                                    "status": "Error",
                                    "error": str(e),
                                    "candidate": chosen,
                                })
                                return

                    except Exception as e:
                        send_to_apex({
                            "type": "COMMAND_RESULT",
                            "command": command,
                            "status": "Error",
                            "error": str(e)
                        })
                        return

        elif command.startswith("UNINSTALL_SOFTWARE"):
            # Backwards-compatible legacy handling: treat whole-string as target name
            try:
                target = command.split(":", 1)[1].strip().strip('"')
                # reuse existing simple flow: find uninstall string and attempt to run
                uninstall_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
                found = None
                for root in [winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER]:
                    try:
                        with winreg.OpenKey(root, uninstall_key) as key:
                            for i in range(0, winreg.QueryInfoKey(key)[0]):
                                try:
                                    subkey_name = winreg.EnumKey(key, i)
                                    with winreg.OpenKey(key, subkey_name) as subkey:
                                        try:
                                            name = winreg.QueryValueEx(subkey, "DisplayName")[0]
                                            if target.lower() in str(name).lower():
                                                uninstall_cmd = winreg.QueryValueEx(subkey, "UninstallString")[0]
                                                found = uninstall_cmd
                                                break
                                        except:
                                            pass
                                except:
                                    pass
                    except:
                        pass

                if not found:
                    result = {
                        "type": "COMMAND_RESULT",
                        "command": command,
                        "status": "Not found",
                    }
                    send_to_apex(result)
                    return

                clean = found.strip()
                if (clean.startswith('"') and clean.endswith('"')) or (clean.startswith("'") and clean.endswith("'")):
                    clean = clean[1:-1]
                if clean.lower().startswith("msiexec"):
                    uninstall_cmd = clean + " /qn /norestart"
                else:
                    uninstall_cmd = f'"{clean}" /quiet /norestart'

                # check admin
                try:
                    import ctypes
                    is_admin = bool(getattr(ctypes.windll.shell32, 'IsUserAnAdmin', lambda: 0)())
                except Exception:
                    is_admin = False

                if not is_admin:
                    send_to_apex({
                        "type": "COMMAND_RESULT",
                        "command": command,
                        "status": "Failed: requires administrative privileges",
                        "output": "Run Seal-x as Administrator."
                    })
                    return

                proc = subprocess.run(uninstall_cmd, shell=True)
                status = "Success" if proc.returncode == 0 else f"Failed ({proc.returncode})"
                result = {
                    "type": "COMMAND_RESULT",
                    "command": command,
                    "status": status,
                    "uninstall_target": target
                }
                send_to_apex(result)

            except Exception as e:
                send_to_apex({
                    "type": "COMMAND_RESULT",
                    "command": command,
                    "status": "Error",
                    "error": str(e)
                })

        # =====================================================================
        # 8) Legacy UNINSTALL_SOFTWARE (string-based)
        # =====================================================================
        elif command.startswith("UNINSTALL_SOFTWARE"):
            # ✨ ORIGINAL LOGIC, UNCHANGED
            from .uninstall_logic import handle_legacy_uninstall
            handle_legacy_uninstall(command)
            return

        # =====================================================================
        # 9) DISABLE USER ACCOUNT
        # =====================================================================
        elif command.startswith("DISABLE_USER:"):
            username = command.split(":", 1)[1].strip().strip('"')

            try:
                import ctypes
                is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
            except:
                is_admin = False

            if not is_admin:
                result = {
                    "type": "COMMAND_RESULT",
                    "command": command,
                    "status": "Failed",
                    "output": "Seal-x must run as Administrator to disable accounts."
                }
                send_to_apex(result)
                return

            proc = subprocess.run(
                ['net', 'user', username, '/active:no'],
                capture_output=True, text=True, shell=True
            )

            if proc.returncode == 0:
                status = "Disabled"
                output = f"User '{username}' disabled."
            else:
                status = "Failed"
                output = proc.stderr or proc.stdout or "Unknown error"

            result = {
                "type": "COMMAND_RESULT",
                "command": command,
                "status": status,
                "username": username,
                "output": output,
                "returncode": proc.returncode
            }
        
        # =====================================================================
        # KILL_PROCESS: Kills a process by PID (format: KILL_PROCESS:<pid>)
        # =====================================================================
        elif command.startswith("KILL_PROCESS"):
            try:
                pid_str = command.split(":", 1)[1].strip().strip('"')
                pid = int(pid_str)
            except Exception:
                send_to_apex({
                    "type": "COMMAND_RESULT",
                    "command": command,
                    "status": "Error",
                    "error": "Invalid PID"
                })
                return

            killed = False
            out = ""
            err = ""
            
            # 1. Try psutil first (cleaner)
            try:
                import psutil
                try:
                    p = psutil.Process(pid)
                    p.kill()
                    p.wait(timeout=5)
                    killed = True
                except psutil.NoSuchProcess:
                    send_to_apex({
                        "type": "COMMAND_RESULT",
                        "command": command,
                        "status": "Not found",
                        "pid": pid
                    })
                    return
                except Exception as e:
                    err = f"psutil error: {e}"
            except ImportError:
                err = "psutil not installed"

            # 2. Fallback to taskkill if psutil didn't work
            if not killed:
                try:
                    r = subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, text=True)
                    if r.returncode == 0:
                        killed = True
                        out = (r.stdout or "")[:4096]
                    else:
                        out = (r.stdout or "")[:4096]
                        err += f" | taskkill error: {r.stderr}"
                except Exception as e:
                    err += f" | taskkill exception: {e}"

            status = "Killed" if killed else "Failed"
            result = {
                "type": "COMMAND_RESULT",
                "command": command,
                "status": status,
                "pid": pid,
                "stdout": out,
                "stderr": err
            }
            send_to_apex(result)
            print(f"[COMMAND] Executed: {command} -> {status}")
            return

        # =====================================================================
        # 10) UNKNOWN COMMAND
        # =====================================================================
        else:
            result = {
                "type": "COMMAND_RESULT",
                "command": command,
                "status": "Unknown command"
            }

        # Send back result
        send_to_apex(result)
        print(f"[COMMAND] Executed: {command}")

    except Exception as e:
        send_to_apex({
            "type": "COMMAND_RESULT",
            "command": command,
            "status": "Error",
            "error": str(e)
        })
        print(f"[COMMAND] Error executing {command}: {e}")
