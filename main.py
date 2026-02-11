# ==================== main.py ====================

import threading
import time
import os
import sys
import ctypes
import subprocess
import winreg

# When running `python main.py` from inside the `Sealx_agent/` folder,
# Python's import system cannot see the package. Ensure the parent folder
# (repo root) is on `sys.path` so `import Sealx_agent.*` works.
_parent = os.path.dirname(os.path.dirname(__file__))
if _parent not in sys.path:
    sys.path.insert(0, _parent)

# Robust imports: prefer package-qualified imports when running as package,
# but fall back to top-level module imports when running inside the package folder.
try:
    from Sealx_agent.apex_connection import connect_to_apex, reconnect_to_apex, listen_for_commands
    from Sealx_agent.monitor_threads import start_monitoring_threads
    from Sealx_agent.globals import text_area
except Exception:
    from apex_connection import connect_to_apex, reconnect_to_apex, listen_for_commands
    from monitor_threads import start_monitoring_threads
    from globals import text_area

# Third-party imports for System Tray
try:
    import pystray
    from PIL import Image, ImageDraw
except ImportError:
    print("Missing dependencies: pystray, Pillow. Please run: pip install pystray Pillow")
    sys.exit(1)


# -------------------- ADMIN & STARTUP --------------------

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

def run_as_admin():
    """Relaunch the current script with administrative privileges."""
    script = os.path.abspath(sys.argv[0])
    params = ' '.join([script] + sys.argv[1:])
    try:
        # ShellExecuteW 1 runas (admin)
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
        sys.exit(0)
    except Exception as e:
        print(f"Failed to elevate privileges: {e}")
        sys.exit(1)

def add_to_startup():
    """Add the current executable to Windows Startup via Registry."""
    try:
        key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
        # Open the key for writing
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE)
        
        # Use pythonw.exe to run without console if possible, or just the current executable
        executable = sys.executable.replace("python.exe", "pythonw.exe")
        script_path = os.path.abspath(__file__)
        cmd = f'"{executable}" "{script_path}"'
        
        winreg.SetValueEx(key, "SealXAgent", 0, winreg.REG_SZ, cmd)
        winreg.CloseKey(key)
        print("[Seal-X] Successfully added to startup.")
    except Exception as e:
        print(f"[Seal-X] Failed to add to startup: {e}")


# -------------------- TRAY ICON --------------------

def create_image(width, height, color1, color2):
    """Generate an icon image programmatically."""
    image = Image.new('RGB', (width, height), color1)
    dc = ImageDraw.Draw(image)
    dc.rectangle(
        (width // 2, 0, width, height // 2),
        fill=color2)
    dc.rectangle(
        (0, height // 2, width // 2, height),
        fill=color2)
    return image

def setup_tray(icon_ref):
    """Setup and run the system tray icon."""
    
    def on_quit(icon, item):
        icon.stop()
        os._exit(0)

    # Simple generated icon (blue/white check)
    icon_image = create_image(64, 64, 'white', 'blue')
    
    menu = pystray.Menu(
        pystray.MenuItem("Seal-X Agent", lambda icon, item: None, enabled=False),
        pystray.MenuItem("Running...", lambda icon, item: None, enabled=False),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Exit", on_quit)
    )

    icon_ref.icon = pystray.Icon("Seal-X", icon_image, "Seal-X Agent", menu)
    icon_ref.icon.run()


class TrayContainer:
    def __init__(self):
        self.icon = None


# -------------------- MAIN --------------------

def main():
    # 1. Admin Check
    if not is_admin():
        print("[Seal-X] Requesting admin privileges...")
        run_as_admin()
        return  # run_as_admin exits, but good practice

    # 2. Add to Startup
    add_to_startup()

    print("[Seal-X] ====== Agent Starting Up (Admin) ======")

    # 3. Start Core Services
    try:
        connect_to_apex()
    except Exception as e:
        print(f"[Seal-X] Initial connection failed: {e}")

    # Background reconnect thread
    threading.Thread(target=reconnect_to_apex, daemon=True).start()

    # Listen for commands
    threading.Thread(target=listen_for_commands, daemon=True).start()

    # Start monitoring threads
    start_monitoring_threads()

    print("[Seal-X] Monitoring threads started.")
    print("[Seal-X] HTML panel loaded.")
    print("[Seal-X] Minimizing to System Tray...")

    # 4. Run System Tray (Blocking)
    tray_container = TrayContainer()
    setup_tray(tray_container)


if __name__ == "__main__":
    main()
