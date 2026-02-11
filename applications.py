import json
import subprocess
import time
from datetime import datetime

import winreg
from apex_connection import send_to_apex
from globals import monitoring, text_area


def get_reg_apps(root, path):
    """Collect installed applications from a registry location."""
    apps = []

    try:
        with winreg.OpenKey(root, path) as key:
            count_subkeys = winreg.QueryInfoKey(key)[0]

            for i in range(count_subkeys):
                try:
                    subkey_name = winreg.EnumKey(key, i)
                    with winreg.OpenKey(key, subkey_name) as sub:
                        name = winreg.QueryValueEx(sub, "DisplayName")[0] if _exists(sub, "DisplayName") else None
                        version = winreg.QueryValueEx(sub, "DisplayVersion")[0] if _exists(sub, "DisplayVersion") else None
                        vendor = winreg.QueryValueEx(sub, "Publisher")[0] if _exists(sub, "Publisher") else None
                        install = winreg.QueryValueEx(sub, "InstallDate")[0] if _exists(sub, "InstallDate") else None
                        size = winreg.QueryValueEx(sub, "EstimatedSize")[0] if _exists(sub, "EstimatedSize") else None

                        if not name:
                            continue

                        apps.append({
                            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            "type": "APPLICATION",
                            "name": name,
                            "version": version or "",
                            "vendor": vendor or "",
                            "install_date": install or "",
                            "size_mb": round((size or 0) / 1024, 2)
                        })

                except Exception:
                    continue

    except Exception:
        pass

    return apps


def _exists(sub, field):
    try:
        winreg.QueryValueEx(sub, field)
        return True
    except:
        return False


def get_builtin_windows_apps():
    """Detect built-in Windows applications (UWP and Store apps)."""
    apps = []
    
    try:
        # Query UWP/Store apps using PowerShell
        ps_command = """
        Get-AppxPackage -AllUsers | Select-Object Name, Version, PublisherId, InstallLocation | ConvertTo-Json
        """
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_command],
            capture_output=True,
            text=True,
            timeout=30
        )
        
        if result.returncode == 0 and result.stdout.strip():
            try:
                appx_data = json.loads(result.stdout)
                
                # Handle both single app and multiple apps response
                if not isinstance(appx_data, list):
                    appx_data = [appx_data]
                
                for app in appx_data:
                    if app.get("Name"):
                        apps.append({
                            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            "type": "BUILTIN_WINDOWS_APP",
                            "name": app.get("Name", "Unknown"),
                            "version": app.get("Version", ""),
                            "vendor": "Microsoft",
                            "install_date": "",
                            "size_mb": 0,
                            "publisher_id": app.get("PublisherId", ""),
                            "install_location": app.get("InstallLocation", "")
                        })
            except json.JSONDecodeError:
                pass
    except Exception:
        pass
    
    return apps


def get_applications():
    apps = []

    registry_paths = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER,  r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]

    for root, path in registry_paths:
        apps.extend(get_reg_apps(root, path))
    
    # Add built-in Windows applications (UWP)
    apps.extend(get_builtin_windows_apps())

    return apps


def update_applications_continuous():

    while monitoring.get():

        apps = get_applications()

        for app in apps:

            # SEND EVERYTHING — no dedup checks.
            send_to_apex(app)

            if text_area:
                text_area.insert(
                    None,
                    f"[APPLICATION] {app['name']} | Version: {app['version']} | "
                    f"Vendor: {app['vendor']} | Size: {app['size_mb']}MB\n"
                )
                text_area.see(None)

        time.sleep(450)
