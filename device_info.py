import psutil
import platform
import socket
import requests
import time
import subprocess
from datetime import datetime

from apex_connection import send_to_apex
from globals import monitoring


def get_public_ip():
    try:
        return requests.get("https://api.ipify.org", timeout=4).text.strip()
    except:
        pass
    try:
        return requests.get("https://ipinfo.io/ip", timeout=4).text.strip()
    except:
        return "Unavailable"


def get_gpu_info():
    try:
        output = subprocess.check_output(
            ["wmic", "path", "win32_VideoController", "get", "name"],
            stderr=subprocess.DEVNULL
        ).decode("utf-8", errors="ignore")

        gpus = [line.strip() for line in output.split("\n")
                if line.strip() and "Name" not in line]
        return gpus
    except:
        return []


def get_bios_info():
    try:
        output = subprocess.check_output(
            ["wmic", "bios", "get", "Manufacturer,SMBIOSBIOSVersion"],
            stderr=subprocess.DEVNULL
        ).decode("utf-8", errors="ignore")

        lines = [l.strip() for l in output.split("\n") if l.strip()]
        if len(lines) >= 2:
            columns = lines[1].split()
            if len(columns) >= 2:
                return {"manufacturer": columns[0], "version": columns[1]}
    except:
        pass
    return None


def get_motherboard_info():
    try:
        output = subprocess.check_output(
            ["wmic", "baseboard", "get", "Manufacturer,Product"],
            stderr=subprocess.DEVNULL
        ).decode("utf-8", errors="ignore")

        lines = [l.strip() for l in output.split("\n") if l.strip()]
        if len(lines) >= 2:
            columns = lines[1].split()
            if len(columns) >= 2:
                return {"manufacturer": columns[0], "product": columns[1]}
    except:
        pass
    return None


def get_battery_info():
    try:
        battery = psutil.sensors_battery()
        if not battery:
            return None
        return {
            "percent": battery.percent,
            "plugged_in": battery.power_plugged
        }
    except:
        return None


def get_windows_os_info():
    try:
        output = subprocess.check_output(
            ["wmic", "os", "get", "Caption,OSArchitecture,Version,BuildNumber"],
            stderr=subprocess.DEVNULL
        ).decode("utf-8", errors="ignore")

        lines = [l.strip() for l in output.split("\n") if l.strip()]

        if len(lines) >= 2:
            parts = lines[1].split()
            caption = " ".join(parts[:-3])
            arch = parts[-3]
            version = parts[-2]
            build = parts[-1]

            return {
                "name": caption,
                "architecture": arch,
                "version": version,
                "build": build
            }

    except:
        pass

    return {
        "name": platform.platform(),
        "architecture": platform.machine(),
        "version": platform.version(),
        "build": platform.release()
    }


def get_windows_install_date():
    try:
        output = subprocess.check_output(
            ["wmic", "os", "get", "InstallDate"],
            stderr=subprocess.DEVNULL
        ).decode("utf-8", errors="ignore")

        lines = [l.strip() for l in output.split("\n") if l.strip()]
        if len(lines) >= 2:
            raw = lines[1][:14]
            dt = datetime.strptime(raw, "%Y%m%d%H%M%S")
            return dt.isoformat()
    except:
        return None


def get_last_boot_time():
    try:
        return datetime.fromtimestamp(psutil.boot_time()).isoformat()
    except:
        return None


def get_device_info():

    hostname = socket.gethostname()

    try:
        local_ip = socket.gethostbyname(hostname)
    except:
        local_ip = "Unavailable"

    public_ip = get_public_ip()

    ram = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    interfaces = []

    for iface, entries in psutil.net_if_addrs().items():
        ipv4, mac = None, None

        for entry in entries:
            if entry.family == socket.AF_INET:
                ipv4 = entry.address
            if hasattr(psutil, "AF_LINK") and entry.family == psutil.AF_LINK:
                mac = entry.address

        interfaces.append({
            "name": iface,
            "ip": ipv4 or "",
            "mac": mac or ""
        })

    os_info = get_windows_os_info()
    os_install = get_windows_install_date()
    last_boot = get_last_boot_time()
    gpu_list = get_gpu_info()
    bios = get_bios_info()
    motherboard = get_motherboard_info()
    battery = get_battery_info()
    disks = collect_disks()

    entry = {
        "type": "DEVICE_INFO",
        "timestamp": datetime.now().isoformat(),
        "hostname": hostname,
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "operating_system": os_info,
        "os_install_date": os_install,
        "last_boot_time": last_boot,

        "local_ip": local_ip,
        "public_ip": public_ip,

        "gpu": gpu_list,
        "bios": bios,
        "motherboard": motherboard,
        "battery": battery,

        "ram_total": ram.total,
        "ram_available": ram.available,
        "disk_total": disk.total,
        "disk_used": disk.used,
        "network_interfaces": interfaces,
        "disks": disks
    }

    return entry

import psutil
import os

def collect_disks():
    import os
    disks = []
    for part in psutil.disk_partitions(all=True):
        mount = part.mountpoint
        device = part.device
        fstype = part.fstype
        opts = part.opts

        # Skip CD/DVD drives and inaccessible mounts
        if 'cdrom' in opts or (fstype == '' and not os.path.exists(mount)):
            continue

        try:
            usage = psutil.disk_usage(mount)
        except (PermissionError, FileNotFoundError, OSError):
            continue

        total_gb = usage.total / (1024**3)
        used_gb = usage.used / (1024**3)
        free_gb = usage.free / (1024**3)
        percent = usage.percent

        disks.append({
            "device": device,
            "mountpoint": mount,
            "fstype": fstype,
            "total_gb": round(total_gb, 2),
            "used_gb": round(used_gb, 2),
            "free_gb": round(free_gb, 2),
            "percent": percent
        })

    return disks


def update_device_info_continuous():
    while monitoring.get():

        info = get_device_info()

        # SEND EVERYTHING — no dedup checks.
        send_to_apex(info)

        time.sleep(60)
