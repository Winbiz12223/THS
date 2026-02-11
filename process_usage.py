# ==================== process_usage.py (Seal-X Accurate Version) ====================

import psutil
import time
from datetime import datetime

from globals import prev_proc_stats, monitoring
from apex_connection import send_to_apex


def get_process_network_usage():
 
    global prev_proc_stats
    now = time.time()
    new_stats = {}

    for proc in psutil.process_iter(["pid", "name", "username"]):
        try:
            pid = proc.info["pid"]
            name = proc.info.get("name") or "Unknown"
            user = proc.info.get("username") or ""
            try:
                cpu_percent = float(proc.cpu_percent(interval=None))
            except:
                cpu_percent = 0.0

            try:
                mem_info = proc.memory_info()
                memory_bytes = getattr(mem_info, "rss", 0)
            except:
                memory_bytes = 0

            memory_mb = memory_bytes / (1024 * 1024)
            try:
                memory_percent = float(proc.memory_percent())
            except:
                memory_percent = 0.0
            try:
                net_io = proc.net_io_counters()
                bytes_sent = int(net_io.bytes_sent)
                bytes_recv = int(net_io.bytes_recv)
            except:
                bytes_sent = 0
                bytes_recv = 0

            if pid in prev_proc_stats:
                prev_sent, prev_recv, prev_ts = prev_proc_stats[pid]

                interval = max(0.001, now - prev_ts)
                delta_sent = max(0, bytes_sent - prev_sent)
                delta_recv = max(0, bytes_recv - prev_recv)

                upload_kbps = (delta_sent / interval) / 1024
                download_kbps = (delta_recv / interval) / 1024
                net_kbps = upload_kbps + download_kbps
            else:

                delta_sent = 0
                delta_recv = 0
                upload_kbps = 0.0
                download_kbps = 0.0
                net_kbps = 0.0
            try:
                cmdline = " ".join(proc.cmdline())[:500]  # limit length
            except:
                cmdline = ""

            entry = {
                "type": "PROCESS_USAGE",
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "pid": pid,
                "process": name,
                "user": user,

                "cpu": cpu_percent,
                "cpu_percent": cpu_percent,

                "memory_mb": round(memory_mb, 2),
                "mem_mb": round(memory_mb, 2),
                "memory_percent": round(memory_percent, 2),
                "memory_bytes": memory_bytes,

                "cmdline": cmdline,

                "upload_bytes": delta_sent,
                "download_bytes": delta_recv,
                "upload_kbps": round(upload_kbps, 2),
                "download_kbps": round(download_kbps, 2),

                "net_bytes": delta_sent + delta_recv,
                "net_kbps": round(net_kbps, 2),
            }
            send_to_apex(entry)


            new_stats[pid] = (bytes_sent, bytes_recv, now)

        except Exception:
            continue

    prev_proc_stats.clear()
    prev_proc_stats.update(new_stats)


def update_process_usage_continuous():

    while monitoring.get():
        get_process_network_usage()
        time.sleep(30)
