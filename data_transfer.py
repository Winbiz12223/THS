# ==================== data_transfer.py (Seal-X Accurate Version) ====================

import psutil
import time
from datetime import datetime

from apex_connection import send_to_apex
from globals import monitoring

_prev_bytes = {}

def format_bytes(num):
    """Human-readable byte format."""
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if num < 1024:
            return f"{num:.2f} {unit}"
        num /= 1024
    return f"{num:.2f} PB"


def get_bytes_per_interface():

    global _prev_bytes

    results = {}
    counters = psutil.net_io_counters(pernic=True)
    now = time.time()

    for iface, data in counters.items():
        recv = data.bytes_recv
        sent = data.bytes_sent

        if iface not in _prev_bytes:
            # First-time snapshot
            _prev_bytes[iface] = (recv, sent, now)
            delta_recv = 0
            delta_sent = 0
        else:
            prev_recv, prev_sent, prev_ts = _prev_bytes[iface]
            delta_recv = max(0, recv - prev_recv)
            delta_sent = max(0, sent - prev_sent)

        # Update state
        _prev_bytes[iface] = (recv, sent, now)

        results[iface] = {
            "total_recv": recv,
            "total_sent": sent,
            "delta_recv": delta_recv,
            "delta_sent": delta_sent
        }

    return results

def update_data_transfer_continuous():

    while monitoring.get():

        interfaces = get_bytes_per_interface()

        for iface, stats in interfaces.items():

            entry = {
                "type": "DATA_TRANSFER",
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "interface": iface,
                "total_recv": stats["total_recv"],
                "total_sent": stats["total_sent"],
                "delta_recv": stats["delta_recv"],
                "delta_sent": stats["delta_sent"],
            }

            send_to_apex(entry)

        time.sleep(5)  # matches your desired refresh frequency
