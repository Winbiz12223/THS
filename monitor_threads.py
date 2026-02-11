# ==================== monitor_threads.py ====================

import threading

from event_logs import update_event_logs_continuous
from network import update_network_logs_continuous, start_packet_sniffer, update_port_pid_cache
from process_usage import update_process_usage_continuous
from login_events import update_login_logs_continuous
from applications import update_applications_continuous
from data_transfer import update_data_transfer_continuous
from device_info import update_device_info_continuous
from users import update_local_users_continuous
from fim import fim_scheduler
from compliance import update_compliance_continuous


def start_monitoring_threads():
    """Launch every background monitoring thread using a unified starter."""
    threads = [
        threading.Thread(target=update_event_logs_continuous, daemon=True),
        threading.Thread(target=update_network_logs_continuous, daemon=True),
        threading.Thread(target=update_process_usage_continuous, daemon=True),
        threading.Thread(target=update_login_logs_continuous, daemon=True),
        threading.Thread(target=update_applications_continuous, daemon=True),
        threading.Thread(target=update_data_transfer_continuous, daemon=True),
        threading.Thread(target=update_device_info_continuous, daemon=True),
        threading.Thread(target=update_local_users_continuous, daemon=True),
        threading.Thread(target=fim_scheduler, daemon=True),
        threading.Thread(target=update_compliance_continuous, daemon=True),
        threading.Thread(target=start_packet_sniffer, daemon=True),
        threading.Thread(target=update_port_pid_cache, daemon=True),
    ]

    for t in threads:
        t.start()

    return threads  # for debugging or UI display
