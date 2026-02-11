# ==================== login_events.py (SIEM-Enhanced + Seal-X Accurate) ====================

import time
from datetime import datetime
import win32evtlog

from apex_connection import send_to_apex
from globals import monitoring, text_area

LOGON_TYPES = {
    "2": "Interactive (Local Console)",
    "3": "Network",
    "4": "Batch",
    "5": "Service",
    "7": "Unlock",
    "8": "NetworkCleartext",
    "9": "NewCredentials",
    "10": "RemoteInteractive (RDP)",
    "11": "CachedInteractive",
    "12": "CachedRemoteInteractive",
    "13": "CachedUnlock"
}

FAILURE_REASONS = {
    "0xC0000064": "User name does not exist",
    "0xC000006A": "Incorrect password",
    "0xC000006D": "Bad credentials",
    "0xC000006F": "Account logon time restriction",
    "0xC0000070": "Workstation restriction",
    "0xC0000071": "Password expired",
    "0xC0000072": "Account disabled",
    "0xC00000DC": "Account expired",
    "0xC000015B": "User not allowed to logon at this workstation",
    "0xC0000234": "Account locked out",
    "0xC0000413": "Authentication firewall block",
}



def score_login(event_id, logon_type, username, source_ip, failure_reason):
    score = 0

    if event_id == 4625:
        score += 20 
    if logon_type in ["10", "3"]:
        score += 10  
    if "admin" in username.lower():
        score += 15

    if failure_reason in ["Incorrect password", "Bad credentials"]:
        score += 10

    if failure_reason == "Account locked out":
        score += 30

    if source_ip not in ["127.0.0.1", "::1", ""]:
        score += 5  

    return min(score, 100)

def parse_login_event(ev):
    """Extracts SIEM-ready fields from Windows Security logs."""

    inserts = ev.StringInserts or []
    event_id = ev.EventID

    # Prevent index errors
    safe = lambda idx, default="": inserts[idx] if len(inserts) > idx else default

    timestamp = ev.TimeGenerated.Format()

    username = safe(5, "Unknown")
    domain = safe(6, "Unknown")
    logon_type_code = safe(8, "0")
    logon_type = LOGON_TYPES.get(logon_type_code, "Unknown")
    workstation = safe(11, "")
    src_ip = safe(18, "")
    auth_package = safe(10, "")
    process_name = safe(9, "")
    logon_id = safe(3, "")

    # Failure reason
    failure_hex = safe(13, "") if event_id == 4625 else ""
    failure_reason = FAILURE_REASONS.get(failure_hex, failure_hex)

    privilege = "ADMIN" if "admin" in username.lower() else "STANDARD"

    # MITRE ATT&CK mapping
    mitre = []
    if event_id == 4624:
        mitre.append("T1078 - Valid Accounts")
    if logon_type_code == "10":
        mitre.append("T1021.001 - Remote Services (RDP)")
    if event_id == 4625:
        mitre.append("T1110 - Brute Force")

    risk = score_login(event_id, logon_type_code, username, src_ip, failure_reason)

    return {
        "type": "LOGIN_EVENT",
        "timestamp": timestamp,
        "event_id": event_id,
        "username": username,
        "domain": domain,
        "privilege": privilege,
        "logon_type_code": logon_type_code,
        "logon_type": logon_type,
        "source_ip": src_ip,
        "workstation": workstation,
        "logon_id": logon_id,
        "auth_package": auth_package,
        "process_name": process_name,

        "failure_reason": failure_reason,

        "risk_score": risk,
        "mitre_attack_techniques": mitre,

        "is_rdp": logon_type_code == "10",
        "is_failed": event_id == 4625,
        "is_local_console": logon_type_code == "2",
        "is_unlock": logon_type_code == "7",
        "raw_data": inserts  
    }

def get_login_events(max_events=100):

    server = "localhost"
    log_type = "Security"
    extracted = []

    try:
        handle = win32evtlog.OpenEventLog(server, log_type)
    except Exception as e:
        print(f"[LOGIN_EVENTS] Unable to open log: {e}")
        return extracted

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

    events = win32evtlog.ReadEventLog(handle, flags, 0)
    count = 0

    while events and count < max_events:

        for ev in events:

            if ev.EventID not in [4624, 4625]:
                continue

            data = parse_login_event(ev)

            extracted.append(data)
            send_to_apex(data)

            count += 1
            if count >= max_events:
                break

        try:
            events = win32evtlog.ReadEventLog(handle, flags, 0)
        except:
            break

    win32evtlog.CloseEventLog(handle)
    return extracted

def update_login_logs_continuous():
    while monitoring.get():

        logs = get_login_events(50)

        if logs and text_area:
            text_area.insert(None, "\n=== LOGIN EVENTS (Enhanced) ===\n")
            for log in logs:
                text_area.insert(
                    None,
                    (
                        f"[{log['timestamp']}] Event {log['event_id']} | "
                        f"{log['username']}@{log['domain']} | "
                        f"Type:{log['logon_type']} | "
                        f"Src:{log['source_ip']} | Risk:{log['risk_score']} | "
                        f"FailReason:{log['failure_reason']}\n"
                    )
                )
            text_area.see(None)

        time.sleep(60 * 10)  # every 15 minutes (more frequent for SIEM)
