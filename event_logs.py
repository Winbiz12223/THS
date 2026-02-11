# ==================== event_logs.py (Seal-X Extended + Categorized + MITRE + Severity) ====================

import time
from datetime import datetime
import win32evtlog

from apex_connection import send_to_apex
from globals import monitoring, text_area

EVENT_CATEGORIES = {
    4624: "LoginSuccess",
    4625: "LoginFailed",
    4634: "Logoff",
    4648: "ExplicitCredentials",
    4672: "AdminPrivilegesAssigned",
    4688: "ProcessCreated",
    4697: "ServiceInstalled",
    4720: "UserAccountCreated",
    4728: "AdminGroupAdd",
    4732: "LocalAdminGroupAdd",
    4756: "DomainAdminGroupAdd",
    4611: "LSASSAccessAttempt",
    7034: "ServiceCrashed",
    7031: "ServiceTerminated",
    6005: "SystemStartup",
    6006: "SystemShutdown",
    6008: "UnexpectedReboot",
    1000: "ApplicationCrash",
}

SEVERITY_MAP = {
    "LoginSuccess": "info",
    "LoginFailed": "warning",
    "AdminPrivilegesAssigned": "high",
    "ExplicitCredentials": "medium",
    "ProcessCreated": "info",
    "ServiceInstalled": "high",
    "UserAccountCreated": "high",
    "AdminGroupAdd": "critical",
    "LocalAdminGroupAdd": "critical",
    "DomainAdminGroupAdd": "critical",
    "LSASSAccessAttempt": "critical",
    "ServiceCrashed": "warning",
    "ServiceTerminated": "warning",
    "UnexpectedReboot": "high",
    "ApplicationCrash": "medium",
}


MITRE_MAP = {
    4624: [
        {"id": "T1078", "technique": "Valid Accounts", "tactic": "Defense Evasion"},
        {"id": "T1021.001", "technique": "Remote Services: RDP", "tactic": "Lateral Movement"},
    ],
    4625: [
        {"id": "T1110", "technique": "Brute Force", "tactic": "Credential Access"},
    ],
    4634: [
        {"id": "T1078", "technique": "Valid Accounts", "tactic": "Defense Evasion"},
    ],
    4648: [
        {"id": "T1550.002", "technique": "Pass-the-Hash / Alternate Authentication Material", "tactic": "Defense Evasion"},
    ],
    4672: [
        {"id": "T1078.003", "technique": "Local Administrator Account Misuse", "tactic": "Privilege Escalation"},
    ],
    4688: [
        {"id": "T1106", "technique": "Native API Execution", "tactic": "Execution"},
        {"id": "T1059", "technique": "Command and Scripting Interpreter", "tactic": "Execution"},
    ],
    4697: [
        {"id": "T1543.003", "technique": "Windows Service Creation", "tactic": "Persistence"},
    ],
    4720: [
        {"id": "T1136.001", "technique": "Create Account: Local Account", "tactic": "Persistence"},
    ],
    4728: [
        {"id": "T1098", "technique": "Account Manipulation", "tactic": "Privilege Escalation"},
    ],
    4732: [
        {"id": "T1098", "technique": "Account Manipulation", "tactic": "Privilege Escalation"},
    ],
    4756: [
        {"id": "T1098", "technique": "Account Manipulation", "tactic": "Privilege Escalation"},
    ],
    4611: [
        {"id": "T1003.001", "technique": "OS Credential Dumping: LSASS", "tactic": "Credential Access"},
    ],
    7031: [
        {"id": "T1499", "technique": "Endpoint Denial of Service", "tactic": "Impact"},
    ],
    7034: [
        {"id": "T1499", "technique": "Endpoint Denial of Service", "tactic": "Impact"},
    ],
    6008: [
        {"id": "T1495", "technique": "Firmware / Critical OS Failure", "tactic": "Impact"},
    ],
}


SEALX_LOG_CHANNELS = [
    "System",
    "Application",
    "Security",
    "Setup",
    "ForwardedEvents",
    "Windows PowerShell",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-Bits-Client/Operational",
    "Microsoft-Windows-WMI-Activity/Operational",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
]


def categorize_event(event_id):
    return EVENT_CATEGORIES.get(event_id, "Generic")


def severity_from_category(category):
    return SEVERITY_MAP.get(category, "info")


def get_event_logs(log_type="System", max_events=100):

    try:
        handle = win32evtlog.OpenEventLog(None, log_type)
    except Exception as e:
        print(f"[EVENT_LOG] Cannot open {log_type}: {e}")
        return

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

    try:
        events = win32evtlog.ReadEventLog(handle, flags, 0)
    except Exception as e:
        print(f"[EVENT_LOG] Cannot read {log_type}: {e}")
        return

    count = 0

    while events and count < max_events:

        for ev in events:

            if count >= max_events:
                break
            count += 1

            try:
                timestamp = ev.TimeGenerated.Format()
            except:
                timestamp = str(ev.TimeGenerated)

            try:
                message = " ".join([str(s) for s in ev.StringInserts]) if ev.StringInserts else ""
            except:
                message = ""

            event_id = int(ev.EventID)

            category = categorize_event(event_id)
            severity = severity_from_category(category)

            mitre_list = MITRE_MAP.get(event_id, [])
            entry = {
                "type": "EVENT_LOG",
                "timestamp": timestamp,
                "log_type": log_type,
                "source": ev.SourceName,
                "event_id": event_id,
                "category": category,
                "severity": severity,
                "message": message,
                "mitre_attack": mitre_list
            }

            send_to_apex(entry)

        try:
            events = win32evtlog.ReadEventLog(handle, flags, 0)
        except:
            break

    try:
        win32evtlog.CloseEventLog(handle)
    except:
        pass

def update_event_logs_continuous():
    while monitoring.get():
        for channel in SEALX_LOG_CHANNELS:
            get_event_logs(channel, max_events=100)

        time.sleep(300)  # 5 minutes
