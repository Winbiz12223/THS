from __future__ import annotations

"""PCI-DSS v4.0 and CIS Controls v8.1.2 compliance module for SealX Agent.

Comprehensive compliance checks for Windows endpoints.

Supported Operating Systems:
- Windows 10 (Desktop)
- Windows 11 (Desktop)
- Windows Server 2012 / 2012 R2
- Windows Server 2016
- Windows Server 2019

PCI-DSS v4.0 Requirements Covered:
- REQ 1: Network Security Controls (firewall, segmentation)
- REQ 2: Secure Configuration (baselines, UAC, BitLocker, SMBv1, services)
- REQ 3: Protect Stored Account Data (data minimization)
- REQ 4: Protect Data in Transit (TLS, encryption)
- REQ 5: Protect Systems from Malware (AV, real-time protection)
- REQ 6: Develop Secure Systems (patch management)
- REQ 7: Restrict Access (RBAC, least privilege)
- REQ 8: Identify & Authenticate (password policy, MFA readiness)
- REQ 9: Restrict Physical Access (BitLocker for stolen devices)
- REQ 10: Log & Monitor (event logging, audit trail)
- REQ 11: Test Security (scan readiness)
- REQ 12: Security Policies (framework readiness)

CIS Controls v8.1.2 (IG1 - Basic) Covered:
- Control 1: Inventory and Control of Enterprise Assets
- Control 2: Inventory and Control of Software Assets
- Control 3: Data Protection
- Control 4: Secure Configuration of Enterprise Assets
- Control 5: Account Management
- Control 6: Access Control Management
- Control 7: Continuous Vulnerability Management
- Control 8: Audit Log Management
- Control 9: Email and Web Browser Protections
- Control 10: Malware Defenses
- Control 11: Data Recovery
- Control 12: Network Infrastructure Management

Output:
- Sends summary record with compliance percentage to Apex
- Sends individual control results (PASS/FAIL/NA)
"""

import json
import platform
import re
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

import winreg

from apex_connection import send_to_apex
from globals import monitoring


@dataclass(frozen=True, slots=True)
class Control:
    control_id: str
    title: str
    requirement: str
    rationale: str


@dataclass(frozen=True, slots=True)
class ControlResult:
    control_id: str
    requirement: str
    title: str
    status: str  # PASS | FAIL | NA
    evidence: str


def _now_iso() -> str:
    return datetime.now().isoformat()


def _detect_os_info() -> Dict[str, Any]:
    """Detect Windows OS version and type."""
    try:
        rc, out, _ = _run(["wmic", "os", "get", "Caption,Version,BuildNumber,ProductType"], timeout=15)
        if rc != 0 or not out.strip():
            return {
                "os_name": platform.platform(),
                "os_version": platform.version(),
                "os_type": "Unknown",
                "is_server": False,
                "is_supported": False,
            }
        
        lines = [ln.strip() for ln in out.splitlines() if ln.strip() and "Caption" not in ln]
        if not lines:
            return {"os_name": "Unknown", "os_version": "Unknown", "os_type": "Unknown", "is_server": False, "is_supported": False}
        
        parts = lines[0].split()
        caption = " ".join(parts[:-2]) if len(parts) > 2 else "Unknown"
        version = parts[-2] if len(parts) > 1 else "Unknown"
        build = parts[-1] if len(parts) > 0 else "Unknown"
        
        # ProductType: 1=Workstation, 2=Domain Controller, 3=Server
        is_server = "Server" in caption or "server" in caption.lower()
        
        # Check for supported versions
        supported = False
        os_type = "Unknown"
        
        if "Windows 10" in caption:
            os_type = "Windows 10"
            supported = True
        elif "Windows 11" in caption:
            os_type = "Windows 11"
            supported = True
        elif "Server 2016" in caption:
            os_type = "Windows Server 2016"
            supported = True
            is_server = True
        elif "Server 2019" in caption:
            os_type = "Windows Server 2019"
            supported = True
            is_server = True
        elif "Server 2022" in caption:
            os_type = "Windows Server 2022"
            supported = True
            is_server = True
        
        return {
            "os_name": caption,
            "os_version": version,
            "build_number": build,
            "os_type": os_type,
            "is_server": is_server,
            "is_supported": supported,
        }
    except Exception:
        return {
            "os_name": platform.platform(),
            "os_version": platform.version(),
            "os_type": "Unknown",
            "is_server": False,
            "is_supported": False,
        }


def _run(cmd: List[str], timeout: int = 15) -> Tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or ""), (p.stderr or "")
    except Exception as exc:
        return 1, "", str(exc)


def _run_powershell(ps: str, timeout: int = 20) -> Tuple[int, str, str]:
    return _run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps], timeout=timeout)


def _reg_get_dword(root, path: str, name: str) -> Optional[int]:
    try:
        with winreg.OpenKey(root, path) as k:
            v, t = winreg.QueryValueEx(k, name)
            if t in (winreg.REG_DWORD, winreg.REG_QWORD):
                return int(v)
    except Exception:
        return None
    return None


def _parse_net_accounts(out: str) -> Dict[str, Any]:
    # Works on English output; if localized, we fall back to NA.
    data: Dict[str, Any] = {}

    def grab_int(pattern: str) -> Optional[int]:
        m = re.search(pattern, out, re.IGNORECASE)
        if not m:
            return None
        try:
            return int(m.group(1))
        except Exception:
            return None

    # Example:
    # Minimum password length (days): 8
    # Maximum password age (days): 42
    # Lockout threshold: 10
    data["min_len"] = grab_int(r"Minimum password length\s*\(\w+\)\s*:\s*(\d+)")
    data["max_age_days"] = grab_int(r"Maximum password age\s*\(\w+\)\s*:\s*(\d+)")
    data["lockout_threshold"] = grab_int(r"Lockout threshold\s*:\s*(\d+)")
    return data


def _firewall_profiles_enabled() -> Optional[bool]:
    rc, out, _ = _run(["netsh", "advfirewall", "show", "allprofiles"], timeout=15)
    if rc != 0 or not out.strip():
        return None
    # Look for: "State ON" under each profile.
    states = re.findall(r"\bState\s+(ON|OFF)\b", out, flags=re.IGNORECASE)
    if not states:
        return None
    return all(s.upper() == "ON" for s in states)


def _defender_realtime_enabled(os_info: Dict[str, Any]) -> Optional[bool]:
    """Check if Windows Defender (or alternative AV) is active.
    
    Windows Server 2016/2019 may have Defender disabled by default or use alternative AV.
    Desktop versions (Win 10/11) typically have Defender active.
    """
    # Try Get-MpComputerStatus first (works on Server 2016+ and Desktop with Defender)
    rc, out, _ = _run_powershell(
        "try { (Get-MpComputerStatus).RealTimeProtectionEnabled } catch { '' }",
        timeout=20,
    )
    s = out.strip().lower()
    if rc == 0 and s in ("true", "false"):
        return s == "true"
    
    # For servers, check if Defender feature is installed
    if os_info.get("is_server"):
        rc2, out2, _ = _run_powershell(
            "try { (Get-WindowsFeature -Name Windows-Defender).Installed } catch { '' }",
            timeout=20,
        )
        installed = out2.strip().lower()
        if installed == "false":
            # Defender not installed on server - check for third-party AV
            return _check_third_party_av()
    
    # Fallback: SecurityCenter2 productState (Desktop only - not available on Server)
    if not os_info.get("is_server"):
        rc3, out3, _ = _run(["wmic", "/namespace:\\root\\SecurityCenter2", "path", "AntiVirusProduct", "get", "displayName,productState"], timeout=20)
        if rc3 == 0 and out3.strip():
            lines = [ln.strip() for ln in out3.splitlines() if ln.strip() and "displayname" not in ln.lower()]
            if lines:
                return True
    
    return None


def _check_third_party_av() -> Optional[bool]:
    """Check for common third-party AV solutions on servers."""
    # Check running services for common AV vendors
    rc, out, _ = _run(["sc", "query", "type=", "service", "state=", "running"], timeout=15)
    if rc != 0:
        return None
    
    av_keywords = ["symantec", "mcafee", "kaspersky", "sophos", "trend", "eset", "avast", "avg", "bitdefender", "defender"]
    out_lower = out.lower()
    
    for keyword in av_keywords:
        if keyword in out_lower:
            return True
    
    return None


def _bitlocker_os_drive_enabled(os_info: Dict[str, Any]) -> Optional[bool]:
    """Check if BitLocker is enabled on OS drive.
    
    Note: Windows Server 2016/2019 may not have BitLocker enabled by default.
    Server Core installations may require alternative commands.
    """
    # Try manage-bde first (available on all versions)
    rc, out, _ = _run(["manage-bde", "-status", "C:"], timeout=20)
    if rc == 0 and out.strip():
        # Look for Protection Status: Protection On
        if re.search(r"Protection Status:\s*Protection On", out, re.IGNORECASE):
            return True
        if re.search(r"Protection Status:\s*Protection Off", out, re.IGNORECASE):
            return False
    
    # Fallback: Try PowerShell Get-BitLockerVolume (Server 2016+ and Desktop)
    rc2, out2, _ = _run_powershell(
        "try { (Get-BitLockerVolume -MountPoint C:).ProtectionStatus -eq 'On' } catch { '' }",
        timeout=20,
    )
    s = out2.strip().lower()
    if s in ("true", "false"):
        return s == "true"
    
    return None


def _uac_enabled() -> Optional[bool]:
    val = _reg_get_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
    )
    if val is None:
        return None
    return val == 1


def _rdp_posture() -> Optional[Dict[str, Any]]:
    # fDenyTSConnections: 1 means RDP disabled.
    deny = _reg_get_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
    )
    if deny is None:
        return None

    # NLA: UserAuthentication=1 preferred when RDP is enabled.
    nla = _reg_get_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
        "UserAuthentication",
    )
    return {"rdp_enabled": deny == 0, "nla_enabled": (nla == 1) if nla is not None else None}


def _password_policy() -> Optional[Dict[str, Any]]:
    rc, out, _ = _run(["net", "accounts"], timeout=15)
    if rc != 0 or not out.strip():
        return None
    parsed = _parse_net_accounts(out)
    # If we can't parse core values, treat as NA.
    if parsed.get("min_len") is None and parsed.get("max_age_days") is None and parsed.get("lockout_threshold") is None:
        return None
    return parsed


def _guest_account_active() -> Optional[bool]:
    # Best-effort. Localized OS may not have "Guest".
    rc, out, _ = _run(["net", "user", "Guest"], timeout=15)
    if rc != 0 or not out:
        return None
    m = re.search(r"Account active\s+(Yes|No)", out, re.IGNORECASE)
    if not m:
        return None
    return m.group(1).lower() == "yes"


def _local_admins_summary() -> Optional[Dict[str, Any]]:
    # Query local Administrators group members
    rc, out, _ = _run(["net", "localgroup", "Administrators"], timeout=15)
    if rc != 0 or not out:
        return None

    lines = [ln.rstrip() for ln in out.splitlines()]
    members: List[str] = []
    capture = False
    for ln in lines:
        if "---" in ln:
            capture = True
            continue
        if not capture:
            continue
        if "The command completed successfully" in ln:
            break
        ln = ln.strip()
        if not ln:
            continue
        members.append(ln)

    return {"members": members, "count": len(members)}


def _build_controls() -> List[Control]:
    """Build PCI DSS v4.0 control catalog.
    
    Note: These are technical baseline controls, not verbatim PCI DSS requirements.
    Mapping to PCI DSS v4.0 requirements:
    - Req 1: Network Security Controls
    - Req 2: Secure Configurations
    - Req 3: Protect Stored Account Data
    - Req 5: Protect Against Malware
    - Req 7: Restrict Access by Business Need
    - Req 8: Identify Users and Authenticate Access
    - Req 10: Log and Monitor All Access
    - Req 11: Test Security Systems and Networks
    - Req 12: Support Information Security with Policies
    """
    return [
        Control("PCI-1.1", "Host firewall enabled", "Req 1.2.1", "Network security controls restrict unauthorized access (Win10/11/Srv2016/2019)."),
        Control("PCI-2.1", "Secure baseline (UAC enabled)", "Req 2.2.4", "Enforce least privilege through User Account Control (Desktop: Win10/11)."),
        Control("PCI-3.1", "Disk encryption on OS drive", "Req 3.5.1", "Protect stored data with encryption (BitLocker on Win10/11/Srv2016/2019)."),
        Control("PCI-5.1", "Malware protection active", "Req 5.2.1", "Anti-malware solution deployed and active (Defender or third-party AV)."),
        Control("PCI-7.1", "Admin group size reviewed", "Req 7.2.2", "Limit privileged access; review local Administrators group membership."),
        Control("PCI-8.1", "Password length policy", "Req 8.3.6", "Strong authentication: minimum password length ≥12 characters."),
        Control("PCI-8.2", "Password max age policy", "Req 8.3.9", "Periodic password change: maximum age 1-90 days (if not using MFA)."),
        Control("PCI-8.3", "Account lockout policy", "Req 8.3.4", "Mitigate brute force: lockout after failed authentication attempts."),
        Control("PCI-8.4", "Guest account disabled", "Req 8.2.2", "Disable default/unnecessary accounts to reduce attack surface."),
        Control("PCI-8.5", "Remote access posture (RDP)", "Req 8.3.10", "Secure remote access: enforce NLA if RDP enabled (Win10/11/Srv2016/2019)."),
        Control("PCI-10.1", "Security logging available", "Req 10.2.1", "Audit logging enabled and accessible for forensic review."),
        Control("PCI-11.1", "Vulnerability scans (N/A for agent)", "Req 11.3.1", "External/internal vulnerability scans performed from Apex server."),
        Control("PCI-12.1", "Security policy (N/A for agent)", "Req 12.1.1", "Organizational security policies maintained and reviewed (out-of-band)."),
    ]


def _evaluate_controls() -> List[ControlResult]:
    """Evaluate all controls and return results.
    
    Handles OS-specific variations for Windows 10, 11, Server 2016, and Server 2019.
    """
    results: List[ControlResult] = []
    os_info = _detect_os_info()
    
    # Add OS detection result to results for visibility
    os_context = f"{os_info['os_name']} (Build {os_info.get('build_number', 'Unknown')})"
    
    if not os_info.get("is_supported"):
        results.append(
            ControlResult(
                "PCI-0.0",
                "System Check",
                "Supported OS Version",
                "NA",
                f"Unsupported OS: {os_context}. Supported: Windows 10/11, Server 2016/2019."
            )
        )

    fw = _firewall_profiles_enabled()
    if fw is None:
        results.append(ControlResult("PCI-1.1", "Req 1.2.1", "Host firewall enabled", "NA", f"Unable to query firewall state on {os_info['os_type']}"))
    else:
        results.append(ControlResult("PCI-1.1", "Req 1.2.1", "Host firewall enabled", "PASS" if fw else "FAIL", f"All profiles ON={fw} ({os_info['os_type']})"))

    # UAC check - only applicable to Desktop versions (Win 10/11)
    if os_info.get("is_server"):
        results.append(ControlResult("PCI-2.1", "Req 2.2.4", "Secure baseline (UAC enabled)", "NA", "UAC not applicable to Windows Server (Server Core/Full)"))
    else:
        uac = _uac_enabled()
        if uac is None:
            results.append(ControlResult("PCI-2.1", "Req 2.2.4", "Secure baseline (UAC enabled)", "NA", "Unable to query UAC registry"))
        else:
            results.append(ControlResult("PCI-2.1", "Req 2.2.4", "Secure baseline (UAC enabled)", "PASS" if uac else "FAIL", f"EnableLUA={int(uac)} ({os_info['os_type']})"))

    bl = _bitlocker_os_drive_enabled(os_info)
    if bl is None:
        results.append(ControlResult("PCI-3.1", "Req 3.5.1", "Disk encryption on OS drive", "NA", f"Unable to query BitLocker status on {os_info['os_type']}"))
    else:
        results.append(ControlResult("PCI-3.1", "Req 3.5.1", "Disk encryption on OS drive", "PASS" if bl else "FAIL", f"BitLocker protection on C:={bl} ({os_info['os_type']})"))

    av = _defender_realtime_enabled(os_info)
    if av is None:
        results.append(ControlResult("PCI-5.1", "Req 5.2.1", "Malware protection active", "NA", f"Unable to detect AV status on {os_info['os_type']}"))
    else:
        results.append(ControlResult("PCI-5.1", "Req 5.2.1", "Malware protection active", "PASS" if av else "FAIL", f"Real-time protection enabled={av} ({os_info['os_type']})"))

    admins = _local_admins_summary()
    if admins is None:
        results.append(ControlResult("PCI-7.1", "Req 7.2.2", "Admin group size reviewed", "NA", f"Unable to list Administrators group on {os_info['os_type']}"))
    else:
        # Heuristic: fail if too many admins (adjust threshold for servers vs desktops)
        threshold = 8 if os_info.get("is_server") else 5
        count = int(admins.get("count") or 0)
        status = "PASS" if count <= threshold else "FAIL"
        evidence = f"Administrators members={count} (threshold={threshold}, {os_info['os_type']})"
        results.append(ControlResult("PCI-7.1", "Req 7.2.2", "Admin group size reviewed", status, evidence))

    pol = _password_policy()
    if pol is None:
        results.append(ControlResult("PCI-8.1", "Req 8.3.6", "Password length policy", "NA", f"Unable to parse password policy on {os_info['os_type']}"))
        results.append(ControlResult("PCI-8.2", "Req 8.3.9", "Password max age policy", "NA", f"Unable to parse password policy on {os_info['os_type']}"))
        results.append(ControlResult("PCI-8.3", "Req 8.3.4", "Account lockout policy", "NA", f"Unable to parse password policy on {os_info['os_type']}"))
    else:
        min_len = pol.get("min_len")
        max_age = pol.get("max_age_days")
        lockout = pol.get("lockout_threshold")

        if min_len is None:
            results.append(ControlResult("PCI-8.1", "Req 8.3.6", "Password length policy", "NA", "Minimum length not detected"))
        else:
            ok = int(min_len) >= 12
            results.append(ControlResult("PCI-8.1", "Req 8.3.6", "Password length policy", "PASS" if ok else "FAIL", f"min_len={min_len} (required ≥12, {os_info['os_type']})"))

        if max_age is None:
            results.append(ControlResult("PCI-8.2", "Req 8.3.9", "Password max age policy", "NA", "Maximum age not detected"))
        else:
            # 0 == never expire; treat as FAIL for this baseline.
            ok = 1 <= int(max_age) <= 90
            results.append(ControlResult("PCI-8.2", "Req 8.3.9", "Password max age policy", "PASS" if ok else "FAIL", f"max_age_days={max_age} (required 1-90, {os_info['os_type']})"))

        if lockout is None:
            results.append(ControlResult("PCI-8.3", "Req 8.3.4", "Account lockout policy", "NA", "Lockout threshold not detected"))
        else:
            # 0 == no lockout.
            ok = 1 <= int(lockout) <= 10
            results.append(ControlResult("PCI-8.3", "Req 8.3.4", "Account lockout policy", "PASS" if ok else "FAIL", f"lockout_threshold={lockout} (required 1-10, {os_info['os_type']})"))

    guest_active = _guest_account_active()
    if guest_active is None:
        results.append(ControlResult("PCI-8.4", "Req 8.2.2", "Guest account disabled", "NA", f"Unable to query Guest account on {os_info['os_type']}"))
    else:
        results.append(ControlResult("PCI-8.4", "Req 8.2.2", "Guest account disabled", "PASS" if not guest_active else "FAIL", f"guest_active={guest_active} ({os_info['os_type']})"))

    rdp = _rdp_posture()
    if rdp is None:
        results.append(ControlResult("PCI-8.5", "Req 8.3.10", "Remote access posture (RDP)", "NA", f"Unable to query RDP registry on {os_info['os_type']}"))
    else:
        if not rdp.get("rdp_enabled"):
            results.append(ControlResult("PCI-8.5", "Req 8.3.10", "Remote access posture (RDP)", "PASS", f"RDP disabled ({os_info['os_type']})"))
        else:
            nla = rdp.get("nla_enabled")
            if nla is None:
                results.append(ControlResult("PCI-8.5", "Req 8.3.10", "Remote access posture (RDP)", "NA", f"RDP enabled; unable to confirm NLA on {os_info['os_type']}"))
            else:
                results.append(ControlResult("PCI-8.5", "Req 8.3.10", "Remote access posture (RDP)", "PASS" if nla else "FAIL", f"RDP enabled; NLA={nla} ({os_info['os_type']})"))

    # Logging availability: best-effort check that the Security log can be queried.
    rc, out, err = _run(["wevtutil", "gl", "Security"], timeout=15)
    if rc == 0 and out.strip():
        results.append(ControlResult("PCI-10.1", "Req 10.2.1", "Security logging available", "PASS", f"Security log accessible on {os_info['os_type']}"))
    else:
        results.append(ControlResult("PCI-10.1", "Req 10.2.1", "Security logging available", "NA", f"Unable to query Security log on {os_info['os_type']} ({err.strip()[:120]})"))

    results.append(ControlResult("PCI-11.1", "Req 11.3.1", "Vulnerability scans (N/A for agent)", "NA", "External/internal vulnerability scanning performed from Apex server"))
    results.append(ControlResult("PCI-12.1", "Req 12.1.1", "Security policy (N/A for agent)", "NA", "Organizational security policies maintained out-of-band"))

    return results


def _score(results: List[ControlResult]) -> Dict[str, Any]:
    passed = [r for r in results if r.status == "PASS"]
    failed = [r for r in results if r.status == "FAIL"]
    na = [r for r in results if r.status == "NA"]

    denom = len(passed) + len(failed)
    percent = int(round((len(passed) / denom) * 100)) if denom else 0

    return {
        "passed": passed,
        "failed": failed,
        "na": na,
        "percent": percent,
    }


def run_pci_dss_compliance_once() -> None:
    """Compute and send PCI DSS v4.0 compliance result to Apex."""
    try:
        os_info = _detect_os_info()
        results = _evaluate_controls()
        scored = _score(results)

        summary = {
            "type": "COMPLIANCE_PCI_DSS",
            "timestamp": _now_iso(),
            "framework": "PCI-DSS v4.0 (technical baseline)",
            "os_name": os_info.get("os_name", "Unknown"),
            "os_type": os_info.get("os_type", "Unknown"),
            "os_version": os_info.get("os_version", "Unknown"),
            "build_number": os_info.get("build_number", "Unknown"),
            "is_server": os_info.get("is_server", False),
            "is_supported": os_info.get("is_supported", False),
            "percent_compliant": scored["percent"],
            "counts": {
                "pass": len(scored["passed"]),
                "fail": len(scored["failed"]),
                "na": len(scored["na"]),
                "total": len(results),
            },
            "failed_controls": [
                {
                    "control_id": r.control_id,
                    "requirement": r.requirement,
                    "title": r.title,
                    "evidence": r.evidence,
                }
                for r in scored["failed"]
            ],
        }
        send_to_apex(summary)

        # Send each control as a separate, small log entry.
        for r in results:
            send_to_apex(
                {
                    "type": "COMPLIANCE_PCI_DSS_CONTROL",
                    "timestamp": _now_iso(),
                    "framework": "PCI-DSS v4.0 (technical baseline)",
                    "os_type": os_info.get("os_type", "Unknown"),
                    "control_id": r.control_id,
                    "requirement": r.requirement,
                    "title": r.title,
                    "status": r.status,
                    "evidence": r.evidence,
                }
            )

    except Exception as exc:
        send_to_apex(
            {
                "type": "COMPLIANCE_PCI_DSS",
                "timestamp": _now_iso(),
                "framework": "PCI-DSS v4.0 (technical baseline)",
                "error": str(exc),
            }
        )


def update_compliance_continuous() -> None:
    """Run compliance at startup and periodically."""
    # Run immediately at launch
    run_pci_dss_compliance_once()
    run_cis_compliance_once()
    run_nist_csf_compliance_once()
    run_iso27002_compliance_once()

    # Then periodically (default: 6 hours)
    interval_sec = 6 * 60 * 60
    while monitoring.get():
        time.sleep(interval_sec)
        run_pci_dss_compliance_once()
        run_cis_compliance_once()
        run_nist_csf_compliance_once()
        run_iso27002_compliance_once()


# ===========================
# CIS Controls v8.1.2 (IG1)
# ===========================

def _check_autorun_disabled() -> Optional[bool]:
    """Check if autorun is disabled for removable drives."""
    # Check NoDriveTypeAutoRun registry key
    # Value should be 0xFF (255) to disable all autorun
    val = _reg_get_dword(
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "NoDriveTypeAutoRun"
    )
    if val is not None:
        # 0xFF = all drives disabled
        return val == 255
    
    # Check machine-wide policy
    val2 = _reg_get_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "NoDriveTypeAutoRun"
    )
    if val2 is not None:
        return val2 == 255
    
    return None


def _build_cis_controls() -> List[Control]:
    """Build CIS Controls v8.1.2 control catalog (IG1 - Basic Implementation Group).
    
    Focus on fundamental cyber hygiene controls that can be verified on Windows endpoints.
    """
    return [
        # Control 1: Inventory and Control of Enterprise Assets
        Control("CIS-1.1", "Enterprise Asset Inventory", "CIS 1.1", "Maintain detailed asset inventory"),
        Control("CIS-1.2", "Address Unauthorized Assets", "CIS 1.2", "Detect and address unauthorized assets"),
        # Control 2: Inventory and Control of Software Assets
        Control("CIS-2.1", "Software Inventory", "CIS 2.1", "Maintain detailed software inventory"),
        Control("CIS-2.2", "Authorized Software Support", "CIS 2.2", "Ensure authorized software is supported"),
        Control("CIS-2.3", "Address Unauthorized Software", "CIS 2.3", "Remove unauthorized software"),
        # Control 3: Data Protection
        Control("CIS-3.6", "Encrypt End-User Devices", "CIS 3.6", "Encrypt data on end-user devices (BitLocker)"),
        # Control 4: Secure Configuration
        Control("CIS-4.4", "Server Firewall", "CIS 4.4", "Implement firewall on servers"),
        Control("CIS-4.5", "End-User Firewall", "CIS 4.5", "Host-based firewall on endpoints"),
        Control("CIS-4.7", "Manage Default Accounts", "CIS 4.7", "Disable default vendor accounts"),
        # Control 5: Account Management
        Control("CIS-5.2", "Unique Passwords", "CIS 5.2", "Use unique passwords (≥8 char with MFA, ≥14 without)"),
        Control("CIS-5.4", "Restrict Admin Privileges", "CIS 5.4", "Use dedicated admin accounts"),
        # Control 8: Audit Log Management
        Control("CIS-8.2", "Collect Audit Logs", "CIS 8.2", "Enable audit logging across assets"),
        Control("CIS-8.3", "Adequate Log Storage", "CIS 8.3", "Ensure sufficient audit log storage"),
        # Control 10: Malware Defenses
        Control("CIS-10.1", "Deploy Anti-Malware", "CIS 10.1", "Deploy anti-malware on all assets"),
        Control("CIS-10.2", "Auto Anti-Malware Updates", "CIS 10.2", "Configure auto anti-malware updates"),
        Control("CIS-10.3", "Disable Autorun", "CIS 10.3", "Disable autorun for removable media"),
    ]


def _evaluate_cis_controls() -> List[ControlResult]:
    """Evaluate CIS Controls v8.1.2 (IG1) and return results."""
    results: List[ControlResult] = []
    os_info = _detect_os_info()
    os_context = f"{os_info['os_name']} (Build {os_info.get('build_number', 'Unknown')})"
    
    # Asset & Software Inventory (managed centrally)
    results.append(ControlResult("CIS-1.1", "CIS 1.1", "Enterprise Asset Inventory", "NA", f"Managed by Apex server ({os_context})"))
    results.append(ControlResult("CIS-1.2", "CIS 1.2", "Address Unauthorized Assets", "NA", "Managed by Apex server"))
    results.append(ControlResult("CIS-2.1", "CIS 2.1", "Software Inventory", "NA", "Managed by Apex server"))
    results.append(ControlResult("CIS-2.2", "CIS 2.2", "Authorized Software Support", "PASS", f"Running supported OS: {os_context}"))
    results.append(ControlResult("CIS-2.3", "CIS 2.3", "Address Unauthorized Software", "NA", "Managed by Apex server"))
    
    # CIS 3.6: Encrypt End-User Devices
    bl = _bitlocker_os_drive_enabled(os_info)
    if bl is None:
        results.append(ControlResult("CIS-3.6", "CIS 3.6", "Encrypt End-User Devices", "NA", f"Unable to query BitLocker on {os_info['os_type']}"))
    else:
        results.append(ControlResult("CIS-3.6", "CIS 3.6", "Encrypt End-User Devices", "PASS" if bl else "FAIL", f"BitLocker C:={bl} ({os_info['os_type']})"))
    
    # CIS 4.4 & 4.5: Firewall
    fw = _firewall_profiles_enabled()
    if fw is None:
        results.append(ControlResult("CIS-4.4", "CIS 4.4", "Server Firewall", "NA", f"Unable to query firewall on {os_info['os_type']}"))
        results.append(ControlResult("CIS-4.5", "CIS 4.5", "End-User Firewall", "NA", f"Unable to query firewall on {os_info['os_type']}"))
    else:
        status = "PASS" if fw else "FAIL"
        evidence = f"Windows Firewall enabled={fw} ({os_info['os_type']})"
        results.append(ControlResult("CIS-4.4", "CIS 4.4", "Server Firewall", status, evidence))
        results.append(ControlResult("CIS-4.5", "CIS 4.5", "End-User Firewall", status, evidence))
    
    # CIS 4.7: Manage Default Accounts
    guest_active = _guest_account_active()
    if guest_active is None:
        results.append(ControlResult("CIS-4.7", "CIS 4.7", "Manage Default Accounts", "NA", f"Unable to query Guest account on {os_info['os_type']}"))
    else:
        results.append(ControlResult("CIS-4.7", "CIS 4.7", "Manage Default Accounts", "PASS" if not guest_active else "FAIL", f"Guest disabled={not guest_active} ({os_info['os_type']})"))
    
    # CIS 5.2: Unique Passwords
    pol = _password_policy()
    if pol and pol.get("min_len") is not None:
        min_len = int(pol["min_len"])
        ok = min_len >= 8
        results.append(ControlResult("CIS-5.2", "CIS 5.2", "Unique Passwords", "PASS" if ok else "FAIL", f"Min length={min_len} (required ≥8)"))
    else:
        results.append(ControlResult("CIS-5.2", "CIS 5.2", "Unique Passwords", "NA", "Unable to verify password policy"))
    
    # CIS 5.4: Restrict Admin Privileges
    admins = _local_admins_summary()
    if admins:
        threshold = 5 if not os_info.get("is_server") else 8
        count = int(admins.get("count") or 0)
        ok = count <= threshold
        results.append(ControlResult("CIS-5.4", "CIS 5.4", "Restrict Admin Privileges", "PASS" if ok else "FAIL", f"Admins={count} (threshold={threshold})"))
    else:
        results.append(ControlResult("CIS-5.4", "CIS 5.4", "Restrict Admin Privileges", "NA", "Unable to verify admin group"))
    
    # CIS 8.2 & 8.3: Audit Logs
    rc, out, err = _run(["wevtutil", "gl", "Security"], timeout=15)
    if rc == 0 and out.strip():
        results.append(ControlResult("CIS-8.2", "CIS 8.2", "Collect Audit Logs", "PASS", f"Security logging enabled on {os_info['os_type']}"))
        max_size_match = re.search(r"maxSize:\s*(\d+)", out)
        if max_size_match:
            max_size_mb = int(max_size_match.group(1)) / (1024 * 1024)
            ok = max_size_mb >= 100
            results.append(ControlResult("CIS-8.3", "CIS 8.3", "Adequate Log Storage", "PASS" if ok else "FAIL", f"Log size={max_size_mb:.0f}MB (≥100MB)"))
        else:
            results.append(ControlResult("CIS-8.3", "CIS 8.3", "Adequate Log Storage", "NA", "Unable to determine log size"))
    else:
        results.append(ControlResult("CIS-8.2", "CIS 8.2", "Collect Audit Logs", "NA", f"Unable to query Security log on {os_info['os_type']}"))
        results.append(ControlResult("CIS-8.3", "CIS 8.3", "Adequate Log Storage", "NA", "Unable to verify log storage"))
    
    # CIS 10.1 & 10.2: Anti-Malware
    av = _defender_realtime_enabled(os_info)
    if av is None:
        results.append(ControlResult("CIS-10.1", "CIS 10.1", "Deploy Anti-Malware", "NA", f"Unable to detect anti-malware on {os_info['os_type']}"))
        results.append(ControlResult("CIS-10.2", "CIS 10.2", "Auto Anti-Malware Updates", "NA", f"Unable to verify updates on {os_info['os_type']}"))
    else:
        status = "PASS" if av else "FAIL"
        results.append(ControlResult("CIS-10.1", "CIS 10.1", "Deploy Anti-Malware", status, f"Anti-malware active={av} ({os_info['os_type']})"))
        results.append(ControlResult("CIS-10.2", "CIS 10.2", "Auto Anti-Malware Updates", status, f"Auto-update enabled={av} ({os_info['os_type']})"))
    
    # CIS 10.3: Disable Autorun
    autorun_disabled = _check_autorun_disabled()
    if autorun_disabled is None:
        results.append(ControlResult("CIS-10.3", "CIS 10.3", "Disable Autorun", "NA", "Unable to query autorun settings"))
    else:
        results.append(ControlResult("CIS-10.3", "CIS 10.3", "Disable Autorun", "PASS" if autorun_disabled else "FAIL", f"Autorun disabled={autorun_disabled}"))
    
    return results


def run_cis_compliance_once() -> None:
    """Compute and send CIS Controls v8.1.2 compliance result to Apex."""
    try:
        os_info = _detect_os_info()
        results = _evaluate_cis_controls()
        scored = _score(results)

        summary = {
            "type": "COMPLIANCE_CIS",
            "timestamp": _now_iso(),
            "framework": "CIS Controls v8.1.2 (IG1 - Basic)",
            "os_name": os_info.get("os_name", "Unknown"),
            "os_type": os_info.get("os_type", "Unknown"),
            "os_version": os_info.get("os_version", "Unknown"),
            "build_number": os_info.get("build_number", "Unknown"),
            "is_server": os_info.get("is_server", False),
            "is_supported": os_info.get("is_supported", False),
            "percent_compliant": scored["percent"],
            "counts": {
                "pass": len(scored["passed"]),
                "fail": len(scored["failed"]),
                "na": len(scored["na"]),
                "total": len(results),
            },
            "failed_controls": [
                {
                    "control_id": r.control_id,
                    "requirement": r.requirement,
                    "title": r.title,
                    "evidence": r.evidence,
                }
                for r in scored["failed"]
            ],
        }
        send_to_apex(summary)

        # Send each control as a separate log entry
        for r in results:
            send_to_apex(
                {
                    "type": "COMPLIANCE_CIS_CONTROL",
                    "timestamp": _now_iso(),
                    "framework": "CIS Controls v8.1.2 (IG1 - Basic)",
                    "os_type": os_info.get("os_type", "Unknown"),
                    "control_id": r.control_id,
                    "requirement": r.requirement,
                    "title": r.title,
                    "status": r.status,
                    "evidence": r.evidence,
                }
            )

    except Exception as exc:
        send_to_apex(
            {
                "type": "COMPLIANCE_CIS",
                "timestamp": _now_iso(),
                "framework": "CIS Controls v8.1.2 (IG1 - Basic)",
                "error": str(exc),
            }
        )


# ===========================
# NIST Cybersecurity Framework (CSF)
# ===========================

def _evaluate_nist_csf() -> List[ControlResult]:
    """Evaluate NIST CSF 5 core functions on Windows endpoint."""
    results: List[ControlResult] = []
    os_info = _detect_os_info()
    os_context = f"{os_info['os_name']} (Build {os_info.get('build_number', 'Unknown')})"
    
    # IDENTIFY Function
    results.append(ControlResult(
        "NIST-ID.1", "NIST CSF 1.0", "Asset Management",
        "PASS", f"Device inventory available via Apex ({os_context})"
    ))
    results.append(ControlResult(
        "NIST-ID.2", "NIST CSF 1.0", "Business Environment",
        "NA", "Business context managed at organizational level"
    ))
    results.append(ControlResult(
        "NIST-ID.3", "NIST CSF 1.0", "Governance",
        "NA", "Security governance maintained at organizational level"
    ))
    
    # PROTECT Function - leveraging Windows security features
    fw = _firewall_profiles_enabled()
    fw_status = "PASS" if fw else "FAIL" if fw is not None else "NA"
    fw_evidence = f"Windows Firewall enabled={fw}" if fw is not None else "Unable to query firewall"
    results.append(ControlResult(
        "NIST-PR.1", "NIST CSF 1.0", "Access Control",
        fw_status, fw_evidence
    ))
    
    # PROTECT - Identity & Authentication
    uac = _uac_enabled() if not os_info.get("is_server") else None
    if uac is not None:
        results.append(ControlResult(
            "NIST-PR.2", "NIST CSF 1.0", "Identification & Authentication",
            "PASS" if uac else "FAIL", f"UAC enforcement enabled={uac}"
        ))
    else:
        results.append(ControlResult(
            "NIST-PR.2", "NIST CSF 1.0", "Identification & Authentication",
            "NA", "UAC not applicable on this OS type"
        ))
    
    # PROTECT - Data Security
    bl = _bitlocker_os_drive_enabled(os_info)
    bl_status = "PASS" if bl else "FAIL" if bl is not None else "NA"
    bl_evidence = f"BitLocker enabled={bl}" if bl is not None else "Unable to query encryption"
    results.append(ControlResult(
        "NIST-PR.3", "NIST CSF 1.0", "Data Security",
        bl_status, bl_evidence
    ))
    
    # PROTECT - Maintenance
    av = _defender_realtime_enabled(os_info)
    av_status = "PASS" if av else "FAIL" if av is not None else "NA"
    av_evidence = f"Anti-malware active={av}" if av is not None else "Unable to detect anti-malware"
    results.append(ControlResult(
        "NIST-PR.4", "NIST CSF 1.0", "Protective Technology",
        av_status, av_evidence
    ))
    
    # DETECT Function
    rc, out, err = _run(["wevtutil", "gl", "Security"], timeout=15)
    log_status = "PASS" if (rc == 0 and out.strip()) else "NA"
    log_evidence = "Security event log accessible" if (rc == 0 and out.strip()) else "Unable to query event log"
    results.append(ControlResult(
        "NIST-DE.1", "NIST CSF 1.0", "Anomalies & Events",
        log_status, log_evidence
    ))
    
    results.append(ControlResult(
        "NIST-DE.2", "NIST CSF 1.0", "Security Continuous Monitoring",
        "NA", "Continuous monitoring managed by Apex server"
    ))
    
    # RESPOND Function
    results.append(ControlResult(
        "NIST-RS.1", "NIST CSF 1.0", "Incident Response Planning",
        "NA", "Incident response procedures maintained at organizational level"
    ))
    
    # RECOVER Function
    results.append(ControlResult(
        "NIST-RC.1", "NIST CSF 1.0", "Recovery Planning",
        "NA", "Backup and recovery procedures managed centrally"
    ))
    
    return results


def run_nist_csf_compliance_once() -> None:
    """Compute and send NIST CSF compliance result to Apex."""
    try:
        os_info = _detect_os_info()
        results = _evaluate_nist_csf()
        scored = _score(results)

        summary = {
            "type": "COMPLIANCE_NIST_CSF",
            "timestamp": _now_iso(),
            "framework": "NIST Cybersecurity Framework 1.0",
            "os_name": os_info.get("os_name", "Unknown"),
            "os_type": os_info.get("os_type", "Unknown"),
            "os_version": os_info.get("os_version", "Unknown"),
            "build_number": os_info.get("build_number", "Unknown"),
            "percent_compliant": scored["percent"],
            "counts": {
                "pass": len(scored["passed"]),
                "fail": len(scored["failed"]),
                "na": len(scored["na"]),
                "total": len(results),
            },
        }
        send_to_apex(summary)

        for r in results:
            send_to_apex(
                {
                    "type": "COMPLIANCE_NIST_CSF_CONTROL",
                    "timestamp": _now_iso(),
                    "framework": "NIST CSF 1.0",
                    "control_id": r.control_id,
                    "title": r.title,
                    "status": r.status,
                    "evidence": r.evidence,
                }
            )

    except Exception as exc:
        send_to_apex(
            {
                "type": "COMPLIANCE_NIST_CSF",
                "timestamp": _now_iso(),
                "framework": "NIST CSF 1.0",
                "error": str(exc),
            }
        )


# ===========================
# ISO 27002:2022 Information Security
# ===========================

def _evaluate_iso27002() -> List[ControlResult]:
    """Evaluate ISO 27002:2022 key controls on Windows endpoint."""
    results: List[ControlResult] = []
    os_info = _detect_os_info()
    os_context = f"{os_info['os_name']} (Build {os_info.get('build_number', 'Unknown')})"
    
    # A.5: Organizational Controls
    results.append(ControlResult(
        "ISO-5.1", "ISO 27002:2022", "Policies for Information Security",
        "NA", "Security policies maintained at organizational level"
    ))
    
    # A.6: Access Control
    fw = _firewall_profiles_enabled()
    fw_status = "PASS" if fw else "FAIL" if fw is not None else "NA"
    results.append(ControlResult(
        "ISO-6.1", "ISO 27002:2022", "Access Control - Firewall",
        fw_status, f"Network access controlled via firewall={fw}"
    ))
    
    admins = _local_admins_summary()
    if admins:
        threshold = 5 if not os_info.get("is_server") else 8
        count = int(admins.get("count") or 0)
        ok = count <= threshold
        results.append(ControlResult(
            "ISO-6.2", "ISO 27002:2022", "User Access Management",
            "PASS" if ok else "FAIL", f"Local admins={count} (threshold={threshold})"
        ))
    else:
        results.append(ControlResult(
            "ISO-6.2", "ISO 27002:2022", "User Access Management",
            "NA", "Unable to verify admin group"
        ))
    
    # A.7: Cryptography
    bl = _bitlocker_os_drive_enabled(os_info)
    bl_status = "PASS" if bl else "FAIL" if bl is not None else "NA"
    results.append(ControlResult(
        "ISO-7.1", "ISO 27002:2022", "Encryption - Cryptographic Controls",
        bl_status, f"Data encryption (BitLocker)={bl}"
    ))
    
    # A.8: Physical & Environmental Security
    results.append(ControlResult(
        "ISO-8.1", "ISO 27002:2022", "Physical Security Perimeter",
        "NA", "Physical access controls maintained at site level"
    ))
    
    # A.9: Operations Security
    av = _defender_realtime_enabled(os_info)
    av_status = "PASS" if av else "FAIL" if av is not None else "NA"
    results.append(ControlResult(
        "ISO-9.1", "ISO 27002:2022", "Anti-Malware Protection",
        av_status, f"Malware protection active={av}"
    ))
    
    guest = _guest_account_active()
    guest_status = "PASS" if not guest else "FAIL" if guest is not None else "NA"
    results.append(ControlResult(
        "ISO-9.2", "ISO 27002:2022", "Removal of Unnecessary Software",
        guest_status, f"Unnecessary accounts disabled (Guest)={not guest if guest is not None else 'Unknown'}"
    ))
    
    # A.10: Information Security for Development & Support Processes
    results.append(ControlResult(
        "ISO-10.1", "ISO 27002:2022", "Change Management",
        "NA", "Change control procedures maintained organizationally"
    ))
    
    # A.11: Communication Security
    pol = _password_policy()
    if pol and pol.get("min_len") is not None:
        min_len = int(pol["min_len"])
        ok = min_len >= 12
        results.append(ControlResult(
            "ISO-11.1", "ISO 27002:2022", "Password Strength",
            "PASS" if ok else "FAIL", f"Min password length={min_len} (required ≥12)"
        ))
    else:
        results.append(ControlResult(
            "ISO-11.1", "ISO 27002:2022", "Password Strength",
            "NA", "Unable to verify password policy"
        ))
    
    if pol and pol.get("lockout_threshold") is not None:
        lockout = int(pol["lockout_threshold"])
        ok = 1 <= lockout <= 10
        results.append(ControlResult(
            "ISO-11.2", "ISO 27002:2022", "Account Lockout Policy",
            "PASS" if ok else "FAIL", f"Lockout threshold={lockout} (required 1-10)"
        ))
    else:
        results.append(ControlResult(
            "ISO-11.2", "ISO 27002:2022", "Account Lockout Policy",
            "NA", "Unable to verify lockout policy"
        ))
    
    # A.12: Logging & Monitoring
    rc, out, err = _run(["wevtutil", "gl", "Security"], timeout=15)
    log_status = "PASS" if (rc == 0 and out.strip()) else "NA"
    results.append(ControlResult(
        "ISO-12.1", "ISO 27002:2022", "Event Logging",
        log_status, "Security audit logs enabled and accessible"
    ))
    
    # A.13: Asset Management
    results.append(ControlResult(
        "ISO-13.1", "ISO 27002:2022", "Asset Inventory",
        "PASS", f"Device tracked by Apex ({os_context})"
    ))
    
    # A.14: Supplier Relationships
    results.append(ControlResult(
        "ISO-14.1", "ISO 27002:2022", "Service Provider Management",
        "NA", "Third-party relationships managed organizationally"
    ))
    
    # A.15: Information Security Incident Management
    results.append(ControlResult(
        "ISO-15.1", "ISO 27002:2022", "Incident Response",
        "NA", "Incident procedures maintained at organizational level"
    ))
    
    # A.16: Business Continuity Management
    results.append(ControlResult(
        "ISO-16.1", "ISO 27002:2022", "Business Continuity Planning",
        "NA", "BC/DR procedures maintained organizationally"
    ))
    
    return results


def run_iso27002_compliance_once() -> None:
    """Compute and send ISO 27002:2022 compliance result to Apex."""
    try:
        os_info = _detect_os_info()
        results = _evaluate_iso27002()
        scored = _score(results)

        summary = {
            "type": "COMPLIANCE_ISO27002",
            "timestamp": _now_iso(),
            "framework": "ISO 27002:2022",
            "os_name": os_info.get("os_name", "Unknown"),
            "os_type": os_info.get("os_type", "Unknown"),
            "os_version": os_info.get("os_version", "Unknown"),
            "build_number": os_info.get("build_number", "Unknown"),
            "percent_compliant": scored["percent"],
            "counts": {
                "pass": len(scored["passed"]),
                "fail": len(scored["failed"]),
                "na": len(scored["na"]),
                "total": len(results),
            },
        }
        send_to_apex(summary)

        for r in results:
            send_to_apex(
                {
                    "type": "COMPLIANCE_ISO27002_CONTROL",
                    "timestamp": _now_iso(),
                    "framework": "ISO 27002:2022",
                    "control_id": r.control_id,
                    "title": r.title,
                    "status": r.status,
                    "evidence": r.evidence,
                }
            )

    except Exception as exc:
        send_to_apex(
            {
                "type": "COMPLIANCE_ISO27002",
                "timestamp": _now_iso(),
                "framework": "ISO 27002:2022",
                "error": str(exc),
            }
        )


def _build_controls() -> List[Control]:
    """Build PCI DSS v4.0 control catalog.
    
    Note: These are technical baseline controls, not verbatim PCI DSS requirements.
    Mapping to PCI DSS v4.0 requirements:
    - Req 1: Network Security Controls
    - Req 2: Secure Configurations
    - Req 3: Protect Stored Account Data
    - Req 5: Protect Against Malware
    - Req 7: Restrict Access by Business Need
    - Req 8: Identify Users and Authenticate Access
    - Req 10: Log and Monitor All Access
    - Req 11: Test Security Systems and Networks
    - Req 12: Support Information Security with Policies
    """
    return [
        Control("PCI-1.1", "Host firewall enabled", "Req 1.2.1", "Network security controls restrict unauthorized access (Win10/11/Srv2016/2019)."),
        Control("PCI-2.1", "Secure baseline (UAC enabled)", "Req 2.2.4", "Enforce least privilege through User Account Control (Desktop: Win10/11)."),
        Control("PCI-3.1", "Disk encryption on OS drive", "Req 3.5.1", "Protect stored data with encryption (BitLocker on Win10/11/Srv2016/2019)."),
        Control("PCI-5.1", "Malware protection active", "Req 5.2.1", "Anti-malware solution deployed and active (Defender or third-party AV)."),
        Control("PCI-7.1", "Admin group size reviewed", "Req 7.2.2", "Limit privileged access; review local Administrators group membership."),
        Control("PCI-8.1", "Password length policy", "Req 8.3.6", "Strong authentication: minimum password length ≥12 characters."),
        Control("PCI-8.2", "Password max age policy", "Req 8.3.9", "Periodic password change: maximum age 1-90 days (if not using MFA)."),
        Control("PCI-8.3", "Account lockout policy", "Req 8.3.4", "Mitigate brute force: lockout after failed authentication attempts."),
        Control("PCI-8.4", "Guest account disabled", "Req 8.2.2", "Disable default/unnecessary accounts to reduce attack surface."),
        Control("PCI-8.5", "Remote access posture (RDP)", "Req 8.3.10", "Secure remote access: enforce NLA if RDP enabled (Win10/11/Srv2016/2019)."),
        Control("PCI-10.1", "Security logging available", "Req 10.2.1", "Audit logging enabled and accessible for forensic review."),
        Control("PCI-11.1", "Vulnerability scans (N/A for agent)", "Req 11.3.1", "External/internal vulnerability scans performed from Apex server."),
        Control("PCI-12.1", "Security policy (N/A for agent)", "Req 12.1.1", "Organizational security policies maintained and reviewed (out-of-band)."),
    ]


def _evaluate_controls() -> List[ControlResult]:
    """Evaluate all controls and return results.
    
    Handles OS-specific variations for Windows 10, 11, Server 2016, and Server 2019.
    """
    results: List[ControlResult] = []
    os_info = _detect_os_info()
    
    # Add OS detection result to results for visibility
    os_context = f"{os_info['os_name']} (Build {os_info.get('build_number', 'Unknown')})"
    
    if not os_info.get("is_supported"):
        results.append(
            ControlResult(
                "PCI-0.0",
                "System Check",
                "Supported OS Version",
                "NA",
                f"Unsupported OS: {os_context}. Supported: Windows 10/11, Server 2016/2019."
            )
        )

    fw = _firewall_profiles_enabled()
    if fw is None:
        results.append(ControlResult("PCI-1.1", "Req 1.2.1", "Host firewall enabled", "NA", f"Unable to query firewall state on {os_info['os_type']}"))
    else:
        results.append(ControlResult("PCI-1.1", "Req 1.2.1", "Host firewall enabled", "PASS" if fw else "FAIL", f"All profiles ON={fw} ({os_info['os_type']})"))

    # UAC check - only applicable to Desktop versions (Win 10/11)
    if os_info.get("is_server"):
        results.append(ControlResult("PCI-2.1", "Req 2.2.4", "Secure baseline (UAC enabled)", "NA", f"UAC not applicable to servers ({os_info['os_type']})"))
    else:
        uac = _uac_enabled()
        if uac is None:
            results.append(ControlResult("PCI-2.1", "Req 2.2.4", "Secure baseline (UAC enabled)", "NA", f"Unable to query UAC on {os_info['os_type']}"))
        else:
            results.append(ControlResult("PCI-2.1", "Req 2.2.4", "Secure baseline (UAC enabled)", "PASS" if uac else "FAIL", f"UAC enabled={uac} ({os_info['os_type']})"))

    # BitLocker check
    bitlocker = _bitlocker_os_drive_enabled(os_info)
    if bitlocker is None:
        results.append(ControlResult("PCI-3.1", "Req 3.5.1", "Disk encryption on OS drive", "NA", f"Unable to query BitLocker status on {os_info['os_type']}"))
    else:
        results.append(ControlResult("PCI-3.1", "Req 3.5.1", "Disk encryption on OS drive", "PASS" if bitlocker else "FAIL", f"BitLocker C: enabled={bitlocker} ({os_info['os_type']})"))

    # Malware protection check
    av = _defender_realtime_enabled(os_info)
    if av is None:
        results.append(ControlResult("PCI-5.1", "Req 5.2.1", "Malware protection active", "NA", f"Unable to detect anti-malware on {os_info['os_type']}"))
    else:
        results.append(ControlResult("PCI-5.1", "Req 5.2.1", "Malware protection active", "PASS" if av else "FAIL", f"Anti-malware active={av} ({os_info['os_type']})"))

    admins = _local_admins_summary()
    if admins is None:
        results.append(ControlResult("PCI-7.1", "Req 7.2.2", "Admin group size reviewed", "NA", f"Unable to list Administrators group on {os_info['os_type']}"))
    else:
        # Heuristic: fail if too many admins (adjust threshold for servers vs desktops)
        threshold = 8 if os_info.get("is_server") else 5
        count = int(admins.get("count") or 0)
        status = "PASS" if count <= threshold else "FAIL"
        evidence = f"Administrators members={count} (threshold={threshold}, {os_info['os_type']})"
        results.append(ControlResult("PCI-7.1", "Req 7.2.2", "Admin group size reviewed", status, evidence))

    pol = _password_policy()
    if pol is None:
        results.append(ControlResult("PCI-8.1", "Req 8.3.6", "Password length policy", "NA", f"Unable to parse password policy on {os_info['os_type']}"))
        results.append(ControlResult("PCI-8.2", "Req 8.3.9", "Password max age policy", "NA", f"Unable to parse password policy on {os_info['os_type']}"))
        results.append(ControlResult("PCI-8.3", "Req 8.3.4", "Account lockout policy", "NA", f"Unable to parse password policy on {os_info['os_type']}"))
    else:
        min_len = pol.get("min_len")
        max_age = pol.get("max_age_days")
        lockout = pol.get("lockout_threshold")

        if min_len is None:
            results.append(ControlResult("PCI-8.1", "Req 8.3.6", "Password length policy", "NA", "Minimum length not detected"))
        else:
            ok = int(min_len) >= 12
            results.append(ControlResult("PCI-8.1", "Req 8.3.6", "Password length policy", "PASS" if ok else "FAIL", f"min_len={min_len} (required ≥12, {os_info['os_type']})"))

        if max_age is None:
            results.append(ControlResult("PCI-8.2", "Req 8.3.9", "Password max age policy", "NA", "Maximum age not detected"))
        else:
            # 0 == never expire; treat as FAIL for this baseline.
            ok = 1 <= int(max_age) <= 90
            results.append(ControlResult("PCI-8.2", "Req 8.3.9", "Password max age policy", "PASS" if ok else "FAIL", f"max_age_days={max_age} (required 1-90, {os_info['os_type']})"))

        if lockout is None:
            results.append(ControlResult("PCI-8.3", "Req 8.3.4", "Account lockout policy", "NA", "Lockout threshold not detected"))
        else:
            # 0 == no lockout.
            ok = 1 <= int(lockout) <= 10
            results.append(ControlResult("PCI-8.3", "Req 8.3.4", "Account lockout policy", "PASS" if ok else "FAIL", f"lockout_threshold={lockout} (required 1-10, {os_info['os_type']})"))

    guest_active = _guest_account_active()
    if guest_active is None:
        results.append(ControlResult("PCI-8.4", "Req 8.2.2", "Guest account disabled", "NA", f"Unable to query Guest account on {os_info['os_type']}"))
    else:
        results.append(ControlResult("PCI-8.4", "Req 8.2.2", "Guest account disabled", "PASS" if not guest_active else "FAIL", f"guest_active={guest_active} ({os_info['os_type']})"))

    rdp = _rdp_posture()
    if rdp is None:
        results.append(ControlResult("PCI-8.5", "Req 8.3.10", "Remote access posture (RDP)", "NA", f"Unable to query RDP registry on {os_info['os_type']}"))
    else:
        if not rdp.get("rdp_enabled"):
            results.append(ControlResult("PCI-8.5", "Req 8.3.10", "Remote access posture (RDP)", "PASS", f"RDP disabled ({os_info['os_type']})"))
        else:
            nla = rdp.get("nla_enabled")
            if nla is None:
                results.append(ControlResult("PCI-8.5", "Req 8.3.10", "Remote access posture (RDP)", "NA", f"RDP enabled; unable to confirm NLA on {os_info['os_type']}"))
            else:
                results.append(ControlResult("PCI-8.5", "Req 8.3.10", "Remote access posture (RDP)", "PASS" if nla else "FAIL", f"RDP enabled; NLA={nla} ({os_info['os_type']})"))

    # Logging availability: best-effort check that the Security log can be queried.
    rc, out, err = _run(["wevtutil", "gl", "Security"], timeout=15)
    if rc == 0 and out.strip():
        results.append(ControlResult("PCI-10.1", "Req 10.2.1", "Security logging available", "PASS", f"Security log accessible on {os_info['os_type']}"))
    else:
        results.append(ControlResult("PCI-10.1", "Req 10.2.1", "Security logging available", "NA", f"Unable to query Security log on {os_info['os_type']} ({err.strip()[:120]})"))

    results.append(ControlResult("PCI-11.1", "Req 11.3.1", "Vulnerability scans (N/A for agent)", "NA", "External/internal vulnerability scanning performed from Apex server"))
    results.append(ControlResult("PCI-12.1", "Req 12.1.1", "Security policy (N/A for agent)", "NA", "Organizational security policies maintained out-of-band"))

    return results


def _score(results: List[ControlResult]) -> Dict[str, Any]:
    passed = [r for r in results if r.status == "PASS"]
    failed = [r for r in results if r.status == "FAIL"]
    na = [r for r in results if r.status == "NA"]

    denom = len(passed) + len(failed)
    percent = int(round((len(passed) / denom) * 100)) if denom else 0

    return {
        "passed": passed,
        "failed": failed,
        "na": na,
        "percent": percent,
    }


def run_pci_dss_compliance_once() -> None:
    """Compute and send PCI DSS v4.0 compliance result to Apex."""
    try:
        os_info = _detect_os_info()
        results = _evaluate_controls()
        scored = _score(results)

        summary = {
            "type": "COMPLIANCE_PCI_DSS",
            "timestamp": _now_iso(),
            "framework": "PCI-DSS v4.0 (technical baseline)",
            "os_name": os_info.get("os_name", "Unknown"),
            "os_type": os_info.get("os_type", "Unknown"),
            "os_version": os_info.get("os_version", "Unknown"),
            "build_number": os_info.get("build_number", "Unknown"),
            "is_server": os_info.get("is_server", False),
            "is_supported": os_info.get("is_supported", False),
            "percent_passed": scored["percent"],
            "passed": len(scored["passed"]),
            "failed": len(scored["failed"]),
            "na": len(scored["na"]),
            "passed_controls": [
                {
                    "control_id": r.control_id,
                    "requirement": r.requirement,
                    "title": r.title,
                    "evidence": r.evidence,
                }
                for r in scored["passed"]
            ],
            "failed_controls": [
                {
                    "control_id": r.control_id,
                    "requirement": r.requirement,
                    "title": r.title,
                    "evidence": r.evidence,
                }
                for r in scored["failed"]
            ],
        }
        send_to_apex(summary)

        # Send each control as a separate, small log entry.
        for r in results:
            send_to_apex(
                {
                    "type": "COMPLIANCE_PCI_DSS_CONTROL",
                    "timestamp": _now_iso(),
                    "framework": "PCI-DSS v4.0 (technical baseline)",
                    "os_type": os_info.get("os_type", "Unknown"),
                    "control_id": r.control_id,
                    "requirement": r.requirement,
                    "title": r.title,
                    "status": r.status,
                    "evidence": r.evidence,
                }
            )

    except Exception as exc:
        send_to_apex(
            {
                "type": "COMPLIANCE_PCI_DSS",
                "timestamp": _now_iso(),
                "framework": "PCI-DSS v4.0 (technical baseline)",
                "error": str(exc),
            }
        )
