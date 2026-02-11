# ==================== users.py (Seal-X Accurate + Forensic Enhancements) ====================

from datetime import datetime
import pywintypes
import win32security
import win32net
import win32netcon
import time

from apex_connection import send_to_apex
from globals import monitoring, text_area

def filetime_to_iso(ft):
    """Converts Windows FILETIME → ISO8601 UTC"""
    try:
        if not ft or ft == 0 or ft > 0x7FFFFFFFFFFFFFFF:
            return "Never"
        return datetime.utcfromtimestamp((ft - 116444736000000000) / 10000000).isoformat() + "Z"
    except:
        return "Unknown"


def classify_sid(sid_str, username):
    """Classify SID for forensic purposes."""
    if sid_str.endswith("-500"):
        return "BUILTIN_ADMIN"
    if sid_str.endswith("-501"):
        return "BUILTIN_GUEST"
    if sid_str.startswith("S-1-5-21-"):
        return "LOCAL_OR_DOMAIN_ACCOUNT"
    return "UNKNOWN"


def risk_score(is_admin, enabled, pwd_age_days, lockout, never_logged, pwd_never_expires):
    """
    Produce a forensic-friendly risk score 0–100.
    Higher = more dangerous account.
    """

    score = 0

    if is_admin:
        score += 40
    if enabled:
        score += 20
    if pwd_never_expires:
        score += 15
    if pwd_age_days != "Unknown" and pwd_age_days > 180:
        score += 15
    if lockout:
        score += 10
    if never_logged:
        score += 5

    return min(score, 100)


def get_local_users():
    """
    Produces Seal-X accurate LOCAL_USER entries,
    enriched with forensic metadata for DFIR visibility.
    """

    try:
        resume = 0

        while True:
            data, total, resume = win32net.NetUserEnum(
                None,
                3,
                win32netcon.FILTER_NORMAL_ACCOUNT,
                resume,
                999999
            )

            for user_info in data:
                username = user_info.get("name")
                if not username:
                    continue

                try:
                    sid_obj = user_info.get("user_sid")

                    if sid_obj and isinstance(sid_obj, pywintypes.SIDType):
                        try:
                            sid_str = win32security.ConvertSidToStringSid(sid_obj)
                        except:
                            sid_str = "ConversionFailed"
                    else:
                        rid = user_info.get("user_id")
                        if rid is not None:
                            sid_str = f"S-1-5-21-*-{rid}".replace("*", "domain-or-machine")
                        else:
                            sid_str = "Unknown/NoSID"

                except:
                    sid_str = "UnknownSID"

                sid_category = classify_sid(sid_str, username)

                last_logon = filetime_to_iso(user_info.get("last_logon"))
                acct_expires = filetime_to_iso(user_info.get("acct_expires"))

                pwd_age = user_info.get("password_age", 0)
                pwd_age_days = pwd_age // 86400 if pwd_age and pwd_age < 2**31 else "Unknown"

                never_logged = (last_logon == "Never")
                priv_map = {0: "USER", 1: "GUEST", 2: "ADMINISTRATOR"}
                privilege = priv_map.get(user_info.get("priv", 0), "UNKNOWN")

                is_admin = (privilege == "ADMINISTRATOR")

                flags = user_info.get("flags", 0)
                enabled = not bool(flags & 0x0002)            # UF_ACCOUNTDISABLE
                lockout = bool(flags & 0x0010)                # UF_LOCKOUT
                password_required = not bool(flags & 0x0020)  # UF_DONT_REQUIRE_PASSWORD
                password_changeable = not bool(flags & 0x0040)
                pwd_never_expires = bool(flags & 0x10000)     # UF_DONT_EXPIRE_PASSWD

                summary = []

                if is_admin:
                    summary.append("Admin account")
                if not enabled:
                    summary.append("Disabled account")
                if lockout:
                    summary.append("Account locked")
                if pwd_never_expires:
                    summary.append("Password never expires")
                if never_logged:
                    summary.append("Never logged into system")
                if privilege == "GUEST":
                    summary.append("Guest-level user")

                forensic_summary = ", ".join(summary) if summary else "Normal account"
                score = risk_score(
                    is_admin,
                    enabled,
                    pwd_age_days,
                    lockout,
                    never_logged,
                    pwd_never_expires
                )

                entry = {
                    "type": "LOCAL_USER",
                    "timestamp": datetime.now().isoformat(),

                    "username": username,
                    "sid": sid_str,
                    "enabled": enabled,
                    "full_name": user_info.get("full_name", ""),
                    "description": user_info.get("comment", ""),
                    "last_logon": last_logon,
                    "password_age_days": pwd_age_days,
                    "account_expires": acct_expires,
                    "password_changeable": password_changeable,
                    "password_required": password_required,
                    "lockout": lockout,
                    "privilege": privilege,
                    "sid_category": sid_category,
                    "password_never_expires": pwd_never_expires,
                    "never_logged_in": never_logged,
                    "forensic_summary": forensic_summary,
                    "risk_score": score,
                }

                send_to_apex(entry)

                if text_area:
                    text_area.insert(
                        None,
                        f"[LOCAL_USER] {username} | {privilege} | Enabled:{enabled} | Risk:{score}\n"
                    )
                    text_area.see(None)

            if resume == 0:
                break

        send_to_apex({
            "type": "SYSTEM",
            "timestamp": datetime.now().isoformat(),
            "message": f"Local user inventory completed – {total} accounts processed"
        })

    except Exception as e:
        print(f"[LOCAL_USERS] Enumeration failed: {e}")


def update_local_users_continuous():
    """Poll every 6 hours like Seal-X."""
    while monitoring.get():
        get_local_users()

        send_to_apex({
            "type": "SYSTEM",
            "timestamp": datetime.now().isoformat(),
            "message": "Local user accounts inventory completed"
        })

        time.sleep(21600)  # 6 hours
