# ==================== fim.py (Seal-X Accurate Version) ====================

import os
import time
from datetime import datetime

from config import FIM_PATHS, config
from globals import baseline_snapshot, current_user, monitoring, text_area
from apex_connection import send_to_apex


# -------------------- SHA256 HASH --------------------

def hash_file(filepath):
    """
    Compute SHA256 hash exactly like Seal-X.
    """
    import hashlib
    try:
        hasher = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hasher.update(chunk)
        return hasher.hexdigest()
    except Exception:
        return "N/A"


# -------------------- INITIAL BASELINE --------------------

def generate_baseline():

    global baseline_snapshot
    baseline_snapshot.clear()

    print("[FIM] Generating initial baseline snapshot...")

    for path in FIM_PATHS:
        if not os.path.exists(path):
            print(f"[FIM] Skipped missing path: {path}")
            continue

        for root, _, files in os.walk(path):
            for name in files:
                filepath = os.path.join(root, name)
                try:
                    size = os.path.getsize(filepath)
                    file_hash = hash_file(filepath)

                    baseline_snapshot[filepath] = (size, file_hash)

                    entry = {
                        "type": "INITIAL_FIM_SCAN",
                        "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                        "file_path": filepath,
                        "file_name": name,
                        "size_bytes": size,
                        "hash": file_hash,
                        "user": current_user
                    }

                    send_to_apex(entry)

                except Exception:
                    continue

    print(f"[FIM] Baseline scan completed. {len(baseline_snapshot)} files recorded.")


# -------------------- RESCAN + DELTA DETECTION --------------------

def rescan_and_detect_changes():

    global baseline_snapshot

    print("[FIM] Starting rescan for changes...")

    current_snapshot = {}
    changes_found = False
    for path in FIM_PATHS:
        if not os.path.exists(path):
            continue

        for root, _, files in os.walk(path):
            for name in files:
                filepath = os.path.join(root, name)

                try:
                    size = os.path.getsize(filepath)
                    file_hash = hash_file(filepath)

                    current_snapshot[filepath] = (size, file_hash)

                    if filepath not in baseline_snapshot:
                        entry = {
                            "type": "FIM_EVENT",
                            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                            "action": "CREATED",
                            "file_path": filepath,
                            "file_name": name,
                            "size_bytes": size,
                            "hash": file_hash,
                            "user": current_user
                        }
                        send_to_apex(entry)
                        changes_found = True

                    else:
                        old_size, old_hash = baseline_snapshot[filepath]

                        # MODIFIED FILE
                        if old_size != size or old_hash != file_hash:
                            entry = {
                                "type": "FIM_EVENT",
                                "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                                "action": "MODIFIED",
                                "file_path": filepath,
                                "file_name": name,
                                "size_bytes": size,
                                "hash": file_hash,
                                "user": current_user
                            }
                            send_to_apex(entry)
                            changes_found = True

                except Exception:
                    continue

    # --- Detect deleted files ---
    for filepath in list(baseline_snapshot.keys()):
        if filepath not in current_snapshot:
            entry = {
                "type": "FIM_EVENT",
                "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                "action": "DELETED",
                "file_path": filepath,
                "file_name": os.path.basename(filepath),
                "size_bytes": 0,
                "hash": "N/A",
                "user": current_user
            }
            send_to_apex(entry)
            changes_found = True

    # Update baseline
    baseline_snapshot.clear()
    baseline_snapshot.update(current_snapshot)

    print("[FIM] Rescan complete.",
          "Changes detected!" if changes_found else "No changes found.")


# -------------------- MAIN SCHEDULER LOOP --------------------

def fim_scheduler():

    generate_baseline()

    fim_interval = config.get("fim_interval_hours", 1)

    while monitoring.get():
        time.sleep(60 * fim_interval)
        rescan_and_detect_changes()
