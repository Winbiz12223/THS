# ==================== config.py ====================

import os
import json

CONFIG_PATH = "seal_config.json"
APEX_CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'apex_config.json')

def load_config():
    """Load configuration, preferring apex_config.json (server-side) if available."""
    default_config = {
        "apex_host": "192.168.1.111",
        "apex_port": 9001,
        "auth_key": "ApexSealX-2025-SharedKey",
        "fim_paths": [
            os.path.expanduser("~/Downloads"),
            os.path.expanduser("~/Documents"),
            os.path.expanduser("~/Desktop")
        ],
        "fim_interval_hours": 1
    }

    # 1. Try APEX configuration (Server Context)
    if os.path.exists(APEX_CONFIG_PATH):
        try:
            with open(APEX_CONFIG_PATH, "r") as f:
                ac = json.load(f)
            # Map valid fields to agent structure
            mapped = default_config.copy()
            if "server" in ac:
                mapped["apex_host"] = ac["server"].get("host", mapped["apex_host"])
                mapped["apex_port"] = ac["server"].get("port", mapped["apex_port"])
            if "security" in ac:
                mapped["auth_key"] = ac["security"].get("auth_key", mapped["auth_key"])
            
            # FIM settings might not be in apex_config, but if they were added to 'agent' section:
            # For now, we just use defaults or whatever is in apex_config if we add an 'agent' block.
            # But the primary goal is sharing host/port/key.
            return mapped
        except Exception as e:
            print(f"[ERROR] Found apex_config.json but failed to load it: {e}")
            # If we found the file but failed to load it, DO NOT create a seal_config.json.
            # Just return defaults or raise. Returning mapped defaults (which might be partial) matches 'safe' behavior,
            # but let's return the default_config and NOT write to disk.
            return default_config

    # 2. Agent configuration (Standalone Context)
    # Only verify/create seal_config.json if apex_config.json is completely missing (Legacy/Standalone Agent mode)
    if not os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, "w") as f:
            json.dump(default_config, f, indent=4)
        print(f"[INFO] Default config created at {CONFIG_PATH}")
        return default_config

    try:
        with open(CONFIG_PATH, "r") as f:
            config = json.load(f)

        # Backfill missing keys for older agents
        for key, value in default_config.items():
            if key not in config:
                config[key] = value
        return config

    except Exception as e:
        print(f"[ERROR] Failed to load config: {e}")
        return default_config


# Load configuration immediately
config = load_config()

APEX_HOST = config.get("apex_host", "192.168.1.111")
APEX_PORT = config.get("apex_port", 9001)
AUTH_KEY = config.get("auth_key", "ApexSealX-2025-SharedKey")
FIM_PATHS = config.get("fim_paths", [])


