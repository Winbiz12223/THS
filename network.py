# ==================== network.py (Seal-X Accurate Version + Geo Failover) ====================

import psutil
import socket
import time
import requests
import win32service
import win32con
from datetime import datetime
from globals import geo_cache, monitoring, LOCAL_PORT_PID_MAP
from apex_connection import send_to_apex
import threading
from collections import defaultdict

# ICMP/UDP/APP/ARP capture dependencies
try:
    from scapy.all import sniff, IP, ICMP, UDP, TCP, DNS, DHCP, BOOTP, NTP, SNMP, ARP, Ether
except ImportError:
    sniff = None
    IP = None
    ICMP = None
    UDP = None
    TCP = None
    DNS = None
    DHCP = None
    BOOTP = None
    NTP = None
    SNMP = None
    ARP = None
    Ether = None

# --- ARP Aggregation / Rate Limiting State ---
# Structure: arp_stats[src_mac] = {"count": X, "last_reset": timestamp, "suppressed": bool}
ARP_STATS = defaultdict(lambda: {"count": 0, "last_reset": 0, "suppressed": False})
ARP_LOCK = threading.Lock()
ARP_THRESHOLD = 10  # Max packets per window before suppression
ARP_WINDOW = 5      # Window in seconds


def resolve_domain(ip):
    if not ip or ip in ("0.0.0.0", "::1"):
        return ""

    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return ""


def geo_from_ipapi(ip):

    try:
        r = requests.get(f"https://ipapi.co/{ip}/json/", timeout=4)
        if r.status_code == 429:
            raise Exception("Rate-limit")
        d = r.json()
        return {
            "country": d.get("country_name", ""),
            "city": d.get("city", ""),
            "asn": d.get("asn", ""),
            "org": d.get("org", "")
        }
    except:
        return None


def geo_from_ipinfo(ip):

    try:
        r = requests.get(f"https://ipinfo.io/{ip}/json", timeout=4)
        if r.status_code == 429:
            raise Exception("Rate-limit")
        d = r.json()
        return {
            "country": d.get("country", ""),
            "city": d.get("city", ""),
            "asn": d.get("org", ""),
            "org": d.get("org", "")
        }
    except:
        return None


def geo_from_ipwho(ip):

    try:
        r = requests.get(f"https://ipwho.is/{ip}", timeout=4)
        d = r.json()
        if not d.get("success", False):
            return None
        return {
            "country": d.get("country", ""),
            "city": d.get("city", ""),
            "asn": d.get("connection", {}).get("asn", ""),
            "org": d.get("connection", {}).get("org", "")
        }
    except:
        return None


def get_geo(ip):

    if ip in geo_cache:
        return geo_cache[ip]


    g = geo_from_ipapi(ip)
    if g:
        geo_cache[ip] = g
        return g

    g = geo_from_ipinfo(ip)
    if g:
        geo_cache[ip] = g
        return g

    g = geo_from_ipwho(ip)
    if g:
        geo_cache[ip] = g
        return g

    geo_cache[ip] = {"country": "", "city": "", "asn": "", "org": ""}
    return geo_cache[ip]

def get_service_for_pid(pid):
    try:
        scm = win32service.OpenSCManager(None, None, win32con.SC_MANAGER_ALL_ACCESS)
        statuses = win32service.EnumServicesStatusEx(
            scm,
            win32service.SC_ENUM_PROCESS_INFO,
            win32service.SERVICE_WIN32,
            win32service.SERVICE_STATE_ALL
        )

        for svc in statuses:
            name, display, status = svc
            svc_pid = status["ProcessId"]
            if svc_pid == pid:
                state_map = {
                    win32service.SERVICE_RUNNING: "running",
                    win32service.SERVICE_STOPPED: "stopped",
                    win32service.SERVICE_PAUSED: "paused",
                    win32service.SERVICE_START_PENDING: "start_pending",
                    win32service.SERVICE_STOP_PENDING: "stop_pending",
                }
                service_state = state_map.get(status["CurrentState"], "unknown")

                return {
                    "service_name": name,
                    "service_display": display,
                    "service_status": service_state
                }

    except:
        pass

    return None


def update_port_pid_cache():
    """Periodically scan connections to map local ports to PIDs."""
    while monitoring.get():
        try:
            # We use psutil once to get a snapshot of all active listeners/connections
            for c in psutil.net_connections(kind="inet"):
                if c.laddr and c.pid:
                    # Key: (Protocol, Port)
                    proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
                    LOCAL_PORT_PID_MAP[(proto, c.laddr.port)] = c.pid
        except Exception:
            pass
        time.sleep(30) # Refresh every 30s



def get_network_activity():
    # Capture TCP/UDP connections
    try:
        connections = psutil.net_connections(kind="inet")
    except:
        connections = []

    for c in connections:
        if not c.raddr:
            continue
        try:
            proc = psutil.Process(c.pid) if c.pid else None
            proc_name = proc.name() if proc else ""
            user = proc.username() if proc else ""
        except:
            proc_name = ""
            user = ""
        dst_ip = c.raddr.ip
        dst_port = c.raddr.port
        src_ip = c.laddr.ip
        src_port = c.laddr.port
        domain = resolve_domain(dst_ip)
        geo = get_geo(dst_ip)
        s = get_service_for_pid(c.pid) if c.pid else None
        direction = (
            "EAST-WEST"
            if dst_ip.startswith(("10.", "192.168.", "172."))
            else "NORTH-SOUTH"
        )
        entry = {
            "type": "NETWORK_LOG",
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "protocol": "TCP" if c.type == socket.SOCK_STREAM else "UDP",
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "status": c.status,
            "process": proc_name,
            "user": user,
            "dst_domain": domain,
            "geo": geo,
            "service_name": s["service_name"] if s else "",
            "service_display": s["service_display"] if s else "",
            "service_status": s["service_status"] if s else "",
            "direction": direction
        }
        send_to_apex(entry)

def packet_handler(pkt):
    """Callback for scapy sniff to process ICMP/UDP packets."""
    if not sniff:
        return

    # Handle ARP packets (no IP layer)
    if ARP in pkt:
        op_map = {1: "WHO-HAS", 2: "IS-AT"}
        op_val = pkt[ARP].op if hasattr(pkt[ARP], 'op') else None
        op_name = op_map.get(op_val, str(op_val))
        src_mac = pkt[ARP].hwsrc
        now = time.time()

        with ARP_LOCK:
            stats = ARP_STATS[src_mac]
            if now - stats["last_reset"] > ARP_WINDOW:
                if stats["suppressed"]:
                    summary_entry = {
                        "type": "NETWORK_LOG",
                        "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                        "protocol": "ARP",
                        "transport": "ETHERNET",
                        "src_mac": src_mac,
                        "status": "AGGREGATED_SCAN",
                        "message": f"Suppressed {stats['count']} ARP requests from {src_mac} in the last {ARP_WINDOW}s",
                        "process": "Kernel (ARP Aggregator)",
                        "direction": "EAST-WEST"
                    }
                    send_to_apex(summary_entry)
                stats["count"] = 0
                stats["last_reset"] = now
                stats["suppressed"] = False
            stats["count"] += 1
            if stats["count"] > ARP_THRESHOLD:
                stats["suppressed"] = True
                return

        entry = {
            "type": "NETWORK_LOG",
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "protocol": "ARP",
            "transport": "ETHERNET",
            "src_ip": pkt[ARP].psrc,
            "dst_ip": pkt[ARP].pdst,
            "pdst": pkt[ARP].pdst,  # Add probed destination IP for ARP scan detection
            "src_mac": pkt[ARP].hwsrc,
            "dst_mac": pkt[ARP].hwdst,
            "arp_op": op_name,
            "status": "DETECTED",
            "process": "Kernel (ARP)",
            "user": "System",
            "direction": "EAST-WEST"
        }
        send_to_apex(entry)
        return

    # Handle IP-based packets (ICMP, UDP, TCP, etc.)
    if IP in pkt:
        proto = "UNKNOWN"
        app_proto = ""
        icmp_type = None
        if ICMP in pkt:
            proto = "ICMP"
            icmp_type = pkt[ICMP].type if hasattr(pkt[ICMP], 'type') else None
        elif UDP in pkt:
            proto = "UDP"
            if DNS in pkt: app_proto = "DNS"
            elif DHCP in pkt: app_proto = "DHCP"
            elif NTP in pkt: app_proto = "NTP"
            elif SNMP in pkt: app_proto = "SNMP"
            elif pkt[UDP].dport == 53 or pkt[UDP].sport == 53: app_proto = "DNS"
        elif TCP in pkt:
            proto = "TCP"
            if DNS in pkt: app_proto = "DNS"
            elif pkt[TCP].dport == 80 or pkt[TCP].sport == 80: app_proto = "HTTP"
            elif pkt[TCP].dport == 53 or pkt[TCP].sport == 53: app_proto = "DNS"
            elif pkt[TCP].dport in [21, 20] or pkt[TCP].sport in [21, 20]: app_proto = "FTP"
            elif pkt[TCP].dport == 25 or pkt[TCP].sport == 25: app_proto = "SMTP"
            else:
                return
        else:
            return

        dst_ip = pkt[IP].dst
        src_ip = pkt[IP].src
        src_port = None
        dst_port = None
        if UDP in pkt:
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
        elif TCP in pkt:
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport

        if dst_ip == "127.0.0.1" or src_ip == "127.0.0.1":
            return

        domain = resolve_domain(dst_ip)
        geo = get_geo(dst_ip)
        direction = (
            "EAST-WEST"
            if dst_ip.startswith(("10.", "192.168.", "172."))
            else "NORTH-SOUTH"
        )
        service_info = None
        main_proto = app_proto if app_proto else proto
        proc_name = f"{main_proto} Traffic"
        pid = None
        pid = LOCAL_PORT_PID_MAP.get((proto, src_port)) or LOCAL_PORT_PID_MAP.get((proto, dst_port))
        if pid:
            service_info = get_service_for_pid(pid)
            try:
                proc = psutil.Process(pid)
                proc_name = proc.name()
            except Exception:
                pass
        entry = {
            "type": "NETWORK_LOG",
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "protocol": main_proto,
            "transport": proto,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "status": "DETECTED",
            "process": proc_name,
            "user": "System",
            "dst_domain": domain,
            "geo": geo,
            "service_name": service_info["service_name"] if service_info else "",
            "service_display": service_info["service_display"] if service_info else "",
            "service_status": service_info["service_status"] if service_info else "",
            "direction": direction
        }
        if proto == "ICMP" and icmp_type is not None:
            entry["icmp_type"] = icmp_type
        send_to_apex(entry)



def start_packet_sniffer():
    """Starts the scapy sniffing thread for ICMP and UDP packets."""
    if not sniff:
        return
        
    # Run sniff forever until monitoring stops
    while monitoring.get():
        try:
            # target icmp, udp, arp, and specific tcp application ports
            bpf_filter = "icmp or udp or arp or (tcp port 80) or (tcp port 21) or (tcp port 25) or (tcp port 110) or (tcp port 143)"
            sniff(filter=bpf_filter, prn=packet_handler, store=0, timeout=5)
        except Exception:
            time.sleep(2)



def update_network_logs_continuous():
    while monitoring.get():
        get_network_activity()
        time.sleep(60)
