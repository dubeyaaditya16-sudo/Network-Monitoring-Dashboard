
import psutil
import socket
from collections import Counter


# Common network service ports
COMMON_PORTS = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "Remote Desktop",
    5432: "PostgreSQL",
    8080: "HTTP Alternative"
}


def get_protocol(conn):
    if conn.type == socket.SOCK_STREAM:
        return "TCP"
    elif conn.type == socket.SOCK_DGRAM:
        return "UDP"
    return "OTHER"


def get_process_name(pid):
    if not pid:
        return "Unknown"

    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return "Unavailable"


def get_service(port):
    if not isinstance(port, int):
        return "Unknown"

    return COMMON_PORTS.get(port, "Other / Unclassified")


def analyze_connections():

    results = []

    try:
        connections = psutil.net_connections(kind="inet")

    except psutil.AccessDenied:
        return {
            "error": "Access denied. Try running VS Code as Administrator.",
            "connections": [],
            "protocol_summary": {},
            "port_summary": {}
        }
    except psutil.Error as exc:
        return {
            "error": f"Could not read network connections: {exc}",
            "connections": [],
            "protocol_summary": {},
            "port_summary": {}
        }

    for conn in connections:

        local_ip = conn.laddr.ip if conn.laddr else "-"
        local_port = conn.laddr.port if conn.laddr else None

        remote_ip = conn.raddr.ip if conn.raddr else "-"
        remote_port = conn.raddr.port if conn.raddr else None

        protocol = get_protocol(conn)

        process = get_process_name(conn.pid)

        results.append({
            "Protocol": protocol,
            "Local IP": local_ip,
            "Local Port": local_port,
            "Remote IP": remote_ip,
            "Remote Port": remote_port,
            "Remote Service": get_service(remote_port),
            "Status": conn.status,
            "PID": conn.pid,
            "Process": process
        })

    protocol_summary = Counter(
        item["Protocol"] for item in results
    )

    port_summary = Counter(
        item["Remote Port"]
        for item in results
        if item["Remote Port"] is not None
    )

    return {
        "error": None,
        "connections": results,
        "protocol_summary": dict(protocol_summary),
        "port_summary": dict(port_summary)
    }


# =====================================
# SUSPICIOUS PORT DETECTION
# =====================================

RISKY_PORTS = {
    21: "FTP",
    23: "Telnet",
    445: "SMB",
    3389: "Remote Desktop",
    3306: "MySQL",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch"
}


def detect_risky_listeners(connections):

    findings = []

    for conn in connections:

        port = conn["Local Port"]
        protocol = conn["Protocol"]
        status = conn["Status"]
        local_ip = conn["Local IP"]

        # Only inspect TCP listening services
        if protocol != "TCP" or status != "LISTEN":
            continue

        # Check whether the port is on our watchlist
        if port not in RISKY_PORTS:
            continue

        # Check whether service listens on all interfaces
        if local_ip in ["0.0.0.0", "::"]:

            findings.append({
                "Severity": "WARNING",
                "Port": port,
                "Service": RISKY_PORTS[port],
                "Local IP": local_ip,
                "Process": conn["Process"],
                "Finding": "Listening on all network interfaces"
            })

    return findings

if __name__ == "__main__":

    data = analyze_connections()

    if data["error"]:
        print(data["error"])
    else:
        print("\nNETWORK CONNECTION ANALYSIS")
        print("=" * 40)

        print("\nProtocol Summary:")
        print(data["protocol_summary"])

        print("\nTop Remote Ports:")
        print(Counter(data["port_summary"]).most_common(10))

        print("\nConnection Details:")

        for item in data["connections"][:15]:
            print(item)
