import ipaddress
import streamlit as st
import psutil
import pandas as pd
import plotly.graph_objects as go
import time
from datetime import datetime
from network_analyzer import (
    analyze_connections,
    detect_risky_listeners
)
# =====================================
# 1. PAGE CONFIGURATION
# =====================================

st.set_page_config(
    page_title="NetWatch | Security Center",
    page_icon="🛡️",
    layout="wide"
)

st.markdown("""
            <style>
.stApp {
    background: #0b1120;
    color: #e5e7eb;
}
[data-testid="stMetric"] {
    background: #151f32;
    padding: 16px;
    border-radius: 12px;
    border: 1px solid #263650;
}
section[data-testid="stSidebar"] {
    background: #111a2b;
}
h1, h2, h3 {
    color: #e5e7eb;
}
</style>
""", unsafe_allow_html=True)
# =====================================
# 2. SESSION STATE
# =====================================

if "previous" not in st.session_state:
    st.session_state.previous = {}

if "history" not in st.session_state:
    st.session_state.history = []

if "events" not in st.session_state:
    st.session_state.events = []

if "security_event_history" not in st.session_state:
    st.session_state.security_event_history = []

if "security_event_keys" not in st.session_state:
    st.session_state.security_event_keys = set()

if "last_alert" not in st.session_state:
    st.session_state.last_alert = 0


# =====================================
# 3. AUTO REFRESH
# =====================================
from streamlit_autorefresh import st_autorefresh

st_autorefresh(interval=2000, key="refresh")


# =====================================
# 4. HEADER
# =====================================

st.title("🛡️ NetWatch")
st.caption("NETWORK INTELLIGENCE & SECURITY MONITORING CENTER | v3.0")

st.markdown("---")


# =====================================
# 5. SIDEBAR
# =====================================

st.sidebar.title("⚙️ CONTROL CENTER")
interfaces = psutil.net_io_counters(pernic=True)

if not interfaces:
    st.error("No network interfaces detected.")
    st.stop()

interface = st.sidebar.selectbox(
    "Network Interface",
    list(interfaces.keys())
)

threshold = st.sidebar.slider(
    "Traffic Alert Threshold (MB/s)",
    1, 100, 20
)

show_all = st.sidebar.checkbox(
    "Show all connection states",
    value=False
)

# Advanced Connection Filters

protocol_filter = st.sidebar.selectbox(
    "Filter by Protocol",
    ["All", "TCP", "UDP"]
)

status_filter = st.sidebar.selectbox(
    "Filter by Status",
    ["All", "ESTABLISHED", "LISTEN", "NONE"]
)

connection_search = st.sidebar.text_input(
    "Search IP / Port / Process",
    placeholder="Enter IP, port or process..."
)

st.sidebar.markdown("---")
st.sidebar.caption("NetWatch v3.0")
st.sidebar.caption("Python Network Security Project")


# =====================================
# 6. NETWORK TRAFFIC COLLECTION
# =====================================

current = psutil.net_io_counters(pernic=True)[interface]
now = time.time()

previous = st.session_state.previous.get(interface)

if previous is None:
    download = 0.0
    upload = 0.0
else:
    elapsed = max(now - previous["time"], 0.001)

    download = max(0, current.bytes_recv - previous["recv"]
    ) / elapsed / (1024 * 1024)

    upload = max(
        0, current.bytes_sent - previous["sent"]
    ) / elapsed / (1024 * 1024)

st.session_state.previous[interface] = {
    "time": now,
    "recv": current.bytes_recv,
    "sent": current.bytes_sent
}
# =====================================
# 7. TRAFFIC HISTORY
# =====================================

st.session_state.history.append({
    "Time": datetime.now().strftime("%H:%M:%S"),
    "Download": round(download, 3),
    "Upload": round(upload, 3)
})

st.session_state.history = (
    st.session_state.history[-100:]
)


# =====================================
# 8. BASIC TRAFFIC ALERT
# =====================================

total_speed = download + upload

# =====================================
# STAGE 7.1 - TRAFFIC ANOMALY DETECTION
# =====================================

# Initialize anomaly alert cooldown
if "last_anomaly_alert" not in st.session_state:
    st.session_state.last_anomaly_alert = 0

# Get previous traffic samples (exclude current sample)
previous_samples = [
    float(item["Download"]) + float(item["Upload"])
    for item in st.session_state.history[:-1]
]

# Require enough samples for a useful baseline
if len(previous_samples) >= 10:

    recent_samples = previous_samples[-30:]

    average_speed = sum(recent_samples) / len(recent_samples)

    variance = sum(
        (speed - average_speed) ** 2
        for speed in recent_samples
    ) / len(recent_samples)

    standard_deviation = variance ** 0.5

    anomaly_threshold = max(
        average_speed + (3 * standard_deviation),
        average_speed * 2
    )

    # Detect unusually high traffic
    if total_speed > anomaly_threshold and total_speed > 0:

        current_time = time.time()

        # Avoid repeated alerts every refresh
        if current_time - st.session_state.last_anomaly_alert >= 30:

            st.session_state.events.insert(0, {
                "Timestamp": datetime.now().strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
                "Severity": "WARNING",
                "Event": "Unusual network traffic detected",
                "Details": (
                    f"Current: {total_speed:.3f} MB/s | "
                    f"Baseline: {average_speed:.3f} MB/s"
                )
            })

            st.session_state.last_anomaly_alert = current_time

# Keep event history manageable
st.session_state.events = st.session_state.events[:200]

if total_speed > threshold:

    if now - st.session_state.last_alert >= 10:

        st.session_state.events.insert(0, {
            "Timestamp": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "Severity": "WARNING",
            "Event": "High network traffic",
            "Details": (
                f"{total_speed:.3f} MB/s on {interface}"
            )
        })

        st.session_state.last_alert = now

# =====================================
# 9. COLLECT NETWORK CONNECTIONS
# =====================================

analysis = analyze_connections()

connection_error = analysis["error"]
all_connections = analysis["connections"]

# =====================================
# NEW EXTERNAL CONNECTION DETECTION
# =====================================

if "known_remote_endpoints" not in st.session_state:
    st.session_state.known_remote_endpoints = set()

if "new_endpoint_events" not in st.session_state:
    st.session_state.new_endpoint_events = []

current_endpoints = set()

for conn in all_connections:

    remote_ip = conn["Remote IP"]
    remote_port = conn["Remote Port"]

    if (
        conn["Protocol"] == "TCP"
        and conn["Status"] == "ESTABLISHED"
        and remote_ip != "-"
    ):
        try:
            ip = ipaddress.ip_address(remote_ip)

            if ip.is_global:
                endpoint = (remote_ip, remote_port)
                current_endpoints.add(endpoint)

                if (
                    endpoint not in
                    st.session_state.known_remote_endpoints
                ):
                    st.session_state.new_endpoint_events.insert(
                        0,
                        {
                            "Time": datetime.now().strftime(
                                "%H:%M:%S"
                            ),
                            "Severity": "INFO",
                            "Remote IP": remote_ip,
                            "Remote Port": remote_port,
                            "Event": "New external connection observed"
                        }
                    )

        except ValueError:
            continue

st.session_state.known_remote_endpoints.update(
    current_endpoints
)

st.session_state.new_endpoint_events = (
    st.session_state.new_endpoint_events[:50]
)

# =====================================
# SUSPICIOUS PORT ANALYSIS
# =====================================

security_findings = detect_risky_listeners(
    all_connections
)

# Record new security findings only once per session

for finding in security_findings:

    event_key = (
        str(finding["Port"]),
        str(finding["Local IP"]),
        str(finding["Process"])
    )

    if event_key not in st.session_state.security_event_keys:

        st.session_state.security_event_history.insert(0, {
            "Timestamp": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "Severity": finding["Severity"],
            "Source": "Port Detection",
            "Event": "Potentially exposed service",
            "Details": (
                f'{finding["Service"]} on port '
                f'{finding["Port"]}, listening on '
                f'{finding["Local IP"]}; '
                f'Process: {finding["Process"]}'
            )
        })

        st.session_state.security_event_keys.add(event_key)

# Keep the latest 200 events
st.session_state.security_event_history = (
    st.session_state.security_event_history[:200]
)

# Keep UDP entries visible because UDP sockets
# usually do not have the TCP status "ESTABLISHED".

# =====================================
# APPLY CONNECTION FILTERS
# =====================================

# Default connection visibility
if not show_all:
    connections = [
        conn for conn in all_connections
        if conn["Protocol"] == "UDP"
        or conn["Status"] == "ESTABLISHED"
    ]
else:
    connections = all_connections


# Protocol Filter
if protocol_filter != "All":
    connections = [
        conn for conn in connections
        if conn["Protocol"] == protocol_filter
    ]


# Status Filter
if status_filter != "All":
    connections = [
        conn for conn in connections
        if conn["Status"] == status_filter
    ]


# Search Filter
if connection_search:
    query = connection_search.lower().strip()

    connections = [
        conn for conn in connections
        if query in " ".join(
            str(value) for value in conn.values()
        ).lower()
    ]


connection_columns = [
    "Protocol",
    "Local IP",
    "Local Port",
    "Remote IP",
    "Remote Port",
    "Remote Service",
    "Status",
    "PID",
    "Process"
]

connection_df = pd.DataFrame(
    connections,
    columns=connection_columns
)


# =====================================
# 10. CONNECTION STATISTICS
# =====================================

total_connections = len(connections)

established = sum(
    1 for c in connections
    if c["Status"] == "ESTABLISHED"
)

listening = sum(
    1 for c in connections
    if c["Status"] == "LISTEN"
)

tcp_count = sum(
    1 for c in connections
    if c["Protocol"] == "TCP"
)

udp_count = sum(
    1 for c in connections
    if c["Protocol"] == "UDP"
)

unique_remote_ips = len({
    c["Remote IP"]
    for c in connections
    if c["Remote IP"] != "-"
})

# =====================================
# 11. TOP METRICS
# =====================================

st.subheader("📡 Network Overview")

c1, c2, c3, c4 = st.columns(4)

c1.metric(
    "Download Speed",
    f"{download:.3f} MB/s"
)

c2.metric(
    "Upload Speed",
    f"{upload:.3f} MB/s"
)

c3.metric(
    "Active Connections",
    established
)

c4.metric(
    "Unique Remote IPs",
    unique_remote_ips
)

st.markdown("---")


# =====================================
# 12. TRAFFIC ANALYSIS
# =====================================

st.subheader("📊 Live Traffic Analysis")

history_df = pd.DataFrame(
    st.session_state.history
)

fig = go.Figure()

fig.add_trace(go.Scatter(
    x=history_df["Time"],
    y=history_df["Download"],
    name="Download",
    mode="lines",
    fill="tozeroy"
))

fig.add_trace(go.Scatter(
    x=history_df["Time"],
    y=history_df["Upload"],
    name="Upload",
    mode="lines"
))

fig.update_layout(
    template="plotly_dark",
    height=380,
    xaxis_title="Time",
    yaxis_title="Traffic (MB/s)",
    hovermode="x unified"
)

st.plotly_chart(
    fig,
    use_container_width=True
)


# =====================================
# STAGE 7.2 - CONNECTION RISK SCORING
# =====================================

def calculate_connection_risk(conn):

    score = 0
    reasons = []

    remote_ip = str(conn.get("Remote IP", "-"))
    remote_port = conn.get("Remote Port")
    protocol = conn.get("Protocol", "OTHER")
    status = conn.get("Status", "")
    process = str(conn.get("Process", "Unknown"))

    # Check remote IP
    if remote_ip not in ("-", "", "None"):

        try:
            ip = ipaddress.ip_address(remote_ip)

            if ip.is_global:
                score += 10
                reasons.append("Public remote IP")

        except ValueError:
            pass

    # Unusual or sensitive remote ports
    monitored_ports = {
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

    try:
        port = int(remote_port)

        if port in monitored_ports:
            score += 30
            reasons.append(
                f"Connection uses {monitored_ports[port]} port"
            )

    except (ValueError, TypeError):
        pass

    # Unknown process
    if process in ("Unknown", "Unavailable"):
        score += 10
        reasons.append("Process identity unavailable")

    # UDP is recorded as an observation, not inherently risky.
    # No automatic risk points are added for UDP.

    # Keep score within 100
    score = min(score, 100)

    if score >= 40:
        level = "HIGH"
    elif score >= 20:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "Risk Score": score,
        "Risk Level": level,
        "Risk Reasons": ", ".join(reasons) if reasons else "No flagged indicators"
    }

# Calculate risk for every visible connection

if not connection_df.empty:

    risk_results = [
        calculate_connection_risk(conn)
        for conn in connections
    ]

    risk_df = pd.DataFrame(risk_results)

    connection_df = pd.concat(
        [
            connection_df.reset_index(drop=True),
            risk_df.reset_index(drop=True)
        ],
        axis=1
    )

# =====================================
# 13. NETWORK CONNECTION MONITOR
# =====================================

st.markdown("---")

st.subheader("🌐 Network Connection Monitor")

if connection_error:
    st.warning(connection_error)

else:

    a, b, c = st.columns(3)

    a.metric("Total Visible Connections", total_connections)
    b.metric("Established", established)
    c.metric("Listening", listening)

    # Protocol breakdown from the same filtered connection set.
    p1, p2, p3 = st.columns(3)
    p1.metric("TCP Connections", tcp_count)
    p2.metric("UDP Sockets", udp_count)
    p3.metric("Remote IPs", unique_remote_ips)

    st.caption(
        "UDP entries are socket observations, not necessarily active connected flows. "
        "Port-to-service labels are best-effort mappings based on common port numbers."
    )

    if not connection_df.empty:

        st.dataframe(
            connection_df,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info(
            "No connections found for the selected filter."
        )


# =====================================
# PROCESS-LEVEL NETWORK MONITORING
# =====================================

st.markdown("---")

st.subheader("💻 Process-Level Network Monitoring")

if not connection_df.empty:

    process_df = connection_df.copy()

    process_summary = (
        process_df
        .groupby(
            ["Process", "PID", "Protocol"],
            dropna=False
        )
        .size()
        .reset_index(name="Connections")
    )

    process_summary = process_summary.sort_values(
        by="Connections",
        ascending=False
    )

    st.metric(
        "Applications Using Network",
        process_summary["Process"].nunique()
    )

    st.dataframe(
        process_summary,
        use_container_width=True,
        hide_index=True
    )

else:

    st.info(
        "No process-level connection information available."
    )

# =====================================
# CONNECTION RISK ANALYSIS
# =====================================

st.markdown("---")

st.subheader("🛡️ Connection Risk Analysis")

if not connection_df.empty:

    risk_counts = connection_df["Risk Level"].value_counts()

    c1, c2, c3 = st.columns(3)

    c1.metric("HIGH Risk", risk_counts.get("HIGH", 0))
    c2.metric("MEDIUM Risk", risk_counts.get("MEDIUM", 0))
    c3.metric("LOW Risk", risk_counts.get("LOW", 0))

    st.dataframe(
        connection_df[
            [
                "Process",
                "Remote IP",
                "Remote Port",
                "Protocol",
                "Risk Score",
                "Risk Level",
                "Risk Reasons"
            ]
        ],
        use_container_width=True,
        hide_index=True
    )

else:
    st.info("No connection data available for risk analysis.")

# =====================================
# 14. PORT ANALYSIS
# =====================================

st.markdown("---")

st.subheader("🔌 Port Analysis")

if not connection_df.empty:

    port_df = connection_df.copy()

    port_df["Local Port"] = (
        pd.to_numeric(
            port_df["Local Port"],
            errors="coerce"
        )
    )

    port_df["Remote Port"] = (
        pd.to_numeric(
            port_df["Remote Port"],
            errors="coerce"
        )
    )

    port_counts = (
        port_df["Remote Port"]
        .dropna()
        .value_counts()
        .head(10)
    )

    if not port_counts.empty:

        port_chart = go.Figure(
            go.Bar(
                x=port_counts.index.astype(str),
                y=port_counts.values,
                name="Connections"
            )
        )

        port_chart.update_layout(
            template="plotly_dark",
            height=300,
            xaxis_title="Remote Port",
            yaxis_title="Connection Count"
        )

        st.plotly_chart(
            port_chart,
            use_container_width=True
        )

    else:
        st.info("No remote ports available for analysis.")

else:
    st.info("Connection data is not available.")


# =====================================
# 15. SUSPICIOUS ACTIVITY DASHBOARD
# =====================================

st.markdown("---")

st.subheader("🚨 Suspicious Activity Dashboard")

if not connection_df.empty:

    # Check that Stage 7.2 risk scoring exists
    required_columns = [
        "Risk Score",
        "Risk Level",
        "Risk Reasons"
    ]

    if all(
        col in connection_df.columns
        for col in required_columns
    ):

        suspicious_df = connection_df[
            connection_df["Risk Level"].isin(
                ["HIGH", "MEDIUM"]
            )
        ].copy()

        high_risk = len(
            suspicious_df[
                suspicious_df["Risk Level"] == "HIGH"
            ]
        )

        medium_risk = len(
            suspicious_df[
                suspicious_df["Risk Level"] == "MEDIUM"
            ]
        )

        low_risk = len(
            connection_df[
                connection_df["Risk Level"] == "LOW"
            ]
        )

        # Security metrics
        c1, c2, c3, c4 = st.columns(4)

        c1.metric(
            "Total Connections",
            len(connection_df)
        )

        c2.metric(
            "High Risk",
            high_risk
        )

        c3.metric(
            "Medium Risk",
            medium_risk
        )

        c4.metric(
            "Suspicious Connections",
            len(suspicious_df)
        )

        st.markdown("### 📊 Risk Distribution")

        risk_chart = go.Figure(
            go.Pie(
                labels=["HIGH", "MEDIUM", "LOW"],
                values=[
                    high_risk,
                    medium_risk,
                    low_risk
                ],
                hole=0.45
            )
        )

        risk_chart.update_layout(
            template="plotly_dark",
            height=350
        )

        st.plotly_chart(
            risk_chart,
            use_container_width=True
        )

        st.markdown("### 🔍 Suspicious Connections")

        if not suspicious_df.empty:

            st.dataframe(
                suspicious_df[
                    [
                        "Process",
                        "Remote IP",
                        "Remote Port",
                        "Status",
                        "Risk Score",
                        "Risk Level",
                        "Risk Reasons"
                    ]
                ],
                use_container_width=True,
                hide_index=True
            )

        else:

            st.success(
                "No medium-risk or high-risk "
                "connections detected."
            )

    else:

        st.warning(
            "Connection risk scoring columns are missing. "
            "Complete Stage 7.2 integration first."
        )

else:

    st.info(
        "No network connections available for analysis."
    )

# =====================================
# SUSPICIOUS PORT DETECTION PANEL
# =====================================

st.markdown("---")

st.subheader("🔍 Security Findings")

if security_findings:

    st.warning(
        f"{len(security_findings)} potentially exposed "
        "network service(s) detected."
    )

    security_df = pd.DataFrame(security_findings)

    st.dataframe(
        security_df,
        use_container_width=True,
        hide_index=True
    )

else:

    st.success(
        "No watched services listening on all "
        "network interfaces were detected."
    )

# =====================================
# SECURITY EVENT HISTORY
# =====================================

st.markdown("---")

st.subheader("🛡️ Security Event History")

# Combine existing traffic alerts
# and newly detected security events

combined_events = []

for event in st.session_state.events:
    combined_events.append({
        **event,
        "Source": "Traffic Monitor"
    })

for event in st.session_state.new_endpoint_events:
    combined_events.append({
        **event,
        "Source": "Connection Monitor"
    })

for event in st.session_state.security_event_history:
    combined_events.append(event)

if combined_events:

    event_history_df = pd.DataFrame(combined_events)

    st.metric(
        "Total Recorded Events",
        len(event_history_df)
    )

    st.dataframe(
        event_history_df,
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        "📥 Download Security Event History",
        data=event_history_df.to_csv(index=False),
        file_name="netwatch_security_events.csv",
        mime="text/csv"
    )

else:

    st.success(
        "No security events have been recorded yet."
    )



# =====================================
# 17. ADVANCED SECURITY REPORTS
# =====================================

st.markdown("---")

st.subheader("📑 Advanced Security Reports")

if not connection_df.empty:

    if "Risk Level" in connection_df.columns:

        high = len(
            connection_df[
                connection_df["Risk Level"] == "HIGH"
            ]
        )

        medium = len(
            connection_df[
                connection_df["Risk Level"] == "MEDIUM"
            ]
        )

        low = len(
            connection_df[
                connection_df["Risk Level"] == "LOW"
            ]
        )

        report = f"""
NETWATCH SECURITY REPORT
================================

Generated: {datetime.now()}

NETWORK SUMMARY
--------------------------------
Total Connections: {len(connection_df)}

SECURITY RISK SUMMARY
--------------------------------
High Risk: {high}
Medium Risk: {medium}
Low Risk: {low}

HIGH RISK CONNECTIONS
--------------------------------
"""

        high_df = connection_df[
            connection_df["Risk Level"] == "HIGH"
        ]

        if not high_df.empty:
            report += high_df.to_string(index=False)
        else:
            report += "No high-risk connections detected."

        report += "\n\nSECURITY EVENT HISTORY\n"
        report += "--------------------------------\n"

        if st.session_state.events:
            report += pd.DataFrame(
                st.session_state.events
            ).to_string(index=False)
        else:
            report += "No security events recorded."

        st.download_button(
            label="📥 Download Security Report",
            data=report,
            file_name="NetWatch_Security_Report.txt",
            mime="text/plain"
        )

    else:
        st.warning(
            "Risk scoring data unavailable. "
            "Check Stage 7.2 integration."
        )

else:
    st.info("No connection data available.")

# =====================================
# 16. EXPORT REPORTS
# =====================================

st.markdown("---")

st.subheader("📁 Export Reports")

col1, col2 = st.columns(2)

with col1:

    st.download_button(
        "Download Traffic CSV",
        history_df.to_csv(index=False),
        file_name="netwatch_traffic.csv",
        mime="text/csv"
    )

with col2:

    if not connection_df.empty:

        st.download_button(
            "Download Connections CSV",
            connection_df.to_csv(index=False),
            file_name="netwatch_connections.csv",
            mime="text/csv"
        )


# =====================================
# 17. FOOTER
# =====================================

st.markdown("---")

st.caption(
    "NetWatch v3.0 | Python-Based Network "
    "Monitoring and Security Analytics"
)
