
# NETWATCH – Technical Architecture Documentation

## 1. Introduction

NetWatch is a Python-based Network Security Monitoring Dashboard designed to observe network activity, analyze active connections, monitor running processes, and present useful network information through an interactive web interface.

The application follows a modular architecture in which data collection, analysis, processing, and visualization are handled by different components.

## 2. Architecture Overview
The system is divided into five major components:
1. Data Source Layer
2. Data Collection Layer
3. Network Analysis Layer
4. Data Processing Layer
5. Presentation Layer

## 3. Component Description

### 3.1 Data Source Layer
This layer represents the system information monitored by NetWatch.
It includes:
- Active network connections
- Running system processes
- Network traffic statistics
- Available system information

### 3.2 Data Collection Layer
Python and Psutil are used to collect system and network information.
Responsibilities:
- Retrieve network statistics.
- Identify active connections.
- Collect process information.
- Obtain system monitoring data.

### 3.3 Network Analysis Layer
The `network_analyzer.py` module handles network connection analysis.
Responsibilities:
- Analyze available network connections.
- Identify potentially risky listening services.
- Evaluate connection-related information.
- Generate findings for dashboard presentation.

### 3.4 Data Processing Layer
Pandas is used to organize and process collected information.
Responsibilities:
- Structure monitoring data.
- Prepare information for tables.
- Support statistical summaries.
- Organize data for visualization.

### 3.5 Presentation Layer
Streamlit provides the interactive dashboard interface.
The dashboard presents:
- Network monitoring information
- Connection details
- Process monitoring information
- Security findings
- Charts and network statistics

## 4. Technology Stack
| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Psutil | System and network monitoring |
| Pandas | Data processing |
| Streamlit | Dashboard interface |
| Plotly | Interactive visualizations |

## 5. Data Flow
The application follows this general workflow:
1. System and network information is collected.
2. Psutil retrieves available monitoring data.
3. Network analysis functions examine connection information.
4. Pandas organizes the collected data.
5. Streamlit displays the processed information.
6. Users view monitoring results and available security findings.

## 6. Modular Design
NetWatch separates its main responsibilities into different modules.
- `app.py` – Main dashboard and application interface.
- `network_analyzer.py` – Network connection analysis functions.
- `requirements.txt` – Project dependencies.
- `assets/` – Architecture diagrams and visual resources.
- `screenshots/` – Actual application screenshots.

## 7. Security Considerations
- Monitoring results should be treated as indicators, not proof of an attack.
- Network information may contain sensitive IP addresses and process details.
- Some system information may require appropriate permissions.
- The dashboard is intended for authorized monitoring of systems.

## 8. Future Improvements
- Historical network traffic analysis.
- Advanced anomaly detection.
- Improved security event classification.
- Configurable monitoring alerts.
- Exportable monitoring reports.
- Additional network protocol analysis.

## 9. Conclusion
The modular architecture of NetWatch makes the application easier to understand, maintain, and extend. By combining Python, Psutil, Pandas, and Streamlit, the project provides an interactive approach to basic network and system security monitoring.
