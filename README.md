# Network Monitoring & Security Dashboard (NetWatch)

NetWatch is a Python-based network monitoring and security dashboard designed to visualize network activity, analyze connections, identify suspicious behavior, and provide security reports.

## Features

- **Network Traffic Monitoring:** Monitor network traffic statistics.
- **Traffic Visualization:** Display network activity through interactive dashboard graphs.
- **Protocol Detection:** Analyze TCP and UDP connections.
- **Process Monitoring:** View process-level network activity.
- **Connection Risk Scoring:** Assign risk scores and classifications to network connections.
- **Suspicious Activity Detection:** Identify potentially suspicious network behavior.
- **New Connection Alerts:** Track newly detected network endpoints.
- **Security Event History:** Maintain a record of security events.
- **Security Reports:** Generate downloadable security reports.
- **CSV Export:** Export monitoring data for further analysis.

## Technology Stack

- Python
- Streamlit
- Pandas
- Network monitoring libraries
- Data visualization libraries

## Project Structure

```text
NetWatch/
├── app.py
├── network_analyzer.py
├── requirements.txt
├── README.md
├── .gitignore
└── assets/
    └── dashboard.png
```

## Installation

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

### 2. Navigate into the project

```bash
cd NetWatch
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the environment (Windows)

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Launch NetWatch

```bash
streamlit run app.py
```

## Usage

1. Launch the Streamlit application.
2. Open the dashboard in your browser.
3. Monitor network traffic and connection statistics.
4. Review connection risk scores and suspicious activity.
5. Examine security event history.
6. Generate and export security reports.

## Project Objectives

- Develop practical Python programming skills.
- Understand network monitoring and traffic analysis.
- Explore cybersecurity event detection.
- Visualize network activity through dashboards.
- Build a practical cybersecurity portfolio project.

## Future Improvements

- Advanced anomaly detection.
- IP reputation analysis.
- Geolocation-based IP visualization.
- Improved alert management.
- Historical traffic analytics.
- Enhanced security reporting.

## Disclaimer

NetWatch is intended for educational and authorized network monitoring purposes. Only monitor networks and systems for which you have permission.

## Author

Developed as a cybersecurity and Python development portfolio project.
