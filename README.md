
# 🌐 NetWatch – Network Monitoring Dashboard

**A Python-Based Network Monitoring and Security Analysis Project**

NetWatch is a Python-powered network monitoring dashboard designed to observe network activity, analyze connections, monitor running processes, and visualize network statistics through an interactive web interface.

---

## 📌 Project Overview

NetWatch is a cybersecurity-focused project developed using Python.

It provides an interactive dashboard for monitoring network-related information and understanding system activity through data analysis and visualization.

The project demonstrates the practical application of Python programming, network monitoring concepts, data processing, and dashboard development.

## 🎯 Project Objectives

- Understand fundamental network monitoring concepts.
- Monitor available network statistics and connections.
- Analyze network connection information.
- Observe running processes and their network activity.
- Present network information through interactive visualizations.
- Explore practical applications of network security monitoring.

## ✨ Key Features

- Interactive Streamlit dashboard.
- Network traffic statistics monitoring.
- Active network connection monitoring.
- TCP and UDP connection information.
- Process-level network monitoring.
- Connection risk analysis.
- Security findings and event history.
- Graphical representation of network statistics.
- CSV report functionality.

*Note: Features are subject to the functionality implemented in the source code.*

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Streamlit | Interactive dashboard development |
| Psutil | System and network monitoring |
| Pandas | Data processing and organization |
| Plotly | Interactive data visualization |

## 📁 Project Structure

```text
Network-Monitoring-Dashboard/
│
├── app.py
├── network_analyzer.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── assets/
│   └── architecture.md
│
├── docs/
│   └── architecture.md
│
└── screenshots/
    ├── 01_Dashboard_Overview.png
    ├── 02_Connection_Monitor.png
    ├── 03_Process_Monitoring.png
    ├── 04_Security_Analysis.png
    └── 05_Security_Events.png
```

## 🏗️ System Architecture

The system architecture describes the overall workflow of NetWatch, including data collection, network analysis, data processing, and dashboard visualization.

**Architecture Reference:**

[View System Architecture](assets/architecture.md)

## 📚 Technical Documentation

Detailed technical documentation explains the internal structure and working of the application.

It includes:

- Architecture and component descriptions.
- Data collection layer.
- Network analysis layer.
- Data processing workflow.
- Dashboard presentation layer.
- Technologies and libraries.
- Security considerations.
- Future improvements.

**Read the Technical Documentation:**

[View Technical Architecture Documentation](docs/architecture.md)

## 📸 Project Screenshots

The following screenshots demonstrate the different sections of the NetWatch dashboard.

### 1. Dashboard Overview

Main dashboard displaying network monitoring information and statistics.

![Dashboard Overview](screenshots/01_Dashboard_Overview.png)

### 2. Network Connection Monitor

Displays available network connection information and connection statistics.

![Connection Monitor](screenshots/02_Connection_Monitor.png)

### 3. Process-Level Network Monitoring

Shows process-related monitoring information.

![Process Monitoring](screenshots/03_Process_Monitoring.png)

### 4. Security Monitoring and Risk Analysis

Displays security-related findings and connection risk analysis.

![Security Analysis](screenshots/04_Security_Analysis.png)

### 5. Security Events History

Displays recorded security events and available reporting options.

![Security Events](screenshots/05_Security_Events.png)

## ⚙️ Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/dubeyaaditya16-sudo/Network-Monitoring-Dashboard.git
```

### 2. Navigate to the Project Folder

```bash
cd Network-Monitoring-Dashboard
```

### 3. Create a Virtual Environment

```bash
python -m venv venv
```

### 4. Activate the Environment

For Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install Dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the Application

```bash
streamlit run app.py
```

The dashboard will open in your browser at:

```text
http://localhost:8501
```

## 🔍 Learning Outcomes
Through this project, I explored:
- Python-based network monitoring.
- Network connections and traffic statistics.
- Process-level monitoring.
- Network security analysis concepts.
- Interactive dashboard development.
- Data processing and visualization.
- Practical cybersecurity applications.

## 🚀 Future Enhancements
- Advanced network traffic analysis.
- Historical network traffic reporting.
- Improved anomaly detection.
- Configurable security alerts.
- Enhanced network protocol analysis.
- Additional monitoring and reporting features.

## 👨‍💻 Author
**Aditya Dubey**
Cybersecurity Student | Python | Network Security | Information Security

## 📄 License
This project is developed for educational and learning purposes.
A formal open-source license may be added in the future.
