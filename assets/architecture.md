
# NETWATCH – System Architecture

```text
                    NETWATCH
          NETWORK SECURITY MONITORING
                           |
                           v
              SYSTEM & NETWORK DATA
                           |
          +----------------+----------------+
          |                |                |
     Network           Running           System
   Connections         Processes       Information
          |                |                |
          +----------------+----------------+
                           |
                           v
                 DATA COLLECTION LAYER
                           |
                     PYTHON + PSUTIL
                           |
                           v
                NETWORK ANALYSIS LAYER
                           |
                  network_analyzer.py
                           |
               +-----------+-----------+
               |                       |
        Connection Analysis       Risk Detection
               |                       |
               +-----------+-----------+
                           |
                           v
                    DATA PROCESSING
                           |
                        PANDAS
                           |
                           v
                 STREAMLIT DASHBOARD
                           |
             +-------------+-------------+
             |             |             |
        Network           TLS          Process
       Monitoring     Monitoring    Monitoring
             |             |             |
             +-------------+-------------+
                           |
                           v
               VISUALIZATION & RESULTS
                           |
             +-------------+-------------+
             |             |             |
           Charts      Security       Network
                      Findings      Statistics
```

---
**Project:** NetWatch – Network Security Monitoring  
**Technology:** Python, Psutil, Pandas, Streamlit
