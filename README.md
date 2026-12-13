# 🛡️ Installable Autonomous SOC Analyst for Real-Time Network Threat Detection

An autonomous Security Operations Center (SOC) analyst that monitors network traffic in real time, detects threats using rule-based detection logic, and raises alerts through a live dashboard.

> **BSc Research Project, 2026**

![Python](https://img.shields.io/badge/Python-3.x-blue?logo=python&logoColor=white)
![Status](https://img.shields.io/badge/Status-Active%20Development-brightgreen)
![Type](https://img.shields.io/badge/Type-BSc%20Research-purple)

---

## 📖 Overview

Security teams are often overwhelmed by the volume of network events they need to triage. This project automates the first line of SOC analysis: it inspects network activity, applies detection rules, correlates events, stores alerts, and presents them to the analyst in a dashboard, so threats are found faster and with less manual effort.

## ✨ Key Features

- **Real-time threat detection** on live network traffic
- **Rule-based detection engine** with transparent, explainable rules
- **SSH attack detection** (e.g. brute-force login attempts)
- **Distributed attack detection** across multiple sources
- **Alert database** for storing, querying, and reviewing alerts
- **Web dashboard** (frontend) for monitoring alerts
- **ML artifacts and notebooks** for experimentation and model evaluation
- **One-click launcher** and Windows installer for easy deployment

## 🏗️ Project Structure

```
SOC_Analyst_BSc_Research_2026/
├── backend/                      # Detection engine, alert handling, API
├── frontend/                     # Dashboard user interface
├── data/                         # Datasets and sample network data
├── ml_artifacts/                 # Trained models and ML outputs
├── notebooks/                    # Jupyter notebooks (analysis & experiments)
├── launcher.py                   # Application entry point
├── AutonomousSOCAnalyst.spec     # PyInstaller build configuration
├── soc_installer.iss             # Inno Setup installer script
├── test_alert_database.py        # Tests: alert storage
├── test_distributed_detector.py  # Tests: distributed attack detection
└── test_ssh_detector.py          # Tests: SSH attack detection
```

## 🚀 Getting Started

### Prerequisites

- Python 3.9 or higher
- Git
- Windows 10/11 (for the installer build)

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/rash0814/Autonomous-SOC-Analyst-for-Real-Time-Rule-Based-Network-Threat-Detection-.git
cd Autonomous-SOC-Analyst-for-Real-Time-Rule-Based-Network-Threat-Detection-

# 2. Create and activate a virtual environment
python -m venv .venv
source .venv/Scripts/activate      # Git Bash on Windows
# .venv\Scripts\activate           # Command Prompt / PowerShell

# 3. Install dependencies
pip install -r requirements.txt
```

### Running the Application

```bash
python launcher.py
```

Then open the dashboard in your browser at the address shown in the terminal.

## 🧪 Running the Tests

```bash
python test_alert_database.py
python test_ssh_detector.py
python test_distributed_detector.py
```

## 📦 Building the Windows Installer

```bash
# 1. Build the executable with PyInstaller
pyinstaller AutonomousSOCAnalyst.spec

# 2. Compile the installer with Inno Setup
#    Open soc_installer.iss in Inno Setup and click "Compile"
```

The installer will be generated in the `Installer_Output/` folder.

## 🔍 How It Works

1. **Capture**: network traffic and logs are ingested in real time.
2. **Detect**: the rule-based engine checks events against detection rules (SSH brute force, distributed attacks, etc.).
3. **Alert**: matching events are stored in the alert database.
4. **Visualize**: the dashboard shows alerts so the analyst can review and respond.

## 🛠️ Tech Stack

| Layer | Technology |
|-------|------------|
| Language | Python |
| Detection | Rule-based engine |
| Data & ML | Jupyter Notebooks, ML artifacts |
| Frontend | Web dashboard |
| Packaging | PyInstaller, Inno Setup |

## 🗺️ Roadmap

- [ ] Add more detection rules (port scans, DoS, malware beacons)
- [ ] Integrate ML-based anomaly detection alongside rules
- [ ] Email / Slack alert notifications
- [ ] Docker deployment

## 👤 Author

**rash0814**
BSc Research Project, 2026
GitHub: [@rash0814](https://github.com/rash0814)

## 📄 License

This project is for academic research purposes. Add a license of your choice (e.g. MIT) if you plan to share it publicly.
