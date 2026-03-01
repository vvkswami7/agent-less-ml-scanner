cat << 'EOF' > README.md
# Agent-less Windows Configuration & Vulnerability Scanner (ML-Powered)



## Overview
This project is a lightweight, agent-less cybersecurity scanner designed to detect zero-day anomalies and malicious system configurations across a Windows enterprise environment. 

Instead of relying on outdated CVE signatures, this tool extracts live endpoint telemetry (listening ports, background processes, and startup registry keys) via **WinRM/NTLM** and feeds it into an **Unsupervised Machine Learning pipeline**.

## Technical Architecture
* **Ingestion Engine:** Python-based WinRM wrapper executing in-memory PowerShell payloads. Zero agents required on target machines.
* **Feature Engineering:** Utilizes the **Hashing Trick (Feature Hashing)** to securely and efficiently vectorize variable-length, categorical string data (like unseen malware process names) without breaking the ML pipeline.
* **Anomaly Detection Engine:** Employs an **Isolation Forest** algorithm optimized for local CPU execution. It establishes a statistical baseline of "normal" network states and mathematically isolates endpoints exhibiting suspicious deviations (e.g., hidden crypto-miners or reverse shells).

## Quick Start
```bash
# 1. Activate virtual environment
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the ML pipeline (Baseline Training + Live Scan)
python3 ml_engine.py