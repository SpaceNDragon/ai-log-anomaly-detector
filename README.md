# Automated Log Anomaly Detector (ML + AI)

An unsupervised Machine Learning log anomaly detector built for SOC Analysts and Detection Engineers. It parses **Linux SSH authentication logs (`/var/log/auth.log`)** and **Nginx web access logs**, engineers per-IP behavioural features, flags statistical outliers using **Scikit-learn Isolation Forest**, and optionally generates **MITRE ATT&CK** triage notes plus a downloadable **Sigma detection rule** via Gemini AI.

## Why I Built This
Static SIEM threshold rules miss low-and-slow password spraying, off-hours anomalies, and novel web scanners while generating noisy false positives. Combining unsupervised ML (Isolation Forest) with automated Sigma rule drafting lets SOC teams spot anomalous hosts fast and convert findings into repeatable detections.

## Architecture
`Raw Linux/Nginx Logs` → `Regex Log Parser` → `Per-IP Behavioural Feature Engineering` → `Scikit-learn Isolation Forest (0–100 Anomaly Score)` → `Streamlit Dashboard + Raw Log Drill-Down + Optional AI Sigma Rule Generator`

## Key Features
- **Multi-Format Auto-Detection:** Parses Linux `sshd` authentication logs and Nginx/Apache combined web access logs automatically.
- **Unsupervised ML Detection (Works Offline):** Uses Isolation Forest on behavioural features (failed login bursts, unique usernames targeted, root attempts, 4xx/5xx error spikes, malicious payload signatures, and off-hours activity).
- **Raw Evidence Drill-Down:** Inspect every raw log line associated with a flagged IP right inside the dashboard.
- **AI Detection Engineering:** Optionally generates MITRE ATT&CK mappings, containment steps, and a downloadable `.yml` **Sigma detection rule** for SIEM deployment.

## Demo Screenshots

### 1. SSH Brute-Force & Password Spray Detection (`linux_auth.log`)
![SSH Anomaly Detection](screenshots/ssh-anomalies.png)

### 2. AI MITRE ATT&CK Analysis & Auto-Drafted Sigma Rule
![AI Summary and Sigma Rule](screenshots/nginx-ai-sigma.png)

## Quick Start

```bash
git clone [https://github.com/SpaceNDragon/ai-log-anomaly-detector.git](https://github.com/SpaceNDragon/ai-log-anomaly-detector.git)
cd ai-log-anomaly-detector
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Optional: Add GEMINI_API_KEY in .env to enable AI Summary & Sigma Rule generation
python -m streamlit run app.py
