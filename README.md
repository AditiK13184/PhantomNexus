# Phantom Nexus

> **A platform that monitors IoT device behaviour and helps detect early signs of botnet attacks.**

[![FastAPI](https://img.shields.io/badge/FastAPI-0.129+-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![React](https://img.shields.io/badge/React-19.0-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-6.2-646CFF?logo=vite&logoColor=white)](https://vitejs.dev/)
[![Tailwind CSS](https://img.shields.io/badge/TailwindCSS-3.4-38B2AC?logo=tailwind-css&logoColor=white)](https://tailwindcss.com/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-1.8+-F7931E?logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![Vercel](https://img.shields.io/badge/Frontend-Vercel-black?logo=vercel)](https://vercel.com/)
[![Render](https://img.shields.io/badge/Backend-Render-46E3B7?logo=render)](https://render.com/)

## 🌐 Live Deployment

**Frontend:** [Phantom Nexus Live Application](https://phantom-nexus-theta.vercel.app/)

**Backend:** [Phantom Nexus API](https://phantomnexus.onrender.com)

**API Documentation:** [FastAPI Swagger UI](https://phantomnexus.onrender.com/docs)

Phantom Nexus is deployed as a full-stack application using Vercel and Render.

| Component | Platform | Purpose |
|---|---|---|
| Frontend | Vercel | React dashboard and user interface |
| Backend | Render | FastAPI REST API and detection engine |
| Live Monitoring | Local Windows Machine | Native network packet capture |

**Deployment Notes:**
- The frontend is hosted on Vercel.
- The backend is hosted on Render.
- The frontend communicates with the backend through REST API requests.
- Render's free-tier service may sleep after inactivity and automatically wake when a request arrives. The first request may take additional time.
- Live packet capture needs access to the network interface on a local Windows machine and must be run locally with administrator privileges. It cannot run on the cloud server.

---

## Overview

### The Problem

IoT devices such as smart cameras, routers, and sensors connect to the internet and exchange data. If an attacker compromises these devices, they can secretly become part of a botnet—a group of infected devices controlled by an attacker.

Detecting this activity can be difficult because:

- A compromised device may continue to work normally.
- It may quietly contact an attacker's server at regular intervals.
- Its network activity may slowly change over time.
- Several devices may show similar suspicious behaviour at the same time.
- A system that keeps learning without checking for attacks may start treating malicious activity as normal.

### The Solution

**Phantom Nexus** analyses network traffic to find unusual changes in IoT device behaviour. It creates a normal behaviour profile for each device, called a **Phantom Twin**, and compares new activity with that profile.

The platform combines rule-based checks and machine learning to identify suspicious activity. It also calculates a trust score from 0 to 100, compares activity between connected devices, and can pause baseline updates when suspicious behaviour is detected.

The application includes a dashboard, device investigation pages, network visualisations, PDF reports, optional AI-generated incident summaries, and a Windows-based live packet monitoring module.

### Intended Users

- **Security analysts**: Review suspicious devices and generate incident reports.
- **Network administrators**: Monitor connected IoT devices and view communication patterns.
- **Cybersecurity learners and researchers**: Explore IoT traffic analysis and botnet detection techniques.

---

## Key Features

### 1. Phantom Twin Behavioral Baselining & Drift Detection

- **Digital Twin Modeling**: Learns each device's usual network behaviour, such as how often it communicates, how much data it transfers, and which ports it uses.
- **Change-Point Detection**: Uses `ruptures` to find sudden changes in network activity over time.

### 2. Hybrid Botnet Detection Engine

- **Rule-based detection**: Checks for suspicious patterns, such as repeated contact with an external server, unusual destination ports, and sudden increases in the number of external IP addresses contacted.
- **Machine learning detection**: Uses a `RandomForestClassifier` to analyse 10 network behaviour features and estimate the likelihood of botnet activity.
- **Combined result**: Brings together the rule-based checks and machine learning result to produce a device verdict.

### 3. Trust Scoring & Risk Graph Propagation

- **Trust Score (0–100)**: Gives each device a score based on behaviour changes, suspicious patterns, and the machine learning result. A lower score means more warning signs were found.
- **Network Risk Graph**: Uses `networkx` to show how devices communicate and help identify groups of devices that may be affected together.

### 4. Gated Adaptive Learning

- **Protecting the baseline**: If suspicious activity is detected, the system pauses baseline updates. This helps prevent the device's abnormal behaviour from being learned as normal behaviour.

### 5. Analyst Investigation & LLM Explainability

- **Device investigation**: Shows network activity, detected anomalies, behaviour changes, and related devices.
- **AI incident summaries**: Optional Groq integration (`llama-3.3-70b-versatile`) explains findings in plain language. A local summary method is used if the API is not configured.
- **PDF reports**: Generates downloadable investigation reports using `ReportLab`.

### 6. Native Windows Live Device Packet Monitoring

- **Live packet capture**: Uses Windows raw sockets (`AF_INET`, `SOCK_RAW`, `IPPROTO_IP`) to capture IPv4 packets without WinPcap or Npcap.
- **Target verification**: Finds available network interfaces and checks which captured packets belong to the selected device IP.
- **CSV export**: Saves captured session data in the project's 8-column CSV format so it can be analysed by the offline pipeline.

---

## System Architecture

Phantom Nexus operates on a dual-path architecture: an **Offline/Snapshot Analytics Pipeline** for deep behavioral modeling and forensic review, alongside an **Active Live Capture Engine** for real-time Windows packet sniffing.

```mermaid
flowchart TD
    subgraph DataSources["Data Sources & Capture"]
        CSV["Telemetry CSV\n(Synthetic / Upload / N-BaIoT)"]
        RawSocket["Windows Raw Sockets\n(AF_INET, SOCK_RAW)"]
    end

    subgraph BackendCore["FastAPI Backend Services"]
        DataLoader["Data Ingestion & Validation\n(data_loader.py)"]
        LiveEngine["Live Monitor Service\n(live_monitor.py)"]

        subgraph Pipeline["Analytical Snapshot Pipeline"]
            FeatureEng["Feature Engineering & Windows\n(feature_engineering.py)"]
            TwinModel["Phantom Twin Baselines\n(phantom_twin.py)"]
            DriftDet["Change-Point Drift Detection\n(drift_detection.py)"]
            BotnetHeuristics["Heuristic Pattern Matcher\n(botnet_detector.py)"]
            MLModel["RandomForest Classifier\n(ml_model.py)"]
            TrustEngine["Trust Scoring Engine\n(trust_engine.py)"]
            PeerCorr["Peer Correlation Analysis\n(peer_correlation.py)"]
            GatedLearn["Gated Learning Controller\n(gated_learning.py)"]
            RiskGraph["NetworkX Risk Graph\n(risk_graph.py)"]
            ExplainEngine["Explainability & LLM (Groq)\n(explainability.py / llm_explainer.py)"]
            PDFGen["ReportLab PDF Generator\n(pdf_report_generator.py)"]
        end
    end

    subgraph FrontendApp["React 19 + Vite Frontend"]
        LandingPage["Landing Page (/)"]
        DashboardView["Fleet Dashboard (/dashboard)"]
        DevicesView["Devices & CSV Upload (/devices)"]
        InvestigateView["Device Investigation (/devices/:id)"]
        NetworkMapView["Network Risk Map (/network)"]
        LiveMonView["Live Packet Monitor (/live-monitoring)"]
    end

    CSV --> DataLoader
    RawSocket --> LiveEngine
    LiveEngine -. "Export Session CSV" .-> DataLoader

    DataLoader --> FeatureEng --> TwinModel --> DriftDet
    FeatureEng --> BotnetHeuristics
    FeatureEng --> MLModel

    DriftDet & BotnetHeuristics & MLModel --> TrustEngine
    TrustEngine & BotnetHeuristics --> PeerCorr
    PeerCorr & TrustEngine --> GatedLearn
    TrustEngine --> RiskGraph

    TrustEngine & RiskGraph & PeerCorr & GatedLearn --> ExplainEngine
    ExplainEngine --> PDFGen

    Pipeline --> REST_API["FastAPI REST Endpoints"]
    LiveEngine --> REST_API

    REST_API <--> FrontendApp
```

---

## Technology Stack

### Backend

| Technology | Version / Range | Purpose |
|---|---|---|
| **Python** | `>=3.10` | Core backend analytics engine |
| **FastAPI** | `>=0.129.0, <0.130.0` | Asynchronous REST API framework |
| **Uvicorn** | `>=0.41.0, <0.42.0` | High-performance ASGI web server |
| **Pandas** | `>=2.3.3, <2.4.0` | Telemetry loading, feature extraction, tabular transformation |
| **NumPy** | `>=2.4.0, <2.5.0` | Vectorized numerical computation and matrix operations |
| **scikit-learn** | `>=1.8.0, <1.9.0` | Ephemeral `RandomForestClassifier` and feature evaluation |
| **Ruptures** | `>=1.1.10, <1.2.0` | Change-point detection for behavioral drift analysis |
| **NetworkX** | `>=3.6.1, <3.7.0` | Topological graph construction and risk propagation |
| **ReportLab** | `>=4.4.4, <4.5.0` | Programmatic PDF forensic report rendering |
| **Groq SDK** | `>=0.9.0` | Optional LLM integration (`llama-3.3-70b-versatile`) |
| **Python-Multipart** | `>=0.0.22, <0.1.0` | Multipart form decoding for dataset CSV file uploads |

### Frontend

| Technology | Version / Range | Purpose |
|---|---|---|
| **React** | `^19.0.0` | Modern declarative UI component hierarchy |
| **Vite** | `^6.2.2` | Next-generation build tool and frontend development server |
| **React Router** | `^7.4.0` | Client-side routing across multi-page command interfaces |
| **Tailwind CSS** | `^3.4.17` | Utility-first styling with dark command-center aesthetic |
| **Bootstrap** | `^5.3.5` | Selected responsive grid utilities and base styles |
| **Recharts** | `^2.15.1` | Time-series throughput, trust histories, and distribution charts |
| **@xyflow/react** | `^12.6.4` | Interactive node-link network and risk graph visualization |
| **react-dropzone** | `^15.0.0` | Drag-and-drop CSV dataset upload interface |

---

## Project Structure

```text
Phantom Nexus/
├── .gitignore
├── README.md
├── start.ps1
├── test_groq.py
│
├── backend/
│   ├── requirements.txt
│   │
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py
│   │   ├── data_loader.py
│   │   ├── feature_engineering.py
│   │   ├── phantom_twin.py
│   │   ├── drift_detection.py
│   │   ├── botnet_detector.py
│   │   ├── ml_model.py
│   │   ├── trust_engine.py
│   │   ├── peer_correlation.py
│   │   ├── gated_learning.py
│   │   ├── risk_graph.py
│   │   ├── explainability.py
│   │   ├── llm_explainer.py
│   │   ├── pdf_report_generator.py
│   │   └── live_monitor.py
│   │
│   ├── dataset/
│   │   ├── iot_sample.csv
│   │   ├── iot_sample_n_baiot.csv
│   │   └── uploads/
│   │
│   └── scripts/
│       ├── generate_demo_dataset.py
│       └── preprocess_n_baiot.py
│
└── frontend/
    ├── index.html
    ├── package.json
    ├── postcss.config.js
    ├── tailwind.config.js
    ├── vite.config.js
    │
    ├── public/
    │   └── favicon.svg
    │
    └── src/
        ├── App.jsx
        ├── index.css
        ├── main.jsx
        │
        ├── components/
        │   ├── Navbar.jsx
        │   ├── DeviceTable.jsx
        │   ├── FileUpload.jsx
        │   ├── NetworkGraph.jsx
        │   ├── TrustScoreChart.jsx
        │   └── DeviceDetail.jsx
        │
        ├── pages/
        │   ├── Landing.jsx
        │   ├── Dashboard.jsx
        │   ├── Devices.jsx
        │   ├── DeviceInvestigation.jsx
        │   ├── NetworkMap.jsx
        │   └── LiveMonitoring.jsx
        │
        └── services/
            └── api.js
```

---

## Deployment Configuration

Phantom Nexus uses separate hosting platforms for the frontend and backend while maintaining a single GitHub repository.

### 1. Backend Deployment — Render

The FastAPI backend is deployed on Render.

| Setting | Value |
|---|---|
| Service Type | Web Service |
| Runtime | Python |
| Root Directory | `backend` |
| Branch | `main` |
| Instance Type | Free |

**Build Command:**

```bash
pip install -r requirements.txt && python scripts/generate_demo_dataset.py
```

**Start Command:**

```bash
uvicorn app.main:app --host 0.0.0.0 --port $PORT
```

**Backend URL:**

https://phantomnexus.onrender.com

**API Documentation:**

https://phantomnexus.onrender.com/docs

### 2. Frontend Deployment — Vercel

The React frontend is deployed on Vercel.

| Setting | Value |
|---|---|
| Framework Preset | Vite |
| Root Directory | `frontend` |
| Build Command | `npm run build` |
| Output Directory | `dist` |
| Install Command | `npm install` |

**Environment Variable:**

```env
VITE_API_BASE_URL=https://phantomnexus.onrender.com
```

**Frontend URL:**

https://phantom-nexus-theta.vercel.app/

### 3. Deployment Workflow

1. Both frontend and backend are maintained in the same GitHub repository.
2. Vercel builds and hosts the React frontend from the `frontend` directory.
3. Render builds and hosts the FastAPI backend from the `backend` directory.
4. The frontend communicates with the deployed backend through `VITE_API_BASE_URL`.
5. New commits pushed to the configured GitHub branch can trigger automatic deployments.

### 4. Live Monitoring Deployment Limitation

The live packet monitoring engine uses Windows-specific raw sockets (`AF_INET`, `SOCK_RAW`, `IPPROTO_IP`).

The cloud server cannot access your computer's network interface. Therefore, live packet capture must be run on the local Windows machine.

The live monitoring module supports:
- IPv4 packet capture.
- Target IP verification.
- Monitoring status and packet metrics.
- Live session tracking.
- Exporting captured traffic into the standard telemetry CSV format.

Exported telemetry can subsequently be processed through the Phantom Nexus analytics pipeline.

---

## Prerequisites

Ensure the following runtimes and utilities are installed on your host system:

- **Operating System**: Windows 10/11 (64-bit recommended; required for native raw-socket packet capture).
- **Python**: Version `3.10` or higher (`3.11`–`3.13` supported).
- **Node.js**: Version `18.0.0` or higher (LTS recommended).
- **Package Managers**: `pip` (Python) and `npm` (Node.js).
- **Administrative Privileges**: Required **only** if running Live Device Packet Monitoring (Windows raw sockets require elevated administrator tokens).

---

## Installation and Setup

### 1. Clone the Repository

```powershell
git clone https://github.com/AditiK13184/PhantomNexus.git
cd PhantomNexus
```

### 2. Configure Backend Virtual Environment

```powershell
# Create virtual environment
python -m venv .venv

# Activate virtual environment (PowerShell)
.venv\Scripts\Activate.ps1

# Upgrade pip and install required dependencies
pip install --upgrade pip
pip install -r backend/requirements.txt
```

### 3. Install Frontend Dependencies

```powershell
cd frontend
npm install
cd ..
```

### 4. Prepare Telemetry Dataset

Because large CSV datasets are excluded from version control, generate the synthetic baseline dataset before running the platform:

```powershell
cd backend
python scripts/generate_demo_dataset.py
cd ..
```

*This produces `backend/dataset/iot_sample.csv`, containing benign baselines and late-stage botnet recruitment incidents across a simulated IoT fleet.*

---

## Environment Variables

Environment variables can be configured in your shell session or defined in `.env` files.

### Backend Configuration

| Variable | Required | Default | Description |
|---|---|---|---|
| `PHANTOM_DATA_SOURCE` | No | `synthetic` | Dataset mode to load on startup: `synthetic` or `n_baiot`. |
| `GROQ_API_KEY` | No | None (Unset) | Groq API token for generating LLM forensic summaries. When omitted, the platform uses an intelligent local heuristic summary generator. |

### Frontend Configuration

| Variable | Required | Default | Description |
|---|---|---|---|
| `VITE_API_BASE_URL` | No | `http://127.0.0.1:8000` | Target URL pointing to the running FastAPI backend instance. |

### `.env.example` (Backend)

```env
# Dataset selector ('synthetic' or 'n_baiot')
PHANTOM_DATA_SOURCE=synthetic

# Optional Groq API Key for LLM-assisted SOC narratives
GROQ_API_KEY=your_groq_api_key_here
```

### `.env.example` (Frontend - `frontend/.env`)

```env
# Backend API Base URL
VITE_API_BASE_URL=http://127.0.0.1:8000
```

---

## Running the Application

### Option 1: Automated Launch Script (Recommended)

Phantom Nexus includes an automated PowerShell orchestrator (`start.ps1`) that verifies port availability, triggers UAC elevation for the backend, and launches both services:

```powershell
.\start.ps1
```

> [!NOTE]
> `start.ps1` automatically requests Administrator privileges (`-Verb RunAs`) so that the Live Device Monitoring service can bind Windows raw sockets. If you do not require live sniffing and prefer unprivileged execution, run:

```powershell
.\start.ps1 -NoAdmin
```

### Option 2: Manual Service Startup

#### 1. Start the Backend

Open a PowerShell terminal (**Run as Administrator** if using Live Packet Capture):

```powershell
# Navigate to backend
cd backend

# (Optional) Set data source
$env:PHANTOM_DATA_SOURCE = "synthetic"

# (Optional) Set Groq API Key
$env:GROQ_API_KEY = "gsk_..."

# Launch Uvicorn
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

*Backend runs at `http://127.0.0.1:8000` (API documentation at `http://127.0.0.1:8000/docs`).*

#### 2. Start the Frontend

Open a second standard PowerShell terminal:

```powershell
cd frontend
npm run dev
```

*Frontend runs at `http://localhost:5173`.*

---

## Application Workflow

```text
 1. Ingestion / Sniffing  ───► 2. Feature & Twin Modeling ───► 3. Hybrid Threat Detection
  - Local CSV dataset           - Rolling time windows          - Heuristic matching
  - Frontend drag-and-drop      - Digital Twin baselines        - RandomForest classification
  - Live raw-socket capture     - Ruptures change-point         - Peer correlation

                                      |
                                      v

 6. Incident Reporting    ◄─── 5. Analyst Deep Dive       ◄─── 4. Defense & Scored Posture
  - One-click PDF export        - Anomaly breakdowns            - 0-100 Trust Score
  - LLM executive summary       - Network risk graph            - Gated baseline freezing
```

1. **Collect data**: Load a telemetry CSV file or capture packets using the local Windows monitoring module.
2. **Build a behaviour baseline**: `phantom_twin.py` learns the usual network activity of each device.
3. **Find unusual activity**: `drift_detection.py`, `botnet_detector.py`, and `ml_model.py` check for sudden changes and possible botnet indicators.
4. **Calculate risk**: The trust engine assigns a score. If suspicious activity is found, `gated_learning.py` can pause baseline updates.
5. **Investigate devices**: Review device details, behaviour changes, and connections with other devices in the dashboard.
6. **Generate a report**: View the incident summary and download a PDF investigation report.

---

## API Documentation

FastAPI automatically generates interactive Swagger documentation accessible at:

- **Deployed Swagger UI**: https://phantomnexus.onrender.com/docs
- **Deployed ReDoc**: https://phantomnexus.onrender.com/redoc
- **Local Swagger UI**: `http://127.0.0.1:8000/docs`
- **Local ReDoc**: `http://127.0.0.1:8000/redoc`

### Key Endpoints

| Method | Endpoint | Query / Body Parameters | Description |
|---|---|---|---|
| `GET` | `/` | None | Health check; verifies that the backend service is running. |
| `GET` | `/devices` | None | Returns the full list of analyzed devices and summary posture. |
| `GET` | `/device/{device_id}` | `device_id` (path) | Retrieves profile, anomaly details, and twin metrics for a device. |
| `GET` | `/trust_scores` | None | Retrieves current trust scores and historical trajectories for all devices. |
| `GET` | `/drift` | None | Retrieves change-point drift scores and flagged time windows. |
| `GET` | `/risk_graph` | None | Retrieves node-link graph data (devices, peers, propagated risk weights). |
| `GET` | `/digital_twins` | None | Retrieves expected vs. observed baseline telemetry metrics. |
| `GET` | `/peer_correlations` | None | Returns pairwise peer correlation matrices and coordinated anomaly flags. |
| `GET` | `/dataset_info` | None | Returns metadata for the active dataset (record count, device count, schema). |
| `POST` | `/upload_dataset` | `file` (multipart/form-data) | Ingests a new CSV dataset, validates schema, and rebuilds the analytical pipeline. |
| `GET` | `/device_investigation/{device_id}` | `device_id` (path) | Retrieves aggregated forensic payload (LLM narrative, metrics, charts). |
| `GET` | `/device_report/{device_id}` | `device_id` (path) | Streams a dynamically generated ReportLab PDF incident report. |
| `POST` | `/live_monitoring/start` | `{"target_ip": "x.x.x.x"}` | Starts a Windows raw-socket packet capture session for the target IP. |
| `POST` | `/live_monitoring/stop` | `{"session_id": "optional"}` | Terminates the active live packet capture session. |
| `GET` | `/live_monitoring/status` | `session_id` (optional) | Polls real-time capture metrics (verified packets, throughput, live trust). |
| `GET` | `/live_monitoring/sessions` | None | Lists historical live capture sessions. |
| `GET` | `/live_monitoring/diagnostics` | None | Returns host elevation status, OS PID, and detected network interfaces. |
| `GET` | `/live_monitoring/export/{session_id}` | `session_id` (path) | Exports captured session flows as a downloadable 8-column telemetry CSV. |

---

## Database Design & Data Schema

Phantom Nexus uses an in-memory snapshot architecture backed by flat telemetry CSV files.

### Required Telemetry Schema

All ingested datasets (synthetic, uploaded, or live captured) must adhere to the following 8-column schema:

| Column Name | Data Type | Description | Example |
|---|---|---|---|
| `device_id` | String | Unique hardware or endpoint identifier | `camera_01` / `live_192_168_1_50` |
| `timestamp` | ISO 8601 String / Epoch | Timestamp of the network communication event | `2026-10-11T10:15:30Z` |
| `src_ip` | String (IPv4) | Source IP address | `192.168.1.50` |
| `dest_ip` | String (IPv4) | Destination IP address | `185.220.101.5` |
| `dest_port` | Integer | Destination transport port | `23` |
| `protocol` | String | Transport protocol (`TCP`, `UDP`, `ICMP`) | `TCP` |
| `bytes` | Integer | Flow volume transferred in bytes | `512` |
| `packets` | Integer | Number of packets in the flow record | `1` |

### Machine Learning Feature Set

The snapshot classifier engineers 10 high-order behavioral features per device window:

1. `connection_frequency`: Frequency of connection attempts per unit time.
2. `unique_dest_ips`: Cardinality of distinct external destinations contacted.
3. `avg_bytes`: Mean byte size per flow.
4. `avg_packets`: Mean packet count per flow.
5. `port_entropy`: Shannon entropy across contacted destination ports.
6. `time_of_day_activity`: Activity ratio relative to diurnal operating patterns.
7. `beacon_interval_std`: Standard deviation of inter-arrival flow intervals (near-zero denotes automated beaconing).
8. `external_ip_diversity`: Ratio of non-RFC1918 public IP addresses contacted.
9. `suspicious_port_ratio`: Proportion of traffic directed to known botnet/scan ports.
10. `off_hours_activity`: Activity volume observed outside nominal device operating schedules.

---

## Screenshots / Demo

*Interactive SOC Command Center Views:*

### 1. Fleet Posture Dashboard

<!-- Replace with verified screenshot: docs/screenshots/dashboard.png -->

```text
+-----------------------------------------------------------------------------------------+
| PHANTOM NEXUS  |  Dashboard   Devices   Network Map   Live Monitoring                   |
+-----------------------------------------------------------------------------------------+
| Fleet Overview: 12 Devices Monitored | Avg Trust: 78.4 | Active Threats Flagged: 3      |
| [================== Trust Trajectory Chart ==================]  [ Risk Distribution ]   |
| [================== Priority Device Watchlist ===============]  [ Network Preview   ]   |
+-----------------------------------------------------------------------------------------+
```

### 2. Device Forensic Investigation & Digital Twin

<!-- Replace with verified screenshot: docs/screenshots/investigation.png -->

```text
+-----------------------------------------------------------------------------------------+
| Device: camera_03 (IP: 192.168.1.105)                  Status: CRITICAL (Trust: 24/100)  |
| Baseline Divergence: High | Drift Severity: 0.88      | Gated Learning State: FROZEN    |
| Anomaly Breakdown: Suspicious Port (23/Telnet), C2 Beaconing (Interval Std: 0.04s)     |
| [ Executive Narrative (Groq LLM) ]                     [ Download Forensic PDF ]        |
+-----------------------------------------------------------------------------------------+
```

### 3. Real-Time Packet Sniffing & Live Metrics

<!-- Replace with verified screenshot: docs/screenshots/live_monitoring.png -->

```text
+-----------------------------------------------------------------------------------------+
| Target: 10.57.150.11 | Status: CAPTURING ACTIVE TRAFFIC | Elevation: Administrator Active|
| Total Packets: 1,420 | Verified Target: 384             | Live Trust Score: 65/100      |
| [ Real-Time Throughput Recharts ]  [ Protocol Distribution ]  [ Observed Flows Table ]  |
+-----------------------------------------------------------------------------------------+
```

---

## Testing

The repository currently includes one executable test utility, `test_groq.py`. It checks that the configured Groq API key can make a chat-completion request and prints the response. It is an external-service smoke test, not an offline or automated test suite.

Run it from the repository root after installing the backend requirements and setting a valid Groq API key:

```powershell
$env:GROQ_API_KEY = "gsk_..."
python test_groq.py
```

On a successful request, the script prints the model response with a `SUCCESS:` prefix. The expected response content is `{"ok":true}`; API, network, or authentication errors are printed with an `ERROR:` prefix. The script exits with a message if `GROQ_API_KEY` is not set.

### Manual Smoke Checks

These checks are not part of an automated test runner:

1. **Generate the demo dataset** (from the repository root):

```text
python backend/scripts/generate_demo_dataset.py
```

The script writes a deterministic synthetic telemetry CSV to `backend/dataset/iot_sample.csv`, replacing that file if it already exists, and prints the number of rows written. This checks that the dataset-generation script runs and produces its output file.

2. **Check backend health** while the backend is running:

```powershell
curl.exe http://127.0.0.1:8000/
```

The endpoint should return `{"message":"Phantom Nexus backend is running"}`.

3. **Inspect live-monitoring diagnostics** while the backend is running:

```powershell
curl.exe http://127.0.0.1:8000/live_monitoring/diagnostics
```

The JSON response reports the backend PID, whether the process is elevated, the default local IP, available network interfaces, and whether a monitoring session is active. Administrator privileges are relevant to live packet capture; this diagnostics request itself only reports the current process and interface state.

---

## Current Implementation Status

| Component | Status | Implementation Details |
|---|---|---|
| **Synthetic Data Generation** | Complete | Script produces 8-column compliant time-series telemetry with embedded attacks. |
| **N-BaIoT Ingestion Pipeline** | Complete | Custom preprocessor maps UCI N-BaIoT CSVs into the unified schema. |
| **CSV Upload & Refresh** | Complete | Frontend dropzone with upload progress, server validation, and pipeline reload. |
| **Phantom Twin Baselining** | Complete | Calculates expected traffic envelopes per device. |
| **Change-Point Drift Analysis** | Complete | Implemented via `ruptures` non-parametric search. |
| **Heuristic Botnet Detection** | Complete | Detects beaconing periodicity, anomalous ports, and external sweeps. |
| **RandomForest ML Model** | Complete | 10-feature snapshot classifier trained on-the-fly per dataset refresh. |
| **Dynamic Trust Scoring** | Complete | 0–100 scale trust engine with multi-factor degradation. |
| **Gated Adaptive Learning** | Complete | Safety controller freezes baseline updates when anomalous drift is flagged. |
| **Network Risk Graph** | Complete | `networkx` topological graph rendered via `@xyflow/react`. |
| **LLM Incident Explainer** | Complete | Groq `llama-3.3-70b-versatile` integration with robust local heuristic fallback. |
| **PDF Investigation Reports** | Complete | Programmatic PDF generation and streaming via `ReportLab`. |
| **Windows Raw Packet Sniffer** | Complete | Administrator-privileged native `SOCK_RAW` capture engine with CSV session export. |
| **Frontend Cloud Deployment** | Complete | React frontend hosted on Vercel. |
| **Backend Cloud Deployment** | Complete | FastAPI backend hosted on Render. |

---

## Future Enhancements

- **Cross-Platform Packet Sniffing**: Extend live network capture beyond Windows raw sockets using `libpcap` bindings for Linux and macOS environments.
- **Continuous Streaming Pipeline**: Incorporate message brokers (e.g., Apache Kafka, Redis Streams) for continuous event stream ingestion instead of batch snapshots.
- **Persistent Storage Integration**: Introduce a timeseries database (e.g., TimescaleDB, ClickHouse) for long-term historical baseline persistence.
- **Automated Quarantine Webhooks**: Provide active response triggers (e.g., firewall rule insertion, VLAN steering) via SDN/webhook integrations when trust scores drop below critical thresholds.

---

## Contributing

Contributions are welcome. Please adhere to the following workflow:

1. **Fork the Repository** on GitHub.
2. **Create a Feature Branch**:

   ```powershell
   git checkout -b feature/enhancement-name
   ```

3. **Commit Your Changes**: Follow clear, conventional commit messages.
4. **Push to Your Branch**:

   ```powershell
   git push origin feature/enhancement-name
   ```

5. **Open a Pull Request**: Detail your changes, testing procedures, and context.

---

## License

This project does not currently declare a public software license file (`LICENSE`). All rights are reserved by the original authors and repository owners. For permissions, licensing, or commercial inquiries, please contact the maintainers.

---

## Acknowledgements

- **UCI Machine Learning Repository**: For providing the foundational [N-BaIoT dataset](https://archive.ics.uci.edu/dataset/442/detection_of_iot_botnet_attacks_n_baiot) used in IoT anomaly detection benchmarks.
- **FastAPI & Uvicorn**: For high-performance backend asynchronous API serving.
- **React Flow (@xyflow/react)**: For the interactive network topology graph visualizer.
- **Ruptures**: For Python change-point analysis algorithms.
- **Groq Cloud**: For ultra-fast inference APIs powering LLM security summarization.

---

<p align="center">
  **Phantom Nexus — Detecting the Unseen. Protecting the Connected.**
</p>
