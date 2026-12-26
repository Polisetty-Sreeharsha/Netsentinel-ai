<div align="center">

# NetSentinel AI

**AI-assisted network log analysis, fault classification, topology-based root-cause ranking, and probe-verified recovery**  
in an isolated Containerlab + FRRouting (FRR) lab.

![Python](https://img.shields.io/badge/Python-3.14-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?style=flat-square&logo=fastapi&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Containerlab-2496ED?style=flat-square&logo=docker&logoColor=white)
![scikit-learn](https://img.shields.io/badge/ML-Random_Forest-F7931E?style=flat-square&logo=scikitlearn&logoColor=white)
![FRRouting](https://img.shields.io/badge/Routing-FRR_OSPF-444444?style=flat-square)

</div>

<div align="center">

<br>

<img src="https://img.shields.io/badge/Author-Polisetty_Sreeharsha-1f2937?style=flat-square&labelColor=374151" height="26" alt="Author" />
<img src="https://img.shields.io/badge/Roll_No-2520030123-0f766e?style=flat-square&labelColor=374151" height="26" alt="Roll No" />
<img src="https://img.shields.io/badge/KLH_University-2nd_Year_B.Tech_CSE-1d4ed8?style=flat-square&labelColor=374151" height="26" alt="University" />
<img src="https://img.shields.io/badge/2--2_Term-CNNP_Project-4338ca?style=flat-square&labelColor=374151" height="26" alt="Course" />

</div>

## Overview

Modern networks generate thousands of routing logs and probe metrics every minute, making manual fault isolation slow. **NetSentinel AI** automates this workflow on a real 4-router OSPF mesh running inside Docker containers:

1. **Monitors** live FRR routing logs, interface/OSPF states, and active user probes (ICMP, DNS, HTTP).
2. **Classifies** the current network state using a trained **Random Forest** model (`healthy`, `link_down`, `router_down`, `packet_loss`, `high_latency`, `dns_failure`).
3. **Ranks** the most likely root-cause nodes using topology-aware scoring.
4. **Verifies recovery** by keeping incidents open until probes, interfaces, and OSPF neighbors return to healthy states for consecutive windows (`--resolve-streak 2`).
5. **Visualizes** everything in a real-time FastAPI web dashboard.

---

## Architecture & Lab Topology

```mermaid
flowchart LR
    subgraph Lab["Containerlab + FRR Mesh"]
        R["r1–r4 (OSPF)"]
        S["dns / http"]
        C["client-a / client-b"]
        C --- R --- S
    end

    subgraph Collectors["Collectors"]
        L["log_collector"]
        P["probe_runner"]
        K["counter_poller"]
    end

    Lab --> Collectors
    Collectors --> DB[("SQLite\n(SQLAlchemy)")]
    DB --> ML["Feature Extractor\n+ Random Forest"]
    ML --> RCA["Topology RCA\n& Recovery Gate"]
    RCA --> API["FastAPI Backend\n& Live Dashboard"]
```

The virtual lab is built with **Containerlab** and **FRRouting (FRR)**:

- **Core Routers:** `r1`, `r2`, `r3`, `r4` (4-router OSPF full mesh — target: 12 FULL neighbor adjacencies)
- **Services:** `dns`, `http`
- **Clients:** `client-a`, `client-b`

### Pipeline Stages
1. **Lab & Fault Injection (`lab/`, `fault_injector/`)** — Spins up the FRR mesh and injects controlled, reversible faults.
2. **Telemetry Collectors (`collectors/`, `normalizer/`, `storage/`)** — Collects FRR logs (`log_collector.py`), ICMP/DNS/HTTP probes (`probe_runner.py`), and interface/OSPF counters (`counter_poller.py`) into SQLite via SQLAlchemy.
3. **Feature Engineering & ML (`features/`, `ml/`, `experiments/`)** — Aggregates live telemetry into time windows and classifies faults with a Random Forest model (Validation Macro F1: **`0.8750`**).
4. **RCA & Incident Engine (`engine/`)** — Correlates alerts, computes ranked topology-based root-cause scores, and gates incident resolution on probe-verified recovery.
5. **API & Dashboard (`api/`)** — FastAPI backend serving a live NOC dashboard with auto-refresh.

---

## Tech Stack

- **Language:** Python 3.14
- **Networking / Lab:** Containerlab, Docker, FRRouting (OSPF)
- **Backend & Storage:** FastAPI, SQLAlchemy, SQLite
- **Machine Learning:** scikit-learn (Random Forest)
- **Frontend:** HTML, CSS, JavaScript (served via FastAPI static files)
- **Environment:** WSL2 (Ubuntu) + VS Code

---

## Project Structure

```text
netsentinel/
├── api/                  # FastAPI backend and live web dashboard (static/)
├── collectors/           # Log collector, active probe runner, counter poller
├── engine/               # Inference loop, incident lifecycle, topology RCA
├── experiments/          # Dataset generation and experiment runners
├── fault_injector/       # Config-driven fault scenarios and safe cleanup
├── features/             # Windowed feature extraction for ML
├── lab/                  # Containerlab topology, FRR configs, up/down scripts
├── ml/                   # Model training script and validation metrics JSON
├── normalizer/           # FRR routing log parser
├── scripts/              # One-command demo launcher (run_demo.sh)
├── storage/              # SQLAlchemy models, SQLite setup, seeding
└── tests/                # Unit tests for phases 2–6
```

---

## Prerequisites

- **Ubuntu (WSL2 on Windows)** or Linux
- **Docker Engine** & **Containerlab**
- **Python 3.14** (or 3.11+) with virtual environment (`.venv`)

---

## How to Run

### 1. Clone the repository & activate the environment
```bash
git clone [https://github.com/Polisetty-Sreeharsha/Netsentinel-ai.git](https://github.com/Polisetty-Sreeharsha/Netsentinel-ai.git)
cd Netsentinel-ai
source .venv/bin/activate
```

### 2. Start the Containerlab network
```bash
./lab/up.sh
./lab/verify_baseline.sh
sudo chmod 0644 lab/logs/r*/frr.log
```
*(If the lab is already running, check with `docker ps --format "table {{.Names}}\t{{.Status}}"`.)*

### 3. Launch the full stack (one command)
```bash
./scripts/run_demo.sh
```
This starts all 5 background services: `log_collector`, `probe_runner`, `counter_poller`, `inference`, and `api`.

### 4. Open the Dashboard
Open your browser and go to:
```text
[http://127.0.0.1:8000](http://127.0.0.1:8000)
```

### 5. Inject a live fault in a second terminal
```bash
source .venv/bin/activate
python -m fault_injector.runner --help
```

### 6. Stop everything cleanly
- Press **`Ctrl + C`** in the `./scripts/run_demo.sh` terminal to stop collectors, inference, and the API.
- Run `./lab/down.sh` when you want to tear down the Containerlab containers.

---

## Dashboard Features

- **KPI Summary Bar:** Active incidents, reporting routers (`4/4`), OSPF FULL neighbors (`12`), latest ML prediction with confidence, and best validation macro F1 (`0.8750`).
- **Live Topology & Root-Cause Overlay:** Interactive node graph showing link/node health and glowing `#1` / `#2` RCA suspect rings.
- **Incidents & Operator Lifecycle:** Active/resolved incident list, RCA score breakdowns, audit logs, and manual controls (`Acknowledge`, `Mitigating`, `Resolve`, `Close`, `Reopen`).
- **Live Telemetry Feed:** Real-time tabs for **Probes** (ICMP/DNS/HTTP RTT & status) and **FRR Events**.
- **ML Model Scorecard:** Per-class precision, recall, F1 score, and validation confusion matrix.

---

## Testing

The project includes unit tests covering fault injection, collectors, ML pipeline, RCA/incident engine, and FastAPI endpoints (`26/26` passing):

```bash
source .venv/bin/activate
pytest
```
