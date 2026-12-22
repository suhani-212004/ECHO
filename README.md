# ECHO — Endpoint Correlation and Host Orchestration

[![Tests](https://img.shields.io/badge/Tests-217%20Passed-brightgreen.svg)](#testing--verification)
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](#tech-stack)
[![Safety Mode](https://img.shields.io/badge/Execution%20Mode-Simulation%20Default-orange.svg)](#safety-invariants)
[![Observability](https://img.shields.io/badge/Monitoring-Streamlit%20%7C%20Prometheus%20%7C%20Grafana-purple.svg)](#execution--demonstration-commands)

---

## 1. What is ECHO?

**ECHO (Endpoint Correlation and Host Orchestration)** is a Linux-focused endpoint security monitoring, process-level anomaly detection, multi-signal risk correlation, and closed-loop response orchestration platform.

Instead of relying on rigid static thresholds or killing processes blindly, ECHO continuously observes live host processes and network sockets, learns **what "normal" looks like for each individual process**, combines machine learning, statistical deviation, and rule-based context into a single composite risk score, and executes **safety-guarded, simulation-first responses** whose outcomes are independently verified for zero collateral damage.

---

## 2. Problem Statement

Modern host-based cybersecurity monitoring faces four major problems:

1. **False Positives on Legitimate Heavy Workloads:**  
   Traditional threshold-based tools trigger alarms whenever CPU, memory, or network usage spikes. A legitimate backup job (`rsync`), database export, or build process looks identical to malware under static rules—causing severe **alert fatigue**.
2. **Single-Signal Blind Spots:**  
   Relying solely on a single detector (only ML, only signatures, or only heuristics) leads to unreliable alerts. An anomaly detector may flag an unusual spike without knowing whether the binary lives in `/tmp` or spawned from an unexpected parent process, while rule-based tools miss novel unknown behavior.
3. **Unsafe Automated Responses & Collateral Damage:**  
   Many automated response systems execute destructive OS actions (`SIGKILL`, `SIGSTOP`, firewall blocks) without checking if the target is a critical system daemon (`init`/`systemd`, `sshd`, PID 0/1) or requiring operator approval—risking host outages.
4. **No Closed-Loop Verification:**  
   Most student and open-source security tools stop at *generating an alert* or *issuing a command*. They never verify whether the action actually contained the threat or whether it accidentally disrupted unrelated healthy services.

---

## 3. The Solution & How We Solve It

ECHO solves these problems through a **four-stage, closed-loop architecture**:

1. **Process-Specific Behavioral Learning (Eliminating False Positives):**  
   Rather than comparing every process to one global threshold, ECHO builds a **per-process statistical baseline** using **Median and Median Absolute Deviation (MAD)** over 5-second aggregated telemetry windows. Heavy processes like `rsync_backup` retain a legitimately high baseline and are **not** falsely flagged.
2. **Unsupervised ML Anomaly Detection:**  
   An **Isolation Forest** model (`scikit-learn`) scores each 5-second window across **13 approved engineered features** (CPU/memory statistics, thread counts, socket topology, and ratio features) to catch subtle multivariate anomalies without requiring labeled attack datasets.
3. **Multi-Signal Risk Correlation (No Single Point of Failure):**  
   ECHO normalizes and fuses three independent evidence streams into a single composite risk score:

   $$R = 0.40 \cdot M + 0.40 \cdot A + 0.20 \cdot Q$$

   - **$M$ (ML Signal):** Normalized anomaly score from the Isolation Forest model.
   - **$A$ (Behavioral Baseline Signal):** Modified Z-score deviation from the process's own historical MAD baseline.
   - **$Q$ (Context & Heuristic Signal):** Process hierarchy checks, suspicious execution paths (e.g., `/tmp`), and abnormal socket/connection behavior.

   When any signal is missing, ECHO explicitly marks the assessment as **provisional** and falls back safely to `log_only`.
4. **Graduated Policy, Safe Enforcement & Closed-Loop Verification:**  
   The composite score maps to graduated decisions (`log_only`, `investigate`, `simulate_restriction`). Every restrictive action passes through a **critical process allowlist** and **operator approval gate**, runs in **simulation mode by default**, and is checked by a **3-state verifier** (`success`, `failure`, `inconclusive`) that explicitly monitors for **collateral impact** on unrelated processes.

---

## 4. What Exactly We Are Doing in This Project

Concretely, this project implements an end-to-end working pipeline across all four modules:

- **Collecting live host telemetry:** Sweeps active processes (`PID`, `PPID`, start time, CPU, memory/RSS, threads, executable path) and active network sockets (local/remote IPs, ports, connection states) while gracefully handling exited/zombie processes.
- **Aggregating 5-second windows & extracting 13 approved features:**  
  `cpu_mean`, `cpu_max`, `cpu_std`, `memory_mean`, `memory_max`, `memory_rss_mean`, `num_threads_mean`, `num_threads_max`, `open_sockets_count`, `distinct_remote_ips`, `sample_count`, `cpu_mem_ratio`, and `socket_thread_ratio`.
- **Maintaining per-process baselines & isolated ML training:** Learns rolling MAD baselines and trains/serializes the Isolation Forest model (`models/train.py`) strictly against an **isolated database** so synthetic training data never contaminates production `data/echo.db`.
- **Correlating signals into explainable risk scores:** Distinguishes normal web servers (`nginx`), legitimate heavy transfers (`rsync_backup`), and anomalous miners (`worker_daemon` running from `/tmp` with excessive sockets).
- **Logging, enforcing safely & visualizing:** Persists all events, alerts, response actions, and verification results into a normalized SQLite ledger (`data/echo.db`), exposes OpenMetrics on port `9108` for Prometheus/Grafana, and provides an interactive Streamlit SOC dashboard.

---

## 5. How ECHO Is Different from Other Cybersecurity Projects

| Feature / Capability | Typical Cyber / IDS Projects | ECHO |
| :--- | :--- | :--- |
| **Baseline Strategy** | Global static thresholds (e.g. `CPU > 80%`) | **Per-process MAD baselines** that adapt to each workload |
| **Detection Method** | Single signal (signature *or* rule *or* standalone ML) | **Multi-signal fusion**: ML ($M$) + Behavioral MAD ($A$) + Process Context ($Q$) |
| **Missing Data Handling** | Crashes or silently treats missing values as safe/zero | Explicit **provisional assessment** with safe `log_only` fallback |
| **Response Safety** | Directly kills PIDs / edits firewall or stops at alerts | **Simulation-first default**, PID 0/1 & daemon allowlists, operator approval gates |
| **Post-Action Verification** | None — assumes the command worked | **Closed-loop 3-state verification** (`success` / `failure` / `inconclusive`) with collateral damage checks |
| **Training Data Hygiene** | Mixes synthetic training data with live DB | **Enforced database isolation** preventing contamination of `data/echo.db` |
| **Observability** | Console print logs only | **SQLite audit ledger + Streamlit UI + Prometheus exporter + Grafana dashboard** |

---

## 6. How ECHO Is Divided into Processes (System Architecture)

ECHO is modularly divided into **four sequential subsystems (M1–M4)** communicating through clean interfaces and a shared SQLite schema:

```text
 ┌─────────────────────────────────────────────────────────────────────────┐
 │                    HOST OS: LINUX KERNEL / TELEMETRY                    │
 └────────────────────────────────────┬────────────────────────────────────┘
                                      │ psutil /proc inspection
                                      ▼
 ┌─────────────────────────────────────────────────────────────────────────┐
 │                  M1: TELEMETRY COLLECTOR (collector/)                   │
 │  • Process snapshots (PID, PPID, start time, CPU, RSS, threads)         │
 │  • Network socket topology (local/remote IPs, states)                   │
 │  • Raw telemetry SQLite persistence (zombie/exited process safe)        │
 └────────────────────────────────────┬────────────────────────────────────┘
                                      │
                                      ▼
 ┌─────────────────────────────────────────────────────────────────────────┐
 │   M2: PREPROCESSING, BASELINES & ML (preprocessing/, baseline/,         │
 │       detection/, models/)                                              │
 │  • 5-second discrete window aggregation & data cleaning                 │
 │  • 13 approved engineered features                                      │
 │  • Per-process Median / MAD behavioral profiling & drift updates        │
 │  • Unsupervised Isolation Forest training & anomaly inference           │
 └────────────────────────────────────┬────────────────────────────────────┘
                                      │
                                      ▼
 ┌─────────────────────────────────────────────────────────────────────────┐
 │        M3: CORRELATION & POLICY ENGINE (correlation/, policy/)          │
 │  • Signal normalization: ML (M), MAD (A), Context Rules (Q)             │
 │  • Composite risk scoring: R = 0.40*M + 0.40*A + 0.20*Q                 │
 │  • Process hierarchy & ancestry context analysis                        │
 │  • Graduated policy decisions (log_only, investigate, restrict)         │
 └────────────────────────────────────┬────────────────────────────────────┘
                                      │
                                      ▼
 ┌─────────────────────────────────────────────────────────────────────────┐
 │  M4: ENFORCEMENT, VERIFICATION & OBSERVABILITY                          │
 │      (response/, verification/, dashboard/)                             │
 │  • Safe simulation-mode response engine + critical PID/daemon allowlist │
 │  • Operator approval gates for high-impact containment                  │
 │  • 3-state closed-loop verifier & collateral impact detection           │
 │  • Central SQLite audit ledger (data/echo.db, FK-enforced)              │
 │  • Streamlit dashboard + Prometheus exporter (:9108) + Grafana JSON     │
 └─────────────────────────────────────────────────────────────────────────┘
```

### Subsystem Summary

| Module | Subsystem | Primary Folders | Responsibility |
| :--- | :--- | :--- | :--- |
| **M1** | Telemetry Collection | `collector/` | Captures live process snapshots and network sockets into structured models and SQLite. |
| **M2** | Preprocessing, Baselines & ML | `preprocessing/`, `baseline/`, `detection/`, `models/` | Cleans and windows telemetry into 5s intervals, computes 13 features, learns per-process MAD baselines, and runs Isolation Forest detection. |
| **M3** | Correlation & Policy Engine | `correlation/`, `policy/` | Fuses $M$, $A$, and $Q$ signals into composite risk score $R$, evaluates parent-child process context, and maps scores to policy actions. |
| **M4** | Enforcement, Verification & Observability | `response/`, `verification/`, `dashboard/` | Executes safe simulation-mode responses with allowlists and approval gates, verifies containment and collateral impact, stores audit records, and serves dashboards/metrics. |

---

## 7. Tech Stack

| Category | Technology / Library | Purpose in ECHO |
| :--- | :--- | :--- |
| **Language** | Python 3.11+ | Core implementation across all four modules (M1–M4) |
| **Host Telemetry** | `psutil` (`>=5.9.0`) | Cross-platform/Linux process snapshots, memory/CPU stats, threads, and socket inspection |
| **Data Processing** | `pandas` (`>=2.0.0`), `numpy` (`>=1.24.0`), `scipy` (`>=1.10.0`) | 5-second window aggregation, feature engineering, statistical MAD calculations |
| **Machine Learning** | `scikit-learn` (`>=1.3.0`), `joblib` (`>=1.3.0`) | Unsupervised `IsolationForest` model training, inference, and artifact serialization |
| **Database** | SQLite 3 (Python `sqlite3`) | Normalized audit ledger (`data/echo.db`) with foreign keys enforced (`PRAGMA foreign_keys = ON`) |
| **Interactive Dashboard** | `streamlit` (`>=1.28.0`) | Multi-page Security Operations Console (`dashboard/app.py`) |
| **Metrics Exporter** | Python `http.server` (OpenMetrics / Prometheus format) | Zero-dependency HTTP metrics endpoint at `http://localhost:9108/metrics` |
| **Monitoring & Dashboards** | Prometheus & Grafana | Scrape configuration (`prometheus.yml`) and pre-built 8-panel dashboard (`echo_overview.json`) |
| **Testing** | Python `unittest` | 217 unit, integration, safety, and data-isolation tests |

---

## 8. Project Structure

```text
ECHO/
├── README.md                          # Project documentation (this file)
├── PROJECT_STATUS.md                  # Integration & verification summary report
├── requirements.txt                   # Python dependencies
├── run_echo.py                        # 3-process multi-workload end-to-end demo
├── .gitignore                         # Ignores venv, caches, *.db, *.joblib, secrets
│
├── collector/                         # M1: Telemetry Collection
│   ├── config.py                      # Collector configuration
│   ├── models.py                      # Process & socket data models
│   ├── process_collector.py           # Live process snapshot collector
│   ├── network_collector.py           # Active socket topology collector
│   └── storage.py                     # Raw telemetry SQLite persistence
│
├── preprocessing/                     # M2: Telemetry Cleaning & Feature Engineering
│   ├── cleaner.py                     # Data cleaning and sanitization
│   ├── windowing.py                   # 5-second discrete window aggregation
│   ├── features.py                    # 13 approved feature extractors
│   └── pipeline.py                    # End-to-end preprocessing pipeline
│
├── baseline/                          # M2: Per-Process Behavioral Profiling
│   ├── identity.py                    # Process identity keying
│   ├── mad.py                         # Median & MAD modified Z-score math
│   ├── profiler.py                    # Baseline builder
│   ├── comparator.py                  # Live vs. baseline deviation comparator
│   ├── historical_analyzer.py         # Historical trend analysis
│   ├── updater.py                     # Controlled rolling baseline updates
│   └── storage.py                     # Baseline SQLite persistence
│
├── detection/                         # M2: Unsupervised ML Anomaly Detection
│   ├── isolation_forest.py            # Isolation Forest wrapper (train/save/load/score)
│   ├── evaluation.py                  # Model evaluation utilities
│   └── metrics.py                     # Detection performance metrics
│
├── models/                            # M2: Model Training & Metadata
│   ├── train.py                       # Isolated synthetic training pipeline
│   └── metadata.json                  # Model hyperparameters, offset & feature schema
│
├── correlation/                       # M3: Multi-Signal Correlation & Risk Scoring
│   ├── models.py                      # Signal, risk & context data models
│   ├── adapters.py                    # M2 → M3 score normalization adapters
│   ├── process_context.py             # Parent-child hierarchy & path context checks
│   ├── signal_correlator.py           # Combines M, A, and Q signals
│   ├── risk_engine.py                 # Composite risk formula: 0.40M + 0.40A + 0.20Q
│   ├── policy.py                      # Correlation-level policy helpers
│   ├── engine.py                      # Unified correlation orchestrator
│   └── storage.py                     # Correlation SQLite persistence
│
├── policy/                            # M3: Graduated Policy & Action Mapping
│   ├── rules.py                       # Risk-tier policy rule definitions
│   ├── engine.py                      # Policy evaluation engine
│   └── action_mapper.py               # Maps policy decisions to M4 response actions
│
├── response/                          # M4: Safe Response Execution
│   ├── safety.py                      # Critical PID/daemon allowlist guards
│   └── engine.py                      # Simulation-mode response executor & approval gates
│
├── verification/                      # M4: Closed-Loop Verification
│   └── verifier.py                    # 3-state verifier & collateral impact checks
│
├── dashboard/                         # M4: Database, Dashboard & Observability
│   ├── README.md                      # M4 module documentation
│   ├── database.py                    # SQLite schema & parameterized CRUD (4 tables)
│   ├── app.py                         # Streamlit security operations dashboard
│   ├── seed_demo.py                   # Demo data seeder
│   ├── run_demo_pipeline.py           # Closed-loop M4 workflow demo
│   ├── prometheus/
│   │   ├── exporter.py                # OpenMetrics HTTP exporter (port 9108)
│   │   └── prometheus.yml             # Prometheus scrape target configuration
│   └── grafana/
│       ├── dashboards/
│       │   └── echo_overview.json     # 8-panel Grafana dashboard
│       └── provisioning/
│           ├── dashboards/
│           │   └── dashboard.yml      # Automated dashboard provisioning
│           └── datasources/
│               └── datasource.yml     # Automated Prometheus datasource provisioning
│
├── data/                              # Runtime data directories (contents gitignored)
│   ├── raw/
│   └── processed/
│
├── scripts/
│   └── run_m3_demo.py                 # M3 4-scenario correlation & policy demo
│
├── docs/                              # Phase reports & planning docs
│   ├── PHASE_1_REPORT.md
│   ├── PHASE_2_REPORT.md
│   ├── PHASE_3_REPORT.md
│   ├── PHASE_4_REPORT.md
│   ├── PHASE_5_1_REPORT.md
│   └── PHASE_5_PLAN.md
│
└── tests/                             # 217 Unit, Integration & Safety Tests
    ├── test_baseline.py
    ├── test_config.py
    ├── test_correlation.py
    ├── test_database.py
    ├── test_detection.py
    ├── test_m2_m3_integration.py
    ├── test_m3_integration.py
    ├── test_network_collector.py
    ├── test_policy_engine.py
    ├── test_preprocessing.py
    ├── test_process_collector.py
    ├── test_process_context.py
    ├── test_prometheus.py
    ├── test_response.py
    ├── test_risk_engine.py
    ├── test_signal_correlator.py
    ├── test_training_isolation.py
    └── test_verification.py
```

---

## 9. Safety Invariants

1. **Simulation Mode by Default:** All containment actions run strictly in software simulation mode. No destructive OS signals (`SIGKILL`, `SIGSTOP`) or firewall modifications (`iptables`/`nftables`) are applied.
2. **Protected Process Allowlist:** PID 0, PID 1 (`init`/`systemd`), the ECHO agent itself, and core daemons (`sshd`, `dbus-daemon`, etc.) can never be targeted or restricted.
3. **Operator Approval Gates:** High-impact actions require explicit operator approval; missing or pending approval safely defaults to `skipped`.
4. **Honest 3-State Verification:** Post-action verification strictly distinguishes `success`, `failure`, and `inconclusive`. Missing evidence is never falsely reported as successful containment.
5. **Isolated ML Training:** Synthetic training data is strictly blocked from writing into production `data/echo.db`.

---

## 10. Installation & Setup

### Prerequisites
- Linux (Ubuntu 22.04 LTS recommended), WSL2, or Python 3.11+ environment
- `pip`

### Clone & Install
```bash
git clone https://github.com/suhani-212004/ECHO.git
cd ECHO

# Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate        # On Windows PowerShell: .\venv\Scripts\Activate.ps1

# Install dependencies
pip install --upgrade pip
pip install -r requirements.txt
```

---

## 11. Execution & Demonstration Commands

### 1. Train the Isolation Forest Model (Isolated DB)
Generate the local model artifact (`models/isolation_forest.joblib`, gitignored) without touching production data:
```bash
python3 models/train.py --db-path /tmp/echo_train.db --force
```
*(On Windows PowerShell: `python models/train.py --db-path $env:TEMP\echo_train.db --force`)*

### 2. Run the Full Test Suite (217 Tests)
```bash
python3 -m unittest discover -s tests -v
```

### 3. Run the 3-Process Multi-Workload Demo
Shows ECHO distinguishing normal web traffic (`nginx`), heavy legitimate backups (`rsync_backup`), and an anomalous miner (`worker_daemon`):
```bash
python3 run_echo.py
```

### 4. Run the M3 Correlation & Policy Scenarios
Demonstrates Normal, Suspicious, High-Threat Miner, and Missing-Signal scenarios:
```bash
python3 scripts/run_m3_demo.py
```

### 5. Launch the Streamlit Dashboard
```bash
streamlit run dashboard/app.py
```
Open `http://localhost:8501` in your browser.

### 6. Start the Prometheus Metrics Exporter
```bash
python3 dashboard/prometheus/exporter.py
```
Scrape OpenMetrics at `http://localhost:9108/metrics`.

---

## 12. Testing & Verification

```text
Ran 217 tests
OK (Failures: 0, Errors: 0, Skipped: 0)
```

Covers M1 telemetry collection, M2 preprocessing/MAD/Isolation Forest training & inference, M3 correlation/risk scoring/policy rules, M4 database integrity/safety allowlists/approval gates/3-state verification/Prometheus metrics, and isolated ML training safeguards.
