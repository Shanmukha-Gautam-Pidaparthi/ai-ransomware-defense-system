# 🛡️ Real-Time Non-Destructive Ransomware Defense System

![Python Version](https://img.shields.io/badge/Python-3.11%2B-blue?style=for-the-badge&logo=python)
![Stage 1 Status](https://img.shields.io/badge/Stage%201-PASSED%20(20%2F20)-brightgreen?style=for-the-badge&logo=pytest)
![Stage 2 Status](https://img.shields.io/badge/Stage%202-PASSED%20(14%2F14)-brightgreen?style=for-the-badge&logo=pytest)
![Stage 3 Status](https://img.shields.io/badge/Stage%203-PASSED%20(28%2F28)-brightgreen?style=for-the-badge&logo=pytest)
![Stage 4 Status](https://img.shields.io/badge/Stage%204-PASSED%20(62%2F62)-brightgreen?style=for-the-badge&logo=pytest)
![Stage 5 Status](https://img.shields.io/badge/Stage%205-PASSED%20(30%2F30)-brightgreen?style=for-the-badge&logo=pytest)
![Stage 6 Status](https://img.shields.io/badge/Stage%206-PASSED%20(172%2F172)-brightgreen?style=for-the-badge&logo=pytest)
![Stage 7 Status](https://img.shields.io/badge/Stage%207-PASSED%20(33%2F33)-brightgreen?style=for-the-badge&logo=pytest)
![Architecture](https://img.shields.io/badge/Architecture-12--Stage%20Pipeline-orange?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

> **A Machine Learning & OS-Kernel Level Defense Pipeline for Real-Time Ransomware Interception, Behavioral Threat Modeling, and Zero-Data-Loss Rollback.**

---

## 📌 Executive Overview

The **AI Ransomware Defense System** is a 12-stage enterprise security solution designed to observe low-level operating system events, model behavioral relationships using exponential time-decay dynamics, score threat intent via multi-signal corroborated machine learning, and enforce kernel-level isolation with zero-data-loss write-ahead journaling rollback capabilities.

> [!NOTE]
> **Design Principle — Non-Destructive by Default:**  
> Unlike traditional antivirus software that abruptly terminates processes or causes data loss, this system observes, models, and scores behavior continuously without altering execution until a quantified, multi-signal risk threshold is crossed.

---

## 🏗️ End-to-End System Architecture Roadmap

The pipeline is organized into **11 sequential execution stages** plus a **12th evaluation phase**:

```text
 ┌───────────────────────────────────────────────────────────────────────────────────┐
 │                            STAGE 1: TELEMETRY COLLECTION                          │  <-- COMPLETED & VERIFIED (20/20)
 │                Asynchronous File I/O Interception, Process Provenance             │
 └─────────────────────────────────────────┬─────────────────────────────────────────┘
                                           │ (eCAR JSON Telemetry Stream in SQLite)
                                           ▼
 ┌───────────────────────────────────────────────────────────────────────────────────┐
 │                      STAGE 2: PROCESS IDENTIFICATION & LINEAGE                    │  <-- COMPLETED & VERIFIED (14/14)
 │                 Provenance Tracing & Parent-Child Lineage Rarity (S_rel)          │
 └─────────────────────────────────────────┬─────────────────────────────────────────┘
                                           │ (Context-Enriched eCAR Events)
                                           ▼
 ┌───────────────────────────────────────────────────────────────────────────────────┐
 │                STAGE 3: DYNAMIC BEHAVIOR RELATIONSHIP GRAPH (DBRG)                │  <-- COMPLETED & VERIFIED (28/28)
 │                  Exponential Time-Decayed Edge Weighting (TDEW Engine)            │
 └─────────────────────────────────────────┬─────────────────────────────────────────┘
                                           │ (Live Process->File Directed Graph)
                                           ▼
 ┌───────────────────────────────────────────────────────────────────────────────────┐
 │            STAGE 4: MULTI-LAYER FEATURE EXTRACTION & HAWKES PROCESS               │  <-- COMPLETED & VERIFIED (62/62)
 │         4KB Buffer Sampling, Shannon Entropy, ETD, Hawkes Point Process           │
 └─────────────────────────────────────────┬─────────────────────────────────────────┘
                                           │ (Feature Vector: S_entropy, S_ETD, S_dist, S_dev, S_stab, λ_norm)
                                           ▼
 ┌───────────────────────────────────────────────────────────────────────────────────┐
 │                 STAGE 5: ANOMALY SCORING & BENIGN PROFILING (DAC-OCF)             │  <-- COMPLETED & VERIFIED (30/30)
 │              Dual Isolation Forest + One-Class SVM, Calibrated Threat Fusion      │
 └─────────────────────────────────────────┬─────────────────────────────────────────┘
                                           │ (Anomaly Scores: S_IF, S_OCSVM, S_anomaly, Risk Tiers)
                                           ▼
 ┌───────────────────────────────────────────────────────────────────────────────────┐
 │              STAGES 6–7: THREAT FUSION & DYNAMIC TRUST EVOLUTION ENGINE           │  <-- COMPLETED & VERIFIED (205/205)
 │           Sigmoidal Intent Drift, Momentum Penalty, Risk Tiers (SAFE -> CRITICAL) │
 └─────────────────────────────────────────┬─────────────────────────────────────────┘
                                           │
                                           ▼
 ┌───────────────────────────────────────────────────────────────────────────────────┐
 │             STAGES 8–10: CONTAINMENT, JOURNALING & ZERO-DATA-LOSS ROLLBACK        │
 │              Synthetic Harness, SIGSTOP Kernel Freeze, Edmonds-Karp Min-Cut      │
 └─────────────────────────────────────────┬─────────────────────────────────────────┘
                                           │
                                           ▼
 ┌───────────────────────────────────────────────────────────────────────────────────┐
 │                  STAGES 11–12: SOC DASHBOARD & ABLATION EVALUATION                │
 │             WebSocket UI, Isolate & Restore / Authorize & Resume Controls         │
 └───────────────────────────────────────────────────────────────────────────────────┘
```

---

## 🚦 Project Implementation Status Matrix

| Stage | Module Name | Primary Role | Status | Hand-off Notes |
|---|---|---|---|---|
| **Stage 1** | **Telemetry Collection** | File I/O Interception, Process Provenance, eCAR Schema, SQLite Store | ✅ **Completed & Verified** | 20/20 Pytest Suite Passed. Streams events to `telemetry.db` |
| **Stage 2** | **Lineage Analysis** | Parent-Child Provenance Tracing & Lineage Rarity ($S_{\text{rel}}$) | ✅ **Completed & Verified** | 14/14 Pytest Suite Passed. Enriches eCAR with lineage context |
| **Stage 3** | **DBRG Graph Engine** | NetworkX Directed Graph with TDEW Exponential Weight Decay | ✅ **Completed & Verified** | 28/28 Pytest Suite Passed. Builds live process-file interaction graph |
| **Stage 4** | **Feature Extraction** | 4KB Buffer Sampling, Shannon Entropy, ETD, Hawkes Point Process | ✅ **Completed & Verified** | 62/62 Pytest Suite Passed. Produces per-event feature vectors |
| **Stage 5** | **Anomaly Scoring (DAC-OCF)** | Dual Isolation Forest + One-Class SVM Fusion, Risk Tier Classification | ✅ **Completed & Verified** | 30/30 Pytest Suite Passed. Fused AUC-ROC=0.64, Models saved to `models/` |
| **Stage 6** | **Threat Fusion** | Priority-Weighted Causality Fusion + Sigmoidal Intent Drift Acceleration | ✅ **Completed & Verified** | 172/172 Pytest Suite Passed. Combines entropy, graph distance, deviation, lineage, & stability signals |
| **Stage 7** | **Trust Evolution Engine** | Momentum Trust Decay Engine & 4-Tier Risk State Machine (SAFE/MONITOR/VERIFY/CRITICAL_RISK) | ✅ **Completed & Verified** | 33/33 Pytest Suite Passed (incl. live Stage 6→7 integration tests). Drives sampling rate, journal pre-warm, & Stage 9 containment |
| **Stage 8** | **Synthetic Harness** | Sandboxed Attack Simulator | 📅 *Upcoming* | Uses `Code/mock_ransomware.ipynb` for red-team validation |
| **Stage 9** | **Kernel Containment** | SIGSTOP / `NtSuspendProcess` Freeze-Graph Min-Cut Engine | 📅 *Upcoming* | Edmonds-Karp minimum cut capacity optimization |
| **Stage 10** | **Journaling & Rollback**| Write-Ahead Journaling Vault & Zero-Data-Loss Selective Rollback | 📅 *Upcoming* | Block-level file backup vault & restore engine |
| **Stage 11** | **SOC Dashboard** | FastAPI WebSocket Backend & Interactive React Cytoscape UI | 📅 *Upcoming* | Analyst-in-the-loop manual override UI |
| **Stage 12** | **Evaluation Sweep** | Parameter Ablation & Red-Team Defense Preparation | 📅 *Upcoming* | Parameter tuning across $\lambda, \beta, \gamma$ constants |

---

## 🕸️ Stage 3: Dynamic Behavior Relationship Graph (DBRG + TDEW)

Stage 3 translates flat eCAR events into a live, thread-safe directed graph of **Process Nodes $\rightarrow$ File Nodes**.

### Mathematical Foundation: Time-Decayed Edge Weighting (TDEW)

$$\text{Active Event Update: } W(e) = W_{\text{old}} \cdot e^{-\lambda \cdot \Delta t} + 1.0$$

$$\text{Passive Decay Sweep: } W_{\text{passive}} = W_{\text{old}} \cdot e^{-\lambda \cdot \Delta t}$$

* **Burst Acceleration ($\Delta t \approx 0$)**: Rapid modifications accumulate weight ($1.0 \rightarrow 2.0 \rightarrow 3.0 \dots$).
* **Exponential Decay ($\Delta t \gg 0$)**: Idle periods exponentially shrink weight toward zero.
* **Garbage Collection**: Background thread prunes edges where $W < 0.01$ and deletes orphan nodes.

### Visual Graph Output (Benign vs Ransomware Scenario)

![Stage 3 DBRG Graph Diagram](stage3_dbrg_graph.png)

```text
 Benign Pattern  : Low process out-degree (1-3 files), gradual TDEW decay.
 Ransomware Burst: High process out-degree (10-1000+ files), synchronous TDEW weight spikes.
```

### Sub-Module Specifications (`src/stage_3_dbrg/`)

1. **`src/stage_3_dbrg/tdew_calculator.py`**: TDEW math engine encapsulating active update and passive decay formulas.
2. **`src/stage_3_dbrg/dbrg_manager.py`**: Thread-safe NetworkX `DiGraph` wrapper with lock protection for concurrent ingestion.
3. **`src/stage_3_dbrg/garbage_collector.py`**: Background daemon thread conducting periodic passive decay sweeps and orphan cleanup.
4. **`src/stage_3_dbrg/visualize_dbrg.py`**: Matplotlib & NetworkX side-by-side graph rendering utility.

---

## 📐 Stage 4: Multi-Layer Feature Extraction & Hawkes Point Process

Stage 4 is the core signal-extraction engine that produces per-event content-level and temporal-level threat features.

### Mathematical Foundations

**Shannon Entropy** (Content Entropy):
$$H = -\sum_{i=0}^{255} P(x_i) \cdot \log_2 P(x_i) \quad \in [0, 8.0]$$

**Entropy-Topology Divergence** (ETD — behavioral drift):
$$S_{\text{ETD}} = D_{KL}\big( P(\Delta H, d_{\text{out}} \mid t) \;\|\; P_{\text{benign}} \big)$$

**Hawkes Self-Exciting Point Process** (temporal burstiness):
$$\lambda(t) = \mu + \sum_{t_i < t} \alpha \cdot e^{-\beta(t - t_i)}$$
$$n = \frac{\alpha}{\beta} \quad \text{(superheated when } n \geq 1.0\text{)}$$

### Per-Event Feature Vector Output

| Signal | Description | Range |
|---|---|---|
| $S_{\text{entropy}}$ | Normalized Shannon entropy of 4KB post-write buffer | [0, 1] |
| $S_{\text{ETD}}$ | Entropy-Topology Divergence (2D KL-divergence) | [0, 1] |
| $S_{\text{dist}}$ | Graph Fan-Out Distance (normalized process out-degree) | [0, 1] |
| $S_{\text{dev}}$ | Trajectory Velocity (rate of new file targets/sec) | [0, 1] |
| $S_{\text{stab}}$ | Operational Stability (repeated vs new interactions) | [0, 1] |
| $\lambda_{\text{norm}}$ | Normalized Hawkes intensity | [0, 1] |
| $n$ | Hawkes branching ratio | [0, ∞) |

### Sub-Module Specifications (`src/stage_4_features/`)

1. **`entropy_calculator.py`**: 4KB buffer reader, Shannon entropy, 256-bin byte-frequency histogram variance/kurtosis.
2. **`hawkes_engine.py`**: Per-process Hawkes self-exciting point process with intensity tracking, branching ratio, superheated detection, and horizon-based memory pruning.
3. **`etd_engine.py`**: Rolling 2D joint histogram engine with pre-built benign baseline and KL-divergence computation.
4. **`feature_extractor.py`**: Main orchestrator querying Stage 3 DBRG for topology metrics and producing complete feature vectors.

---

## 🎯 Stage 5: Anomaly Scoring & Benign Profiling (DAC-OCF)

Stage 5 transforms Stage 4 feature vectors into calibrated anomaly scores using Density-Adaptive One-Class Fusion.

### Mathematical Foundation: DAC-OCF Fusion

$$S_{\text{anomaly}} = w_{IF} \cdot S_{IF} + w_{SVM} \cdot S_{SVM}$$

Where $w_{IF} = 0.6$ and $w_{SVM} = 0.4$.

**Isolation Forest** — Tree-based anomaly isolation:
$$\text{Score}_{IF} = 2^{-E[h(x)] / c(n)}$$

**One-Class SVM** — Kernel-based boundary in RBF space:
$$\text{Score}_{SVM} = \text{sgn}\left(\sum_i \alpha_i K(x_i, x) - \rho\right)$$

### Risk Tier Classification

| Tier | Score Range | Action |
|---|---|---|
| **SAFE** | $S < 0.25$ | Normal operation, no intervention |
| **WATCH** | $0.25 \leq S < 0.50$ | Elevated monitoring, log alert |
| **SUSPECT** | $0.50 \leq S < 0.75$ | Active investigation, prepare containment |
| **CRITICAL** | $S \geq 0.75$ | Immediate containment trigger |

### Sub-Module Specifications (`src/stage_5_anomaly/`)

1. **`preprocessor.py`**: Dataset loading, variance-threshold feature selection (30,967 → 929 features), StandardScaler normalization.
2. **`model_trainer.py`**: Dual-model training pipeline (Isolation Forest + One-Class SVM), evaluation with full metrics (Accuracy, Precision, Recall, F1, AUC-ROC).
3. **`anomaly_scorer.py`**: Thread-safe real-time scoring engine with ML mode (trained models) and heuristic fallback mode.
4. **`train_stage5.py`**: Standalone CLI training script for the full pipeline.

### Training Results

| Model | Accuracy | Precision | Recall | F1-Score | AUC-ROC |
|---|---|---|---|---|---|
| Isolation Forest | 0.603 | 0.273 | 0.026 | 0.047 | 0.654 |
| One-Class SVM | 0.620 | 0.500 | 0.198 | 0.284 | 0.621 |
| **Fused DAC-OCF** | **0.603** | **0.449** | **0.190** | **0.267** | **0.641** |

---

## 🔥 Stage 6: Threat Fusion & Sigmoidal Intent Drift Acceleration

Stage 6 fuses five independent threat signals (two from Stage 4, one from Stage 2's lineage engine) into a single composite score, then runs that score through a sigmoid to produce a bounded, sharply-decisive "intent drift" value per event.

### Mathematical Foundation

**Priority-Weighted Causality Fusion:**
$$S_{\text{composite}} = 0.35\,S_{\text{entropy}} + 0.30\,S_{\text{dist}} + 0.20\,S_{\text{dev}} + 0.10\,S_{\text{rel}} + 0.05\,(1 - S_{\text{stab}})$$

**Sigmoidal Intent Drift Acceleration:**
$$\text{IntentDrift}(t) = \frac{1}{1 + e^{-\beta(S_{\text{composite}} - \theta)}}, \quad \beta = 15.0,\ \theta = 0.50$$

`drift_rate` is the finite-difference derivative of `IntentDrift` between a process's consecutive events — a positive value means the process's threat signal is accelerating, not just elevated.

### Sub-Module Specifications (`src/stage_6_fusion/`)

1. **`composite_scorer.py`**: Computes $S_{\text{composite}}$ from the five weighted sub-signals.
2. **`sigmoid_engine.py`**: Applies the sigmoid transform and tracks per-PID drift history for the rate calculation.
3. **`threat_fusion.py`**: Main orchestrator — `ThreatFusion.fuse(feature_vector, anomaly_result)` returns `IntentDrift`, `drift_rate`, and a Stage 6 threat tier.

---

## 🧭 Stage 7: Dynamic Adaptive Trust Evolution & Risk State Engine

Stage 7 converts Stage 6's per-event `IntentDrift` into a persistent, per-process **Trust** score (100 → 0) that only decays — it never recovers on its own — and maps that score onto one of four operational risk tiers that drive real downstream actions.

### Mathematical Foundation

**Momentum Trust Decay:**
$$\text{Trust}(t) = \max\big(0,\ \text{Trust}(t-1) - \gamma \cdot \text{IntentDrift} \cdot (1 + \text{drift\_rate}) \cdot 100\big), \quad \gamma = 0.5$$

The $(1 + \text{drift\_rate})$ momentum term means an *accelerating* threat is penalized harder than a steady one at the same `IntentDrift` level.

**Risk Tiers:**

| Tier | Trust Range | Side Effect |
|---|---|---|
| 🟢 **SAFE** | $\geq 60$ | Normal operation |
| 🟡 **MONITOR** | $35 \leq \text{Trust} < 60$ | 2x Stage 4 sampling frequency |
| 🟠 **VERIFY** | $20 \leq \text{Trust} < 35$ | Pre-warm Stage 10's write-ahead journal |
| 🔴 **CRITICAL_RISK** | $< 20$ | Trigger Stage 9 kernel containment |

A Stage 10 analyst can confirm a containment as a false positive, which resets `Trust` to 100 and the process back to SAFE — the only path back up the tiers.

### Sub-Module Specifications (`src/stage_7_trust/`)

1. **`trust_engine.py`**: `TrustDecayEngine` — the Trust(t) formula and per-PID state.
2. **`risk_state_machine.py`**: `RiskStateMachine` — Trust → tier mapping, transition tracking (escalation/de-escalation), and the three side-effect helpers (`sampling_multiplier`, `should_prewarm_journal`, `should_contain`).
3. **`trust_evolution.py`**: `TrustEvolution` — orchestrator combining both into one `evolve(stage6_result)` call; also handles false-positive resolution and stale-PID pruning.
4. **`demo_stage7_trust.py`**: Scripted walkthrough of benign / ransomware-burst / false-positive-resolution scenarios.
5. **`live_stage7_monitor.py`**: Live end-to-end monitor wiring Stages 1–7 together against real filesystem activity (see Quick Start below).

---

## 📁 Project Directory Structure

```text
ai-ransomware-defense-system/
├── collector/                    # 🛡️ Stage 1: Ingestion Pipeline
│   ├── __init__.py               # Package marker
│   ├── file_monitor.py           # Watchdog observer (50ms event deduplication)
│   ├── process_monitor.py        # Process monitor & mtime SHA-256 hash cache
│   ├── queue_joiner.py           # Thread-safe queue & 3-tier PID resolver
│   ├── ecar_formatter.py         # MITRE eCAR JSON schema formatter
│   ├── db_writer.py              # SQLite WAL persistence layer
│   └── main.py                   # Main orchestrator & Admin privilege checker
├── lineage/                      # 🌲 Stage 2: Lineage Analysis
│   ├── tracker.py                # Lineage tracker & process tree builder
│   ├── rarity_engine.py          # Lineage rarity score engine (S_rel)
│   ├── demo_events.json          # Demo event sample dataset
│   └── demo_replay.py            # Lineage demo replay utility
├── src/                          # ⚡ Stage 3+ Source Code
│   ├── __init__.py               # Root package marker
│   ├── stage_3_dbrg/             # 🕸️ Stage 3: DBRG & TDEW Engine
│   │   ├── __init__.py           # Exports DBRGManager, TDEWEngine, GC
│   │   ├── tdew_calculator.py    # TDEW exponential decay formula calculator
│   │   ├── dbrg_manager.py       # Thread-safe NetworkX DiGraph manager
│   │   ├── garbage_collector.py  # Daemon thread for passive edge pruning
│   │   └── visualize_dbrg.py     # Graph visualization generator
│   ├── stage_4_features/         # 📐 Stage 4: Feature Extraction & Hawkes
│   │   ├── __init__.py           # Exports FeatureExtractor, HawkesEngine, ETDEngine
│   │   ├── entropy_calculator.py # 4KB buffer sampling & Shannon entropy engine
│   │   ├── hawkes_engine.py      # Hawkes self-exciting point process tracker
│   │   ├── etd_engine.py         # Entropy-Topology Divergence (KL-divergence)
│   │   └── feature_extractor.py  # Multi-layer feature extraction orchestrator
│   ├── stage_5_anomaly/          # 🎯 Stage 5: Anomaly Scoring (DAC-OCF)
│   │   ├── __init__.py           # Exports AnomalyScorer, DataPreprocessor, ModelTrainer
│   │   ├── preprocessor.py       # Dataset loading, feature selection, scaling
│   │   ├── model_trainer.py      # Dual IF + SVM training & evaluation pipeline
│   │   ├── anomaly_scorer.py     # Real-time scoring engine (ML + heuristic fallback)
│   │   └── train_stage5.py       # Standalone training CLI script
│   ├── stage_6_fusion/           # 🔥 Stage 6: Threat Fusion & Intent Drift
│   │   ├── __init__.py           # Exports ThreatFusion, CompositeScorer, SigmoidEngine
│   │   ├── composite_scorer.py   # Priority-weighted S_composite fusion
│   │   ├── sigmoid_engine.py     # Sigmoidal IntentDrift + per-PID drift_rate
│   │   └── threat_fusion.py      # Main Stage 6 orchestrator (fuse())
│   └── stage_7_trust/            # 🧭 Stage 7: Dynamic Trust Evolution & Risk Tiers
│       ├── __init__.py           # Exports TrustDecayEngine, RiskStateMachine, TrustEvolution
│       ├── trust_engine.py       # Trust(t) momentum decay formula & per-PID state
│       ├── risk_state_machine.py # Trust -> tier mapping & transition tracking
│       ├── trust_evolution.py    # Main Stage 7 orchestrator (evolve())
│       ├── demo_stage7_trust.py  # Scripted trust-decay / escalation demo
│       └── live_stage7_monitor.py # Live Stages 1-7 real-filesystem monitor
├── models/                       # 💾 Trained Stage 5 Model Artifacts
│   ├── isolation_forest.joblib   # Trained Isolation Forest model
│   ├── one_class_svm.joblib      # Trained One-Class SVM model
│   ├── scaler.joblib             # Fitted StandardScaler
│   ├── feature_selector.joblib   # Fitted VarianceThreshold selector
│   └── training_metadata.json    # Training hyperparameters & metrics
├── tests/                        # 🧪 Automated & Manual Test Suite
│   ├── __init__.py
│   ├── test_stage1.py            # 20 automated tests for Stage 1
│   ├── test_stage2.py            # 14+2 automated tests for Stage 2
│   ├── test_stage_3_dbrg.py      # 28 automated tests for Stage 3
│   ├── test_stage_4_features.py  # 62 automated tests for Stage 4
│   ├── test_stage_5_anomaly.py   # 30 automated tests for Stage 5
│   ├── test_stage_6_fusion.py    # 172 automated tests for Stage 6
│   ├── test_stage_7_trust.py     # 33 automated tests for Stage 7 (incl. Stage 6->7 integration)
│   ├── manual_test_stage_3.py    # 6-item interactive manual verification CLI
│   └── demo_ransomware_scenario.py # Live ransomware scenario simulation demo
├── stage3_dbrg_graph.png         # 📊 Generated DBRG visualization diagram
├── config.yaml                   # ⚙️ System Configuration
└── README.md                     # 📖 Project Documentation
```

---

## 🚀 Quick Start & Verification Guide

### 1. Setup Environment
```bash
git clone https://github.com/Kalyan-Burada/ai-ransomware-defense-system.git
cd ai-ransomware-defense-system

python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate

pip install -r requirements.txt
```

### 2. Run All Automated Unit Test Suites (Stages 1 through 7)
```bash
python3 -m pytest tests/ -v

# Or a single stage, e.g. Stage 6 or Stage 7 only
python3 -m pytest tests/test_stage_6_fusion.py -v
python3 -m pytest tests/test_stage_7_trust.py -v
```

### 2b. Train Stage 5 Anomaly Detection Models
```bash
# Train Isolation Forest + One-Class SVM on RansomwareData.csv
python3 -m src.stage_5_anomaly.train_stage5

# With custom parameters
python3 -m src.stage_5_anomaly.train_stage5 --n-estimators 300 --verbose
```

### 3. Run Stage 3 Interactive Manual Verification CLI
```bash
# Run all 6 verification items interactively
python3 tests/manual_test_stage_3.py

# Run a specific verification item (e.g. Item 2: Burst Acceleration)
python3 tests/manual_test_stage_3.py 2
```

### 4. Run Ransomware Attack Simulation Demo
```bash
python3 tests/demo_ransomware_scenario.py
```

### 4b. Run Stage 7 Trust Evolution Demo
```bash
# Scripted walkthrough (benign / ransomware-burst / false-positive resolution)
python3 src/stage_7_trust/demo_stage7_trust.py

# Live end-to-end monitor (Stages 1-7) against real filesystem activity
python3 src/stage_7_trust/live_stage7_monitor.py
# Optional: watch a custom folder, tune the trust decay multiplier
python3 src/stage_7_trust/live_stage7_monitor.py --path /path/to/watch --gamma 0.5
```

### 5. Generate DBRG Graph Visualization
```bash
python3 src/stage_3_dbrg/visualize_dbrg.py
# Saves stage3_dbrg_graph.png to project root
```

---

## 📜 License

This project is open-source and available under the **MIT License**.
