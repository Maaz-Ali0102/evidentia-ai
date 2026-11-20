<h1 align="center">Evidentia AI</h1>

<p align="center">
  <b>Machine-learning triage for security logs, inside a local evidence workspace.</b><br>
  CT-264 Programming for AI (CCA) · NED University of Engineering &amp; Technology
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white">
  <img alt="scikit-learn" src="https://img.shields.io/badge/scikit--learn-1.9-F7931E?logo=scikitlearn&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-0.162-009688?logo=fastapi&logoColor=white">
  <img alt="React" src="https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black">
  <img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-5.6-3178C6?logo=typescript&logoColor=white">
  <img alt="Vite" src="https://img.shields.io/badge/Vite-5-646CFF?logo=vite&logoColor=white">
  <img alt="DuckDB" src="https://img.shields.io/badge/DuckDB-2.0-FFF000?logo=duckdb&logoColor=black">
  <img alt="SQLite" src="https://img.shields.io/badge/SQLite-case%20store-003B57?logo=sqlite&logoColor=white">
  <img alt="Tests" src="https://img.shields.io/badge/tests-82%20passing-2ea44f">
  <img alt="Platform" src="https://img.shields.io/badge/runs%20on-CPU%20only-555555">
</p>

<p align="center">
  <img src="reports/figures/screenshots/app02_overview.png" alt="Case overview page" width="85%">
</p>

---

## Table of contents

- [Overview](#overview)
- [Features](#features)
- [How it works](#how-it-works)
- [Results](#results)
- [Tech stack](#tech-stack)
- [Project structure](#project-structure)
- [Getting started](#getting-started)
- [Using the app](#using-the-app)
- [Reproducing the ML results](#reproducing-the-ml-results)
- [Running the blind test](#running-the-blind-test)
- [Testing](#testing)
- [API reference](#api-reference)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [Team](#team)
- [Acknowledgements](#acknowledgements)

---

## Overview

A security operations team receives millions of log records a day. Rules flag a small share of them as alerts, and only a fraction of those alerts are real attacks. Evidentia AI helps an analyst decide which records to look at first.

Every record in an uploaded log file is labelled **benign**, **suspicious** or **malicious** by two classifiers (Logistic Regression and Random Forest). An Isolation Forest adds a separate anomaly score. The app then links related records across files and lets the analyst ask questions about the case, with every answer citing the records it used.

The models are trained on the [WitFoo Precinct6](https://huggingface.co/datasets/witfoo/precinct6-cybersecurity) dataset (2,011,674 labelled records from two organisations). The deployed app is set up for one organisation, **ORG-0005**, whose Cisco ASA firewall logs give the strongest signal.

Everything runs locally on a CPU-only laptop. No log data leaves the machine unless you choose to add a Gemini API key for the chat (see [Optional: Gemini](#optional-gemini-for-the-chat)).

## Features

**Machine learning**
- Two-stage classification: a deterministic router for benign vs alert, then a trained model for suspicious vs malicious.
- Logistic Regression and Random Forest on TF-IDF text features, one-hot fields and 23 past-only behaviour features.
- Isolation Forest anomaly score on alert records, kept separate from the class prediction.
- Leakage controls: 14 banned post-label columns, temporal train/test split per organisation, incident-grouped cross-validation.
- An applicability gate that marks unfamiliar records as "not scored" instead of guessing.

**Evidence workspace**
- Upload CSV, JSON/JSONL, LOG, TXT and HTML files. Each original is stored read-only with its SHA-256 hash.
- Parsers for Cisco ASA lines, syslog and structured files, with manual column mapping when a field is missing.
- Filter records by class, file, indicator, time window, anomaly flag or model disagreement.
- Evidence graph of IPs, domains, users and hashes shared between files.
- 22 Sigma rules and detection rules with learned thresholds.
- Case chat (retrieval-augmented) that answers from the case's own records, with clickable citations.

## How it works

```
 Evidence file ──► Parse + hash ──► Stage 1 router ──► benign
                                         │
                                         ▼ alert
                                    Stage 2 model ──► suspicious / malicious
                                         │                (LR and RF, with threshold)
                                         ├──► Isolation Forest ──► anomaly score
                                         │
                                         ▼
                 Indicators (IP, domain, user, hash) ──► Relationship mapper ──► links + graph
                                         │
                                         ▼
                        Embeddings + keyword search ──► Case chat with citations
```

1. **Stage 1, benign vs alert.** In this dataset the label is fully fixed by the log product and event type (607 product/event pairs, none mixed). A lookup table routes each record, so this step is routing, not detection.
2. **Stage 2, suspicious vs malicious.** This is the real learning task. Both models use digit-masked message text (TF-IDF, 1–2-grams), categorical fields and behaviour features such as how often the same source IP appeared in the previous minutes. The decision threshold is the out-of-fold best-F1 point from cross-validation.
3. **Anomaly score.** An Isolation Forest, fitted on alert records without labels, flags the top 1% most unusual records. It never changes the class.
4. **Relationships.** Two records are linked only if they share an indicator or their content similarity is at least 0.6. Being close in time alone never creates a link.
5. **Case chat.** Questions are answered from records retrieved by hybrid search (embeddings + keywords). Answers are split into Answer, Evidence, ML assessment, Possible links and Unknown.

All model choices (features, hyper-parameters, thresholds) were made with `StratifiedGroupKFold` on the training window. The test window was scored once.

## Results

Scores on ORG-0005's held-out test window (after 27 July 2024 00:00 UTC). Full tables are in [`reports/ML_RESULTS.md`](reports/ML_RESULTS.md).

| Stage 2: suspicious vs malicious | Logistic Regression | Random Forest |
|---|---|---|
| PR-AUC (chance level 0.020) | **0.338** | 0.312 |
| ROC-AUC | 0.954 | **0.959** |
| Malicious precision / recall | 0.348 / 0.730 | 0.345 / 0.800 |
| Incidents with at least one flagged record | 493 / 578 | **537 / 578** |
| Three-class macro-F1 | 0.818 | **0.821** |

- **Isolation Forest:** PR-AUC 0.162, ROC-AUC 0.922 on the same alerts, without using any labels.
- **Model comparison:** HistGradientBoosting, XGBoost and LightGBM were tested under the same splits and did not beat LR or RF (see [`reports/comparison/COMPARISON.md`](reports/comparison/COMPARISON.md)).
- **Blind test:** 900 unlabelled ORG-0005 records (one third of each class) were uploaded through the app. No benign record was called an alert. Random Forest reached 82.2% accuracy on scattered records, and Logistic Regression reached 95.1% inside a real two-hour firewall stream (see [`reports/BLIND_TEST.md`](reports/BLIND_TEST.md)).

<p align="center">
  <img src="reports/figures/org5_R1_stage2_confusion.png" alt="Stage 2 confusion matrices" width="48%">
  <img src="reports/figures/C2_prauc_bars.png" alt="Model comparison" width="48%">
</p>

## Tech stack

| Layer | Tools |
|---|---|
| Data | DuckDB, pandas, PyArrow (Parquet) |
| Machine learning | scikit-learn (Logistic Regression, Random Forest, Isolation Forest), NumPy, SciPy, joblib |
| Analysis and figures | Jupyter, matplotlib, seaborn |
| Backend | FastAPI, Uvicorn, SQLite (one database per case) |
| Search and chat | fastembed + ONNX Runtime (local embeddings), optional Google Gemini |
| Frontend | React 18, TypeScript, Vite, React Router, d3-force, lucide-react |
| Testing | pytest |

## Project structure

```
evidentia-ai/
├── evidentia/                  Python package
│   ├── ml/                     data loading, features, past-only context, splits, models, evaluation
│   ├── ingestion/              file parsing, SHA-256, provenance, indicator extraction
│   ├── cases/                  case store (SQLite + read-only originals) and upload pipeline
│   ├── relations/              relationship mapper (shared indicators, content similarity, time)
│   ├── detect/                 detection rules and Sigma engine (sigma_rules/linux, 22 rules)
│   ├── rag/                    embeddings, hybrid retrieval, answer builder, Gemini client
│   └── api/main.py             FastAPI app; also serves the built frontend
├── frontend/                   React + TypeScript interface
│   ├── src/pages/              Cases, Overview, Evidence, Records, Connections, Ask, Model, Dataset, About
│   ├── src/components/         event inspector, graph view, timeline chart, shared UI
│   └── dist/                   production build served at http://localhost:8000
├── scripts/                    training, evaluation, figure and test-data scripts
├── models/                     trained pipelines (.joblib) and registry.json
├── notebooks/01_eda.ipynb      exploratory data analysis
├── reports/
│   ├── metrics/                measured results as JSON (source of every reported number)
│   ├── figures/                EDA, results and comparison charts; app screenshots
│   ├── comparison/             five-model comparison
│   └── *.md                    dataset audit, EDA summary, ML results, full ML report, blind test
├── data/
│   ├── samples/                small ORG-0005 samples for the built-in sample case
│   ├── demo_case/              a full attack story across four files
│   └── blind_test/             unlabelled blind-test files (answer key is kept out of the repo)
├── docs/
│   ├── report/                 technical report (Word and PDF)
│   ├── ARCHITECTURE.md         design and implementation plan
│   └── PROJECT_GUIDE.md        walkthrough of the code and decisions
├── tests/                      82 tests
├── requirements.txt
└── .env.example                template for the optional Gemini settings
```

Not in the repository (created locally or git-ignored): `.venv/`, `data/raw/` (the dataset), `data/models_cache/` (embedding model), `cases/` (your investigations) and `.env`.

## Getting started

### Prerequisites

| Tool | Version | Needed for |
|---|---|---|
| Python | 3.14 (the versions in `requirements.txt` were tested on it) | backend and ML |
| Node.js | 20 or newer | only if you change the frontend |
| Git | any recent | cloning |
| Disk space | about 1 GB | packages, embedding model; +170 MB if you download the dataset |

The trained models and the built frontend are already in the repository, so **you do not need the dataset or Node.js just to run the app.**

### 1. Clone the repository

```bash
git clone https://github.com/Maaz-Ali0102/evidentia-ai.git
cd evidentia-ai
```

### 2. Create a virtual environment and install packages

Windows (Command Prompt or PowerShell):

```bash
python -m venv .venv
.venv\Scripts\python -m pip install --upgrade pip
.venv\Scripts\python -m pip install -r requirements.txt
```

macOS / Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
```

### 3. Start the app

Windows:

```bash
.venv\Scripts\python -m uvicorn evidentia.api.main:app --port 8000
```

macOS / Linux:

```bash
.venv/bin/python -m uvicorn evidentia.api.main:app --port 8000
```

Open **http://localhost:8000** in your browser. Stop the server with `Ctrl + C`.

On the first run the embedding model (about 90 MB) is downloaded once into `data/models_cache/`. After that the app works offline.

> **Port already in use?** Another copy is running. Close it, or start on a different port with `--port 8001` and open http://localhost:8001.

### Optional: Gemini for the chat

The chat works without any key: answers are built locally from the retrieved records. To let Google Gemini write the answers instead:

1. Copy `.env.example` to `.env`.
2. Set `GEMINI_API_KEY` (and optionally `GEMINI_MODEL`).
3. Restart the server.

With a key set, only the records retrieved for a question are sent to Google. The chat page shows this notice. Never commit `.env`; it is already in `.gitignore`.

### Optional: working on the frontend

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173, API calls are proxied to port 8000
npm run build      # writes frontend/dist, which FastAPI serves
```

Keep the backend running on port 8000 while using `npm run dev`.

## Using the app

| Page | What you can do |
|---|---|
| **Cases** | Create an investigation or open the built-in sample case in one click |
| **Overview** | Class counts, anomalies, model disagreements, activity over time, indicators to look at first |
| **Evidence** | Upload files, check SHA-256, re-verify integrity, see parser details, map missing columns |
| **Records** | Filter and search every record; switch between LR and RF; open the event inspector |
| **Connections** | Graph of indicators and files; focus on one IP, domain, user or hash |
| **Ask the case** | Ask questions in plain language; answers cite the records used |
| **Model evaluation** | ORG-0005 test results, confusion matrices, PR curves, model comparison |
| **Training data** | EDA charts for ORG-0005 |

In the Records table, a **≠** badge means the two models disagree on that record, which usually marks a borderline case worth checking by hand.

**Quick demo.** Create a case and upload the four files listed in [`data/demo_case/README.md`](data/demo_case/README.md). Together they tell one attack story (password guessing, account takeover, a reverse shell and internal scanning) across firewall logs, an auth log and analyst notes.

<p align="center">
  <img src="reports/figures/screenshots/app03_records.png" alt="Records page" width="48%">
  <img src="reports/figures/screenshots/app04_graph.png" alt="Connections graph" width="48%">
</p>

## Reproducing the ML results

You only need this to retrain or regenerate the reports. Commands are shown for Windows; on macOS/Linux use `.venv/bin/python`.

**1. Download the dataset (about 170 MB of Parquet files):**

```bash
.venv\Scripts\python -c "from huggingface_hub import snapshot_download; snapshot_download('witfoo/precinct6-cybersecurity', repo_type='dataset', local_dir='data/raw/precinct6', allow_patterns=['README.md','build/*.json','signals/*','graph/*.parquet','graph/metadata.json','reference/*'])"
```

**2. Run the pipeline in order:**

| Step | Command | Output |
|---|---|---|
| Dataset audit | `.venv\Scripts\python scripts/audit_dataset.py` | `reports/DATASET_AUDIT.md` |
| EDA figures | `.venv\Scripts\python scripts/eda_figures.py` | `reports/figures/` |
| EDA notebook | `.venv\Scripts\python -m nbconvert --to notebook --execute --inplace notebooks/01_eda.ipynb` | executed notebook |
| Train models | `.venv\Scripts\python scripts/train_models.py` | `models/`, `reports/metrics/` (about 77 min on 4 cores, 16 GB RAM) |
| Result figures | `.venv\Scripts\python scripts/results_figures.py` | confusion matrices, PR curves |
| Stage 1 check | `.venv\Scripts\python scripts/stage1_within_product.py` | `reports/metrics/stage1_within_product.json` |
| Train / validation / test scores | `.venv\Scripts\python scripts/train_val_test_scores.py` | `reports/metrics/train_val_test.json` |
| Relationship mapper | `.venv\Scripts\python scripts/train_relations.py` | `models/relations.joblib` (about 2 min) |
| ORG-0005 analytics | `.venv\Scripts\python scripts/org0005_analytics.py` | `reports/metrics/org0005.json`, `org5_*` figures |
| Model comparison | `.venv\Scripts\python scripts/compare_models.py` | `reports/comparison/` (needs `pip install xgboost lightgbm`) |
| Sample files | `.venv\Scripts\python scripts/make_samples.py` | `data/samples/` |
| Report appendix | `.venv\Scripts\python scripts/build_report_appendix.py` | appendix of `reports/ML_REPORT.md` |

Random seed: 42.

## Running the blind test

The blind test checks the full app (upload, parsing, models) on ORG-0005 records it never trained on, with the labels hidden.

```bash
.venv\Scripts\python scripts/blind_test.py build
```

This writes three unlabelled files to `data/blind_test/` and a private answer key to `data/blind_test/KEY_DO_NOT_UPLOAD/` (git-ignored). Then:

1. Start the app and create a new case.
2. Upload `blind_mixed_900.csv`, `blind_mixed_900.log` and `firewall_stream_0100_0300.csv`.
3. Copy the case id from the browser address bar and score it:

```bash
.venv\Scripts\python scripts/blind_test.py score <case-id>
```

Results are written to `data/blind_test/blind_test_results.json`. Never upload the answer key to the app.

## Testing

```bash
.venv\Scripts\python -m pytest -q tests
```

The 82 tests cover leakage guards, temporal splits, past-only context features, model persistence, the case workflow, input validation, unseen log types, chat grounding and the relationship mapper.

## API reference

The backend is a FastAPI app. While it is running, interactive documentation is available at **http://localhost:8000/docs**.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Server and model status |
| `GET` / `POST` | `/api/cases` | List or create cases |
| `GET` / `DELETE` | `/api/cases/{id}` | Read or delete a case |
| `GET` / `POST` | `/api/cases/{id}/files` | List or upload evidence files |
| `GET` | `/api/cases/{id}/files/{fid}/verify` | Re-check a file's SHA-256 |
| `POST` | `/api/cases/{id}/files/{fid}/remap` | Map missing columns and re-process |
| `GET` | `/api/cases/{id}/events` | Records with predictions (filters, paging) |
| `GET` | `/api/cases/{id}/events/{eid}` | One record with both models, anomaly score and links |
| `GET` | `/api/cases/{id}/timeline` | Activity over time |
| `GET` | `/api/cases/{id}/entities` | Extracted indicators |
| `GET` | `/api/cases/{id}/graph` | Evidence graph |
| `GET` | `/api/cases/{id}/findings` | Detection-rule and Sigma findings |
| `POST` | `/api/cases/{id}/ask` | Ask a question about the case |
| `GET` | `/api/metrics/{name}` | Stored evaluation metrics |

## Limitations

- **Labels** are WitFoo's automated triage, not analyst-confirmed ground truth.
- **The dataset** is a downsample of real traffic, not a complete capture.
- **Benign vs alert is routing, not detection.** Its near-perfect score reflects the log type, so it should not be read as the models' skill.
- **ORG-0004 shows no signal** for suspicious vs malicious (test ROC-AUC 0.46–0.56), and models do not transfer between organisations. This is why the app is set up for ORG-0005.
- **Precision is low in real traffic** (about 0.35) because only about 2% of ORG-0005 alerts are malicious. Recall is the number that carries over.
- **Overfitting** is visible: Random Forest's pooled PR-AUC is 0.789 on training data and 0.288 in validation.
- **Relationship mapper:** closeness in time ranks same-incident records best; shared indicators and content did not improve the ranking on this data.

## Documentation

| Document | Contents |
|---|---|
| [`docs/report/Evidentia_AI_Technical_Report.pdf`](docs/report/Evidentia_AI_Technical_Report.pdf) | Full technical report (also as `.docx`) |
| [`reports/ML_REPORT.md`](reports/ML_REPORT.md) | Complete ML report with raw metrics and training log |
| [`reports/ML_RESULTS.md`](reports/ML_RESULTS.md) | All results tables |
| [`reports/DATASET_AUDIT.md`](reports/DATASET_AUDIT.md) | Dataset audit and leakage screen |
| [`reports/org0005_summary.md`](reports/org0005_summary.md) | ORG-0005 EDA summary |
| [`reports/BLIND_TEST.md`](reports/BLIND_TEST.md) | Blind test method and results |
| [`reports/comparison/COMPARISON.md`](reports/comparison/COMPARISON.md) | Five-model comparison |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Architecture and design decisions |
| [`docs/PROJECT_GUIDE.md`](docs/PROJECT_GUIDE.md) | Code walkthrough |

## Team

| Name | Roll number |
|---|---|
| Syed Maaz Ali | CT-24232 |
| Ghazia Shah | CT-24061 |
| Abdul Hadi | CT-24230 |
| Khadija Mustafa | CT-24165 |

**Instructor:** Miss Amna Ahmed
**Course:** CT-264 Programming for AI (Complex Computing Activity), NED University of Engineering & Technology, Karachi

## Acknowledgements

- [WitFoo](https://www.witfoo.com/) for releasing the Precinct6 cybersecurity dataset on Hugging Face.
- The [SigmaHQ](https://github.com/SigmaHQ/sigma) community for the detection rule format.

This project was built for academic purposes.
