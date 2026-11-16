# Evidentia AI: the complete project guide (from scratch, in simple words)

This guide explains the whole project for someone who has not seen it before. Read it top to
bottom once. After that you should be able to:

- explain to the teacher what we built and why;
- open the right code file when the teacher asks "where does this happen?";
- explain every number in our results (confusion matrix, precision, recall, PR-AUC and so on).

Every link points to the real file, and most point to the exact line (`#L21` = line 21).
Every number comes from code we actually ran; the files under `reports/metrics/` hold them.

**Study order (about 2–3 hours):** sections 1 → 3 (the story), section 9 (metrics, the most
asked topic), then sections 4–8 with the code open, then section 13 (teacher questions).

---

## Contents

1. [The project in 60 seconds](#1-the-project-in-60-seconds)
2. [The dataset: what we were given](#2-the-dataset-what-we-were-given)
3. [The big picture: two halves and one flow](#3-the-big-picture-two-halves-and-one-flow)
4. [Every folder and file, and what it is for](#4-every-folder-and-file-and-what-it-is-for)
5. [Step 1: the dataset audit](#5-step-1-the-dataset-audit)
6. [Step 2: EDA (exploratory data analysis)](#6-step-2-eda-exploratory-data-analysis)
7. [Step 3: preprocessing and features](#7-step-3-preprocessing-and-features)
8. [Step 4: models, training and tuning](#8-step-4-models-training-and-tuning)
9. [Step 5: how we measure, every metric from zero](#9-step-5-how-we-measure-every-metric-from-zero)
10. [Step 6: our results and what they really mean](#10-step-6-our-results-and-what-they-really-mean)
11. [The bridge: the ML orchestrator](#11-the-bridge-the-ml-orchestrator)
12. [The web app: upload, mapper, chat, screens](#12-the-web-app-upload-mapper-chat-screens)
13. [Questions the teacher may ask, with answers](#13-questions-the-teacher-may-ask-with-answers)
14. [How to run and demo it](#14-how-to-run-and-demo-it)
15. [Glossary](#15-glossary)

---

## 1. The project in 60 seconds

**The problem.** A company's firewalls and servers write millions of log lines a day. A security
analyst cannot read them all. They need help to find the few lines that matter.

**What we built.** Evidentia AI reads security logs and sorts every record into one of three classes:

| Class | Meaning in this dataset |
|---|---|
| **benign** | normal activity, nothing to look at |
| **suspicious** | matched a detection rule (almost always a firewall "blocked" event) |
| **malicious** | became part of a real attack incident |

It also gives an **anomaly score** (how unusual a record is) and **links** between related records.
Finally, an investigator can **ask questions in plain English** and get an answer that cites the
exact records it used.

**The graded core (the ML part):** we audited the dataset, explored it (EDA), cleaned it, built
features, trained Logistic Regression, Random Forest and Isolation Forest, and evaluated them
honestly on future data the models never saw.

**The bonus layer:** a web app (FastAPI backend + React frontend), a relationship mapper (which
records belong together) and a RAG chat (questions answered from the case's own records).

**The one-line result.** Telling *benign* from *alert* is easy (perfect, because the dataset makes it
easy). Telling *suspicious* from *malicious* is the real, hard task: our models rank malicious
records about 3.6× better than random overall (17× better for one organisation), but they still
raise many false alarms. We report this honestly.

---

## 2. The dataset: what we were given

**Source:** WitFoo Precinct6, a public cybersecurity dataset (on Hugging Face). WitFoo is a company
whose security product collects logs from real customer networks. Customer names are hidden as
`ORG-0001`, `ORG-0003`, `ORG-0004` and `ORG-0005`.

**What one record looks like.** Each row is one log event. The most important columns:

| Column | Example | Meaning |
|---|---|---|
| `timestamp` | 1722026952 | when the event was recorded (seconds since 1970, UTC) |
| `org_id` | ORG-0005 | which organisation it came from |
| `message_sanitized` | `%ASA-4-106023: Deny tcp src outside:100.64.x.x/443 dst DMZ-1:10.x.x.x/8080 by access-group "outside_access_in"` | the raw log line (personal data replaced) |
| `message_type` | firewall_action | kind of log |
| `src_ip`, `dst_ip` | 100.64.12.7 → 10.127.41.182 | who talked to whom |
| `dst_port` | 8080 | which service was contacted |
| `action`, `protocol`, `severity` | deny, tcp, warning | details of the event |
| `label_binary` | malicious | **the answer** (what we try to predict) |

**Size and labels** (whole `signals` table, from [`reports/DATASET_AUDIT.md`](../reports/DATASET_AUDIT.md)):

| Label | Rows | Share |
|---|---|---|
| benign | 1,897,153 | 94.31% |
| suspicious | 106,793 | 5.31% |
| malicious | 7,728 | **0.38%** |
| **total** | **2,011,674** | |

So malicious records are fewer than 4 in 1,000. This is called **class imbalance**, and it shapes
almost every decision we made.

**Where the labels come from (important to say to the teacher).** The labels were not made by
humans. WitFoo's own software made them:
- *suspicious* = the event matched one of WitFoo's 261 detection rules (99.8% of them match one
  rule, "Blocked Action");
- *malicious* = WitFoo's engine put the event into an attack incident;
- *benign* = neither.

So our models learn to **copy WitFoo's automated triage**, not "true" maliciousness. No malicious
record was confirmed by a human analyst. Every malicious row has the same attack type
(`mo_name = "Data Theft"`), so predicting the *type* of attack is impossible with this data.

**Other dataset files we downloaded** (audit section 1): `incident_signals` (238,511 rows, not used
for training, see section 5), `attack_reports`, graph edges (used as ground truth for the
relationship mapper), and the rule catalog (used as knowledge for the chat).

**The data is not in the GitHub repo.** `data/raw/signals.parquet` is 117 MB, over GitHub's 100 MB
limit. Anyone can download it again from WitFoo's Hugging Face page.

---

## 3. The big picture: two halves and one flow

The project has two halves. The **left half runs once, offline**: it studies the dataset and trains
the models. The **right half is the app**: it uses the trained models on new files a user uploads.

```
 ┌──────────────────── HALF 1: OFFLINE (graded ML core) ───────────────────┐
 │                                                                          │
 │  WitFoo dataset (2,011,674 log records, data/raw/)                       │
 │        │                                                                 │
 │        ▼                                                                 │
 │  1. AUDIT        scripts/audit_dataset.py   → reports/DATASET_AUDIT.md   │
 │        │         (what is in the data? which columns cheat?)             │
 │        ▼                                                                 │
 │  2. EDA          notebooks/01_eda.ipynb     → reports/eda_summary.md     │
 │        │         scripts/eda_figures.py     → reports/figures/*.png      │
 │        ▼                                                                 │
 │  3. PREPROCESS   evidentia/ml/data.py, features.py, context.py           │
 │        │         (remove cheating columns, clean, build features,        │
 │        │          split by time into train / test)                       │
 │        ▼                                                                 │
 │  4. TRAIN+TUNE   scripts/train_models.py  (LR, RF, Isolation Forest)     │
 │        │                                                                 │
 │        ├──► models/*.joblib            (the trained models, saved)       │
 │        └──► reports/metrics/*.json     (every score, saved)              │
 │                     │                                                    │
 │  5. REPORT          ▼  reports/ML_RESULTS.md, reports/ML_REPORT.md       │
 └──────────────────────────────────────────────────────────────────────────┘
                       │ the saved models are loaded by ...
                       ▼
 ┌──────────────────── HALF 2: THE APP (bonus layer) ───────────────────────┐
 │                                                                          │
 │  User uploads a log file in the browser (frontend/, React)               │
 │        │                                                                 │
 │        ▼                                                                 │
 │  FastAPI backend (evidentia/api/main.py)                                 │
 │        │                                                                 │
 │        ├─ save original + SHA-256 fingerprint (evidentia/cases/store.py) │
 │        ├─ parse file into records          (evidentia/ingestion/)        │
 │        ├─ ML on every record               (evidentia/ml/orchestrator.py)│
 │        │     → class (benign/suspicious/malicious) + anomaly score       │
 │        ├─ find IPs, domains, users ...      (ingestion/entities.py)      │
 │        └─ link related records              (evidentia/relations/)       │
 │        │                                                                 │
 │        ▼  all stored in cases/<case>/case.sqlite                         │
 │                                                                          │
 │  User asks a question  → RAG (evidentia/rag/)                            │
 │        retrieve the right records → Gemini or built-in writer            │
 │        → answer with citations [E12] pointing to real records            │
 └──────────────────────────────────────────────────────────────────────────┘
```

**Three outputs are kept separate on purpose** (a project rule):
1. **class prediction** (benign / suspicious / malicious), from LR and RF;
2. **anomaly score** (how unusual), from Isolation Forest;
3. **relationship links** (which records belong together), from the mapper.

We never mix them into one "risk number", because each answers a different question, and mixing
them would hide where a judgement came from.

---

## 4. Every folder and file, and what it is for

```
EVIDENTIA AI/
├── data/
│   ├── raw/precinct6/          the downloaded WitFoo dataset (not on GitHub: too big)
│   ├── processed/              cached prepared dataset (4.3 GB, rebuilt automatically, not on GitHub)
│   ├── models_cache/           the downloaded sentence-embedding model for the chat (re-downloads itself)
│   └── samples/                3 small demo files for the app (on GitHub)
├── notebooks/
│   └── 01_eda.ipynb            the EDA notebook (charts eda01–eda09)
├── scripts/                    programs you run once, by hand, from the terminal
├── evidentia/                  the project's Python package (the real code)
│   ├── ml/                     preprocessing, features, models, metrics, orchestrator
│   ├── ingestion/              reading uploaded files, finding IPs/domains/users
│   ├── cases/                  storing cases and processing uploads
│   ├── relations/              the relationship mapper
│   ├── rag/                    the question-answering chat
│   └── api/                    the web server (FastAPI)
├── models/                     the trained models (saved .joblib files)
├── reports/                    every written result
│   ├── metrics/                every score as JSON (the source of truth for numbers)
│   ├── figures/                every chart as PNG
│   ├── DATASET_AUDIT.md        phase 1 audit
│   ├── eda_summary.md          EDA findings and the decisions they led to
│   ├── ML_RESULTS.md           all result tables
│   └── ML_REPORT.md            the full report (its appendix is generated from metrics/)
├── frontend/                   the website (React + TypeScript)
├── tests/                      automatic checks (24 tests)
├── docs/                       architecture, status, and this guide
├── cases/                      cases created in the app (local only, not on GitHub)
├── requirements.txt            the Python libraries needed
├── .env.example                template for the Gemini key (the real .env is never on GitHub)
└── README.md, CLAUDE.md        project overview and project rules
```

### `scripts/`: what each script does

| Script | What it does | Writes |
|---|---|---|
| [`audit_dataset.py`](../scripts/audit_dataset.py) | Measures everything about the raw data: sizes, labels, missing values, leakage, duplicates | `reports/audit_results.json` |
| [`eda_figures.py`](../scripts/eda_figures.py) | Draws the 12 audit charts (`01_…` to `12_…`) | `reports/figures/` |
| [`train_models.py`](../scripts/train_models.py) | **The main training script.** Trains and scores Stage 1, Stage 2, the 3-class models and the Isolation Forest | `models/*.joblib`, `reports/metrics/*.json` |
| [`train_val_test_scores.py`](../scripts/train_val_test_scores.py) | Scores the saved models on train, validation and test, to check overfitting | `reports/metrics/train_val_test.json` |
| [`stage1_within_product.py`](../scripts/stage1_within_product.py) | Checks whether Stage 1 is still perfect inside a single product | `reports/metrics/stage1_within_product.json` |
| [`train_relations.py`](../scripts/train_relations.py) | Learns and scores the relationship mapper | `models/relations.joblib`, `reports/metrics/relations.json` |
| [`results_figures.py`](../scripts/results_figures.py) | Draws the result charts (R1, R2 confusion matrix, R3) | `reports/figures/R*.png` |
| [`org0005_analytics.py`](../scripts/org0005_analytics.py) | ORG-0005 EDA and evaluation for the app (no training) | `reports/metrics/org0005.json`, `reports/org0005_summary.md`, `reports/figures/org5_*.png` |
| [`build_report_appendix.py`](../scripts/build_report_appendix.py) | Writes the appendix tables of `ML_REPORT.md` from the metrics JSON | `reports/ML_REPORT.md` |
| [`make_samples.py`](../scripts/make_samples.py) | Cuts the 3 demo files used by the app | `data/samples/` |

### `evidentia/ml/`: the ML core (the most important folder for grading)

| File | Job (one line) |
|---|---|
| [`config.py`](../evidentia/ml/config.py) | All settings in one place: banned columns, feature columns, time cut-offs |
| [`data.py`](../evidentia/ml/data.py) | Loads the data, adds features, makes the train/test splits |
| [`context.py`](../evidentia/ml/context.py) | Builds "behaviour" features (how busy was this IP in the past minute/hour) |
| [`features.py`](../evidentia/ml/features.py) | Turns text and columns into numbers the models can read |
| [`models.py`](../evidentia/ml/models.py) | Creates the LR, RF and Isolation Forest models |
| [`evaluate.py`](../evidentia/ml/evaluate.py) | Computes every metric (confusion matrix, precision, recall, PR-AUC ...) |
| [`orchestrator.py`](../evidentia/ml/orchestrator.py) | Runs all saved models on new records (used by the app) |

---

## 5. Step 1: the dataset audit

**What an audit is:** before training anything, we checked the data the way an accountant checks
books: what is really in it, what is missing, and what could fool us.

**Code:** [`scripts/audit_dataset.py`](../scripts/audit_dataset.py). It uses DuckDB (a fast SQL
engine) to query the parquet files without loading 2 million rows into memory. Every number goes
into `reports/audit_results.json`; the written report is
[`reports/DATASET_AUDIT.md`](../reports/DATASET_AUDIT.md).

**The 11 checks it runs** (each is a commented section in the script): schemas and sizes, label
distribution, missing values per label, **leakage**, duplicates and label conflicts, incident
structure, differences between organisations, live vs incident tables, timestamps, message length,
attack reports and graph.

### The most important finding: "leakage" (columns that cheat)

**Leakage** means a column that contains the answer, directly or indirectly. If a model sees it,
it scores perfectly in testing and is useless in real life, because in real life that column does
not exist yet when the event arrives.

Example: `mo_name` ("Data Theft") is filled **only** for malicious rows. A model would just learn
"if `mo_name` is filled → malicious". That is cheating.

How we tested it: for every column, we asked "if a model had *only* this column, how well could it
predict the label?" (single-column lookup, chart [`08_single_column_leakage.png`](../reports/figures/08_single_column_leakage.png)).
Columns that scored near-perfect *and* are produced by WitFoo's labelling step were banned.

**The 15 banned columns** (14 leakage columns + `label_binary`, which is the answer itself) are in
[`config.py:21`](../evidentia/ml/config.py#L21) as `BANNED_POST_LABEL`:
`label_confidence, attack_techniques, attack_tactics, defense_techniques, mo_name,
suspicion_score, lifecycle_stage, disposition, disposition_category, is_false_positive,
status_name, incident_ids, matched_rules, set_roles`.

Other excluded columns:
- **Source fields** ([`config.py:28`](../evidentia/ml/config.py#L28)): `stream_name`, `product_name`,
  `vendor_name`, `pipeline`. They tell *which device* sent the log, which is a shortcut, not real
  understanding. They are used only in one comparison experiment (`full+source`).
- **Identifiers** ([`config.py:30`](../evidentia/ml/config.py#L30)): `org_id`, `artifact_id` and
  similar. These are IDs, not behaviour.

**A safety lock in the code:** [`features.py:85`](../evidentia/ml/features.py#L85) crashes the
program if any banned column ever reaches a model. A test checks it too
([`test_ml.py:67`](../tests/test_ml.py#L67)).

### Why `incident_signals` was not used for training
It is a second table where 100% of rows are malicious, mostly old (2022–2024) records from a
different format and from an organisation with zero malicious rows in the main table. Mixing it in
would teach the model "old record or this format = malicious", which is a shortcut (audit 5.4).

---

## 6. Step 2: EDA (exploratory data analysis)

**What EDA is:** looking at the data with charts and counts to understand it *before* modelling.
Every modelling decision should come from something we saw in the EDA.

**Two places:**
- [`notebooks/01_eda.ipynb`](../notebooks/01_eda.ipynb): the main EDA, on the **training portion
  only** (1,045,818 of 2,011,674 rows), so the test data stays unseen. Charts `eda01`–`eda09`.
  Findings written to [`reports/eda_summary.md`](../reports/eda_summary.md).
- [`scripts/eda_figures.py`](../scripts/eda_figures.py): 12 audit charts (`01`–`12`) on the whole table.

**Why EDA only on the training part?** If we study the test data and then design the model around
what we saw, the test is no longer "unseen". This is a form of leakage too.

### Notebook sections and what each one showed

| Section | Chart | What we found | Decision it led to |
|---|---|---|---|
| 1. Class distribution | `eda01` | benign 94.62%, suspicious 5.03%, malicious 0.36% | Don't use accuracy; use class weights and PR-AUC / macro-F1 |
| 2. Organisations | `eda02` | Only ORG-0004 and ORG-0005 have enough malicious rows | Stage 2 uses only these two organisations ([`config.py:60`](../evidentia/ml/config.py#L60)) |
| 3. Hourly and daily activity | `eda03` | 54% of malicious rows fall in one hour (11:00 UTC): attacks come in bursts | Never split randomly; split by time |
| 4. Message types | `eda04` | 99.77% of alerts are `firewall_action` or `network_flow_data` | Benign vs alert is mostly "which kind of log": Stage 1 will be easy |
| 5. Missing values | `eda05` | Missingness depends on the class (e.g. `dst_port` missing in most benign rows, present in alerts) | Keep "missing" as its own value ("none"); report it as a shortcut |
| 6. Message length | `eda06` | Lengths differ by class | Text is informative; use it |
| 7. Time coverage + cut-offs | `eda07` | Coverage is uneven per organisation | Choose a cut-off per organisation |
| 8. Duplicates | `eda08` | 59% of malicious rows repeat an exact text; only 37 templates; 41% share text with another class | Text alone cannot separate the classes → add behaviour (context) features; test on "novel text" too |
| 9. Leakage evidence | `eda09` | Proof for every removed column | The banned list in `config.py` |

The summary file lists **five modelling decisions** justified by the EDA (class weighting, drop
post-label columns, exclude source fields, time-based splits, two stages + context features).
Those five are a good answer to "how did EDA help you?".

---

## 7. Step 3: preprocessing and features

Models only understand numbers. Preprocessing turns raw log records into a table of numbers,
**without cheating**.

### 7.1 Loading and cleaning: [`data.py`](../evidentia/ml/data.py)

- [`load_signals()` (line 19)](../evidentia/ml/data.py#L19) loads only the columns we need. Empty
  strings become proper "missing" values (line 26).
- [`build_dataset()` (line 40)](../evidentia/ml/data.py#L40) sorts by time, adds features, marks
  which rows are test rows, and builds the groups for cross-validation.

### 7.2 Text features: TF-IDF on the log message

**Digit masking first:** [`mask_digits()` (features.py:23)](../evidentia/ml/features.py#L23)
replaces every number with `0`. So `Deny tcp src 10.1.2.3/443` becomes `Deny tcp src 0.0.0.0/0`.
Why: numbers like timestamps, ports and counters change every line. Without masking, the model
would memorise numbers instead of learning patterns.

**TF-IDF** ([`features.py:67`](../evidentia/ml/features.py#L67)): turns text into numbers.
- Each word or word pair ("deny tcp") becomes one column (up to 20,000 columns).
- **TF** (term frequency): how often the word appears in this record.
- **IDF** (inverse document frequency): words that appear everywhere ("the", "src") get a low weight;
  rare words get a high weight.
- Result: a number per word saying "how important is this word in this record".

### 7.3 Category features: one-hot encoding

Columns like `message_type`, `action`, `protocol`, `severity`, `dst_port`, plus a **source-port
bucket** ([`src_port_bucket()`, features.py:28](../evidentia/ml/features.py#L28): well-known /
registered / ephemeral port ranges).

**One-hot** ([`features.py:70`](../evidentia/ml/features.py#L70)): `action = deny` becomes a column
`action_deny = 1`, `action_allow = 0`. Rare values (fewer than 5 rows) are grouped together, and
values never seen in training don't crash the model (`handle_unknown`).

### 7.4 Behaviour ("context") features: the most useful ones for Stage 2

**File:** [`context.py`](../evidentia/ml/context.py), main function
[`add_context_features()` (line 77)](../evidentia/ml/context.py#L77).

**Idea:** a single firewall "deny" means little. But "this IP was denied 200 times in the last 10
minutes" means a lot. So for every record we count **how many earlier records** had:
- the same source IP, the same destination IP, the same destination port, the same source → destination
  pair, the same source → port pair (5 keys, [`config.py:37`](../evidentia/ml/config.py#L37));
- in the last 1 minute, 10 minutes, 1 hour and 6 hours (4 windows, [`config.py:44`](../evidentia/ml/config.py#L44)).

5 keys × 4 windows = 20 counts, plus "seconds since this IP's previous event" and "has source IP /
has destination IP" = **23 context features**.

**The no-cheating rule:** counts include **only events strictly before** this one (never at the same
time or later), so the future never leaks into a feature. Two tests prove it:
[`test_context_never_uses_future_rows`](../tests/test_ml.py#L50) and
[`test_context_matches_brute_force`](../tests/test_ml.py#L37) (compares the fast code to a slow,
obviously-correct version).

Counts are passed through `log(1 + x)` (so 1,000 vs 2,000 is not a huge jump) and then
**standardised** (StandardScaler, [`features.py:73`](../evidentia/ml/features.py#L73)), so all
columns are on a similar scale.

### 7.5 Putting the features together: the ColumnTransformer

[`build_transformer()` (features.py:63)](../evidentia/ml/features.py#L63) puts TF-IDF + one-hot +
scaled context side by side into one table. **Four feature sets** are compared
([`FEATURE_SETS`, features.py:54](../evidentia/ml/features.py#L54)):

| Feature set | Uses |
|---|---|
| `text` | TF-IDF of the message only |
| `context` | categories + the 23 behaviour features |
| `full` | text + categories + behaviour |
| `full+source` | full + device/source fields (comparison only) |

**Key point for the teacher:** the transformer sits **inside** the model pipeline
([`models.py:15`](../evidentia/ml/models.py#L15)). So the TF-IDF vocabulary and the scaler are
learned from **training rows only** and just *applied* to test rows. A test checks this:
[`test_vectorizer_vocabulary_comes_from_training_rows_only`](../tests/test_ml.py#L86).

### 7.6 Splitting train and test: by time, never randomly

**Why not random?** Attacks come in bursts and the same text repeats thousands of times. A random
split would put near-identical copies in train and test. The model would look great by
recognising copies, not by learning.

**What we do:** a **cut-off time per organisation**
([`config.py:54`](../evidentia/ml/config.py#L54)). Everything before it is training data, everything
after is test data ("the future"):
- ORG-0004: 2024-07-29 20:00 UTC
- ORG-0005: 2024-07-27 00:00 UTC

**Incident-crossing rows are dropped** ([`data.py:50–59`](../evidentia/ml/data.py#L50)): if an
attack incident continues into the test period, its training-side rows (137 rows) are removed, so
the model never trains on part of an attack it is tested on.

**Stage 2 splits** ([`stage2_splits()`, data.py:77](../evidentia/ml/data.py#L77)):

| Split | Train on | Test on |
|---|---|---|
| A | ORG-0004 past | ORG-0004 future |
| B | ORG-0005 past | ORG-0005 future |
| POOLED (the one the app uses) | both orgs' past | both orgs' future |
| C | one whole organisation | the other organisation (cross-org test) |

### 7.7 Handling class imbalance

| Technique | Where | What it does |
|---|---|---|
| `class_weight="balanced"` | [`models.py:13`](../evidentia/ml/models.py#L13), [`:21`](../evidentia/ml/models.py#L21) | A mistake on a rare malicious row costs the model much more than a mistake on a common row |
| Benign undersampling (Stage 1) | [`config.py:61`](../evidentia/ml/config.py#L61), [`data.py:91`](../evidentia/ml/data.py#L91) | Train Stage 1 on all alerts + a random 250,000 benign rows instead of ~900,000 |
| Threshold tuning | [`evaluate.py:43`](../evidentia/ml/evaluate.py#L43) | Choose the cut-off probability that gives the best F1, instead of always 0.5 |
| Imbalance-aware metrics | section 9 | PR-AUC and macro-F1 instead of accuracy |

**Why not SMOTE?** SMOTE creates fake minority rows by blending real ones. Our malicious rows are
mostly copies of only 37 templates, so blended rows would be near-copies, and with text features
the blending makes little sense. Class weights do the same job without inventing data.

---

## 8. Step 4: models, training and tuning

### 8.1 Why two stages instead of one model?

The EDA showed that "benign vs alert" depends almost entirely on the kind of log (product + event
type), while "suspicious vs malicious" is genuinely hard. So we split the task:

```
            every record
                 │
         ┌───────▼────────┐
         │    STAGE 1     │   benign  vs  alert
         │  (easy router) │
         └───┬────────┬───┘
       benign│        │alert
             ▼        ▼
         "benign"  ┌──────────────┐
                   │   STAGE 2    │   suspicious  vs  malicious
                   │ (the real    │   (only ORG-0004 / ORG-0005 data)
                   │    task)     │
                   └──┬───────┬───┘
                      ▼       ▼
               "suspicious" "malicious"
```

We also trained a **flat 3-class model** (one model, three classes) for comparison. The two-stage
version scored slightly better (macro-F1 0.746 vs 0.725 for LR).

### 8.2 The three models in simple words

**Logistic Regression (LR)** ([`make_lr`, models.py:12](../evidentia/ml/models.py#L12)).
Gives every feature a weight (plus or minus), adds them up and squashes the sum into a probability
between 0 and 1. Simple, fast, explainable. `C` controls how strongly the weights are held back
(smaller C = simpler model, less overfitting).

**Random Forest (RF)** ([`make_rf`, models.py:18](../evidentia/ml/models.py#L18)).
Builds many decision trees (100–150). Each tree asks yes/no questions ("is dst_port 8080?", "more
than 50 events from this IP in 10 min?"). Each tree sees a random part of the data and features;
the forest votes. Stronger than LR at finding combinations, but it can memorise the training data
(overfitting). `max_depth` and `min_samples_leaf` limit how detailed trees get.

**Isolation Forest (IF)** ([`make_iforest`, models.py:26](../evidentia/ml/models.py#L26)).
An **unsupervised** model: it never sees labels. It builds random trees that split the data; an
unusual record gets isolated in very few splits. Fewer splits = more anomalous. It gives an
**anomaly score**, not a class. It is trained on **alert records only**, and a record is "flagged"
if its score is in the top 1% of training scores ([`train_models.py:266`](../scripts/train_models.py#L266)).

### 8.3 The training script, step by step: [`scripts/train_models.py`](../scripts/train_models.py)

Run with `.venv/Scripts/python scripts/train_models.py` (parts: `stage2`, `stage1`, `three_class`, `iforest`).

1. **Load the prepared dataset** ([line 45](../scripts/train_models.py#L45)). The first run builds
   it and caches it in `data/processed/`.
2. **Stage 2, untuned comparison** ([line 109](../scripts/train_models.py#L109)): every split ×
   every feature set × LR and RF, with fixed settings. This shows which features help (the
   "ablation" table).
3. **Stage 2, tuned** ([lines 122–169](../scripts/train_models.py#L122)):
   - **GridSearchCV** ([line 137](../scripts/train_models.py#L137)) tries every combination of
     settings (feature set `context`/`full`; for LR, `C` = 0.1 / 1 / 10; for RF, depth and leaf size).
   - Each combination is scored with **StratifiedGroupKFold(3)** ([line 134](../scripts/train_models.py#L134))
     on the **training window only** (explained below).
   - The best combination is refitted on all training rows.
   - **Threshold:** out-of-fold predictions ([line 139](../scripts/train_models.py#L139)) are used to
     pick the probability cut-off with the best F1 ([line 141](../scripts/train_models.py#L141)).
   - Only now is the **test window scored, once**.
   - The POOLED models are saved to `models/stage2_logreg.joblib` and `stage2_random_forest.joblib` ([line 166](../scripts/train_models.py#L166)).
4. **Stage 1** ([line 174](../scripts/train_models.py#L174)): LR and RF on all organisations; saved to `models/stage1_*.joblib`.
5. **3-class** ([line 217](../scripts/train_models.py#L217)): combines Stage 1 + Stage 2
   (decision rule at [line 233](../scripts/train_models.py#L233)), and trains the flat 3-class models for comparison.
6. **Isolation Forest** ([line 253](../scripts/train_models.py#L253)): trained on alert rows, saved to `models/iforest.joblib`.
7. **Registry** ([line 302](../scripts/train_models.py#L302)): `models/registry.json` records each model's file, size and training date.

### 8.4 Cross-validation, explained

**Problem:** to choose settings (like `C`), we need to score them. If we score them on the test
data, we are tuning to the test and the test is no longer fair.

**Solution, cross-validation:** split the **training** data into 3 parts (folds). Train on 2, score
on the third; repeat 3 times so each part is scored once. Average the 3 scores. Pick the settings
with the best average. The test window is not touched.

- **Stratified:** each fold keeps the same share of malicious rows.
- **Group:** all rows of one incident (or of one organisation's 2-hour block) stay in the same fold
  ([`data.py:61–65`](../evidentia/ml/data.py#L61)), so copies of the same attack can't sit in both
  the training and scoring part of a fold.

**Out-of-fold (OOF) predictions:** every training row gets a prediction from a model that did not
train on it. We use them to pick the threshold and to measure the "validation" score.

### 8.5 Train, validation and test: what each word means here

| Word | In this project |
|---|---|
| **Train** score | the saved model scored on the very rows it learned from (always optimistic) |
| **Validation** score | out-of-fold score from cross-validation on the training window |
| **Test** score | the future window, scored once at the end: the honest number |

Code: [`scripts/train_val_test_scores.py`](../scripts/train_val_test_scores.py) →
`reports/metrics/train_val_test.json`.

---

## 9. Step 5: how we measure, every metric from zero

This is the section the teacher is most likely to ask about. We use one real example throughout:
**the pooled Stage 2 Logistic Regression on the test window** (58,167 alert records, of which 3,995
are malicious).

### 9.1 The confusion matrix

A confusion matrix is a table of **what was true** (rows) against **what the model said** (columns).
Each cell counts records.

|  | Model says suspicious | Model says malicious |
|---|---|---|
| **Truly suspicious** (54,172) | **TN = 49,901** (correct) | **FP = 4,271** (false alarm) |
| **Truly malicious** (3,995) | **FN = 2,528** (missed attack) | **TP = 1,467** (caught attack) |

- **TP (true positive):** malicious, and the model said malicious. Good.
- **TN (true negative):** suspicious, and the model said suspicious. Good.
- **FP (false positive) / false alarm:** suspicious, but the model said malicious. Wastes analyst time.
- **FN (false negative) / miss:** malicious, but the model said suspicious. Dangerous: an attack slips through.

The diagonal (TN, TP) holds correct answers; everything off the diagonal is a mistake.

**Code:** [`evaluate.py:24`](../evidentia/ml/evaluate.py#L24) (2 classes) and
[`evaluate.py:39`](../evidentia/ml/evaluate.py#L39) (3 classes), both using scikit-learn's
`confusion_matrix`. Chart: [`reports/figures/R2_three_class_confusion.png`](../reports/figures/R2_three_class_confusion.png),
drawn by [`results_figures.py:76`](../scripts/results_figures.py#L76).

**Why some cells in our 3-class matrix are zero (the teacher asked this):**

| True ↓ / Predicted → | benign | suspicious | malicious |
|---|---|---|---|
| **benign** | 907,619 | 0 | 0 |
| **suspicious** | 0 | 49,904 | 4,325 |
| **malicious** | 0 | 2,528 | 1,480 |

The zeros are all in the **benign row and column**. They mean "zero mistakes between benign and
alert". This is real, not a bug: in this dataset, whether a record is benign is fixed by its product
and event type. In all 607 product + event-type pairs, none contains both benign and alert records,
so even a simple lookup table gets it 100% right. Any model would give these zeros, including a
boosting model. The **mistakes we care about** are in the bottom-right 2×2 block (suspicious vs
malicious), and that block has no zeros.

**The one zero that *is* a problem:** for ORG-0004 alone, the tuned Stage 2 models predict malicious
for **0** records (TP = 0). The thresholds chosen on training data (0.96 for LR, 0.91 for RF)
are too strict for the test period. This matches ORG-0004's at-chance scores (section 10).

### 9.2 Accuracy and why it misleads here

**Accuracy** = correct answers ÷ all answers = (TN + TP) ÷ total.

Our example: (49,901 + 1,467) ÷ 58,167 = **0.883**. Sounds good, but a model that says
"suspicious" for *every* record would score 54,172 ÷ 58,167 = 0.931 (higher!) while catching zero
attacks. On the full dataset, "everything is benign" would get about 94–95% accuracy. With rare
classes, accuracy rewards ignoring the rare class. **That is why we don't judge by accuracy.**

### 9.3 Precision

**Precision = TP ÷ (TP + FP)** = "when the model raises an alarm, how often is it right?"

Example: 1,467 ÷ (1,467 + 4,271) = **0.256**. About 1 in 4 malicious alarms is truly malicious.

### 9.4 Recall

**Recall = TP ÷ (TP + FN)** = "of all real attacks, how many did the model catch?"

Example: 1,467 ÷ (1,467 + 2,528) = **0.367**. The model catches about 37% of malicious records.

**The trade-off:** lower the threshold → more alarms → recall goes up, precision goes down. Raise
it → fewer alarms → precision up, recall down. You can't push both up just by moving the threshold.

### 9.5 F1 and macro-F1

**F1** = 2 × precision × recall ÷ (precision + recall): one number that is high only when *both*
are high. Example: 2 × 0.256 × 0.367 ÷ (0.256 + 0.367) = **0.301**.

**Macro-F1** = the average of the F1 of each class, every class counting equally. The rare
malicious class counts as much as the huge benign class, so a model can't hide a bad malicious
score behind a good benign score.

### 9.6 The threshold

A model outputs a **probability** (e.g. 0.91 = "91% looks malicious"). The **threshold** is the
cut-off above which we say "malicious". The default is 0.5; we choose it on the training window to
maximise F1 ([`best_f1_threshold`, evaluate.py:43](../evidentia/ml/evaluate.py#L43)). The pooled
LR threshold is 0.854.

### 9.7 PR-AUC (our main metric) and the "chance" baseline

Precision and recall depend on the threshold. **PR-AUC summarises all thresholds at once.**

How to picture it: sort all test records from "most malicious-looking" to "least". Walk down the
list. At each point, compute precision and recall of "everything above here is malicious". Plot
precision (up) against recall (across). **PR-AUC is the area under that curve.**

- 1.0 = perfect: every malicious record is ranked above every suspicious one.
- **Chance level = the share of malicious records.** A random ranking scores about that. For pooled
  Stage 2 that is 3,995 ÷ 58,167 = **0.069**.

So our pooled LR's PR-AUC of **0.250** is about **3.6× chance**. For ORG-0005 (chance 0.0197) LR
scores **0.343**, about **17× chance**. Always compare PR-AUC with its chance level; the raw
number alone means little. Code: `average_precision_score`, [`evaluate.py:21`](../evidentia/ml/evaluate.py#L21).

### 9.8 ROC-AUC

**ROC-AUC** = the probability that a randomly chosen malicious record gets a higher score than a
randomly chosen suspicious one. 0.5 = coin flip, 1.0 = perfect. Pooled LR: **0.880**.

**Why ROC-AUC looks better than PR-AUC:** ROC-AUC ignores how rare the class is. With 0.4%
malicious, even a small false-alarm *rate* means many false alarms in *number*. PR-AUC shows that
pain; ROC-AUC hides it. That's why PR-AUC is our main metric.

### 9.9 Incident-level recall

An attack incident has many records. If the model catches **at least one** record of an incident,
an analyst will find the incident. Pooled RF touched **545 of 622** test incidents (87.6%); for
ORG-0005 RF touched 520 of 578 (90.0%). Code: [`train_models.py:67`](../scripts/train_models.py#L67).

### 9.10 Metrics for the relationship mapper

- **MRR (mean reciprocal rank):** for each malicious record, rank the candidate records by "how
  related". If the first truly related one is at position 1, score 1; at position 2, score ½; at 3,
  ⅓; and so on. Average over all records. 1.0 = the right one is always first.
- **P@5 (precision at 5):** of the top 5 suggested links, the share that are truly related.

### 9.11 Overfitting

**Overfitting** = the model memorises the training data instead of learning general patterns. Sign:
the train score is much higher than the validation/test score.

---

## 10. Step 6: our results and what they really mean

All numbers below are on the **test window** unless marked. Sources: [`reports/ML_RESULTS.md`](../reports/ML_RESULTS.md)
and `reports/metrics/*.json`.

### The ORG-0005 view (what the app shows)
The app is set up as a custom tool for one organisation: **ORG-0005** (Cisco ASA firewall logs). Its
*Training data* and *Model evaluation* pages show ORG-0005 numbers only, from
[`reports/metrics/org0005.json`](../reports/metrics/org0005.json), made by
[`scripts/org0005_analytics.py`](../scripts/org0005_analytics.py).

- **Nothing was retrained.** The same models (trained on ORG-0004 + ORG-0005 training windows) are
  scored on ORG-0005's test rows only. Say it like this: *"trained on two organisations, set up and
  evaluated for ORG-0005."* Do not say it was trained only on ORG-0005.
- **Why ORG-0005:** the training-window CV already showed ORG-0004 has no learnable signal (0.156)
  and ORG-0005 does (0.530). We chose it from training data, not from test results.
- **Key numbers (ORG-0005 test window):** PR-AUC 0.338 (LR) / 0.312 (RF) vs chance 0.020, which is about
  17× better than guessing. ROC-AUC 0.954 / 0.959. At the saved threshold, LR finds 644 of 882 malicious
  records (recall 0.73) with precision 0.35, and 493 of 578 incidents get at least one flag (RF: 537).
- **Confusion matrix, LR:** TN 42,689, FP 1,206, FN 238, TP 644.

The rest of this section shows the full results across both organisations.

### Stage 1 (benign vs alert): perfect, and why that is not a boast
965,856 test records (58,237 alerts). LR: precision 1.0, recall 1.0, **0 mistakes**. RF: 5 missed alerts.
Reason: the label is fixed by product + event type (section 9.1). A follow-up check
([`stage1_within_product.py`](../scripts/stage1_within_product.py)) found it stays perfect even inside
one product. **How to say it:** "Stage 1 is a router; it recognises the kind of log. The real
intelligence is in Stage 2."

### Stage 2 (suspicious vs malicious): the real task

| Test split | Model | Chance | PR-AUC | ROC-AUC | Malicious precision / recall / F1 | Incidents touched |
|---|---|---|---|---|---|---|
| POOLED (used by app) | LR | 0.069 | 0.250 | 0.880 | 0.256 / 0.367 / 0.301 | 82.6% |
| POOLED (used by app) | RF | 0.069 | 0.257 | 0.846 | 0.344 / 0.181 / 0.237 | 87.6% |
| ORG-0005 | LR | 0.020 | 0.343 | 0.955 | 0.359 / 0.417 / 0.386 | 52.1% |
| ORG-0005 | RF | 0.020 | 0.318 | 0.960 | 0.350 / 0.762 / 0.479 | 90.0% |
| ORG-0004 | LR | 0.233 | 0.223 | 0.465 | 0 / 0 / 0 | 0 of 44 |
| ORG-0004 | RF | 0.233 | 0.275 | 0.556 | 0 / 0 / 0 | 0 of 44 |

**What it means:**
- **ORG-0005:** a real signal. The models rank malicious records far above random (17×).
- **ORG-0004:** at chance; the models found no useful pattern. Its malicious rows come from
  different log sources, and its behaviour pattern is *opposite* to ORG-0005's (audit section 7:
  malicious IPs are *busier* than suspicious ones in ORG-0004, *quieter* in ORG-0005).
- **Cross-organisation** (train on one, test on the other): about chance. A model learned on one
  network doesn't transfer to another.
- **Behaviour features help most:** in the pooled untuned comparison, `context` LR (0.246) beat
  `text` LR (0.134). Adding source fields did not help (`full+source` 0.2018 vs `full` 0.2025).

### Why precision is low (about 0.26–0.36)
1. Malicious is extremely rare (about 7 in 100 alerts pooled, 2 in 100 for ORG-0005), so even a
   small false-alarm rate produces many false alarms.
2. 41% of malicious rows have **exactly the same text** as rows with another label. No model can
   separate identical inputs.
3. The labels come from WitFoo's correlation engine, which also uses information outside a single
   record (other records of the incident), which our per-record models don't see.

### Overfitting check (pooled Stage 2, PR-AUC)

| Model | Train | Validation (CV) | Test |
|---|---|---|---|
| LR | 0.560 | 0.294 | 0.250 |
| RF | **0.789** | 0.288 | 0.257 |

Validation and test agree (so our validation was honest), but train is much higher, so **the
models overfit**, RF more than LR. We report this openly.

### 3 classes together

| Strategy | Model | Accuracy | Macro-F1 | Malicious P / R / F1 |
|---|---|---|---|---|
| Two stages | LR | 0.9929 | **0.746** | 0.255 / 0.369 / 0.302 |
| Two stages | RF | 0.9952 | 0.731 | 0.344 / 0.180 / 0.236 |
| Flat | LR | 0.9938 | 0.725 | 0.237 / 0.226 / 0.232 |
| Flat | RF | 0.9948 | 0.732 | 0.306 / 0.198 / 0.241 |

Accuracy is over 99% only because benign records are many and easy. Macro-F1 is the honest number.

### Isolation Forest (no labels)
- Among alerts, malicious vs suspicious: PR-AUC 0.259 (chance 0.069), flags 5.9% of test alerts.
- 987 malicious test records were flagged as anomalies although RF called them suspicious, so the
  anomaly score adds information the classifier misses. That's why it is shown separately.

### Relationship mapper
Ground truth: two records are "related" if WitFoo put them in the same incident. On ORG-0005 test
data, ranking by **time closeness alone** gave MRR 0.577; shared indicators alone 0.316; content
similarity alone 0.240. The learned mix chose time only. Caveat: WitFoo built incidents partly from
time and shared hosts, so this ground truth naturally favours time (circularity).

### What we have *not* measured yet (say so if asked)
Bootstrap confidence intervals, a random-model baseline (our "chance" values come from the class
ratio), train/test template overlap, the anomaly flag rate inside the app, and the precision of the
links the app actually creates. A boosting model (e.g. gradient boosting) has not been tried yet.

---

## 11. The bridge: the ML orchestrator

**File:** [`evidentia/ml/orchestrator.py`](../evidentia/ml/orchestrator.py). It connects the trained
models to the app.

[`MLOrchestrator.load()` (line 42)](../evidentia/ml/orchestrator.py#L42) loads the 5 saved models.
[`analyze()` (line 85)](../evidentia/ml/orchestrator.py#L85) does, for a batch of new records:

1. Fills missing columns and builds the **same features** as in training (same functions:
   `prepare_frame` + `add_context_features`), so training and the app never disagree.
2. **Applicability gate** ([`_applicability`, line 59](../evidentia/ml/orchestrator.py#L59)): checks
   whether the record looks like the WitFoo logs the models learned from. It measures how many of
   the record's word pairs exist in the training vocabulary; below 30%
   ([line 24](../evidentia/ml/orchestrator.py#L24)) the record is marked **"not applicable"**
   instead of getting a fake prediction. Example: a browser-history note is refused.
3. Runs Stage 1 and Stage 2 for **both** LR and RF ([lines 99–100](../evidentia/ml/orchestrator.py#L99)).
4. Decision ([lines 113–116](../evidentia/ml/orchestrator.py#L113)): benign if Stage 1 says so;
   otherwise malicious if Stage 2 ≥ its threshold, else suspicious.
5. Isolation Forest score ([line 101](../evidentia/ml/orchestrator.py#L101)), only for in-domain alert records.
6. Notes: "LR and RF disagree", "anomaly flagged but no classifier says malicious", "not applicable because …".

It returns everything **separately**: class, probabilities, anomaly score, agreement. Nothing is merged.

---

## 12. The web app: upload, mapper, chat, screens

### 12.1 How a request flows

```
Browser (React, frontend/src)  ──HTTP /api/...──►  FastAPI (evidentia/api/main.py)
                                                        │
                    ┌───────────────────────────────────┼─────────────────────────┐
                    ▼                                   ▼                         ▼
          cases/store.py                       cases/pipeline.py             rag/answer.py
          (save, hash, SQLite)                 (process an upload)           (answer a question)
```

### 12.2 The backend API: [`evidentia/api/main.py`](../evidentia/api/main.py)

| Endpoint | Line | What it does |
|---|---|---|
| `GET /api/health` | [69](../evidentia/api/main.py#L69) | Is the server up, which models and LLM are loaded |
| `GET/POST /api/cases` | [109](../evidentia/api/main.py#L109), [114](../evidentia/api/main.py#L114) | List / create cases |
| `POST /api/cases/{id}/files` | [154](../evidentia/api/main.py#L154) | Upload an evidence file (processed in the background) |
| `POST /api/cases/{id}/samples` | [171](../evidentia/api/main.py#L171) | Load the bundled sample files |
| `GET …/files/{fid}/verify` | [184](../evidentia/api/main.py#L184) | Re-check the file's SHA-256 (proves it was not changed) |
| `POST …/files/{fid}/remap` | [196](../evidentia/api/main.py#L196) | Tell the app which column is the timestamp, etc., and re-process |
| `GET …/events` | [216](../evidentia/api/main.py#L216) | The records table with filters (class, anomaly, disagreement, search, time) |
| `GET …/events/{eid}` | [260](../evidentia/api/main.py#L260) | One record: original line, ML output, indicators, links |
| `GET …/timeline` | [292](../evidentia/api/main.py#L292) | Counts over time for the chart |
| `GET …/graph` | [331](../evidentia/api/main.py#L331) | Records + links for the Connections graph |
| `POST …/ask` | [390](../evidentia/api/main.py#L390) | Ask a question (RAG) |
| `GET /api/metrics/{name}` | [82](../evidentia/api/main.py#L82) | Serve the metrics JSON for the Model page |

### 12.3 What happens when you upload a file: [`process_file()`, pipeline.py:60](../evidentia/cases/pipeline.py#L60)

1. **Save the original** ([`store_original`, store.py:143](../evidentia/cases/store.py#L143)): the
   file is saved byte-for-byte, made read-only, and its **SHA-256** is recorded. SHA-256 is a
   fingerprint: change one byte and it changes completely. This is how digital forensics proves
   evidence was not tampered with.
2. **Parse** ([`parse_upload`, upload.py:151](../evidentia/ingestion/upload.py#L151)): CSV, JSON,
   plain-text logs and HTML. It understands Cisco ASA firewall lines ([line 42](../evidentia/ingestion/upload.py#L42))
   and AWS VPC flow logs ([line 46](../evidentia/ingestion/upload.py#L46)), and maps different column names
   to ours ([`ALIASES`, line 25](../evidentia/ingestion/upload.py#L25)). A timestamp it can't read is left
   empty, never invented. Every record keeps its file name and row number (provenance).
3. **ML** on every record via the orchestrator (section 11). Results stored in the `ml` table.
4. **Indicators** ([`extract`, entities.py:39](../evidentia/ingestion/entities.py#L39)): finds IPs,
   domains, URLs, emails, file hashes, paths, users and hosts with regular expressions plus checks
   (e.g. an IP's numbers must be ≤ 255).
5. **Links** ([`rebuild_links`, pipeline.py:139](../evidentia/cases/pipeline.py#L139)): runs the mapper on the whole case.
6. Status goes `processing` → `linking` → `ready` (or `error` with the reason).

**Storage:** each case is a folder `cases/<id>/` with `original/` (read-only files), `case.sqlite`
(tables `files`, `events`, `ml`, `entities`, `edges`, `chats`, defined in
[`store.py:29`](../evidentia/cases/store.py#L29)) and `embeddings.npz`.

### 12.4 The relationship mapper: [`evidentia/relations/mapper.py`](../evidentia/relations/mapper.py)

**Question it answers:** "which records probably belong to the same story?"

1. **Candidates** ([`candidate_pairs`, line 51](../evidentia/relations/mapper.py#L51)): comparing every
   pair of 20,000 records would be 200 million pairs, so we only compare records that share an
   indicator (nearest in time), plus a few nearest-in-time records from other files.
2. **Three signals per pair** ([`pair_features`, line 95](../evidentia/relations/mapper.py#L95)):
   - **temporal:** `exp(-gap / 300 s)`: 1.0 for the same second, about 0.37 at 5 minutes apart;
   - **entity:** how much their indicators overlap, with rare indicators counting more (IDF-weighted Jaccard);
   - **semantic:** cosine similarity of their sentence embeddings (similar meaning in different words).
3. **Combine** ([`combine`, line 121](../evidentia/relations/mapper.py#L121)): a weighted sum through
   a logistic function. Weights were learned by [`train_relations.py`](../scripts/train_relations.py)
   on WitFoo incidents (training window only) and saved in `models/relations.joblib`.
4. **Evidence gate** ([line 139](../evidentia/relations/mapper.py#L139)): **time alone never creates a
   link**. A link also needs a shared indicator or content similarity ≥ 0.6
   ([`SEMANTIC_MIN`, line 31](../evidentia/relations/mapper.py#L31)). Each record keeps its 5 strongest links.

### 12.5 The chat (RAG): [`evidentia/rag/`](../evidentia/rag/)

**RAG = Retrieval-Augmented Generation.** Instead of letting an AI answer from memory (it might
invent things), we first **retrieve** the relevant records from the case, then let the AI write an
answer **only from those records**, citing each one.

1. **Understand the question** ([`analyze_question`, retrieve.py:145](../evidentia/rag/retrieve.py#L145)):
   picks out IPs/indicators, class words ("malicious"), "anomaly", "disagree", and times like "11:30".
2. **Retrieve** ([`retrieve`, retrieve.py:198](../evidentia/rag/retrieve.py#L198)) five kinds of material:
   - **case facts** (exact counts per class and file, time span) → cited as `[S]`;
   - **focused records** that match the question's filters, most severe first;
   - **search hits:** **BM25** (keyword search, good for exact IPs and codes; [line 54](../evidentia/rag/retrieve.py#L54))
     + **embeddings** (meaning search, model all-MiniLM-L6-v2, [`embed.py`](../evidentia/rag/embed.py)),
     merged by reciprocal-rank fusion;
   - **linked records** from the mapper;
   - **knowledge**: the models' measured limits and WitFoo's rule descriptions → cited as `[K#]`.
   Records are cited as `[E#]` (the record's id).
3. **Write the answer** ([`answer`, answer.py:96](../evidentia/rag/answer.py#L96)):
   - if a Gemini key is set ([`llm.py`](../evidentia/rag/llm.py)), Gemini writes it, following strict
     rules ([`SYSTEM` prompt, answer.py:21](../evidentia/rag/answer.py#L21));
   - otherwise (or if Gemini fails or takes over 60 s) the **built-in answerer**
     ([`builtin_answer`, answer.py:64](../evidentia/rag/answer.py#L64)) assembles the answer from the
     records without any AI.
4. **Check citations** ([answer.py:112](../evidentia/rag/answer.py#L112)): any citation that doesn't
   match a retrieved item is removed and reported, so the answer can't cite records that don't exist.

Every answer has five sections: **Answer, Evidence, ML assessment, Possible links, Unknown**.
**Privacy:** with Gemini, the retrieved record text is sent to Google; the screen says so. The key
lives in `.env`, which is never pushed to GitHub.

### 12.6 The screens: [`frontend/src/`](../frontend/src/)

Routes are in [`App.tsx:44`](../frontend/src/App.tsx#L44). Every screen calls the backend through
[`api.ts`](../frontend/src/api.ts).

| Screen (tab) | File | What you see |
|---|---|---|
| Cases (home) | [`pages/Cases.tsx`](../frontend/src/pages/Cases.tsx) | List of cases, create a case, *Open the sample case* |
| Overview | [`pages/Overview.tsx`](../frontend/src/pages/Overview.tsx) | Counts per class, timeline chart, top indicators |
| Evidence | [`pages/Evidence.tsx`](../frontend/src/pages/Evidence.tsx) | Upload files, file status, SHA-256 verify, fix column mapping |
| Records | [`pages/Events.tsx`](../frontend/src/pages/Events.tsx) | Table of every record with filters (class, anomalies, models disagree, search, LR/RF switch) |
| Connections | [`pages/Graph.tsx`](../frontend/src/pages/Graph.tsx) + [`components/GraphView.tsx`](../frontend/src/components/GraphView.tsx) | Graph of linked records and shared indicators |
| Ask the case | [`pages/Ask.tsx`](../frontend/src/pages/Ask.tsx) | The chat |
| Record detail (side panel) | [`components/EventInspector.tsx`](../frontend/src/components/EventInspector.tsx) | One record: original text, both models' output, anomaly, indicators, links |
| Model | [`pages/Model.tsx`](../frontend/src/pages/Model.tsx) | Our measured results |
| Dataset | [`pages/Dataset.tsx`](../frontend/src/pages/Dataset.tsx) | EDA charts and findings |
| About | [`pages/About.tsx`](../frontend/src/pages/About.tsx) | What the app is and its limits |

The case layout (header, tabs, auto-refresh while processing) is
[`pages/CaseLayout.tsx`](../frontend/src/pages/CaseLayout.tsx).

### 12.7 Tests: [`tests/`](../tests/)

`.venv/Scripts/python -m pytest -q tests` runs **24 tests**, all passing. Highlights:
- no banned column in any feature set ([`test_ml.py:67`](../tests/test_ml.py#L67));
- context features never use future rows ([`test_ml.py:50`](../tests/test_ml.py#L50));
- splits are temporal and incident-disjoint ([`test_ml.py:114`](../tests/test_ml.py#L114));
- uploaded originals stay byte-identical ([`test_api.py:73`](../tests/test_api.py#L73));
- time alone never creates a link ([`test_api.py:127`](../tests/test_api.py#L127));
- the chat answer is grounded in real records ([`test_api.py:113`](../tests/test_api.py#L113)).

---

## 13. Questions the teacher may ask, with answers

**Q: Why only ORG-0005? Did you hide the other organisations?**
No. We trained on two organisations. The training-window CV showed ORG-0004's suspicious and malicious
rows can't be separated (98% share IPs), so a customer-specific tool only makes sense for ORG-0005. The
ORG-0004 results stay in `reports/ML_RESULTS.md` (section 3) as evidence. Open
[`org0005_analytics.py`](../scripts/org0005_analytics.py) to show how the ORG-0005 view is made.

**Q: What does your project do, in one sentence?**
It classifies security-log records as benign, suspicious or malicious, scores how unusual they are,
links related records, and answers investigator questions with citations to the exact records.

**Q: Why is Stage 1 100%? Isn't that suspicious?**
Yes, so we checked. In this dataset benign vs alert is decided by product + event type: no pair of
the 607 contains both. A lookup table also scores 100%, and it stays 100% inside one product. So
Stage 1 is a router, and we report it that way. The real task is Stage 2.
*Show:* `reports/metrics/stage1.json`, `stage1_within_product.py`.

**Q: Why are there zeros in the confusion matrix?**
They are in the benign row and column = zero mistakes between benign and alert, for the reason
above. A different model, boosting included, would give the same zeros. The meaningful mistakes are
in the suspicious/malicious block, which has no zeros. The one worrying zero is ORG-0004 Stage 2,
where the model predicts no malicious records at all; we report it as a failure.
*Show:* [`evaluate.py:24`](../evidentia/ml/evaluate.py#L24), `R2_three_class_confusion.png`.

**Q: Why not use accuracy?**
Because "everything is benign" gets about 94–95% accuracy while catching nothing. We use PR-AUC,
macro-F1 and per-class precision/recall.

**Q: How did you handle class imbalance? Did you use SMOTE?**
Class weights (balanced), benign undersampling for Stage 1, threshold tuning, and imbalance-aware
metrics. Not SMOTE: malicious rows are mostly copies of 37 text templates, so synthetic rows would be
near-copies, and blending text features makes little sense.
*Show:* [`models.py:13`](../evidentia/ml/models.py#L13), [`evaluate.py:43`](../evidentia/ml/evaluate.py#L43).

**Q: How did you prevent data leakage?**
(1) Banned 14 columns produced by the labelling step, with a crash-check in code; (2) split by time,
not randomly; (3) dropped incident-crossing rows; (4) all transforms fitted on training rows only
(inside a Pipeline); (5) context features only count past events; (6) all choices by
cross-validation on the training window; the test is scored once.
*Show:* [`config.py:21`](../evidentia/ml/config.py#L21), [`features.py:85`](../evidentia/ml/features.py#L85), [`data.py:46`](../evidentia/ml/data.py#L46).

**Q: What preprocessing did you do?**
Empty strings to missing, digit masking, TF-IDF on the text, one-hot categories, port buckets, 23
past-only behaviour features, scaling, removing leakage columns, time-based splits.

**Q: Why is precision low?**
Malicious is very rare, 41% of malicious rows share their exact text with other labels, and the
labels come from an engine that sees whole incidents while we see one record. We report precision
honestly and also report incident-level recall (87.6% of incidents touched by pooled RF).

**Q: Is your model overfitting?**
Yes. RF train PR-AUC 0.789 vs validation 0.288 vs test 0.257. Validation and test agree, so our
evaluation is honest, but the gap shows memorisation. LR overfits less (0.560 / 0.294 / 0.250).

**Q: Why does ORG-0004 fail?**
Its malicious rows come from different log sources, and its behaviour pattern is opposite to
ORG-0005's. With the test window's 44 incidents and at-chance scores, we found no usable signal.
Cross-organisation tests also fail: a model learned on one network doesn't transfer.

**Q: Why LR and RF? Why not deep learning or boosting?**
LR is a simple, explainable baseline; RF captures feature combinations. Comparing them on the same
features and splits was the plan. Deep learning needs far more varied data than 37 templates.
Boosting (gradient boosting) has not been tried yet; it could be added with the same splits and
cross-validation.

**Q: What is the Isolation Forest for?**
An unsupervised second opinion: it flags unusual alert records without using labels. It caught 987
malicious records that RF called suspicious, so we show it separately, never merged with the class.

**Q: What is "unseen data" in your project?**
The test window: the future period after each organisation's cut-off, plus the uploaded files in the
app. In the app, records that don't look like the training data are marked "not applicable"
instead of getting an unreliable prediction.

**Q: How does the relationship mapper work and is it accurate?**
It scores pairs on time closeness, shared indicators and content similarity; the weights were
learned on WitFoo incidents. Time ranked best (MRR 0.577 on ORG-0005 test). The app still never
links on time alone. The precision of the app's links is not measured yet.

**Q: How does the chat avoid making things up?**
It answers only from retrieved records, cites each one, and removes any citation that doesn't match
a retrieved record. Without a Gemini key, the built-in answerer uses no AI at all.

**Q: Where is the confusion matrix / training / feature code?** Use the tables in sections 4, 7, 8 and 9.

---

## 14. How to run and demo it

```bash
.venv/Scripts/python -m uvicorn evidentia.api.main:app --port 8000
```
Open http://localhost:8000.

**A 5-minute demo for the teacher:**
1. **Home** → click *Open the sample case* (or open the existing "Sample investigation: firewall +
   browser notes" case).
2. **Evidence** → show the 3 files, their SHA-256, and *Verify hash*. Point out that the browser-notes
   file is marked "not applicable" (the applicability gate).
3. **Records** → filter *Malicious*, switch *Logistic Regression / Random Forest*, click *Models
   disagree*, click a record to open its detail panel.
4. **Connections** → show linked records and the shared IP that links them.
5. **Ask the case** → "Which records are predicted malicious and what do they have in common?"
   Show the citations.
6. **Model** and **Dataset** pages → the metrics and EDA charts.

**Retrain (only with team approval; takes a long time and needs `data/raw`):**
```bash
.venv/Scripts/python scripts/train_models.py
```

**Run the tests:**
```bash
.venv/Scripts/python -m pytest -q tests
```

---

## 15. Glossary

| Term | Simple meaning |
|---|---|
| Alert | a record labelled suspicious or malicious |
| Anomaly score | how unusual a record is compared with the training data (from Isolation Forest) |
| Applicability gate | check that refuses to predict on records unlike the training data |
| BM25 | classic keyword search ranking |
| Class imbalance | one class is much rarer than the others |
| Class weight | making mistakes on rare classes cost more during training |
| Confusion matrix | table of true class vs predicted class |
| Context features | counts of earlier events from the same IP/port in recent time windows |
| Cross-validation (CV) | scoring settings on parts of the training data, never the test data |
| Cut-off | the time that separates training (before) from test (after) |
| Digit masking | replacing numbers in text with 0 |
| Embedding | a list of numbers representing the meaning of a text |
| EDA | exploring the data with charts before modelling |
| F1 / macro-F1 | balance of precision and recall / average F1 across classes |
| Feature | one input column the model uses |
| FastAPI | the Python web framework for our backend |
| Incident | a group of malicious records WitFoo joined into one attack |
| Leakage | an input that secretly contains the answer |
| MRR | how high the first correct link appears in a ranking |
| One-hot encoding | turning a category into 0/1 columns |
| Out-of-fold (OOF) | predictions on training rows from a model that didn't train on them |
| Overfitting | memorising training data; train score ≫ test score |
| Pipeline | a chain of steps (features → model) trained together on training rows only |
| PR-AUC | area under the precision–recall curve; compare it with the chance level |
| Precision | of the alarms raised, the share that were right |
| RAG | retrieve relevant records first, then write the answer from them |
| React | the JavaScript library for our website |
| Recall | of the real cases, the share the model caught |
| ROC-AUC | chance that a malicious record scores above a suspicious one |
| SHA-256 | a file fingerprint; proves a file was not changed |
| SQLite | a small database stored in one file |
| StratifiedGroupKFold | CV folds that keep class shares and keep groups (incidents) together |
| TF-IDF | turns text into numbers; rare words weigh more |
| Threshold | the probability above which we say "malicious" |
| Train / validation / test | learned-on data / CV score / the unseen future, scored once |
