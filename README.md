
# 🛡️ CyberAgent AI
### Intelligent Cyberattack Detection & Autonomous Security Investigation

<p align="center">
  <strong>Machine Learning • Agentic AI • LangGraph • MCP • RAG • Cybersecurity</strong>
</p>

<p align="center">
  An AI-powered cybersecurity platform designed to detect suspicious network activity, automate security investigations, and generate evidence-based incident reports.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/FastAPI-Backend-009688?style=for-the-badge&logo=fastapi&logoColor=white" />
  <img src="https://img.shields.io/badge/LangGraph-Agentic_AI-6D28D9?style=for-the-badge" />
  <img src="https://img.shields.io/badge/XGBoost-Machine_Learning-EC6B23?style=for-the-badge" />
  <img src="https://img.shields.io/badge/MCP-Tool_Integration-0F766E?style=for-the-badge" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Status-In_Development-yellow" />
  <img src="https://img.shields.io/badge/Focus-AI_Cybersecurity-blue" />
  <img src="https://img.shields.io/badge/License-Not_Selected-lightgrey" />
</p>

---

## 📑 Table of Contents

- [Overview](#-overview)
- [Problem Statement](#-problem-statement)
- [Project Objectives](#-project-objectives)
- [Key Features](#-key-features)
- [System Architecture](#-system-architecture)
- [How It Works](#-how-it-works)
- [Technology Stack](#-technology-stack)
- [Project Structure](#-project-structure)
- [Machine Learning Pipeline](#-machine-learning-pipeline)
- [Agentic AI Investigation](#-agentic-ai-investigation)
- [MCP Integration](#-mcp-integration)
- [Getting Started](#-getting-started)
- [PostgreSQL Database Integration](#-postgresql-database-integration-step-9b)
- [Development Roadmap](#-development-roadmap)
- [Security Considerations](#-security-considerations)
- [Future Enhancements](#-future-enhancements)
- [Project Status](#-project-status)

---

## 🌟 Overview

**CyberAgent AI** is an intelligent cybersecurity platform that combines machine learning, large language models, autonomous AI agents, and security tools to support cyberattack detection and incident investigation.

Traditional Intrusion Detection Systems (IDS) mainly focus on identifying suspicious network behavior and generating alerts.

However, security analysts must often investigate these alerts manually, analyze logs, identify possible attack techniques, and prepare incident reports.

CyberAgent AI aims to improve this process by developing an intelligent system that can:

- Detect suspicious network activity using machine learning.
- Classify traffic as benign or potentially malicious.
- Generate structured security alerts.
- Investigate alerts through AI-powered workflows.
- Access cybersecurity tools using Model Context Protocol (MCP).
- Retrieve relevant cybersecurity knowledge using RAG.
- Generate evidence-based security investigation reports.
- Present findings through an interactive security dashboard.

> **Project Vision:** Move beyond traditional intrusion detection by developing an intelligent cybersecurity assistant that detects potential threats, investigates suspicious activities, and supports human security analysts in making informed decisions.

**Development note:** This repository is under active development. The capabilities described below represent the target architecture unless explicitly marked as implemented.

---

## 🚨 Problem Statement

Modern networks generate large volumes of security events, making it difficult for security teams to identify and investigate suspicious activities efficiently.

Traditional security monitoring approaches face several challenges:

| Challenge | Description |
|---|---|
| Alert Overload | Security systems can produce large numbers of alerts requiring investigation. |
| Manual Investigation | Analysts must examine logs and gather evidence manually. |
| False Positives | Benign activities may be incorrectly classified as malicious. |
| Tool Fragmentation | Relevant security information may be distributed across multiple tools. |
| Investigation Time | Collecting evidence and preparing incident reports can take considerable time. |
| Limited Explainability | Detection results may not clearly communicate why an event is suspicious. |

### Proposed Solution

CyberAgent AI combines machine learning-based detection with structured agentic investigation workflows.

Instead of stopping after detecting a suspicious event, the system is designed to collect relevant evidence, consult security knowledge, and prepare an investigation report for analyst review.

---

## 🎯 Project Objectives

The primary objectives are:

1. Build a machine learning pipeline for network intrusion detection.
2. Compare multiple machine learning classification models.
3. Develop a REST API for security predictions and alert management.
4. Create structured AI investigation workflows using LangGraph.
5. Integrate security tools using Model Context Protocol.
6. Implement Retrieval-Augmented Generation for security knowledge.
7. Store security alerts, investigation records, and relevant evidence.
8. Develop an interactive security monitoring dashboard.
9. Generate explainable security investigation reports.
10. Support human oversight of security response decisions.

---

## ✨ Key Features

### 🔍 1. Machine Learning-Based Threat Detection

The planned detection engine uses supervised machine learning to analyze network-flow features and identify potentially malicious activities.

**Capabilities:**

- Network traffic preprocessing
- Feature validation and transformation
- Binary classification: Benign vs Attack
- Multiple model training and comparison
- Classification evaluation
- Risk score generation
- Security alert creation

**Planned models:**

- Logistic Regression
- Random Forest
- XGBoost

Model selection will consider detection performance, false-positive rates, inference latency, and generalization.

### 🧠 2. Agentic AI Security Investigation

CyberAgent AI plans to use LangGraph to coordinate AI-powered investigation workflows.

The investigation process will involve specialized components responsible for gathering evidence, investigating suspicious events, retrieving threat intelligence, and generating reports.

**Planned agents:**

| Agent | Responsibility |
|---|---|
| Alert Triage Agent | Analyze incoming alerts and determine investigation priority. |
| Investigation Agent | Retrieve security logs and examine suspicious activity. |
| Threat Intelligence Agent | Gather available threat intelligence and attack technique information. |
| Reporting Agent | Generate structured incident investigation reports. |

### 🔌 3. Model Context Protocol Integration

Model Context Protocol (MCP) provides a standardized interface for connecting AI applications to external tools and data sources.

CyberAgent AI plans to use MCP servers to expose security investigation tools to AI agents.

Potential tools include:

| MCP Tool | Description |
|---|---|
| `search_security_logs` | Search security events based on investigation criteria. |
| `get_ip_history` | Retrieve historical observations associated with an IP address. |
| `get_alert_details` | Retrieve security alert information. |
| `lookup_attack_technique` | Access relevant cybersecurity technique information. |
| `get_threat_intelligence` | Retrieve available intelligence about suspicious indicators. |
| `create_incident_draft` | Prepare an incident report for analyst review. |

### 📚 4. Retrieval-Augmented Generation

The planned RAG system will retrieve cybersecurity knowledge relevant to an active investigation.

Potential knowledge sources include:

- MITRE ATT&CK documentation
- Cybersecurity incident response guidance
- Attack technique descriptions
- Security research documents
- Internal authorized security documentation

Retrieved information will provide additional context for investigation explanations.

RAG knowledge is supporting context and is not automatically considered evidence that a particular attack occurred.

### 📊 5. Security Operations Dashboard

A React-based dashboard is planned to provide a centralized interface for security monitoring.

**Planned dashboard modules:**

- Overview of security alerts
- Network traffic analysis
- Threat statistics
- AI investigation results
- Incident report management
- Investigation history
- Analyst review and approval

---

## 🏗️ System Architecture

CyberAgent AI uses a modular architecture combining machine learning detection, backend services, AI investigation workflows, external security tools, and persistent storage.

```mermaid
flowchart TD
    A["Network Traffic Dataset"] --> B["Data Preprocessing"]
    B --> C["ML Detection Engine"]
    C --> D["Prediction and Risk Assessment"]
    D --> E["Security Alert"]

    E --> F["FastAPI Backend"]
    F --> G["LangGraph Investigation Workflow"]

    G --> H["Alert Triage Agent"]
    H --> I["Investigation Agent"]
    I --> J["Threat Intelligence Agent"]
    J --> K["Incident Reporting Agent"]

    I --> L["MCP Client"]
    J --> L

    L --> M["Security Logs MCP Server"]
    L --> N["Threat Intelligence MCP Server"]
    L --> O["Incident Management MCP Server"]

    J --> P["RAG Knowledge Retrieval"]
    P --> Q["pgvector Knowledge Index"]

    K --> R["Evidence-Based Incident Report"]
    R --> S["Analyst Review"]

    F <--> T[("PostgreSQL")]
    F <--> U["React Dashboard"]
    R --> F
```

### Architecture Components

| Component | Technology | Responsibility |
|---|---|---|
| Data Processing | Pandas, NumPy | Data cleaning and feature preparation |
| Detection Engine | Scikit-learn, XGBoost | Classify network activity |
| Backend API | FastAPI | Provide prediction and application APIs |
| AI Orchestration | LangGraph | Coordinate investigation workflows |
| Security Tools | MCP Python SDK | Standardized access to external tools |
| Knowledge Retrieval | LangChain, Embeddings | Retrieve relevant cybersecurity documents |
| Vector Search | PostgreSQL + pgvector | Store and retrieve knowledge embeddings |
| Database | PostgreSQL | Store alerts and investigation records |
| Frontend | React, Tailwind CSS | Provide analyst dashboard |
| Deployment | Docker | Package application services |

All technologies in this table represent the planned stack.

---

## 🔄 How It Works

The target workflow consists of nine major stages.

### Step 1 — Network Traffic Collection

Network-flow data is obtained from an authorized dataset or supported monitoring source.

### Step 2 — Data Preprocessing

The system cleans and transforms the data into the feature format required by the detection model.

Typical operations include:

- Handling missing values
- Removing invalid records
- Encoding labels
- Selecting relevant features
- Applying appropriate feature transformations

### Step 3 — Machine Learning Detection

The trained classification model predicts whether the network-flow record represents benign or potentially malicious activity.

Example conceptual prediction:

```json
{
  "prediction": "Attack",
  "attack_probability": 0.94,
  "model": "XGBoost"
}
```

This example illustrates a possible future response format and is not a measured project result.

### Step 4 — Alert Generation

Potentially suspicious predictions are converted into structured alerts.

Alerts may include:

- Alert identifier
- Detection timestamp
- Classification result
- Model score
- Relevant network metadata
- Reference to original evidence

### Step 5 — Investigation Orchestration

LangGraph coordinates the investigation workflow and maintains investigation state.

### Step 6 — Security Tool Execution

Agents use authorized MCP tools to retrieve security events and additional investigation information.

### Step 7 — Evidence Analysis

An LLM evaluates the collected information and develops possible explanations.

The system should distinguish factual observations, external intelligence, and AI-generated hypotheses.

### Step 8 — Incident Reporting

The reporting agent prepares a structured investigation summary.

A report may contain:

- Incident overview
- Relevant network activity
- Collected evidence
- Possible attack techniques
- Confidence and uncertainty
- Recommended next steps

### Step 9 — Human Analyst Review

Security analysts review the generated findings.

Potentially disruptive remediation actions require explicit authorization.

---

## 🛠️ Technology Stack

### Machine Learning

- Python 3.11
- Scikit-learn
- XGBoost
- Pandas
- NumPy

### Backend Development

- FastAPI
- Pydantic
- PostgreSQL

### Agentic AI

- LangGraph
- Large Language Models
- MCP Python SDK

### Retrieval-Augmented Generation

- LangChain
- Sentence Transformers
- PostgreSQL with pgvector

### Frontend Development

- React
- Tailwind CSS

### Development and Deployment

- Git and GitHub
- Visual Studio Code
- Docker and Docker Compose
- Pytest

---

## 📂 Project Structure

The following structure represents the planned modular organization of CyberAgent AI.

```text
CyberAgent-AI/
│
├── backend/
│   ├── app/
│   │   ├── api/                  # FastAPI endpoints
│   │   ├── ml/                   # ML inference services
│   │   ├── agents/               # LangGraph workflows
│   │   ├── mcp_client/           # MCP client integration
│   │   ├── rag/                  # Knowledge retrieval
│   │   ├── database/             # Database integration
│   │   └── main.py               # Backend entry point
│   │
│   ├── mcp_servers/              # MCP tool servers
│   └── tests/                    # Backend tests
│
├── ml_training/
│   ├── scripts/                  # Model training scripts
│   └── notebooks/                # Experiments
│
├── data/
│   ├── raw/                      # Original datasets
│   └── processed/                # Processed datasets
│
├── models/                       # Saved ML models
├── frontend/                     # React application
├── docs/                         # Technical documentation
├── reports/                      # Evaluation reports
│
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

Some directories will be implemented in later phases.

Large datasets, trained model artifacts, sensitive records, and credentials should not be committed directly to Git.

---

## 🤖 Machine Learning Pipeline

### Dataset — CSE-CIC-IDS2018

CyberAgent AI plans to use the **CSE-CIC-IDS2018** dataset for the initial intrusion detection experiments.

The dataset contains labeled network traffic associated with benign and malicious network activity.

**Official dataset:**

https://www.unb.ca/cic/datasets/ids-2018.html

### Detection Objective

The initial machine learning task is binary classification.

| Class | Description |
|---|---|
| Benign | Network traffic labeled as normal |
| Attack | Network traffic labeled as malicious |

Multiclass attack classification may be considered in future phases.

### Training Pipeline

```mermaid
flowchart LR
    A["Raw CSV Files"] --> B["Data Cleaning"]
    B --> C["Feature Preparation"]
    C --> D["Train / Validation / Test Split"]
    D --> E["Model Training"]
    E --> F["Evaluation"]
    F --> G["Model Selection"]
    G --> H["Saved Model"]
    H --> I["FastAPI Inference"]
```

Data preparation that learns statistical parameters must be fitted only on training data to prevent data leakage.

### Model Comparison

Three model types are planned.

**Logistic Regression**

Provides a useful baseline for understanding classification performance.

**Random Forest**

Combines multiple decision trees to capture nonlinear relationships.

**XGBoost**

Uses gradient-boosted decision trees and is a strong candidate for structured network-flow data.

### Model Evaluation

Evaluation will use the following metrics:

| Metric | Purpose |
|---|---|
| Accuracy | Overall classification correctness |
| Precision | Proportion of predicted attacks that are actual attacks |
| Recall | Proportion of actual attacks successfully detected |
| F1-Score | Balance between precision and recall |
| Confusion Matrix | Breakdown of correct and incorrect predictions |
| ROC-AUC | Class separation across classification thresholds |
| PR-AUC | Precision-recall performance across thresholds |
| False-Positive Rate | Proportion of benign events incorrectly flagged |
| Inference Latency | Time required to generate predictions |

Special attention will be given to class imbalance, data leakage, and evaluation on held-out traffic.

**Model results:** Not yet published. Performance values will be added after training and evaluation.

---

## 🧠 Agentic AI Investigation

CyberAgent AI will use LangGraph to develop stateful investigation workflows.

Instead of relying on a single prompt, the system will coordinate a sequence of specialized investigation steps.

### Investigation Workflow

```mermaid
flowchart TD
    A["New Security Alert"] --> B["Alert Triage"]
    B --> C["Evidence Collection"]
    C --> D["Threat Intelligence Lookup"]
    D --> E["Knowledge Retrieval"]
    E --> F["Evidence Analysis"]
    F --> G["Incident Report Draft"]
    G --> H["Human Analyst Review"]
```

### Why LangGraph?

LangGraph supports structured workflows involving:

- Shared investigation state
- Conditional execution
- Tool calling
- Controlled agent coordination
- Human-in-the-loop workflows
- Multi-step investigation processes

The goal is to build a traceable investigation system where relevant actions, evidence, and decisions can be inspected.

---

## 🔌 MCP Integration

Model Context Protocol helps connect AI applications to tools through a standardized communication interface.

CyberAgent AI plans to implement custom MCP servers for security investigation functionality.

### MCP Architecture

```mermaid
flowchart LR
    A["LangGraph Agent"] --> B["MCP Client"]
    B --> C["Security Logs Server"]
    B --> D["Threat Intelligence Server"]
    B --> E["Incident Management Server"]

    C --> F[("Security Events")]
    D --> G["Authorized Intelligence Sources"]
    E --> H[("Incident Records")]
```

### Planned MCP Server Responsibilities

**Security Logs MCP Server**

Provides controlled access to relevant log records and event history.

**Threat Intelligence MCP Server**

Retrieves available information about suspicious indicators and attack techniques.

**Incident Management MCP Server**

Supports retrieval of incidents and preparation of investigation drafts.

MCP standardizes tool access; it does not replace the database, machine learning model, or LangGraph orchestration engine.

---

## 🚀 Getting Started

### Prerequisites

Install the following development tools:

- Python 3.11
- Git
- Visual Studio Code
- pip
- A terminal application

The initial setup targets macOS but can be adapted to other supported operating systems.

### 1. Clone the Repository

Once the repository has been published, clone it using its actual GitHub URL:

```bash
git clone <YOUR_REPOSITORY_URL>
cd CyberAgent-AI
```

If you are already working in the project folder, skip this step.

### 2. Create a Python Virtual Environment

```bash
python3.11 -m venv .venv
```

### 3. Activate the Environment

For macOS and Linux:

```bash
source .venv/bin/activate
```

For Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install Dependencies

If the project includes a populated `requirements.txt`, run:

```bash
python -m pip install -r requirements.txt
```

### 5. Run the Initial Backend Setup Check

For the initial project setup:

```bash
python -m backend.app.main
```

The setup-check output described in the original development plan is:

```text
CyberAgent AI backend is ready!
Project structure configured successfully.
```

This command is a project initialization check, not a FastAPI web server.

API endpoints, model inference, MCP services, and the frontend will be documented with their verified launch commands once implemented.

---

## 🗄️ PostgreSQL Database Integration (Step 9B)

CyberSentinel-AI includes a production-grade relational database layer powered by **PostgreSQL 17**, **SQLAlchemy 2.x**, **Psycopg 3**, and **Alembic**.

### Database Schema Overview

```text
┌─────────────────────────────────┐
│           predictions           │
├─────────────────────────────────┤
│ id (PK, Integer, autoincrement) │
│ model_name (VARCHAR(100), Index)│
│ prediction (Integer)            │
│ attack_score (Float)            │
│ created_at (TIMESTAMPTZ, Index) │
└────────────────┬────────────────┘
                 │ 1
                 │
                 │ * (CASCADE DELETE)
┌────────────────▼────────────────┐
│         security_alerts         │
├─────────────────────────────────┤
│ id (PK, Integer, autoincrement) │
│ prediction_id (FK -> pred.id)   │
│ severity (VARCHAR(50), Index)   │
│ status (VARCHAR(50), default)   │
│ created_at (TIMESTAMPTZ, Index) │
└─────────────────────────────────┘
```

#### 1. `predictions` Table
Records the model inference results on evaluated network traffic records:
- `id`: Auto-incrementing primary key.
- `model_name`: Identifier of the ML model used (e.g., `XGBoost`, `Random Forest`). Indexed for fast model-level filtering.
- `prediction`: Integer label (`0` = Benign, `1` = Attack).
- `attack_score`: Float confidence score / probability of cyberattack (`0.0` - `1.0`).
- `created_at`: Timezone-aware UTC timestamp when inference was recorded.

#### 2. `security_alerts` Table
Records actionable threat alerts generated from malicious predictions:
- `id`: Auto-incrementing primary key.
- `prediction_id`: Foreign key referencing `predictions.id` with `ON DELETE CASCADE`.
- `severity`: Threat severity level (`low`, `medium`, `high`, `critical`) enforced via database `CHECK` constraint.
- `status`: Incident status (`open`, `investigating`, `resolved`, `closed`) enforced via database `CHECK` constraint (default: `open`).
- `created_at`: Timezone-aware UTC timestamp.
- Composite Index: Indexed on `(severity, status)` for rapid filtering in SOC dashboards.

---

### Step 9C Prediction Persistence and Alert Management

The prediction API stores each inference in PostgreSQL. When the selected model
classifies a flow as an attack, the API creates one linked alert in the same
transaction. Analysts can review prediction history, filter alerts, and update
alert status through the API. See the [Step 9C API and macOS setup guide](docs/step-9c-api.md).


---

### Environment Variables
Configure these in your local `.env` file (copied from `.env.example`):

| Variable | Description | Default Value |
| :--- | :--- | :--- |
| `DATABASE_URL` | SQLAlchemy connection URL (Psycopg 3) | `postgresql://cyberagent:local_dev_password@127.0.0.1:5433/cyberagent_db` |
| `POSTGRES_USER` | Container PostgreSQL username | `cyberagent` |
| `POSTGRES_PASSWORD` | Container PostgreSQL password | `local_dev_password` |
| `POSTGRES_DB` | Target database name | `cyberagent_db` |
| `POSTGRES_PORT` | Local host mapped port | `5433` |

> [!NOTE]
> For local development on macOS, the host port is mapped to `5433` to prevent collision with any existing local PostgreSQL service running on standard port `5432`.

---

### Docker Compose Commands

Start the PostgreSQL 17 database service:
```bash
docker compose up -d postgres
```

Check container status and health:
```bash
docker compose ps
```

View database logs:
```bash
docker compose logs -f postgres
```

Stop the database:
```bash
docker compose down
```

---

### Database Initialization and Migrations

#### Alembic Migrations
Apply database schema migrations:
```bash
alembic upgrade head
```

Generate static SQL without connecting:
```bash
alembic upgrade head --sql
```

The direct table initializer is available for scratch databases. For an existing
database initialized without Alembic, compare the schema to the revisions before
stamping a matching revision and upgrading.


---

### Verifying Database Connectivity

1. Start the FastAPI backend:
```bash
uvicorn backend.app.main:app --port 8000 --reload
```

2. Check the `/health` endpoint:
```bash
curl http://127.0.0.1:8000/health
```
Response:
```json
{
  "status": "ok",
  "model_loaded": true,
  "database": {
    "status": "healthy",
    "connected": true,
    "database_url": "postgresql+psycopg://cyberagent:***@127.0.0.1:5433/cyberagent_db",
    "error": null
  }
}
```

---

### Running Database & Backend Tests
Run the comprehensive automated test suite:
```bash
pytest backend/tests -v
```

---

### Troubleshooting Common Issues

* **`connection refused on 127.0.0.1:5433`**:
  Ensure Docker Desktop is running and start the container with `docker compose up -d postgres`.
* **Port 5432 already in use**:
  The project is configured to bind to host port **`5433`** (`"127.0.0.1:5433:5432"`), preventing conflicts with native macOS Postgres instances.
* **Driver incompatibility (`ModuleNotFoundError: No module named 'psycopg'`):**
  Ensure dependencies are installed: `pip install -r requirements.txt`. SQLAlchemy 2.x uses `psycopg` (Psycopg 3).
* **Resetting the local test database**:
  ```bash
  docker compose down -v
  docker compose up -d postgres
  alembic upgrade head
  ```

---

## 🧪 Testing Strategy

The planned testing strategy includes:

### Machine Learning Tests

- Dataset schema validation
- Missing-value handling
- Feature transformation consistency
- Model loading and inference
- Classification evaluation

### Backend Tests

- API request validation
- Response schema validation
- Error handling
- Database integration

### Agent and MCP Tests

- MCP tool input validation
- Tool execution error handling
- Investigation state management
- Agent workflow transitions
- Evidence reference validation
- Human approval boundaries

### Integration Tests

End-to-end tests will validate the flow from network data ingestion to prediction, alert creation, investigation, and report generation.

---

## 🔐 Security Considerations

CyberAgent AI is developed for defensive security research, education, and authorized security analysis.

The system aims to follow secure engineering practices.

### Security Principles

- Analyze only authorized or publicly available security data.
- Protect secrets and API keys using environment variables.
- Avoid committing sensitive logs or credentials to GitHub.
- Validate user input and tool parameters.
- Enforce appropriate access controls.
- Treat logs and retrieved documents as untrusted content.
- Preserve references to original evidence.
- Separate confirmed observations from model-generated conclusions.
- Require human authorization for potentially disruptive response actions.
- Maintain investigation traceability.

AI-generated reports are decision-support artifacts and should not automatically be treated as verified incident findings.

---

## Network Traffic Analysis

Open **Network Traffic Analysis** in the dashboard to choose an input method.

![Manual network-flow input in the dashboard](docs/network-traffic-analysis.jpg)

| Method | Workflow |
| --- | --- |
| CSV Upload | Connect with the local batch operator token and upload a prepared UTF-8 CSV. View the benign and predicted-attack counts, filter and page through persisted rows, follow linked alerts, and export results. |
| PCAP File Upload | Inspect an authorized Ethernet PCAP or single-interface PCAPNG. View packet counts and pseudonymized flows, and export the diagnostics. Predictions remain blocked pending feature parity. |
| Manual Input | Enter the required numbers in the searchable form or paste a complete JSON flow. **Load example flow** fills the form with a labeled CIC-IDS2017 benchmark record when the deployed schema matches. |
| API Integration | Read the deployed feature schema, inspect a JSON request, run the cURL or Python example, and open FastAPI’s OpenAPI documentation. |
| Live Monitoring | The backend reports that a collector is unavailable. For future integration, run an authorized collector separately, validate its flow extraction against the model schema, and forward prepared records through an authenticated gateway. |

The selected model is **XGBoost** with **78 features** and an attack threshold
of **0.5**. Use `GET /api/v1/model-info` for the deployed feature names, order,
threshold, and configured upload limits. CSV headers must match that order.
The default limits are 256 KiB and 500 data rows. Optional CSV labels and flow
metadata stay outside the model input. Manual input requires a finite number
for every feature. CSV blanks and explicit JSON `null` values on the external
API use the medians saved with the trained model. See the [CSV format and batch
API guide](docs/csv-batch-prediction.md).

CSV, manual, and external API submissions share feature preparation and one
XGBoost inference pipeline. PostgreSQL stores predictions and links them to
alerts and incidents through the existing rules. Migration
`0009_prediction_input_source` records `csv`, `manual`, or `api` based on the
server route. Older predictions keep a null source. Alert drill-down connects
to an investigation when an incident association exists. Confirm malicious
activity with independent evidence before acting on a model prediction.

### Start on macOS

Use Node.js 22.12 or newer, Python 3.13, Docker Desktop, and the project’s
trusted `models/selected_model.json` and `models/xgboost_model.joblib` artifacts.
Supply the model artifacts separately from Git. From the repo root,
after starting Docker Desktop:

```zsh
test -d .venv || python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
test -f .env || cp .env.example .env
docker compose up -d --wait postgres
python -m alembic upgrade head
export APP_ENV=development
export BATCH_PREDICTION_TOKEN="$(openssl rand -hex 32)"
printf '%s' "$BATCH_PREDICTION_TOKEN" | pbcopy
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8001 --no-proxy-headers
```

In a second terminal from the repo root:

```zsh
cd frontend
test -f .env || cp .env.example .env
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. Paste the copied token into **CSV Upload**. If
you configured a different database or API port, update the relevant local
environment file. Keep both development services on loopback. Deploy external
integrations behind an authenticated gateway with client-specific rate limits.
The backend applies a configurable shared submission limit per worker through
`PREDICTION_POSTS_PER_MINUTE` (120 by default).

### Call the API

From the repo root with the virtual environment active, send the cited
CIC-IDS2017 benchmark example to the same prediction pipeline:

```zsh
curl --fail-with-body http://127.0.0.1:8001/api/v1/model-info
python -c 'import json; flow = json.load(open("frontend/src/examples/benchmark-flow.json")); print(json.dumps({"features": flow["features"]}))' \
  | curl --fail-with-body http://127.0.0.1:8001/api/v1/predict \
      -H 'Content-Type: application/json' --data-binary @-
```

```python
import json
from pathlib import Path

import httpx

example = json.loads(Path("frontend/src/examples/benchmark-flow.json").read_text())
response = httpx.post(
    "http://127.0.0.1:8001/api/v1/predict",
    json={"features": example["features"]},
    timeout=15,
)
response.raise_for_status()
print(response.json())
```

Open `http://127.0.0.1:8001/docs` for request and response schemas. Predictions
return an ID, model name, classification, score, threshold, submission time,
source, and nullable alert ID. Use `GET /api/v1/predictions/{prediction_id}` to
retrieve a saved result. The example comes from the project’s prepared
CIC-IDS2017 test split. See the [dataset and paper citation](https://www.unb.ca/cic/datasets/ids-2017.html).

### Verify locally

```zsh
python -m pytest -q backend/tests
python -m alembic check
cd frontend
npm run lint
npm run format:check
npm run typecheck
npm test
npm run build
npx playwright install chromium
npm run test:e2e
```

Run the PostgreSQL-specific tests with `STEP9C_TEST_DATABASE_URL` pointing to a
disposable migrated database. The [dashboard test guide](docs/react-dashboard.md)
and [CSV test guide](docs/csv-batch-prediction.md) describe the browser fixtures
for live end-to-end verification.

The [PCAP diagnostics guide](docs/pcap-diagnostics.md) explains the compatibility
decision, capture formats, separate operator token, limits, routes, and tests.
Runtime SHAP and PCAP-based predictions remain unavailable. The
[development roadmap](docs/DEVELOPMENT_ROADMAP.md) tracks authenticated analyst
access, explanation support, and validated live flow collection.

---

## LangGraph Investigation

Run a bounded, source-referenced security investigation from the dashboard
using the existing local MCP tools. See the [architecture and setup guide](docs/langgraph-investigation.md).

---

## React Security Dashboard

The local React dashboard reads FastAPI predictions, alerts, incidents and
drift reports. See the [frontend setup, screenshot, and API guide](docs/react-dashboard.md).

---

## Local MCP Security Tools

The local stdio server exposes read-only incident, alert, and model tools.
See the [MCP setup and permissions guide](docs/mcp-security-tools.md).

---

## Network Behavior Drift Monitoring

The backend compares recent input distributions with a versioned training
reference using PSI and KS. See the [setup and API guide](docs/drift-monitoring.md)
and [development roadmap](docs/DEVELOPMENT_ROADMAP.md).

---

## 🔮 Future Enhancements

Potential future improvements include:

- Multiclass attack classification
- Real-time network event ingestion
- Advanced anomaly detection
- Additional threat intelligence providers
- Automated drift scheduling and a visual history dashboard
- Explainable AI techniques
- Security alert prioritization
- Automated investigation summaries
- SIEM platform integration
- Human feedback for model improvement
- Advanced multi-agent collaboration
- Production monitoring and observability

---

## 🎓 Learning Objectives

CyberAgent AI is designed to demonstrate practical experience across multiple engineering areas.

| Area | Skills |
|---|---|
| Machine Learning | Data preprocessing, classification, feature engineering, and model evaluation |
| Agentic AI | Stateful workflows, LLM tool use, and agent orchestration |
| MCP | Tool servers, clients, and external system integration |
| RAG | Embeddings, document retrieval, and knowledge-grounded generation |
| Cybersecurity | Intrusion detection, security alerts, and incident investigation |
| Backend Engineering | REST APIs, data validation, and database integration |
| Frontend Engineering | Interactive dashboards and data visualization |
| DevOps | Docker, environment configuration, testing, and deployment |

---

## 📌 Project Status

**CyberAgent AI is an active development project.**

The initial development environment and project structure have been established.

Current development is focused on the CSE-CIC-IDS2018 dataset exploration stage.

The machine learning detection engine, agentic investigation workflows, MCP tool servers, RAG integration, and frontend dashboard remain planned development components.

Documentation and results will be updated as the project progresses.

---

## 👨‍💻 Author

**Arrathikasarma Aravinthan**

AI/ML Engineering Enthusiast | Python Developer | Agentic AI & Cybersecurity

**GitHub:** [github.com/arrathikan](https://github.com/arrathikan)

**LinkedIn:** [Aravinthan Arrathikasarma](https://www.linkedin.com/in/aravinthan-arrathikasarma/)

---

## ⭐ Support the Project

If you find CyberAgent AI interesting, consider starring the repository.

Your support encourages continued development and improvement.

---

<p align="center">
  <strong>🛡️ CyberAgent AI</strong>
</p>

<p align="center">
  <em>Detect Intelligently. Investigate Systematically. Respond Responsibly.</em>
</p>
