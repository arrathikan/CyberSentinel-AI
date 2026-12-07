# 🛡️ CyberSentinel-AI

### AI-Powered Network Intrusion Detection & Intelligent Security Investigation Platform

**Machine Learning | Explainable AI | FastAPI | PostgreSQL | React | Agentic AI**

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue?logo=python)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?logo=fastapi)](https://fastapi.tiangolo.com/)
[![XGBoost](https://img.shields.io/badge/ML-XGBoost-orange)](https://xgboost.readthedocs.io/)
[![PostgreSQL](https://img.shields.io/badge/Database-PostgreSQL-4169E1?logo=postgresql)](https://www.postgresql.org/)
[![React](https://img.shields.io/badge/Frontend-React-61DAFB?logo=react)](https://react.dev/)
[![LangGraph](https://img.shields.io/badge/Agents-LangGraph-purple)](https://www.langchain.com/langgraph)

---

## 📌 Overview

**CyberSentinel-AI** is an AI-powered cybersecurity platform designed to detect suspicious network activity, support security investigations, and improve the visibility of potential network threats.

The project combines supervised machine learning, explainable AI, backend engineering, and a modular security monitoring architecture.

Its detection engine is built around an **XGBoost classifier trained on network-flow features from the CSE-CIC-IDS2018 dataset**. The model analyzes numerical traffic characteristics to classify network flows as benign or potentially malicious.

Beyond detection, the platform is being developed to support incident correlation, investigation timelines, model drift monitoring, tool-assisted security analysis, and human-supervised response workflows.

The long-term goal is to create an integrated platform that supports the security monitoring lifecycle:

**Traffic Analysis → Threat Detection → Explanation → Alert Management → Investigation → Human Review**

> **Project status:** The core ML model and single-record FastAPI prediction workflow have been developed and tested locally. Database, dashboard, explainability, agentic investigation, and additional traffic-input capabilities are part of the expanding platform and should be verified against the latest repository before being considered complete.

---

## 🎯 Problem Statement

Modern computer networks generate large volumes of traffic, making it difficult for security teams to identify potentially malicious activity efficiently.

Traditional rule-based detection systems can be valuable for known attack patterns, but maintaining detection rules and investigating large numbers of alerts can be challenging.

Machine learning offers another approach by learning patterns from historical network-flow data.

However, a standalone ML classifier is insufficient for a complete security monitoring workflow. Security analysts also need interpretable predictions, contextual evidence, incident history, and efficient investigation tools.

**CyberSentinel-AI aims to address these challenges through an integrated AI-driven security analysis architecture.**

---

## ✨ Key Capabilities

### 1. Machine Learning-Based Intrusion Detection

- Network-flow classification using XGBoost.
- Comparison with a Random Forest baseline.
- Feature-based detection using the CSE-CIC-IDS2018 dataset.
- Reusable preprocessing and inference services.
- Model selection and saved model artifacts.
- FastAPI endpoints for network-flow predictions.

### 2. Explainable AI — SHAP

Designed to make model predictions more interpretable by identifying which network-flow features contribute to a particular classification.

Planned or repository-dependent capabilities include:

- Feature contribution analysis.
- Positive and negative feature effects.
- Prediction-specific explanations.
- Visual explanations in the security dashboard.

### 3. Security Alert Management

The platform architecture supports extending ML predictions into structured security alerts.

Intended capabilities include:

- Alert generation from suspicious predictions.
- Alert severity and status tracking.
- Prediction-to-alert traceability.
- Alert filtering and investigation workflows.
- Persistent alert history.

### 4. Intelligent Incident Correlation

Related alerts can be grouped into incidents when supported by sufficient evidence.

The intended correlation approach considers:

- Related network indicators.
- Time proximity.
- Shared source or destination context.
- Existing incident relationships.
- Configurable correlation rules.

### 5. Investigation Timeline

An evidence-based investigation timeline is designed to preserve:

- Relevant security events.
- Event timestamps.
- Supporting evidence references.
- Incident status changes.
- Investigation findings.
- Analyst activity and audit history.

### 6. Model Drift Monitoring

The monitoring architecture includes plans for detecting changes in incoming network traffic compared with the model's training reference distribution.

Potential statistical methods include:

- Population Stability Index (PSI).
- Kolmogorov–Smirnov (KS) testing.
- Feature distribution comparisons.
- Historical drift reports.

Data drift indicates a change in input distributions, not necessarily reduced prediction accuracy or malicious traffic.

### 7. MCP-Based Security Tools

The Model Context Protocol (MCP) integration is intended to provide structured, permission-controlled access to security information.

Examples include:

- Retrieving alerts.
- Reading incident records.
- Accessing investigation timelines.
- Querying authorized network log sources.
- Retrieving model and monitoring metadata.

### 8. LangGraph Security Investigation

The planned LangGraph workflow coordinates investigation stages such as:

1. Alert triage.
2. Evidence collection.
3. Incident correlation.
4. Security analysis.
5. Investigation report generation.
6. Human review.

The architecture emphasizes evidence-backed findings, bounded execution, and controlled tool access.

### 9. Interactive Security Dashboard

The React dashboard is designed to provide a central interface for:

- Security overview.
- ML predictions.
- Alert management.
- Incident tracking.
- SHAP explanations.
- Investigation history.
- Model drift monitoring.
- Security tool status.

---

## 🏗️ System Architecture

The target architecture separates data ingestion, machine learning, security operations, and investigation orchestration.

```text
                  NETWORK TRAFFIC INPUT
                           |
          +----------------+----------------+
          |                |                |
       CSV Upload      Manual Input     External API
          |                |                |
          +----------------+----------------+
                           |
                   Live Flow Collector
                     (Future Support)
                           |
                           v
                INPUT VALIDATION LAYER
                           |
                           v
              FEATURE PREPROCESSING
                           |
                           v
                 XGBOOST ML MODEL
                           |
                 +---------+---------+
                 |                   |
                 v                   v
           Prediction          SHAP Explanation
                 |
                 v
          POSTGRESQL DATABASE
                 |
                 v
            SECURITY ALERTS
                 |
                 v
          INCIDENT CORRELATION
                 |
                 v
           LANGGRAPH WORKFLOW
                 |
                 v
             MCP TOOLS
                 |
          +------+------+------+
          |             |      |
       Incident       Logs   Evidence
        History               Records
          |             |      |
          +------+------+------+
                 |
                 v
        INVESTIGATION REPORT
                 |
                 v
          HUMAN REVIEW
                 |
                 v
          REACT DASHBOARD
```

*The diagram represents the intended integrated architecture. Availability of individual components depends on the current implementation.*

---

## 🧠 Machine Learning Pipeline

### Dataset

The detection model is developed using the **CSE-CIC-IDS2018** cybersecurity dataset.

The dataset contains network traffic features and associated traffic labels for benign and attack-related activity.

Dataset reference:

[Canadian Institute for Cybersecurity — IDS 2018](https://www.unb.ca/cic/datasets/ids-2018.html)

### Preprocessing

The ML preparation workflow includes:

- Loading network-flow records.
- Data validation and cleaning.
- Handling missing or invalid numerical values.
- Preparing numerical feature columns.
- Separating features and target labels.
- Creating training, validation, and test partitions.
- Maintaining a consistent model input schema.

### Model Training

Two supervised learning approaches were evaluated during development:

| Model | Purpose |
|---|---|
| Random Forest | Baseline tree-ensemble classifier |
| XGBoost | Selected intrusion detection classifier |

The selected model is saved as an artifact and loaded by the prediction backend.

### Model Input

The trained model expects **78 numerical network-flow features**, according to the established model configuration.

Typical network-flow characteristics include:

- Flow duration.
- Packet counts.
- Packet lengths.
- Forward and backward traffic statistics.
- Packet inter-arrival timing.
- TCP-related statistics.
- Flow activity characteristics.

The exact input columns, units, and ordering must match the saved model's training schema.

### Model Output

For each compatible network-flow record, the inference layer produces a classification:

- **Benign:** The model classifies the flow as normal traffic.
- **Attack:** The model classifies the flow as potentially malicious.

Where supported, the API also returns an attack score, model information, and decision threshold.

A model prediction is not proof of an actual security incident.

---

## 📥 Network Traffic Input Methods

CyberSentinel-AI is designed around a flexible input selection interface.

| Input Method | Description |
|---|---|
| CSV Upload | Upload compatible network-flow records for batch classification |
| Manual Input | Enter the required numerical model features |
| API Integration | Submit structured prediction requests from external applications |
| Live Monitoring | Inspect authorized live traffic through a local passive collector. XGBoost scoring is blocked pending historical feature parity. |

See the [live monitoring guide](docs/live-monitoring.md) for configuration, permissions, and verification.

### Additional Input Capability: PCAP Analysis

PCAP and PCAPNG analysis is included in the development roadmap.

Raw packet captures cannot be passed directly to the current XGBoost model.

They must first be converted into compatible network-flow features.

A valid extraction pipeline must preserve the feature definitions, units, directionality, and timeout behavior expected by the trained model.

---

## 🛠️ Technology Stack

| Layer | Technology | Responsibility |
|---|---|---|
| Programming | Python | ML development and backend |
| Machine Learning | XGBoost, Scikit-learn | Intrusion detection |
| Data Processing | Pandas, NumPy | Feature preparation |
| Backend | FastAPI | Prediction and security APIs |
| Validation | Pydantic | Request and response validation |
| Database | PostgreSQL | Persistent security records |
| ORM | SQLAlchemy | Database interaction |
| Database Driver | Psycopg | PostgreSQL connectivity |
| Migrations | Alembic | Database schema management |
| Explainable AI | SHAP | Model interpretability |
| Agent Orchestration | LangGraph | Multi-step investigation |
| Tool Integration | MCP | Controlled security tool access |
| Frontend | React, TypeScript, Vite | Monitoring interface |
| Visualization | Recharts | Dashboard charts |
| Infrastructure | Docker | Reproducible local services |
| Version Control | Git, GitHub | Collaboration and development |

Some technologies above are part of the target architecture and may not yet be present in the latest checked-in implementation.

---

## 📁 Project Organization

The following represents the intended modular organization. Refer to the repository for the exact current file structure.

```text
CyberSentinel-AI/
│
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── database/
│   │   ├── ml/
│   │   ├── services/
│   │   ├── agents/
│   │   └── main.py
│   │
│   └── mcp_servers/
│
├── frontend/
│   ├── src/
│   │   ├── api/
│   │   ├── components/
│   │   ├── pages/
│   │   └── App.tsx
│   └── package.json
│
├── ml_training/
│   └── scripts/
│
├── models/
│   ├── selected_model.json
│   └── ...
│
├── data/
│   └── processed/
│
├── reports/
│
├── tests/
│
├── .gitignore
├── README.md
└── requirements.txt
```

---

## 🚀 Getting Started

### Prerequisites

- Python and pip.
- Git.
- A Python virtual environment.
- Saved ML model artifacts.
- Compatible network-flow input data.
- Docker Desktop for containerized services.
- Node.js and npm if the React frontend is available.

### 1. Clone the Repository

```bash
git clone https://github.com/arrathikan/CyberSentinel-AI.git
cd CyberSentinel-AI
```

### 2. Create a Virtual Environment

On macOS or Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Python Dependencies

If the repository provides `requirements.txt`:

```bash
python -m pip install -r requirements.txt
```

Use the project's actual dependency management configuration if it differs.

### 4. Configure Environment Variables

Copy the repository's environment example if one exists:

```bash
cp .env.example .env
```

Configure the required settings using your local development credentials.

Typical database configuration:

```dotenv
DATABASE_URL=postgresql+psycopg://YOUR_USER:YOUR_PASSWORD@127.0.0.1:5433/YOUR_DATABASE
```

Never commit `.env`, database passwords, API tokens, or other secrets.

### 5. Start the Database

If PostgreSQL is defined in your Docker Compose configuration:

```bash
docker compose up -d postgres
```

Verify the actual Compose service name and local port in your project configuration.

### 6. Start FastAPI

From the repository root, using the established backend module:

```bash
python -m uvicorn backend.app.main:app \
  --host 127.0.0.1 \
  --port 8001
```

Local API documentation:

**http://127.0.0.1:8001/docs**

### 7. Start the React Dashboard

If the frontend is implemented:

```bash
cd frontend
npm install
npm run dev
```

Vite commonly uses:

**http://localhost:5173**

Check the actual development-server output for the correct URL.

---

## 🔌 API Overview

The core prediction interface is exposed through FastAPI.

### Single Network-Flow Prediction

```http
POST /api/v1/predict
```

Example request structure:

```json
{
  "features": {
    "FEATURE_NAME_1": 100,
    "FEATURE_NAME_2": 20
  }
}
```

**Note:** This is a structural illustration, not a complete valid prediction request. The actual request must include all features required by the model and follow the API's current Pydantic schema.

### Model Information

```http
GET /api/v1/model-info
```

### Health Check

```http
GET /health
```

Additional APIs may be provided for:

- Batch predictions.
- CSV upload.
- PCAP analysis.
- Security alerts.
- Incident management.
- Investigation reports.
- Drift monitoring.
- MCP integrations.

Consult the running FastAPI OpenAPI documentation for the authoritative list of implemented endpoints.

---

## 🔍 Security Investigation Workflow

The expanded investigation architecture follows six stages.

**1. Detection**

XGBoost classifies incoming network-flow records.

**2. Explanation**

SHAP identifies model features contributing to predictions where explainability is available.

**3. Alert Management**

Suspicious predictions can be recorded as security alerts.

**4. Incident Correlation**

Related security alerts can be grouped using available contextual evidence.

**5. Investigation**

LangGraph coordinates controlled evidence gathering through authorized MCP tools.

**6. Human Review**

An analyst reviews the available findings before any consequential defensive response.

The system is designed to preserve evidence provenance and avoid unsupported conclusions.

---

## 🧪 Testing and Validation

CyberSentinel-AI is designed to use automated testing for its ML and backend components.

Important validation areas include:

- Model loading.
- Prediction accuracy and consistency.
- Feature schema validation.
- Malformed API requests.
- CSV batch inference.
- Database persistence.
- Alert generation.
- Investigation workflow behavior.
- MCP tool permissions.
- Frontend integration.
- Feature extraction compatibility.
- Model drift monitoring.

Run the existing automated tests using the repository's documented test commands.

For projects using Pytest:

```bash
python -m pytest -v
```

A complete evaluation should include classification metrics and tests on data not used for training or model selection.

Important metrics include:

- Precision.
- Recall.
- F1-score.
- Confusion matrix.
- False positive rate.
- False negative rate.
- Inference latency.

Cross-day and real-network evaluations are important future validation steps because benchmark performance does not automatically translate into production performance.

---

## 🗺️ Development Roadmap

The roadmap is organized into core development and advanced platform capabilities.

| Feature | Development Status |
|---|---|
| Dataset preprocessing | Developed |
| Random Forest baseline | Developed |
| XGBoost model training and selection | Developed |
| FastAPI single-record inference | Developed and locally tested |
| PostgreSQL persistence | Verification required |
| SHAP explainability | Verification required |
| Intelligent alert grouping | Verification required |
| Investigation timeline | Verification required |
| Model drift monitoring | Verification required |
| MCP security tools | Verification required |
| React security dashboard | Verification required |
| LangGraph investigation workflow | Verification required |
| CSV upload and batch detection | Verification required |
| Multi-input selection interface | Verification required |
| PCAP file analysis | Verification required |
| Live network monitoring | Passive diagnostics implemented. Successful live capture and ML scoring still need verification. |
| External threat intelligence | Analyst-authorized public IP and domain reputation with linked investigation evidence. See the [threat intelligence setup guide](docs/threat-intelligence.md). |
| Security knowledge graph | Planned |
| Human-approved response simulation | Planned |
| Production deployment and hardening | Planned |

*The roadmap intentionally distinguishes previously verified functionality from features whose implementation must be confirmed in the latest repository.*

---

## 🔐 Security Considerations

CyberSentinel-AI is intended for defensive security research, education, and authorized network monitoring.

The project follows these design principles:

- Process only network data that users are authorized to analyze.
- Avoid automatically executing destructive security actions.
- Use least-privilege access for databases and security tools.
- Validate untrusted API requests, CSV files, and packet captures.
- Protect credentials and sensitive network metadata.
- Preserve evidence integrity and traceability.
- Restrict access to security investigation operations.
- Require human approval for consequential response actions.
- Never treat machine learning output as definitive proof of an attack.

**CyberSentinel-AI is a research and development project and should not be considered a fully validated replacement for an enterprise intrusion detection or incident response platform.**

---

## 🌟 Project Goals

The project aims to demonstrate practical skills in:

- Machine learning model development.
- Network intrusion detection.
- Feature engineering and preprocessing.
- Explainable artificial intelligence.
- REST API development.
- Relational database integration.
- MLOps and monitoring.
- Security incident correlation.
- Agentic AI workflow design.
- MCP tool integration.
- Full-stack application development.
- Cybersecurity system architecture.

The long-term objective is to build a modular, interpretable, and extensible AI-assisted security operations platform.

---

## 🤝 Contributions

Contributions, bug reports, feature suggestions, and technical feedback are welcome.

A typical contribution workflow is:

1. Fork the repository.
2. Create a descriptive feature branch.
3. Implement the improvement.
4. Add appropriate tests.
5. Submit a pull request with a clear description.

Contributions should preserve existing ML behavior, avoid introducing security vulnerabilities, and include reproducible verification steps.

---

## 👨‍💻 Author

**Aravinthan Arrathikasarma**

AI Undergraduate — University of Moratuwa, Sri Lanka

Interested in Machine Learning, Agentic AI, Backend Engineering, MLOps, and Cybersecurity.

**GitHub:** https://github.com/arrathikan

**LinkedIn:** https://www.linkedin.com/in/aravinthan-arrathikasarma/

---

## 📄 License

Check the repository's `LICENSE` file for applicable licensing terms. No license should be assumed unless one has been explicitly added.

---

**CyberSentinel-AI — From Network Traffic Detection to Evidence-Based Security Investigation.**
