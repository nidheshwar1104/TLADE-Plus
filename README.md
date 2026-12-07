# 🛡️ TLADE+

### Intelligent Adaptive Encryption Using Reinforcement Learning for Secure Cloud Services

![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python)
![Flask](https://img.shields.io/badge/Flask-Web-black?logo=flask)
![ML](https://img.shields.io/badge/ML-Decision%20Tree-orange)
![RL](https://img.shields.io/badge/RL-Q--Learning-red)
![IPFS](https://img.shields.io/badge/Storage-IPFS-65C2CB?logo=ipfs)
![SQLite](https://img.shields.io/badge/Database-SQLite-blue?logo=sqlite)
![Encryption](https://img.shields.io/badge/Encryption-AEAD-green)
![Status](https://img.shields.io/badge/Status-Research%20Prototype-yellow)

## Overview

TLADE+ is a threat-aware adaptive encryption research prototype combining Decision Tree classification, reinforcement learning, authenticated encryption and decentralized storage. It explores the trade-offs between application security policies and computational performance.

Built to showcase:

- **AI + Cybersecurity:** Decision Tree classification and Q-Learning.
- **Adaptive encryption:** Context-aware selection of authenticated encryption profiles.
- **Threat assessment:** File characteristics, system utilization, network latency and risk indicators.
- **Decentralized storage:** Encrypted content stored through IPFS.
- **Authentication:** bcrypt password hashing, email OTP and failed-login tracking.
- **Performance analytics:** Encryption/decryption timing, throughput, overhead and reward tracking.
- **Web dashboard:** Flask and Jinja2 interfaces.

## Architecture

```text
TLADE-Plus/
├── main.py                 # Flask application and encryption pipeline
├── rl_agent.py             # Q-learning policy and reward engine
├── templates/
│   ├── base.html
│   ├── home.html
│   ├── login.html
│   ├── register.html
│   ├── verify_otp.html
│   ├── dashboard.html
│   ├── upload.html
│   ├── history.html
│   └── view_file.html
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

Runtime data excluded from version control includes users.db, dataset.csv, q_table.json, performance_metrics.csv, uploads/, temp.enc and .env.

## Pipeline Flow

```mermaid
flowchart TD
 A[Registration and login] --> B[File upload]
 B --> C[Context and feature extraction]
 C --> D[Decision Tree recommendation]
 D --> E[Q-learning policy and security floor]
 E --> F[Authenticated encryption]
 F --> G[Performance evaluation]
 G --> H[IPFS storage]
 G --> I[Reward and Q-table update]
 I -.-> E
 H --> J[CID and SQLite metadata]
 J --> K[Dashboard and retrieval]
```

## Adaptive Encryption Engine

| Profile | Algorithm | Key size | Intended policy |
|---|---|---|---|
| LOW | AES-128-EAX | 128 bits | Lower-risk workloads |
| MEDIUM | AES-256-GCM | 256 bits | Intermediate-risk workloads |
| HIGH | XSalsa20-Poly1305 | 256 bits | Sensitive or high-threat workloads |

AES is implemented using PyCryptodome. The HIGH profile uses PyNaCl SecretBox, which implements XSalsa20-Poly1305 despite legacy XChaCha function names in the source. All three profiles provide authenticated encryption. The labels are application policy categories, not a universal ranking of cryptographic strength.

## Machine Learning

The DecisionTreeClassifier generates an initial encryption recommendation using contextual features including a role indicator, sensitivity, file size, latency and threat. It starts with a small predefined dataset and supports retraining from recorded observations once sufficient valid samples and distinct labels are available. The current role indicator is simulated and must not be treated as a trusted authorization signal.

## Reinforcement Learning

The agent in rl_agent.py uses a discrete state:

```text
State = (sensitivity, file_size_category, latency_category,
         cpu_category, threat)
Actions = [LOW, MEDIUM, HIGH]
```

| Parameter | Value |
|---|---:|
| Learning rate (alpha) | 0.15 |
| Discount factor (gamma) | 0.90 |
| Exploration probability (epsilon) | 0.15 |

Q-learning update:

```text
Q(s,a) ← Q(s,a) + α[R + γ max Q(s',a') − Q(s,a)]
```

The future-value term is zero when no next state is provided.

### Reward System

Base reward = -10 × encryption time in seconds.

| Condition | Adjustment |
|---|---:|
| High sensitivity + HIGH | +5 |
| High sensitivity + MEDIUM | -30 |
| High sensitivity + LOW | -100 |
| High threat + HIGH | +5 |
| High threat + LOW | -100 |
| Low sensitivity and threat + LOW | +2 |
| Low sensitivity and threat + HIGH | -1 |

Applicable adjustments are combined. The policy excludes LOW when sensitivity or threat reaches the highest category. Q-values persist in q_table.json.

## Threat Assessment

Contextual heuristics include failed login attempts, IP address, CPU utilization, file characteristics and time of access. These are experimental signals, not a substitute for enterprise threat detection.

## IPFS Integration

```text
Original file → Authenticated encryption → IPFS → CID → SQLite
CID → IPFS gateway → Ciphertext → Associated key → Verified decryption
```

IPFS provides content addressing, not confidentiality or guaranteed permanent availability. Encryption, key protection and pinning remain essential.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Frontend | HTML, CSS, Jinja2 |
| Machine learning | Scikit-learn |
| Reinforcement learning | Q-learning |
| Data processing | Pandas, NumPy |
| Cryptography | PyCryptodome, PyNaCl |
| Password hashing | bcrypt |
| Database | SQLite |
| Distributed storage | IPFS / Kubo |
| Monitoring | psutil |
| Email | SMTP |
| Configuration | python-dotenv |

## Quick Start

### Prerequisites

Python 3.12 recommended, Git, IPFS Desktop or Kubo, and SMTP credentials for email OTP. Use synthetic demonstration files only.

### Step 1 — Clone the repository

```bash
git clone https://github.com/nidheshwar1104/TLADE-Plus.git
cd TLADE-Plus
```

### Step 2 — Create and activate a virtual environment

```bash
python -m venv .venv
```

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Linux/macOS:

```bash
source .venv/bin/activate
```

### Step 3 — Install dependencies

```bash
python -m pip install -r requirements.txt
```

The pinned requirements were exported from Windows and include development packages. If platform-specific packages fail, use the minimal dependency set:

```bash
python -m pip install flask flask-bcrypt psutil pandas numpy scikit-learn pycryptodome pynacl requests python-dotenv speedtest-cli
```

### Step 4 — Configure environment

Windows:

```powershell
Copy-Item .env.example .env
```

Linux/macOS:

```bash
cp .env.example .env
```

Generate a private Flask secret:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Set the generated value in .env. For email OTP, configure your own Gmail sender and app password privately. Never commit .env.

### Step 5 — Install and start IPFS

Install [IPFS Desktop](https://docs.ipfs.tech/install/ipfs-desktop/) or Kubo. Launch IPFS Desktop or run:

```bash
ipfs daemon
```

Verify connectivity:

```bash
curl -X POST http://127.0.0.1:5001/api/v0/version
```

Use curl.exe on Windows PowerShell. Keep the IPFS API private.

### Step 6 — Database initialization

**Current limitation:** The SQLite initializer does not yet create every required field and table. A fresh clone requires schema migrations for the email column, failed-login tracking and file-sharing tables before full registration/login functionality is available. Do not copy real user databases into a demo environment.

### Step 7 — Run the application

```bash
python main.py
```

### Step 8 — Open the dashboard

Visit http://127.0.0.1:5000 in your browser. The landing page can be accessed locally; full authenticated functionality depends on the database migrations, IPFS and email configuration described above.

## Web Dashboard

- Registration and login with email OTP.
- Role-dependent dashboard and encryption-profile statistics.
- File upload, adaptive encryption and IPFS storage.
- File history, CID metadata and authenticated decryption.

## Performance Evaluation

Measurements are recorded in performance_metrics.csv.

| Metric | Description |
|---|---|
| Encryption time | Time required to encrypt a file |
| Decryption time | Time required to verify and decrypt |
| Throughput | File size in MiB divided by encryption seconds |
| Storage overhead | Ciphertext size minus original size |
| CPU utilization | System processing utilization |
| IPFS upload time | Storage operation duration |
| RL reward | Feedback for policy learning |
| Selected profile | Final encryption action |

Results depend on hardware, workload, system load and network conditions. No universal performance improvement is claimed.

## Security Design

| Concern | Current implementation |
|---|---|
| Password storage | bcrypt |
| Confidentiality and integrity | Authenticated encryption |
| Secret configuration | Environment variables |
| OTP generation | Python secrets |
| Authentication failures | Failed-login tracking |
| File retrieval | Login and ownership checks |
| Debug exposure | Debug mode disabled |
| Adaptive policy | RL security floor |

### Known limitations

This is a research prototype, not a production-ready security product. Pending work includes server-side OTP storage with expiry and attempt limits, complete authorization for sharing, privileged role restrictions, CSRF protection, upload filename validation, isolated temporary files, managed encryption keys, database migrations and security testing.

## Configuration

| Variable | Default | Description |
|---|---|---|
| FLASK_SECRET_KEY | Required | Session-signing secret |
| MAIL_USERNAME | Empty | SMTP sender |
| MAIL_PASSWORD | Empty | SMTP app password |
| IPFS_API_URL | http://127.0.0.1:5001 | Private IPFS API |
| IPFS_GATEWAY_URL | http://127.0.0.1:8080 | IPFS gateway |
| FLASK_DEBUG | 0 | Debug setting |

```ini
FLASK_SECRET_KEY=your_generated_random_secret
MAIL_USERNAME=
MAIL_PASSWORD=
IPFS_API_URL=http://127.0.0.1:5001
IPFS_GATEWAY_URL=http://127.0.0.1:8080
FLASK_DEBUG=0
```

Email credentials are not required to clone or publish the source, but are needed for the current OTP login flow.

## Research Applications

Cloud data protection, secure document management, distributed encrypted storage, context-aware cybersecurity, healthcare security research using synthetic data, and resource-aware cryptographic policy optimization.

## Scaling to Enterprise

| Area | Future recommendation |
|---|---|
| Database | PostgreSQL and migrations |
| Key management | Managed KMS or HashiCorp Vault |
| Authentication | OpenID Connect and MFA |
| Authorization | Centralized RBAC |
| Storage | Private IPFS and managed pinning |
| Task processing | Celery and Redis |
| Deployment | Docker, production WSGI and HTTPS |
| Monitoring | Prometheus and Grafana |
| Security monitoring | Wazuh or Splunk |
| CI/CD | GitHub Actions and automated security tests |

## Future Enhancements

- [ ] Secure server-side OTP
- [ ] Complete database initialization
- [ ] Authorization and upload hardening
- [ ] Cloud deployment
- [ ] REST API
- [ ] Managed cryptographic keys
- [ ] Docker containerization
- [ ] Automated security tests
- [ ] Advanced RL experiments
- [ ] Real-time performance visualization

## Sustainable Development Goals

- SDG 9 — Industry, Innovation and Infrastructure
- SDG 16 — Peace, Justice and Strong Institutions
- SDG 17 — Partnerships for the Goals

## Disclaimer

For academic research, education and controlled demonstrations only. This prototype has not undergone an independent production security audit. Do not use it with real medical, financial or other sensitive data without appropriate validation and compliance assessment.

## License

A formal software license has not yet been specified.

## Developer

**Nidheshwar P** — [GitHub](https://github.com/nidheshwar1104)

**TLADE+ — Intelligence-driven adaptive encryption for secure cloud services.**

⭐ Star this repository if you find the research useful.
