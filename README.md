# 🛡️ QRShield
### QR Code & URL Threat Detection Platform

**Live Demo:** https://qr-shield-theta.vercel.app/


**Scan Smart. Detect Threats. Stay Protected.**

QRShield is a web-based cybersecurity platform designed to identify potential threats hidden inside QR codes and suspicious URLs. It focuses on detecting QR-based phishing (Quishing), suspicious web links, and potentially fraudulent payment-related QR content through structured static analysis.

Built as an individual university Software Engineering project, QRShield aims to make QR security analysis more accessible to everyday users through an intuitive, responsive, and security-focused web interface.

---

## 📌 Table of Contents

- [Overview](#-overview)
- [The Problem](#-the-problem)
- [Key Features](#-key-features)
- [How QRShield Works](#-how-qrshield-works)
- [Risk Detection Methodology](#-risk-detection-methodology)
- [Supported QR Content](#-supported-qr-content)
- [Technology Stack](#-technology-stack)
- [System Architecture](#-system-architecture)
- [Security and Privacy](#-security-and-privacy)
- [Database Design](#-database-design)
- [Project Structure](#-project-structure)
- [Installation and Setup](#-installation-and-setup)
- [Running the Application](#-running-the-application)
- [Testing and Evaluation](#-testing-and-evaluation)
- [API Documentation](#-api-documentation)
- [Limitations](#-limitations)
- [Future Enhancements](#-future-enhancements)
- [Disclaimer](#-disclaimer)

---

## 🔍 Overview

QR codes are widely used for digital payments, website navigation, authentication, information sharing, and everyday transactions. However, malicious actors can exploit this convenience by embedding deceptive URLs and phishing destinations inside QR codes.

This technique is commonly known as **Quishing (QR Code Phishing)**.

QRShield addresses this security challenge by providing a platform that:

- Decodes QR codes and extracts their embedded content.
- Examines URLs for suspicious patterns and characteristics.
- Identifies potentially dangerous payment-related and login-related indicators.
- Calculates a risk score using a configurable rule-based detection engine.
- Presents understandable security analysis results.
- Maintains scan records for authenticated users.
- Provides reporting and administrative management functionality.

QRShield is designed for general users rather than being limited to a specific institution or organization.

---

## ⚠️ The Problem

Traditional security awareness often focuses on suspicious links received through emails, messages, and websites.

However, QR codes introduce an additional challenge: users cannot easily inspect the destination URL before scanning.

Potential risks include:

- Fake payment QR codes.
- QR codes redirecting users to phishing websites.
- Deceptive login and verification pages.
- Suspicious URLs using raw IP addresses.
- Unencrypted HTTP destinations.
- Urgent payment and account-confirmation messages.

QRShield provides an additional layer of security awareness by analyzing the content extracted from QR codes before users decide what to do next.

---

## 🚀 Key Features

### 1. QR Code Security Scanner
- Upload QR code images for analysis.
- Decode embedded QR content using OpenCV.
- Extract URLs and other supported content.
- Analyze decoded content using the detection engine.
- Display structured scan results.

### 2. Manual URL Security Checker
- Submit URLs manually for security analysis.
- Detect suspicious URL structures.
- Identify raw IP-based destinations.
- Examine insecure HTTP connections.
- Detect suspicious login, payment, and verification-related keywords.

### 3. Rule-Based Threat Detection
QRShield uses a configurable rule-based detection engine.

The engine evaluates multiple URL characteristics and assigns risk points according to predefined security rules.

Each triggered rule contributes to the overall risk score.

### 4. Risk Assessment
Analysis results include:

- Overall risk score.
- Risk classification.
- Triggered detection rules.
- Relevant URL characteristics.
- Security recommendations.

### 5. User Authentication
- User registration.
- Secure login.
- Password hashing.
- Session-based authentication.
- Role-based access control.

### 6. Scan History
- Save scan records in the database.
- View previous scans.
- Access individual scan results.
- Maintain user-specific scan histories.

### 7. Threat Reporting
- Submit suspicious threat reports.
- Manage reported threats through administrative workflows.
- Support approval and verification of reported threats.

### 8. Administrative Dashboard
- Administrative access controls.
- Threat report management.
- Verified threat management.
- Dashboard visualizations using Chart.js.

### 9. Responsive User Interface
- Modern cybersecurity-focused interface.
- Responsive layouts for desktop and mobile devices.
- Light and dark theme support.
- Interactive user interface components.

---

## ⚙️ How QRShield Works

The platform follows a structured analysis workflow.

1. The user uploads a QR code or enters a URL.
2. QR content is decoded when an image is submitted.
3. The extracted content is parsed.
4. Supported URL content is passed to the static analysis engine.
5. Detection rules evaluate suspicious characteristics.
6. Risk points are calculated.
7. A risk classification and analysis result are generated.
8. Authenticated users can access their saved scan history.

### Detection Workflow

```mermaid
flowchart TD
    A[User Input] --> B{Input Type}
    B -->|QR Image| C[QR Code Decoder]
    B -->|Manual URL| D[URL Parser]
    C --> E[Content Extraction]
    E --> D
    D --> F[Static Analysis Engine]
    F --> G[Rule Evaluation]
    G --> H[Risk Score Calculation]
    H --> I[Risk Classification]
    I --> J[Display Security Results]
    J --> K[Save Scan History]
```

---

## 🎯 Risk Detection Methodology

QRShield uses static, rule-based analysis rather than relying on machine learning predictions.

The detection engine evaluates characteristics such as:

| Detection Indicator | Purpose |
|---|---|
| Raw IP Address | Identifies URLs using IP addresses instead of domain names |
| HTTP Protocol | Identifies connections without HTTPS encryption |
| Suspicious Keywords | Examines login, verify, payment, confirm, and urgent-related patterns |
| URL Structure | Evaluates potentially suspicious URL characteristics |

### Risk Score Calculation

Each triggered rule contributes a predefined number of risk points.

**Conceptual calculation:**

`Total Risk Score = Sum of Triggered Rule Scores`

The final score is evaluated against configurable risk thresholds.

The platform provides risk classifications such as:

- 🟢 Low Risk
- 🟡 Medium Risk
- 🔴 High Risk

The risk score is an indicator generated by QRShield's detection rules. It is not a guarantee that a URL is safe or malicious.

---

## 📦 Supported QR Content

QRShield includes content parsing support for:

| Content Type | Purpose |
|---|---|
| URL | Website and web destination analysis |
| Wi-Fi | Wi-Fi configuration content parsing |
| EMVCo / LANKAQR | Payment-related QR content parsing |
| Plain Text | General QR text extraction |

The security analysis capabilities depend on the extracted content type. Not every QR payload represents a website URL.

---

## 💻 Technology Stack

### Frontend
- HTML5
- CSS3
- JavaScript
- Bootstrap 5
- Chart.js

### Backend
- Python
- Flask
- Flask-Login
- Flask-SQLAlchemy
- OpenCV

### Database
- PostgreSQL
- Supabase

### Security and Development
- Werkzeug Password Hashing
- CSRF Protection
- Role-Based Access Control (RBAC)
- Rate Limiting
- Environment-Based Configuration
- Pytest

---

## 🏗️ System Architecture

QRShield follows a layered architecture that separates the user interface, application logic, database operations, and evaluation components.

### Frontend Layer
Responsible for user interaction, QR image uploads, manual URL submission, scan results, authentication pages, and dashboard visualizations.

### Backend Layer
Responsible for authentication, QR decoding, content parsing, static threat analysis, risk scoring, report management, and API processing.

### Database Layer
Stores user accounts, scan records, reports, and verified threat information using PostgreSQL.

### Evaluation Layer
Provides evaluation datasets, metric calculation scripts, and QR decoding test generation utilities.

---

## 🔐 Security and Privacy

Security is an important design consideration in QRShield.

Implemented security-related mechanisms include:

- Password hashing instead of plaintext password storage.
- CSRF protection.
- Role-based access control.
- Rate-limiting utilities.
- User-specific scan history.
- Database Row-Level Security (RLS) configuration.
- Environment-based secret management.
- Masking of sensitive Wi-Fi password information in API output.

**URL Safety:** QRShield performs static analysis. It does not open submitted URLs, fetch remote website content, perform DNS resolution, or automatically follow redirects as part of its core URL analysis.

---

## 🗄️ Database Design

QRShield uses Supabase PostgreSQL for persistent data storage.

The database schema supports the following major entities:

- Users
- Scans
- Threat Reports
- Verified Threats

Database schema and setup instructions are available in the `database/` directory.

---

## 📁 Project Structure

```text
QRShield/
│
├── backend/
│   ├── app/
│   │   ├── models/
│   │   ├── routes/
│   │   ├── rules/
│   │   ├── services/
│   │   └── utils/
│   │
│   ├── tests/
│   ├── config.py
│   ├── requirements.txt
│   └── run.py
│
├── database/
│   ├── schema.sql
│   ├── seed.sql
│   └── README.md
│
├── docs/
│   ├── api.md
│   ├── api-compliance.md
│   ├── comparison.md
│   └── postman_collection.json
│
├── evaluation/
│   ├── collect_dataset.py
│   ├── dataset.csv
│   ├── evaluate.py
│   ├── generate_qr_tests.py
│   └── README.md
│
├── frontend/
│   ├── css/
│   ├── js/
│   ├── pages/
│   └── index.html
│
├── .gitignore
└── README.md
```

---

## 🛠️ Installation and Setup

### Prerequisites

Ensure the following are installed:

- Python 3.10 or later (a compatible version is required for the project dependencies).
- Git.
- Visual Studio Code (recommended).
- A Supabase account.

### 1. Clone the Repository

```bash
git clone https://github.com/imashanibandara/QRShield.git
cd QRShield
```

### 2. Configure the Database

1. Create a Supabase project.
2. Open the Supabase SQL Editor.
3. Execute the SQL script from `database/schema.sql`.
4. Configure your PostgreSQL connection string.

Refer to `database/README.md` for additional database setup instructions.

### 3. Create a Virtual Environment

```bash
cd backend
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Configure Environment Variables

Create a `.env` file in the project root directory.

Add your own configuration values:

```env
SECRET_KEY=your_generated_secret_key
DATABASE_URL=your_supabase_postgresql_connection_string
```

Never upload your real `.env` file, database password, or secret keys to GitHub.

### 6. Run the Application

From the `backend/` directory:

```bash
python run.py
```

### 7. Open QRShield

Visit:

```text
http://127.0.0.1:5000/
```

The application should now be available locally.

---

## 🧪 Testing and Evaluation

QRShield includes a backend testing suite and a separate evaluation framework.

### Backend Tests

From the `backend/` directory:

```bash
python -m pytest -v
```

The test suite covers areas including:

- Authentication.
- QR decoding.
- Content parsing.
- Rule engine behaviour.
- Scan API functionality.
- External intelligence service handling.
- Report and administrative operations.

### Latest Verified Results (2026-12-29)

- **Backend tests (`python -m pytest -v`):** **`50 passed, 0 failed, 0 skipped`**
- **Live Flask & Supabase check (`/api/health`):** **`200 OK` (`"database": "connected"`)**
- **Evaluation dataset (`evaluation/dataset.csv`):** **`266` unique real URLs** (`119` benign official university/login/payment/docs URLs, `147` malicious from OpenPhish Community Feed — non-commercial academic use), **`tuning = 134`**, **`test = 132`**, **domain overlap = `0`**.
- **Rule-engine evaluation (external APIs & `verified_threats` OFF; `Medium/High` = positive):**
  - Tuning set (baseline → tuned with `URL-13` free-hosting heuristic & expanded novelty TLDs): Recall `12.16%` → `44.59%`, Precision `90.00%` → `97.06%`, F1 `21.43%` → `61.11%`, Accuracy `50.75%` → `68.66%`.
  - **Final held-out `test` set (frozen rules, run once):** **`TP=27, FP=0, FN=46, TN=59`** — **Accuracy `65.15%`**, **Precision `100.00%`**, **Recall `36.99%`**, **F1-score `54.00%`**.
- **QR decode test suite (`evaluation/generate_qr_tests.py`, real dataset URL source):** **`12/12 passed (100.0%)`** (clean URL, Wi-Fi, EMVCo/LANKAQR, plain text, small 140 px, Gaussian blur, low contrast, rotated 90° & 15°, multi-QR composite, blank & checkerboard negative no-QR images).

### Evaluation Framework

The `evaluation/` directory includes:

- `collect_dataset.py` – Safe feed collector, deduplicator, and domain-grouped 50/50 splitter.
- `dataset.csv` – Evaluation dataset template (`url,category,label,source,date_collected,split`).
- `evaluate.py` – Evaluation metrics script (`TP`, `TN`, `FP`, `FN`, Accuracy, Precision, Recall, F1-score, wrong-predictions CSV, confusion matrix chart, and error summary).
- `generate_qr_tests.py` – QR test image generation and decoding accuracy utility.

The evaluation framework is designed to support systematic testing of QR decoding and threat detection performance.

---

## 📚 API Documentation

API documentation and testing resources are available in the `docs/` directory.

- `docs/api.md` – API endpoint documentation.
- `docs/api-compliance.md` – External API compliance audit, terms, rate limits, caching, and privacy rules.
- `docs/postman_collection.json` – Postman API collection.
- `docs/comparison.md` – Security solution comparison.

---

## ⚠️ Limitations

QRShield is a rule-based security analysis platform and has several limitations:

- Static rules cannot identify every malicious URL.
- A low-risk result does not guarantee that a destination is safe.
- A high-risk result does not independently prove that a destination is malicious.
- QR codes containing unsupported content may not receive URL-based analysis.
- External threat intelligence integrations are optional and disabled by default.
- The platform does not guarantee the identity or legitimacy of payment recipients.

Users should independently verify payment details and website destinations before making transactions or sharing sensitive information.

---

## 🔮 Future Enhancements

Potential future improvements include:

- Expanded QR-based payment fraud detection.
- Additional URL analysis rules.
- More comprehensive threat intelligence integrations.
- Enhanced evaluation datasets.
- Advanced threat visualization.
- Further improvements to mobile usability.
- Production deployment and scalability improvements.

---

## ⚖️ Disclaimer

QRShield is an educational cybersecurity project developed for Software Engineering purposes.

It provides rule-based static analysis to help users identify potentially suspicious QR content and URLs.

It is not a replacement for professional cybersecurity solutions, browser security systems, or trusted payment verification services.

**Always verify a destination independently before opening a link, entering credentials, or completing a payment.**

---

## 👩‍💻 Project Information

**Project:** QRShield – QR Code & URL Threat Detection Platform

**Category:** Cybersecurity / Web Application

**Project Type:** Individual University Software Engineering Project

**Repository:** https://github.com/imashanibandara/QRShield

---

<p align="center">
  <b>QRShield – Scan Smart. Detect Threats. Stay Protected.</b>
</p>
