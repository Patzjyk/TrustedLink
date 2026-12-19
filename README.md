# TrustedLink

### A Trusted URL Shortening Service with Electronic Signature Verification

[![Python](https://img.shields.io/badge/Python-3.13-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688.svg)](https://fastapi.tiangolo.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-18-4169E1.svg)](https://www.postgresql.org/)
[![Status](https://img.shields.io/badge/Status-In%20Development-orange.svg)]()

## 1. Introduction

TrustedLink is a URL shortening service designed to address security and trust limitations associated with conventional URL shorteners.

Traditional URL shortening services provide a convenient way to share long web addresses through compact links. However, shortened URLs conceal their actual destinations, making it difficult for users to determine where a link leads before opening it. This lack of transparency can be exploited in phishing campaigns, malicious redirections, and other forms of online deception.

TrustedLink proposes an approach that combines URL shortening with electronic signature verification and destination URL security assessment.

The system aims to provide users with additional information about the origin and integrity of a shortened link, as well as an assessment of its destination, before they decide whether to proceed.

## 2. Problem Statement

Conventional URL shortening services primarily focus on reducing URL length and providing redirection functionality. They generally do not provide users with a cryptographically verifiable connection between a shortened link, its destination, and the identity of the party that created or signed it.

This creates several security concerns:

- **Destination concealment:** Users cannot easily determine the actual destination of a shortened URL.
- **Phishing opportunities:** Attackers can use shortened links to disguise malicious websites.
- **Lack of provenance:** Users may have no reliable way to verify who created or endorsed a particular link.
- **Destination manipulation:** A shortened link may redirect users to a different destination if its underlying mapping is modified.
- **Limited security information:** Users may follow a link without receiving an assessment of its destination.

TrustedLink explores how electronic signatures and independent URL security checks can help address these limitations.

## 3. Proposed Solution

TrustedLink introduces a trust-oriented approach to URL shortening by associating shortened links with electronically signed data.

The proposed system consists of three main security-related components:

### 3.1. URL Shortening

Users submit a destination URL to the service. The backend generates a unique short identifier and associates it with the original destination.

The resulting shortened URL can be shared through websites, messaging platforms, social networks, and other communication channels.

### 3.2. Electronic Signature Verification

The system associates a shortened link with electronically signed data containing the relevant link information.

The signed data is intended to establish a verifiable relationship between the shortened link and its destination.

During verification, the system aims to:

- Validate the electronic signature.
- Check the integrity of the signed data.
- Obtain information about the signer.
- Validate the signing certificate and its status, where supported by the selected signature infrastructure.

This allows users to obtain information about the signer and determine whether the signed link data has been modified.

### 3.3. Destination URL Security Assessment

Signature verification and destination security assessment are separate processes.

A valid electronic signature confirms the integrity and authenticity of the signed data under the applicable verification framework. However, it does not guarantee that the destination website is harmless.

For this reason, TrustedLink also aims to assess the original destination URL for potentially malicious or suspicious characteristics.

The results of this assessment are presented separately from the electronic signature verification results.

## 4. System Workflow

The planned system workflow consists of two main scenarios.

### 4.1. Link Creation

1. A user submits an original destination URL.
2. The backend validates the submitted URL.
3. The system generates a unique shortened identifier.
4. The original destination and relevant link information are prepared as structured data.
5. The structured data is electronically signed using the selected signing mechanism.
6. The system stores the shortened link, destination, and associated signature information.
7. The generated shortened URL is returned to the user.

### 4.2. Link Access and Verification

1. A recipient opens a TrustedLink shortened URL.
2. The system retrieves the associated link information.
3. The electronic signature is verified.
4. Signer information and certificate validation results are obtained where supported.
5. The original destination URL is retrieved from the signed data and checked against the stored link information.
6. The destination URL undergoes a separate security assessment.
7. The user is presented with the verification results and original destination.
8. The user decides whether to proceed to the destination website.

The system is designed to provide information before redirection rather than automatically treating every shortened link as trustworthy.

## 5. Security Principles

TrustedLink follows several important security principles.

| Principle | Description |
|---|---|
| Data integrity | Electronic signatures are used to detect modifications to signed link information. |
| Signer verification | The system aims to identify the signer and validate the relevant certificate information. |
| Destination transparency | Users can inspect the original destination before redirection. |
| Independent security assessment | Destination URL analysis is performed separately from signature verification. |
| User control | Users receive verification information before deciding whether to follow a link. |
| Secure processing | URL validation, database access, and redirection must be implemented with appropriate security controls. |

**Important distinction:** A valid signature does not necessarily mean that a website is safe, and a positive destination security assessment does not establish the identity of the signer.

### 5.1. Trust minimisation: verify without trusting the service

A user should not have to take TrustedLink's word for a link. For every signed
link the service publishes its evidence:

```
GET /api/v1/links/{short_code}/evidence
```

For new links the response contains a complete **JAdES** signature
(ETSI TS 119 182-1, baseline B, algorithm PS512) whose payload is the signed
link data; the same file can be downloaded from
`GET /api/v1/links/{short_code}/signature.json`. It is self-contained: the link
data, the signing certificate and a signed reference to that certificate are
inside, so it can be validated by any eIDAS-conformant validator (for example
the European Commission's DSS) even if TrustedLink no longer exists. Links
signed before JAdES keep their raw RSASSA-PSS evidence (format 1).

Signing has two steps with Smart-ID: the creator first chooses the qualified
signing certificate (so that it can be referenced in the signed JAdES header),
then signs. Before the PIN is entered, the Smart-ID app shows the destination
URL (`confirmationMessage`, up to 200 characters), so a manipulated TrustedLink
page cannot make the creator sign a different address unnoticed. The standalone
script `tools/verify_link.py` uses only the Python standard library and
`cryptography`; it imports no TrustedLink code and needs no database:

```bash
python tools/verify_link.py https://link.example/AbC12345
python tools/verify_link.py https://link.example/AbC12345 --trust-anchors roots.pem
python tools/verify_link.py --evidence saved_evidence.json
python tools/verify_link.py --jades trustedlink-AbC12345.jades.json   # no service needed
```

After signing, the service raises the signature to **JAdES baseline LT** with
external trust services only: an RFC 3161 time-stamp from a time-stamping
authority (`TSA_URL`, DEMO default `http://tsa.demo.sk.ee/tsa`; in production a
qualified TSA from an EU Trusted List) proves when the link was signed, and the
issuer CA certificate plus an OCSP response from the issuing QTSP prove that
the certificate was not revoked. They are embedded in the JAdES file, so the
proof survives certificate expiry and the service itself. If a TSA or OCSP is
unavailable the link still works at the lower level and
`python -m backend.app.tasks.augment_signatures` retries later. A revoked
certificate disables the link.

**Trust anchor = EU Trusted Lists.** Neither the service nor the verifier
decides by itself which certificate authorities are trusted. Both load the EU
List of Trusted Lists (ETSI TS 119 612; its XML signature checked against a
pinned certificate published in the Official Journal), follow it to the
national lists (each signature checked against the certificates the LOTL
names), and accept a signer only if the issuing CA is a qualified service
(`CA/QC`) with status *granted* at signing time; the TSA must be a `TSA/QTST`
service for a *qualified* electronic time stamp. For the Smart-ID DEMO the
Estonian TEST list is used (`TRUSTED_LISTS_LOTL`, default
`https://open-eid.github.io/test-TL/tl-mp-test-EE.xml`); in production set it to
`https://ec.europa.eu/tools/lotl/eu-lotl.xml`. A real signature recorded from
Smart-ID DEMO is verified this way in the test suite.

```bash
python tools/verify_link.py --jades link.jades.json --test-lotl          # DEMO signatures
python tools/verify_link.py --jades link.jades.json --eu-lotl --lotl-signer oj-lotl-signers.pem
```

**Public append-only log.** Every signed link is also appended to a
transparency log modelled on Certificate Transparency (RFC 6962/9162): a
Merkle tree whose signed tree heads (Ed25519 log key, `GET /api/v1/log/key`)
are time-stamped by the external TSA. The evidence of each link contains its
inclusion proof. Anyone can run `tools/log_monitor.py` regularly; it keeps the
last tree head and demands a consistency proof, so deleting, replacing or
reordering a logged link is detected. The database also refuses UPDATE/DELETE
on the log tables.

```bash
curl https://link.example/api/v1/log/key > log.pem      # pin once, from a source you trust
python tools/verify_link.py https://link.example/AbC12345 --log-key log.pem
python tools/log_monitor.py https://link.example --log-key log.pem --state sth.json
```

The files were checked with the European Commission's DSS library
(`tools/dss-check`): DSS recognises them as JAdES-BASELINE-B/T/LT and a
B-LT file validates as TOTAL_PASSED against its trust anchor.

The verifier recomputes the signature check, checks the certificate at the creation time
asserted by the signer inside the signed data (not the time claimed by the
service), optionally follows the chain to CA roots the user supplies, and
compares the live redirect with the signed destination. Whatever it could not
check (chain without `--trust-anchors`, revocation) is printed as a warning.

## 6. Planned Architecture

TrustedLink is being developed as a web application with a backend, database, and frontend.

### Backend

The backend is responsible for the application's core logic:

- URL validation and shortening.
- Link and signature data management.
- Electronic signature verification.
- Signer and certificate information processing.
- Destination URL security assessment.
- API endpoints and redirection handling.

### Database

PostgreSQL is used to store application data, including:

- Original destination URLs.
- Shortened link identifiers.
- Associated signature information.
- Relevant signer and verification metadata.
- Link creation and management information.

### Frontend

The frontend will provide the user interface for:

- Submitting URLs for shortening.
- Viewing generated shortened links.
- Accessing link verification information.
- Viewing signer and certificate details.
- Reviewing destination security assessment results.
- Making an informed decision before redirection.

### High-Level Architecture

```text
             Link Creator
                  |
                  v
          Frontend Application
                  |
                  v
             FastAPI Backend
                  |
        +---------+----------+
        |         |          |
        v         v          v
    URL Logic  Signature   Security
               Verification Assessment
        |         |          |
        +---------+----------+
                  |
                  v
              PostgreSQL
                  |
                  v
          Shortened Link
                  |
                  v
            Link Recipient
                  |
                  v
        Verification Interface
                  |
                  v
          User-Controlled
              Redirect
```

*The architecture represents the planned system design and may evolve during implementation.*

## 7. Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python 3.13 |
| Backend framework | FastAPI |
| Database | PostgreSQL 18 |
| ORM | SQLAlchemy |
| PostgreSQL driver | Psycopg 3 |
| Configuration management | Pydantic Settings, python-dotenv |
| ASGI server | Uvicorn |
| IDE | PyCharm |
| Version control | Git and GitHub |

Additional technologies and services for electronic signature integration and destination URL security assessment will be selected during implementation.

## 8. Project Structure

The current project structure is organized as follows:

```text

TrustedLink/
│
├── backend/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py
│   │   │
│   │   ├── api/
│   │   │   ├── __init__.py
│   │   │   ├── dependencies.py
│   │   │   └── v1/
│   │   │       ├── __init__.py
│   │   │       ├── router.py
│   │   │       └── endpoints/
│   │   │           ├── __init__.py
│   │   │           ├── links.py
│   │   │           ├── verification.py
│   │   │           └── redirect.py
│   │   │
│   │   ├── core/
│   │   │   ├── __init__.py
│   │   │   ├── config.py
│   │   │   └── security.py
│   │   │
│   │   ├── database/
│   │   │   ├── __init__.py
│   │   │   ├── base.py
│   │   │   ├── connection.py
│   │   │   └── session.py
│   │   │
│   │   ├── models/
│   │   │   ├── __init__.py
│   │   │   ├── link.py
│   │   │   ├── signature.py
│   │   │   └── verification.py
│   │   │
│   │   ├── schemas/
│   │   │   ├── __init__.py
│   │   │   ├── link.py
│   │   │   ├── signature.py
│   │   │   └── verification.py
│   │   │
│   │   ├── services/
│   │   │   ├── __init__.py
│   │   │   ├── url_shortener.py
│   │   │   ├── signature_service.py
│   │   │   ├── certificate_service.py
│   │   │   ├── destination_checker.py
│   │   │   └── redirect_service.py
│   │   │
│   │   ├── integrations/
│   │   │   ├── __init__.py
│   │   │   ├── electronic_signature/
│   │   │   │   ├── __init__.py
│   │   │   │   └── provider.py
│   │   │   └── threat_intelligence/
│   │   │       ├── __init__.py
│   │   │       └── provider.py
│   │   │
│   │   └── utils/
│   │       ├── __init__.py
│   │       ├── url_validation.py
│   │       └── identifiers.py
│   │
│   ├── alembic/
│   │   ├── versions/
│   │   ├── env.py
│   │   └── script.py.mako
│   │
│   └── alembic.ini
│
├── frontend/
│   ├── public/
│   │   └── favicon.ico
│   └── src/
│       ├── assets/
│       ├── components/
│       │   ├── LinkForm
│       │   ├── LinkPreview
│       │   ├── SignatureStatus
│       │   └── SecurityAssessment
│       ├── pages/
│       │   ├── Home
│       │   └── Verification
│       ├── services/
│       │   └── api
│       ├── styles/
│       └── App
│
├── docs/
│   ├── architecture.md
│   ├── database-design.md
│   ├── api-documentation.md
│   ├── security-design.md
│   └── thesis-notes.md
│
├── tests/
│   ├── conftest.py
│   ├── unit/
│   │   ├── test_url_shortener.py
│   │   ├── test_signature_service.py
│   │   └── test_destination_checker.py
│   ├── integration/
│   │   ├── test_database.py
│   │   ├── test_api.py
│   │   └── test_verification.py
│   └── security/
│       ├── test_url_validation.py
│       └── test_redirect_security.py
│
├── .env.example
├── .gitignore
├── requirements.txt
├── README.md
└── LICENSE

```

The structure will be extended as backend modules, database models, API endpoints, frontend components, and tests are implemented.

## 9. Getting Started

### Prerequisites

Make sure the following tools are installed:

- Python 3.13
- PostgreSQL 18
- Git

### Clone the Repository

```bash
git clone https://github.com/olchevv/TrustedLink.git
cd TrustedLink
```

### Create a Virtual Environment

```bash
python -m venv .venv
```

### Activate the Virtual Environment

On Windows:

```powershell
.venv\Scripts\Activate.ps1
```

### Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### Configure Environment Variables

Create a `.env` file in the project root:

```env
DATABASE_URL=postgresql+psycopg://postgres:YOUR_PASSWORD@localhost:5432/trustedlink_db
```

Replace `YOUR_PASSWORD` with the password configured for your PostgreSQL user.

Create a PostgreSQL database named `trustedlink_db` if it does not already exist.

**Security note:** The `.env` file contains sensitive configuration information and must not be committed to version control.

### 9.1. One-page demo (no PostgreSQL needed)

`demo.py` starts the service on SQLite, a separate independent verifier
(`tools/verifier_web.py`, port 8001, no access to the service database or code)
and opens `http://127.0.0.1:8000/demo`. The page walks through: create a link,
Smart-ID signing (the full URL is shown on the phone), JAdES B-LT download,
independent verification (signature, TSA time-stamp, OCSP, EU Trusted List,
Merkle log inclusion, redirect) and three insider attacks with the expected
detection.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python demo.py               # real Smart-ID DEMO, SK DEMO TSA, open-eid test TL
.venv/bin/python demo.py --simulated   # fully offline: simulated QTSP, TSA and OCSP
```

Options: `--fresh` (new database and log), `--no-browser`, `--port`, `--verifier-port`.
In real mode use the Smart-ID DEMO test account `EE 40504040001`, which signs
automatically. Signatures from DEMO certificates are technically valid but not
legally binding. The demo endpoints exist only when `DEMO_MODE=true`.

## 10. Development Roadmap

The project is being developed incrementally.

- [x] Initial project structure.
- [x] Python virtual environment configuration.
- [x] PostgreSQL installation and database connection.
- [x] Initial SQLAlchemy database connection.
- [x] Git repository configuration.
- [ ] Backend application initialization.
- [ ] Database models and migrations.
- [ ] URL shortening and redirection functionality.
- [ ] Electronic signature integration.
- [ ] Signature and certificate validation.
- [ ] Signer information processing.
- [ ] Destination URL security assessment.
- [ ] Frontend implementation.
- [ ] Integration and security testing.
- [ ] System evaluation.

## 11. Project Goals

The main goal of TrustedLink is to explore and implement a URL shortening service that provides additional trust and transparency mechanisms.

The expected outcome is a prototype that combines conventional URL shortening functionality with electronic signature verification, signer information, destination transparency, and independent destination security assessment.

The project is developed as part of a Bachelor's thesis at Tallinn University of Technology (TalTech).

## 12. License

No license has been selected yet.