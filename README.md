# TrustedLink

### A URL shortener whose links can be verified without trusting the service

[![Python](https://img.shields.io/badge/Python-3.13-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688.svg)](https://fastapi.tiangolo.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16%2B-4169E1.svg)](https://www.postgresql.org/)
[![eIDAS](https://img.shields.io/badge/eIDAS-JAdES%20B--LT-003399.svg)](https://www.etsi.org/deliver/etsi_ts/119100_119199/11918201/)
[![Tests](https://img.shields.io/badge/tests-197%20passing-brightgreen.svg)](#9-tests)
[![Status](https://img.shields.io/badge/status-prototype-orange.svg)](#10-project-status)

TrustedLink is a URL shortener in which the creator of every short link signs
it with a qualified electronic signature (Smart-ID). Anyone can check who
created a link and where it really leads, **even if the TrustedLink service is
compromised or no longer exists**.

Developed as a Bachelor's thesis at Tallinn University of Technology (TalTech).

**Live demo: <https://trustedlink-demo.onrender.com>**

**Contents**
1. [Problem](#1-problem)
2. [Idea: trust minimisation](#2-idea-trust-minimisation)
3. [How it works](#3-how-it-works)
4. [Threat model: what is detected](#4-threat-model-what-is-detected)
5. [Live demo](#5-live-demo)
6. [Run locally](#6-run-locally)
7. [Verify a link yourself](#7-verify-a-link-yourself)
8. [API](#8-api)
9. [Tests](#9-tests)
10. [Project status](#10-project-status)
11. [Project structure](#11-project-structure)
12. [Standards and references](#12-standards-and-references)

---

## 1. Problem

A short link hides its destination. That is convenient, and it is also how
phishing links are disguised. Ordinary shorteners give the recipient no way to
know who created a link or whether its destination was changed afterwards.

Signing links helps only if the signature can be checked **independently**. If
the same service creates the signature, keeps the certificates, decides which
certificates are trusted and reports the result, then a compromised (or simply
discontinued) service makes the signature worthless. The pre-defence review
of this thesis named exactly this weakness: too much unconditional trust in
the service.

## 2. Idea: trust minimisation

TrustedLink is designed so that **nobody needs to trust TrustedLink**. Every
statement about a link is made by an independent, accountable party and is
embedded in a self-contained signature file:

| Who | What it proves | Standard |
|---|---|---|
| Link creator, via a qualified trust service provider (Smart-ID by SK ID Solutions) | who created the link and which exact URL they approved on their own phone | eIDAS qualified signature, JAdES (ETSI TS 119 182-1) |
| Time-stamping authority (TSA) | when the link was signed | RFC 3161, qualified time stamp |
| The CA's OCSP responder | the signer's certificate was not revoked at that time | RFC 6960 |
| EU Trusted Lists | the CA and TSA are qualified under eIDAS | ETSI TS 119 612 |
| Public append-only log, watched by monitors | links cannot be silently deleted, replaced or backdated | Certificate Transparency style, RFC 6962/9162 |
| **TrustedLink** | **nothing**. It only stores and forwards the evidence | |

The signature is upgraded to **JAdES baseline LT**: the time-stamp, the CA
certificate and the OCSP response live inside the file. The European
Commission's DSS validator accepts these files as `JAdES-BASELINE-LT` with
`TOTAL_PASSED` (see `tools/dss-check`).

## 3. How it works

```text
 Creator                TrustedLink                 Independent parties
 -------                -----------                 -------------------
 1. submits URL  ──────▶ builds canonical link data
                         asks Smart-ID for the      ──▶ Smart-ID (QTSP)
                         creator's certificate
 2. phone shows          builds JAdES header         ◀── certificate
    "Sign short link to:  (certificate reference)
    <full URL>"; creator
    enters PIN2  ───────────────────────────────────▶ signature (PS512)
                         adds RFC 3161 time-stamp    ◀── TSA
                         adds CA cert + OCSP         ◀── CA / OCSP
                         appends to Merkle log, signs
                         and time-stamps tree head   ◀── TSA
                         publishes evidence

 Recipient / verifier
 --------------------
 3. downloads the evidence (or a saved .jades.json file) and checks, without any TrustedLink code:
    signature · certificate at signing time · time-stamp · OCSP · EU Trusted List ·
    inclusion in the public log · that the service really redirects to the signed URL
```

Key design decisions:

- **The full URL is shown on the signer's own device** before PIN2
  (`confirmationMessage`). A manipulated web page cannot make the creator sign
  a different address unnoticed.
- **The verifier is separate code** (`tools/verify_link.py`). It imports
  nothing from the backend, needs no database, and works on a saved file
  after the service is gone.
- **Trust anchors come from the EU List of Trusted Lists**, not from the
  service's own configuration. The LOTL signature is checked against a
  pinned certificate, and national lists against the certificates the LOTL names.
- **Time comes from the TSA**, not from the service's clock.
- **The log is append-only**. The database refuses UPDATE and DELETE on the
  log tables, and monitors detect a rewritten log by consistency proofs.

## 4. Threat model: what is detected

| Attack | Result |
|---|---|
| Insider changes a link's destination in the database | The service blocks the link (`link_modified_after_signing`). The signed file still points to the original URL, and the verifier reports that the service does not redirect to the signed URL. |
| Insider re-signs a changed link with a self-made "qualified" certificate | `NOT VERIFIED`: the issuer is not a qualified CA in the EU Trusted Lists, and the log entry belongs to a different signature. |
| Insider rewrites the log to hide a link | `NOT VERIFIED`: the link has no inclusion proof. The log monitor reports `MISBEHAVIOUR DETECTED` (the log shrank). |
| Compromised web page shows one URL and submits another | The creator sees the real URL on the Smart-ID app before PIN2. |
| Service backdates a link | The RFC 3161 time-stamp from an external TSA gives the signing time. |
| Signer's certificate revoked | OCSP shows it, and the link is disabled. |
| TrustedLink disappears | The `.jades.json` file still validates with `tools/verify_link.py` or EU DSS. |

**Out of scope:** a valid signature proves *who* vouches for a link, not that
the destination is harmless. Destination reputation checks are planned
separately (see [project status](#10-project-status)).

## 5. Live demo

A one-page demo walks through the whole flow: create a link, sign it, download
the JAdES file, verify it with a separate verifier and try three insider
attacks.

- **Hosted demo: <https://trustedlink-demo.onrender.com>**, with the independent
  verifier at <https://trustedlink-verifier.onrender.com>. Free hosting: the
  first request after 15 minutes of idle time takes about a minute, and the
  demo then starts with an empty database and a new log key.
- Deploy your own copy with the button below. It creates two separate services,
  the demo and the independent verifier, from `render.yaml`.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Patzjyk/TrustedLink)

In the demo, use the Smart-ID DEMO test account **EE 40504040001**. It signs
automatically and no phone is needed. DEMO certificates are technically valid
but not legally binding.

## 6. Run locally

### Quick start: the demo (no database server needed)

```bash
git clone https://github.com/Patzjyk/TrustedLink.git
cd TrustedLink
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python demo.py               # real Smart-ID DEMO, SK DEMO TSA and the Estonian test trusted list
.venv/bin/python demo.py --simulated   # fully offline: simulated QTSP, TSA and OCSP
```

The browser opens `http://127.0.0.1:8000/demo`. The independent verifier runs
as a separate process on port 8001. Options: `--fresh` (empty database and
log), `--no-browser`, `--port`, `--verifier-port`.

### Full application (PostgreSQL)

Requirements: Python 3.13, PostgreSQL 16 or newer.

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
createdb trustedlink_db
cat > .env <<'ENV'
DATABASE_URL=postgresql+psycopg://postgres:PASSWORD@localhost:5432/trustedlink_db
PUBLIC_BASE_URL=http://127.0.0.1:8000
ENV
.venv/bin/alembic upgrade head
.venv/bin/uvicorn backend.app.main:app --reload
```

API documentation: `http://127.0.0.1:8000/docs`.

Main settings (`backend/app/core/config.py`, all can be set in `.env`):

| Setting | Default | Meaning |
|---|---|---|
| `SMART_ID_*` | public Smart-ID DEMO | relying party credentials |
| `TSA_URL` | `http://tsa.demo.sk.ee/tsa` | RFC 3161 TSA; use a qualified TSA in production |
| `TRUSTED_LISTS_LOTL` | Estonian test list | use `https://ec.europa.eu/tools/lotl/eu-lotl.xml` in production |
| `LOG_SIGNING_KEY` | `var/log-signing-key.pem` | Ed25519 key of the transparency log (created on first start) |

Signatures that could not reach the TSA or OCSP are upgraded later by
`python -m backend.app.tasks.augment_signatures`.

## 7. Verify a link yourself

`tools/verify_link.py` uses only the Python standard library and
`cryptography` and does not import any TrustedLink code.

```bash
# a live link
python tools/verify_link.py https://link.example/AbC12345 --test-lotl --log-key log.pem

# a saved signature file, no service needed
python tools/verify_link.py --jades trustedlink-AbC12345.jades.json --test-lotl

# production trust anchors: the EU List of Trusted Lists
python tools/verify_link.py --jades link.jades.json --eu-lotl --lotl-signer oj-lotl-signers.pem

# watch the public log (keeps the last tree head and demands consistency proofs)
curl https://link.example/api/v1/log/key > log.pem   # pin once, from a source you trust
python tools/log_monitor.py https://link.example --log-key log.pem --state sth.json
```

Independent check with the European Commission's DSS library (Java 17, Maven):
see `tools/dss-check/README.md`.

## 8. API

| Method and path | Purpose |
|---|---|
| `POST /api/v1/links` | create a link and start Smart-ID signing |
| `GET /api/v1/links/{code}/signing-status` | signing progress and verification code |
| `GET /api/v1/links/{code}` | link details and verification result |
| `GET /api/v1/links/{code}/evidence` | everything a verifier needs (JAdES, log proof) |
| `GET /api/v1/links/{code}/signature.json` | the JAdES file |
| `GET /{code}` | preview page with the verification result |
| `GET /{code}/go` | redirect, only if the link verifies |
| `GET /api/v1/log/key`, `/log/sth`, `/log/sth/{n}`, `/log/consistency`, `/log/entries` | transparency log |

## 9. Tests

```bash
# .env must contain TEST_DATABASE_URL (a separate PostgreSQL database)
.venv/bin/pytest                    # 197 tests, no network needed
.venv/bin/pytest -m live            # against the real Smart-ID DEMO service
```

The suite covers unit tests (payload canonicalisation, JAdES, Merkle proofs,
trusted list parsing), integration tests (signing flow, long-term evidence,
transparency log) and security tests (tampering, URL validation). Signatures
recorded from the real Smart-ID DEMO service are verified against the real
Estonian test trusted list.

## 10. Project status

**Current stage:** working prototype. Trust minimisation is complete and has been
checked end to end against the real Smart-ID DEMO, SK DEMO TSA and the
Estonian test trusted list.

| Step | Content | State |
|---|---|---|
| 1–4 | Project setup, FastAPI, PostgreSQL, models, migrations, URL shortening and redirect | done |
| 5 | Smart-ID signing, verification on every access, preview pages | done |
| 6a | Public evidence endpoint and standalone verifier | done ([#1](https://github.com/Patzjyk/TrustedLink/pull/1)) |
| 6b | JAdES signatures; full URL shown on the signer's phone | done ([#2](https://github.com/Patzjyk/TrustedLink/pull/2)) |
| 6c | JAdES B-T/B-LT with external TSA and OCSP; validated with EU DSS | done ([#3](https://github.com/Patzjyk/TrustedLink/pull/3)) |
| 6d | EU Trusted Lists as the trust anchor | done ([#4](https://github.com/Patzjyk/TrustedLink/pull/4)) |
| 6e | Public append-only transparency log and monitor | done ([#5](https://github.com/Patzjyk/TrustedLink/pull/5)) |
| 6f | One-page demo with an independent verifier and attack simulations | done ([#6](https://github.com/Patzjyk/TrustedLink/pull/6)) |
| 6g | README, Docker image and public hosting on Render | done ([#7](https://github.com/Patzjyk/TrustedLink/pull/7)) |

**Remaining work**

- [ ] Destination URL reputation check (for example Google Safe Browsing or a
      CERT feed), shown separately from the signature result.
- [ ] Production configuration: a real Smart-ID relying party agreement, a
      qualified TSA, and the EU LOTL with the signing certificates from the
      Official Journal.
- [ ] Independent log monitors run by third parties, and gossip of tree heads
      between them.
- [ ] Browser extension that runs the verifier before a short link is opened.
- [ ] Revocation checks for intermediate CA certificates (only the signer's
      certificate is checked by OCSP now).
- [ ] Usability study and evaluation for the thesis.

## 11. Project structure

```text
TrustedLink/
├── backend/
│   ├── alembic/                   database migrations
│   └── app/
│       ├── api/v1/endpoints/      links, redirect, transparency log, health
│       ├── core/config.py         settings
│       ├── database/              engine, session, UTC datetime type
│       ├── demo/                  one-page demo and attack simulations (DEMO_MODE only)
│       ├── integrations/
│       │   ├── electronic_signature/smart_id.py   Smart-ID RP API v3
│       │   └── trust_services.py                  TSA and OCSP clients
│       ├── models/                Link, Signature, LogEntry, TreeHead
│       ├── services/              jades, timestamp, revocation, augmentation,
│       │                          trust_anchors, transparency_log, link_verification, ...
│       ├── tasks/                 background upgrade of signatures to B-LT
│       └── templates/             preview and demo pages
├── tools/                         independent of the backend
│   ├── verify_link.py             standalone verifier
│   ├── trusted_lists.py           EU LOTL / national trusted list parser
│   ├── merkle.py, log_monitor.py  transparency log proofs and monitor
│   ├── verifier_web.py            the verifier as a small web service (demo)
│   └── dss-check/                 validation with the EU DSS library (Java)
├── tests/                         unit, integration, security, live
├── demo.py                        one-command demo
├── Dockerfile, render.yaml        public hosting
└── requirements.txt
```

## 12. Standards and references

- Regulation (EU) No 910/2014 (eIDAS) and Regulation (EU) 2024/1183 (eIDAS 2)
- ETSI TS 119 182-1: JAdES digital signatures
- ETSI TS 119 612: Trusted Lists
- ETSI EN 319 422: time-stamping protocol and profiles
- RFC 3161 (time-stamp protocol), RFC 6960 (OCSP), RFC 7515 (JWS)
- RFC 6962 and RFC 9162: Certificate Transparency
- Smart-ID RP API v3: <https://sk-eid.github.io/smart-id-documentation/>
- EU DSS: <https://github.com/esig/dss>

## License

No license has been selected yet.
