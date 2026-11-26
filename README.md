# Strict PHP 8.3 PDPA Consent Ledger & SHA-256 Tamper-Evident Audit API

A **zero-dependency Strict PHP 8.3 (`declare(strict_types=1)`)** REST API implementing technical privacy controls aligned with **Thailand's Personal Data Protection Act (PDPA B.E. 2562)**. Built on native `PDO` SQLite (`WAL` + `BEGIN IMMEDIATE` ACID transactions), backed `enum` types, and cryptographic hash chaining without heavy framework bloat.

## Architecture Overview

![PDPA Consent Hash-Chain Architecture](./topology/pdpa-hash-chain-diagram.png)

## Core Engineering & Governance Controls

1. **Keyed HMAC-SHA256 PII Pseudonymization:** Raw identifiers (email, phone, national ID) are normalized and hashed in memory via `hash_hmac('sha256', $normalizedId, $pepperKey)` before persistence—preventing plaintext PII exposure at rest.
2. **Cryptographic SHA-256 Hash-Chained Ledger:** Every `GRANTED` or `WITHDRAWN` consent event is appended inside an atomic `BEGIN IMMEDIATE` SQLite transaction where `entry_hash = sha256(seq | prev_hash | subject_token | purpose_code | action | policy_version | recorded_at)`.
3. **Deterministic Tamper Detection (`GET /api/audit/verify`):** Recomputes every link from genesis (`0000...0000`) to the latest record, immediately detecting unauthorized SQL `UPDATE` mutations or row deletions and pinpointing the exact compromised sequence number.
4. **Statutory 30-Day DSAR SLA Tracker (`POST /api/dsar`):** Logs Data Subject Access Requests (`ACCESS`, `ERASURE`, `PORTABILITY`, `OBJECTION`) and computes the statutory 30-day fulfillment deadline under Thailand PDPA Sections 30–39.

## Repository Layout

```text
php-pdpa-consent-ledger-api/
├── LICENSE
├── README.md
├── topology/
│   ├── README.md
│   ├── pdpa-hash-chain-diagram.png        # Exported architecture diagram
│   └── pdpa-architecture.drawio           # Editable draw.io XML source
├── src/
│   └── PdpaLedgerService.php              # Strict PHP 8.3 enums, HMAC pseudonymizer, ACID hash chain & DSAR logic
├── public/
│   └── index.php                          # HTTP JSON front controller & request validator
└── tests/
    └── run_tests.php                      # Automated CLI test suite including SQL tamper-detection proof
```

## Quick Start & Live Linux Verification

### 1. Run Automated Unit & SQL Tamper-Detection Tests

```bash
git clone https://github.com/benjarong-dev/php-pdpa-consent-ledger-api.git
cd php-pdpa-consent-ledger-api

php tests/run_tests.php
```

### 2. Run Built-in PHP 8.3 HTTP API Server & Test via `curl`

```bash
export PDPA_PEPPER_KEY="enterprise-secret-pepper-2026"
php -S 127.0.0.1:8090 -t public
```

**In a second terminal:**
```bash
# 1. Record consent grant & withdrawal for a data subject
curl -s -X POST http://127.0.0.1:8090/api/consents \
  -H "Content-Type: application/json" \
  -d '{"subject_identifier":"customer01@example.co.th","purpose_code":"MARKETING_EMAIL","action":"GRANTED","policy_version":"v2.1"}'

curl -s -X POST http://127.0.0.1:8090/api/consents \
  -H "Content-Type: application/json" \
  -d '{"subject_identifier":"customer01@example.co.th","purpose_code":"MARKETING_EMAIL","action":"WITHDRAWN","policy_version":"v2.1"}'

# 2. Verify cryptographic SHA-256 hash chain integrity across all rows
curl -s http://127.0.0.1:8090/api/audit/verify

# 3. Open a statutory 30-day DSAR erasure request
curl -s -X POST http://127.0.0.1:8090/api/dsar \
  -H "Content-Type: application/json" \
  -d '{"subject_identifier":"customer01@example.co.th","request_type":"ERASURE"}'
```

## License

MIT License.
