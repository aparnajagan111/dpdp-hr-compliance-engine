# dpdp-hr-compliance-engine
Deterministic DPDP HR compliance architecture — dual-wing schemas, RoPA spine, AI/JSON engine, and CI/CD enforcement gates
# DPDP HR Compliance Engine

A deterministic, evidence-first GitHub architecture for HR compliance under India's Digital Personal Data Protection Act, 2023 and DPDP Rules, 2025.

The repository is the control. A non-compliant change cannot merge. A missing evidence artifact fails the pipeline. An AI tool cannot emit a lawful basis that DPDP does not recognise.

---

## 1. Architecture Overview

```mermaid
flowchart LR
    subgraph Left Wing: Employees
      P[Payroll] --> A[Attendance]
      A --> L[LMS]
      L --> I[IAM Roles]
      I --> W[WORM Logs + NTP]
    end

    subgraph Spine: Universal Governance
      R[RoPA Register]
      B[Breach Incident]
      E[Evidence + SHA-256]
      G[IAM Privilege Guard]
    end

    subgraph Right Wing: Applicants
      ATS[ATS Candidate]
      BGV[Background Verification]
      ONB[Onboarding Trigger]
    end

    Left --> Spine
    Right --> Spine
    Spine --> AI[AI / JSON Engine]
    AI --> CI[CI/CD Gates]
    CI --> W[WORM Evidence]
```

---

## 2. Repository Structure

```text
dpdp-hr-compliance-engine/
├── .github/
│   ├── workflows/
│   │   ├── dpdp-ci-gates.yml
│   │   ├── pii-leak-scan.yml
│   │   └── worm-evidence.yml
│   └── pull_request_template.md
├── CODEOWNERS
├── README.md
├── CHANGELOG.md
├── docs/
│   ├── hr-privacy-sop.pdf
│   ├── lawful-basis-matrix.md
│   ├── retention-schedule.md
│   └── evidence-register.md
├── policies/
│   ├── hr-privacy-notice.md
│   ├── breach-response-policy.md
│   └── ai-use-in-hr-policy.md
├── schemas/
│   ├── wing-employee/
│   │   ├── payroll.schema.json
│   │   ├── attendance.schema.json
│   │   ├── lms.schema.json
│   │   └── iam-role.schema.json
│   ├── wing-applicant/
│   │   ├── ats-candidate.schema.json
│   │   ├── bgv-record.schema.json
│   │   └── onboarding-trigger.schema.json
│   └── spine-governance/
│       ├── ropa-register.schema.json
│       ├── breach-incident.schema.json
│       ├── iam-privilege.schema.json
│       └── evidence-record.schema.json
├── scripts/
│   ├── validate_schemas.py
│   ├── pii_scan.py
│   ├── hash_evidence.py
│   └── worm_upload.py
└── tests/
    ├── test_schema_validation.py
    └── test_pii_masking.py
```

---

## 3. CODEOWNERS

```text
/policies/                 @org/legal-privacy
/docs/                     @org/legal-privacy
/schemas/spine-governance/ @org/legal-privacy
/schemas/wing-employee/    @org/hr-ops @org/infosec
/schemas/wing-applicant/   @org/talent-acq @org/infosec
/scripts/                  @org/infosec
/.github/                  @org/infosec @org/legal-privacy
```

---

## 4. Left Wing (Employees) — Schemas

### Payroll
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Employee Payroll Record",
  "type": "object",
  "required": ["employeeId", "payrollMonth", "bankAccountRef", "grossSalary", "legalGround", "retentionBasis"],
  "properties": {
    "employeeId": { "type": "string", "pattern": "^EMP-[0-9]{4,}$" },
    "payrollMonth": { "type": "string", "format": "date" },
    "bankAccountRef": { "type": "string" },
    "grossSalary": { "type": "number" },
    "panRef": { "type": "string" },
    "legalGround": { "type": "string", "enum": ["sec7i_employment", "statutory_obligation"] },
    "retentionBasis": { "type": "string" },
    "accessRole": { "type": "array", "items": { "type": "string", "enum": ["payroll_admin", "finance_approver", "hr_head"] } }
  }
}
```

### Attendance
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Employee Attendance Record",
  "type": "object",
  "required": ["employeeId", "date", "checkIn", "checkOut", "collectionMethod", "legalGround"],
  "properties": {
    "employeeId": { "type": "string" },
    "date": { "type": "string", "format": "date" },
    "checkIn": { "type": "string", "format": "time" },
    "checkOut": { "type": "string", "format": "time" },
    "collectionMethod": { "type": "string", "enum": ["biometric", "card", "app_geolocation", "manual"] },
    "geolocationProcessed": { "type": "boolean" },
    "proportionalityAssessmentRef": { "type": "string" },
    "legalGround": { "type": "string", "enum": ["sec7i_employment", "sec6_consent"] }
  }
}
```

### LMS
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Employee LMS Record",
  "type": "object",
  "required": ["employeeId", "courseId", "completionStatus", "legalGround"],
  "properties": {
    "employeeId": { "type": "string" },
    "courseId": { "type": "string" },
    "completionStatus": { "type": "string", "enum": ["not_started", "in_progress", "completed"] },
    "assessmentScore": { "type": "number" },
    "aiGeneratedContent": { "type": "boolean" },
    "legalGround": { "type": "string", "enum": ["sec7i_employment", "statutory_obligation"] }
  }
}
```

### IAM Role + WORM/NTP
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Employee IAM Role Assignment",
  "type": "object",
  "required": ["employeeId", "role", "mfaEnforced", "leastPrivilegeVerified", "reviewDate"],
  "properties": {
    "employeeId": { "type": "string" },
    "role": { "type": "string" },
    "mfaEnforced": { "type": "boolean", "const": true },
    "leastPrivilegeVerified": { "type": "boolean", "const": true },
    "wildcardPermissions": { "type": "boolean", "const": false },
    "reviewDate": { "type": "string", "format": "date" },
    "wormLogSync": {
      "type": "object",
      "required": ["enabled", "ntpSynced", "retentionDays"],
      "properties": {
        "enabled": { "type": "boolean", "const": true },
        "ntpSynced": { "type": "boolean", "const": true },
        "retentionDays": { "type": "integer", "minimum": 365 }
      }
    }
  }
}
```

---

## 5. Right Wing (Applicants) — Schemas

### ATS Candidate
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "ATS Candidate Record",
  "type": "object",
  "required": ["candidateId", "sourcedFrom", "purpose", "legalGround", "retentionTrigger", "noticeVersion"],
  "properties": {
    "candidateId": { "type": "string", "pattern": "^CAND-[0-9]{4,}$" },
    "sourcedFrom": { "type": "string", "enum": ["application", "linkedin_public", "referral", "agency", "career_fair"] },
    "purpose": { "type": "string" },
    "legalGround": { "type": "string", "enum": ["sec7i_employment", "sec6_consent", "not_assessed"] },
    "noticeVersion": { "type": "string" },
    "contactWithinDays": { "type": "integer", "maximum": 30 },
    "aiScreeningUsed": { "type": "boolean" },
    "humanReviewRequired": { "type": "boolean" },
    "biasTestEvidenceRef": { "type": "string" },
    "retentionTrigger": { "type": "string" },
    "processorSharedWith": { "type": "array", "items": { "type": "string" } }
  }
}
```

### BGV Record
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Background Verification Record",
  "type": "object",
  "required": ["candidateId", "bgvVendor", "scope", "consentRef", "result", "retentionTrigger"],
  "properties": {
    "candidateId": { "type": "string" },
    "bgvVendor": { "type": "string" },
    "scope": { "type": "array", "items": { "type": "string", "enum": ["identity", "employment", "education", "criminal"] } },
    "consentRef": { "type": "string" },
    "result": { "type": "string", "enum": ["clear", "adverse", "inconclusive"] },
    "retentionTrigger": { "type": "string" },
    "vendorDpaSigned": { "type": "boolean", "const": true }
  }
}
```

### Onboarding Trigger
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Candidate Onboarding Trigger",
  "type": "object",
  "required": ["candidateId", "offerAccepted", "employeeIdAssigned", "dataTransferToEmployeeWing"],
  "properties": {
    "candidateId": { "type": "string" },
    "offerAccepted": { "type": "boolean", "const": true },
    "employeeIdAssigned": { "type": "string" },
    "dataTransferToEmployeeWing": {
      "type": "object",
      "required": ["approved", "fieldsTransferred", "minimisationVerified"],
      "properties": {
        "approved": { "type": "boolean" },
        "fieldsTransferred": { "type": "array", "items": { "type": "string" } },
        "minimisationVerified": { "type": "boolean", "const": true }
      }
    }
  }
}
```

---

## 6. Central Spine — Universal Governance

### RoPA Register
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Universal RoPA Register Entry",
  "type": "object",
  "required": ["processingId", "wing", "purpose", "dataCategories", "legalGround", "processorChain", "retention", "crossBorder"],
  "properties": {
    "processingId": { "type": "string" },
    "wing": { "type": "string", "enum": ["employee", "applicant", "universal"] },
    "purpose": { "type": "string" },
    "dataCategories": { "type": "array", "items": { "type": "string" } },
    "legalGround": { "type": "string", "enum": ["sec6_consent", "sec7i_employment", "sec7_other", "statutory_obligation"] },
    "processorChain": { "type": "array", "items": { "type": "string" } },
    "retention": { "type": "string" },
    "crossBorder": {
      "type": "object",
      "required": ["occurred", "destination", "restrictedCountryCheck"],
      "properties": {
        "occurred": { "type": "boolean" },
        "destination": { "type": "string" },
        "restrictedCountryCheck": { "type": "string", "enum": ["pass", "blocked", "not_assessed"] }
      }
    },
    "aiOverlay": {
      "type": "object",
      "properties": {
        "decisionImpact": { "type": "boolean" },
        "humanReviewRequired": { "type": "boolean" },
        "biasTestEvidenceRef": { "type": "string" },
        "vendorTrainingOnFiduciaryData": { "type": "boolean" }
      }
    }
  }
}
```

### Breach Incident
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Breach Incident Record",
  "type": "object",
  "required": ["incidentId", "awarenessTime", "severity", "affectedWing", "notificationStatus", "evidenceRef"],
  "properties": {
    "incidentId": { "type": "string" },
    "awarenessTime": { "type": "string", "format": "date-time" },
    "severity": { "type": "string", "enum": ["low", "moderate", "high"] },
    "affectedWing": { "type": "string", "enum": ["employee", "applicant", "both"] },
    "dpbInitialNotification": { "type": "string", "format": "date-time" },
    "dpbDetailedReportDue": { "type": "string", "format": "date-time" },
    "dataPrincipalNotificationSent": { "type": "string", "format": "date-time" },
    "notificationStatus": { "type": "string", "enum": ["pending", "sent", "completed"] },
    "evidenceRef": { "type": "string" }
  }
}
```

### IAM Privilege Guard
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "IAM Privilege Escalation Prevention",
  "type": "object",
  "required": ["principalId", "requestedRole", "justification", "approver", "mfaVerified", "expiry"],
  "properties": {
    "principalId": { "type": "string" },
    "requestedRole": { "type": "string" },
    "justification": { "type": "string" },
    "approver": { "type": "string" },
    "mfaVerified": { "type": "boolean", "const": true },
    "wildcardGranted": { "type": "boolean", "const": false },
    "expiry": { "type": "string", "format": "date-time" }
  }
}
```

---

## 7. AI / JSON Engine

LLMs (Azure OpenAI, AWS Bedrock, Vertex AI) consume these schemas as **tool definitions**, not free-text prompts.

**Flow:**
1. Legal rule (natural language) → schema enum/required fields.
2. LLM validates output against schema; cannot emit `legitimate_interest` because it is not in the enum.
3. CI blocks merge if a PR weakens a schema.
4. PII is masked/tokenised before the record enters the pipeline.

---

## 8. CI/CD Gates

### `.github/workflows/dpdp-ci-gates.yml`
```yaml
name: DPDP CI Gates
on:
  pull_request:
    branches: [main, "release/*"]
  push:
    branches: [main]

jobs:
  schema-lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python scripts/validate_schemas.py

  legal-citation-verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Block GDPR-only lawful basis
        run: |
          if grep -r '"legitimate_interest"\|"legitimate interest"' schemas/; then
            echo "ERROR: GDPR-only basis found"; exit 1; fi

  infosec-manifest-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python scripts/validate_schemas.py --check-infosec

  secret-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python scripts/pii_scan.py
```

### `.github/workflows/pii-leak-scan.yml`
```yaml
name: PII Leak Scan
on: [pull_request]
jobs:
  pii-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python scripts/pii_scan.py --strict
```

### `.github/workflows/worm-evidence.yml`
```yaml
name: WORM Audit Evidence
on:
  push:
    branches: [main]
jobs:
  hash-and-upload:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python scripts/hash_evidence.py
      - run: python scripts/worm_upload.py
        env:
          WORM_BUCKET: ${{ secrets.WORM_BUCKET }}
          AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
          AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
```

### `.github/pull_request_template.md`
```markdown
## DPDP PR Confirmation

### Legal Gate
- [ ] Sec 8(2) processor terms intact
- [ ] No GDPR-only lawful basis added
- [ ] Rule 3 notice parity verified
- [ ] Sec 8(7)/12(3) erasure parity verified

### Automation Gate
- [ ] Intake rejects public webmail domains
- [ ] Company-only contacts enforced
- [ ] OTP/session timeouts match spec

### InfoSec Gate
- [ ] TLS 1.2+, AES-256, MFA, WORM ≥365 days
- [ ] No credentials or unmasked PII in diff

### Evidence & Audit Gate
- [ ] Changes map to ENC/IAM/MFA/NET/LOG/DLP/VAPT or DPIA Pillars 1–4
- [ ] SHA-256 evidence traceability attached

### Sign-Off & Rollback
- [ ] Rollback plan documented
- [ ] CHANGELOG.md updated
- [ ] Domain-owner sign-offs attached
```

---

## 9. Branch Protection (configure in GitHub Settings)

```text
Protected branches: main, release/*
- Require 2 approving reviews
- Require CODEOWNERS review
- Dismiss stale approvals on new pushes
- Required status checks:
  - schema-lint
  - legal-citation-verify
  - infosec-manifest-check
  - secret-scan
- Require linear history
- Require signed commits (GPG/SSH)
- Block force pushes and deletions
- Squash-and-merge only
```

---

## 10. Legal Intent → Software Constraint

| Legal Intent | Software Constraint |
|---|---|
| No GDPR-only lawful basis | `legalGround` enum; CI grep blocks merge |
| Section 8(5) safeguards | `mfaEnforced: true`, `wildcardPermissions: false`, WORM ≥365 days |
| AI must not decide alone | `humanReviewRequired: true` + `biasTestEvidenceRef` when `aiScreeningUsed` |
| Section 8(7) erasure | `retentionTrigger` required in every record schema |
| Section 8(6) / Rule 7 breach | `awarenessTime`, `dpbDetailedReportDue`, `evidenceRef` required |
| Accountability | CI hashes changed files with SHA-256 and uploads to WORM |
| Section 16 transfers | `restrictedCountryCheck` required before transfer approval |

---

## 11. Guardrails
- **Not legal advice or a certification.**
- **Commencement:** Principal breach-intimation provisions and Rules are scheduled to commence on **13 May 2027**. Verify Gazette notifications.
- Sanitized reference architecture only — no real employee data, credentials, or unmasked PII.

*Built in public, one commit at a time.*
