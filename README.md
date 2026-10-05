# SENTRIX

### AI-Powered Email Threat Detection & Forensic Intelligence Platform

SENTRIX is an AI-powered cybersecurity platform designed to analyze suspicious emails, identify phishing indicators, investigate email headers, trace public IP intelligence, combine rule-based detection with machine learning, and generate explainable security insights through an LLM-powered analysis layer.

SENTRIX brings multiple stages of email security investigation into a unified workflow, transforming a raw email into a structured risk assessment, supporting evidence, forensic intelligence, and an explainable security summary.

---

## Why SENTRIX?

Modern phishing attacks rarely depend on a single suspicious signal. They can involve deceptive sender identities, malicious or look-alike domains, urgency tactics, credential requests, authentication failures, and suspicious mail-server infrastructure.

SENTRIX addresses this by combining multiple analytical layers rather than relying on a single detection technique.

```text
Raw Email
    ↓
Email Parsing
    ↓
Indicator & Pattern Analysis
    ↓
Authentication Analysis
    ↓
Header Forensics
    ↓
IP Intelligence
    ↓
Machine Learning
    ↓
Hybrid Risk Assessment
    ↓
Forensic Evidence
    ↓
AI-Powered Explanation
```

---

## Core Capabilities

### Multi-Layer Threat Detection

SENTRIX combines deterministic security rules with machine learning to evaluate suspicious email behavior from multiple perspectives.

The rule engine identifies:

* Sender/display-name and domain inconsistencies
* Suspicious URLs
* Urgency and pressure tactics
* Credential and OTP requests
* Generic greetings combined with links
* Suspicious attachment references

This produces a rule-based risk score that contributes to the overall hybrid assessment.

---

### Intelligent Risk Assessment

SENTRIX combines the rule engine with a machine-learning classifier to produce a unified risk score.

Current architecture:

```text
Rule-Based Analysis → 60%
Machine Learning    → 40%
                         ↓
                  Hybrid Risk Score
```

The resulting score is used together with the detected evidence to classify the email as:

|  Score | Classification      |
| -----: | ------------------- |
|      0 | No indicators found |
|   1–39 | Suspicious          |
| 40–100 | Phishing            |

The system therefore considers both explicit security indicators and learned patterns when producing its assessment.

---

## Machine Learning Layer

SENTRIX uses a text-classification pipeline based on:

* TF-IDF feature extraction
* Logistic Regression
* Email-text feature analysis
* Phishing probability estimation

The ML layer operates alongside the deterministic rule engine rather than replacing it.

This hybrid architecture allows SENTRIX to combine:

**Known security patterns + learned textual patterns + authentication evidence + forensic indicators**

into a single investigation workflow.

The current model and dataset can be further expanded with larger and continuously updated threat datasets as the platform evolves.

---

## AI-Powered Security Explanation

SENTRIX includes a dedicated AI explanation layer that converts structured security evidence into an understandable investigation summary.

The current implementation uses Gemini through Google's OpenAI-compatible API interface.

The explanation layer provides:

* **Summary** — why the email received its assessment
* **Warning Signs** — important detected indicators
* **Authentication** — SPF/DKIM/DMARC interpretation
* **Evidence** — supporting technical information
* **Safety Takeaway** — recommended safe handling

A key design principle is that the LLM acts as an **explanation layer**, not the authority for the security verdict.

The underlying SENTRIX risk score and classification remain controlled by the detection system.

---

## Email Forensics

SENTRIX goes beyond basic phishing classification by examining the technical structure of an email.

### Header Intelligence

The system analyzes headers including:

* Received
* Date
* From
* Message-ID
* Reply-To
* Return-Path
* User-Agent

It can extract:

* Mail-server hostnames
* IP addresses
* Timestamps
* Mail-routing information

This information provides additional context for investigating the origin and delivery path of a suspicious message.

---

## IP Source Intelligence

Public IP addresses discovered during analysis can be enriched using external IP intelligence.

Available information may include:

* Country
* Region
* ISP
* Organization
* ASN

This provides additional infrastructure context that can support the investigation of suspicious email sources.

---

## Authentication Intelligence

SENTRIX evaluates common email authentication mechanisms:

* SPF
* DKIM
* DMARC

Authentication results are incorporated into the evidence presented to the investigator.

For example:

```text
SPF   → Failed
DKIM  → Verified
DMARC → Unavailable
```

Rather than relying on authentication alone, SENTRIX combines these signals with content analysis and machine learning.

---

## Forensic Evidence & Reporting

Every analysis can be transformed into a structured forensic report containing:

* Unique report identifier
* UTC timestamp
* SHA-256 email fingerprint
* Classification
* Risk score
* Detection evidence
* Authentication evidence
* Header intelligence
* IP intelligence
* Investigation notes

The report provides a structured snapshot of the investigation without storing the original raw email.

---

## Privacy-Aware AI Architecture

Privacy is incorporated into the AI workflow.

Instead of sending the original email directly to the LLM, SENTRIX constructs a sanitized evidence representation.

The AI layer receives relevant investigation information while excluding unnecessary sensitive content.

Additional safeguards include:

* Raw emails are not stored in analysis history.
* Reports use a SHA-256 fingerprint rather than the original email.
* Private IP addresses are excluded from public-IP intelligence processing.
* API credentials are supplied through environment variables.
* AI output is validated before being displayed.
* AI output cannot modify the underlying security verdict.

---

## Architecture

```mermaid
flowchart TD
    A[Raw Email] --> B[Email Parser]

    B --> C[Indicator Extraction]
    B --> D[Authentication Analysis]
    B --> E[Header Forensics]

    C --> F[Rule Engine]
    C --> G[Machine Learning]

    E --> H[IP Source Intelligence]

    F --> I[Hybrid Risk Engine]
    G --> I

    D --> J[Security Evidence]
    H --> J
    I --> J

    J --> K[Threat Classification]
    J --> L[Forensic Report]
    J --> M[Analysis History]

    J --> N[Privacy Filter]
    N --> O[Gemini AI]
    O --> P[Explainable Security Summary]
```

---

## Technology Stack

| Component           | Technology          |
| ------------------- | ------------------- |
| Frontend            | React + Vite        |
| Backend             | Python + Flask      |
| Database            | SQLite              |
| Detection           | Custom rule engine  |
| Machine Learning    | scikit-learn        |
| Feature Engineering | TF-IDF              |
| Classifier          | Logistic Regression |
| AI Explanation      | Gemini              |
| IP Intelligence     | ipwho.is            |
| API Communication   | REST                |
| Version Control     | Git + GitHub        |

---

## Project Positioning

SENTRIX is designed as a **modular cybersecurity platform**, allowing additional intelligence sources and detection models to be integrated into the existing architecture.

Its current architecture separates:

1. **Detection**
2. **Forensics**
3. **Machine Learning**
4. **Threat Intelligence**
5. **AI Explanation**
6. **Reporting**
7. **Historical Analysis**

This separation makes the system easier to extend without coupling the AI layer directly to the security decision.

---

## Future Expansion

The architecture can be extended with:

* Larger threat datasets
* Advanced ML models
* URL reputation services
* Domain intelligence
* DNS analysis
* Threat-intelligence feeds
* Attachment analysis
* Advanced mail-routing visualization
* Investigation timelines
* Automated threat-intelligence correlation
* PDF forensic reports
* Model retraining pipelines
* Production deployment

---

## Limitations

SENTRIX is currently a functional cybersecurity prototype, so some components can be expanded further.

The current ML model can be strengthened through larger, more diverse, and continuously updated datasets.

IP intelligence depends on the availability and accuracy of the external enrichment service.

Email authentication information may also be unavailable when analyzing incomplete or copied email content.

Finally, AI-generated explanations should be treated as supporting analysis rather than absolute security decisions.

---

## Academic Project

**Project:** SENTRIX
**Domain:** Cybersecurity, Artificial Intelligence & Machine Learning
**Focus:** Email Threat Detection & Forensic Intelligence
**Project Type:** B.Tech IT Minor Project

SENTRIX demonstrates how multiple security-analysis techniques can be integrated into a single investigation platform, combining deterministic detection, machine learning, forensic analysis, infrastructure intelligence, and explainable AI.

---

## Disclaimer

SENTRIX is intended for cybersecurity analysis, research, and demonstration purposes.

Detection results may contain false positives or false negatives, and AI-generated explanations may not always be accurate.

Security-critical decisions should be validated using appropriate professional security tools and trusted sources.
