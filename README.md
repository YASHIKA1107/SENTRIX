# Sentrix

Sentrix is an AI-powered email threat detection, geolocation, and forensic
intelligence platform. A user submits a suspicious email (via upload or
paste), and Sentrix analyzes it to answer three questions:

1. **Is this email dangerous?** — a risk score and classification, based on
   authentication checks (SPF/DKIM/DMARC) and a machine learning classifier
   trained to distinguish phishing from legitimate email.
2. **Where did it come from?** — the email's relay path is traced through
   its `Received:` headers, and the IP addresses involved are geolocated
   and checked against known-bad IP lists.
3. **What's the evidence?** — a forensic report is generated, including a
   hash of the email (for integrity), extracted indicators of compromise
   (suspicious URLs/domains/IPs), and export options.

This project is being built incrementally, one stage at a time.

## Current Status: Stage 1 - Project Scaffolding

At this stage, Sentrix has:
- A minimal Flask backend with a single health-check endpoint (`GET /health`)
- A minimal React frontend that displays "Sentrix" and checks whether the
  backend is reachable
- An empty `ml/` folder structure reserved for the future training
  pipeline (no model exists yet — nothing fake or placeholder is used)

No detection, geolocation, or forensics logic has been implemented yet.

## Architecture

```
Frontend (React)  --HTTP-->  Backend (Flask)  --uses-->  Detection / Geolocation / Forensics modules
                                     |
                                     v
                              Database (SQLite)
```

- **Frontend**: React (via Vite) with plain CSS — a browser dashboard the
  user interacts with. Never talks to the database or ML model directly;
  everything goes through the backend's API.
- **Backend**: Python + Flask — exposes API endpoints, coordinates the
  detection/geolocation/forensics logic, and reads/writes the database.
  CORS is enabled so the frontend (running on a different local port) can
  call it during development.
- **Database**: SQLite — a single-file database, used to store past
  analyzed emails and their results. Not yet set up (planned for a later
  stage).
- **ML**: A separate `ml/` pipeline will train a real phishing-vs-legitimate
  classifier on an actual dataset. The resulting model will be loaded by
  the backend's detection module. No model is trained yet — this is
  intentional, to avoid presenting fake results as if they came from a
  real classifier.

A key design principle: SPF/DKIM/DMARC checks will always clearly report
whether they were **verified**, **failed**, or **unavailable** (e.g. missing
headers) — the system will never guess or silently assume a result when the
evidence needed to check it isn't present.

## Project Structure

```
sentrix/
├── backend/
│   ├── app.py             # Flask entry point (health-check endpoint)
│   └── requirements.txt   # Python dependencies
├── frontend/
│   ├── index.html
│   ├── package.json
│   ├── vite.config.js
│   └── src/
│       ├── main.jsx
│       ├── App.jsx        # Displays "Sentrix" + backend connection status
│       ├── App.css
│       └── index.css
├── ml/
│   ├── README.md          # Explains planned ML pipeline (structure only)
│   ├── data/               # Reserved for future training datasets
│   └── notebooks/          # Reserved for future experimentation
├── .gitignore
└── README.md
```

## Running Locally (Stage 1)

**Backend:**
```
cd backend
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # macOS/Linux
pip install -r requirements.txt
python app.py
```
Backend runs at `http://localhost:5000`. Visit `http://localhost:5000/health`
to confirm it's working.

**Frontend:**
```
cd frontend
npm install
npm run dev
```
Frontend runs at `http://localhost:5173`. It will show "Sentrix" and a
live status of whether it can reach the backend.

## Roadmap

1. ✅ Project scaffolding (this stage)
2. Database setup (SQLite schema)
3. Detection module (SPF/DKIM/DMARC rule checks, then ML classifier)
4. Geolocation & relay tracing module
5. Frontend: functional upload form connected to real endpoints
6. Forensics module (hashing, IOC extraction, PDF report)
7. Frontend: full dashboard UI (risk panel, geo panel, forensic panel, history)
8. History/dashboard persistence
9. Optional: LLM-based plain-English explanation layer
10. Testing with real phishing + legitimate sample emails, demo prep
