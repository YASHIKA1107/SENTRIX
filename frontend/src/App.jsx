import { useEffect, useState } from "react";
import "./App.css";

// The backend's address during local development. In a later stage this
// will likely move into an environment variable, but a plain constant is
// clearest for Stage 1.
const BACKEND_URL = "http://localhost:5000";

function App() {
  // Tracks whether we've successfully reached the Flask backend's
  // /health endpoint. Starts as "checking" so the UI can show a neutral
  // state while the request is in flight, rather than defaulting to
  // "connected" or "not connected" before we actually know.
  const [backendStatus, setBackendStatus] = useState("checking");

  useEffect(() => {
    fetch(`${BACKEND_URL}/health`)
      .then((response) => {
        if (!response.ok) {
          throw new Error(`Backend responded with status ${response.status}`);
        }
        return response.json();
      })
      .then(() => setBackendStatus("connected"))
      .catch(() => setBackendStatus("not connected"));
  }, []);

  return (
    <div className="app">
      <h1>Sentrix</h1>
      <p className="tagline">
        AI-Powered Email Threat Detection, GeoLocation and Forensic
        Intelligence Platform
      </p>

      {/*
        This status line is a simple, visible proof that the frontend can
        reach the backend - useful for confirming Stage 1 works end to end,
        and a starting point future features will build on.
      */}
      <p className={`status status-${backendStatus.replace(" ", "-")}`}>
        Backend status: {backendStatus}
      </p>
    </div>
  );
}

export default App;
