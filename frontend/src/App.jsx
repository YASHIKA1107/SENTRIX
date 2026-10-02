import { useEffect, useRef, useState } from "react";
import "./App.css";

// ---------------------------------------------------------------------------
// Settings you may want to change later.
// BACKEND_URL is the ONLY place the Flask address is written. Everything else
// (the health check and the analyze request) builds on it.
// ---------------------------------------------------------------------------
const BACKEND_URL = "http://127.0.0.1:5000";
const ANALYZE_URL = `${BACKEND_URL}/analyze`;
const REPORT_URL = `${BACKEND_URL}/report`;
const HISTORY_URL = `${BACKEND_URL}/history`;

// Decides which colour style a classification gets. The classification TEXT
// itself is always shown exactly as the backend returned it.
// Note: "no indicators found" gets a neutral colour (not green) on purpose,
// because finding nothing does not prove an email is safe.
function classificationClass(classification) {
  if (classification === "phishing") return "class-phishing";
  if (classification === "suspicious") return "class-suspicious";
  return "class-neutral";
}

// Shows one titled list (URLs, domains, IPs, hostnames, timestamps...), or a
// short message if empty.
function IndicatorList({ title, items }) {
  return (
    <div className="result-block">
      <h3>{title}</h3>
      {items && items.length > 0 ? (
        <ul className="plain-list">
          {items.map((item) => (
            <li key={item}>
              <code>{item}</code>
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">None found</p>
      )}
    </div>
  );
}

// Shows one authentication check (SPF / DKIM / DMARC) with its status.
// The backend reports: "verified", "failed" or "unavailable".
function AuthItem({ label, value }) {
  const status = value ?? "not returned";
  return (
    <div className="auth-item">
      <span className="auth-label">{label}</span>
      <span className={`auth-status auth-${status}`}>{status}</span>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Stage 6: IP Source Intelligence
// ---------------------------------------------------------------------------

// Any missing / empty value is shown as "Unavailable".
function orUnavailable(value) {
  return value === null || value === undefined || value === ""
    ? "Unavailable"
    : value;
}

// Friendly labels for the backend's "type" and "status" values.
const IP_TYPE_LABELS = {
  public: "Public",
  private: "Private",
  loopback: "Private / local (loopback)",
  reserved: "Reserved / non-routable",
  invalid: "Invalid",
  unknown: "Unknown",
};

const IP_STATUS_LABELS = {
  available: "Available",
  unavailable: "Unavailable",
  not_geolocated: "Not geolocated (not a public IP)",
  invalid_ip: "Invalid IP address",
};

// ISP and organization are often identical; only show both if they differ.
function ispAndOrganization(item) {
  const parts = [item.isp, item.organization].filter(
    (value, index, all) => value && all.indexOf(value) === index
  );
  return parts.length > 0 ? parts.join(" / ") : "Unavailable";
}

function IPIntelligenceSection({ items }) {
  return (
    <div className="result-block">
      <h3>IP Source Intelligence</h3>
      {items && items.length > 0 ? (
        <ul className="plain-list">
          {items.map((item) => (
            <li key={item.ip}>
              <code>{item.ip}</code>
              <br />
              <strong>Type:</strong> {IP_TYPE_LABELS[item.type] || orUnavailable(item.type)}
              <br />
              <strong>Country:</strong> {orUnavailable(item.country)}
              <br />
              <strong>Region:</strong> {orUnavailable(item.region)}
              <br />
              <strong>City:</strong> {orUnavailable(item.city)}
              <br />
              <strong>ISP / Organization:</strong> {ispAndOrganization(item)}
              <br />
              <strong>ASN:</strong> {orUnavailable(item.asn)}
              <br />
              <strong>Status:</strong> {IP_STATUS_LABELS[item.status] || orUnavailable(item.status)}
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">No IP addresses to look up.</p>
      )}
    </div>
  );
}

// Stage 5: shows the Received-header forensic summary.
// Stage 6: also shows IP Source Intelligence.
function ForensicsSection({ forensics }) {
  if (!forensics || !forensics.available) {
    return (
      <div className="result-block">
        <h3>Header Forensics</h3>
        <p className="muted">
          No "Received:" headers were found in this email, so no relay
          path could be reconstructed.
        </p>
        {/* IPs can still come from the email body, so show them if present. */}
        {forensics &&
          forensics.ip_intelligence &&
          forensics.ip_intelligence.length > 0 && (
            <IPIntelligenceSection items={forensics.ip_intelligence} />
          )}
      </div>
    );
  }

  const headers = forensics.headers || {};

  return (
    <div className="result-block">
      <h3>Header Forensics</h3>
      <p>
        <strong>Received headers found:</strong> {forensics.received_count}
      </p>

      <IndicatorList title="Relay IP Addresses" items={forensics.ips} />
      <IndicatorList title="Relay Hostnames" items={forensics.hostnames} />
      <IndicatorList title="Relay Timestamps" items={forensics.timestamps} />

      {/* Stage 6 */}
      <IPIntelligenceSection items={forensics.ip_intelligence} />

      {headers.reply_to && (
        <p>
          <strong>Reply-To:</strong> {headers.reply_to}
        </p>
      )}
      {headers.return_path && (
        <p>
          <strong>Return-Path:</strong> {headers.return_path}
        </p>
      )}
      {headers.message_id && (
        <p>
          <strong>Message-ID:</strong> {headers.message_id}
        </p>
      )}
      {headers.date && (
        <p>
          <strong>Date:</strong> {headers.date}
        </p>
      )}
      {headers.user_agent && (
        <p>
          <strong>User-Agent / Mailer:</strong> {headers.user_agent}
        </p>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Stage 7: Forensic Report
// ---------------------------------------------------------------------------

// Shows a label and a value; a missing value is shown as "Unavailable".
function ReportField({ label, value }) {
  return (
    <p>
      <strong>{label}:</strong> {orUnavailable(value)}
    </p>
  );
}

// A plain list of strings (index used as key because header lines can repeat).
function ReportStringList({ title, items }) {
  return (
    <>
      <p>
        <strong>{title}:</strong>
      </p>
      {items && items.length > 0 ? (
        <ul className="plain-list">
          {items.map((item, index) => (
            <li key={index}>
              <code>{item}</code>
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">None found</p>
      )}
    </>
  );
}

function ForensicReport({ report }) {
  const [copyStatus, setCopyStatus] = useState("");

  const metadata = report.metadata || {};
  const summary = report.email_summary || {};
  const detection = report.detection_evidence || {};
  const auth = report.authentication_evidence || {};
  const headers = report.header_forensics || {};
  const reasons = detection.reasons || [];
  const notes = report.notes || [];
  const reportJson = JSON.stringify(report, null, 2);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(reportJson);
      setCopyStatus("Copied to clipboard.");
    } catch {
      setCopyStatus("Copy failed. Use Download JSON instead.");
    }
  }

  function handleDownload() {
    const blob = new Blob([reportJson], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${metadata.report_id || "sentrix-report"}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  return (
    <div className="result">
      <h2>Forensic Report</h2>

      {/* Report metadata */}
      <div className="result-block">
        <h3>Report Metadata</h3>
        <ReportField label="Report ID" value={metadata.report_id} />
        <ReportField label="Generated (UTC)" value={metadata.generated_at} />
        <p>
          <strong>Email {metadata.hash_algorithm || "SHA-256"}:</strong>{" "}
          <code style={{ wordBreak: "break-all" }}>
            {orUnavailable(metadata.email_sha256)}
          </code>
        </p>
        <p className="muted small">
          The raw email is not stored in this report; only its hash is.
        </p>
      </div>

      {/* Email summary */}
      <div className="result-block">
        <h3>Email Summary</h3>
        <ReportField label="Subject" value={summary.subject} />
        <ReportField label="Sender" value={summary.sender} />
        <ReportField label="Classification" value={summary.classification} />
        <ReportField label="Risk score" value={summary.risk_score} />
        <ReportField label="Risk score type" value={summary.risk_score_type} />
      </div>

      {/* Detection evidence */}
      <div className="result-block">
        <h3>Detection Evidence</h3>
        {reasons.length > 0 ? (
          <ul className="plain-list">
            {reasons.map((reason, index) => (
              <li key={`${reason.rule}-${index}`}>
                <strong>{reason.rule}</strong> (+{reason.weight}): {reason.detail}
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted">No rules were triggered.</p>
        )}
        <ReportStringList title="Extracted URLs" items={detection.urls} />
        <ReportStringList title="Extracted domains" items={detection.domains} />
        <ReportStringList title="Extracted IPs (email body)" items={detection.ips} />
      </div>

      {/* Authentication evidence */}
      <div className="result-block">
        <h3>Authentication Evidence</h3>
        <div className="auth-row">
          <AuthItem label="SPF" value={auth.SPF} />
          <AuthItem label="DKIM" value={auth.DKIM} />
          <AuthItem label="DMARC" value={auth.DMARC} />
        </div>
      </div>

      {/* Header evidence */}
      <div className="result-block">
        <h3>Header Evidence</h3>
        {!headers.available && (
          <p className="muted">No Received headers were found in this email.</p>
        )}
        <ReportField label="Date" value={headers.date} />
        <ReportField label="From" value={headers.from} />
        <ReportField label="Message-ID" value={headers.message_id} />
        <ReportField label="Reply-To" value={headers.reply_to} />
        <ReportField label="Return-Path" value={headers.return_path} />
        <ReportField label="User-Agent" value={headers.user_agent} />
        <ReportField label="Received count" value={headers.received_count} />
        <ReportStringList title="Received headers" items={headers.received_headers} />
        <ReportStringList title="Hostnames" items={headers.hostnames} />
        <ReportStringList title="Relay IPs" items={headers.ips} />
        <ReportStringList title="Timestamps" items={headers.timestamps} />
      </div>

      {/* IP intelligence (reuses the Stage 6 component) */}
      <IPIntelligenceSection items={report.ip_intelligence} />

      {/* Notes */}
      {notes.length > 0 && (
        <div className="result-block">
          <h3>Notes</h3>
          <ul className="plain-list">
            {notes.map((note, index) => (
              <li key={index} className="muted small">
                {note}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Export */}
      <div className="result-block">
        <h3>Export</h3>
        <button className="analyze-button" onClick={handleDownload}>
          Download JSON
        </button>{" "}
        <button className="analyze-button" onClick={handleCopy}>
          Copy JSON
        </button>
        {copyStatus && <p className="muted small">{copyStatus}</p>}
        <details>
          <summary>View raw report JSON</summary>
          <pre style={{ overflowX: "auto", maxHeight: "24rem" }}>{reportJson}</pre>
        </details>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Stage 8: Analysis History
// ---------------------------------------------------------------------------

// Turns the backend's ISO timestamp (UTC) into a readable local date/time.
function formatDateTime(isoString) {
  if (!isoString) return "Unavailable";
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  return date.toLocaleString("en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "numeric",
    minute: "2-digit",
    hour12: true,
  });
}

// Shows the saved metadata of one history record. Only summary data is
// saved (never the raw email), so no forensic report is rebuilt from it.
function HistoryDetail({ record, onClose }) {
  const detailRef = useRef(null);

  // Make sure the opened details are in view, even for an item near the
  // bottom of a long list.
  useEffect(() => {
    if (detailRef.current && detailRef.current.scrollIntoView) {
      detailRef.current.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }, []);

  return (
    <div className="result-block history-detail" ref={detailRef}>
      <h3>Saved Analysis #{record.id}</h3>
      <ReportField label="ID" value={record.id} />
      <ReportField label="Subject" value={record.subject} />
      <ReportField label="Sender" value={record.sender} />
      <ReportField label="Classification" value={record.classification} />
      <ReportField label="Risk score" value={record.risk_score} />
      <ReportField label="Created" value={formatDateTime(record.created_at)} />
      <p>
        <strong>Email SHA-256:</strong>{" "}
        <code style={{ wordBreak: "break-all" }}>
          {orUnavailable(record.email_sha256)}
        </code>
      </p>
      <p className="muted small">
        The raw email is not stored. Only this summary metadata and the
        email's SHA-256 hash are saved, so the full evidence is not available
        here. Analyze the email again to see it.
      </p>
      <button className="analyze-button" onClick={onClose}>
        Close
      </button>
    </div>
  );
}

function HistorySection({
  history,
  loaded,
  loading,
  error,
  selectedId,
  selected,
  detailLoading,
  selectedError,
  onRefresh,
  onSelect,
  onCloseDetail,
}) {
  return (
    <div className="result">
      <div className="history-header">
        <h2>Analysis History</h2>
        <button
          className="analyze-button history-refresh"
          onClick={onRefresh}
          disabled={loading}
        >
          {loading ? "Refreshing..." : "Refresh History"}
        </button>
      </div>

      {error && <p className="error-message">{error}</p>}

      {!error && loaded && history.length === 0 && (
        <p className="muted">No analysis history yet.</p>
      )}

      {history.length > 0 && (
        <>
          <p className="muted small">Click an entry to view its saved details.</p>
          <ul className="history-list">
            {history.map((record) => {
              const isOpen = selectedId === record.id;
              return (
                <li key={record.id}>
                  <button
                    type="button"
                    className={`history-item ${isOpen ? "history-item-selected" : ""}`}
                    onClick={() => onSelect(record.id)}
                    aria-expanded={isOpen}
                  >
                    <span className="history-top">
                      <span
                        className={`classification history-badge ${classificationClass(
                          record.classification
                        )}`}
                      >
                        {record.classification || "unknown"}
                      </span>
                      <span className="history-score">
                        {orUnavailable(record.risk_score)}
                      </span>
                      <span className="history-hint">
                        {isOpen ? "Hide details \u25B2" : "View details \u25BC"}
                      </span>
                    </span>
                    <span className="history-subject">
                      {record.subject || "(no subject)"}
                    </span>
                    <span className="history-sender muted small">
                      {record.sender || "(no sender)"}
                    </span>
                    <span className="history-date muted small">
                      {formatDateTime(record.created_at)}
                    </span>
                  </button>

                  {/* The details open directly under the item that was clicked. */}
                  {isOpen && detailLoading && (
                    <p className="muted small history-detail-status">
                      Loading saved details...
                    </p>
                  )}
                  {isOpen && selectedError && (
                    <p className="error-message">{selectedError}</p>
                  )}
                  {isOpen && selected && (
                    <HistoryDetail record={selected} onClose={onCloseDetail} />
                  )}
                </li>
              );
            })}
          </ul>
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Stage 9: ML Threat Detection
// ---------------------------------------------------------------------------

const ML_MODEL_LABELS = {
  tfidf_logistic_regression: "TF-IDF + Logistic Regression",
};

const SCORE_TYPE_LABELS = {
  hybrid_rule_ml: "Hybrid Rule + ML",
  heuristic_rule_based: "Rule-based (heuristic)",
};

function MLSection({ result }) {
  const ml = result.ml;
  if (!ml) return null; // older responses without ML data: show nothing

  const breakdown = result.score_breakdown || {};
  const modelName = ML_MODEL_LABELS[ml.model] || orUnavailable(ml.model);
  const scoreType = SCORE_TYPE_LABELS[result.risk_score_type] || orUnavailable(result.risk_score_type);

  return (
    <div className="result-block">
      <h3>ML Threat Detection</h3>
      <p>
        <strong>Model:</strong> {modelName}
      </p>
      <p>
        <strong>Status:</strong> {ml.available ? "Available" : "Unavailable"}
      </p>

      {ml.available ? (
        <>
          <p>
            <strong>ML assessment:</strong> {orUnavailable(ml.classification)}
          </p>
          <p>
            <strong>ML score:</strong> {orUnavailable(ml.score)}/100
          </p>
        </>
      ) : (
        <p className="muted">Using rule-based detection.</p>
      )}

      <p>
        <strong>Overall SENTRIX Risk Score:</strong> {result.risk_score}/100
      </p>
      <p>
        <strong>Score type:</strong> {scoreType}
      </p>

      {ml.available && (
        <p className="muted small">
          Rule score {orUnavailable(breakdown.rule_score)} x {breakdown.rule_weight} + ML score{" "}
          {orUnavailable(breakdown.ml_score)} x {breakdown.ml_weight} ={" "}
          {orUnavailable(breakdown.hybrid_score)}
        </p>
      )}
      <p className="muted small">
        The ML score is an estimate from a model trained on a small demonstration
        dataset. It is an indicative signal, not a certainty or a guarantee.
      </p>
    </div>
  );
}

// Displays the full result returned by POST /analyze.
function AnalysisResult({ result }) {
  const reasons = result.reasons || [];
  const indicators = result.indicators || {};
  const authentication = result.authentication || {};
  const parsed = result.parsed || {};

  return (
    <div className="result">
      <h2>Analysis Result</h2>

      {/* Score + classification */}
      <div className="summary">
        <div className="summary-item">
          <span className="summary-label">Risk Score</span>
          <span className="summary-value">{result.risk_score}</span>
          <span className="muted small">
            {result.risk_score_type === "hybrid_rule_ml"
              ? "Hybrid rule + ML score (0-100), not a probability."
              : "Heuristic rule-based score (0-100), not a probability."}
          </span>
        </div>
        <div className="summary-item">
          <span className="summary-label">Classification</span>
          <span
            className={`classification ${classificationClass(result.classification)}`}
          >
            {result.classification}
          </span>
          {result.classification === "no indicators found" && (
            <span className="muted small">
              {result.ml && result.ml.available
                ? "No rule triggered and the ML model did not flag it. This does not guarantee the email is safe."
                : "No rule triggered. This does not guarantee the email is safe."}
            </span>
          )}
        </div>
      </div>

      {/* Stage 9: ML threat detection */}
      <MLSection result={result} />

      {/* Reasons */}
      <div className="result-block">
        <h3>Reasons</h3>
        {reasons.length > 0 ? (
          <ul className="plain-list">
            {reasons.map((reason) => (
              <li key={reason.rule}>
                <strong>{reason.rule}</strong> (+{reason.weight}): {reason.detail}
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted">No rules were triggered.</p>
        )}
      </div>

      {/* Extracted indicators */}
      <IndicatorList title="Extracted URLs" items={indicators.urls} />
      <IndicatorList title="Extracted Domains" items={indicators.domains} />
      <IndicatorList title="Extracted IP Addresses" items={indicators.ips} />

      {/* Authentication */}
      <div className="result-block">
        <h3>Email Authentication</h3>
        <div className="auth-row">
          <AuthItem label="SPF" value={authentication.SPF} />
          <AuthItem label="DKIM" value={authentication.DKIM} />
          <AuthItem label="DMARC" value={authentication.DMARC} />
        </div>
        <p className="muted small">
          "unavailable" means the pasted email did not contain the headers
          needed to check it.
        </p>
      </div>

      {/* Parsed fields */}
      <div className="result-block">
        <h3>Parsed Email Details</h3>
        <p>
          <strong>Subject:</strong> {parsed.subject || <span className="muted">(none found)</span>}
        </p>
        <p>
          <strong>Sender:</strong> {parsed.sender || <span className="muted">(none found)</span>}
        </p>
      </div>

      {/* Stage 5 + 6: header forensics and IP source intelligence */}
      <ForensicsSection forensics={result.forensics} />

      {result.history_id && (
        <p className="muted small">Saved to history (ID {result.history_id}).</p>
      )}
      {result.save_warning && <p className="muted small">{result.save_warning}</p>}
    </div>
  );
}

function App() {
  // Tracks whether we've successfully reached the Flask backend's
  // /health endpoint. Starts as "checking" so the UI can show a neutral
  // state while the request is in flight.
  const [backendStatus, setBackendStatus] = useState("checking");

  // State for the analyzer:
  const [rawEmail, setRawEmail] = useState(""); // what the user pasted
  const [loading, setLoading] = useState(false); // true while waiting for Flask
  const [error, setError] = useState(""); // message shown if something fails
  const [result, setResult] = useState(null); // the response from /analyze

  // Stage 7 state: the report is built from the exact email that was analyzed.
  const [analyzedEmail, setAnalyzedEmail] = useState("");
  const [report, setReport] = useState(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportError, setReportError] = useState("");

  // Stage 8 state: analysis history.
  const [history, setHistory] = useState([]);
  const [historyLoaded, setHistoryLoaded] = useState(false);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState("");
  const [selectedHistoryId, setSelectedHistoryId] = useState(null); // which item is open
  const [selectedHistory, setSelectedHistory] = useState(null); // its saved metadata
  const [selectedHistoryLoading, setSelectedHistoryLoading] = useState(false);
  const [selectedHistoryError, setSelectedHistoryError] = useState("");
  const latestSelectedRef = useRef(null); // ignores replies for an item that is no longer open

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

  // Stage 8: load the saved history once when the page opens.
  useEffect(() => {
    loadHistory();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Runs when the user clicks "Analyze Email".
  async function handleAnalyze() {
    // Clear anything left over from a previous attempt.
    setError("");
    setResult(null);
    setReport(null);
    setReportError("");

    // 1. Validate: don't send an empty email.
    if (!rawEmail.trim()) {
      setError("Please paste a raw email into the box before analyzing.");
      return;
    }

    setLoading(true);
    try {
      // 2. Send the email to Flask.
      const response = await fetch(ANALYZE_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ raw_email: rawEmail }),
      });

      // 3. Read the JSON reply (if the reply isn't JSON, data stays null).
      let data = null;
      try {
        data = await response.json();
      } catch {
        data = null;
      }

      // 4. Flask replied with an error (for example 400 or 500).
      if (!response.ok) {
        const detail = data && data.error ? data.error : "Unknown error.";
        const extra = data && data.message ? ` (${data.message})` : "";
        throw new Error(`Backend error ${response.status}: ${detail}${extra}`);
      }

      if (!data) {
        throw new Error("The backend sent a reply that could not be read.");
      }

      // 5. Success: show the real result.
      setResult(data);
      setAnalyzedEmail(rawEmail);
      loadHistory(); // Stage 8: the new analysis was just saved - refresh the list
    } catch (err) {
      if (err instanceof TypeError) {
        // fetch() throws a TypeError when it cannot reach the server at all.
        setError(
          `Could not reach the backend at ${ANALYZE_URL}. Make sure Flask is running (python app.py) and try again.`
        );
      } else {
        setError(err.message);
      }
    } finally {
      // Always turn the loading state off, whether it worked or not.
      setLoading(false);
    }
  }

  // Stage 7: runs when the user clicks "Generate Forensic Report".
  async function handleGenerateReport() {
    setReportError("");
    setReport(null);
    setReportLoading(true);
    try {
      const response = await fetch(REPORT_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ raw_email: analyzedEmail }),
      });

      let data = null;
      try {
        data = await response.json();
      } catch {
        data = null;
      }

      if (!response.ok) {
        const detail = data && data.error ? data.error : "Unknown error.";
        throw new Error(`Backend error ${response.status}: ${detail}`);
      }
      if (!data) {
        throw new Error("The backend sent a reply that could not be read.");
      }
      setReport(data);
    } catch (err) {
      if (err instanceof TypeError) {
        setReportError(
          `Could not reach the backend at ${REPORT_URL}. Make sure Flask is running and try again.`
        );
      } else {
        setReportError(err.message);
      }
    } finally {
      setReportLoading(false);
    }
  }

  // Stage 8: fetches the saved history list from the backend.
  async function loadHistory() {
    setHistoryLoading(true);
    setHistoryError("");
    try {
      const response = await fetch(HISTORY_URL);
      let data = null;
      try {
        data = await response.json();
      } catch {
        data = null;
      }
      if (!response.ok || !data || !Array.isArray(data.history)) {
        throw new Error("Unexpected reply from the backend.");
      }
      setHistory(data.history);
    } catch {
      setHistoryError(
        "Could not load analysis history. Make sure the backend is running, then click Refresh History."
      );
    } finally {
      setHistoryLoading(false);
      setHistoryLoaded(true);
    }
  }

  // Stage 8: closes the open history details.
  function handleCloseHistory() {
    latestSelectedRef.current = null;
    setSelectedHistoryId(null);
    setSelectedHistory(null);
    setSelectedHistoryError("");
    setSelectedHistoryLoading(false);
  }

  // Stage 8: clicking a history item opens (or, if already open, closes)
  // its saved metadata directly under that item.
  async function handleSelectHistory(id) {
    if (selectedHistoryId === id) {
      handleCloseHistory(); // clicking the open item again closes it
      return;
    }

    // Show the item as selected immediately, then fetch its details.
    latestSelectedRef.current = id;
    setSelectedHistoryId(id);
    setSelectedHistory(null);
    setSelectedHistoryError("");
    setSelectedHistoryLoading(true);

    try {
      const response = await fetch(`${HISTORY_URL}/${id}`);
      let data = null;
      try {
        data = await response.json();
      } catch {
        data = null;
      }
      if (!response.ok || !data) {
        throw new Error("Could not read that saved analysis.");
      }
      if (latestSelectedRef.current !== id) return; // user clicked something else meanwhile
      setSelectedHistory(data);
    } catch (err) {
      if (latestSelectedRef.current !== id) return;
      setSelectedHistoryError(
        err instanceof TypeError
          ? "Could not reach the backend. Make sure Flask is running."
          : err.message
      );
    } finally {
      if (latestSelectedRef.current === id) setSelectedHistoryLoading(false);
    }
  }

  return (
    <div className="app">
      <h1>Sentrix</h1>
      <p className="tagline">
        AI-Powered Email Threat Detection, GeoLocation and Forensic
        Intelligence Platform
      </p>

      {/*
        This status line is a simple, visible proof that the frontend can
        reach the backend.
      */}
      <p className={`status status-${backendStatus.replace(" ", "-")}`}>
        Backend status: {backendStatus}
      </p>

      {/* ---------------- Analyzer ---------------- */}
      <div className="panel">
        <label htmlFor="raw-email" className="panel-title">
          Paste a complete raw email (headers and body)
        </label>
        <textarea
          id="raw-email"
          className="email-input"
          value={rawEmail}
          onChange={(event) => setRawEmail(event.target.value)}
          placeholder={"From: Name <sender@example.com>\nSubject: ...\n\nEmail body here..."}
          disabled={loading}
        />
        <button
          className="analyze-button"
          onClick={handleAnalyze}
          disabled={loading}
        >
          {loading ? "Analyzing..." : "Analyze Email"}
        </button>

        {error && <p className="error-message">{error}</p>}
      </div>

      {result && (
        <div className="panel">
          <AnalysisResult result={result} />

          {/* Stage 7: forensic report */}
          <button
            className="analyze-button"
            onClick={handleGenerateReport}
            disabled={reportLoading}
          >
            {reportLoading ? "Generating report..." : "Generate Forensic Report"}
          </button>
          {reportError && <p className="error-message">{reportError}</p>}
        </div>
      )}

      {report && (
        <div className="panel">
          <ForensicReport report={report} />
        </div>
      )}

      {/* Stage 8: analysis history */}
      <div className="panel">
        <HistorySection
          history={history}
          loaded={historyLoaded}
          loading={historyLoading}
          error={historyError}
          selectedId={selectedHistoryId}
          selected={selectedHistory}
          detailLoading={selectedHistoryLoading}
          selectedError={selectedHistoryError}
          onRefresh={loadHistory}
          onSelect={handleSelectHistory}
          onCloseDetail={handleCloseHistory}
        />
      </div>
    </div>
  );
}

export default App;
