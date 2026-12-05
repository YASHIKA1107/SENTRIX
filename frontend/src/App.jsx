import { useEffect, useRef, useState } from "react";
import "./App.css";

// ---------------------------------------------------------------------------
// Settings you may want to change later.
// BACKEND_URL is the ONLY place the Flask address is written. Everything else
// (the health check and the analyze request) builds on it.
// ---------------------------------------------------------------------------
const BACKEND_URL = "https://sentrix-backend-ux6e.onrender.com";
const ANALYZE_URL = `${BACKEND_URL}/analyze`;
const REPORT_URL = `${BACKEND_URL}/report`;
const EXPLAIN_URL = `${BACKEND_URL}/explain`;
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

// Which severity accent (CSS class "sev-...") a classification belongs to.
function severityKey(classification) {
  if (classification === "phishing") return "phishing";
  if (classification === "suspicious") return "suspicious";
  return "neutral";
}

// Small shield logo for the top bar (drawn inline, so no image file is needed).
function BrandMark() {
  return (
    <svg className="brand-mark" viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <path
        d="M16 2.5 5 6.6v8.2c0 6.6 4.5 11.5 11 14.7 6.5-3.2 11-8.1 11-14.7V6.6L16 2.5Z"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path d="m11 16.2 3.6 3.6 6.6-7" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

// Shows one titled list (URLs, domains, IPs, hostnames, timestamps...), or a
// short message if empty.
function IndicatorList({ title, items }) {
  const count = items && items.length ? items.length : 0;
  return (
    <div className="result-block">
      <h3>
        <span>{title}</span> <span className="count">{count}</span>
      </h3>
      {count > 0 ? (
        <ul className="plain-list indicator-list">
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
const AUTH_HINTS = {
  SPF: "Is the sending server allowed to send for this domain?",
  DKIM: "Is the message signature present and valid?",
  DMARC: "Does the message pass the domain's DMARC policy?",
};

function AuthItem({ label, value, showHint = false }) {
  const status = value ?? "not returned";
  return (
    <div className="auth-item">
      <span className="auth-label">{label}</span>
      <span className={`auth-status auth-${status}`}>{status}</span>
      {showHint && AUTH_HINTS[label] && (
        <span className="auth-hint muted small">{AUTH_HINTS[label]}</span>
      )}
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

function IPIntelligenceSection({ items, asCard = false }) {
  const Heading = asCard ? "h2" : "h3";
  return (
    <div className="result-block">
      {asCard ? (
        <div className="card-head">
          <Heading className="card-title">IP Source Intelligence</Heading>
        </div>
      ) : (
        <Heading>IP Source Intelligence</Heading>
      )}
      {items && items.length > 0 ? (
        <div className="ip-grid">
          {items.map((item) => (
            <div className="ip-card" key={item.ip}>
              <div className="ip-card-head">
                <code>{item.ip}</code>
                <span className={`badge ${IP_TYPE_LABELS[item.type] ? `badge-${item.type}` : ""}`}>
                  {IP_TYPE_LABELS[item.type] || orUnavailable(item.type)}
                </span>
              </div>
              <p className="kv-row">
                <strong>Country:</strong> {orUnavailable(item.country)}
              </p>
              <p className="kv-row">
                <strong>Region:</strong> {orUnavailable(item.region)}
              </p>
              <p className="kv-row">
                <strong>City:</strong> {orUnavailable(item.city)}
              </p>
              <p className="kv-row">
                <strong>ISP / Organization:</strong> {ispAndOrganization(item)}
              </p>
              <p className="kv-row">
                <strong>ASN:</strong> {orUnavailable(item.asn)}
              </p>
              <p className="kv-row">
                <strong>Status:</strong> {IP_STATUS_LABELS[item.status] || orUnavailable(item.status)}
              </p>
            </div>
          ))}
        </div>
      ) : (
        <p className="muted">No IP addresses to look up.</p>
      )}
    </div>
  );
}

// Stage 5: shows the Received-header forensic summary.
// Stage 6: also shows IP Source Intelligence.
function ForensicsSection({ forensics }) {
  const ipItems = forensics ? forensics.ip_intelligence : undefined;
  const hasIpItems = Array.isArray(ipItems) && ipItems.length > 0;

  if (!forensics || !forensics.available) {
    return (
      <>
        <section className="panel">
          <div className="card-head">
            <h2 className="card-title">Header Forensics</h2>
          </div>
          <p className="muted">
            No "Received:" headers were found in this email, so no relay
            path could be reconstructed.
          </p>
        </section>
        {/* IPs can still come from the email body, so show them if present. */}
        {hasIpItems && (
          <section className="panel">
            <IPIntelligenceSection items={ipItems} asCard />
          </section>
        )}
      </>
    );
  }

  const headers = forensics.headers || {};

  return (
    <>
      <section className="panel">
        <div className="card-head">
          <h2 className="card-title">Header Forensics</h2>
        </div>
        <div className="result-block">
          <p className="kv-row">
            <strong>Received headers found:</strong> {forensics.received_count}
          </p>
          {headers.reply_to && (
            <p className="kv-row">
              <strong>Reply-To:</strong> {headers.reply_to}
            </p>
          )}
          {headers.return_path && (
            <p className="kv-row">
              <strong>Return-Path:</strong> {headers.return_path}
            </p>
          )}
          {headers.message_id && (
            <p className="kv-row">
              <strong>Message-ID:</strong> {headers.message_id}
            </p>
          )}
          {headers.date && (
            <p className="kv-row">
              <strong>Date:</strong> {headers.date}
            </p>
          )}
          {headers.user_agent && (
            <p className="kv-row">
              <strong>User-Agent / Mailer:</strong> {headers.user_agent}
            </p>
          )}
        </div>

        <div className="three-col">
          <IndicatorList title="Relay IP Addresses" items={forensics.ips} />
          <IndicatorList title="Relay Hostnames" items={forensics.hostnames} />
          <IndicatorList title="Relay Timestamps" items={forensics.timestamps} />
        </div>
      </section>

      {/* Stage 6 */}
      <section className="panel">
        <IPIntelligenceSection items={forensics.ip_intelligence} asCard />
      </section>
    </>
  );
}

// ---------------------------------------------------------------------------
// Stage 7: Forensic Report
// ---------------------------------------------------------------------------

// Shows a label and a value; a missing value is shown as "Unavailable".
function ReportField({ label, value }) {
  return (
    <p className="kv-row">
      <strong>{label}:</strong> {orUnavailable(value)}
    </p>
  );
}

// A plain list of strings (index used as key because header lines can repeat).
function ReportStringList({ title, items }) {
  return (
    <>
      <p className="list-label">{title}:</p>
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
        <p className="kv-row">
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
        <div className="button-row">
          <button className="analyze-button" onClick={handleDownload}>
            Download JSON
          </button>
          <button className="analyze-button btn-secondary" onClick={handleCopy}>
            Copy JSON
          </button>
        </div>
        {copyStatus && <p className="muted small">{copyStatus}</p>}
        <details>
          <summary>View raw report JSON</summary>
          <pre className="json-view" style={{ overflowX: "auto", maxHeight: "24rem" }}>{reportJson}</pre>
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
      <p className="kv-row">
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
      <button className="analyze-button btn-secondary" onClick={onClose}>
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
        <h2 className="card-title">Analysis History</h2>
        <button
          className="analyze-button btn-secondary history-refresh"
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
                    className={`history-item sev-${severityKey(record.classification)} ${isOpen ? "history-item-selected" : ""}`}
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
                    </span>
                    <span className="history-subject">
                      {record.subject || "(no subject)"}
                    </span>
                    <span className="history-sender muted small">
                      {record.sender || "(no sender)"}
                    </span>
                    <span className="history-bottom">
                      <span className="history-date muted small">
                        {formatDateTime(record.created_at)}
                      </span>
                      <span className="history-hint">
                        {isOpen ? "Hide details \u25B2" : "View details \u25BC"}
                      </span>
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
    <section className="panel">
      <div className="card-head">
        <h2 className="card-title">ML Threat Detection</h2>
      </div>
      <div className="result-block">
        <p className="kv-row">
          <strong>Model:</strong> {modelName}
        </p>
        <p className="kv-row">
          <strong>Status:</strong> {ml.available ? "Available" : "Unavailable"}
        </p>

        {ml.available ? (
          <>
            <p className="kv-row">
              <strong>ML assessment:</strong> {orUnavailable(ml.classification)}
            </p>
            <p className="kv-row">
              <strong>ML score:</strong> {orUnavailable(ml.score)}/100
            </p>
          </>
        ) : (
          <p className="muted">Using rule-based detection.</p>
        )}

        <p className="kv-row">
          <strong>Overall SENTRIX Risk Score:</strong> {result.risk_score}/100
        </p>
        <p className="kv-row">
          <strong>Score type:</strong> {scoreType}
        </p>
      </div>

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
    </section>
  );
}

// ---------------------------------------------------------------------------
// Stage 10: AI Explanation
// ---------------------------------------------------------------------------

// Turns the backend's fixed error code into a friendly sentence. The raw error
// text is never shown - only this wording.
function explanationUnavailableMessage(code) {
  const base = "AI explanation is currently unavailable.";
  if (["not_configured", "missing_api_key", "invalid_config"].includes(code)) {
    return `${base} It has not been set up on this server yet.`;
  }
  if (["timeout", "network_error", "auth_error", "rate_limited", "api_error"].includes(code)) {
    return `${base} The AI service is not responding right now. Please try again later.`;
  }
  if (["bad_response", "rejected_output"].includes(code)) {
    return `${base} The AI reply could not be used.`;
  }
  return `${base} Please try again later.`;
}

// Text from the AI is shown as plain text only (React escapes it). Anything
// that is not a non-empty string is shown as "Unavailable".
function aiText(value) {
  return typeof value === "string" && value.trim() ? value : "Unavailable";
}

// Shows the AI-written explanation. It is kept visually separate from the
// SENTRIX score and classification, which come only from /analyze.
function AIExplanation({ data }) {
  const explanation = data.explanation || {};
  const warningSigns = Array.isArray(explanation.warning_signs)
    ? explanation.warning_signs.filter((item) => typeof item === "string" && item.trim())
    : [];

  return (
    <div className="result">
      <div className="card-head">
        <h2 className="card-title">AI Explanation</h2>
        <span className="badge badge-ai">AI-generated</span>
      </div>
      <p className="muted small card-note">
        This text was written by an AI model from a privacy-filtered summary of
        SENTRIX's analysis. It can be wrong and does not change the risk score or
        classification above.
      </p>

      <div className="result-block">
        <h3>Summary</h3>
        <p>{aiText(explanation.summary)}</p>
      </div>

      <div className="result-block">
        <h3>Warning Signs</h3>
        {warningSigns.length > 0 ? (
          <ul className="plain-list">
            {warningSigns.map((sign, index) => (
              <li key={index}>{sign}</li>
            ))}
          </ul>
        ) : (
          <p className="muted">No specific warning signs were listed.</p>
        )}
      </div>

      <div className="result-block">
        <h3>Authentication</h3>
        <p>{aiText(explanation.authentication_note)}</p>
      </div>

      <div className="result-block">
        <h3>Evidence</h3>
        <p>{aiText(explanation.evidence_summary)}</p>
      </div>

      <div className="result-block">
        <h3>Safety Takeaway</h3>
        <p>{aiText(explanation.safety_takeaway)}</p>
      </div>

      {(data.provider || data.model) && (
        <p className="muted small">Generated by {data.model || data.provider}.</p>
      )}
    </div>
  );
}

// The headline result: classification, risk score and a few quick facts.
// Every value here comes straight from the /analyze response.
function VerdictCard({ result }) {
  const reasons = result.reasons || [];
  const indicators = result.indicators || {};
  const authentication = result.authentication || {};
  const severity = severityKey(result.classification);
  const score =
    typeof result.risk_score === "number" ? Math.max(0, Math.min(100, result.risk_score)) : 0;
  const countOf = (list) => (Array.isArray(list) ? list.length : 0);

  return (
    <section className={`panel verdict sev-${severity}`}>
      <div className="card-head">
        <h2 className="card-title">Analysis Result</h2>
        {result.history_id && (
          <span className="muted small">Saved to history (ID {result.history_id}).</span>
        )}
      </div>

      <div className="summary">
        <div className="summary-item">
          <span className="summary-label">Classification</span>
          <span className={`classification ${classificationClass(result.classification)}`}>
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
        <div className="summary-item">
          <span className="summary-label">Risk Score</span>
          <span className="score-line">
            <span className="summary-value">{result.risk_score}</span>
            <span className="score-max">/100</span>
          </span>
          <div className="meter" role="img" aria-label={`Risk score ${score} out of 100`}>
            <div className="meter-fill" style={{ width: `${score}%` }} />
          </div>
          <span className="muted small">
            {result.risk_score_type === "hybrid_rule_ml"
              ? "Hybrid rule + ML score (0-100), not a probability."
              : "Heuristic rule-based score (0-100), not a probability."}
          </span>
        </div>
      </div>

      <div className="quick-stats">
        <div className="stat">
          <span className="stat-value">{reasons.length}</span>
          <span className="stat-label">Rules triggered</span>
        </div>
        <div className="stat">
          <span className="stat-value">{countOf(indicators.urls)}</span>
          <span className="stat-label">URLs found</span>
        </div>
        <div className="stat">
          <span className="stat-value">{countOf(indicators.domains)}</span>
          <span className="stat-label">Domains found</span>
        </div>
        <div className="stat">
          <span className="stat-value">{countOf(indicators.ips)}</span>
          <span className="stat-label">IPs in body</span>
        </div>
      </div>
      <div className="quick-stats quick-stats-auth">
        {["SPF", "DKIM", "DMARC"].map((name) => {
          const status = authentication[name] ?? "not returned";
          return (
            <div className="stat" key={name}>
              <span className={`auth-status auth-${status}`}>{status}</span>
              <span className="stat-label">{name}</span>
            </div>
          );
        })}
      </div>

      {result.save_warning && <p className="muted small">{result.save_warning}</p>}
    </section>
  );
}

// The supporting evidence, one card per topic. (Header forensics and IP
// intelligence are rendered by ForensicsSection.)
function EvidenceCards({ result }) {
  const reasons = result.reasons || [];
  const indicators = result.indicators || {};
  const authentication = result.authentication || {};
  const parsed = result.parsed || {};

  return (
    <>
      <section className="panel">
        <div className="card-head">
          <h2 className="card-title">Detection Evidence</h2>
        </div>
        <div className="two-col">
          <div className="result-block">
            <h3>
              <span>Reasons</span> <span className="count">{reasons.length}</span>
            </h3>
            {reasons.length > 0 ? (
              <ul className="plain-list reason-list">
                {reasons.map((reason) => (
                  <li key={reason.rule}>
                    <span className="weight-pill">+{reason.weight}</span>
                    <span>
                      <strong>{reason.rule}</strong>
                      {reason.detail && <span className="reason-detail">{reason.detail}</span>}
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted">No rules were triggered.</p>
            )}
          </div>

          <div className="result-block">
            <h3>Parsed Email Details</h3>
            <p className="kv-row">
              <strong>Subject:</strong> {parsed.subject || <span className="muted">(none found)</span>}
            </p>
            <p className="kv-row">
              <strong>Sender:</strong> {parsed.sender || <span className="muted">(none found)</span>}
            </p>
          </div>
        </div>

        <div className="three-col">
          <IndicatorList title="Extracted URLs" items={indicators.urls} />
          <IndicatorList title="Extracted Domains" items={indicators.domains} />
          <IndicatorList title="Extracted IP Addresses" items={indicators.ips} />
        </div>
      </section>

      <section className="panel">
        <div className="card-head">
          <h2 className="card-title">Email Authentication</h2>
        </div>
        <div className="auth-row">
          <AuthItem label="SPF" value={authentication.SPF} showHint />
          <AuthItem label="DKIM" value={authentication.DKIM} showHint />
          <AuthItem label="DMARC" value={authentication.DMARC} showHint />
        </div>
        <p className="muted small">
          "unavailable" means the pasted email did not contain the headers
          needed to check it.
        </p>
      </section>

      {/* Stage 9: ML threat detection */}
      <MLSection result={result} />

      {/* Stage 5 + 6: header forensics and IP source intelligence */}
      <ForensicsSection forensics={result.forensics} />
    </>
  );
}

// Shown before the first analysis, so a first-time user knows what to do.
function EmptyState() {
  return (
    <section className="panel empty-state">
      <div className="card-head">
        <h2 className="card-title">How SENTRIX works</h2>
      </div>
      <ol className="steps">
        <li>
          <strong>Paste</strong> a complete raw email, including its headers, into the box above.
        </li>
        <li>
          <strong>Analyze</strong> it to get a risk score from rule-based checks and a machine-learning
          model, plus authentication, header and IP forensics.
        </li>
        <li>
          <strong>Go deeper</strong> with an AI-written explanation or a downloadable forensic report.
        </li>
      </ol>
      <p className="muted small">
        Tip: in most mail apps the raw message is under "Show original" or "View message source".
      </p>
    </section>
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

  // Stage 10 state: the AI explanation of the CURRENT analysis (never saved anywhere).
  const [explanation, setExplanation] = useState(null); // { explanation, provider, model }
  const [explanationLoading, setExplanationLoading] = useState(false);
  const [explanationError, setExplanationError] = useState("");
  const explainRequestRef = useRef(0); // lets us ignore replies that arrive after a new analysis

  // UI only: bring a newly generated explanation / report into view.
  const explanationPanelRef = useRef(null);
  const reportPanelRef = useRef(null);
  useEffect(() => {
    const el = explanationPanelRef.current;
    if (explanation && el && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "start" });
    }
  }, [explanation]);
  const verdictAnchorRef = useRef(null);
  useEffect(() => {
    const el = verdictAnchorRef.current;
    if (result && el && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "start" });
    }
  }, [result]);
  useEffect(() => {
    const el = reportPanelRef.current;
    if (report && el && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "start" });
    }
  }, [report]);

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
    explainRequestRef.current += 1; // any explanation request still in flight is now out of date
    setExplanation(null);
    setExplanationError("");
    setExplanationLoading(false);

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

  // Stage 10: runs ONLY when the user clicks "Generate AI Explanation".
  // The browser talks only to the SENTRIX backend; the backend decides what
  // (privacy-filtered) information the AI service receives.
  async function handleGenerateExplanation() {
    const requestId = explainRequestRef.current + 1;
    explainRequestRef.current = requestId;
    setExplanation(null);
    setExplanationError("");
    setExplanationLoading(true);

    try {
      const response = await fetch(EXPLAIN_URL, {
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

      if (requestId !== explainRequestRef.current) return; // a newer request or analysis took over

      if (response.ok && data && data.ok === true && data.explanation && typeof data.explanation === "object") {
        setExplanation({
          explanation: data.explanation,
          provider: typeof data.provider === "string" ? data.provider : "",
          model: typeof data.model === "string" ? data.model : "",
        });
      } else {
        const code = data && data.error && typeof data.error.code === "string" ? data.error.code : "";
        setExplanationError(explanationUnavailableMessage(code));
      }
    } catch (err) {
      if (requestId !== explainRequestRef.current) return;
      setExplanationError(
        err instanceof TypeError
          ? "AI explanation is currently unavailable. Could not reach the SENTRIX backend."
          : explanationUnavailableMessage("")
      );
    } finally {
      if (requestId === explainRequestRef.current) setExplanationLoading(false);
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
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <BrandMark />
            <div>
              <h1 className="brand-name">Sentrix</h1>
              <p className="tagline">
                AI-Powered Email Threat Detection, GeoLocation and Forensic
                Intelligence Platform
              </p>
            </div>
          </div>

          {/*
            This status pill is a simple, visible proof that the frontend can
            reach the backend.
          */}
          <p className={`status status-${backendStatus.replace(" ", "-")}`}>
            Backend status: {backendStatus}
          </p>
        </div>
      </header>

      <div className="container">
        <div className="layout">
          <main className="main-col">
            {/* ---------------- Analyzer ---------------- */}
            <section className="panel analyzer">
              <div className="card-head">
                <h2 className="card-title">Analyze an email</h2>
              </div>
              <label htmlFor="raw-email" className="panel-title">
                Paste a complete raw email (headers and body)
              </label>
              <p className="field-hint">
                Include the full headers for the most complete analysis: authentication
                results, relay path and IP intelligence.
              </p>
              <textarea
                id="raw-email"
                className="email-input"
                value={rawEmail}
                onChange={(event) => setRawEmail(event.target.value)}
                placeholder={"From: Name <sender@example.com>\nSubject: ...\n\nEmail body here..."}
                disabled={loading}
              />
              <div className="form-actions">
                <button
                  className="analyze-button btn-lg"
                  onClick={handleAnalyze}
                  disabled={loading}
                >
                  {loading ? "Analyzing..." : "Analyze Email"}
                </button>
                <span className="muted small">
                  The raw email is not stored; only summary metadata is saved to history.
                </span>
              </div>

              {error && (
                <p className="error-message" role="alert">
                  {error}
                </p>
              )}
            </section>

            {!result && <EmptyState />}

            {result && (
              <>
                <div className="scroll-anchor" ref={verdictAnchorRef}>
                  <VerdictCard result={result} />
                </div>

                {/* Next steps: both actions run only when the user clicks. */}
                <section className="panel">
                  <div className="card-head">
                    <h2 className="card-title">Next steps</h2>
                  </div>
                  <div className="actions-grid">
                    {/* Stage 10: AI explanation (only when the user asks for it) */}
                    <div className="action-tile action-ai">
                      <h3 className="action-title">AI explanation</h3>
                      <p className="muted small">
                        A plain-language explanation of why this email was flagged. Your email
                        is analyzed on the SENTRIX server; only a privacy-filtered summary is
                        sent to the AI service.
                      </p>
                      <button
                        className="analyze-button btn-ai"
                        onClick={handleGenerateExplanation}
                        disabled={explanationLoading}
                        aria-busy={explanationLoading}
                      >
                        {explanationLoading
                          ? "Generating..."
                          : explanation
                            ? "Regenerate AI Explanation"
                            : "Generate AI Explanation"}
                      </button>
                      {explanationError && (
                        <p className="error-message" role="alert">
                          {explanationError}
                        </p>
                      )}
                    </div>

                    {/* Stage 7: forensic report */}
                    <div className="action-tile">
                      <h3 className="action-title">Forensic report</h3>
                      <p className="muted small">
                        A structured evidence package with the email's SHA-256 hash, which you
                        can download or copy as JSON.
                      </p>
                      <button
                        className="analyze-button"
                        onClick={handleGenerateReport}
                        disabled={reportLoading}
                      >
                        {reportLoading ? "Generating report..." : "Generate Forensic Report"}
                      </button>
                      {reportError && (
                        <p className="error-message" role="alert">
                          {reportError}
                        </p>
                      )}
                    </div>
                  </div>
                </section>

                {explanation && (
                  <section className="panel ai-card" ref={explanationPanelRef}>
                    <AIExplanation data={explanation} />
                  </section>
                )}

                <EvidenceCards result={result} />

                {report && (
                  <section className="panel report-card" ref={reportPanelRef}>
                    <ForensicReport report={report} />
                  </section>
                )}
              </>
            )}
          </main>

          {/* Stage 8: analysis history */}
          <aside className="sidebar">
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
          </aside>
        </div>
      </div>

      <footer className="site-footer">
        SENTRIX is a college minor project. Scores and explanations are indicative
        signals, not a guarantee that an email is safe or malicious.
      </footer>
    </div>
  );
}

export default App;