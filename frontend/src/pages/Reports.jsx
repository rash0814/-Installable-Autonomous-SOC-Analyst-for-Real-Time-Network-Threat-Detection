
import { useState } from "react";
import "../styles/Reports.css";

const API = "http://127.0.0.1:8000";

function localDate(offset = 0) {
  const d = new Date();
  d.setDate(d.getDate() + offset);
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

export default function Reports() {
  const [startDate, setStartDate] = useState(localDate(-6));
  const [endDate, setEndDate] = useState(localDate());
  const [severity, setSeverity] = useState("ALL");
  const [includeTests, setIncludeTests] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function downloadPDF() {
    setError("");
    setSuccess("");

    if (!startDate || !endDate || startDate > endDate) {
      setError("Please select a valid reporting period.");
      return;
    }

    setLoading(true);

    try {
      const params = new URLSearchParams({
        start_date: startDate,
        end_date: endDate,
        severity,
        include_tests: String(includeTests),
      });

      const response = await fetch(
        `${API}/api/reports/pdf?${params.toString()}`
      );

      if (!response.ok) {
        let message = "Unable to generate the security report.";
        try {
          const data = await response.json();
          message = data.detail || message;
        } catch {
          // Keep default error.
        }
        throw new Error(message);
      }

      const blob = await response.blob();

      if (!blob.size) {
        throw new Error("The server returned an empty report.");
      }

      const disposition =
        response.headers.get("content-disposition") || "";

      const match = disposition.match(/filename="([^"]+)"/);
      const filename = match
        ? match[1]
        : `SOC-Security-Report-${endDate}.pdf`;

      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();

      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setSuccess("Security report generated successfully.");
    } catch (err) {
      setError(err.message || "Report generation failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="reports-page">
      <header className="reports-header">
        <div>
          <div className="reports-eyebrow">
            SECURITY OPERATIONS / REPORTING
          </div>
          <h1>Security Reports</h1>
          <p>
            Generate evidence-based security monitoring reports
            from stored detection records.
          </p>
        </div>
        <div className="reports-format">PDF REPORTING</div>
      </header>

      <div className="reports-layout">
        <section className="reports-panel">
          <div className="reports-panel-heading">
            <h2>Report Configuration</h2>
            <p>Choose the records to include in your report.</p>
          </div>

          <div className="reports-field-grid">
            <label className="reports-field">
              <span>Start Date</span>
              <input
                type="date"
                value={startDate}
                max={endDate}
                onChange={(e) => setStartDate(e.target.value)}
              />
            </label>

            <label className="reports-field">
              <span>End Date</span>
              <input
                type="date"
                value={endDate}
                min={startDate}
                onChange={(e) => setEndDate(e.target.value)}
              />
            </label>
          </div>

          <label className="reports-field">
            <span>Severity</span>
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
            >
              <option value="ALL">All Severities</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
          </label>

          <label className="reports-checkbox">
            <input
              type="checkbox"
              checked={includeTests}
              onChange={(e) => setIncludeTests(e.target.checked)}
            />
            <span>
              Include records classified as TEST
              <small>
                Disabled by default to keep test records out of
                operational reports.
              </small>
            </span>
          </label>

          {error && (
            <div className="reports-message reports-error">
              {error}
            </div>
          )}

          {success && (
            <div className="reports-message reports-success">
              {success}
            </div>
          )}

          <button
            className="reports-download"
            disabled={loading}
            onClick={downloadPDF}
          >
            {loading ? "Generating PDF..." : "Generate PDF Report"}
          </button>
        </section>

        <aside className="reports-panel reports-info">
          <div className="reports-panel-heading">
            <h2>Report Contents</h2>
            <p>Structured for operational security review.</p>
          </div>

          <div className="reports-content-list">
            {[
              "Executive Summary",
              "Severity Breakdown",
              "Threat Detection Summary",
              "Alert Register",
              "Detailed Detection Evidence",
              "Findings and Assessment",
              "Recommended Analyst Actions",
              "Report Limitations",
            ].map((item, index) => (
              <div className="reports-content-item" key={item}>
                <span>{String(index + 1).padStart(2, "0")}</span>
                <strong>{item}</strong>
              </div>
            ))}
          </div>

          <div className="reports-note">
            <strong>Evidence integrity</strong>
            <p>
              Reports contain recorded detections, not independently
              confirmed attacks. Source addresses and severity
              classifications require analyst verification.
            </p>
          </div>
        </aside>
      </div>
    </div>
  );
}
