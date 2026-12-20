
import { useEffect, useState } from "react";
import "./App.css";
import Auth from "./Auth.jsx";

const DEFAULT_API_URL = "http://127.0.0.1:8000";
const SETTINGS_KEY = "soc-log-analyzer-settings";
const TOKEN_KEY = "soc-log-analyzer-token";
const USER_KEY = "soc-log-analyzer-user";

const navigation = [
  { name: "Overview", icon: "O" },
  { name: "Log Analysis", icon: "L" },
  { name: "Incidents", icon: "!" },
  { name: "Reports", icon: "R" },
  { name: "Settings", icon: "S" },
];

function getSavedApiUrl() {
  try {
    const saved = JSON.parse(localStorage.getItem(SETTINGS_KEY));
    return saved?.apiUrl || DEFAULT_API_URL;
  } catch {
    return DEFAULT_API_URL;
  }
}

function getSavedUser() {
  try {
    return JSON.parse(localStorage.getItem(USER_KEY));
  } catch {
    return null;
  }
}

function PageHeading({ title, description }) {
  return (
    <div className="page-heading">
      <div>
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
    </div>
  );
}

function StatCard({ title, value, description }) {
  const styles = {
    "Total Logs": ["#", "#36cdb8", "#17323b"],
    "Failed Logins": ["!", "#ff828b", "#48262e"],
    "Unique Source IPs": ["@", "#65a9ff", "#192f4a"],
    "Suspicious IPs": ["*", "#f4bd69", "#403421"],
    "Total Incidents": ["#", "#36cdb8", "#17323b"],
    "Failed Attempts": ["!", "#ff828b", "#48262e"],
    "High Severity": ["*", "#f4bd69", "#403421"],
  };

  const [icon, color, background] =
    styles[title] || styles["Total Logs"];

  return (
    <div className="stat-card">
      <div className="stat-top">
        <span>{title}</span>
        <b style={{ color, background }}>{icon}</b>
      </div>
      <h2 style={{ color }}>{value}</h2>
      <p>{description}</p>
    </div>
  );
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => {
    const entities = {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    };
    return entities[character];
  });
}

function escapeCsv(value) {
  return `"${String(value ?? "").replace(/"/g, '""')}"`;
}

function downloadFile(content, fileName, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = url;
  link.download = fileName;
  document.body.appendChild(link);
  link.click();
  link.remove();

  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function Overview({ analysis }) {
  const suspiciousCount = analysis?.suspicious_ips?.length ?? 0;

  const severityCounts = {
    High: 0,
    Medium: 0,
    Low: 0,
  };

  analysis?.suspicious_ips?.forEach((item) => {
    if (severityCounts[item.severity] !== undefined) {
      severityCounts[item.severity] += 1;
    }
  });

  return (
    <>
      <PageHeading
        title="Security Overview"
        description="Monitor your log analysis activity and security events."
      />

      <div className="stats-grid">
        <StatCard title="Total Logs" value={analysis?.total_logs ?? "--"} description="Latest analysis" />
        <StatCard title="Failed Logins" value={analysis?.failed_logins ?? "--"} description="Latest analysis" />
        <StatCard title="Unique Source IPs" value={analysis?.unique_source_ips ?? "--"} description="Latest analysis" />
        <StatCard title="Suspicious IPs" value={analysis ? suspiciousCount : "--"} description="Latest analysis" />
      </div>

      <div className="dashboard-grid">
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2>Threat Severity</h2>
              <p>Latest analysis results</p>
            </div>
          </div>

          {analysis ? (
            <div className="severity-list">
              {Object.entries(severityCounts).map(([severity, count]) => (
                <div className="severity-item" key={severity}>
                  <span>{severity}</span>
                  <strong>{count}</strong>
                </div>
              ))}
            </div>
          ) : (
            <p className="empty-state">Upload a log file to see threat severity statistics.</p>
          )}
        </section>

        <section className="panel">
          <div className="panel-header">
            <div>
              <h2>Analysis Status</h2>
              <p>Current session</p>
            </div>
          </div>
          <div className="status-content">
            <h3>{analysis ? "Analysis completed" : "No analysis yet"}</h3>
            <p>
              {analysis
                ? "Your latest log file was successfully analyzed."
                : "Go to Log Analysis to upload your first .log file."}
            </p>
          </div>
        </section>
      </div>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2>Recent Security Events</h2>
            <p>Events from the latest analysis</p>
          </div>
        </div>

        {analysis?.failed_login_events?.length > 0 ? (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>SOURCE IP</th>
                  <th>EVENT</th>
                  <th>STATUS</th>
                </tr>
              </thead>
              <tbody>
                {analysis.failed_login_events.slice(0, 10).map((item, index) => (
                  <tr key={index}>
                    <td>{item.source_ip || "Unknown"}</td>
                    <td>{item.log || "Failed login"}</td>
                    <td>Detected</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="empty-state">
            {analysis
              ? "No failed login events found in the latest analysis."
              : "Upload a log file to view security events."}
          </p>
        )}
      </section>
    </>
  );
}

function LogAnalysis({ onAnalysisComplete, apiUrl, token }) {
  const [file, setFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  function handleFileChange(event) {
    const selectedFile = event.target.files?.[0];

    setError("");
    setResult(null);
    setFile(null);

    if (!selectedFile) return;

    if (!selectedFile.name.toLowerCase().endsWith(".log")) {
      setError("Only .log files are supported.");
      event.target.value = "";
      return;
    }

    if (selectedFile.size > 10 * 1024 * 1024) {
      setError("File size must be 10 MB or less.");
      event.target.value = "";
      return;
    }

    setFile(selectedFile);
  }

  async function handleAnalyze() {
    if (!file) {
      setError("Please select a .log file first.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const formData = new FormData();
      formData.append("file", file);

      const response = await fetch(`${apiUrl}/api/analyze`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
        },
        body: formData,
      });

      const data = await response.json();

      if (response.status === 401) {
        throw new Error("Your session has expired. Please log in again.");
      }

      if (!response.ok) {
        throw new Error(data.detail || "Analysis failed.");
      }

      if (!data.analysis) {
        throw new Error("Unexpected response from the analysis API.");
      }

      setResult(data);
      onAnalysisComplete(data.analysis);
    } catch (err) {
      setError(
        err.message ||
          "Could not connect to the backend. Check that the API is running."
      );
    } finally {
      setLoading(false);
    }
  }

  const analysis = result?.analysis;

  return (
    <>
      <PageHeading
        title="Log Analysis"
        description="Upload a log file and analyze it for suspicious activity."
      />

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2>Upload Log File</h2>
            <p>Select a .log file to start analysis. Maximum size: 10 MB.</p>
          </div>
        </div>

        <div className="upload-area">
          <input type="file" accept=".log" onChange={handleFileChange} />
          {file && <p>Selected file: {file.name}</p>}

          <button
            type="button"
            onClick={handleAnalyze}
            disabled={!file || loading}
            className="primary-button"
          >
            {loading ? "Analyzing..." : "Analyze Log"}
          </button>
        </div>

        {error && <p className="error-message">{error}</p>}
      </section>

      {analysis && (
        <>
          <div className="stats-grid">
            <StatCard title="Total Logs" value={analysis.total_logs} description="Lines processed" />
            <StatCard title="Failed Logins" value={analysis.failed_logins} description="Failed login events" />
            <StatCard title="Unique Source IPs" value={analysis.unique_source_ips} description="Unique IP addresses" />
            <StatCard title="Suspicious IPs" value={analysis.suspicious_ips.length} description="Flagged addresses" />
          </div>

          <section className="panel">
            <div className="panel-header">
              <div>
                <h2>Suspicious IP Addresses</h2>
                <p>Results from the uploaded file</p>
              </div>
            </div>

            {analysis.suspicious_ips.length > 0 ? (
              <div className="table-wrapper">
                <table>
                  <thead>
                    <tr>
                      <th>IP ADDRESS</th>
                      <th>FAILED ATTEMPTS</th>
                      <th>SEVERITY</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analysis.suspicious_ips.map((item, index) => (
                      <tr key={`${item.ip}-${index}`}>
                        <td>{item.ip}</td>
                        <td>{item.failed_attempts}</td>
                        <td>
                          <span className={`severity-badge ${String(item.severity || "").toLowerCase()}`}>
                            {item.severity}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="empty-state">No suspicious IP addresses were detected.</p>
            )}
          </section>

          <section className="panel">
            <div className="panel-header">
              <div>
                <h2>Failed Login Events</h2>
                <p>Detected failed login records</p>
              </div>
            </div>

            {analysis.failed_login_events.length > 0 ? (
              <div className="table-wrapper">
                <table>
                  <thead>
                    <tr>
                      <th>SOURCE IP</th>
                      <th>EVENT</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analysis.failed_login_events.map((item, index) => (
                      <tr key={index}>
                        <td>{item.source_ip || "Unknown"}</td>
                        <td>{item.log || "Failed login"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="empty-state">No failed login events found.</p>
            )}
          </section>
        </>
      )}
    </>
  );
}

function Incidents({ analysis }) {
  const incidents = analysis?.suspicious_ips || [];

  const totalFailedAttempts = incidents.reduce(
    (total, item) => total + (Number(item.failed_attempts) || 0),
    0
  );

  const highSeverityCount = incidents.filter(
    (item) => item.severity === "High"
  ).length;

  return (
    <>
      <PageHeading
        title="Incidents"
        description="Review suspicious IP addresses detected during log analysis."
      />

      <div className="stats-grid">
        <StatCard title="Total Incidents" value={analysis ? incidents.length : "--"} description="Detected suspicious IPs" />
        <StatCard title="Failed Attempts" value={analysis ? totalFailedAttempts : "--"} description="Attempts from suspicious IPs" />
        <StatCard title="Unique Source IPs" value={analysis?.unique_source_ips ?? "--"} description="Unique IP addresses" />
        <StatCard title="High Severity" value={analysis ? highSeverityCount : "--"} description="High severity incidents" />
      </div>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2>Detected Incidents</h2>
            <p>Generated from the latest log analysis</p>
          </div>
        </div>

        {incidents.length > 0 ? (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>INCIDENT</th>
                  <th>SOURCE IP</th>
                  <th>FAILED ATTEMPTS</th>
                  <th>SEVERITY</th>
                  <th>STATUS</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((item, index) => (
                  <tr key={`${item.ip}-${index}`}>
                    <td>INC-{String(index + 1).padStart(3, "0")}</td>
                    <td>{item.ip || "Unknown"}</td>
                    <td>{item.failed_attempts ?? 0}</td>
                    <td>
                      <span className={`severity-badge ${String(item.severity || "").toLowerCase()}`}>
                        {item.severity || "Unknown"}
                      </span>
                    </td>
                    <td>Detected</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty-state">
            <h3>No incidents available</h3>
            <p>
              {analysis
                ? "No suspicious IP addresses were detected in the latest analysis."
                : "Upload and analyze a .log file to generate incident records."}
            </p>
          </div>
        )}
      </section>
    </>
  );
}

function Reports({ analysis }) {
  const [exportError, setExportError] = useState("");

  const suspiciousIPs = analysis?.suspicious_ips || [];
  const failedEvents = analysis?.failed_login_events || [];

  const highSeverityCount = suspiciousIPs.filter(
    (item) => item.severity === "High"
  ).length;

  function handleHtmlExport() {
    if (!analysis) return;

    setExportError("");

    try {
      const generatedAt = new Date().toLocaleString();

      const suspiciousRows = suspiciousIPs.length
        ? suspiciousIPs.map((item, index) => `
            <tr>
              <td>INC-${String(index + 1).padStart(3, "0")}</td>
              <td>${escapeHtml(item.ip || "Unknown")}</td>
              <td>${escapeHtml(item.failed_attempts ?? 0)}</td>
              <td>${escapeHtml(item.severity || "Unknown")}</td>
              <td>Detected</td>
            </tr>
          `).join("")
        : '<tr><td colspan="5">No suspicious IP addresses detected.</td></tr>';

      const eventRows = failedEvents.length
        ? failedEvents.map((item) => `
            <tr>
              <td>${escapeHtml(item.source_ip || "Unknown")}</td>
              <td>${escapeHtml(item.log || "Failed login")}</td>
            </tr>
          `).join("")
        : '<tr><td colspan="2">No failed login events found.</td></tr>';

      const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SOC Log Analyzer Report</title>
<style>
body{margin:0;padding:32px;background:#f4f7fb;color:#172033;font-family:Arial,sans-serif}
.container{max-width:1100px;margin:auto;background:white;padding:32px;border-radius:12px}
.subtitle{color:#68758a}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:16px;margin:28px 0}
.card{padding:20px;background:#f1f5f9;border-radius:9px}
.card span{display:block;color:#68758a;font-size:13px}
.card strong{display:block;font-size:28px;margin-top:10px}
h2{margin-top:32px}
table{width:100%;border-collapse:collapse;margin-top:16px}
th,td{text-align:left;padding:12px;border-bottom:1px solid #e5eaf1;overflow-wrap:anywhere}
th{background:#f1f5f9;font-size:12px}
.footer{margin-top:36px;color:#68758a;font-size:12px}
@media print{body{background:white;padding:0}.container{padding:0}}
</style>
</head>
<body>
<div class="container">
<h1>SOC Log Analyzer</h1>
<p class="subtitle">Security Analysis Report</p>
<p>Generated: ${escapeHtml(generatedAt)}</p>
<div class="cards">
<div class="card"><span>Total Logs</span><strong>${escapeHtml(analysis.total_logs)}</strong></div>
<div class="card"><span>Failed Logins</span><strong>${escapeHtml(analysis.failed_logins)}</strong></div>
<div class="card"><span>Unique Source IPs</span><strong>${escapeHtml(analysis.unique_source_ips)}</strong></div>
<div class="card"><span>Suspicious IPs</span><strong>${suspiciousIPs.length}</strong></div>
<div class="card"><span>High Severity</span><strong>${highSeverityCount}</strong></div>
</div>
<h2>Detected Incidents</h2>
<table>
<thead><tr><th>Incident</th><th>Source IP</th><th>Failed Attempts</th><th>Severity</th><th>Status</th></tr></thead>
<tbody>${suspiciousRows}</tbody>
</table>
<h2>Failed Login Events</h2>
<table>
<thead><tr><th>Source IP</th><th>Event</th></tr></thead>
<tbody>${eventRows}</tbody>
</table>
<p class="footer">Generated by SOC Log Analyzer. Results are from the latest analysis in the current application session.</p>
</div>
</body>
</html>`;

      downloadFile(html, "SOC_Log_Analysis_Report.html", "text/html;charset=utf-8");
    } catch {
      setExportError("Could not generate the HTML report.");
    }
  }

  function handleCsvExport() {
    if (!analysis) return;

    setExportError("");

    try {
      const rows = [
        ["Record Type", "Metric / Event", "Value / Source IP", "Failed Attempts", "Severity", "Details"],
        ["Summary", "Total Logs", analysis.total_logs, "", "", ""],
        ["Summary", "Failed Logins", analysis.failed_logins, "", "", ""],
        ["Summary", "Unique Source IPs", analysis.unique_source_ips, "", "", ""],
        ["Summary", "Suspicious IPs", suspiciousIPs.length, "", "", ""],
        ["Summary", "High Severity Incidents", highSeverityCount, "", "", ""],
      ];

      suspiciousIPs.forEach((item, index) => {
        rows.push([
          "Incident",
          `INC-${String(index + 1).padStart(3, "0")}`,
          item.ip || "Unknown",
          item.failed_attempts ?? 0,
          item.severity || "Unknown",
          "Detected",
        ]);
      });

      failedEvents.forEach((item) => {
        rows.push([
          "Failed Login Event",
          "Failed Login",
          item.source_ip || "Unknown",
          "",
          "",
          item.log || "",
        ]);
      });

      const csv = "\uFEFF" + rows
        .map((row) => row.map(escapeCsv).join(","))
        .join("\r\n");

      downloadFile(csv, "SOC_Log_Analysis_Report.csv", "text/csv;charset=utf-8");
    } catch {
      setExportError("Could not generate the CSV report.");
    }
  }

  return (
    <>
      <PageHeading
        title="Reports"
        description="Review and export security analysis reports."
      />

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2>Security Reports</h2>
            <p>Generate downloadable reports from your latest log analysis.</p>
          </div>
        </div>

        {!analysis ? (
          <div className="empty-state">
            <h3>No report data available</h3>
            <p>First upload and analyze a .log file in the Log Analysis section.</p>
          </div>
        ) : (
          <>
            <div className="stats-grid">
              <StatCard title="Total Logs" value={analysis.total_logs} description="Processed log lines" />
              <StatCard title="Failed Logins" value={analysis.failed_logins} description="Detected events" />
              <StatCard title="Suspicious IPs" value={suspiciousIPs.length} description="Flagged addresses" />
              <StatCard title="High Severity" value={highSeverityCount} description="High severity incidents" />
            </div>

            <div style={{ marginTop: "24px" }}>
              <h3>Export Report</h3>
              <p>Download a report containing your latest analysis results.</p>

              <div style={{ display: "flex", gap: "12px", flexWrap: "wrap", marginTop: "18px" }}>
                <button type="button" className="primary-button" onClick={handleHtmlExport}>
                  Download HTML Report
                </button>
                <button type="button" className="primary-button" onClick={handleCsvExport}>
                  Export CSV
                </button>
              </div>

              {exportError && <p className="error-message">{exportError}</p>}
            </div>
          </>
        )}
      </section>
    </>
  );
}

function Settings({ apiUrl, onSave, onRestore }) {
  const [inputUrl, setInputUrl] = useState(apiUrl);
  const [message, setMessage] = useState("");
  const [messageType, setMessageType] = useState("");
  const [testing, setTesting] = useState(false);

  function handleSave() {
    const cleanedUrl = inputUrl.trim().replace(/\/+$/, "");

    if (!cleanedUrl) {
      setMessageType("error");
      setMessage("Backend API URL cannot be empty.");
      return;
    }

    try {
      const parsed = new URL(cleanedUrl);

      if (!["http:", "https:"].includes(parsed.protocol)) {
        throw new Error("Invalid protocol");
      }

      onSave(cleanedUrl);
      setInputUrl(cleanedUrl);
      setMessageType("success");
      setMessage("Settings saved successfully.");
    } catch {
      setMessageType("error");
      setMessage("Enter a valid HTTP or HTTPS URL.");
    }
  }

  function handleRestore() {
    setInputUrl(DEFAULT_API_URL);
    onRestore();
    setMessageType("success");
    setMessage("Default API URL restored and saved.");
  }

  async function handleConnectionTest() {
    const cleanedUrl = inputUrl.trim().replace(/\/+$/, "");

    if (!cleanedUrl) {
      setMessageType("error");
      setMessage("Enter a backend API URL first.");
      return;
    }

    try {
      const parsed = new URL(cleanedUrl);

      if (!["http:", "https:"].includes(parsed.protocol)) {
        throw new Error("Invalid URL");
      }
    } catch {
      setMessageType("error");
      setMessage("Enter a valid HTTP or HTTPS URL.");
      return;
    }

    setTesting(true);
    setMessage("Testing backend connection...");
    setMessageType("info");

    try {
      const response = await fetch(`${cleanedUrl}/api/health`, {
        method: "GET",
      });

      if (!response.ok) {
        throw new Error(`Backend returned HTTP ${response.status}.`);
      }

      const data = await response.json();

      setMessageType("success");
      setMessage(
        data.status
          ? `Backend connection successful. Status: ${data.status}`
          : "Backend connection successful."
      );
    } catch (error) {
      setMessageType("error");
      setMessage(
        error.message ||
          "Could not connect. Check the URL, backend server and CORS settings."
      );
    } finally {
      setTesting(false);
    }
  }

  return (
    <>
      <PageHeading
        title="Settings"
        description="Configure your SOC Log Analyzer preferences."
      />

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2>Application Settings</h2>
            <p>Manage your backend connection.</p>
          </div>
        </div>

        <div style={{ marginBottom: "24px" }}>
          <p><strong>Application:</strong> SOC Log Analyzer</p>
          <p><strong>Version:</strong> 1.1.0</p>
        </div>

        <div style={{ maxWidth: "600px" }}>
          <label
            htmlFor="backend-api-url"
            style={{ display: "block", marginBottom: "10px", fontWeight: 600 }}
          >
            Backend API URL
          </label>

          <input
            id="backend-api-url"
            type="url"
            value={inputUrl}
            onChange={(event) => setInputUrl(event.target.value)}
            placeholder="http://127.0.0.1:8000"
            style={{
              width: "100%",
              padding: "12px",
              borderRadius: "8px",
              border: "1px solid #526071",
              background: "#111c2b",
              color: "white",
              boxSizing: "border-box",
            }}
          />

          <p style={{ fontSize: "13px", opacity: 0.7, marginTop: "8px" }}>
            Example: http://127.0.0.1:8000
          </p>

          <div style={{ display: "flex", gap: "10px", flexWrap: "wrap", marginTop: "18px" }}>
            <button type="button" className="primary-button" onClick={handleSave}>
              Save Settings
            </button>

            <button
              type="button"
              className="primary-button"
              onClick={handleConnectionTest}
              disabled={testing}
            >
              {testing ? "Testing..." : "Test Connection"}
            </button>

            <button
              type="button"
              className="primary-button"
              onClick={handleRestore}
            >
              Restore Default
            </button>
          </div>

          {message && (
            <p
              role="status"
              style={{
                marginTop: "16px",
                color:
                  messageType === "error"
                    ? "#ff828b"
                    : messageType === "success"
                      ? "#36cdb8"
                      : "#65a9ff",
              }}
            >
              {message}
            </p>
          )}
        </div>
      </section>
    </>
  );
}

function App() {
  const [activePage, setActivePage] = useState("Overview");
  const [latestAnalysis, setLatestAnalysis] = useState(null);
  const [apiUrl, setApiUrl] = useState(getSavedApiUrl);

  const [token, setToken] = useState(
    () => localStorage.getItem(TOKEN_KEY)
  );
  const [user, setUser] = useState(getSavedUser);
  const [authChecked, setAuthChecked] = useState(false);

  useEffect(() => {
    let active = true;

    async function verifySession() {
      if (!token) {
        if (active) {
          setUser(null);
          localStorage.removeItem(USER_KEY);
          setAuthChecked(true);
        }
        return;
      }

      try {
        const response = await fetch(`${apiUrl}/api/auth/me`, {
          method: "GET",
          headers: {
            Authorization: `Bearer ${token}`,
          },
        });

        if (!response.ok) {
          throw new Error("Session is invalid or expired.");
        }

        const data = await response.json();

        if (active) {
          setUser(data.user);
          localStorage.setItem(USER_KEY, JSON.stringify(data.user));
        }
      } catch {
        if (active) {
          localStorage.removeItem(TOKEN_KEY);
          localStorage.removeItem(USER_KEY);
          setToken(null);
          setUser(null);
        }
      } finally {
        if (active) {
          setAuthChecked(true);
        }
      }
    }

    verifySession();

    return () => {
      active = false;
    };
  }, [apiUrl, token]);

  function handleLogin(data) {
    localStorage.setItem(TOKEN_KEY, data.access_token);
    localStorage.setItem(USER_KEY, JSON.stringify(data.user));

    setToken(data.access_token);
    setUser(data.user);
    setLatestAnalysis(null);
    setActivePage("Overview");
    setAuthChecked(true);
  }

  async function handleLogout() {
    const currentToken = token;

    try {
      if (currentToken) {
        await fetch(`${apiUrl}/api/auth/logout`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${currentToken}`,
          },
        });
      }
    } catch {
      // Local logout still proceeds if the backend is unavailable.
    } finally {
      localStorage.removeItem(TOKEN_KEY);
      localStorage.removeItem(USER_KEY);

      setToken(null);
      setUser(null);
      setLatestAnalysis(null);
      setActivePage("Overview");
      setAuthChecked(true);
    }
  }

  function saveApiUrl(newUrl) {
    localStorage.setItem(
      SETTINGS_KEY,
      JSON.stringify({ apiUrl: newUrl })
    );
    setApiUrl(newUrl);
  }

  function restoreApiUrl() {
    localStorage.setItem(
      SETTINGS_KEY,
      JSON.stringify({ apiUrl: DEFAULT_API_URL })
    );
    setApiUrl(DEFAULT_API_URL);
  }

  if (!authChecked) {
    return (
      <div className="auth-screen">
        <div className="auth-card">
          <h2>Checking your session...</h2>
          <p className="auth-subtitle">Please wait.</p>
        </div>
      </div>
    );
  }

  if (!token || !user) {
    return <Auth apiUrl={apiUrl} onLogin={handleLogin} />;
  }

  const pages = {
    Overview: <Overview analysis={latestAnalysis} />,
    "Log Analysis": (
      <LogAnalysis
        onAnalysisComplete={setLatestAnalysis}
        apiUrl={apiUrl}
        token={token}
      />
    ),
    Incidents: <Incidents analysis={latestAnalysis} />,
    Reports: <Reports analysis={latestAnalysis} />,
    Settings: (
      <Settings
        apiUrl={apiUrl}
        onSave={saveApiUrl}
        onRestore={restoreApiUrl}
      />
    ),
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="brand-icon">S</div>
          <div>
            <h2>SOC Analyzer</h2>
            <span>Security Operations</span>
          </div>
        </div>

        <div className="sidebar-section">
          <p className="sidebar-label">WORKSPACE</p>

          <nav className="sidebar-nav">
            {navigation.map((item) => (
              <button
                type="button"
                key={item.name}
                className={`nav-item ${activePage === item.name ? "active" : ""}`}
                onClick={() => setActivePage(item.name)}
              >
                <span className="nav-icon">{item.icon}</span>
                <span>{item.name}</span>
              </button>
            ))}
          </nav>
        </div>

        <div className="sidebar-footer">
          <span className="status-indicator"></span>
          <span>System workspace</span>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <span className="topbar-label">SECURITY CENTER</span>
            <h2>{activePage}</h2>
          </div>

          <div className="topbar-status">
            <span className="status-indicator"></span>
            Backend API
          </div>

          <div className="topbar-account">
            <span className="account-username">
              {user.username}
            </span>
            <button
              type="button"
              className="primary-button logout-button"
              onClick={handleLogout}
            >
              Logout
            </button>
          </div>
        </header>

        <div className="page-content">
          {pages[activePage]}
        </div>

        <footer className="app-footer">
          <span>SOC Log Analyzer</span>
          <span>Version 1.1.0</span>
        </footer>
      </main>
    </div>
  );
}

export default App;
