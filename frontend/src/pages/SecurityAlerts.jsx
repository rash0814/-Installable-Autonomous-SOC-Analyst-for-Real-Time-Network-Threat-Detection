
import { useCallback, useEffect, useMemo, useState } from 'react';
import { getSecurityAlerts } from '../services/api';
import '../styles/SecurityAlerts.css';

const FIREWALL_API_BASE = 'http://127.0.0.1:8000/api/firewall';

// --------------------------------------------------
// FORMAT HELPERS
// --------------------------------------------------

const formatTime = (timestamp) => {
  if (!timestamp) return 'N/A';

  const date = new Date(timestamp);

  return Number.isNaN(date.getTime())
    ? String(timestamp)
    : date.toLocaleString();
};

const formatThreat = (threat) =>
  String(threat || 'UNKNOWN')
    .replace(/^POSSIBLE_/, '')
    .replaceAll('_', ' ');

const getSeverityClass = (severity) => {
  const value = String(severity || '').toLowerCase();

  return ['high', 'medium', 'low'].includes(value)
    ? value
    : 'unknown';
};

const displayValue = (value) => {
  if (value === null || value === undefined || value === '') {
    return 'N/A';
  }

  if (Array.isArray(value)) {
    return value
      .map((item) =>
        typeof item === 'object'
          ? JSON.stringify(item)
          : String(item)
      )
      .join(', ');
  }

  if (typeof value === 'object') {
    return JSON.stringify(value);
  }

  return String(value);
};

const isValidIPv4 = (ip) => {
  if (typeof ip !== 'string') return false;

  const parts = ip.trim().split('.');

  return (
    parts.length === 4 &&
    parts.every((part) => {
      if (!/^\d{1,3}$/.test(part)) return false;

      if (part.length > 1 && part.startsWith('0')) {
        return false;
      }

      const number = Number(part);

      return number >= 0 && number <= 255;
    })
  );
};

const isPotentiallyUnsafeTarget = (ip) => {
  if (!isValidIPv4(ip)) return true;

  const parts = ip.trim().split('.').map(Number);

  if (parts[0] === 0 || parts[0] === 127) return true;
  if (parts[0] >= 224) return true;

  if (parts[3] === 0 || parts[3] === 255) {
    return true;
  }

  return false;
};

const getBlockedIp = (entry) =>
  typeof entry === 'string' ? entry : entry?.ip;

const getBlockedRule = (entry) =>
  typeof entry === 'string'
    ? 'N/A'
    : entry?.rule_name || 'N/A';

// --------------------------------------------------
// FIREWALL API
// --------------------------------------------------

async function firewallRequest(path, options = {}) {
  const response = await fetch(
    `${FIREWALL_API_BASE}${path}`,
    {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
    }
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const detail = data.detail || data.message;

    throw new Error(
      typeof detail === 'string'
        ? detail
        : `Firewall request failed (${response.status}).`
    );
  }

  return data;
}

// --------------------------------------------------
// MAIN COMPONENT
// --------------------------------------------------

export default function SecurityAlerts() {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [selectedAlertId, setSelectedAlertId] = useState(null);

  // Search and filters
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [threatFilter, setThreatFilter] = useState('ALL');

  // Firewall state
  const [blockedIps, setBlockedIps] = useState([]);
  const [firewallAvailable, setFirewallAvailable] = useState(false);
  const [firewallLoading, setFirewallLoading] = useState(false);
  const [firewallError, setFirewallError] = useState('');
  const [firewallMessage, setFirewallMessage] = useState('');

  // Manual response
  const [manualIp, setManualIp] = useState('');

  // Confirmation
  const [confirmAction, setConfirmAction] = useState(null);

  // Response history
  const [responseHistory, setResponseHistory] = useState([]);

  // --------------------------------------------------
  // LOAD ALERTS
  // --------------------------------------------------

  const loadAlerts = useCallback(async () => {
    try {
      const data = await getSecurityAlerts();

      setAlerts(
        Array.isArray(data.alerts) ? data.alerts : []
      );

      setError('');
    } catch (err) {
      console.error('Security alerts error:', err);
      setError('Unable to load security alerts.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAlerts();

    const interval = setInterval(loadAlerts, 5000);

    return () => clearInterval(interval);
  }, [loadAlerts]);

  // --------------------------------------------------
  // LOAD FIREWALL STATUS
  // --------------------------------------------------

  const loadFirewallStatus = useCallback(async () => {
    try {
      const data = await firewallRequest('/status');

      setBlockedIps(
        Array.isArray(data.blocked_ips)
          ? data.blocked_ips
          : []
      );

      setFirewallAvailable(data.available === true);
      setFirewallError('');
    } catch (err) {
      setFirewallAvailable(false);
      setFirewallError(
        'Unable to connect to the firewall response service.'
      );
    }
  }, []);

  // --------------------------------------------------
  // LOAD RESPONSE HISTORY
  // --------------------------------------------------

  const loadResponseHistory = useCallback(async () => {
    try {
      const data = await firewallRequest('/history');

      setResponseHistory(
        Array.isArray(data.actions) ? data.actions : []
      );
    } catch (err) {
      console.error('Response history error:', err);
    }
  }, []);

  useEffect(() => {
    loadFirewallStatus();
    loadResponseHistory();

    const interval = setInterval(() => {
      loadFirewallStatus();
      loadResponseHistory();
    }, 10000);

    return () => clearInterval(interval);
  }, [loadFirewallStatus, loadResponseHistory]);

  // --------------------------------------------------
  // FILTER ALERTS
  // --------------------------------------------------

  const threatTypes = useMemo(() => {
    return [
      ...new Set(
        alerts
          .map((alert) => alert.threat_type)
          .filter(Boolean)
      ),
    ].sort();
  }, [alerts]);

  const filteredAlerts = useMemo(() => {
    const normalizedSearch = searchTerm.trim().toLowerCase();

    return alerts.filter((alert) => {
      const matchesSeverity =
        severityFilter === 'ALL' ||
        String(alert.severity || '').toUpperCase() ===
          severityFilter;

      const matchesThreat =
        threatFilter === 'ALL' ||
        alert.threat_type === threatFilter;

      const searchableFields = [
        alert.id,
        alert.threat_type,
        formatThreat(alert.threat_type),
        alert.source_ip,
        alert.destination_ip,
        alert.severity,
        alert.classification,
      ];

      const matchesSearch =
        !normalizedSearch ||
        searchableFields.some((field) =>
          String(field ?? '')
            .toLowerCase()
            .includes(normalizedSearch)
        );

      return (
        matchesSeverity &&
        matchesThreat &&
        matchesSearch
      );
    });
  }, [
    alerts,
    searchTerm,
    severityFilter,
    threatFilter,
  ]);

  // --------------------------------------------------
  // SELECTED ALERT
  // --------------------------------------------------

  const selectedAlert = alerts.find(
    (alert) => alert.id === selectedAlertId
  );

  const selectedSourceIp = selectedAlert?.source_ip;

  const sourceIpValid = isValidIPv4(selectedSourceIp);

  const sourceIpProtected = isPotentiallyUnsafeTarget(
    selectedSourceIp
  );

  const isIpBlocked = (ip) =>
    blockedIps.some((entry) => getBlockedIp(entry) === ip);

  const sourceIpBlocked = isIpBlocked(selectedSourceIp);

  const manualIpValid = isValidIPv4(manualIp);
  const manualIpProtected = isPotentiallyUnsafeTarget(manualIp);
  const manualIpBlocked = isIpBlocked(manualIp.trim());

  const detailFields = selectedAlert
    ? [
        ['Alert ID', selectedAlert.id],
        ['Timestamp', formatTime(selectedAlert.timestamp)],
        ['Threat Type', formatThreat(selectedAlert.threat_type)],
        ['Severity', selectedAlert.severity],
        ['Classification', selectedAlert.classification],
        ['Source IP', selectedAlert.source_ip],
        ['Destination IP', selectedAlert.destination_ip],
        ['Detection Method', selectedAlert.detection_method],
        ['Monitoring Interface', selectedAlert.interface],
        ['Failed Attempts', selectedAlert.failed_attempts],
        ['Threshold', selectedAlert.threshold],
        ['Time Window (minutes)', selectedAlert.time_window_minutes],
        ['Time Window (seconds)', selectedAlert.time_window_seconds],
        ['Unique Destination Ports', selectedAlert.unique_ports],
        ['Connection Attempts', selectedAlert.attempt_count],
        ['Sample Ports', selectedAlert.sample_ports],
        ['Traffic Rate (PPS)', selectedAlert.packets_per_second],
        [
          'Baseline (PPS)',
          selectedAlert.baseline_packets_per_second,
        ],
        ['Spike Multiplier', selectedAlert.spike_multiplier],
        ['TCP SYN Packets', selectedAlert.tcp_syn_packets],
        ['TCP SYN Ratio', selectedAlert.tcp_syn_ratio],
        [
          'Destination Concentration',
          selectedAlert.destination_concentration,
        ],
        ['Unique Source IPs', selectedAlert.unique_source_ips],
        ['Top Sources', selectedAlert.top_sources],
      ].filter(([, value]) =>
        value !== null &&
        value !== undefined &&
        value !== ''
      )
    : [];

  const selectedResponseHistory = responseHistory.filter(
    (entry) => entry.ip === selectedSourceIp
  );

  // --------------------------------------------------
  // FIREWALL ACTION REQUEST
  // --------------------------------------------------

  const requestFirewallAction = (action, ip, alertId = null) => {
    const normalizedIp = String(ip || '').trim();

    setFirewallError('');
    setFirewallMessage('');

    if (!firewallAvailable) {
      setFirewallError(
        'Firewall service is unavailable. No action was performed.'
      );
      return;
    }

    if (!isValidIPv4(normalizedIp)) {
      setFirewallError('Enter a valid IPv4 address.');
      return;
    }

    if (
      action === 'BLOCK' &&
      isPotentiallyUnsafeTarget(normalizedIp)
    ) {
      setFirewallError(
        'This IP is protected from blocking.'
      );
      return;
    }

    if (action === 'BLOCK' && isIpBlocked(normalizedIp)) {
      setFirewallError('This IP is already blocked.');
      return;
    }

    if (action === 'UNBLOCK' && !isIpBlocked(normalizedIp)) {
      setFirewallError(
        'This IP has no active app-managed block.'
      );
      return;
    }

    setConfirmAction({
      action,
      ip: normalizedIp,
      alertId,
    });
  };

  // --------------------------------------------------
  // EXECUTE FIREWALL ACTION
  // --------------------------------------------------

  const executeFirewallAction = async () => {
    if (!confirmAction || firewallLoading) return;

    const { action, ip, alertId } = confirmAction;

    setFirewallLoading(true);
    setFirewallError('');
    setFirewallMessage('');

    try {
      const result = await firewallRequest(
        action === 'BLOCK' ? '/block' : '/unblock',
        {
          method: 'POST',
          body: JSON.stringify({
            ip,
            alert_id: alertId,
          }),
        }
      );

      if (result.success !== true) {
        throw new Error(
          'The backend did not confirm the firewall action.'
        );
      }

      setConfirmAction(null);

      await loadFirewallStatus();
      await loadResponseHistory();

      setFirewallMessage(
        result.message ||
          `${action} completed for ${ip}.`
      );
    } catch (err) {
      setFirewallError(
        err.message || 'Firewall action failed.'
      );
    } finally {
      setFirewallLoading(false);
    }
  };

  // --------------------------------------------------
  // RENDER
  // --------------------------------------------------

  return (
    <div className="soc-page">

      {/* PAGE HEADER */}
      <header className="soc-page-header">
        <div>
          <p className="soc-eyebrow">
            AUTONOMOUS SOC ANALYST
          </p>

          <h1>Security Alerts</h1>

          <p>
            Near real-time security alerts,
            investigation and analyst-controlled response
          </p>
        </div>
      </header>

      {/* SECURITY ALERTS */}
      <section className="alerts-panel">
        <div className="alerts-panel-header">
          <div>
            <h2>Detected Security Events</h2>
            <p>
              Alerts automatically refresh every 5 seconds.
            </p>
          </div>
        </div>

        {/* SEARCH AND FILTERS */}
        <div className="alerts-search-container">
          <label htmlFor="alerts-search">
            Search Security Alerts
          </label>

          <input
            id="alerts-search"
            type="search"
            className="alerts-search-input"
            placeholder="Search by IP, threat type, severity or alert ID..."
            value={searchTerm}
            onChange={(event) =>
              setSearchTerm(event.target.value)
            }
          />

          <label htmlFor="alerts-severity-filter">
            Filter by Severity
          </label>

          <select
            id="alerts-severity-filter"
            className="alerts-search-input"
            value={severityFilter}
            onChange={(event) =>
              setSeverityFilter(event.target.value)
            }
          >
            <option value="ALL">All Severities</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <label htmlFor="alerts-threat-filter">
            Filter by Threat Type
          </label>

          <select
            id="alerts-threat-filter"
            className="alerts-search-input"
            value={threatFilter}
            onChange={(event) =>
              setThreatFilter(event.target.value)
            }
          >
            <option value="ALL">All Threat Types</option>

            {threatTypes.map((threat) => (
              <option key={threat} value={threat}>
                {formatThreat(threat)}
              </option>
            ))}
          </select>

          <p className="alerts-search-count">
            Showing {filteredAlerts.length} of {alerts.length} loaded alerts
          </p>
        </div>

        {error && (
          <div className="alerts-error" role="alert">
            {error}
          </div>
        )}

        {loading && (
          <div className="alerts-loading">
            Loading security alerts...
          </div>
        )}

        {!loading && !error && alerts.length === 0 && (
          <div className="alerts-empty">
            No security alerts detected yet.
          </div>
        )}

        {!loading &&
          !error &&
          alerts.length > 0 &&
          filteredAlerts.length === 0 && (
            <div className="alerts-empty">
              No alerts match the selected filters.
            </div>
          )}

        {filteredAlerts.length > 0 && (
          <div className="alerts-table-wrapper">
            <table className="alerts-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Timestamp</th>
                  <th>Threat Type</th>
                  <th>Severity</th>
                  <th>Source IP</th>
                  <th>Destination IP</th>
                  <th>Classification</th>
                  <th>Investigation</th>
                </tr>
              </thead>

              <tbody>
                {filteredAlerts.map((alert) => (
                  <tr key={alert.id}>
                    <td>{alert.id}</td>
                    <td>{formatTime(alert.timestamp)}</td>

                    <td>
                      <span className="alerts-threat">
                        {formatThreat(alert.threat_type)}
                      </span>
                    </td>

                    <td>
                      <span
                        className={`alerts-severity ${getSeverityClass(
                          alert.severity
                        )}`}
                      >
                        {alert.severity || 'UNKNOWN'}
                      </span>
                    </td>

                    <td>
                      <span className="alerts-ip">
                        {alert.source_ip || 'N/A'}
                      </span>
                    </td>

                    <td>
                      <span className="alerts-ip">
                        {alert.destination_ip || 'N/A'}
                      </span>
                    </td>

                    <td>{alert.classification || 'N/A'}</td>

                    <td>
                      <button
                        type="button"
                        className="alerts-view-btn"
                        onClick={() => {
                          setSelectedAlertId(alert.id);
                          setFirewallError('');
                          setFirewallMessage('');
                          setConfirmAction(null);
                        }}
                      >
                        View Details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* MANUAL IP RESPONSE */}
      <section
        className="alerts-panel"
        style={{ marginTop: 24 }}
      >
        <div className="alerts-panel-header">
          <div>
            <h2>Manual IP Response</h2>
            <p>
              Apply analyst-approved Windows Firewall
              actions to verified IP addresses.
            </p>
          </div>
        </div>

        <div className="alerts-description">
          <label htmlFor="manual-response-ip">
            IP Address
          </label>

          <input
            id="manual-response-ip"
            type="text"
            className="alerts-search-input"
            placeholder="Example: 192.0.2.25"
            value={manualIp}
            onChange={(event) =>
              setManualIp(event.target.value)
            }
            style={{
              display: 'block',
              marginTop: 12,
              marginBottom: 18,
              maxWidth: 350,
            }}
          />

          <div
            style={{
              display: 'flex',
              gap: 12,
              flexWrap: 'wrap',
              alignItems: 'center',
            }}
          >
            <button
              type="button"
              className="alerts-view-btn"
              disabled={
                !firewallAvailable ||
                !manualIpValid ||
                manualIpProtected ||
                manualIpBlocked ||
                firewallLoading
              }
              onClick={() =>
                requestFirewallAction(
                  'BLOCK',
                  manualIp
                )
              }
            >
              Block IP
            </button>

            <button
              type="button"
              className="alerts-view-btn"
              disabled={
                !firewallAvailable ||
                !manualIpValid ||
                !manualIpBlocked ||
                firewallLoading
              }
              onClick={() =>
                requestFirewallAction(
                  'UNBLOCK',
                  manualIp
                )
              }
            >
              Unblock IP
            </button>

            <strong>
              {manualIpValid
                ? manualIpBlocked
                  ? 'BLOCKED'
                  : 'NOT BLOCKED'
                : 'ENTER VALID IP'}
            </strong>
          </div>

          <p style={{ marginTop: 16 }}>
            Firewall Service:{' '}
            <strong>
              {firewallAvailable
                ? 'AVAILABLE'
                : 'UNAVAILABLE'}
            </strong>
          </p>

          <p>
            Only block addresses that have been
            verified during investigation.
            Spoofed source IPs must not be treated
            as confirmed attacker identities.
          </p>
        </div>
      </section>

      {/* BLOCKED IP MANAGEMENT */}
      <section
        className="alerts-panel"
        style={{ marginTop: 24 }}
      >
        <div className="alerts-panel-header">
          <div>
            <h2>Blocked IP Management</h2>
            <p>
              View and manage application-owned
              Windows Firewall block rules.
            </p>
          </div>

          <button
            type="button"
            className="alerts-view-btn"
            onClick={loadFirewallStatus}
            disabled={firewallLoading}
          >
            Refresh List
          </button>
        </div>

        <div
          style={{
            display: 'flex',
            gap: 16,
            flexWrap: 'wrap',
            marginBottom: 20,
          }}
        >
          <div className="alerts-detail-item">
            <span>Active IP Blocks</span>
            <strong>
              {firewallAvailable
                ? blockedIps.length
                : 'N/A'}
            </strong>
          </div>

          <div className="alerts-detail-item">
            <span>Firewall Service</span>
            <strong>
              {firewallAvailable
                ? 'AVAILABLE'
                : 'UNAVAILABLE'}
            </strong>
          </div>
        </div>

        {!firewallAvailable ? (
          <div className="alerts-error" role="alert">
            Firewall service is unavailable.
            Active blocks cannot be verified.
          </div>
        ) : blockedIps.length === 0 ? (
          <div className="alerts-empty">
            No IP addresses are currently blocked
            by this application.
          </div>
        ) : (
          <div className="alerts-table-wrapper">
            <table className="alerts-table">
              <thead>
                <tr>
                  <th>IP Address</th>
                  <th>Firewall Rule</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>

              <tbody>
                {blockedIps.map((entry) => {
                  const ip = getBlockedIp(entry);

                  return (
                    <tr key={ip}>
                      <td>
                        <span className="alerts-ip">
                          {ip}
                        </span>
                      </td>

                      <td>
                        {getBlockedRule(entry)}
                      </td>

                      <td>
                        <span className="alerts-severity high">
                          BLOCKED
                        </span>
                      </td>

                      <td>
                        <button
                          type="button"
                          className="alerts-view-btn"
                          disabled={firewallLoading}
                          onClick={() =>
                            requestFirewallAction(
                              'UNBLOCK',
                              ip
                            )
                          }
                        >
                          Unblock IP
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* ALERT INVESTIGATION */}
      {selectedAlert && (
        <section
          className="alerts-panel"
          style={{ marginTop: 24 }}
          aria-label="Alert investigation details"
        >
          <div className="alerts-panel-header">
            <div>
              <h2>
                Alert Investigation — #{selectedAlert.id}
              </h2>
              <p>
                Detection evidence and security event information
              </p>
            </div>

            <button
              type="button"
              className="alerts-view-btn"
              onClick={() => {
                setSelectedAlertId(null);
                setConfirmAction(null);
              }}
            >
              Close Details
            </button>
          </div>

          <div className="alerts-detail-grid">
            {detailFields.map(([label, value]) => (
              <div
                className="alerts-detail-item"
                key={label}
              >
                <span>{label}</span>
                <strong>
                  {displayValue(value)}
                </strong>
              </div>
            ))}
          </div>

          {selectedAlert.description && (
            <div className="alerts-description">
              <h3>Detection Explanation</h3>
              <p>{selectedAlert.description}</p>
            </div>
          )}

          {/* ALERT RESPONSE */}
          <div
            className="alerts-description"
            style={{ marginTop: 24 }}
          >
            <h3>Threat Response Actions</h3>

            <p>
              Review and verify the source IP
              before applying a firewall response.
            </p>

            <div
              style={{
                display: 'flex',
                gap: 16,
                flexWrap: 'wrap',
                marginTop: 18,
              }}
            >
              <div style={{ flex: '1 1 220px' }}>
                <span
                  style={{
                    display: 'block',
                    opacity: 0.75,
                    marginBottom: 6,
                  }}
                >
                  Selected Source IP
                </span>

                <strong>
                  {selectedSourceIp || 'N/A'}
                </strong>
              </div>

              <div style={{ flex: '1 1 220px' }}>
                <span
                  style={{
                    display: 'block',
                    opacity: 0.75,
                    marginBottom: 6,
                  }}
                >
                  Firewall Status
                </span>

                <strong>
                  {!firewallAvailable
                    ? 'SERVICE UNAVAILABLE'
                    : sourceIpBlocked
                      ? 'BLOCKED'
                      : 'NOT BLOCKED'}
                </strong>
              </div>
            </div>

            <div
              style={{
                display: 'flex',
                gap: 12,
                flexWrap: 'wrap',
                marginTop: 20,
              }}
            >
              <button
                type="button"
                className="alerts-view-btn"
                style={{
                  background: '#842e39',
                  borderColor: '#d34a5a',
                  color: '#ffffff',
                }}
                disabled={
                  !firewallAvailable ||
                  !sourceIpValid ||
                  sourceIpProtected ||
                  sourceIpBlocked ||
                  firewallLoading
                }
                onClick={() =>
                  requestFirewallAction(
                    'BLOCK',
                    selectedSourceIp,
                    selectedAlert.id
                  )
                }
              >
                Block Source IP
              </button>

              <button
                type="button"
                className="alerts-view-btn"
                disabled={
                  !firewallAvailable ||
                  !sourceIpValid ||
                  !sourceIpBlocked ||
                  firewallLoading
                }
                onClick={() =>
                  requestFirewallAction(
                    'UNBLOCK',
                    selectedSourceIp,
                    selectedAlert.id
                  )
                }
              >
                Unblock Source IP
              </button>

              <button
                type="button"
                className="alerts-view-btn"
                onClick={() => {
                  loadFirewallStatus();
                  loadResponseHistory();
                }}
              >
                Refresh Firewall Status
              </button>
            </div>

            {sourceIpProtected && (
              <p style={{ marginTop: 14 }}>
                This source IP is not eligible
                for blocking through the UI safeguards.
              </p>
            )}
          </div>

          {/* RESPONSE HISTORY FOR SELECTED IP */}
          <div
            className="alerts-description"
            style={{ marginTop: 18 }}
          >
            <h3>Response History</h3>

            {selectedResponseHistory.length === 0 ? (
              <p>
                No firewall response history
                for this source IP.
              </p>
            ) : (
              <div className="alerts-table-wrapper">
                <table className="alerts-table">
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Action</th>
                      <th>Source IP</th>
                      <th>Alert ID</th>
                      <th>Status</th>
                    </tr>
                  </thead>

                  <tbody>
                    {selectedResponseHistory
                      .slice(0, 20)
                      .map((entry, index) => (
                        <tr
                          key={
                            entry.id ||
                            `${entry.timestamp}-${index}`
                          }
                        >
                          <td>
                            {formatTime(entry.timestamp)}
                          </td>

                          <td>
                            {displayValue(entry.action)}
                          </td>

                          <td>
                            {displayValue(entry.ip)}
                          </td>

                          <td>
                            {displayValue(entry.alert_id)}
                          </td>

                          <td>
                            {displayValue(entry.status)}
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <p className="alerts-investigation-note">
            Detection evidence indicates suspicious
            activity but does not independently
            confirm a successful attack.
            Firewall actions require analyst approval.
          </p>
        </section>
      )}

      {/* GLOBAL ACTION CONFIRMATION */}
      {confirmAction && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Confirm firewall action"
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(0, 0, 0, 0.72)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 9999,
            padding: 20,
          }}
        >
          <div
            className="alerts-panel"
            style={{
              width: '100%',
              maxWidth: 520,
              maxHeight: '85vh',
              overflowY: 'auto',
              padding: 24,
            }}
          >
            <h2>Confirm Firewall Action</h2>

            <p style={{ marginTop: 14 }}>
              You are about to{' '}
              <strong>
                {confirmAction.action === 'BLOCK'
                  ? 'BLOCK'
                  : 'UNBLOCK'}
              </strong>{' '}
              the following IP address:
            </p>

            <div
              className="alerts-detail-item"
              style={{ marginTop: 16 }}
            >
              <span>Target IP Address</span>
              <strong>{confirmAction.ip}</strong>
            </div>

            <p style={{ marginTop: 16 }}>
              {confirmAction.action === 'BLOCK'
                ? 'This action will create an inbound Windows Firewall block rule. It may interrupt legitimate traffic.'
                : 'This action will remove the application-managed Windows Firewall block rule.'}
            </p>

            {confirmAction.alertId !== null && (
              <p>
                Related Alert ID: #{confirmAction.alertId}
              </p>
            )}

            <p>
              Confirm that this is the intended
              IP address before proceeding.
            </p>

            <div
              style={{
                display: 'flex',
                gap: 12,
                marginTop: 22,
                flexWrap: 'wrap',
              }}
            >
              <button
                type="button"
                className="alerts-view-btn"
                disabled={firewallLoading}
                onClick={executeFirewallAction}
              >
                {firewallLoading
                  ? 'Processing...'
                  : `Confirm ${confirmAction.action}`}
              </button>

              <button
                type="button"
                className="alerts-view-btn"
                disabled={firewallLoading}
                onClick={() => setConfirmAction(null)}
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}

      {/* GLOBAL FIREWALL FEEDBACK */}
      {(firewallError || firewallMessage) && (
        <div
          className="alerts-panel"
          style={{ marginTop: 24 }}
        >
          {firewallError && (
            <div className="alerts-error" role="alert">
              {firewallError}
            </div>
          )}

          {firewallMessage && (
            <p
              role="status"
              style={{ color: '#62d5a1' }}
            >
              {firewallMessage}
            </p>
          )}
        </div>
      )}

    </div>
  );
}
