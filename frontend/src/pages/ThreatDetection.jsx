
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';

import '../styles/ThreatDetection.css';

const API = 'http://127.0.0.1:8000';

const DETECTORS = [
  {
    name: 'Port Scanning',
    key: 'PORT_SCAN',
    type: 'Rule-Based',
  },
  {
    name: 'SSH Brute Force',
    key: 'SSH_BRUTE_FORCE',
    type: 'Rule-Based',
  },
  {
    name: 'DNS Flood',
    key: 'DNS_FLOOD',
    type: 'Rule-Based',
  },
  {
    name: 'ARP Spoofing',
    key: 'ARP_SPOOFING',
    type: 'Rule-Based',
  },
  {
    name: 'Traffic Spike',
    key: 'TRAFFIC_SPIKE',
    type: 'Rule-Based',
  },
  {
    name: 'Distributed Traffic Spike',
    key: 'DISTRIBUTED_TRAFFIC_SPIKE',
    type: 'Rule-Based',
  },
];

// --------------------------------------------------
// HELPERS
// --------------------------------------------------

const normalizeThreat = (value) =>
  String(value || '')
    .toUpperCase()
    .replace(/^POSSIBLE_/, '')
    .replace(/[\s-]+/g, '_');

const cleanThreat = (value) =>
  String(value || 'UNKNOWN')
    .replace(/^POSSIBLE_/, '')
    .replaceAll('_', ' ');

const normalizeSeverity = (value) =>
  String(value || '').toUpperCase();

const formatTime = (value) => {
  if (!value) return 'N/A';

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? String(value)
    : date.toLocaleString();
};

const normalizeArray = (data, keys) => {
  if (Array.isArray(data)) return data;

  for (const key of keys) {
    if (Array.isArray(data?.[key])) {
      return data[key];
    }
  }

  return [];
};

const getMonitoringState = (data) => {
  if (
    data?.running === true ||
    data?.is_running === true ||
    data?.monitoring === true ||
    String(data?.status || '').toLowerCase() === 'running'
  ) {
    return 'RUNNING';
  }

  if (
    data?.running === false ||
    data?.is_running === false ||
    data?.monitoring === false ||
    String(data?.status || '').toLowerCase() === 'stopped'
  ) {
    return 'STOPPED';
  }

  return 'UNKNOWN';
};

async function getJSON(path) {
  const response = await fetch(`${API}${path}`, {
    cache: 'no-store',
  });

  if (!response.ok) {
    throw new Error(
      `Request failed: ${path} (${response.status})`
    );
  }

  return response.json();
}

// --------------------------------------------------
// COMPONENT
// --------------------------------------------------

export default function ThreatDetection() {
  const [alerts, setAlerts] = useState([]);
  const [monitoring, setMonitoring] = useState('UNKNOWN');

  const [alertsReady, setAlertsReady] = useState(false);
  const [statusReady, setStatusReady] = useState(false);

  const [loading, setLoading] = useState(true);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [error, setError] = useState('');

  // Interactive filters
  const [selectedDetector, setSelectedDetector] = useState('ALL');
  const [selectedSeverity, setSelectedSeverity] = useState('ALL');

  // Reference to threat results table
  const resultsRef = useRef(null);

  // --------------------------------------------------
  // LOAD REAL BACKEND DATA
  // --------------------------------------------------

  const loadData = useCallback(async () => {
    const results = await Promise.allSettled([
      getJSON('/api/alerts'),
      getJSON('/api/traffic/status'),
    ]);

    const [alertsResult, statusResult] = results;
    const failures = [];

    if (alertsResult.status === 'fulfilled') {
      setAlerts(
        normalizeArray(alertsResult.value, [
          'alerts',
          'results',
          'data',
        ])
      );

      setAlertsReady(true);
    } else {
      setAlertsReady(false);
      failures.push('Security alerts');
    }

    if (statusResult.status === 'fulfilled') {
      setMonitoring(
        getMonitoringState(statusResult.value)
      );

      setStatusReady(true);
    } else {
      setMonitoring('UNKNOWN');
      setStatusReady(false);
      failures.push('Monitoring status');
    }

    setError(
      failures.length > 0
        ? `Unable to load: ${failures.join(', ')}.`
        : ''
    );

    setLastUpdated(new Date());
    setLoading(false);
  }, []);

  useEffect(() => {
    loadData();

    const timer = setInterval(loadData, 5000);

    return () => clearInterval(timer);
  }, [loadData]);

  // --------------------------------------------------
  // ALERT STATISTICS
  // --------------------------------------------------

  const counts = useMemo(() => {
    const result = {
      total: alerts.length,
      high: 0,
      medium: 0,
      low: 0,
    };

    alerts.forEach((alert) => {
      const severity = normalizeSeverity(
        alert.severity
      );

      if (severity === 'HIGH') result.high += 1;
      if (severity === 'MEDIUM') result.medium += 1;
      if (severity === 'LOW') result.low += 1;
    });

    return result;
  }, [alerts]);

  // --------------------------------------------------
  // DETECTION ENGINE STATISTICS
  // --------------------------------------------------

  const detectorStats = useMemo(() => {
    return DETECTORS.map((detector) => ({
      ...detector,
      count: alerts.filter(
        (alert) =>
          normalizeThreat(alert.threat_type) ===
          detector.key
      ).length,
    }));
  }, [alerts]);

  // --------------------------------------------------
  // FILTERED THREAT RESULTS
  // --------------------------------------------------

  const filteredAlerts = useMemo(() => {
    return alerts
      .filter((alert) => {
        const matchesDetector =
          selectedDetector === 'ALL' ||
          normalizeThreat(alert.threat_type) ===
            selectedDetector;

        const matchesSeverity =
          selectedSeverity === 'ALL' ||
          normalizeSeverity(alert.severity) ===
            selectedSeverity;

        return matchesDetector && matchesSeverity;
      })
      .sort((a, b) => {
        const aTime =
          new Date(a.timestamp).getTime() || 0;

        const bTime =
          new Date(b.timestamp).getTime() || 0;

        return bTime - aTime;
      });
  }, [alerts, selectedDetector, selectedSeverity]);

  const hasActiveFilters =
    selectedDetector !== 'ALL' ||
    selectedSeverity !== 'ALL';

  // --------------------------------------------------
  // CARD CLICK HANDLERS
  // --------------------------------------------------

  const scrollToResults = () => {
    window.requestAnimationFrame(() => {
      resultsRef.current?.scrollIntoView({
        behavior: 'smooth',
        block: 'start',
      });
    });
  };

  const handleSeverityClick = (severity) => {
    // Severity cards show matching alerts
    // across all six detection categories.
    setSelectedDetector('ALL');
    setSelectedSeverity(severity);

    scrollToResults();
  };

  const handleDetectorClick = (detector) => {
    // Detection engine cards show all severities
    // for the selected threat category.
    setSelectedDetector(detector);
    setSelectedSeverity('ALL');

    scrollToResults();
  };

  const clearFilters = () => {
    setSelectedDetector('ALL');
    setSelectedSeverity('ALL');
  };

  // --------------------------------------------------
  // THREAT ACTIVITY TIMELINE
  // --------------------------------------------------

  const timeline = useMemo(() => {
    const buckets = new Map();

    alerts.forEach((alert) => {
      if (!alert.timestamp) return;

      const time = new Date(alert.timestamp);

      if (Number.isNaN(time.getTime())) {
        return;
      }

      time.setMinutes(0, 0, 0);

      const key = time.toISOString();

      buckets.set(
        key,
        (buckets.get(key) || 0) + 1
      );
    });

    return [...buckets.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .slice(-12)
      .map(([time, count]) => ({
        time,
        label: new Date(time).toLocaleString([], {
          month: 'short',
          day: 'numeric',
          hour: '2-digit',
          minute: '2-digit',
        }),
        count,
      }));
  }, [alerts]);

  const maxTimeline = Math.max(
    1,
    ...timeline.map((item) => item.count)
  );

  const maxDetectorCount = Math.max(
    1,
    ...detectorStats.map((item) => item.count)
  );

  // --------------------------------------------------
  // SUMMARY CARDS
  // --------------------------------------------------

  const severityCards = [
    {
      label: 'Total Alerts',
      value: counts.total,
      severity: 'ALL',
    },
    {
      label: 'High Severity',
      value: counts.high,
      severity: 'HIGH',
    },
    {
      label: 'Medium Severity',
      value: counts.medium,
      severity: 'MEDIUM',
    },
    {
      label: 'Low Severity',
      value: counts.low,
      severity: 'LOW',
    },
  ];

  const activeDetectorName =
    DETECTORS.find(
      (detector) =>
        detector.key === selectedDetector
    )?.name || 'All Threat Types';

  // --------------------------------------------------
  // RENDER
  // --------------------------------------------------

  return (
    <div className="soc-page threat-page">

      {/* PAGE HEADER */}
      <header className="soc-page-header threat-header">
        <div>
          <p className="soc-eyebrow">
            AUTONOMOUS SOC ANALYST
          </p>

          <h1>Threat Detection</h1>

          <p>
            Real-time threat monitoring, detection
            engines and security event analysis.
          </p>
        </div>

        <button
          type="button"
          className="threat-refresh"
          onClick={loadData}
        >
          Refresh Data
        </button>
      </header>

      {/* API ERRORS */}
      {error && (
        <div
          className="threat-warning"
          role="alert"
        >
          {error}
        </div>
      )}

      {/* SYSTEM STATUS */}
      <section className="threat-status-row">

        <div className="threat-status-card">
          <span className="threat-label">
            NETWORK MONITORING
          </span>

          <strong
            className={
              monitoring === 'RUNNING'
                ? 'threat-green'
                : 'threat-muted'
            }
          >
            {statusReady
              ? monitoring
              : 'UNAVAILABLE'}
          </strong>

          <small>
            Live backend monitoring status
          </small>
        </div>

        <div className="threat-status-card">
          <span className="threat-label">
            RULE DETECTORS
          </span>

          <strong>06 Configured</strong>

          <small>
            Six detection categories monitored
          </small>
        </div>

        <div className="threat-status-card">
          <span className="threat-label">
            ALERT DATA
          </span>

          <strong
            className={
              alertsReady
                ? 'threat-green'
                : 'threat-muted'
            }
          >
            {alertsReady
              ? 'CONNECTED'
              : 'UNAVAILABLE'}
          </strong>

          <small>
            Security event API connection
          </small>
        </div>

        <div className="threat-status-card">
          <span className="threat-label">
            LAST REFRESH
          </span>

          <strong>
            {lastUpdated
              ? lastUpdated.toLocaleTimeString()
              : 'N/A'}
          </strong>

          <small>
            Auto-refresh every 5 seconds
          </small>
        </div>
      </section>

      {/* CLICKABLE SEVERITY CARDS */}
      <section className="threat-metrics">
        {severityCards.map((card) => (
          <button
            key={card.severity}
            type="button"
            className={`threat-metric threat-clickable ${
              selectedSeverity === card.severity &&
              selectedDetector === 'ALL'
                ? 'threat-card-selected'
                : ''
            }`}
            onClick={() =>
              handleSeverityClick(card.severity)
            }
            title={`Show ${card.label.toLowerCase()}`}
          >
            <span>{card.label}</span>

            <strong>
              {alertsReady ? card.value : '—'}
            </strong>

            <small>
              Click to view matching alerts
            </small>
          </button>
        ))}
      </section>

      {/* DETECTION ENGINES + DISTRIBUTION */}
      <div className="threat-two-columns">

        {/* CLICKABLE DETECTION ENGINE CARDS */}
        <section className="threat-panel">
          <div className="threat-panel-heading">
            <h2>Detection Engines</h2>
            <p>
              Select an engine to view its detected events
            </p>
          </div>

          <div className="threat-detector-grid">
            {detectorStats.map((detector) => (
              <button
                key={detector.key}
                type="button"
                className={`threat-detector threat-clickable ${
                  selectedDetector === detector.key
                    ? 'threat-card-selected'
                    : ''
                }`}
                onClick={() =>
                  handleDetectorClick(detector.key)
                }
                title={`View ${detector.name} alerts`}
              >
                <div className="threat-detector-top">
                  <span className="threat-detector-icon">
                    ◈
                  </span>

                  <span className="threat-type">
                    {detector.type}
                  </span>
                </div>

                <h3>{detector.name}</h3>

                <div className="threat-detector-bottom">
                  <span>Detected Alerts</span>

                  <strong>
                    {alertsReady
                      ? detector.count
                      : '—'}
                  </strong>
                </div>
              </button>
            ))}
          </div>
        </section>

        {/* THREAT DISTRIBUTION */}
        <section className="threat-panel">
          <div className="threat-panel-heading">
            <h2>Threat Distribution</h2>
            <p>
              Alert counts by detection category
            </p>
          </div>

          <div className="threat-bars">
            {detectorStats.map((detector) => (
              <div
                className="threat-bar-item"
                key={detector.key}
              >
                <div className="threat-bar-label">
                  <span>{detector.name}</span>

                  <strong>
                    {alertsReady
                      ? detector.count
                      : '—'}
                  </strong>
                </div>

                <div className="threat-bar-track">
                  <div
                    className="threat-bar-fill"
                    style={{
                      width: alertsReady
                        ? `${
                            (detector.count /
                              maxDetectorCount) * 100
                          }%`
                        : '0%',
                    }}
                  />
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* THREAT ACTIVITY TIMELINE */}
      <section className="threat-panel">
        <div className="threat-panel-heading">
          <h2>Threat Activity Timeline</h2>

          <p>
            Hourly alert counts from available records
          </p>
        </div>

        {!alertsReady ? (
          <p className="threat-empty">
            Threat activity data is unavailable.
          </p>
        ) : timeline.length === 0 ? (
          <p className="threat-empty">
            No timestamped alerts available.
          </p>
        ) : (
          <div className="threat-timeline">
            {timeline.map((item) => (
              <div
                className="threat-timeline-column"
                key={item.time}
                title={`${item.label}: ${item.count} alerts`}
              >
                <span className="threat-timeline-value">
                  {item.count}
                </span>

                <div className="threat-timeline-track">
                  <div
                    className="threat-timeline-bar"
                    style={{
                      height: `${
                        (item.count / maxTimeline) * 100
                      }%`,
                    }}
                  />
                </div>

                <small>{item.label}</small>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* FILTERED THREAT RESULTS */}
      <section
        ref={resultsRef}
        className="threat-panel threat-results-section"
      >
        <div className="threat-panel-heading">
          <h2>Detected Threat Events</h2>

          <p>
            Explore actual detection results
            by threat type and severity.
          </p>
        </div>

        {/* ACTIVE FILTER SUMMARY */}
        <div className="threat-filter-summary">
          <div>
            <span className="threat-label">
              CURRENT SELECTION
            </span>

            <h3>
              {activeDetectorName}
              {' · '}
              {selectedSeverity === 'ALL'
                ? 'All Severities'
                : `${selectedSeverity} Severity`}
            </h3>

            <p>
              Showing {filteredAlerts.length} of{' '}
              {alerts.length} loaded alerts
            </p>
          </div>

          {hasActiveFilters && (
            <button
              type="button"
              className="threat-clear-btn"
              onClick={clearFilters}
            >
              Clear Filters
            </button>
          )}
        </div>

        {/* FILTER CONTROLS */}
        <div className="threat-toolbar">
          <label htmlFor="threat-detector-filter">
            Threat Type
          </label>

          <select
            id="threat-detector-filter"
            value={selectedDetector}
            onChange={(event) =>
              setSelectedDetector(event.target.value)
            }
          >
            <option value="ALL">
              All Threat Types
            </option>

            {DETECTORS.map((detector) => (
              <option
                key={detector.key}
                value={detector.key}
              >
                {detector.name}
              </option>
            ))}
          </select>

          <label htmlFor="threat-severity-filter">
            Severity
          </label>

          <select
            id="threat-severity-filter"
            value={selectedSeverity}
            onChange={(event) =>
              setSelectedSeverity(event.target.value)
            }
          >
            <option value="ALL">
              All Severities
            </option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </div>

        {/* RESULTS TABLE */}
        <div className="threat-table-scroll">
          <table className="threat-table">
            <thead>
              <tr>
                <th>Alert ID</th>
                <th>Time</th>
                <th>Threat Type</th>
                <th>Source IP</th>
                <th>Destination IP</th>
                <th>Severity</th>
                <th>Detection Method</th>
              </tr>
            </thead>

            <tbody>
              {filteredAlerts.map((alert, index) => (
                <tr key={alert.id ?? index}>
                  <td>
                    {alert.id ?? 'N/A'}
                  </td>

                  <td>
                    {formatTime(alert.timestamp)}
                  </td>

                  <td>
                    {cleanThreat(alert.threat_type)}
                  </td>

                  <td>
                    {alert.source_ip || 'N/A'}
                  </td>

                  <td>
                    {alert.destination_ip || 'N/A'}
                  </td>

                  <td>
                    <span
                      className={`threat-severity ${
                        String(
                          alert.severity || ''
                        ).toLowerCase()
                      }`}
                    >
                      {alert.severity || 'UNKNOWN'}
                    </span>
                  </td>

                  <td>
                    {cleanThreat(
                      alert.detection_method
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {filteredAlerts.length === 0 && (
          <p className="threat-empty">
            {alertsReady
              ? 'No alerts match the selected filters.'
              : 'Threat data is unavailable.'}
          </p>
        )}
      </section>

      <p className="threat-footer">
        {loading
          ? 'Loading detection data...'
          : 'Statistics are calculated from the alert records currently returned by the backend. Detection results do not independently confirm successful attacks.'}
      </p>
    </div>
  );
}
