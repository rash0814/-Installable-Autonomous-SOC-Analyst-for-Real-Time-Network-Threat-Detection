
import { useCallback, useEffect, useState } from 'react';
import {
  Settings as SettingsIcon,
  Activity,
  Server,
  Network,
  Shield,
  Database,
  RefreshCw,
  Play,
  Square,
  CheckCircle2,
  AlertTriangle,
  Cpu,
  Lock,
} from 'lucide-react';
import '../styles/Settings.css';

const API = 'http://127.0.0.1:8000';

function StatusPill({ active, activeText, inactiveText }) {
  return (
    <span className={`settings-pill ${active ? 'online' : 'offline'}`}>
      <span className="settings-pill-dot" />
      {active ? activeText : inactiveText}
    </span>
  );
}

function InfoRow({ label, value }) {
  return (
    <div className="settings-info-row">
      <span>{label}</span>
      <strong>{value ?? 'Not available'}</strong>
    </div>
  );
}

export default function Settings() {
  const [data, setData] = useState(null);
  const [backendOnline, setBackendOnline] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const loadSettings = useCallback(async (showLoading = false) => {
    if (showLoading) setLoading(true);

    try {
      const response = await fetch(`${API}/api/settings/overview`, {
        cache: 'no-store',
      });

      if (!response.ok) {
        throw new Error(`Backend returned HTTP ${response.status}`);
      }

      const result = await response.json();

      setData(result);
      setBackendOnline(true);
      setError('');
    } catch (err) {
      setBackendOnline(false);
      setError(err.message || 'Unable to connect to backend');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSettings(true);

    const interval = setInterval(() => {
      loadSettings(false);
    }, 5000);

    return () => clearInterval(interval);
  }, [loadSettings]);

  const changeMonitoring = async (action) => {
    if (busy || !backendOnline) return;

    setBusy(true);
    setMessage('');
    setError('');

    try {
      const response = await fetch(
        `${API}/api/traffic/${action}`,
        { method: 'POST' }
      );

      const result = await response.json();

      if (!response.ok || result.success === false) {
        throw new Error(result.detail || result.message || 'Action failed');
      }

      setMessage(
        result.message ||
          `Monitoring ${action} request completed.`
      );

      await loadSettings(false);
    } catch (err) {
      setError(err.message || 'Unable to change monitoring state');
    } finally {
      setBusy(false);
    }
  };

  const monitoring = data?.monitoring || {};
  const interfaces = monitoring.interfaces || {};
  const detectors = data?.detectors || [];
  const running = Boolean(monitoring.running);

  return (
    <div className="settings-page">
      <header className="settings-header">
        <div>
          <p className="settings-eyebrow">AUTONOMOUS SOC ANALYST</p>
          <h1>System Settings</h1>
          <p>
            Monitor system health, network interfaces, detection
            configuration and operational controls.
          </p>
        </div>

        <button
          className="settings-refresh"
          onClick={() => loadSettings(true)}
          disabled={busy}
        >
          <RefreshCw size={16} />
          Refresh
        </button>
      </header>

      {error && (
        <div className="settings-notice error">
          <AlertTriangle size={17} />
          {error}
        </div>
      )}

      {message && (
        <div className="settings-notice success">
          <CheckCircle2 size={17} />
          {message}
        </div>
      )}

      {loading && !data ? (
        <div className="settings-panel">
          Loading system settings...
        </div>
      ) : (
        <>
          <div className="settings-summary">
            <div className="settings-stat">
              <Server size={22} />
              <span>Backend API</span>
              <StatusPill
                active={backendOnline}
                activeText="Connected"
                inactiveText="Disconnected"
              />
            </div>

            <div className="settings-stat">
              <Activity size={22} />
              <span>Network Monitoring</span>
              <StatusPill
                active={backendOnline && running}
                activeText="Active"
                inactiveText="Not Active"
              />
            </div>

            <div className="settings-stat">
              <Database size={22} />
              <span>Alert Database</span>
              <StatusPill
                active={backendOnline && Boolean(
                  data?.database?.alert_database_available
                )}
                activeText="File Available"
                inactiveText="Unavailable"
              />
            </div>

            <div className="settings-stat">
              <Shield size={22} />
              <span>Stored Alerts</span>
              <strong className="settings-stat-number">
                {backendOnline
                  ? (monitoring.stored_alerts ?? '—')
                  : '—'}
              </strong>
            </div>
          </div>

          <div className="settings-grid">
            <section className="settings-panel">
              <div className="settings-panel-title">
                <Activity size={19} />
                <h2>Monitoring Controls</h2>
              </div>

              <p className="settings-description">
                Start or stop live network packet capture.
                This does not control the SSH log collector.
              </p>

              <InfoRow
                label="Capture Status"
                value={
                  backendOnline
                    ? (running ? 'Active' : 'Stopped / Unavailable')
                    : 'Unknown'
                }
              />

              <InfoRow
                label="Active Interfaces"
                value={
                  backendOnline
                    ? Object.values(interfaces).filter(
                        (item) => item.running
                      ).length
                    : '—'
                }
              />

              <InfoRow
                label="Packets in Memory"
                value={backendOnline
                  ? monitoring.stored_packets ?? 0
                  : '—'}
              />

              <div className="settings-actions">
                <button
                  className="settings-button start"
                  disabled={busy || !backendOnline || running}
                  onClick={() => changeMonitoring('start')}
                >
                  <Play size={16} />
                  Start Monitoring
                </button>

                <button
                  className="settings-button stop"
                  disabled={busy || !backendOnline || !running}
                  onClick={() => changeMonitoring('stop')}
                >
                  <Square size={16} />
                  Stop Monitoring
                </button>
              </div>

              <p className="settings-footnote">
                Status updates automatically every 5 seconds.
              </p>
            </section>

            <section className="settings-panel">
              <div className="settings-panel-title">
                <Network size={19} />
                <h2>Network Interfaces</h2>
              </div>

              <p className="settings-description">
                Actual capture status reported by Scapy.
              </p>

              {Object.entries(interfaces).length === 0 ? (
                <p className="settings-empty">
                  Interface information unavailable.
                </p>
              ) : (
                Object.entries(interfaces).map(([name, info]) => (
                  <div className="settings-interface" key={name}>
                    <div className="settings-interface-top">
                      <strong>{name}</strong>
                      <StatusPill
                        active={backendOnline && info.running}
                        activeText="Capturing"
                        inactiveText="Not Capturing"
                      />
                    </div>

                    <span>Local IP: {info.local_ip || 'Unavailable'}</span>

                    {info.error && (
                      <p className="settings-interface-error">
                        {info.error}
                      </p>
                    )}
                  </div>
                ))
              )}
            </section>

            <section className="settings-panel">
              <div className="settings-panel-title">
                <Cpu size={19} />
                <h2>System Information</h2>
              </div>

              <InfoRow
                label="Application"
                value={data?.application?.name}
              />
              <InfoRow
                label="API Version"
                value={data?.application?.api_version}
              />
              <InfoRow
                label="Monitoring Mode"
                value={data?.application?.monitoring_mode}
              />
              <InfoRow
                label="Response Mode"
                value={data?.application?.response_mode}
              />
              <InfoRow
                label="Statistics Interval"
                value={
                  data?.configuration
                    ?.statistics_interval_seconds != null
                    ? `${data.configuration.statistics_interval_seconds}s`
                    : '—'
                }
              />
              <InfoRow
                label="Packet Buffer Limit"
                value={data?.configuration?.packet_buffer_limit}
              />
              <InfoRow
                label="Alert Buffer Limit"
                value={data?.configuration?.alert_buffer_limit}
              />
              <InfoRow
                label="ML Result Buffer Limit"
                value={data?.configuration?.ml_result_buffer_limit}
              />
            </section>

            <section className="settings-panel">
              <div className="settings-panel-title">
                <Lock size={19} />
                <h2>Security & Response</h2>
              </div>

              <InfoRow
                label="Firewall Response"
                value="Manual / Analyst Approved"
              />
              <InfoRow
                label="Automatic IP Blocking"
                value="Disabled"
              />
              <InfoRow
                label="ML Predictions"
                value="Provisional"
              />
              <InfoRow
                label="SSH Collector Health"
                value="Not independently verified"
              />

              <p className="settings-footnote">
                Firewall rule state and administrator permissions
                are not verified on this page. Use the Security
                Alerts firewall controls for response actions.
              </p>
            </section>
          </div>

          <section className="settings-panel settings-detectors">
            <div className="settings-panel-title">
              <SettingsIcon size={19} />
              <h2>Detection Configuration</h2>
              <span className="settings-readonly">READ ONLY</span>
            </div>

            <p className="settings-description">
              Current configured detection thresholds. Changing
              values requires backend configuration updates.
            </p>

            <div className="settings-detector-grid">
              {detectors.map((detector) => (
                <div
                  className="settings-detector-card"
                  key={detector.name}
                >
                  <div className="settings-detector-heading">
                    <Shield size={18} />
                    <div>
                      <h3>{detector.name}</h3>
                      <span>{detector.method}</span>
                    </div>
                  </div>

                  {Object.entries(detector.settings || {}).map(
                    ([key, value]) => (
                      <InfoRow
                        key={key}
                        label={key}
                        value={String(value)}
                      />
                    )
                  )}
                </div>
              ))}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
