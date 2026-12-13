
import { useCallback, useEffect, useMemo, useState } from 'react';
import '../styles/Analytics.css';

const API_URL = 'http://127.0.0.1:8000/api/traffic/statistics';
const REFRESH_MS = 3000;
const MAX_SAMPLES = 30;

const number = (value) => {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : 0;
};

const formatNumber = (value, digits = 0) =>
  number(value).toLocaleString(undefined, {
    maximumFractionDigits: digits,
  });

const formatTime = (value) => {
  if (!value) return 'N/A';

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? 'N/A'
    : date.toLocaleTimeString();
};

const formatBytes = (value) => {
  const bytes = number(value);

  if (bytes >= 1048576) {
    return `${formatNumber(bytes / 1048576, 2)} MB`;
  }

  if (bytes >= 1024) {
    return `${formatNumber(bytes / 1024, 2)} KB`;
  }

  return `${formatNumber(bytes)} B`;
};

const PROTOCOLS = [
  { key: 'tcp_packets', name: 'TCP', color: '#38bdf8' },
  { key: 'udp_packets', name: 'UDP', color: '#818cf8' },
  { key: 'arp_packets', name: 'ARP', color: '#fbbf24' },
  { key: 'other_packets', name: 'Other', color: '#34d399' },
];

async function fetchStatistics() {
  const response = await fetch(API_URL, {
    cache: 'no-store',
  });

  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`);
  }

  const data = await response.json();

  if (
    !data ||
    typeof data !== 'object' ||
    !Number.isFinite(Number(data.packets_per_second)) ||
    !Number.isFinite(Number(data.total_packets))
  ) {
    throw new Error('Invalid traffic statistics response.');
  }

  return data;
}

function MetricCard({ label, value, unit, detail }) {
  return (
    <div className="analytics-metric-card">
      <span className="analytics-label">{label}</span>

      <div className="analytics-metric-value">
        <strong>{value}</strong>
        {unit && <span>{unit}</span>}
      </div>

      <small>{detail}</small>
    </div>
  );
}

function TrendChart({ samples, dataKey, title, unit, color }) {
  const values = samples.map((sample) =>
    number(sample[dataKey])
  );

  const max = Math.max(1, ...values);

  return (
    <section className="analytics-panel">
      <div className="analytics-panel-header">
        <div>
          <h2>{title}</h2>
          <p>
            Live samples collected since this page was opened
          </p>
        </div>

        <span className="analytics-chart-unit">{unit}</span>
      </div>

      {samples.length === 0 ? (
        <div className="analytics-empty">
          Waiting for network statistics...
        </div>
      ) : (
        <>
          <div className="analytics-chart">
            {samples.map((sample, index) => {
              const value = number(sample[dataKey]);

              return (
                <div
                  className="analytics-chart-column"
                  key={sample.id}
                  title={`${formatTime(sample.timestamp)}: ${formatNumber(value, 2)} ${unit}`}
                >
                  <div className="analytics-chart-track">
                    <div
                      className="analytics-chart-bar"
                      style={{
                        height: `${Math.max(
                          value > 0 ? 2 : 0,
                          (value / max) * 100
                        )}%`,
                        background: color,
                      }}
                    />
                  </div>

                  {(index === 0 ||
                    index === samples.length - 1 ||
                    index % 5 === 0) && (
                    <span className="analytics-chart-time">
                      {formatTime(sample.timestamp)}
                    </span>
                  )}
                </div>
              );
            })}
          </div>

          <div className="analytics-chart-footer">
            <span>{samples.length} samples</span>
            <span>
              Latest: {formatNumber(values.at(-1), 2)} {unit}
            </span>
          </div>
        </>
      )}
    </section>
  );
}

function IPTable({ title, description, entries, destination = false }) {
  return (
    <section className="analytics-panel">
      <div className="analytics-panel-header">
        <div>
          <h2>{title}</h2>
          <p>{description}</p>
        </div>
      </div>

      {entries.length === 0 ? (
        <div className="analytics-empty">
          No IP statistics available.
        </div>
      ) : (
        <div className="analytics-table-wrapper">
          <table className="analytics-table">
            <thead>
              <tr>
                <th>IP Address</th>
                <th>Packets</th>
                <th>Traffic</th>
                <th>{destination ? 'Sources' : 'PPS'}</th>
              </tr>
            </thead>

            <tbody>
              {entries.map((entry, index) => (
                <tr key={`${entry.ip}-${index}`}>
                  <td className="analytics-ip">{entry.ip}</td>
                  <td>{formatNumber(entry.packets)}</td>
                  <td>{formatBytes(entry.bytes)}</td>
                  <td>
                    {destination
                      ? formatNumber(entry.unique_sources)
                      : formatNumber(entry.packets_per_second, 2)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export default function Analytics() {
  const [stats, setStats] = useState(null);
  const [samples, setSamples] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [lastRefresh, setLastRefresh] = useState(null);
  const [autoRefresh, setAutoRefresh] = useState(true);

  const loadStatistics = useCallback(async () => {
    try {
      const data = await fetchStatistics();

      setStats(data);
      setError('');
      setLastRefresh(new Date());

      setSamples((previous) => {
        const sample = {
          id: `${Date.now()}-${Math.random()}`,
          timestamp: new Date().toISOString(),
          packets_per_second: number(data.packets_per_second),
          bandwidth_mbps: number(data.bandwidth_mbps),
        };

        return [...previous, sample].slice(-MAX_SAMPLES);
      });
    } catch (err) {
      setError(
        `Unable to retrieve live traffic statistics: ${err.message}`
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadStatistics();
  }, [loadStatistics]);

  useEffect(() => {
    if (!autoRefresh) return undefined;

    const timer = setInterval(
      loadStatistics,
      REFRESH_MS
    );

    return () => clearInterval(timer);
  }, [autoRefresh, loadStatistics]);

  const protocols = useMemo(() => {
    if (!stats) return [];

    return PROTOCOLS.map((protocol) => ({
      ...protocol,
      count: number(stats[protocol.key]),
    }));
  }, [stats]);

  const protocolTotal = protocols.reduce(
    (sum, protocol) => sum + protocol.count,
    0
  );

  const topSources = Array.isArray(stats?.top_sources)
    ? stats.top_sources
    : [];

  const topDestinations = Array.isArray(stats?.top_destinations)
    ? stats.top_destinations
    : [];

  const incoming = number(stats?.incoming_bytes);
  const outgoing = number(stats?.outgoing_bytes);
  const directionTotal = incoming + outgoing;

  const incomingPercent = directionTotal > 0
    ? (incoming / directionTotal) * 100
    : 0;

  const outgoingPercent = directionTotal > 0
    ? (outgoing / directionTotal) * 100
    : 0;

  return (
    <div className="soc-page analytics-page">
      <header className="soc-page-header analytics-page-header">
        <div>
          <p className="soc-eyebrow">
            AUTONOMOUS SOC ANALYST
          </p>

          <h1>Security Analytics</h1>

          <p>
            Live network traffic intelligence,
            protocol analysis and communication patterns.
          </p>
        </div>

        <div className="analytics-header-actions">
          <button
            type="button"
            className="analytics-button"
            onClick={loadStatistics}
          >
            Refresh Now
          </button>

          <button
            type="button"
            className="analytics-button analytics-secondary"
            onClick={() => setAutoRefresh((value) => !value)}
          >
            Auto Refresh: {autoRefresh ? 'ON' : 'OFF'}
          </button>
        </div>
      </header>

      <div className="analytics-status-strip">
        <div>
          <span className={`analytics-status-dot ${
            error ? 'analytics-status-error' : ''
          }`} />

          <strong>
            {error
              ? 'DATA CONNECTION ERROR'
              : stats
                ? 'LIVE STATISTICS CONNECTED'
                : 'CONNECTING'}
          </strong>
        </div>

        <span>
          Last updated: {lastRefresh
            ? lastRefresh.toLocaleTimeString()
            : 'N/A'}
        </span>

        <span>
          Observation window: {stats
            ? `${formatNumber(stats.window_seconds, 3)} seconds`
            : 'N/A'}
        </span>
      </div>

      {error && (
        <div className="analytics-error" role="alert">
          {error}
          {stats && (
            <p>
              Showing the last successfully received snapshot.
            </p>
          )}
        </div>
      )}

      {loading && !stats && (
        <div className="analytics-empty">
          Loading network analytics...
        </div>
      )}

      {stats && (
        <>
          {/* LIVE METRICS */}
          <section className="analytics-metrics">
            <MetricCard
              label="PACKET RATE"
              value={formatNumber(stats.packets_per_second, 2)}
              unit="PPS"
              detail="Packets per second"
            />

            <MetricCard
              label="BANDWIDTH"
              value={formatNumber(stats.bandwidth_mbps, 3)}
              unit="Mbps"
              detail="Current traffic bandwidth"
            />

            <MetricCard
              label="OBSERVED PACKETS"
              value={formatNumber(stats.total_packets)}
              detail="Packets in the latest observation window"
            />

            <MetricCard
              label="OBSERVED DATA"
              value={formatBytes(stats.total_bytes)}
              detail="Bytes in the latest observation window"
            />
          </section>

          {/* LIVE TREND CHARTS */}
          <div className="analytics-two-columns">
            <TrendChart
              samples={samples}
              dataKey="packets_per_second"
              title="Network Packet Rate"
              unit="PPS"
              color="linear-gradient(180deg, #48d5f5, #2563a5)"
            />

            <TrendChart
              samples={samples}
              dataKey="bandwidth_mbps"
              title="Network Bandwidth"
              unit="Mbps"
              color="linear-gradient(180deg, #a78bfa, #4f46a5)"
            />
          </div>

          {/* PROTOCOL + TRAFFIC DIRECTION */}
          <div className="analytics-two-columns">
            <section className="analytics-panel">
              <div className="analytics-panel-header">
                <div>
                  <h2>Protocol Distribution</h2>
                  <p>
                    Latest observation window
                  </p>
                </div>
              </div>

              <div className="analytics-protocol-summary">
                <strong>{formatNumber(protocolTotal)}</strong>
                <span>Protocol-classified packets</span>
              </div>

              <div className="analytics-protocols">
                {protocols.map((protocol) => {
                  const percent = protocolTotal > 0
                    ? (protocol.count / protocolTotal) * 100
                    : 0;

                  return (
                    <div
                      className="analytics-protocol-row"
                      key={protocol.key}
                    >
                      <div className="analytics-bar-label">
                        <span>
                          <i
                            className="analytics-color-dot"
                            style={{ background: protocol.color }}
                          />
                          {protocol.name}
                        </span>

                        <strong>
                          {formatNumber(protocol.count)}
                          {' · '}
                          {formatNumber(percent, 1)}%
                        </strong>
                      </div>

                      <div className="analytics-bar-track">
                        <div
                          className="analytics-bar-fill"
                          style={{
                            width: `${percent}%`,
                            background: protocol.color,
                          }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>

            <section className="analytics-panel">
              <div className="analytics-panel-header">
                <div>
                  <h2>Traffic Direction</h2>
                  <p>
                    Incoming versus outgoing traffic
                  </p>
                </div>
              </div>

              <div className="analytics-direction-grid">
                <div>
                  <span>Incoming Traffic</span>
                  <strong>{formatBytes(incoming)}</strong>
                  <small>{formatNumber(incomingPercent, 1)}%</small>
                </div>

                <div>
                  <span>Outgoing Traffic</span>
                  <strong>{formatBytes(outgoing)}</strong>
                  <small>{formatNumber(outgoingPercent, 1)}%</small>
                </div>
              </div>

              <div className="analytics-direction-bar">
                <div
                  style={{
                    width: `${incomingPercent}%`,
                    background: '#38bdf8',
                  }}
                />

                <div
                  style={{
                    width: `${outgoingPercent}%`,
                    background: '#a78bfa',
                  }}
                />
              </div>

              <div className="analytics-direction-legend">
                <span>
                  <i
                    className="analytics-color-dot"
                    style={{ background: '#38bdf8' }}
                  />
                  Incoming
                </span>

                <span>
                  <i
                    className="analytics-color-dot"
                    style={{ background: '#a78bfa' }}
                  />
                  Outgoing
                </span>
              </div>

              <div className="analytics-network-counts">
                <div>
                  <span>Unique Sources</span>
                  <strong>
                    {formatNumber(stats.unique_source_ips)}
                  </strong>
                </div>

                <div>
                  <span>Unique Destinations</span>
                  <strong>
                    {formatNumber(stats.unique_destination_ips)}
                  </strong>
                </div>
              </div>
            </section>
          </div>

          {/* IP ANALYSIS */}
          <div className="analytics-two-columns">
            <IPTable
              title="Top Source IP Addresses"
              description="Highest-volume traffic sources in the latest window"
              entries={topSources}
            />

            <IPTable
              title="Top Destination IP Addresses"
              description="Highest-volume traffic destinations in the latest window"
              entries={topDestinations}
              destination
            />
          </div>

          {/* ADDITIONAL NETWORK INDICATORS */}
          <section className="analytics-panel">
            <div className="analytics-panel-header">
              <div>
                <h2>Network Traffic Indicators</h2>
                <p>
                  Additional measurements from the live packet monitor
                </p>
              </div>
            </div>

            <div className="analytics-indicators">
              <div>
                <span>TCP SYN Packets</span>
                <strong>
                  {formatNumber(stats.tcp_syn_packets)}
                </strong>
              </div>

              <div>
                <span>UDP Data Volume</span>
                <strong>
                  {formatBytes(stats.udp_bytes)}
                </strong>
              </div>

              <div>
                <span>Bytes per Second</span>
                <strong>
                  {formatBytes(stats.bytes_per_second)}/s
                </strong>
              </div>

              <div>
                <span>Dominant Source IP</span>
                <strong className="analytics-ip">
                  {stats.dominant_source_ip || 'N/A'}
                </strong>
              </div>
            </div>

            <p className="analytics-note">
              These indicators describe observed network
              behavior. High traffic volume or a dominant
              source IP does not independently establish
              malicious activity.
            </p>
          </section>

          <p className="analytics-footer">
            Live statistics reflect the most recent backend
            observation window. Trend charts are session-only
            samples and reset when this page is reloaded.
            Historical analytics require persistent storage.
          </p>
        </>
      )}
    </div>
  );
}
