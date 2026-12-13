
import LiveTrafficCharts from '../components/LiveTrafficCharts';

import { useEffect, useRef, useState } from 'react';
import {
  Activity,
  Gauge,
  Network,
  ShieldCheck,
  Wifi,
  WifiOff,
  Play,
  Square,
  RefreshCw,
  Radio,
} from 'lucide-react';

import {
  getTrafficStatistics,
  getTrafficStatus,
  startMonitoring,
  stopMonitoring,
} from '../services/api';

const initialStatistics = {
  packets_per_second: 0,
  bandwidth_mbps: 0,
  unique_source_ips: 0,
};

export default function Overview() {
  const [statistics, setStatistics] = useState(initialStatistics);
  const [status, setStatus] = useState(null);
  const [error, setError] = useState('');
  const [actionMessage, setActionMessage] = useState('');
  const [loading, setLoading] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);

  const requestInProgress = useRef(false);

  const fetchData = async () => {
    if (requestInProgress.current) return;

    requestInProgress.current = true;

    try {
      const [statsData, statusData] = await Promise.all([
        getTrafficStatistics(),
        getTrafficStatus(),
      ]);

      setStatistics(statsData);
      setStatus(statusData);
      setError('');
      setLastUpdated(new Date());
    } catch {
      setError('Unable to connect to the monitoring backend.');
      setStatus(null);
    } finally {
      requestInProgress.current = false;
    }
  };

  useEffect(() => {
    fetchData();

    const interval = setInterval(fetchData, 2000);

    return () => clearInterval(interval);
  }, []);

  const handleStart = async () => {
    setLoading(true);
    setActionMessage('');

    try {
      const result = await startMonitoring();
      setActionMessage(result.message);
      await fetchData();
    } catch {
      setError('Failed to start network monitoring.');
    } finally {
      setLoading(false);
    }
  };

  const handleStop = async () => {
    setLoading(true);
    setActionMessage('');

    try {
      const result = await stopMonitoring();
      setActionMessage(result.message);
      await fetchData();
    } catch {
      setError('Failed to stop network monitoring.');
    } finally {
      setLoading(false);
    }
  };

  const monitoringActive = status?.running === true && !error;
  const statusKnown = status !== null;

  const cards = [
    {
      title: 'Packets / Second',
      value: monitoringActive
        ? Number(statistics.packets_per_second || 0).toFixed(2)
        : '0.00',
      icon: Activity,
      color: '#38bdf8',
    },
    {
      title: 'Bandwidth',
      value: monitoringActive
        ? `${Number(statistics.bandwidth_mbps || 0).toFixed(3)} Mbps`
        : '0.000 Mbps',
      icon: Gauge,
      color: '#a78bfa',
    },
    {
      title: 'Unique Source IPs',
      value: monitoringActive
        ? statistics.unique_source_ips ?? 0
        : 0,
      icon: Network,
      color: '#fbbf24',
    },
    {
      title: 'Capture Status',
      value: !statusKnown
        ? 'UNKNOWN'
        : monitoringActive
          ? 'ACTIVE'
          : 'STOPPED',
      icon: monitoringActive ? Wifi : WifiOff,
      color: monitoringActive ? '#34d399' : '#fb7185',
    },
  ];

  return (
    <div className="soc-page">
      <header className="soc-page-header">
        <div>
          <p className="soc-eyebrow">AUTONOMOUS SOC ANALYST</p>
          <h1>Security Overview</h1>
          <p>Live network monitoring and security operations</p>
        </div>
      </header>

      <section className="monitor-control-panel">
        <div className="monitor-control-info">
          <div className="monitor-control-icon">
            <Radio size={24} />
          </div>

          <div>
            <h2>Network Monitoring Control</h2>
            <p>
              {monitoringActive
                ? 'Packet capture is running on the selected network adapter.'
                : 'Packet capture is not currently active.'}
            </p>
          </div>
        </div>

        <div className="monitor-control-actions">
          <span
            className={`monitor-status ${
              monitoringActive ? 'online' : 'offline'
            }`}
          >
            <span className="monitor-status-dot" />
            {monitoringActive ? 'MONITORING ACTIVE' : 'NOT MONITORING'}
          </span>

          <button
            type="button"
            className="monitor-btn start"
            onClick={handleStart}
            disabled={loading || !statusKnown || monitoringActive}
          >
            <Play size={16} />
            Start Monitoring
          </button>

          <button
            type="button"
            className="monitor-btn stop"
            onClick={handleStop}
            disabled={loading || !monitoringActive}
          >
            <Square size={16} />
            Stop Monitoring
          </button>

          <button
            type="button"
            className="monitor-btn refresh"
            onClick={fetchData}
            disabled={loading}
            title="Refresh monitoring status"
            aria-label="Refresh monitoring status"
          >
            <RefreshCw size={17} />
          </button>
        </div>
      </section>

      {error && (
        <div className="overview-error" role="alert">
          {error}
        </div>
      )}

      {status?.error && (
        <div className="overview-error" role="alert">
          Capture error: {status.error}
        </div>
      )}

      {actionMessage && (
        <div className="monitor-action-message" role="status">
          {actionMessage}
        </div>
      )}

      <div className="overview-cards">
        {cards.map((card) => {
          const Icon = card.icon;

          return (
            <div className="overview-stat-card" key={card.title}>
              <div className="overview-stat-top">
                <span>{card.title}</span>

                <div
                  className="overview-stat-icon"
                  style={{ color: card.color }}
                >
                  <Icon size={23} />
                </div>
              </div>

              <strong>{card.value}</strong>
            </div>
          );
        })}
      </div>

      <section className="overview-info-panel">
        <div className="overview-panel-title">
          <ShieldCheck size={21} />
          <h2>Network Monitoring Information</h2>
        </div>

        <div className="overview-info-grid">
          <div>
            <span>Network Interface</span>
            <strong>{status?.interface || 'Unavailable'}</strong>
          </div>

          <div>
            <span>Local IP Address</span>
            <strong>{status?.local_ip || 'Unavailable'}</strong>
          </div>

          <div>
            <span>Stored Packets</span>
            <strong>{status?.stored_packets ?? 0}</strong>
          </div>

          <div>
            <span>Last Updated</span>
            <strong>
              {lastUpdated
                ? lastUpdated.toLocaleTimeString()
                : 'Waiting for data'}
            </strong>
          </div>
        </div>
      </section>
      <LiveTrafficCharts />
    </div>
  );
}
