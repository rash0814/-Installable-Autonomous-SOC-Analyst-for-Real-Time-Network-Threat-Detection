
import { useEffect, useState } from 'react';
import {
  AreaChart,
  Area,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
} from 'recharts';
import { Activity, Gauge } from 'lucide-react';
import { getTrafficStatistics, getTrafficStatus } from '../services/api';
import './LiveTrafficCharts.css';

const MAX_POINTS = 60;

export default function LiveTrafficCharts() {
  const [history, setHistory] = useState([]);

  useEffect(() => {
    let active = true;
    let busy = false;

    const updateCharts = async () => {
      if (busy) return;
      busy = true;

      try {
        const [stats, status] = await Promise.all([
          getTrafficStatistics(),
          getTrafficStatus(),
        ]);

        if (!active) return;

        const running = status.running === true && !status.error;

        const point = {
          time: new Date().toLocaleTimeString(),
          pps: running ? Number(stats.packets_per_second || 0) : 0,
          mbps: running ? Number(stats.bandwidth_mbps || 0) : 0,
        };

        setHistory((previous) => [
          ...previous.slice(-(MAX_POINTS - 1)),
          point,
        ]);
      } catch {
        // Do not invent data when the backend is unavailable.
      } finally {
        busy = false;
      }
    };

    updateCharts();

    const interval = setInterval(updateCharts, 2000);

    return () => {
      active = false;
      clearInterval(interval);
    };
  }, []);

  const charts = [
    {
      title: 'Network Traffic Activity',
      subtitle: 'Live packet rate — packets per second',
      key: 'pps',
      color: '#38bdf8',
      icon: Activity,
      unit: 'PPS',
    },
    {
      title: 'Network Bandwidth Usage',
      subtitle: 'Live network throughput — Mbps',
      key: 'mbps',
      color: '#a78bfa',
      icon: Gauge,
      unit: 'Mbps',
    },
  ];

  return (
    <div className="live-charts-section">
      {charts.map((chart) => {
        const Icon = chart.icon;

        return (
          <section className="live-chart-card" key={chart.key}>
            <div className="live-chart-header">
              <div className="live-chart-heading">
                <Icon size={22} color={chart.color} />
                <div>
                  <h2>{chart.title}</h2>
                  <p>{chart.subtitle}</p>
                </div>
              </div>
              <span className="live-chart-unit">{chart.unit}</span>
            </div>

            <div className="live-chart-body">
              {history.length === 0 ? (
                <div className="live-chart-empty">
                  Waiting for live traffic data...
                </div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    data={history}
                    margin={{ top: 20, right: 30, left: 20, bottom: 15 }}
                  >
                    <defs>
                      <linearGradient
                        id={`gradient-${chart.key}`}
                        x1="0"
                        y1="0"
                        x2="0"
                        y2="1"
                      >
                        <stop
                          offset="0%"
                          stopColor={chart.color}
                          stopOpacity={0.3}
                        />
                        <stop
                          offset="95%"
                          stopColor={chart.color}
                          stopOpacity={0}
                        />
                      </linearGradient>
                    </defs>

                    <CartesianGrid
                      stroke="#24344c"
                      strokeDasharray="4 4"
                      vertical={false}
                    />

                    <XAxis
                      dataKey="time"
                      stroke="#94a3b8"
                      tick={{ fontSize: 12 }}
                      minTickGap={35}
                    />

                    <YAxis
                      stroke="#94a3b8"
                      tick={{ fontSize: 12 }}
                      width={65}
                      domain={[0, 'auto']}
                    />

                    <Tooltip
                      contentStyle={{
                        background: '#0f1b2e',
                        border: '1px solid #334155',
                        borderRadius: 10,
                        color: '#f8fafc',
                      }}
                      formatter={(value) => [
                        Number(value).toFixed(chart.key === 'pps' ? 2 : 3),
                        chart.unit,
                      ]}
                    />

                    <Area
                      type="monotone"
                      dataKey={chart.key}
                      stroke={chart.color}
                      strokeWidth={3}
                      fill={`url(#gradient-${chart.key})`}
                      dot={false}
                      activeDot={{ r: 5 }}
                      isAnimationActive={false}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              )}
            </div>
          </section>
        );
      })}
    </div>
  );
}
