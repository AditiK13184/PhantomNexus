import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import NetworkGraph from '../components/NetworkGraph';
import TrustScoreChart from '../components/TrustScoreChart';
import { getDevices, getRiskGraph, getTrustScores, getLiveMonitoringStatus } from '../services/api';

const PIE_COLORS = ['#4be2c5', '#ffb454', '#ff6b6b'];

function buildSystemHistory(trustScores) {
  const buckets = {};
  trustScores.forEach((device) => {
    device.history.forEach((point) => {
      if (!buckets[point.timestamp]) {
        buckets[point.timestamp] = { timestamp: point.timestamp, total: 0, count: 0 };
      }
      buckets[point.timestamp].total += point.trust_score;
      buckets[point.timestamp].count += 1;
    });
  });

  return Object.values(buckets)
    .map((bucket) => ({
      timestamp: bucket.timestamp,
      trust_score: Number((bucket.total / bucket.count).toFixed(2)),
    }))
    .sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
}

export default function Dashboard() {
  const [devices, setDevices] = useState([]);
  const [trustScores, setTrustScores] = useState([]);
  const [graph, setGraph] = useState({ nodes: [], edges: [] });
  const [liveStatus, setLiveStatus] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let isMounted = true;

    async function load() {
      try {
        const [deviceResponse, trustResponse, graphResponse] = await Promise.all([
          getDevices(),
          getTrustScores(),
          getRiskGraph(),
        ]);
        if (isMounted) {
          setDevices(deviceResponse);
          setTrustScores(trustResponse);
          setGraph(graphResponse);
        }
      } catch (loadError) {
        if (isMounted) {
          setError(loadError.message);
        }
      }

      try {
        const live = await getLiveMonitoringStatus();
        if (isMounted) {
          setLiveStatus(live);
        }
      } catch {
        // live status is non-fatal
      }
    }

    load();
    const interval = setInterval(load, 5000);

    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, []);

  const riskyDevices = devices.filter((device) => device.trust_score < 70);
  const averageTrust = devices.length
    ? (devices.reduce((total, device) => total + device.trust_score, 0) / devices.length).toFixed(1)
    : '0.0';
  const riskDistribution = [
    { name: 'Safe', value: devices.filter((device) => device.risk_level === 'safe').length },
    { name: 'Warning', value: devices.filter((device) => device.risk_level === 'warning').length },
    { name: 'Critical', value: devices.filter((device) => device.risk_level === 'critical').length },
  ];
  const systemHistory = buildSystemHistory(trustScores);

  if (error) {
    return <div className="panel rounded-3xl p-6 text-red-200">{error}</div>;
  }

  return (
    <div className="space-y-6">
      <section className="page-hero dashboard-hero relative overflow-hidden rounded-3xl p-6 sm:p-8">
        <div className="dashboard-hero-decoration" aria-hidden="true" />
        <div className="relative z-10 flex flex-wrap items-end justify-between gap-6">
          <div>
            <div className="eyebrow"><span className="eyebrow-line" /> Security operations / overview</div>
            <h2 className="mt-3 font-display text-3xl font-semibold tracking-tight sm:text-4xl">Fleet command center</h2>
            <p className="mt-2 max-w-3xl text-sm leading-6 soft-label">
              Monitor trust degradation, drift movement, and propagation pressure across connected IoT assets.
            </p>
          </div>
          <div className="dashboard-refresh"><span className="status-pulse" /><div><strong>AUTO REFRESH</strong><span>Updates every 5 sec</span></div></div>
        </div>
      </section>

      {/* Live Monitoring Active Telemetry Banner */}
      {liveStatus?.has_active_session && liveStatus?.session?.is_active && (
        <section className="rounded-3xl border border-emerald-500/40 bg-emerald-950/20 p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <span className="h-3 w-3 rounded-full bg-emerald-400 animate-pulse" />
            <div>
              <p className="font-semibold text-emerald-200 text-sm">
                Live Network Capture Active: Target <span className="font-mono text-white">{liveStatus.session.target_ip}</span>
              </p>
              <p className="text-xs text-emerald-300/80 mt-0.5">
                {liveStatus.session.target_packets_verified} verified target packets • {liveStatus.session.total_interface_packets} interface frames • Live Trust: {liveStatus.session.trust_score}/100
              </p>
            </div>
          </div>
          <Link
            to="/live-monitoring"
            className="rounded-xl border border-emerald-400/30 bg-emerald-400/10 px-4 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-400/20 transition"
          >
            Open Live Console
          </Link>
        </section>
      )}

      <section className="grid gap-4 md:grid-cols-3">
        {[
          { label: 'Total devices', value: devices.length, accent: 'metric-cyan', note: 'Assets in monitored fleet', index: '01' },
          { label: 'Needs attention', value: riskyDevices.length, accent: 'metric-amber', note: 'Trust score below 70', index: '02' },
          { label: 'Average trust', value: averageTrust, accent: 'metric-white', note: 'Fleet-wide confidence score', index: '03' },
        ].map((stat) => (
          <div key={stat.label} className="metric-card rounded-3xl p-5 sm:p-6">
            <div className="flex items-center justify-between">
              <p className="font-mono text-[11px] uppercase tracking-[0.22em] soft-label">{stat.label}</p>
              <span className="metric-index">{stat.index}</span>
            </div>
            <div className="mt-4 flex items-end justify-between gap-3">
              <p className={`font-mono text-4xl font-semibold tracking-tight ${stat.accent}`}>{stat.value}</p>
              <span className="metric-sparkline" aria-hidden="true"><i /><i /><i /><i /><i /><i /><i /></span>
            </div>
            <p className="mt-2 text-xs soft-label">{stat.note}</p>
          </div>
        ))}
      </section>

      <section className="grid gap-6 xl:grid-cols-[1.2fr_0.8fr]">
        <TrustScoreChart history={systemHistory} title="System Trust Trajectory" />
        <div className="panel dashboard-panel rounded-3xl p-6">
          <div className="mb-5">
            <div className="eyebrow"><span className="eyebrow-line" /> Current posture</div>
            <h2 className="mt-2 font-display text-xl font-semibold">Risk distribution</h2>
            <p className="text-sm text-mist">Fleet-wide segmentation by trust posture.</p>
          </div>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={riskDistribution} dataKey="value" nameKey="name" innerRadius={70} outerRadius={100} paddingAngle={5}>
                  {riskDistribution.map((entry, index) => (
                    <Cell key={entry.name} fill={PIE_COLORS[index]} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    background: 'var(--chart-tooltip-bg)',
                    border: '1px solid var(--chart-tooltip-border)',
                    borderRadius: '16px',
                    color: 'var(--text-primary)',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-4 grid gap-2">
            {riskDistribution.map((entry, index) => (
              <div key={entry.name} className="flex items-center justify-between rounded-2xl border border-white/10 bg-white/5 px-4 py-3 text-sm">
                <div className="flex items-center gap-3">
                  <span className="h-3 w-3 rounded-full" style={{ backgroundColor: PIE_COLORS[index] }} />
                  <span>{entry.name}</span>
                </div>
                <span className="font-mono text-white">{entry.value}</span>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="grid gap-6 xl:grid-cols-[1.25fr_0.75fr]">
        <NetworkGraph graph={graph} height={420} />
        <div className="panel dashboard-panel rounded-3xl p-6">
          <div className="mb-5">
            <div className="eyebrow"><span className="eyebrow-line" /> Analyst attention</div>
            <h2 className="mt-2 font-display text-xl font-semibold">Priority queue</h2>
            <p className="text-sm text-mist">Devices with the strongest signs of recruitment drift.</p>
          </div>
          <div className="space-y-3">
            {devices.slice(0, 5).map((device) => (
              <div key={device.device_id} className="priority-card rounded-2xl p-4">
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <div className="font-display text-base font-semibold text-white">{device.device_id}</div>
                    <div className="mt-1 line-clamp-2 text-sm text-mist">{device.anomalies.join(', ') || 'No active anomalies'}</div>
                  </div>
                  <div className="trust-chip"><span>TRUST</span><strong>{device.trust_score}</strong></div>
                </div>
              </div>
            ))}
            {!devices.length && (
              <div className="rounded-2xl border border-white/10 bg-white/5 p-5 text-sm soft-label">
                Fleet telemetry will appear here when the backend is connected.
              </div>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
