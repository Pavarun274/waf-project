import { useState, useEffect, useCallback } from 'react';
import { ShieldAlert, Activity, CheckCircle, Shield, LogOut } from 'lucide-react';
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, Legend } from 'recharts';
import { fetchDashboard, getToken, setToken, clearToken } from '../api';
import TokenPrompt from './TokenPrompt';
import RecentLogs from './RecentLogs';
import AttackLab from './AttackLab';

const WINDOW_HOURS = 24;
const REFRESH_MS = 3000;

const StatCard = ({ title, value, subtitle, icon: Icon, colorClass }) => (
  <div className="bg-slate-800 border border-slate-700 rounded-xl p-6 flex items-center space-x-5 shadow-lg transition-transform hover:-translate-y-1 duration-300">
    <div className={`p-4 rounded-xl ${colorClass.bg}`}>
      <Icon className={`w-8 h-8 ${colorClass.text}`} />
    </div>
    <div>
      <p className="text-slate-400 text-sm font-medium uppercase tracking-wider mb-1">{title}</p>
      <h3 className="text-3xl font-bold text-white tracking-tight">{value}</h3>
      {subtitle && <p className="text-xs text-slate-400 mt-1">{subtitle}</p>}
    </div>
  </div>
);

const formatPercent = (ratio) => `${(ratio * 100).toFixed(1)}%`;

const DashboardOverview = () => {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null); // null | 'auth' | 'auth-invalid' | 'connection'

  const load = useCallback(async () => {
    try {
      setData(await fetchDashboard(WINDOW_HOURS));
      setError(null);
    } catch (err) {
      if (err.response?.status === 401) {
        const hadToken = Boolean(getToken());
        clearToken();
        setError(hadToken ? 'auth-invalid' : 'auth');
      } else {
        setError('connection');
      }
    }
  }, []);

  useEffect(() => {
    if (error === 'auth' || error === 'auth-invalid') return undefined;
    // Fetch immediately, then poll.
    const first = setTimeout(load, 0);
    const interval = setInterval(load, REFRESH_MS);
    return () => {
      clearTimeout(first);
      clearInterval(interval);
    };
  }, [load, error]);

  if (error === 'auth' || error === 'auth-invalid') {
    return (
      <TokenPrompt
        invalid={error === 'auth-invalid'}
        onSubmit={(token) => {
          setToken(token);
          setError(null);
        }}
      />
    );
  }

  const stats = data?.stats;
  const distribution = data?.distribution ?? [];
  const totalInWindow = distribution.reduce((sum, d) => sum + d.value, 0);
  const top = distribution[0];
  const connected = error !== 'connection' && stats;

  return (
    <div className="min-h-screen bg-slate-900 p-8 text-slate-100 font-sans">
      <div className="max-w-6xl mx-auto">
        <div className="flex items-center justify-between mb-8">
          <div className="flex items-center space-x-3">
            <div className="bg-indigo-500/20 p-2 rounded-lg">
              <Shield className="w-8 h-8 text-indigo-400" />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-wide">WAF Security Overview</h1>
              <p className="text-slate-400 text-sm">Real-time threat monitoring and analytics</p>
            </div>
          </div>
          {getToken() && (
            <button
              type="button"
              onClick={() => {
                clearToken();
                setError('auth');
              }}
              className="flex items-center space-x-2 text-sm text-slate-400 hover:text-slate-200"
            >
              <LogOut className="w-4 h-4" />
              <span>Sign out</span>
            </button>
          )}
        </div>

        {stats?.demoMode && (
          <div className="mb-6 rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-4 py-3 text-sm text-indigo-200">
            Public demo: the dashboard is read-only, IP addresses are partly hidden, and data resets when the server restarts.
            Use <strong>Try an attack</strong> below to see the WAF block a request.
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
          <StatCard
            title="Total Requests"
            value={stats ? stats.totalRequests.toLocaleString() : '–'}
            subtitle="All time"
            icon={Activity}
            colorClass={{ bg: 'bg-blue-500/15', text: 'text-blue-500' }}
          />
          <StatCard
            title="Blocked Threats"
            value={stats ? stats.blockedThreats.toLocaleString() : '–'}
            subtitle={stats ? `${stats.blockedInWindow.toLocaleString()} in the last ${WINDOW_HOURS}h` : undefined}
            icon={ShieldAlert}
            colorClass={{ bg: 'bg-red-500/15', text: 'text-red-500' }}
          />
          <StatCard
            title="System Status"
            value={connected ? 'Active' : error === 'connection' ? 'Connection Error' : 'Loading…'}
            subtitle={error === 'connection' ? 'Cannot reach the backend API' : undefined}
            icon={connected ? CheckCircle : ShieldAlert}
            colorClass={connected ? { bg: 'bg-emerald-500/15', text: 'text-emerald-500' } : { bg: 'bg-red-500/15', text: 'text-red-500' }}
          />
        </div>

        <div className="bg-slate-800 border border-slate-700 rounded-xl p-6 shadow-lg flex flex-col md:flex-row gap-8">
          <div className="flex-1">
            <h2 className="text-lg font-semibold mb-6 text-slate-200">Threat Distribution (Last {WINDOW_HOURS}h)</h2>
            <div className="h-[300px] w-full">
              {totalInWindow === 0 ? (
                <div className="h-full flex items-center justify-center text-slate-400 text-sm">
                  No threats blocked in the last {WINDOW_HOURS} hours.
                </div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={distribution} cx="50%" cy="50%" innerRadius={80} outerRadius={110} paddingAngle={5} dataKey="value" stroke="none">
                      {distribution.map((entry) => (
                        <Cell key={entry.type} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{ backgroundColor: '#1e293b', borderColor: '#334155', borderRadius: '8px', color: '#f8fafc' }}
                      itemStyle={{ color: '#fff' }}
                      formatter={(value) => [`${value} (${formatPercent(value / totalInWindow)})`, 'Blocked']}
                    />
                    <Legend verticalAlign="bottom" height={36} iconType="circle" />
                  </PieChart>
                </ResponsiveContainer>
              )}
            </div>
          </div>

          <div className="md:w-1/3 flex flex-col justify-center border-t md:border-t-0 md:border-l border-slate-700 pt-6 md:pt-0 md:pl-8">
            <h3 className="text-slate-300 font-medium mb-4">Quick Insights</h3>
            <ul className="space-y-4">
              <li className="flex items-start space-x-3">
                <span className="w-2 h-2 mt-2 rounded-full shrink-0" style={{ backgroundColor: top?.color || '#10b981' }}></span>
                <p className="text-sm text-slate-400">
                  {top ? (
                    <>
                      <strong className="text-slate-200">{top.name}</strong> คือการโจมตีที่พบมากที่สุดใน {WINDOW_HOURS} ชั่วโมงล่าสุด ({top.value.toLocaleString()} ครั้ง, {formatPercent(top.value / totalInWindow)})
                    </>
                  ) : (
                    <>ยังไม่พบการโจมตีใน {WINDOW_HOURS} ชั่วโมงล่าสุด</>
                  )}
                </p>
              </li>
              <li className="flex items-start space-x-3">
                <span className="w-2 h-2 mt-2 rounded-full shrink-0 bg-blue-500"></span>
                <p className="text-sm text-slate-400">
                  {stats && stats.totalRequests > 0 ? (
                    <>
                      คำขอที่ถูกบล็อกคิดเป็น <strong className="text-slate-200">{formatPercent(stats.blockRate)}</strong> ของคำขอทั้งหมด ({stats.blockedThreats.toLocaleString()} จาก {stats.totalRequests.toLocaleString()})
                    </>
                  ) : (
                    <>ยังไม่มีคำขอเข้ามาที่ระบบ</>
                  )}
                </p>
              </li>
            </ul>
          </div>
        </div>

        <AttackLab onSent={() => setTimeout(load, 300)} />

        <RecentLogs logs={data?.logs ?? []} />
      </div>
    </div>
  );
};

export default DashboardOverview;
