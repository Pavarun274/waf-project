import { useState } from 'react';
import { Crosshair, Send } from 'lucide-react';
import { sendTestRequest } from '../api';

// Sample payloads that visitors can fire at the protected /api/test route.
const SAMPLES = [
  { label: 'SQL Injection', params: { id: "1' OR '1'='1" } },
  { label: 'UNION SELECT', params: { id: "1 UNION SELECT username, password FROM users--" } },
  { label: 'XSS <script>', params: { q: '<script>alert(1)</script>' } },
  { label: 'XSS onerror', params: { q: '<img src=x onerror=alert(1)>' } },
  { label: 'Path Traversal', params: { file: '../../../../etc/passwd' } },
  { label: 'Normal request', params: { q: 'Please select your size' } },
];

const MAX_RESULTS = 6;

const AttackLab = ({ onSent }) => {
  const [custom, setCustom] = useState('');
  const [busy, setBusy] = useState(false);
  const [results, setResults] = useState([]);

  const fire = async (label, params) => {
    if (busy) return;
    setBusy(true);
    let result;
    try {
      const res = await sendTestRequest(params);
      result = { label, payload: Object.values(params)[0], ...res };
    } catch {
      result = { label, payload: Object.values(params)[0], status: 0, blocked: false, failed: true };
    }
    setResults((prev) => [{ id: Date.now(), ...result }, ...prev].slice(0, MAX_RESULTS));
    setBusy(false);
    onSent?.();
  };

  const submitCustom = (event) => {
    event.preventDefault();
    if (custom.trim()) fire('Your input', { q: custom });
  };

  return (
    <div className="bg-slate-800 border border-slate-700 rounded-xl p-6 shadow-lg mt-8">
      <div className="flex items-center space-x-2 mb-1">
        <Crosshair className="w-5 h-5 text-red-400" />
        <h2 className="text-lg font-semibold text-slate-200">Try an attack</h2>
      </div>
      <p className="text-sm text-slate-400 mb-4">
        Send a sample request to the protected <code className="text-slate-300">/api/test</code> route and watch the dashboard update.
      </p>

      <div className="flex flex-wrap gap-2 mb-4">
        {SAMPLES.map((s) => (
          <button
            key={s.label}
            type="button"
            disabled={busy}
            onClick={() => fire(s.label, s.params)}
            className="rounded-lg border border-slate-600 bg-slate-900 hover:border-indigo-500 disabled:opacity-50 px-3 py-1.5 text-sm transition-colors"
          >
            {s.label}
          </button>
        ))}
      </div>

      <form onSubmit={submitCustom} className="flex gap-2 mb-4">
        <input
          value={custom}
          onChange={(e) => setCustom(e.target.value)}
          maxLength={500}
          placeholder="Type your own payload, e.g. ' OR 1=1--"
          aria-label="Custom payload"
          className="flex-1 rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-sm font-mono focus:outline-none focus:border-indigo-500"
        />
        <button type="submit" disabled={busy} className="flex items-center space-x-1 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 px-3 py-2 text-sm font-medium">
          <Send className="w-4 h-4" />
          <span>Send</span>
        </button>
      </form>

      {results.length > 0 && (
        <ul className="space-y-2 text-sm">
          {results.map((r) => (
            <li key={r.id} className="flex items-center gap-3">
              <span
                className={`shrink-0 w-24 text-center px-2 py-0.5 rounded text-xs font-medium ${
                  r.failed
                    ? 'bg-slate-600/30 text-slate-300'
                    : r.rateLimited
                      ? 'bg-sky-500/15 text-sky-400'
                      : r.blocked
                        ? 'bg-red-500/15 text-red-400'
                        : 'bg-emerald-500/15 text-emerald-400'
                }`}
              >
                {r.failed ? 'No response' : r.rateLimited ? `${r.status} Slow down` : r.blocked ? `${r.status} Blocked` : `${r.status} Allowed`}
              </span>
              <span className="text-slate-400 shrink-0">{r.label}</span>
              <span className="font-mono text-xs text-slate-300 truncate" title={r.payload}>{r.payload}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
};

export default AttackLab;
