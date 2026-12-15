const TYPE_STYLES = {
  SQL_INJECTION: 'bg-red-500/15 text-red-400',
  XSS: 'bg-amber-500/15 text-amber-400',
  PATH_TRAVERSAL: 'bg-purple-500/15 text-purple-400',
  RATE_LIMIT: 'bg-sky-500/15 text-sky-400',
};

const formatTime = (iso) => new Date(iso).toLocaleString('th-TH', { dateStyle: 'short', timeStyle: 'medium' });

// Payloads are attacker-controlled. React escapes text content, so they are shown
// as plain text and never interpreted as HTML.
const RecentLogs = ({ logs }) => (
  <div className="bg-slate-800 border border-slate-700 rounded-xl p-6 shadow-lg mt-8">
    <h2 className="text-lg font-semibold mb-4 text-slate-200">Recent Blocked Requests</h2>
    {logs.length === 0 ? (
      <p className="text-sm text-slate-400">No attacks blocked yet.</p>
    ) : (
      <div className="overflow-x-auto">
        <table className="w-full text-sm text-left">
          <thead className="text-slate-400 border-b border-slate-700">
            <tr>
              <th className="py-2 pr-4 font-medium">Time</th>
              <th className="py-2 pr-4 font-medium">Type</th>
              <th className="py-2 pr-4 font-medium">Rule</th>
              <th className="py-2 pr-4 font-medium">Source</th>
              <th className="py-2 pr-4 font-medium">IP</th>
              <th className="py-2 font-medium">Payload</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-700/60">
            {logs.map((log) => (
              <tr key={log.id} className="text-slate-300">
                <td className="py-2 pr-4 whitespace-nowrap">{formatTime(log.created_at)}</td>
                <td className="py-2 pr-4">
                  <span className={`px-2 py-0.5 rounded text-xs font-medium ${TYPE_STYLES[log.threat_type] || 'bg-slate-600/30 text-slate-300'}`}>
                    {log.threat_type}
                  </span>
                </td>
                <td className="py-2 pr-4 font-mono text-xs">{log.rule_id || '-'}</td>
                <td className="py-2 pr-4 text-xs">{log.source || '-'}</td>
                <td className="py-2 pr-4 font-mono text-xs">{log.ip_address}</td>
                <td className="py-2 font-mono text-xs max-w-xs truncate" title={log.payload}>{log.payload}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    )}
  </div>
);

export default RecentLogs;
