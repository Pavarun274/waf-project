import { useState } from 'react';
import { KeyRound } from 'lucide-react';

const TokenPrompt = ({ onSubmit, invalid }) => {
  const [value, setValue] = useState('');

  const handleSubmit = (event) => {
    event.preventDefault();
    if (value.trim()) onSubmit(value.trim());
  };

  return (
    <div className="min-h-screen bg-slate-900 flex items-center justify-center p-6 text-slate-100">
      <form onSubmit={handleSubmit} className="w-full max-w-sm bg-slate-800 border border-slate-700 rounded-xl p-6 shadow-lg space-y-4">
        <div className="flex items-center space-x-3">
          <KeyRound className="w-6 h-6 text-indigo-400" />
          <h1 className="text-lg font-semibold">Admin token required</h1>
        </div>
        <p className="text-sm text-slate-400">Enter the <code className="text-slate-300">ADMIN_API_TOKEN</code> configured on the backend.</p>
        {invalid && <p className="text-sm text-red-400">That token was rejected. Please try again.</p>}
        <input
          type="password"
          autoFocus
          value={value}
          onChange={(e) => setValue(e.target.value)}
          className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-sm focus:outline-none focus:border-indigo-500"
          placeholder="Token"
          aria-label="Admin token"
        />
        <button type="submit" className="w-full rounded-lg bg-indigo-600 hover:bg-indigo-500 px-3 py-2 text-sm font-medium transition-colors">
          Continue
        </button>
      </form>
    </div>
  );
};

export default TokenPrompt;
