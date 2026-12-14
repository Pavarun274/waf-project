import axios from 'axios';

// VITE_API_URL points the dashboard at a backend on another domain (e.g. frontend on Vercel).
// Without it: localhost:5000 in development, and the same site in a production build
// (the backend serves the built dashboard itself).
export const API_BASE_URL = import.meta.env.VITE_API_URL ?? (import.meta.env.DEV ? 'http://localhost:5000' : '');
const TOKEN_KEY = 'waf-admin-token';

// The admin token is typed in by the user and kept for this browser tab only.
// It is never built into the bundle, because anything in a frontend bundle is public.
export const getToken = () => sessionStorage.getItem(TOKEN_KEY) || '';
export const setToken = (token) => sessionStorage.setItem(TOKEN_KEY, token);
export const clearToken = () => sessionStorage.removeItem(TOKEN_KEY);

const client = axios.create({ baseURL: `${API_BASE_URL}/api/dashboard`, timeout: 5000 });

client.interceptors.request.use((config) => {
  const token = getToken();
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

export async function fetchDashboard(hours) {
  const [stats, distribution, logs] = await Promise.all([
    client.get('/stats', { params: { hours } }),
    client.get('/threat-distribution', { params: { hours } }),
    client.get('/logs', { params: { limit: 10 } }),
  ]);
  return { stats: stats.data, distribution: distribution.data, logs: logs.data };
}

// Sends a request to the WAF-protected test route.
// 403 means the WAF blocked it; 429 means this IP sent too many requests (rate limit).
export async function sendTestRequest(params) {
  const res = await axios.get(`${API_BASE_URL}/api/test`, {
    params,
    timeout: 10000,
    validateStatus: () => true,
  });
  return { status: res.status, blocked: res.status === 403 || res.status === 429, rateLimited: res.status === 429 };
}
