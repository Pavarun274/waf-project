import axios from 'axios';

export const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:5000';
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
