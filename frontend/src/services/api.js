
import axios from 'axios';

const api = axios.create({
  baseURL: '/api',
  timeout: 10000,
});

export const getTrafficStatistics = async () => {
  const response = await api.get('/traffic/statistics');
  return response.data;
};

export const getTrafficStatus = async () => {
  const response = await api.get('/traffic/status');
  return response.data;
};

export const getLivePackets = async (limit = 50) => {
  const response = await api.get('/traffic/packets', {
    params: { limit },
  });
  return response.data;
};

export const getBackendHealth = async () => {
  const response = await api.get('/health');
  return response.data;
};

export const startMonitoring = async () => {
  const response = await api.post('/traffic/start');
  return response.data;
};

export const stopMonitoring = async () => {
  const response = await api.post('/traffic/stop');
  return response.data;
};

export const getSecurityAlerts = async () => {
  const response = await api.get('/alerts');
  return response.data;
};

// Recent provisional Random Forest flow predictions
export const getMLResults = async (limit = 100) => {
  const response = await api.get('/ml-results', {
    params: { limit },
  });
  return response.data;
};

export default api;
