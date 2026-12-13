
import { BrowserRouter, Routes, Route } from 'react-router-dom';

import Sidebar from './components/Sidebar';
import Overview from './pages/Overview';
import LiveTraffic from './pages/LiveTraffic';
import SecurityAlerts from './pages/SecurityAlerts';
import ThreatDetection from './pages/ThreatDetection';
import Analytics from './pages/Analytics';
import Reports from './pages/Reports';
import Settings from './pages/Settings';

import './App.css';
import './styles/Overview.css';

// Page Not Found
function PlaceholderPage({ title, description }) {
  return (
    <div className="soc-page">
      <header className="soc-page-header">
        <div>
          <p className="soc-eyebrow">
            AUTONOMOUS SOC ANALYST
          </p>

          <h1>{title}</h1>
          <p>{description}</p>
        </div>
      </header>

      <section className="soc-placeholder">
        <h2>{title}</h2>
        <p>{description}</p>
      </section>
    </div>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <div className="soc-app">
        <Sidebar />

        <main className="soc-main">
          <Routes>

            {/* Overview Dashboard */}
            <Route
              path="/"
              element={<Overview />}
            />

            {/* Live Network Traffic */}
            <Route
              path="/traffic"
              element={<LiveTraffic />}
            />

            {/* Threat Detection */}
            <Route
              path="/threats"
              element={<ThreatDetection />}
            />

            {/* Security Alerts */}
            <Route
              path="/alerts"
              element={<SecurityAlerts />}
            />

            {/* Security Analytics */}
            <Route
              path="/analytics"
              element={<Analytics />}
            />

            {/* Security Reports */}
            <Route
              path="/reports"
              element={<Reports />}
            />

            {/* System Settings */}
            <Route
              path="/settings"
              element={<Settings />}
            />

            {/* Page Not Found */}
            <Route
              path="*"
              element={
                <PlaceholderPage
                  title="Page Not Found"
                  description="The requested page does not exist."
                />
              }
            />

          </Routes>
        </main>
      </div>
    </BrowserRouter>
  );
}
