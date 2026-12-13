
import { NavLink } from 'react-router-dom';
import {
  Shield,
  LayoutDashboard,
  Activity,
  ShieldAlert,
  Bell,
  ChartNoAxesCombined,
  FileText,
  Settings,
  Radio,
} from 'lucide-react';
import './Sidebar.css';

const menuItems = [
  { name: 'Overview', path: '/', icon: LayoutDashboard },
  { name: 'Live Traffic', path: '/traffic', icon: Activity },
  { name: 'Threat Detection', path: '/threats', icon: ShieldAlert },
  { name: 'Security Alerts', path: '/alerts', icon: Bell },
  { name: 'Analytics', path: '/analytics', icon: ChartNoAxesCombined },
  { name: 'Reports', path: '/reports', icon: FileText },
  { name: 'Settings', path: '/settings', icon: Settings },
];

export default function Sidebar() {
  return (
    <aside className="soc-sidebar">
      <div className="soc-brand">
        <div className="soc-brand-icon">
          <Shield size={26} />
        </div>

        <div>
          <h2>SOC ANALYST</h2>
          <span>SECURITY OPERATIONS</span>
        </div>
      </div>

      <div className="soc-menu-label">WORKSPACE</div>

      <nav className="soc-navigation">
        {menuItems.map((item) => {
          const Icon = item.icon;

          return (
            <NavLink
              key={item.path}
              to={item.path}
              end={item.path === '/'}
              className={({ isActive }) =>
                `soc-nav-link ${isActive ? 'active' : ''}`
              }
            >
              <Icon size={19} />
              <span>{item.name}</span>
            </NavLink>
          );
        })}
      </nav>

      <div className="soc-sidebar-footer">
        <div className="soc-monitor-indicator">
          <Radio size={17} />
          <span>Network Monitoring</span>
        </div>

        <p>Autonomous SOC Analyst</p>
        <small>Version 1.0.0</small>
      </div>
    </aside>
  );
}
