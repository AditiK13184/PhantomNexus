import { NavLink } from 'react-router-dom';

const links = [
  { to: '/', label: 'Home' },
  { to: '/dashboard', label: 'Dashboard' },
  { to: '/devices', label: 'Devices' },
  { to: '/network', label: 'Network Map' },
  { to: '/live-monitoring', label: 'Live Monitoring' },
];

export default function Navbar() {
  return (
    <header className="topbar sticky top-0 z-20">
      <div className="mx-auto flex max-w-7xl flex-col gap-4 px-4 py-4 sm:px-6 lg:flex-row lg:items-center lg:justify-between lg:px-8">
        <div className="flex items-center gap-3">
          <div className="brand-mark" aria-hidden="true">
            <span />
            <span />
            <span />
            <span />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <p className="font-display text-lg font-bold tracking-tight text-white">Phantom Nexus</p>
              <span className="brand-version">SOC / 01</span>
            </div>
            <p className="mt-0.5 text-xs soft-label">IoT threat intelligence platform</p>
          </div>
        </div>
        <nav aria-label="Main navigation" className="nav-shell flex max-w-full items-center gap-1 overflow-x-auto rounded-2xl p-1">
          {links.map((link) => (
            <NavLink
              key={link.to}
              to={link.to}
              end={link.to === '/'}
              className={({ isActive }) =>
                `nav-link whitespace-nowrap rounded-xl px-3 py-2 text-sm font-medium transition ${
                  isActive ? 'nav-link-active' : ''
                }`
              }
            >
              {link.label}
            </NavLink>
          ))}
        </nav>
      </div>
    </header>
  );
}
