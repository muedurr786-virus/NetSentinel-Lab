import { Play, Pause } from 'lucide-react';
import { WorkspaceView } from '../types/network';

interface TopBarProps {
  activeView: WorkspaceView;
  onSelectView: (view: WorkspaceView) => void;
  isSimulating: boolean;
  onToggleSimulation: () => void;
  openAlertCount: number;
}

export function TopBar({
  activeView,
  onSelectView,
  isSimulating,
  onToggleSimulation,
  openAlertCount,
}: TopBarProps) {
  const navItems: { id: WorkspaceView; label: string }[] = [
    { id: 'topology', label: 'Lab Topology' },
    { id: 'monitor', label: 'Live Monitor' },
    {
      id: 'soc',
      label: openAlertCount > 0 ? `SOC Alerts (${openAlertCount})` : 'SOC Alerts',
    },
    { id: 'pcap', label: 'Packet Capture' },
    { id: 'firewall', label: 'Firewall Policy' },
  ];

  return (
    <header className="h-14 border-b border-slate-800 bg-[#0F172A] px-6 flex items-center justify-between gap-8 shrink-0">
      {/* Zone 1: Single-line Brand Wordmark */}
      <a
        href="#topology"
        onClick={(e) => {
          e.preventDefault();
          onSelectView('topology');
        }}
        className="text-lg font-bold tracking-tight text-slate-50 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 rounded-sm"
      >
        NetSentinel
      </a>

      {/* Zone 2: Clean single-line navigation links */}
      <nav aria-label="Workspace Views" className="flex items-center gap-6 overflow-x-auto">
        {navItems.map((item) => {
          const isActive = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectView(item.id)}
              className={`relative py-4 text-sm font-medium transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
                isActive
                  ? 'text-slate-50'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {item.label}
              {isActive && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-0 bottom-0 h-0.5 bg-sky-500"
                />
              )}
            </button>
          );
        })}
      </nav>

      {/* Zone 3: Single Primary Action */}
      <div className="shrink-0">
        <button
          type="button"
          onClick={onToggleSimulation}
          className={`inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
            isSimulating
              ? 'bg-amber-600 hover:bg-amber-500 text-slate-950'
              : 'bg-sky-600 hover:bg-sky-500 text-white'
          }`}
        >
          {isSimulating ? (
            <>
              <Pause className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Pause Traffic</span>
            </>
          ) : (
            <>
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Start Simulation</span>
            </>
          )}
        </button>
      </div>
    </header>
  );
}
