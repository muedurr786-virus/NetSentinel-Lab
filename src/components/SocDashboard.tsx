import React, { useMemo, useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  Ban,
  CheckCircle2,
  Eye,
  Info,
  Search,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import {
  AlertSeverity,
  AlertStatus,
  NetworkDevice,
  PacketRecord,
  SecurityAlert,
  TrafficScenario,
} from '../types/network';

interface SocDashboardProps {
  devices: NetworkDevice[];
  packets: PacketRecord[];
  alerts: SecurityAlert[];
  onBlockSourceIp: (sourceIp: string, alertId: string) => void;
  onIsolateNode: (nodeId: string, alertId: string) => void;
  onUpdateAlertStatus: (alertId: string, status: AlertStatus) => void;
  onInspectNodeInTopology: (nodeId: string) => void;
  onTriggerScenarioBurst: (scenario: TrafficScenario) => void;
}

export function SocDashboard({
  devices,
  packets,
  alerts,
  onBlockSourceIp,
  onIsolateNode,
  onUpdateAlertStatus,
  onInspectNodeInTopology,
  onTriggerScenarioBurst,
}: SocDashboardProps) {
  const [severityFilter, setSeverityFilter] = useState<'All' | AlertSeverity>('All');
  const [statusFilter, setStatusFilter] = useState<'All' | AlertStatus>('All');
  const [searchQuery, setSearchQuery] = useState('');

  const metrics = useMemo(() => {
    const openCount = alerts.filter((a) => a.status !== 'Mitigated').length;
    const blockedPackets = packets.filter((p) => p.verdict === 'BLOCKED').length;
    const onlineNodes = devices.filter(
      (d) => !d.isolated && d.interfaces.some((i) => i.up)
    ).length;
    return {
      onlineNodes,
      totalNodes: devices.length,
      totalPackets: packets.length,
      openCount,
      blockedPackets,
    };
  }, [alerts, packets, devices]);

  const filteredAlerts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return alerts.filter((a) => {
      if (severityFilter !== 'All' && a.severity !== severityFilter) return false;
      if (statusFilter !== 'All' && a.status !== statusFilter) return false;
      if (!q) return true;
      return (
        a.title.toLowerCase().includes(q) ||
        a.sourceIp.toLowerCase().includes(q) ||
        a.targetIp.toLowerCase().includes(q) ||
        a.mitreId.toLowerCase().includes(q) ||
        a.signature.toLowerCase().includes(q)
      );
    });
  }, [alerts, severityFilter, statusFilter, searchQuery]);

  const renderSeverity = (sev: AlertSeverity) => {
    switch (sev) {
      case 'Critical':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-400">
            <AlertOctagon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>Critical</span>
          </span>
        );
      case 'High':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>High</span>
          </span>
        );
      case 'Medium':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-400">
            <Info className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>Medium</span>
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400">
            <Info className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>Low</span>
          </span>
        );
    }
  };

  const renderStatus = (status: AlertStatus) => {
    if (status === 'Mitigated') {
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400">
          <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Mitigated</span>
        </span>
      );
    }
    if (status === 'Investigating') {
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-400">
          <Eye className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Investigating</span>
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>Open</span>
      </span>
    );
  };

  return (
    <div className="flex-1 overflow-y-auto p-6 space-y-6 max-w-[1440px] w-full mx-auto">
      {/* Header Row */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">
            SOC SIEM &amp; Intrusion Detection Console
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Correlate telemetry from network sensors, inspect MITRE ATT&amp;CK detections, and push containment rules directly to your lab firewall.
          </p>
        </div>

        {/* Threat Simulation Triggers */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => onTriggerScenarioBurst('port_scan')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 rounded-md transition-colors whitespace-nowrap"
          >
            <Zap className="w-3.5 h-3.5 text-amber-400" aria-hidden="true" />
            <span>Simulate Port Scan</span>
          </button>
          <button
            type="button"
            onClick={() => onTriggerScenarioBurst('syn_flood')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 rounded-md transition-colors whitespace-nowrap"
          >
            <Zap className="w-3.5 h-3.5 text-rose-400" aria-hidden="true" />
            <span>Simulate SYN Flood</span>
          </button>
          <button
            type="button"
            onClick={() => onTriggerScenarioBurst('lateral_movement')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 rounded-md transition-colors whitespace-nowrap"
          >
            <Zap className="w-3.5 h-3.5 text-amber-400" aria-hidden="true" />
            <span>Simulate Lateral SMB</span>
          </button>
        </div>
      </div>

      {/* 4-Column Metric Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-800 bg-[#111827] rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-400">Online Lab Nodes</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {metrics.onlineNodes} <span className="text-sm font-normal text-slate-500">/ {metrics.totalNodes}</span>
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-400">Captured Frames</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {metrics.totalPackets}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-400">Open Security Alerts</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-amber-400">
            {metrics.openCount}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-400">Threats Dropped at Firewall</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-emerald-400">
            {metrics.blockedPackets}
          </div>
        </div>
      </div>

      {/* Filters Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          {/* Severity Segmented Filter */}
          <div className="inline-flex items-center p-0.5 bg-[#111827] border border-slate-800 rounded-md">
            {(['All', 'Critical', 'High', 'Medium', 'Low'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  severityFilter === sev
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>

          {/* Status Segmented Filter */}
          <div className="inline-flex items-center p-0.5 bg-[#111827] border border-slate-800 rounded-md">
            {(['All', 'Open', 'Investigating', 'Mitigated'] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  statusFilter === st
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {st}
              </button>
            ))}
          </div>
        </div>

        <div className="relative w-full sm:w-72">
          <Search
            className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search IP, MITRE ID, signature..."
            className="w-full bg-[#111827] border border-slate-800 rounded-md pl-9 pr-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-sky-500"
          />
        </div>
      </div>

      {/* Alert Queue Table */}
      <div className="border border-slate-800 bg-[#111827] rounded-lg overflow-hidden">
        {filteredAlerts.length === 0 ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-slate-200">No matching alerts</p>
            <p className="mt-1 text-xs text-slate-400">
              Adjust filters or launch a simulated attack scenario above to generate SIEM detections.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 bg-[#0F172A] text-[11px] font-semibold text-slate-400">
                  <th className="py-3 px-4">Time</th>
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4">Detection &amp; Signature</th>
                  <th className="py-3 px-4">MITRE ATT&amp;CK</th>
                  <th className="py-3 px-4">Flow (Src → Dst)</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">Response Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-xs">
                {filteredAlerts.map((alert) => (
                  <tr key={alert.id} className="hover:bg-slate-900/50 transition-colors">
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                      {alert.timestamp}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      {renderSeverity(alert.severity)}
                    </td>
                    <td className="py-3 px-4 max-w-sm">
                      <div className="font-medium text-slate-100">{alert.title}</div>
                      <div className="mt-0.5 text-[11px] font-mono text-slate-400 truncate">
                        {alert.sensorName} · {alert.signature}
                      </div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className="font-mono text-slate-200">{alert.mitreId}</span>
                      <span className="text-slate-500 mx-1">·</span>
                      <span className="text-slate-400">{alert.mitreTactic}</span>
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-300 whitespace-nowrap">
                      {alert.sourceIp} → {alert.targetIp}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      {renderStatus(alert.status)}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center justify-end gap-1.5">
                        {alert.status !== 'Mitigated' && (
                          <button
                            type="button"
                            onClick={() => onBlockSourceIp(alert.sourceIp, alert.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium bg-rose-950/60 hover:bg-rose-900/70 border border-rose-800 text-rose-200 rounded transition-colors"
                          >
                            <Ban className="w-3 h-3" aria-hidden="true" />
                            <span>Block IP</span>
                          </button>
                        )}
                        {alert.sourceNodeId && alert.status !== 'Mitigated' && (
                          <button
                            type="button"
                            onClick={() => onIsolateNode(alert.sourceNodeId!, alert.id)}
                            className="px-2.5 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 rounded transition-colors"
                          >
                            Isolate Host
                          </button>
                        )}
                        {alert.sourceNodeId && (
                          <button
                            type="button"
                            onClick={() => onInspectNodeInTopology(alert.sourceNodeId!)}
                            className="px-2.5 py-1 text-[11px] font-medium bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 rounded transition-colors"
                          >
                            Locate
                          </button>
                        )}
                        {alert.status !== 'Mitigated' && (
                          <button
                            type="button"
                            onClick={() => onUpdateAlertStatus(alert.id, 'Mitigated')}
                            title="Mark alert mitigated"
                            className="p-1 text-slate-400 hover:text-emerald-400 rounded hover:bg-slate-800 transition-colors"
                          >
                            <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
