import React, { useEffect, useRef, useState } from 'react';
import {
  Ban,
  CheckCircle2,
  Power,
  Send,
  Shield,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import {
  CliLine,
  FirewallRule,
  NetworkDevice,
  NetworkLink,
  PacketProtocol,
} from '../types/network';
import { executeDeviceCliCommand, getPrimaryIp } from '../engine/networkSim';

interface DeviceInspectorProps {
  device: NetworkDevice;
  devices: NetworkDevice[];
  links: NetworkLink[];
  firewallRules: FirewallRule[];
  onClose: () => void;
  onUpdateDevice: (updated: NetworkDevice) => void;
  onDeleteDevice: (deviceId: string) => void;
  onToggleInterface: (deviceId: string, ifId: string) => void;
  onToggleIsolate: (deviceId: string) => void;
  onAddFirewallRule: (rule: FirewallRule) => void;
  onToggleFirewallRule: (ruleId: string) => void;
  onUpdateIpsMode: (deviceId: string, mode: 'block' | 'detect') => void;
  onTriggerCliPacket: (
    sourceId: string,
    targetId: string,
    protocol: PacketProtocol,
    dstPort: number,
    payload: string,
    isThreat?: boolean
  ) => void;
}

export function DeviceInspector({
  device,
  devices,
  links,
  firewallRules,
  onClose,
  onUpdateDevice,
  onDeleteDevice,
  onToggleInterface,
  onToggleIsolate,
  onAddFirewallRule,
  onToggleFirewallRule,
  onUpdateIpsMode,
  onTriggerCliPacket,
}: DeviceInspectorProps) {
  const [tab, setTab] = useState<'overview' | 'cli' | 'policy'>('cli');
  const [cliInput, setCliInput] = useState('');
  const [configMode, setConfigMode] = useState(false);
  const [activeIfName, setActiveIfName] = useState<string | null>(null);
  const [history, setHistory] = useState<Record<string, CliLine[]>>({});
  const [cmdRecall, setCmdRecall] = useState<string[]>([]);
  const [recallIdx, setRecallIdx] = useState<number>(-1);
  const [quickTargetId, setQuickTargetId] = useState<string>(() => {
    const other = devices.find((d) => d.id !== device.id && getPrimaryIp(d) !== 'Unassigned');
    return other?.id || '';
  });

  const terminalEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setConfigMode(false);
    setActiveIfName(null);
    if (tab === 'policy' && device.type !== 'firewall') {
      setTab('cli');
    }
    const other = devices.find((d) => d.id !== device.id && getPrimaryIp(d) !== 'Unassigned');
    setQuickTargetId(other?.id || '');
  }, [device.id]);

  const currentLines: CliLine[] = history[device.id] || [
    {
      id: 'init-1',
      kind: 'output',
      text: `${device.vendor} ${device.model} (${device.osVersion}) — Console Ready`,
    },
    {
      id: 'init-2',
      kind: 'output',
      text: `Type "help" to list supported commands.`,
    },
  ];

  useEffect(() => {
    terminalEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [currentLines.length, tab]);

  const promptPrefix =
    device.type === 'router' || device.type === 'switch'
      ? activeIfName
        ? `${device.hostname}(config-if)#`
        : configMode
          ? `${device.hostname}(config)#`
          : `${device.hostname}#`
      : device.type === 'firewall'
        ? `${device.hostname}(ngfw)#`
        : `root@${device.hostname}:~#`;

  const runCommand = (raw: string) => {
    const trimmed = raw.trim();
    const promptLine: CliLine = {
      id: `p-${Date.now()}-${Math.random()}`,
      kind: 'prompt',
      text: `${promptPrefix} ${trimmed}`,
    };

    if (trimmed.toLowerCase() === 'clear') {
      setHistory((prev) => ({ ...prev, [device.id]: [] }));
      setCliInput('');
      return;
    }

    const res = executeDeviceCliCommand(trimmed, {
      device,
      devices,
      links,
      firewallRules,
      configMode,
      activeIfName,
    });

    setConfigMode(res.nextConfigMode);
    setActiveIfName(res.nextActiveIfName);

    if (res.updatedDevice) {
      onUpdateDevice(res.updatedDevice);
    }
    if (res.newFirewallRule) {
      onAddFirewallRule(res.newFirewallRule);
    }
    if (res.updatedIpsMode) {
      onUpdateIpsMode(device.id, res.updatedIpsMode);
    }
    if (res.triggerPing) {
      onTriggerCliPacket(
        device.id,
        res.triggerPing.targetId,
        res.triggerPing.protocol,
        res.triggerPing.dstPort,
        res.triggerPing.payload,
        res.triggerPing.isThreat
      );
    }

    const outLines: CliLine[] = res.lines.map((l, idx) => ({
      id: `o-${Date.now()}-${idx}-${Math.random()}`,
      kind: l.kind,
      text: l.text,
    }));

    setHistory((prev) => ({
      ...prev,
      [device.id]: [...currentLines, promptLine, ...outLines],
    }));

    if (trimmed) {
      setCmdRecall((prev) => [trimmed, ...prev.slice(0, 29)]);
      setRecallIdx(-1);
    }
    setCliInput('');
  };

  const quickCommands =
    device.type === 'router' || device.type === 'switch'
      ? ['show ip interface brief', 'show ip route', 'show cdp neighbors', 'show running-config']
      : device.type === 'firewall'
        ? ['show rules', 'show interfaces', 'set ips block', 'set ips detect']
        : ['ip addr', 'route -n', 'ping 172.16.10.10', 'nmap 172.16.10.10'];

  const peerDevicesWithIp = devices.filter(
    (d) => d.id !== device.id && getPrimaryIp(d) !== 'Unassigned'
  );

  return (
    <aside
      aria-label="Device Inspector and Console"
      className="w-full lg:w-[440px] border-t lg:border-t-0 lg:border-l border-slate-800 bg-[#0F172A] flex flex-col shrink-0 min-h-0"
    >
      {/* Header */}
      <div className="px-4 py-3 border-b border-slate-800 flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-slate-100 truncate">
            {device.hostname}
          </h2>
          <p className="mt-0.5 text-xs text-slate-400 truncate">
            {device.vendor} · {device.model} · {device.osVersion}
          </p>
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            onClick={() => onToggleIsolate(device.id)}
            title={device.isolated ? 'Restore host network access' : 'SOC Isolate Host'}
            className={`inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded border transition-colors ${
              device.isolated
                ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300 hover:bg-emerald-900/60'
                : 'bg-slate-900 border-slate-700 text-slate-300 hover:text-rose-300 hover:border-rose-700'
            }`}
          >
            {device.isolated ? (
              <>
                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Restore</span>
              </>
            ) : (
              <>
                <Ban className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Isolate</span>
              </>
            )}
          </button>
          <button
            type="button"
            onClick={() => onDeleteDevice(device.id)}
            aria-label={`Delete ${device.hostname}`}
            className="p-1.5 text-slate-400 hover:text-rose-400 rounded hover:bg-slate-800 transition-colors"
          >
            <Trash2 className="w-4 h-4" aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close inspector"
            className="p-1.5 text-slate-400 hover:text-slate-100 rounded hover:bg-slate-800 transition-colors"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Tabs */}
      <div className="px-4 pt-2 border-b border-slate-800 flex items-center gap-4">
        <button
          type="button"
          onClick={() => setTab('cli')}
          className={`pb-2 text-xs font-medium border-b-2 transition-colors whitespace-nowrap ${
            tab === 'cli'
              ? 'border-sky-500 text-slate-100'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          CLI Terminal
        </button>
        <button
          type="button"
          onClick={() => setTab('overview')}
          className={`pb-2 text-xs font-medium border-b-2 transition-colors whitespace-nowrap ${
            tab === 'overview'
              ? 'border-sky-500 text-slate-100'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          Interfaces &amp; Probes
        </button>
        {device.type === 'firewall' && (
          <button
            type="button"
            onClick={() => setTab('policy')}
            className={`pb-2 text-xs font-medium border-b-2 transition-colors whitespace-nowrap ${
              tab === 'policy'
                ? 'border-sky-500 text-slate-100'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            Firewall ACLs
          </button>
        )}
      </div>

      {/* CLI Terminal Tab */}
      {tab === 'cli' && (
        <div className="flex-1 flex flex-col min-h-0 bg-[#090D16]">
          {/* Quick Command Buttons */}
          <div className="px-3 py-2 border-b border-slate-800/80 bg-[#0F172A] flex flex-wrap gap-1.5">
            {quickCommands.map((qc) => (
              <button
                key={qc}
                type="button"
                onClick={() => runCommand(qc)}
                className="px-2 py-1 text-[11px] font-mono text-slate-300 hover:text-white bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded transition-colors"
              >
                {qc}
              </button>
            ))}
          </div>

          {/* Terminal Output */}
          <div className="flex-1 overflow-y-auto p-3 font-mono text-xs leading-relaxed space-y-1">
            {currentLines.map((line) => (
              <div
                key={line.id}
                className={`whitespace-pre-wrap break-all ${
                  line.kind === 'prompt'
                    ? 'text-sky-300 font-semibold pt-1'
                    : line.kind === 'error'
                      ? 'text-rose-400'
                      : line.kind === 'success'
                        ? 'text-emerald-400'
                        : 'text-slate-300'
                }`}
              >
                {line.text}
              </div>
            ))}
            <div ref={terminalEndRef} />
          </div>

          {/* Terminal Input */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              runCommand(cliInput);
            }}
            className="px-3 py-2.5 border-t border-slate-800 bg-[#0B1120] flex items-center gap-2"
          >
            <Terminal className="w-3.5 h-3.5 text-sky-400 shrink-0" aria-hidden="true" />
            <span className="font-mono text-xs text-sky-400 shrink-0">{promptPrefix}</span>
            <input
              type="text"
              value={cliInput}
              onChange={(e) => setCliInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'ArrowUp' && cmdRecall.length > 0) {
                  e.preventDefault();
                  const nextIdx = Math.min(cmdRecall.length - 1, recallIdx + 1);
                  setRecallIdx(nextIdx);
                  setCliInput(cmdRecall[nextIdx]);
                } else if (e.key === 'ArrowDown') {
                  e.preventDefault();
                  if (recallIdx <= 0) {
                    setRecallIdx(-1);
                    setCliInput('');
                  } else {
                    const nextIdx = recallIdx - 1;
                    setRecallIdx(nextIdx);
                    setCliInput(cmdRecall[nextIdx]);
                  }
                }
              }}
              placeholder="Enter command or 'help'..."
              className="flex-1 bg-transparent font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:outline-none min-w-0"
              autoFocus
            />
          </form>
        </div>
      )}

      {/* Overview & Interfaces Tab */}
      {tab === 'overview' && (
        <div className="flex-1 overflow-y-auto p-4 space-y-5">
          {/* Quick Reachability Probe */}
          <div>
            <h3 className="text-xs font-semibold text-slate-300 mb-2">
              Live Reachability Test
            </h3>
            <div className="flex items-center gap-2">
              <select
                value={quickTargetId}
                onChange={(e) => setQuickTargetId(e.target.value)}
                className="flex-1 bg-slate-900 border border-slate-700 rounded-md px-2.5 py-1.5 text-xs text-slate-100 min-w-0"
              >
                {peerDevicesWithIp.map((peer) => (
                  <option key={peer.id} value={peer.id}>
                    {peer.hostname} ({getPrimaryIp(peer)})
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={!quickTargetId}
                onClick={() => {
                  const target = devices.find((d) => d.id === quickTargetId);
                  if (!target) return;
                  onTriggerCliPacket(
                    device.id,
                    target.id,
                    'ICMP',
                    0,
                    `ICMP Echo Probe -> ${getPrimaryIp(target)}`
                  );
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded-md whitespace-nowrap"
              >
                <Send className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Send Ping</span>
              </button>
            </div>
          </div>

          {/* Interfaces Table */}
          <div>
            <h3 className="text-xs font-semibold text-slate-300 mb-2">
              Network Interfaces ({device.interfaces.length})
            </h3>
            <div className="border border-slate-800 rounded-md divide-y divide-slate-800 bg-slate-900/40">
              {device.interfaces.map((iface) => (
                <div
                  key={iface.id}
                  className="px-3 py-2.5 flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-xs">
                      <span className="font-mono font-semibold text-slate-100">
                        {iface.name}
                      </span>
                      <span className="text-slate-500">·</span>
                      <span className="font-mono text-slate-400">{iface.zone}</span>
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] tabular-nums text-slate-400">
                      {iface.ip ? `${iface.ip} / ${iface.mask}` : 'L2 Switchport'} · {iface.mac}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => onToggleInterface(device.id, iface.id)}
                    className={`inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-mono font-medium rounded border transition-colors shrink-0 ${
                      iface.up
                        ? 'bg-emerald-950/50 border-emerald-700/70 text-emerald-300 hover:bg-emerald-900/50'
                        : 'bg-rose-950/50 border-rose-700/70 text-rose-300 hover:bg-rose-900/50'
                    }`}
                  >
                    <Power className="w-3 h-3" aria-hidden="true" />
                    <span>{iface.up ? 'UP' : 'DOWN'}</span>
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Firewall ACLs Quick Tab */}
      {tab === 'policy' && device.type === 'firewall' && (
        <div className="flex-1 overflow-y-auto p-4 space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div>
              <div className="text-xs font-semibold text-slate-100">
                Inline IPS Mode
              </div>
              <div className="text-[11px] text-slate-400">
                Block mode automatically drops detected attack signatures.
              </div>
            </div>
            <div className="inline-flex p-0.5 bg-slate-900 border border-slate-800 rounded-md">
              <button
                type="button"
                onClick={() => onUpdateIpsMode(device.id, 'detect')}
                className={`px-2.5 py-1 text-xs font-medium rounded ${
                  (device.ipsMode || 'detect') === 'detect'
                    ? 'bg-amber-600 text-slate-950'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Detect
              </button>
              <button
                type="button"
                onClick={() => onUpdateIpsMode(device.id, 'block')}
                className={`px-2.5 py-1 text-xs font-medium rounded ${
                  device.ipsMode === 'block'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Block
              </button>
            </div>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-slate-300">
                Active ACL Rules
              </h3>
              <Shield className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            </div>
            <div className="border border-slate-800 rounded-md divide-y divide-slate-800">
              {firewallRules
                .slice()
                .sort((a, b) => a.order - b.order)
                .map((rule) => (
                  <div key={rule.id} className="p-2.5 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-slate-200 truncate">
                        [{rule.order}] {rule.name}
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-slate-400 truncate">
                        {rule.action} · {rule.protocol} · {rule.sourceIp} → {rule.destIp}:{rule.destPort}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => onToggleFirewallRule(rule.id)}
                      className={`px-2 py-1 text-[11px] font-mono rounded border shrink-0 ${
                        rule.enabled
                          ? 'bg-sky-950/60 border-sky-700 text-sky-300'
                          : 'bg-slate-900 border-slate-700 text-slate-500'
                      }`}
                    >
                      {rule.enabled ? 'ON' : 'OFF'}
                    </button>
                  </div>
                ))}
            </div>
          </div>
        </div>
      )}
    </aside>
  );
}
