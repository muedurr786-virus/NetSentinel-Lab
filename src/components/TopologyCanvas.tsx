import React, { useEffect, useRef, useState } from 'react';
import {
  Cable,
  Download,
  Monitor,
  MousePointer2,
  Network,
  Plus,
  RotateCcw,
  Router,
  Server,
  Shield,
  ShieldAlert,
  Skull,
  Trash2,
  Upload,
  Zap,
} from 'lucide-react';
import {
  AnimatedPacket,
  DeviceType,
  NetworkDevice,
  NetworkLink,
  TrafficScenario,
} from '../types/network';
import { getPrimaryIp } from '../engine/networkSim';

interface TopologyCanvasProps {
  devices: NetworkDevice[];
  links: NetworkLink[];
  selectedDeviceId: string | null;
  onSelectDevice: (id: string | null) => void;
  onMoveDevice: (id: string, x: number, y: number) => void;
  onAddDevice: (type: DeviceType) => void;
  onCreateLink: (sourceId: string, sourceIf: string, targetId: string, targetIf: string) => void;
  onDeleteLink: (linkId: string) => void;
  animatedPackets: AnimatedPacket[];
  activeScenario: TrafficScenario;
  onChangeScenario: (scenario: TrafficScenario) => void;
  onSendBurst: (scenario: TrafficScenario) => void;
  presetId: string;
  onSelectPreset: (presetId: string) => void;
  presets: { id: string; name: string }[];
  onExportLab: () => void;
  onImportLab: (file: File) => void;
  onResetLab: () => void;
}

const PALETTE_ITEMS: { type: DeviceType; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { type: 'router', label: 'IOS Router', icon: Router },
  { type: 'firewall', label: 'NGFW Firewall', icon: Shield },
  { type: 'switch', label: 'L2/L3 Switch', icon: Network },
  { type: 'server', label: 'DMZ Server', icon: Server },
  { type: 'workstation', label: 'Endpoint VM', icon: Monitor },
  { type: 'siem', label: 'SOC SIEM', icon: ShieldAlert },
  { type: 'attacker', label: 'WAN Threat', icon: Skull },
];

const SCENARIO_OPTIONS: { id: TrafficScenario; label: string }[] = [
  { id: 'baseline', label: 'Baseline Normal Traffic' },
  { id: 'seq_break_attack', label: 'Sequence-Break / Replay (T1557)' },
  { id: 'tx_spike', label: 'Abnormal Tx Spike (T1499)' },
  { id: 'port_scan', label: 'Nmap Port Scan (T1046)' },
  { id: 'syn_flood', label: 'TCP SYN Flood DoS (T1498)' },
  { id: 'ssh_bruteforce', label: 'SSH Brute-Force (T1110)' },
  { id: 'lateral_movement', label: 'SMB Lateral Movement (T1021)' },
];

export function TopologyCanvas({
  devices,
  links,
  selectedDeviceId,
  onSelectDevice,
  onMoveDevice,
  onAddDevice,
  onCreateLink,
  onDeleteLink,
  animatedPackets,
  activeScenario,
  onChangeScenario,
  onSendBurst,
  presetId,
  onSelectPreset,
  presets,
  onExportLab,
  onImportLab,
  onResetLab,
}: TopologyCanvasProps) {
  const stageRef = useRef<HTMLDivElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [toolMode, setToolMode] = useState<'select' | 'connect'>('select');
  const [connectSourceId, setConnectSourceId] = useState<string | null>(null);
  const [connectModal, setConnectModal] = useState<{
    source: NetworkDevice;
    target: NetworkDevice;
    sourceIf: string;
    targetIf: string;
  } | null>(null);

  const [dragging, setDragging] = useState<{
    id: string;
    offsetX: number;
    offsetY: number;
  } | null>(null);

  const [nowMs, setNowMs] = useState<number>(() => performance.now());

  // Animation frame loop only while packets are active in flight
  useEffect(() => {
    if (animatedPackets.length === 0) return;
    let rafId = 0;
    const tick = () => {
      setNowMs(performance.now());
      rafId = requestAnimationFrame(tick);
    };
    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [animatedPackets.length]);

  const handlePointerDownNode = (e: React.PointerEvent, device: NetworkDevice) => {
    e.stopPropagation();
    if (toolMode === 'connect') {
      if (!connectSourceId) {
        setConnectSourceId(device.id);
        return;
      }
      if (connectSourceId === device.id) {
        setConnectSourceId(null);
        return;
      }
      const sourceDev = devices.find((d) => d.id === connectSourceId);
      if (sourceDev) {
        const usedOnSrc = new Set(
          links.filter((l) => l.sourceId === sourceDev.id).map((l) => l.sourceIf).concat(
            links.filter((l) => l.targetId === sourceDev.id).map((l) => l.targetIf)
          )
        );
        const usedOnDst = new Set(
          links.filter((l) => l.sourceId === device.id).map((l) => l.sourceIf).concat(
            links.filter((l) => l.targetId === device.id).map((l) => l.targetIf)
          )
        );
        const srcIf =
          sourceDev.interfaces.find((i) => !usedOnSrc.has(i.name))?.name ||
          sourceDev.interfaces[0]?.name ||
          'eth0';
        const dstIf =
          device.interfaces.find((i) => !usedOnDst.has(i.name))?.name ||
          device.interfaces[0]?.name ||
          'eth0';
        setConnectModal({
          source: sourceDev,
          target: device,
          sourceIf: srcIf,
          targetIf: dstIf,
        });
      }
      setConnectSourceId(null);
      return;
    }

    onSelectDevice(device.id);
    const rect = stageRef.current?.getBoundingClientRect();
    if (!rect) return;
    setDragging({
      id: device.id,
      offsetX: e.clientX - rect.left - device.x,
      offsetY: e.clientY - rect.top - device.y,
    });
  };

  const handlePointerMoveStage = (e: React.PointerEvent) => {
    if (!dragging || !stageRef.current) return;
    const rect = stageRef.current.getBoundingClientRect();
    const nextX = Math.max(64, Math.min(rect.width - 64, e.clientX - rect.left - dragging.offsetX));
    const nextY = Math.max(54, Math.min(rect.height - 54, e.clientY - rect.top - dragging.offsetY));
    onMoveDevice(dragging.id, Math.round(nextX), Math.round(nextY));
  };

  const handlePointerUpStage = () => {
    if (dragging) setDragging(null);
  };

  const deviceMap = new Map(devices.map((d) => [d.id, d]));

  const renderNodeIcon = (type: DeviceType) => {
    switch (type) {
      case 'router':
        return <Router className="w-5 h-5 text-sky-400" aria-hidden="true" />;
      case 'firewall':
        return <Shield className="w-5 h-5 text-amber-400" aria-hidden="true" />;
      case 'switch':
        return <Network className="w-5 h-5 text-emerald-400" aria-hidden="true" />;
      case 'server':
        return <Server className="w-5 h-5 text-indigo-400" aria-hidden="true" />;
      case 'siem':
        return <ShieldAlert className="w-5 h-5 text-sky-300" aria-hidden="true" />;
      case 'attacker':
        return <Skull className="w-5 h-5 text-rose-400" aria-hidden="true" />;
      default:
        return <Monitor className="w-5 h-5 text-slate-300" aria-hidden="true" />;
    }
  };

  return (
    <div className="flex-1 flex flex-col min-w-0 min-h-0">
      {/* Workspace Toolbar (below header) */}
      <div className="border-b border-slate-800 bg-[#111827] px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 shrink-0">
        <div className="flex flex-wrap items-center gap-3">
          {/* Lab Preset Selector */}
          <label className="flex items-center gap-2 text-xs text-slate-400">
            <span className="whitespace-nowrap">Topology:</span>
            <select
              value={presetId}
              onChange={(e) => onSelectPreset(e.target.value)}
              className="bg-slate-900 border border-slate-700 text-slate-100 text-xs rounded-md px-2.5 py-1.5 focus:outline-none focus:ring-2 focus:ring-sky-500"
            >
              {presets.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>

          <span className="h-4 w-px bg-slate-800" aria-hidden="true" />

          {/* Pointer vs Connect Cable Mode */}
          <div className="inline-flex items-center p-0.5 bg-slate-900 border border-slate-800 rounded-md">
            <button
              type="button"
              onClick={() => {
                setToolMode('select');
                setConnectSourceId(null);
              }}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                toolMode === 'select'
                  ? 'bg-slate-800 text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <MousePointer2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Select</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setToolMode('connect');
                setConnectSourceId(null);
              }}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                toolMode === 'connect'
                  ? 'bg-sky-600 text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Cable className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Connect Link</span>
            </button>
          </div>

          <span className="h-4 w-px bg-slate-800" aria-hidden="true" />

          {/* Traffic & Threat Scenario Launcher */}
          <div className="flex items-center gap-2">
            <label className="flex items-center gap-2 text-xs text-slate-400">
              <span className="whitespace-nowrap">Scenario:</span>
              <select
                value={activeScenario}
                onChange={(e) => onChangeScenario(e.target.value as TrafficScenario)}
                className="bg-slate-900 border border-slate-700 text-slate-100 text-xs rounded-md px-2.5 py-1.5 focus:outline-none focus:ring-2 focus:ring-sky-500"
              >
                {SCENARIO_OPTIONS.map((sc) => (
                  <option key={sc.id} value={sc.id}>
                    {sc.label}
                  </option>
                ))}
              </select>
            </label>
            <button
              type="button"
              onClick={() => onSendBurst(activeScenario)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Zap className="w-3.5 h-3.5 text-amber-400" aria-hidden="true" />
              <span>Inject Packet Burst</span>
            </button>
          </div>
        </div>

        {/* Lab File Controls */}
        <div className="flex items-center gap-2 shrink-0">
          <input
            ref={fileInputRef}
            type="file"
            accept="application/json"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) onImportLab(f);
              e.target.value = '';
            }}
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs text-slate-300 hover:text-white bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded-md transition-colors whitespace-nowrap"
          >
            <Upload className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Import</span>
          </button>
          <button
            type="button"
            onClick={onExportLab}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs text-slate-300 hover:text-white bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded-md transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Export</span>
          </button>
          <button
            type="button"
            onClick={onResetLab}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs text-slate-300 hover:text-white bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded-md transition-colors whitespace-nowrap"
          >
            <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Reset</span>
          </button>
        </div>
      </div>

      {/* Main Stage Row: Device Palette + Topology Canvas */}
      <div className="flex-1 flex min-h-0 overflow-hidden">
        {/* Left Device Palette */}
        <aside
          aria-label="Hardware and VM Palette"
          className="w-48 border-r border-slate-800 bg-[#0F172A] p-3 flex flex-col gap-2 shrink-0 overflow-y-auto"
        >
          <div className="text-xs font-semibold text-slate-400 px-1 pb-1">
            Add Lab Device
          </div>
          {PALETTE_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.type}
                type="button"
                onClick={() => onAddDevice(item.type)}
                className="flex items-center justify-between px-3 py-2 text-xs font-medium text-slate-200 bg-slate-900/70 hover:bg-slate-800 border border-slate-800 rounded-md transition-colors text-left"
              >
                <span className="flex items-center gap-2 min-w-0">
                  <Icon className="w-4 h-4 text-sky-400 shrink-0" aria-hidden="true" />
                  <span className="truncate">{item.label}</span>
                </span>
                <Plus className="w-3.5 h-3.5 text-slate-500 shrink-0" aria-hidden="true" />
              </button>
            );
          })}

          <div className="mt-auto pt-4 border-t border-slate-800/80 text-[11px] text-slate-400 space-y-1.5 leading-relaxed">
            <p className="font-medium text-slate-300">Lab Guide</p>
            <p>Drag nodes to arrange rack layout. Click any node to open its Cisco IOS / Linux CLI.</p>
            <p>Use Connect Link to wire two interfaces, or click a cable midpoint to remove it.</p>
          </div>
        </aside>

        {/* Interactive SVG + Node Canvas */}
        <div
          ref={stageRef}
          onPointerMove={handlePointerMoveStage}
          onPointerUp={handlePointerUpStage}
          onClick={() => {
            if (toolMode === 'select') onSelectDevice(null);
          }}
          className="relative flex-1 topology-grid overflow-auto min-h-[480px] select-none"
        >
          {/* Connect Mode Instruction Banner */}
          {toolMode === 'connect' && (
            <div className="sticky top-3 left-4 z-20 inline-flex items-center gap-3 ml-4 mt-3 px-3 py-1.5 bg-slate-900/95 border border-sky-500/50 rounded-md text-xs text-slate-200">
              <span>
                {connectSourceId
                  ? `Select destination device to connect from ${deviceMap.get(connectSourceId)?.hostname}`
                  : 'Click a source device, then click a destination device to wire a cable'}
              </span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setToolMode('select');
                  setConnectSourceId(null);
                }}
                className="text-sky-400 hover:text-sky-300 font-medium"
              >
                Cancel
              </button>
            </div>
          )}

          {/* Empty Canvas State */}
          {devices.length === 0 && (
            <div className="absolute inset-0 flex flex-col items-center justify-center p-6 text-center pointer-events-none">
              <div className="max-w-md border border-slate-800 bg-[#0F172A]/90 rounded-lg p-6 pointer-events-auto">
                <h2 className="text-base font-semibold text-slate-100">
                  Empty Network Workbench
                </h2>
                <p className="mt-2 text-xs text-slate-400 leading-relaxed">
                  Add routers, firewalls, switches, or virtual machines from the left device palette, or load the Enterprise DMZ &amp; SOC Lab from the Topology selector above.
                </p>
              </div>
            </div>
          )}

          {/* SVG Links & Animated Packets Layer */}
          <svg className="absolute inset-0 w-full h-full min-w-[1000px] min-h-[520px] pointer-events-none">
            {/* Subtle Zone Guides for Enterprise Preset */}
            {presetId === 'enterprise-dmz-soc' && (
              <g className="opacity-50">
                <rect
                  x={28}
                  y={168}
                  width={164}
                  height={170}
                  rx={6}
                  fill="none"
                  stroke="#334155"
                  strokeDasharray="4 4"
                />
                <text x={38} y={186} fill="#64748B" fontSize="11" fontFamily="JetBrains Mono">
                  EXTERNAL WAN
                </text>

                <rect
                  x={415}
                  y={24}
                  width={380}
                  height={128}
                  rx={6}
                  fill="none"
                  stroke="#334155"
                  strokeDasharray="4 4"
                />
                <text x={426} y={42} fill="#64748B" fontSize="11" fontFamily="JetBrains Mono">
                  DMZ SEGMENT (172.16.10.0/24)
                </text>

                <rect
                  x={415}
                  y={352}
                  width={565}
                  height={130}
                  rx={6}
                  fill="none"
                  stroke="#334155"
                  strokeDasharray="4 4"
                />
                <text x={426} y={370} fill="#64748B" fontSize="11" fontFamily="JetBrains Mono">
                  INTERNAL LAN (10.10.20.0/24)
                </text>
              </g>
            )}

            {/* Links */}
            {links.map((link) => {
              const src = deviceMap.get(link.sourceId);
              const dst = deviceMap.get(link.targetId);
              if (!src || !dst) return null;

              const srcIfObj = src.interfaces.find((i) => i.name === link.sourceIf);
              const dstIfObj = dst.interfaces.find((i) => i.name === link.targetIf);
              const linkUp = Boolean(srcIfObj?.up && dstIfObj?.up && !src.isolated && !dst.isolated);

              const midX = (src.x + dst.x) / 2;
              const midY = (src.y + dst.y) / 2;

              return (
                <g key={link.id}>
                  <line
                    x1={src.x}
                    y1={src.y}
                    x2={dst.x}
                    y2={dst.y}
                    stroke={
                      !linkUp
                        ? '#EF4444'
                        : link.cableType === 'fiber'
                          ? '#0EA5E9'
                          : '#475569'
                    }
                    strokeWidth={link.cableType === 'fiber' ? 2.2 : 1.75}
                    strokeDasharray={!linkUp ? '6 4' : undefined}
                  />
                  {/* Interface endpoint labels */}
                  <text
                    x={src.x + (dst.x - src.x) * 0.24}
                    y={src.y + (dst.y - src.y) * 0.24 - 6}
                    textAnchor="middle"
                    fill="#94A3B8"
                    fontSize="10"
                    fontFamily="JetBrains Mono"
                  >
                    {link.sourceIf}
                  </text>
                  <text
                    x={src.x + (dst.x - src.x) * 0.76}
                    y={src.y + (dst.y - src.y) * 0.76 - 6}
                    textAnchor="middle"
                    fill="#94A3B8"
                    fontSize="10"
                    fontFamily="JetBrains Mono"
                  >
                    {link.targetIf}
                  </text>
                  {/* Clickable midpoint delete handle */}
                  <g
                    className="pointer-events-auto cursor-pointer opacity-0 hover:opacity-100 transition-opacity"
                    onClick={(e) => {
                      e.stopPropagation();
                      onDeleteLink(link.id);
                    }}
                  >
                    <circle cx={midX} cy={midY} r={10} fill="#0F172A" stroke="#EF4444" strokeWidth={1.5} />
                    <text
                      x={midX}
                      y={midY + 3.5}
                      textAnchor="middle"
                      fill="#FCA5A5"
                      fontSize="10"
                      fontWeight="700"
                    >
                      ×
                    </text>
                  </g>
                </g>
              );
            })}

            {/* Animated Packets Traversing Links */}
            {animatedPackets.map((pkt) => {
              if (pkt.stopIndex <= 0 && pkt.path.length <= 1) return null;
              const elapsed = nowMs - pkt.createdAt;
              if (elapsed < 0 || elapsed > pkt.durationMs) return null;

              const maxSegs = Math.max(1, pkt.stopIndex);
              const rawProgress = Math.min(1, elapsed / pkt.durationMs);
              const scaled = rawProgress * maxSegs;
              const segIdx = Math.min(maxSegs - 1, Math.floor(scaled));
              const segT = scaled - segIdx;

              const fromNode = deviceMap.get(pkt.path[segIdx]);
              const toNode = deviceMap.get(pkt.path[segIdx + 1]);
              if (!fromNode || !toNode) return null;

              const px = fromNode.x + (toNode.x - fromNode.x) * segT;
              const py = fromNode.y + (toNode.y - fromNode.y) * segT;

              const color =
                pkt.verdict === 'BLOCKED'
                  ? '#EF4444'
                  : pkt.verdict === 'ALERT' || pkt.isThreat
                    ? '#F59E0B'
                    : '#38BDF8';

              return (
                <g key={pkt.id}>
                  <circle cx={px} cy={py} r={6} fill={color} stroke="#0B1120" strokeWidth={2} />
                  <rect
                    x={px - 22}
                    y={py - 22}
                    width={44}
                    height={14}
                    rx={3}
                    fill="#0F172A"
                    stroke={color}
                    strokeWidth={1}
                  />
                  <text
                    x={px}
                    y={py - 12}
                    textAnchor="middle"
                    fill="#F8FAFC"
                    fontSize="8.5"
                    fontFamily="JetBrains Mono"
                  >
                    {pkt.protocol.slice(0, 6)}
                  </text>
                </g>
              );
            })}
          </svg>

          {/* Interactive Device Nodes */}
          <div className="relative min-w-[1000px] min-h-[520px] pointer-events-none">
            {devices.map((device) => {
              const isSelected = selectedDeviceId === device.id;
              const isConnectSrc = connectSourceId === device.id;
              const primaryIp = getPrimaryIp(device);
              const allLinksDown = device.interfaces.every((i) => !i.up);

              return (
                <div
                  key={device.id}
                  onPointerDown={(e) => handlePointerDownNode(e, device)}
                  onClick={(e) => e.stopPropagation()}
                  style={{
                    transform: `translate(${device.x - 68}px, ${device.y - 36}px)`,
                  }}
                  className={`pointer-events-auto absolute top-0 left-0 w-[136px] rounded-md border bg-[#111827] px-2.5 py-2 cursor-grab active:cursor-grabbing transition-colors ${
                    isConnectSrc
                      ? 'border-sky-400 ring-2 ring-sky-500/40'
                      : isSelected
                        ? 'border-sky-500 ring-2 ring-sky-500/30'
                        : device.isolated
                          ? 'border-rose-500/80'
                          : 'border-slate-700 hover:border-slate-500'
                  }`}
                >
                  <div className="flex items-center justify-between gap-1.5">
                    <div className="flex items-center gap-2 min-w-0">
                      {renderNodeIcon(device.type)}
                      <span className="text-xs font-semibold text-slate-100 truncate">
                        {device.hostname}
                      </span>
                    </div>
                  </div>

                  <div className="mt-1.5 flex items-center justify-between text-[10px] font-mono tabular-nums text-slate-400">
                    <span className="truncate">{primaryIp}</span>
                    <span className="text-slate-500 ml-1 shrink-0">{device.zone}</span>
                  </div>

                  {(device.isolated || allLinksDown) && (
                    <div className="mt-1 text-[10px] font-mono font-semibold text-rose-400">
                      {device.isolated ? 'ISOLATED' : 'IF DOWN'}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Connect Ports Modal */}
      {connectModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/70 flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-[#111827] border border-slate-700 rounded-lg p-5">
            <h3 className="text-sm font-semibold text-slate-100">
              Wire Physical Interface Link
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              Select ports on {connectModal.source.hostname} and {connectModal.target.hostname}.
            </p>

            <div className="mt-4 grid grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  {connectModal.source.hostname} Port
                </label>
                <select
                  value={connectModal.sourceIf}
                  onChange={(e) =>
                    setConnectModal({ ...connectModal, sourceIf: e.target.value })
                  }
                  className="w-full bg-slate-900 border border-slate-700 rounded-md px-2.5 py-2 text-xs font-mono text-slate-100"
                >
                  {connectModal.source.interfaces.map((i) => (
                    <option key={i.id} value={i.name}>
                      {i.name} {i.ip ? `(${i.ip})` : ''}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  {connectModal.target.hostname} Port
                </label>
                <select
                  value={connectModal.targetIf}
                  onChange={(e) =>
                    setConnectModal({ ...connectModal, targetIf: e.target.value })
                  }
                  className="w-full bg-slate-900 border border-slate-700 rounded-md px-2.5 py-2 text-xs font-mono text-slate-100"
                >
                  {connectModal.target.interfaces.map((i) => (
                    <option key={i.id} value={i.name}>
                      {i.name} {i.ip ? `(${i.ip})` : ''}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConnectModal(null)}
                className="px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white bg-slate-800 rounded-md"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  onCreateLink(
                    connectModal.source.id,
                    connectModal.sourceIf,
                    connectModal.target.id,
                    connectModal.targetIf
                  );
                  setConnectModal(null);
                  setToolMode('select');
                }}
                className="px-3 py-1.5 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md"
              >
                Connect Cable
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
