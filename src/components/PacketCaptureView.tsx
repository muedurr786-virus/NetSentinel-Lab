import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Search,
  Trash2,
  XCircle,
} from 'lucide-react';
import { NetworkDevice, PacketRecord, PacketVerdict } from '../types/network';

interface PacketCaptureViewProps {
  packets: PacketRecord[];
  devices: NetworkDevice[];
  onClearPackets: () => void;
}

export function PacketCaptureView({
  packets,
  devices,
  onClearPackets,
}: PacketCaptureViewProps) {
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | PacketVerdict>('ALL');
  const [search, setSearch] = useState('');
  const [selectedPacketId, setSelectedPacketId] = useState<string | null>(null);

  const deviceMap = useMemo(() => new Map(devices.map((d) => [d.id, d])), [devices]);

  const filteredPackets = useMemo(() => {
    const q = search.trim().toLowerCase();
    return packets.filter((p) => {
      if (verdictFilter !== 'ALL' && p.verdict !== verdictFilter) return false;
      if (!q) return true;
      return (
        p.sourceIp.toLowerCase().includes(q) ||
        p.destIp.toLowerCase().includes(q) ||
        p.protocol.toLowerCase().includes(q) ||
        p.sourceName.toLowerCase().includes(q) ||
        p.targetName.toLowerCase().includes(q) ||
        p.payloadSummary.toLowerCase().includes(q)
      );
    });
  }, [packets, verdictFilter, search]);

  const selectedPacket = useMemo(
    () => packets.find((p) => p.id === selectedPacketId) || filteredPackets[0] || null,
    [packets, selectedPacketId, filteredPackets]
  );

  const renderVerdict = (verdict: PacketVerdict) => {
    switch (verdict) {
      case 'ALLOWED':
        return (
          <span className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-emerald-400">
            <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>ALLOWED</span>
          </span>
        );
      case 'BLOCKED':
        return (
          <span className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-rose-400">
            <Ban className="w-3.5 h-3.5" aria-hidden="true" />
            <span>BLOCKED</span>
          </span>
        );
      case 'ALERT':
        return (
          <span className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-amber-400">
            <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
            <span>IDS ALERT</span>
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-slate-400">
            <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
            <span>NO ROUTE</span>
          </span>
        );
    }
  };

  return (
    <div className="flex-1 flex flex-col min-h-0 max-w-[1440px] w-full mx-auto p-6 gap-4">
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4 shrink-0">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">
            Live Packet Capture (PCAP Inspector)
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Inspect L3/L4 headers, traversal hops, and firewall policy verdicts across simulated traffic.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex items-center p-0.5 bg-[#111827] border border-slate-800 rounded-md">
            {(['ALL', 'ALLOWED', 'ALERT', 'BLOCKED', 'NO_ROUTE'] as const).map((v) => (
              <button
                key={v}
                type="button"
                onClick={() => setVerdictFilter(v)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  verdictFilter === v
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {v === 'NO_ROUTE' ? 'No Route' : v === 'ALL' ? 'All' : v}
              </button>
            ))}
          </div>

          <div className="relative w-64">
            <Search
              className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter IP, protocol, host..."
              className="w-full bg-[#111827] border border-slate-800 rounded-md pl-9 pr-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
          </div>

          <button
            type="button"
            onClick={onClearPackets}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 rounded-md whitespace-nowrap"
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Clear Buffer</span>
          </button>
        </div>
      </div>

      {/* Packet Table */}
      <div className="flex-1 min-h-0 border border-slate-800 bg-[#111827] rounded-lg overflow-auto">
        {filteredPackets.length === 0 ? (
          <div className="p-12 text-center">
            <p className="text-sm font-medium text-slate-200">Capture buffer is empty</p>
            <p className="mt-1 text-xs text-slate-400">
              Click Start Simulation in the top bar or run a ping/nmap command in a device CLI to inspect live frames.
            </p>
          </div>
        ) : (
          <table className="w-full text-left border-collapse">
            <thead className="sticky top-0 bg-[#0F172A] border-b border-slate-800 text-[11px] font-semibold text-slate-400">
              <tr>
                <th className="py-2.5 px-3">No.</th>
                <th className="py-2.5 px-3">Time</th>
                <th className="py-2.5 px-3">Source</th>
                <th className="py-2.5 px-3">Destination</th>
                <th className="py-2.5 px-3">Protocol</th>
                <th className="py-2.5 px-3 text-right">Port</th>
                <th className="py-2.5 px-3 text-right">Bytes</th>
                <th className="py-2.5 px-3">Verdict</th>
                <th className="py-2.5 px-3">Info / Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono text-xs tabular-nums">
              {filteredPackets.map((pkt) => {
                const isSelected = selectedPacket?.id === pkt.id;
                return (
                  <tr
                    key={pkt.id}
                    onClick={() => setSelectedPacketId(pkt.id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-sky-950/40' : 'hover:bg-slate-900/60'
                    }`}
                  >
                    <td className="py-2 px-3 text-slate-400">{pkt.frameNumber}</td>
                    <td className="py-2 px-3 text-slate-400">{pkt.timestamp}</td>
                    <td className="py-2 px-3 text-slate-200">{pkt.sourceIp}</td>
                    <td className="py-2 px-3 text-slate-200">{pkt.destIp}</td>
                    <td className="py-2 px-3 text-sky-300">{pkt.protocol}</td>
                    <td className="py-2 px-3 text-right text-slate-300">{pkt.dstPort || '-'}</td>
                    <td className="py-2 px-3 text-right text-slate-400">{pkt.bytes}</td>
                    <td className="py-2 px-3">{renderVerdict(pkt.verdict)}</td>
                    <td className="py-2 px-3 text-slate-300 truncate max-w-md">
                      {pkt.payloadSummary}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* Bottom Packet Frame Decoder */}
      {selectedPacket && (
        <div className="border border-slate-800 bg-[#0F172A] rounded-lg p-4 shrink-0">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-slate-800">
            <div className="text-xs font-semibold text-slate-100">
              Frame #{selectedPacket.frameNumber} Decoder · {selectedPacket.protocol}
            </div>
            <div className="font-mono text-xs text-slate-400">
              {selectedPacket.sourceName} ({selectedPacket.sourceIp}:{selectedPacket.srcPort}) →{' '}
              {selectedPacket.targetName} ({selectedPacket.destIp}:{selectedPacket.dstPort})
            </div>
          </div>

          <div className="mt-3 grid grid-cols-1 md:grid-cols-3 gap-4 font-mono text-xs">
            <div>
              <div className="text-[11px] text-slate-500 mb-1">Topology Traversal Path</div>
              <div className="text-slate-200 leading-relaxed">
                {selectedPacket.path
                  .map((id) => deviceMap.get(id)?.hostname || id)
                  .join(' → ')}
              </div>
            </div>
            <div>
              <div className="text-[11px] text-slate-500 mb-1">Security Policy Evaluation</div>
              <div className="text-slate-200">
                Verdict: {selectedPacket.verdict}
                {selectedPacket.matchedRuleName
                  ? ` · Matched: ${selectedPacket.matchedRuleName}`
                  : ' · Default Implicit Allow'}
                {selectedPacket.blockedAtName ? ` · Dropped at ${selectedPacket.blockedAtName}` : ''}
              </div>
            </div>
            <div>
              <div className="text-[11px] text-slate-500 mb-1">IPv4 / L4 Payload</div>
              <div className="text-slate-300 break-all">
                TTL={selectedPacket.ttl} Len={selectedPacket.bytes}B · {selectedPacket.payloadSummary}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
