import React, { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Ban,
  CheckCircle2,
  Search,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  Zap,
} from 'lucide-react';
import {
  AnomalyGuardConfig,
  TimeSeriesPoint,
  TrafficScenario,
  TransactionRecord,
  TransactionVerdict,
} from '../types/network';

interface LiveMonitorDashboardProps {
  transactions: TransactionRecord[];
  timeSeries: TimeSeriesPoint[];
  guardConfig: AnomalyGuardConfig;
  onUpdateGuardConfig: (next: AnomalyGuardConfig) => void;
  autoBlockedIps: string[];
  onBlockIpManual: (ip: string) => void;
  onUnblockIp: (ip: string) => void;
  onTriggerScenario: (scenario: TrafficScenario) => void;
}

export function LiveMonitorDashboard({
  transactions,
  timeSeries,
  guardConfig,
  onUpdateGuardConfig,
  autoBlockedIps,
  onBlockIpManual,
  onUnblockIp,
  onTriggerScenario,
}: LiveMonitorDashboardProps) {
  const [verdictFilter, setVerdictFilter] = useState<
    'ALL' | 'SEQ_BREAK' | 'BLOCKED' | 'ALLOWED'
  >('ALL');
  const [search, setSearch] = useState('');

  const metrics = useMemo(() => {
    const validCount = transactions.filter((t) => t.sequenceStatus === 'VALID').length;
    const seqBreakCount = transactions.filter((t) => t.sequenceStatus !== 'VALID').length;
    const blockedCount = transactions.filter(
      (t) => t.verdict === 'BLOCKED_SPIKE' || t.verdict === 'BLOCKED_POLICY'
    ).length;
    const latestTps =
      timeSeries.length > 0 ? timeSeries[timeSeries.length - 1].totalTps : 0;

    return {
      latestTps,
      validCount,
      seqBreakCount,
      blockedCount,
    };
  }, [transactions, timeSeries]);

  const filteredTx = useMemo(() => {
    const q = search.trim().toLowerCase();
    return transactions.filter((t) => {
      if (verdictFilter === 'SEQ_BREAK' && t.sequenceStatus === 'VALID') return false;
      if (
        verdictFilter === 'BLOCKED' &&
        t.verdict !== 'BLOCKED_SPIKE' &&
        t.verdict !== 'BLOCKED_POLICY'
      ) {
        return false;
      }
      if (verdictFilter === 'ALLOWED' && t.verdict !== 'ALLOWED') return false;
      if (!q) return true;
      return (
        t.sourceIp.toLowerCase().includes(q) ||
        t.destIp.toLowerCase().includes(q) ||
        t.sourceName.toLowerCase().includes(q) ||
        t.targetName.toLowerCase().includes(q) ||
        t.txType.toLowerCase().includes(q) ||
        (t.anomalyReason || '').toLowerCase().includes(q)
      );
    });
  }, [transactions, verdictFilter, search]);

  const chartMax = useMemo(() => {
    const maxVal = timeSeries.reduce(
      (acc, pt) => Math.max(acc, pt.allowed + pt.seqBreaks + pt.blockedSpikes),
      4
    );
    return Math.max(4, maxVal);
  }, [timeSeries]);

  const renderVerdict = (tx: TransactionRecord) => {
    if (tx.verdict === 'BLOCKED_SPIKE') {
      return (
        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-medium text-rose-400">
          <Ban className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>BLOCKED SPIKE</span>
        </span>
      );
    }
    if (tx.verdict === 'BLOCKED_POLICY') {
      return (
        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-medium text-rose-400">
          <Ban className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>BLOCKED ACL</span>
        </span>
      );
    }
    if (tx.verdict === 'FLAGGED_SEQ_BREAK') {
      return (
        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-medium text-amber-400">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>{tx.sequenceStatus}</span>
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-medium text-emerald-400">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>VERIFIED</span>
      </span>
    );
  };

  return (
    <div className="flex-1 overflow-y-auto p-6 space-y-6 max-w-[1440px] w-full mx-auto">
      {/* Header & Live Injection Controls */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">
            Real-Time Transaction &amp; Anomaly Guard Monitor
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Track per-stream sequence integrity, detect out-of-order or replayed frames, and enforce adaptive spike blocking.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => onTriggerScenario('baseline')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 rounded-md transition-colors whitespace-nowrap"
          >
            <Activity className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
            <span>Normal Burst</span>
          </button>
          <button
            type="button"
            onClick={() => onTriggerScenario('seq_break_attack')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 hover:bg-slate-800 border border-amber-700/70 text-amber-200 rounded-md transition-colors whitespace-nowrap"
          >
            <ShieldAlert className="w-3.5 h-3.5 text-amber-400" aria-hidden="true" />
            <span>Inject Sequence Break</span>
          </button>
          <button
            type="button"
            onClick={() => onTriggerScenario('tx_spike')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 hover:bg-slate-800 border border-rose-700/70 text-rose-200 rounded-md transition-colors whitespace-nowrap"
          >
            <Zap className="w-3.5 h-3.5 text-rose-400" aria-hidden="true" />
            <span>Inject Abnormal Spike</span>
          </button>
        </div>
      </div>

      {/* 4-Column KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-800 bg-[#111827] rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-400">Current Window Rate</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-sky-400">
            {metrics.latestTps} <span className="text-sm font-normal text-slate-400">tx / interval</span>
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-400">Sequence-Verified Transactions</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-emerald-400">
            {metrics.validCount}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-400">Sequence Breaks &amp; Replays</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-amber-400">
            {metrics.seqBreakCount}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-400">Blocked Spikes &amp; Anomalies</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-rose-400">
            {metrics.blockedCount}
          </div>
        </div>
      </div>

      {/* 2-Column Split: Live Throughput Chart + Anomaly Guard Controls */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Live SVG Telemetry Chart */}
        <section
          aria-label="Live Transaction Throughput and Anomaly Chart"
          className="lg:col-span-7 border border-slate-800 bg-[#111827] rounded-lg p-5 flex flex-col justify-between"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Transaction Rate &amp; Anomaly Timeline
              </h2>
              <p className="text-xs text-slate-400">
                Rolling intervals showing verified flows, sequence breaks, and spike blocks.
              </p>
            </div>
            <div className="flex items-center gap-4 text-[11px] text-slate-300">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 bg-sky-500 rounded-xs inline-block" aria-hidden="true" />
                <span>Verified</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 bg-amber-500 rounded-xs inline-block" aria-hidden="true" />
                <span>Sequence Break</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 bg-rose-500 rounded-xs inline-block" aria-hidden="true" />
                <span>Blocked Spike</span>
              </span>
            </div>
          </div>

          <div className="h-52 w-full">
            <svg viewBox="0 0 640 190" className="w-full h-full overflow-visible">
              {/* Horizontal Gridlines & Y-Axis Labels */}
              {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
                const y = 160 - ratio * 140;
                const val = Math.round(ratio * chartMax);
                return (
                  <g key={ratio}>
                    <line
                      x1={36}
                      y1={y}
                      x2={630}
                      y2={y}
                      stroke="#1E293B"
                      strokeDasharray={ratio === 0 ? undefined : '3 3'}
                    />
                    <text
                      x={28}
                      y={y + 3}
                      textAnchor="end"
                      fill="#64748B"
                      fontSize="10"
                      fontFamily="JetBrains Mono"
                    >
                      {val}
                    </text>
                  </g>
                );
              })}

              {/* Stacked Bars per Rolling Interval */}
              {timeSeries.map((pt, idx) => {
                const totalCols = Math.max(1, timeSeries.length);
                const colWidth = 580 / totalCols;
                const barW = Math.min(24, Math.max(8, colWidth - 6));
                const x = 42 + idx * colWidth + (colWidth - barW) / 2;

                const allowedH = (pt.allowed / chartMax) * 140;
                const seqH = (pt.seqBreaks / chartMax) * 140;
                const blockedH = (pt.blockedSpikes / chartMax) * 140;

                const yAllowed = 160 - allowedH;
                const ySeq = yAllowed - seqH;
                const yBlocked = ySeq - blockedH;

                return (
                  <g key={`${pt.timeLabel}-${idx}`}>
                    {pt.allowed > 0 && (
                      <rect
                        x={x}
                        y={yAllowed}
                        width={barW}
                        height={allowedH}
                        fill="#0EA5E9"
                        rx={1.5}
                      />
                    )}
                    {pt.seqBreaks > 0 && (
                      <rect
                        x={x}
                        y={ySeq}
                        width={barW}
                        height={seqH}
                        fill="#F59E0B"
                        rx={1.5}
                      />
                    )}
                    {pt.blockedSpikes > 0 && (
                      <rect
                        x={x}
                        y={yBlocked}
                        width={barW}
                        height={blockedH}
                        fill="#EF4444"
                        rx={1.5}
                      />
                    )}
                    {(idx % Math.max(1, Math.floor(totalCols / 6)) === 0 ||
                      idx === totalCols - 1) && (
                      <text
                        x={x + barW / 2}
                        y={178}
                        textAnchor="middle"
                        fill="#64748B"
                        fontSize="9.5"
                        fontFamily="JetBrains Mono"
                      >
                        {pt.timeLabel}
                      </text>
                    )}
                  </g>
                );
              })}
            </svg>
          </div>
        </section>

        {/* Anomaly Guard & Threshold Controls */}
        <section
          aria-label="Spike and Sequence Integrity Policy"
          className="lg:col-span-5 border border-slate-800 bg-[#111827] rounded-lg p-5 flex flex-col justify-between space-y-4"
        >
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Sequence &amp; Spike Blocker Guard
            </h2>
            <p className="text-xs text-slate-400">
              Configure real-time thresholds enforced at the perimeter NGFW.
            </p>
          </div>

          <div className="space-y-4">
            {/* Rate Threshold Slider */}
            <div>
              <div className="flex items-center justify-between text-xs mb-1.5">
                <label htmlFor="spike-rate-slider" className="text-slate-300 font-medium">
                  Spike Rate Threshold (per 5s window)
                </label>
                <span className="font-mono tabular-nums text-sky-400">
                  {guardConfig.spikeThresholdCount} tx / 5s
                </span>
              </div>
              <input
                id="spike-rate-slider"
                type="range"
                min={3}
                max={25}
                value={guardConfig.spikeThresholdCount}
                onChange={(e) =>
                  onUpdateGuardConfig({
                    ...guardConfig,
                    spikeThresholdCount: Number(e.target.value),
                  })
                }
                className="w-full accent-sky-500 cursor-pointer"
              />
            </div>

            {/* Payload Size Limit Slider */}
            <div>
              <div className="flex items-center justify-between text-xs mb-1.5">
                <label htmlFor="max-bytes-slider" className="text-slate-300 font-medium">
                  Max Transaction Payload
                </label>
                <span className="font-mono tabular-nums text-sky-400">
                  {guardConfig.maxBytesPerTx.toLocaleString()} B
                </span>
              </div>
              <input
                id="max-bytes-slider"
                type="range"
                min={1024}
                max={16384}
                step={512}
                value={guardConfig.maxBytesPerTx}
                onChange={(e) =>
                  onUpdateGuardConfig({
                    ...guardConfig,
                    maxBytesPerTx: Number(e.target.value),
                  })
                }
                className="w-full accent-sky-500 cursor-pointer"
              />
            </div>

            {/* Guard Toggles */}
            <div className="space-y-2 pt-1 border-t border-slate-800">
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-300">Auto-Block Rate &amp; Payload Spikes</span>
                <button
                  type="button"
                  onClick={() =>
                    onUpdateGuardConfig({
                      ...guardConfig,
                      autoBlockSpikes: !guardConfig.autoBlockSpikes,
                    })
                  }
                  className={`px-2.5 py-1 font-mono text-[11px] rounded border transition-colors ${
                    guardConfig.autoBlockSpikes
                      ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                      : 'bg-slate-900 border-slate-700 text-slate-400'
                  }`}
                >
                  {guardConfig.autoBlockSpikes ? 'ENFORCED' : 'MONITOR'}
                </button>
              </div>

              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-300">Sequence-Break &amp; Replay Detection</span>
                <button
                  type="button"
                  onClick={() =>
                    onUpdateGuardConfig({
                      ...guardConfig,
                      detectSequenceBreaks: !guardConfig.detectSequenceBreaks,
                    })
                  }
                  className={`px-2.5 py-1 font-mono text-[11px] rounded border transition-colors ${
                    guardConfig.detectSequenceBreaks
                      ? 'bg-sky-950/60 border-sky-700 text-sky-300'
                      : 'bg-slate-900 border-slate-700 text-slate-400'
                  }`}
                >
                  {guardConfig.detectSequenceBreaks ? 'ACTIVE' : 'OFF'}
                </button>
              </div>

              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-300">Auto-Drop on Sequence Break</span>
                <button
                  type="button"
                  onClick={() =>
                    onUpdateGuardConfig({
                      ...guardConfig,
                      autoBlockSequenceBreaks: !guardConfig.autoBlockSequenceBreaks,
                    })
                  }
                  className={`px-2.5 py-1 font-mono text-[11px] rounded border transition-colors ${
                    guardConfig.autoBlockSequenceBreaks
                      ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                      : 'bg-slate-900 border-slate-700 text-slate-400'
                  }`}
                >
                  {guardConfig.autoBlockSequenceBreaks ? 'DROP' : 'ALERT ONLY'}
                </button>
              </div>
            </div>
          </div>

          {/* Active Quarantined IPs */}
          <div className="pt-3 border-t border-slate-800">
            <div className="text-xs font-medium text-slate-300 mb-2">
              Quarantined Sources ({autoBlockedIps.length})
            </div>
            {autoBlockedIps.length === 0 ? (
              <div className="text-xs text-slate-500">
                No sources quarantined by spike blocker.
              </div>
            ) : (
              <div className="flex flex-wrap gap-2">
                {autoBlockedIps.map((ip) => (
                  <button
                    key={ip}
                    type="button"
                    onClick={() => onUnblockIp(ip)}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono bg-rose-950/50 hover:bg-rose-900/60 border border-rose-800 text-rose-200 rounded transition-colors"
                  >
                    <span>{ip}</span>
                    <Unlock className="w-3 h-3" aria-hidden="true" />
                    <span>Release</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Live Transaction Stream Table */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="inline-flex items-center p-0.5 bg-[#111827] border border-slate-800 rounded-md">
            {(
              [
                { id: 'ALL', label: 'All Transactions' },
                { id: 'SEQ_BREAK', label: 'Sequence Breaks' },
                { id: 'BLOCKED', label: 'Blocked Spikes / ACL' },
                { id: 'ALLOWED', label: 'Verified' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setVerdictFilter(tab.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  verdictFilter === tab.id
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-72">
            <Search
              className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter IP, tx type, anomaly..."
              className="w-full bg-[#111827] border border-slate-800 rounded-md pl-9 pr-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
          </div>
        </div>

        <div className="border border-slate-800 bg-[#111827] rounded-lg overflow-hidden">
          {filteredTx.length === 0 ? (
            <div className="p-10 text-center">
              <p className="text-sm font-medium text-slate-200">
                No matching transactions recorded
              </p>
              <p className="mt-1 text-xs text-slate-400">
                Start simulation or inject a burst above to inspect real-time transaction sequences.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#0F172A] text-[11px] font-semibold text-slate-400">
                    <th className="py-2.5 px-4">Time</th>
                    <th className="py-2.5 px-4">Stream (Source → Target)</th>
                    <th className="py-2.5 px-4">Tx Type</th>
                    <th className="py-2.5 px-4 text-right">Seq # / Expected</th>
                    <th className="py-2.5 px-4 text-right">5s Rate</th>
                    <th className="py-2.5 px-4 text-right">Bytes</th>
                    <th className="py-2.5 px-4">Integrity &amp; Verdict</th>
                    <th className="py-2.5 px-4 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 text-xs font-mono tabular-nums">
                  {filteredTx.slice(0, 60).map((tx) => {
                    const isBlocked = autoBlockedIps.includes(tx.sourceIp);
                    return (
                      <tr key={tx.id} className="hover:bg-slate-900/50 transition-colors">
                        <td className="py-2.5 px-4 text-slate-400 whitespace-nowrap">
                          {tx.timestamp}
                        </td>
                        <td className="py-2.5 px-4 text-slate-200 whitespace-nowrap">
                          {tx.sourceIp} → {tx.destIp}
                        </td>
                        <td className="py-2.5 px-4 text-sky-300 whitespace-nowrap">
                          {tx.txType}
                        </td>
                        <td className="py-2.5 px-4 text-right whitespace-nowrap">
                          <span
                            className={
                              tx.sequenceGap !== 0
                                ? 'text-amber-400 font-semibold'
                                : 'text-slate-200'
                            }
                          >
                            #{tx.txSeq}
                          </span>
                          <span className="text-slate-500"> / #{tx.expectedSeq}</span>
                        </td>
                        <td className="py-2.5 px-4 text-right whitespace-nowrap">
                          <span
                            className={
                              tx.rateInWindow >= guardConfig.spikeThresholdCount
                                ? 'text-rose-400 font-semibold'
                                : 'text-slate-300'
                            }
                          >
                            {tx.rateInWindow}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 text-right text-slate-300 whitespace-nowrap">
                          {tx.bytes}
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <div>{renderVerdict(tx)}</div>
                          {tx.anomalyReason && (
                            <div className="mt-0.5 text-[10px] font-sans text-slate-400 max-w-xs truncate">
                              {tx.anomalyReason}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 px-4 text-right whitespace-nowrap font-sans">
                          {isBlocked ? (
                            <button
                              type="button"
                              onClick={() => onUnblockIp(tx.sourceIp)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 rounded transition-colors"
                            >
                              <ShieldCheck className="w-3 h-3 text-emerald-400" aria-hidden="true" />
                              <span>Unblock</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => onBlockIpManual(tx.sourceIp)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium bg-rose-950/60 hover:bg-rose-900/70 border border-rose-800 text-rose-200 rounded transition-colors"
                            >
                              <Ban className="w-3 h-3" aria-hidden="true" />
                              <span>Quarantine</span>
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
