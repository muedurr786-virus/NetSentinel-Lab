import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertStatus,
  AnimatedPacket,
  AnomalyGuardConfig,
  DeviceType,
  FirewallRule,
  LabTopology,
  NetworkDevice,
  NetworkLink,
  PacketProtocol,
  PacketRecord,
  SecurityAlert,
  TimeSeriesPoint,
  TrafficScenario,
  TransactionRecord,
  WorkspaceView,
} from './types/network';
import {
  ENTERPRISE_SOC_PRESET,
  INITIAL_ALERTS,
  LAB_PRESETS,
} from './data/presets';
import {
  createNewDevice,
  evaluateTransactionAndAnomalies,
  formatTimeNow,
  pickScenarioPacketSpec,
  simulatePacketTransmission,
  TransactionTrackerState,
} from './engine/networkSim';
import { TopBar } from './components/TopBar';
import { TopologyCanvas } from './components/TopologyCanvas';
import { DeviceInspector } from './components/DeviceInspector';
import { LiveMonitorDashboard } from './components/LiveMonitorDashboard';
import { SocDashboard } from './components/SocDashboard';
import { PacketCaptureView } from './components/PacketCaptureView';
import { FirewallPolicyView } from './components/FirewallPolicyView';

const STORAGE_KEY = 'netsentinel_lab_state_v1';

interface SavedLabState {
  presetId: string;
  devices: NetworkDevice[];
  links: NetworkLink[];
  firewallRules: FirewallRule[];
}

function loadInitialLab(): SavedLabState {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as SavedLabState;
      if (Array.isArray(parsed.devices) && Array.isArray(parsed.links)) {
        return parsed;
      }
    }
  } catch {
    // Fallback to default preset
  }
  return {
    presetId: ENTERPRISE_SOC_PRESET.id,
    devices: ENTERPRISE_SOC_PRESET.devices,
    links: ENTERPRISE_SOC_PRESET.links,
    firewallRules: ENTERPRISE_SOC_PRESET.firewallRules,
  };
}

const DEFAULT_GUARD_CONFIG: AnomalyGuardConfig = {
  spikeThresholdCount: 7,
  maxBytesPerTx: 4096,
  autoBlockSpikes: true,
  detectSequenceBreaks: true,
  autoBlockSequenceBreaks: false,
};

function buildInitialTelemetry(topology: SavedLabState) {
  const seeds: {
    src: string;
    dst: string;
    proto: PacketProtocol;
    port: number;
    threat: boolean;
    scenario: TrafficScenario;
    info: string;
  }[] = [
    {
      src: 'pc-finance',
      dst: 'srv-web-dmz',
      proto: 'HTTPS',
      port: 443,
      threat: false,
      scenario: 'baseline',
      info: 'TLSv1.3 Application Data GET /portal/dashboard',
    },
    {
      src: 'fw-perimeter',
      dst: 'soc-siem',
      proto: 'SYSLOG',
      port: 514,
      threat: false,
      scenario: 'baseline',
      info: 'RFC5424 <134> FW-Perimeter %ASA-6-302013 Built inbound TCP',
    },
    {
      src: 'wan-attacker',
      dst: 'srv-web-dmz',
      proto: 'HTTPS',
      port: 443,
      threat: true,
      scenario: 'seq_break_attack',
      info: 'TLS/App Session Seq Anomaly (Out-of-Order / Replay Frame)',
    },
    {
      src: 'wan-attacker',
      dst: 'srv-web-dmz',
      proto: 'NMAP_SCAN',
      port: 443,
      threat: true,
      scenario: 'port_scan',
      info: 'TCP [SYN] Seq=0 Win=1024 Len=0 (Port Scan :443)',
    },
  ];

  const packets: PacketRecord[] = [];
  const transactions: TransactionRecord[] = [];
  let trackerState: TransactionTrackerState = {
    expectedSeqByStream: {},
    recentTimestampsBySource: {},
  };

  seeds.forEach((s, idx) => {
    const sim = simulatePacketTransmission({
      frameNumber: idx + 1,
      sourceId: s.src,
      targetId: s.dst,
      protocol: s.proto,
      dstPort: s.port,
      isThreat: s.threat,
      payloadSummary: s.info,
      devices: topology.devices,
      links: topology.links,
      firewallRules: topology.firewallRules,
    });
    if (sim) {
      packets.unshift(sim.packet);
      const txEval = evaluateTransactionAndAnomalies({
        packet: sim.packet,
        scenario: s.scenario,
        trackerState,
        guardConfig: DEFAULT_GUARD_CONFIG,
        autoBlockedIps: [],
        devices: topology.devices,
      });
      trackerState = txEval.nextTrackerState;
      transactions.unshift(txEval.transaction);
    }
  });

  const now = new Date();
  const initialSeries: TimeSeriesPoint[] = Array.from({ length: 12 }, (_, i) => {
    const d = new Date(now.getTime() - (11 - i) * 3000);
    const allowed = i === 11 ? 2 : Math.floor(Math.random() * 3 + 1);
    const seqBreaks = i === 11 ? 1 : i === 7 ? 1 : 0;
    const blockedSpikes = i === 9 ? 1 : 0;
    return {
      timeLabel: d.toTimeString().slice(0, 8),
      allowed,
      seqBreaks,
      blockedSpikes,
      totalTps: allowed + seqBreaks + blockedSpikes,
    };
  });

  return { packets, transactions, trackerState, initialSeries };
}

export default function App() {
  const initialLab = useMemo(() => loadInitialLab(), []);
  const initialTelemetry = useMemo(() => buildInitialTelemetry(initialLab), [initialLab]);

  const [activeView, setActiveView] = useState<WorkspaceView>('topology');
  const [presetId, setPresetId] = useState<string>(initialLab.presetId);
  const [devices, setDevices] = useState<NetworkDevice[]>(initialLab.devices);
  const [links, setLinks] = useState<NetworkLink[]>(initialLab.links);
  const [firewallRules, setFirewallRules] = useState<FirewallRule[]>(initialLab.firewallRules);

  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>('fw-perimeter');
  const [isSimulating, setIsSimulating] = useState<boolean>(false);
  const [activeScenario, setActiveScenario] = useState<TrafficScenario>('baseline');

  const [packets, setPackets] = useState<PacketRecord[]>(initialTelemetry.packets);
  const [transactions, setTransactions] = useState<TransactionRecord[]>(
    initialTelemetry.transactions
  );
  const [timeSeries, setTimeSeries] = useState<TimeSeriesPoint[]>(initialTelemetry.initialSeries);
  const [guardConfig, setGuardConfig] = useState<AnomalyGuardConfig>(DEFAULT_GUARD_CONFIG);
  const [autoBlockedIps, setAutoBlockedIps] = useState<string[]>([]);

  const [alerts, setAlerts] = useState<SecurityAlert[]>(INITIAL_ALERTS);
  const [animatedPackets, setAnimatedPackets] = useState<AnimatedPacket[]>([]);
  const [notice, setNotice] = useState<string | null>(null);

  const frameCounterRef = useRef<number>(initialTelemetry.packets.length + 1);
  const trackerStateRef = useRef<TransactionTrackerState>(initialTelemetry.trackerState);
  const bucketCountsRef = useRef<{ allowed: number; seqBreaks: number; blockedSpikes: number }>({
    allowed: 0,
    seqBreaks: 0,
    blockedSpikes: 0,
  });

  // Persist lab state to localStorage
  useEffect(() => {
    try {
      const payload: SavedLabState = {
        presetId,
        devices,
        links,
        firewallRules,
      };
      localStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
    } catch {
      // Ignore storage quota errors
    }
  }, [presetId, devices, links, firewallRules]);

  // Clear expired animated packets periodically
  useEffect(() => {
    if (animatedPackets.length === 0) return;
    const timer = setInterval(() => {
      const now = performance.now();
      setAnimatedPackets((prev) => prev.filter((p) => now - p.createdAt < p.durationMs + 150));
    }, 300);
    return () => clearInterval(timer);
  }, [animatedPackets.length]);

  // Auto-dismiss transient toast notice
  useEffect(() => {
    if (!notice) return;
    const t = setTimeout(() => setNotice(null), 3500);
    return () => clearTimeout(t);
  }, [notice]);

  // Roll live chart buckets every 2.5 seconds while simulating or when traffic arrives
  useEffect(() => {
    const timer = setInterval(() => {
      const b = bucketCountsRef.current;
      if (!isSimulating && b.allowed === 0 && b.seqBreaks === 0 && b.blockedSpikes === 0) {
        return;
      }
      const snapshot = { ...b };
      bucketCountsRef.current = { allowed: 0, seqBreaks: 0, blockedSpikes: 0 };
      setTimeSeries((prev) => [
        ...prev.slice(-17),
        {
          timeLabel: formatTimeNow(),
          allowed: snapshot.allowed,
          seqBreaks: snapshot.seqBreaks,
          blockedSpikes: snapshot.blockedSpikes,
          totalTps: snapshot.allowed + snapshot.seqBreaks + snapshot.blockedSpikes,
        },
      ]);
    }, 2500);
    return () => clearInterval(timer);
  }, [isSimulating]);

  const quarantineSourceIp = useCallback((ip: string, reason: string) => {
    setAutoBlockedIps((prev) => (prev.includes(ip) ? prev : [...prev, ip]));
    setFirewallRules((prev) => {
      const exists = prev.some((r) => r.action === 'DENY' && r.sourceIp === ip && r.enabled);
      if (exists) return prev;
      const newRule: FirewallRule = {
        id: `acl-guard-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
        order: 5,
        name: reason,
        action: 'DENY',
        protocol: 'ANY',
        sourceIp: ip,
        destIp: 'ANY',
        destPort: 'ANY',
        enabled: true,
        hits: 1,
      };
      return [newRule, ...prev];
    });
  }, []);

  const handleUnblockIp = useCallback((ip: string) => {
    setAutoBlockedIps((prev) => prev.filter((item) => item !== ip));
    setFirewallRules((prev) =>
      prev.map((r) =>
        r.action === 'DENY' && r.sourceIp === ip ? { ...r, enabled: false } : r
      )
    );
    setNotice(`Released ${ip} from quarantine and disabled matching DENY rules`);
  }, []);

  const dispatchSimulatedPacket = useCallback(
    (
      spec: {
        sourceId: string;
        targetId: string;
        protocol: PacketProtocol;
        dstPort: number;
        isThreat: boolean;
        payloadSummary: string;
      },
      scenarioOverride?: TrafficScenario
    ) => {
      const frameNo = frameCounterRef.current++;
      const sim = simulatePacketTransmission({
        frameNumber: frameNo,
        sourceId: spec.sourceId,
        targetId: spec.targetId,
        protocol: spec.protocol,
        dstPort: spec.dstPort,
        isThreat: spec.isThreat,
        payloadSummary: spec.payloadSummary,
        devices,
        links,
        firewallRules,
      });
      if (!sim) return;

      const txEval = evaluateTransactionAndAnomalies({
        packet: sim.packet,
        scenario: scenarioOverride || activeScenario,
        trackerState: trackerStateRef.current,
        guardConfig,
        autoBlockedIps,
        devices,
      });
      trackerStateRef.current = txEval.nextTrackerState;

      // Update packet verdict if spike blocker intercepted it inline
      const finalPacket: PacketRecord =
        txEval.transaction.verdict === 'BLOCKED_SPIKE'
          ? {
              ...sim.packet,
              verdict: 'BLOCKED',
              matchedRuleName: 'Adaptive Spike Blocker',
            }
          : sim.packet;

      setPackets((prev) => [finalPacket, ...prev].slice(0, 250));
      setTransactions((prev) => [txEval.transaction, ...prev].slice(0, 250));

      // Increment live chart bucket
      if (
        txEval.transaction.verdict === 'BLOCKED_SPIKE' ||
        txEval.transaction.verdict === 'BLOCKED_POLICY'
      ) {
        bucketCountsRef.current.blockedSpikes += 1;
      } else if (txEval.transaction.sequenceStatus !== 'VALID') {
        bucketCountsRef.current.seqBreaks += 1;
      } else {
        bucketCountsRef.current.allowed += 1;
      }

      if (txEval.autoBlockedIp) {
        quarantineSourceIp(
          txEval.autoBlockedIp,
          `Spike Guard Block ${txEval.autoBlockedIp}`
        );
      }

      if (sim.stopIndex > 0) {
        const anim: AnimatedPacket = {
          id: finalPacket.id,
          protocol: finalPacket.protocol,
          verdict: finalPacket.verdict,
          path: finalPacket.path,
          stopIndex: sim.stopIndex,
          createdAt: performance.now(),
          durationMs: Math.max(900, sim.stopIndex * 520),
          isThreat: finalPacket.isThreat,
        };
        setAnimatedPackets((prev) => [...prev.slice(-18), anim]);
      }

      if (sim.matchedRuleId) {
        setFirewallRules((prev) =>
          prev.map((r) => (r.id === sim.matchedRuleId ? { ...r, hits: r.hits + 1 } : r))
        );
      }

      const incomingAlerts: SecurityAlert[] = [];
      if (txEval.generatedAlert) incomingAlerts.push(txEval.generatedAlert);
      else if (sim.generatedAlert) incomingAlerts.push(sim.generatedAlert);

      if (incomingAlerts.length > 0) {
        setAlerts((prev) => [...incomingAlerts, ...prev].slice(0, 120));
      }
    },
    [
      devices,
      links,
      firewallRules,
      activeScenario,
      guardConfig,
      autoBlockedIps,
      quarantineSourceIp,
    ]
  );

  // Continuous traffic loop
  useEffect(() => {
    if (!isSimulating) return;
    const intervalMs = activeScenario === 'tx_spike' || activeScenario === 'syn_flood' ? 450 : 1250;
    const timer = setInterval(() => {
      const spec = pickScenarioPacketSpec(activeScenario, devices);
      if (spec) dispatchSimulatedPacket(spec, activeScenario);
    }, intervalMs);
    return () => clearInterval(timer);
  }, [isSimulating, activeScenario, devices, dispatchSimulatedPacket]);

  const handleSendBurst = (scenario: TrafficScenario) => {
    setActiveScenario(scenario);
    const count = scenario === 'tx_spike' ? 8 : scenario === 'syn_flood' ? 5 : 4;
    for (let i = 0; i < count; i++) {
      setTimeout(() => {
        const spec = pickScenarioPacketSpec(scenario, devices);
        if (spec) dispatchSimulatedPacket(spec, scenario);
      }, i * 160);
    }
  };

  const handleSelectPreset = (nextPresetId: string) => {
    const preset = LAB_PRESETS.find((p) => p.id === nextPresetId);
    if (!preset) return;
    setIsSimulating(false);
    setPresetId(preset.id);
    setDevices(preset.devices);
    setLinks(preset.links);
    setFirewallRules(preset.firewallRules);
    setSelectedDeviceId(preset.devices[0]?.id || null);
    setAnimatedPackets([]);
    setAutoBlockedIps([]);
    setNotice(`Loaded topology: ${preset.name}`);
  };

  const handleResetLab = () => {
    const preset = LAB_PRESETS.find((p) => p.id === presetId) || ENTERPRISE_SOC_PRESET;
    setIsSimulating(false);
    setDevices(preset.devices);
    setLinks(preset.links);
    setFirewallRules(preset.firewallRules);
    setSelectedDeviceId(preset.devices[0]?.id || null);
    setAutoBlockedIps([]);
    setNotice(`Reset ${preset.name} to default state`);
  };

  const handleExportLab = () => {
    const payload: LabTopology = {
      id: presetId,
      name: LAB_PRESETS.find((p) => p.id === presetId)?.name || 'Custom Lab',
      subtitle: 'Exported NetSentinel Lab Topology',
      devices,
      links,
      firewallRules,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `netsentinel-${presetId}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setNotice('Exported topology configuration JSON');
  };

  const handleImportLab = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result)) as LabTopology;
        if (!Array.isArray(parsed.devices) || !Array.isArray(parsed.links)) {
          setNotice('Invalid topology JSON format');
          return;
        }
        setIsSimulating(false);
        setPresetId(parsed.id || 'custom-import');
        setDevices(parsed.devices);
        setLinks(parsed.links);
        setFirewallRules(Array.isArray(parsed.firewallRules) ? parsed.firewallRules : []);
        setSelectedDeviceId(parsed.devices[0]?.id || null);
        setNotice(`Imported topology: ${parsed.name || file.name}`);
      } catch {
        setNotice('Could not parse topology JSON file');
      }
    };
    reader.readAsText(file);
  };

  const handleMoveDevice = (id: string, x: number, y: number) => {
    setDevices((prev) => prev.map((d) => (d.id === id ? { ...d, x, y } : d)));
  };

  const handleAddDevice = (type: DeviceType) => {
    const offset = (devices.length % 6) * 28;
    const newDev = createNewDevice(type, devices.length, 240 + offset, 180 + offset);
    setDevices((prev) => [...prev, newDev]);
    setSelectedDeviceId(newDev.id);
    setNotice(`Added ${newDev.hostname} (${newDev.model})`);
  };

  const handleCreateLink = (
    sourceId: string,
    sourceIf: string,
    targetId: string,
    targetIf: string
  ) => {
    const duplicate = links.some(
      (l) =>
        (l.sourceId === sourceId && l.targetId === targetId) ||
        (l.sourceId === targetId && l.targetId === sourceId)
    );
    if (duplicate) {
      setNotice('Link already exists between these two devices');
      return;
    }
    const newLink: NetworkLink = {
      id: `lnk-${Date.now()}`,
      sourceId,
      sourceIf,
      targetId,
      targetIf,
      cableType: 'ethernet',
      bandwidth: '1Gbps',
    };
    setLinks((prev) => [...prev, newLink]);
    setNotice(`Wired ${sourceIf} ↔ ${targetIf}`);
  };

  const handleDeleteLink = (linkId: string) => {
    setLinks((prev) => prev.filter((l) => l.id !== linkId));
    setNotice('Disconnected link cable');
  };

  const handleUpdateDevice = (updated: NetworkDevice) => {
    setDevices((prev) => prev.map((d) => (d.id === updated.id ? updated : d)));
  };

  const handleDeleteDevice = (deviceId: string) => {
    setDevices((prev) => prev.filter((d) => d.id !== deviceId));
    setLinks((prev) => prev.filter((l) => l.sourceId !== deviceId && l.targetId !== deviceId));
    if (selectedDeviceId === deviceId) setSelectedDeviceId(null);
    setNotice('Removed device from lab');
  };

  const handleToggleInterface = (deviceId: string, ifId: string) => {
    setDevices((prev) =>
      prev.map((d) => {
        if (d.id !== deviceId) return d;
        return {
          ...d,
          interfaces: d.interfaces.map((i) => (i.id === ifId ? { ...i, up: !i.up } : i)),
        };
      })
    );
  };

  const handleToggleIsolate = (deviceId: string) => {
    setDevices((prev) =>
      prev.map((d) => (d.id === deviceId ? { ...d, isolated: !d.isolated } : d))
    );
  };

  const handleAddFirewallRule = (rule: FirewallRule) => {
    setFirewallRules((prev) => [...prev, rule]);
  };

  const handleToggleFirewallRule = (ruleId: string) => {
    setFirewallRules((prev) =>
      prev.map((r) => (r.id === ruleId ? { ...r, enabled: !r.enabled } : r))
    );
  };

  const handleDeleteFirewallRule = (ruleId: string) => {
    setFirewallRules((prev) => prev.filter((r) => r.id !== ruleId));
  };

  const handleUpdateIpsMode = (deviceId: string, mode: 'block' | 'detect') => {
    setDevices((prev) =>
      prev.map((d) => (d.id === deviceId ? { ...d, ipsMode: mode } : d))
    );
    setNotice(`IPS mode updated to ${mode.toUpperCase()}`);
  };

  const handleBlockSourceIpFromAlert = (sourceIp: string, alertId: string) => {
    quarantineSourceIp(sourceIp, `SOC Block ${sourceIp}`);
    setAlerts((prev) =>
      prev.map((a) =>
        a.id === alertId || a.sourceIp === sourceIp ? { ...a, status: 'Mitigated' } : a
      )
    );
    setNotice(`Added priority DENY rule for ${sourceIp} on perimeter firewall`);
  };

  const handleIsolateNodeFromAlert = (nodeId: string, alertId: string) => {
    setDevices((prev) =>
      prev.map((d) => (d.id === nodeId ? { ...d, isolated: true } : d))
    );
    setAlerts((prev) =>
      prev.map((a) => (a.id === alertId ? { ...a, status: 'Mitigated' } : a))
    );
    const node = devices.find((d) => d.id === nodeId);
    setNotice(`Isolated host ${node?.hostname || nodeId} from network`);
  };

  const handleUpdateAlertStatus = (alertId: string, status: AlertStatus) => {
    setAlerts((prev) => prev.map((a) => (a.id === alertId ? { ...a, status } : a)));
  };

  const selectedDevice = useMemo(
    () => devices.find((d) => d.id === selectedDeviceId) || null,
    [devices, selectedDeviceId]
  );

  const openAlertCount = useMemo(
    () => alerts.filter((a) => a.status !== 'Mitigated').length,
    [alerts]
  );

  return (
    <div className="h-screen w-screen flex flex-col bg-[#0B1120] text-slate-100 overflow-hidden">
      <TopBar
        activeView={activeView}
        onSelectView={setActiveView}
        isSimulating={isSimulating}
        onToggleSimulation={() => setIsSimulating((s) => !s)}
        openAlertCount={openAlertCount}
      />

      {activeView === 'topology' && (
        <main className="flex-1 flex flex-col lg:flex-row min-h-0 overflow-hidden">
          <TopologyCanvas
            devices={devices}
            links={links}
            selectedDeviceId={selectedDeviceId}
            onSelectDevice={setSelectedDeviceId}
            onMoveDevice={handleMoveDevice}
            onAddDevice={handleAddDevice}
            onCreateLink={handleCreateLink}
            onDeleteLink={handleDeleteLink}
            animatedPackets={animatedPackets}
            activeScenario={activeScenario}
            onChangeScenario={setActiveScenario}
            onSendBurst={handleSendBurst}
            presetId={presetId}
            onSelectPreset={handleSelectPreset}
            presets={LAB_PRESETS.map((p) => ({ id: p.id, name: p.name }))}
            onExportLab={handleExportLab}
            onImportLab={handleImportLab}
            onResetLab={handleResetLab}
          />

          {selectedDevice && (
            <DeviceInspector
              device={selectedDevice}
              devices={devices}
              links={links}
              firewallRules={firewallRules}
              onClose={() => setSelectedDeviceId(null)}
              onUpdateDevice={handleUpdateDevice}
              onDeleteDevice={handleDeleteDevice}
              onToggleInterface={handleToggleInterface}
              onToggleIsolate={handleToggleIsolate}
              onAddFirewallRule={handleAddFirewallRule}
              onToggleFirewallRule={handleToggleFirewallRule}
              onUpdateIpsMode={handleUpdateIpsMode}
              onTriggerCliPacket={(srcId, dstId, proto, port, payload, isThreat) => {
                dispatchSimulatedPacket({
                  sourceId: srcId,
                  targetId: dstId,
                  protocol: proto,
                  dstPort: port,
                  isThreat: Boolean(isThreat),
                  payloadSummary: payload,
                });
              }}
            />
          )}
        </main>
      )}

      {activeView === 'monitor' && (
        <main className="flex-1 flex flex-col min-h-0 overflow-hidden">
          <LiveMonitorDashboard
            transactions={transactions}
            timeSeries={timeSeries}
            guardConfig={guardConfig}
            onUpdateGuardConfig={setGuardConfig}
            autoBlockedIps={autoBlockedIps}
            onBlockIpManual={(ip) => {
              quarantineSourceIp(ip, `Manual Guard Quarantine ${ip}`);
              setNotice(`Quarantined ${ip} on perimeter firewall`);
            }}
            onUnblockIp={handleUnblockIp}
            onTriggerScenario={handleSendBurst}
          />
        </main>
      )}

      {activeView === 'soc' && (
        <main className="flex-1 flex flex-col min-h-0 overflow-hidden">
          <SocDashboard
            devices={devices}
            packets={packets}
            alerts={alerts}
            onBlockSourceIp={handleBlockSourceIpFromAlert}
            onIsolateNode={handleIsolateNodeFromAlert}
            onUpdateAlertStatus={handleUpdateAlertStatus}
            onInspectNodeInTopology={(nodeId) => {
              setSelectedDeviceId(nodeId);
              setActiveView('topology');
            }}
            onTriggerScenarioBurst={handleSendBurst}
          />
        </main>
      )}

      {activeView === 'pcap' && (
        <main className="flex-1 flex flex-col min-h-0 overflow-hidden">
          <PacketCaptureView
            packets={packets}
            devices={devices}
            onClearPackets={() => setPackets([])}
          />
        </main>
      )}

      {activeView === 'firewall' && (
        <main className="flex-1 flex flex-col min-h-0 overflow-hidden">
          <FirewallPolicyView
            devices={devices}
            rules={firewallRules}
            onAddRule={handleAddFirewallRule}
            onToggleRule={handleToggleFirewallRule}
            onDeleteRule={handleDeleteFirewallRule}
            onUpdateIpsMode={handleUpdateIpsMode}
          />
        </main>
      )}

      {/* Transient Action Feedback Toast */}
      {notice && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-4 right-4 z-50 px-4 py-2.5 bg-[#0F172A] border border-sky-500/60 rounded-md text-xs font-medium text-slate-100 shadow-lg"
        >
          {notice}
        </div>
      )}
    </div>
  );
}
