export type DeviceType =
  | 'router'
  | 'firewall'
  | 'switch'
  | 'server'
  | 'workstation'
  | 'siem'
  | 'attacker';

export type SecurityZone = 'WAN' | 'DMZ' | 'LAN' | 'SOC' | 'CORE';

export interface NetworkInterface {
  id: string;
  name: string;
  ip: string;
  mask: string;
  mac: string;
  zone: SecurityZone;
  up: boolean;
  vlan?: number;
}

export interface StaticRoute {
  network: string;
  mask: string;
  nextHop: string;
  interfaceName: string;
}

export interface FirewallRule {
  id: string;
  order: number;
  name: string;
  action: 'ALLOW' | 'DENY' | 'ALERT';
  protocol: 'ANY' | 'TCP' | 'UDP' | 'ICMP' | 'HTTP' | 'HTTPS' | 'SSH' | 'DNS' | 'SYSLOG';
  sourceIp: string;
  destIp: string;
  destPort: string;
  enabled: boolean;
  hits: number;
}

export interface NetworkDevice {
  id: string;
  hostname: string;
  type: DeviceType;
  vendor: string;
  model: string;
  osVersion: string;
  zone: SecurityZone;
  x: number;
  y: number;
  interfaces: NetworkInterface[];
  routes: StaticRoute[];
  ipsMode?: 'block' | 'detect';
  isolated?: boolean;
}

export interface NetworkLink {
  id: string;
  sourceId: string;
  sourceIf: string;
  targetId: string;
  targetIf: string;
  cableType: 'ethernet' | 'fiber' | 'serial';
  bandwidth: string;
}

export type PacketProtocol =
  | 'ICMP'
  | 'HTTPS'
  | 'HTTP'
  | 'SSH'
  | 'DNS'
  | 'SYSLOG'
  | 'NMAP_SCAN'
  | 'SYN_FLOOD'
  | 'LATERAL_SMB';

export type PacketVerdict = 'ALLOWED' | 'BLOCKED' | 'ALERT' | 'NO_ROUTE';

export interface PacketRecord {
  id: string;
  frameNumber: number;
  timestamp: string;
  protocol: PacketProtocol;
  sourceId: string;
  targetId: string;
  sourceName: string;
  targetName: string;
  sourceIp: string;
  destIp: string;
  srcPort: number;
  dstPort: number;
  verdict: PacketVerdict;
  blockedAtNodeId?: string;
  blockedAtName?: string;
  matchedRuleName?: string;
  path: string[];
  ttl: number;
  bytes: number;
  payloadSummary: string;
  isThreat: boolean;
}

export interface AnimatedPacket {
  id: string;
  protocol: PacketProtocol;
  verdict: PacketVerdict;
  path: string[];
  stopIndex: number; // index in path where packet stops (if blocked, stops at firewall)
  createdAt: number;
  durationMs: number;
  isThreat: boolean;
}

export type AlertSeverity = 'Critical' | 'High' | 'Medium' | 'Low';
export type AlertStatus = 'Open' | 'Investigating' | 'Mitigated';

export interface SecurityAlert {
  id: string;
  timestamp: string;
  severity: AlertSeverity;
  status: AlertStatus;
  title: string;
  description: string;
  mitreId: string;
  mitreTactic: string;
  sourceIp: string;
  targetIp: string;
  sourceNodeId?: string;
  targetNodeId?: string;
  sensorNodeId: string;
  sensorName: string;
  signature: string;
  eventCount: number;
}

export type TrafficScenario =
  | 'baseline'
  | 'port_scan'
  | 'syn_flood'
  | 'ssh_bruteforce'
  | 'lateral_movement'
  | 'seq_break_attack'
  | 'tx_spike';

export type TransactionType =
  | 'AUTH_SESSION'
  | 'API_TRANSFER'
  | 'DB_COMMIT'
  | 'TLS_HANDSHAKE'
  | 'SEQ_PROBE'
  | 'BURST_FLOOD';

export type SequenceStatus = 'VALID' | 'SEQUENCE_BREAK' | 'REPLAY' | 'OUT_OF_ORDER';

export type TransactionVerdict =
  | 'ALLOWED'
  | 'BLOCKED_SPIKE'
  | 'BLOCKED_POLICY'
  | 'FLAGGED_SEQ_BREAK';

export interface TransactionRecord {
  id: string;
  timestamp: string;
  sourceId: string;
  sourceName: string;
  sourceIp: string;
  targetId: string;
  targetName: string;
  destIp: string;
  txType: TransactionType;
  txSeq: number;
  expectedSeq: number;
  sequenceGap: number;
  sequenceStatus: SequenceStatus;
  bytes: number;
  latencyMs: number;
  rateInWindow: number;
  verdict: TransactionVerdict;
  anomalyReason?: string;
}

export interface AnomalyGuardConfig {
  spikeThresholdCount: number; // max transactions per 5-second rolling window per source
  maxBytesPerTx: number;
  autoBlockSpikes: boolean;
  detectSequenceBreaks: boolean;
  autoBlockSequenceBreaks: boolean;
}

export interface TimeSeriesPoint {
  timeLabel: string;
  allowed: number;
  seqBreaks: number;
  blockedSpikes: number;
  totalTps: number;
}

export interface LabTopology {
  id: string;
  name: string;
  subtitle: string;
  devices: NetworkDevice[];
  links: NetworkLink[];
  firewallRules: FirewallRule[];
}

export type WorkspaceView = 'topology' | 'monitor' | 'soc' | 'pcap' | 'firewall';

export interface CliLine {
  id: string;
  kind: 'prompt' | 'output' | 'error' | 'success';
  text: string;
}
