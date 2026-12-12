import {
  AnomalyGuardConfig,
  DeviceType,
  FirewallRule,
  NetworkDevice,
  NetworkLink,
  PacketProtocol,
  PacketRecord,
  PacketVerdict,
  SecurityAlert,
  SecurityZone,
  SequenceStatus,
  TrafficScenario,
  TransactionRecord,
  TransactionType,
  TransactionVerdict,
} from '../types/network';

export function getPrimaryIp(device: NetworkDevice): string {
  const withIp = device.interfaces.find((i) => i.ip && i.ip.trim().length > 0);
  return withIp ? withIp.ip : 'Unassigned';
}

export function findDeviceByIp(devices: NetworkDevice[], ip: string): NetworkDevice | undefined {
  return devices.find((d) => d.interfaces.some((iface) => iface.ip === ip));
}

export function ipMatchesCidrOrExact(ip: string, rulePattern: string): boolean {
  if (!rulePattern || rulePattern.toUpperCase() === 'ANY') return true;
  if (ip === rulePattern) return true;
  if (rulePattern.includes('/')) {
    const [net, prefixStr] = rulePattern.split('/');
    const prefix = Number(prefixStr);
    if (Number.isNaN(prefix)) return false;
    const ipNum = ipToInt(ip);
    const netNum = ipToInt(net);
    if (ipNum === null || netNum === null) return false;
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    return (ipNum & mask) === (netNum & mask);
  }
  return false;
}

function ipToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let res = 0;
  for (const part of parts) {
    const n = Number(part);
    if (Number.isNaN(n) || n < 0 || n > 255) return null;
    res = (res << 8) | n;
  }
  return res >>> 0;
}

/**
 * Computes shortest path across active links and active interfaces between two devices.
 */
export function findNetworkPath(
  sourceId: string,
  targetId: string,
  devices: NetworkDevice[],
  links: NetworkLink[]
): { reachable: boolean; path: string[]; reason?: string } {
  if (sourceId === targetId) {
    return { reachable: true, path: [sourceId] };
  }

  const deviceMap = new Map(devices.map((d) => [d.id, d]));
  const srcDevice = deviceMap.get(sourceId);
  const dstDevice = deviceMap.get(targetId);

  if (!srcDevice || !dstDevice) {
    return { reachable: false, path: [], reason: 'Endpoint missing from topology' };
  }
  if (srcDevice.isolated) {
    return { reachable: false, path: [sourceId], reason: `${srcDevice.hostname} is isolated by SOC` };
  }
  if (dstDevice.isolated) {
    return { reachable: false, path: [sourceId], reason: `${dstDevice.hostname} is isolated by SOC` };
  }

  // Adjacency list only via links whose both endpoint interfaces are UP
  const adj = new Map<string, string[]>();
  for (const d of devices) adj.set(d.id, []);

  for (const link of links) {
    const a = deviceMap.get(link.sourceId);
    const b = deviceMap.get(link.targetId);
    if (!a || !b) continue;
    if (a.isolated || b.isolated) continue;

    const aIf = a.interfaces.find((i) => i.name === link.sourceIf);
    const bIf = b.interfaces.find((i) => i.name === link.targetIf);
    if (!aIf?.up || !bIf?.up) continue;

    adj.get(a.id)?.push(b.id);
    adj.get(b.id)?.push(a.id);
  }

  const queue: string[][] = [[sourceId]];
  const visited = new Set<string>([sourceId]);

  while (queue.length > 0) {
    const currentPath = queue.shift()!;
    const last = currentPath[currentPath.length - 1];
    if (last === targetId) {
      return { reachable: true, path: currentPath };
    }
    const neighbors = adj.get(last) || [];
    for (const next of neighbors) {
      if (!visited.has(next)) {
        visited.add(next);
        queue.push([...currentPath, next]);
      }
    }
  }

  return {
    reachable: false,
    path: [sourceId],
    reason: 'No active L2/L3 path (link disconnected or interface shutdown)',
  };
}

export interface FirewallEvalResult {
  verdict: PacketVerdict;
  matchedRule?: FirewallRule;
  blockedAtNodeId?: string;
}

export function evaluateFirewallAlongPath(
  path: string[],
  devices: NetworkDevice[],
  rules: FirewallRule[],
  protocol: PacketProtocol,
  sourceIp: string,
  destIp: string,
  dstPort: number,
  isThreat: boolean
): FirewallEvalResult {
  const deviceMap = new Map(devices.map((d) => [d.id, d]));
  const firewallInPath = path.map((id) => deviceMap.get(id)).find((d) => d?.type === 'firewall');

  if (!firewallInPath) {
    return { verdict: isThreat ? 'ALERT' : 'ALLOWED' };
  }

  // Check IPS auto-block for overt threats when firewall ipsMode === 'block'
  if (isThreat && firewallInPath.ipsMode === 'block') {
    return {
      verdict: 'BLOCKED',
      blockedAtNodeId: firewallInPath.id,
      matchedRule: {
        id: 'ips-inline',
        order: 0,
        name: 'IPS Inline Threat Prevention',
        action: 'DENY',
        protocol: 'ANY',
        sourceIp: sourceIp,
        destIp: destIp,
        destPort: String(dstPort),
        enabled: true,
        hits: 1,
      },
    };
  }

  const sortedRules = [...rules]
    .filter((r) => r.enabled)
    .sort((a, b) => a.order - b.order);

  const normalizedProto =
    protocol === 'NMAP_SCAN' || protocol === 'SYN_FLOOD' || protocol === 'LATERAL_SMB'
      ? 'TCP'
      : protocol;

  for (const rule of sortedRules) {
    const protoMatch =
      rule.protocol === 'ANY' ||
      rule.protocol === normalizedProto ||
      (rule.protocol === 'TCP' &&
        (protocol === 'HTTP' ||
          protocol === 'HTTPS' ||
          protocol === 'SSH' ||
          protocol === 'NMAP_SCAN' ||
          protocol === 'SYN_FLOOD' ||
          protocol === 'LATERAL_SMB'));

    const srcMatch = ipMatchesCidrOrExact(sourceIp, rule.sourceIp);
    const dstMatch = ipMatchesCidrOrExact(destIp, rule.destIp);
    const portMatch =
      rule.destPort.toUpperCase() === 'ANY' || rule.destPort === String(dstPort);

    if (protoMatch && srcMatch && dstMatch && portMatch) {
      if (rule.action === 'DENY') {
        return {
          verdict: 'BLOCKED',
          matchedRule: rule,
          blockedAtNodeId: firewallInPath.id,
        };
      }
      if (rule.action === 'ALERT' || isThreat) {
        return {
          verdict: 'ALERT',
          matchedRule: rule,
        };
      }
      return {
        verdict: 'ALLOWED',
        matchedRule: rule,
      };
    }
  }

  return {
    verdict: isThreat ? 'ALERT' : 'ALLOWED',
  };
}

export function formatTimeNow(): string {
  const d = new Date();
  return d.toTimeString().slice(0, 8);
}

export interface SimulatedTransmission {
  packet: PacketRecord;
  stopIndex: number;
  matchedRuleId?: string;
  generatedAlert?: SecurityAlert;
}

export function simulatePacketTransmission(opts: {
  frameNumber: number;
  sourceId: string;
  targetId: string;
  protocol: PacketProtocol;
  dstPort: number;
  isThreat: boolean;
  payloadSummary: string;
  devices: NetworkDevice[];
  links: NetworkLink[];
  firewallRules: FirewallRule[];
}): SimulatedTransmission | null {
  const {
    frameNumber,
    sourceId,
    targetId,
    protocol,
    dstPort,
    isThreat,
    payloadSummary,
    devices,
    links,
    firewallRules,
  } = opts;

  const src = devices.find((d) => d.id === sourceId);
  const dst = devices.find((d) => d.id === targetId);
  if (!src || !dst) return null;

  const sourceIp = getPrimaryIp(src);
  const destIp = getPrimaryIp(dst);
  const pathResult = findNetworkPath(sourceId, targetId, devices, links);
  const timestamp = formatTimeNow();

  if (!pathResult.reachable) {
    const packet: PacketRecord = {
      id: `pkt-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      frameNumber,
      timestamp,
      protocol,
      sourceId,
      targetId,
      sourceName: src.hostname,
      targetName: dst.hostname,
      sourceIp,
      destIp,
      srcPort: 49152 + Math.floor(Math.random() * 15000),
      dstPort,
      verdict: 'NO_ROUTE',
      path: [sourceId],
      ttl: 64,
      bytes: 64,
      payloadSummary: `${payloadSummary} (${pathResult.reason || 'Unreachable'})`,
      isThreat,
    };
    return { packet, stopIndex: 0 };
  }

  const evalRes = evaluateFirewallAlongPath(
    pathResult.path,
    devices,
    firewallRules,
    protocol,
    sourceIp,
    destIp,
    dstPort,
    isThreat
  );

  const blockedIdx = evalRes.blockedAtNodeId
    ? pathResult.path.indexOf(evalRes.blockedAtNodeId)
    : -1;
  const stopIndex = blockedIdx >= 0 ? blockedIdx : pathResult.path.length - 1;
  const blockedNode = evalRes.blockedAtNodeId
    ? devices.find((d) => d.id === evalRes.blockedAtNodeId)
    : undefined;

  const packet: PacketRecord = {
    id: `pkt-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    frameNumber,
    timestamp,
    protocol,
    sourceId,
    targetId,
    sourceName: src.hostname,
    targetName: dst.hostname,
    sourceIp,
    destIp,
    srcPort: 49152 + Math.floor(Math.random() * 15000),
    dstPort,
    verdict: evalRes.verdict,
    blockedAtNodeId: evalRes.blockedAtNodeId,
    blockedAtName: blockedNode?.hostname,
    matchedRuleName: evalRes.matchedRule?.name,
    path: pathResult.path,
    ttl: Math.max(1, 64 - (pathResult.path.length - 1)),
    bytes:
      protocol === 'HTTPS'
        ? 1380
        : protocol === 'SYN_FLOOD'
          ? 60
          : protocol === 'SYSLOG'
            ? 312
            : 74,
    payloadSummary,
    isThreat,
  };

  let generatedAlert: SecurityAlert | undefined;
  const siemNode = devices.find((d) => d.type === 'siem');
  const sensorNode = blockedNode || siemNode || src;

  if (isThreat || evalRes.verdict === 'ALERT') {
    const alertMeta = buildAlertMetadata(
      protocol,
      evalRes.verdict,
      sourceIp,
      destIp,
      dstPort,
      src.id,
      dst.id,
      sensorNode.id,
      sensorNode.hostname,
      timestamp
    );
    generatedAlert = alertMeta;
  }

  return {
    packet,
    stopIndex,
    matchedRuleId: evalRes.matchedRule?.id,
    generatedAlert,
  };
}

function buildAlertMetadata(
  protocol: PacketProtocol,
  verdict: PacketVerdict,
  sourceIp: string,
  targetIp: string,
  dstPort: number,
  sourceNodeId: string,
  targetNodeId: string,
  sensorNodeId: string,
  sensorName: string,
  timestamp: string
): SecurityAlert {
  const blockedNote =
    verdict === 'BLOCKED' ? ' (Blocked at Perimeter)' : ' (Forwarded — Requires Triage)';

  if (protocol === 'NMAP_SCAN') {
    return {
      id: `alt-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
      timestamp,
      severity: verdict === 'BLOCKED' ? 'Medium' : 'High',
      status: verdict === 'BLOCKED' ? 'Mitigated' : 'Open',
      title: `TCP Port Enumeration Scan${blockedNote}`,
      description: `Sequential SYN probes from ${sourceIp} targeting ${targetIp}:${dstPort}.`,
      mitreId: 'T1046',
      mitreTactic: 'Discovery',
      sourceIp,
      targetIp,
      sourceNodeId,
      targetNodeId,
      sensorNodeId,
      sensorName,
      signature: 'SURICATA Nmap TCP SYN Scan Detected',
      eventCount: 1,
    };
  }

  if (protocol === 'SYN_FLOOD') {
    return {
      id: `alt-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
      timestamp,
      severity: 'Critical',
      status: verdict === 'BLOCKED' ? 'Mitigated' : 'Open',
      title: `High-Rate TCP SYN Flood DoS${blockedNote}`,
      description: `Half-open TCP SYN burst from ${sourceIp} overwhelming ${targetIp}:${dstPort}.`,
      mitreId: 'T1498',
      mitreTactic: 'Impact',
      sourceIp,
      targetIp,
      sourceNodeId,
      targetNodeId,
      sensorNodeId,
      sensorName,
      signature: 'ET DOS Excessive TCP SYN Flood Inbound',
      eventCount: 1,
    };
  }

  if (protocol === 'LATERAL_SMB') {
    return {
      id: `alt-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
      timestamp,
      severity: 'Critical',
      status: verdict === 'BLOCKED' ? 'Mitigated' : 'Open',
      title: `Internal SMB Lateral Movement Probe${blockedNote}`,
      description: `Unusual SMB port 445 connection from ${sourceIp} toward ${targetIp}.`,
      mitreId: 'T1021.002',
      mitreTactic: 'Lateral Movement',
      sourceIp,
      targetIp,
      sourceNodeId,
      targetNodeId,
      sensorNodeId,
      sensorName,
      signature: 'WAZUH Lateral SMB/445 Connection Anomaly',
      eventCount: 1,
    };
  }

  return {
    id: `alt-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
    timestamp,
    severity: verdict === 'BLOCKED' ? 'Medium' : 'High',
    status: verdict === 'BLOCKED' ? 'Mitigated' : 'Open',
    title: `SSH Brute-Force Credential Probe${blockedNote}`,
    description: `Repeated SSH auth handshake attempts from ${sourceIp} to ${targetIp}:22.`,
    mitreId: 'T1110',
    mitreTactic: 'Credential Access',
    sourceIp,
    targetIp,
    sourceNodeId,
    targetNodeId,
    sensorNodeId,
    sensorName,
    signature: 'ET SCAN Potential SSH Brute Force',
    eventCount: 1,
  };
}

/**
 * Picks a realistic packet based on the active traffic scenario.
 */
export function pickScenarioPacketSpec(
  scenario: TrafficScenario,
  devices: NetworkDevice[]
): {
  sourceId: string;
  targetId: string;
  protocol: PacketProtocol;
  dstPort: number;
  isThreat: boolean;
  payloadSummary: string;
} | null {
  if (devices.length < 2) return null;

  const attacker = devices.find((d) => d.type === 'attacker');
  const webServer = devices.find((d) => d.type === 'server');
  const siem = devices.find((d) => d.type === 'siem');
  const workstations = devices.filter((d) => d.type === 'workstation');
  const routers = devices.filter((d) => d.type === 'router');
  const fw = devices.find((d) => d.type === 'firewall');

  const pick = <T,>(arr: T[]): T | undefined =>
    arr.length ? arr[Math.floor(Math.random() * arr.length)] : undefined;

  if (scenario === 'port_scan' && attacker && (webServer || fw)) {
    const ports = [21, 22, 23, 80, 443, 3389, 8080];
    const p = ports[Math.floor(Math.random() * ports.length)];
    const target = webServer || fw!;
    return {
      sourceId: attacker.id,
      targetId: target.id,
      protocol: 'NMAP_SCAN',
      dstPort: p,
      isThreat: true,
      payloadSummary: `TCP [SYN] Seq=0 Win=1024 Len=0 (Port Scan :${p})`,
    };
  }

  if (scenario === 'syn_flood' && attacker && (webServer || fw)) {
    const target = webServer || fw!;
    return {
      sourceId: attacker.id,
      targetId: target.id,
      protocol: 'SYN_FLOOD',
      dstPort: 443,
      isThreat: true,
      payloadSummary: `TCP [SYN] Flood Burst (Window=64240, Spoofed Rate)`,
    };
  }

  if (scenario === 'ssh_bruteforce' && attacker && (webServer || routers[0])) {
    const target = webServer || routers[0];
    return {
      sourceId: attacker.id,
      targetId: target.id,
      protocol: 'SSH',
      dstPort: 22,
      isThreat: true,
      payloadSummary: `SSH-2.0 Client: Auth password attempt root@${target.hostname}`,
    };
  }

  if (scenario === 'lateral_movement' && workstations.length > 0 && (siem || webServer)) {
    const src = workstations[0];
    const target = siem || webServer!;
    return {
      sourceId: src.id,
      targetId: target.id,
      protocol: 'LATERAL_SMB',
      dstPort: 445,
      isThreat: true,
      payloadSummary: `SMB2 Negotiate Protocol Request \\\\${getPrimaryIp(target)}\\ADMIN$`,
    };
  }

  if (scenario === 'seq_break_attack' && (attacker || workstations[0]) && (webServer || fw)) {
    const src = attacker || workstations[0];
    const target = webServer || fw!;
    return {
      sourceId: src.id,
      targetId: target.id,
      protocol: 'HTTPS',
      dstPort: 443,
      isThreat: true,
      payloadSummary: `TLS/App Session Seq Anomaly (Out-of-Order / Replay Frame)`,
    };
  }

  if (scenario === 'tx_spike' && (attacker || workstations[0]) && (webServer || fw)) {
    const src = attacker || workstations[0];
    const target = webServer || fw!;
    return {
      sourceId: src.id,
      targetId: target.id,
      protocol: 'HTTPS',
      dstPort: 443,
      isThreat: true,
      payloadSummary: `High-Volume API Transaction Burst (Abnormal Rate Spike)`,
    };
  }

  // Baseline legitimate traffic
  const roll = Math.random();
  if (roll < 0.4 && workstations.length > 0 && webServer) {
    const src = pick(workstations)!;
    return {
      sourceId: src.id,
      targetId: webServer.id,
      protocol: 'HTTPS',
      dstPort: 443,
      isThreat: false,
      payloadSummary: `TLSv1.3 Application Data GET /api/v1/health`,
    };
  }
  if (roll < 0.75 && (fw || routers[0]) && siem) {
    const src = fw || routers[0];
    return {
      sourceId: src.id,
      targetId: siem.id,
      protocol: 'SYSLOG',
      dstPort: 514,
      isThreat: false,
      payloadSummary: `RFC5424 <134> ${src.hostname} %SEC-6-IPACCESSLOGP`,
    };
  }
  if (workstations.length >= 2) {
    return {
      sourceId: workstations[1].id,
      targetId: (routers[1] || routers[0] || webServer)!.id,
      protocol: 'SSH',
      dstPort: 22,
      isThreat: false,
      payloadSummary: `SSH-2.0 Encrypted Management Session`,
    };
  }

  // Fallback between any two devices with IPs
  const withIp = devices.filter((d) => getPrimaryIp(d) !== 'Unassigned');
  if (withIp.length >= 2) {
    return {
      sourceId: withIp[0].id,
      targetId: withIp[withIp.length - 1].id,
      protocol: 'ICMP',
      dstPort: 0,
      isThreat: false,
      payloadSummary: `ICMP Echo (ping) id=0x04a1 seq=1 ttl=64`,
    };
  }
  return null;
}

export interface CliExecutionContext {
  device: NetworkDevice;
  devices: NetworkDevice[];
  links: NetworkLink[];
  firewallRules: FirewallRule[];
  configMode: boolean;
  activeIfName: string | null;
}

export interface CliExecutionResult {
  lines: { kind: 'output' | 'error' | 'success'; text: string }[];
  nextConfigMode: boolean;
  nextActiveIfName: string | null;
  updatedDevice?: NetworkDevice;
  newFirewallRule?: FirewallRule;
  updatedIpsMode?: 'block' | 'detect';
  triggerPing?: { targetId: string; protocol: PacketProtocol; dstPort: number; payload: string; isThreat?: boolean };
}

export function executeDeviceCliCommand(
  rawCmd: string,
  ctx: CliExecutionContext
): CliExecutionResult {
  const cmd = rawCmd.trim();
  const lower = cmd.toLowerCase();
  const { device, devices, links, firewallRules, configMode, activeIfName } = ctx;

  const ok = (text: string) => ({ kind: 'output' as const, text });
  const good = (text: string) => ({ kind: 'success' as const, text });
  const err = (text: string) => ({ kind: 'error' as const, text });

  const baseState = {
    nextConfigMode: configMode,
    nextActiveIfName: activeIfName,
  };

  if (!cmd) {
    return { ...baseState, lines: [] };
  }

  if (lower === 'help' || lower === '?') {
    if (device.type === 'router' || device.type === 'switch') {
      return {
        ...baseState,
        lines: [
          ok('Available Cisco IOS Commands:'),
          ok('  show ip interface brief    Display interface status & IP addresses'),
          ok('  show running-config        Display active device configuration'),
          ok('  show ip route              Display IPv4 routing table'),
          ok('  show cdp neighbors         Display directly connected peers'),
          ok('  ping <ip>                  Send ICMP echo across live topology'),
          ok('  traceroute <ip>            Trace hop-by-hop L3 path'),
          ok('  configure terminal         Enter global configuration mode'),
          ok('  interface <name>           Select interface (in config mode)'),
          ok('  ip address <ip> <mask>     Assign IPv4 address (in interface mode)'),
          ok('  shutdown / no shutdown     Disable or enable selected interface'),
          ok('  hostname <name>            Rename device hostname (in config mode)'),
          ok('  exit                       Exit current configuration level'),
        ],
      };
    }
    if (device.type === 'firewall') {
      return {
        ...baseState,
        lines: [
          ok('Available NGFW / Firepower Commands:'),
          ok('  show rules                 List active firewall ACL policies'),
          ok('  show interfaces            Display firewall security zones & IPs'),
          ok('  set ips block | detect     Toggle inline IPS prevention mode'),
          ok('  block <ip>                 Add immediate DENY rule for source IP'),
          ok('  ping <ip>                  Send ICMP probe from firewall'),
        ],
      };
    }
    return {
      ...baseState,
      lines: [
        ok('Available Endpoint / Linux Commands:'),
        ok('  ip addr | ifconfig         Show network interfaces & MACs'),
        ok('  route -n                   Show kernel IP routing table'),
        ok('  ping <ip>                  Send ICMP Echo through network topology'),
        ok('  traceroute <ip>            Trace path to destination host'),
        ok('  curl https://<ip>          Send HTTPS request to target server'),
        ok('  nmap <ip>                  Run TCP port scan (triggers IDS/SOC)'),
      ],
    };
  }

  // Ping command (all devices)
  if (lower.startsWith('ping ')) {
    const targetIp = cmd.slice(5).trim();
    const targetDev = findDeviceByIp(devices, targetIp);
    if (!targetDev) {
      return {
        ...baseState,
        lines: [
          ok(`Type escape sequence to abort.`),
          ok(`Sending 5, 100-byte ICMP Echos to ${targetIp}, timeout is 2 seconds:`),
          err(`.....`),
          err(`Success rate is 0 percent (0/5) — host ${targetIp} not found in lab.`),
        ],
      };
    }

    const pathRes = findNetworkPath(device.id, targetDev.id, devices, links);
    if (!pathRes.reachable) {
      return {
        ...baseState,
        lines: [
          ok(`Sending 5, 100-byte ICMP Echos to ${targetIp} (${targetDev.hostname}):`),
          err(`U.U.U — ${pathRes.reason || 'Destination Host Unreachable'}`),
          err(`Success rate is 0 percent (0/5)`),
        ],
        triggerPing: {
          targetId: targetDev.id,
          protocol: 'ICMP',
          dstPort: 0,
          payload: `ICMP Echo Request -> ${targetIp}`,
        },
      };
    }

    const fwEval = evaluateFirewallAlongPath(
      pathRes.path,
      devices,
      firewallRules,
      'ICMP',
      getPrimaryIp(device),
      targetIp,
      0,
      false
    );

    if (fwEval.verdict === 'BLOCKED') {
      const blocker = devices.find((d) => d.id === fwEval.blockedAtNodeId);
      return {
        ...baseState,
        lines: [
          ok(`Sending 5, 100-byte ICMP Echos to ${targetIp} (${targetDev.hostname}):`),
          err(`.....`),
          err(
            `Packet dropped at ${blocker?.hostname || 'Firewall'} by policy: ${fwEval.matchedRule?.name || 'Implicit Deny'}`
          ),
        ],
        triggerPing: {
          targetId: targetDev.id,
          protocol: 'ICMP',
          dstPort: 0,
          payload: `ICMP Echo Request -> ${targetIp}`,
        },
      };
    }

    const rtt = 2 + pathRes.path.length * 2;
    return {
      ...baseState,
      lines: [
        ok(`Type escape sequence to abort.`),
        ok(`Sending 5, 100-byte ICMP Echos to ${targetIp} (${targetDev.hostname}):`),
        good(`!!!!!`),
        good(`Success rate is 100 percent (5/5), round-trip min/avg/max = ${rtt}/${rtt + 1}/${rtt + 3} ms`),
      ],
      triggerPing: {
        targetId: targetDev.id,
        protocol: 'ICMP',
        dstPort: 0,
        payload: `ICMP Echo Request -> ${targetIp}`,
      },
    };
  }

  // Traceroute
  if (lower.startsWith('traceroute ')) {
    const targetIp = cmd.slice(11).trim();
    const targetDev = findDeviceByIp(devices, targetIp);
    if (!targetDev) {
      return {
        ...baseState,
        lines: [err(`Unable to resolve ${targetIp} in lab topology.`)],
      };
    }
    const pathRes = findNetworkPath(device.id, targetDev.id, devices, links);
    if (!pathRes.reachable) {
      return {
        ...baseState,
        lines: [err(`Traceroute failed: ${pathRes.reason}`)],
      };
    }
    const hopLines = pathRes.path.slice(1).map((nodeId, idx) => {
      const hop = devices.find((d) => d.id === nodeId);
      return ok(`  ${idx + 1}  ${hop ? getPrimaryIp(hop) : '*'} (${hop?.hostname || 'unknown'})  ${(idx + 1) * 2} ms`);
    });
    return {
      ...baseState,
      lines: [ok(`Tracing the route to ${targetIp} (${targetDev.hostname}):`), ...hopLines],
    };
  }

  // Firewall commands
  if (device.type === 'firewall') {
    if (lower === 'show rules' || lower === 'show access-lists') {
      const rows = firewallRules
        .slice()
        .sort((a, b) => a.order - b.order)
        .map((r) =>
          ok(
            `  [${r.order}] ${r.enabled ? 'ON ' : 'OFF'} ${r.action.padEnd(5)} ${r.protocol.padEnd(6)} ${r.sourceIp.padEnd(15)} -> ${r.destIp.padEnd(14)} :${r.destPort.padEnd(4)} (${r.hits} hits) ${r.name}`
          )
        );
      return {
        ...baseState,
        lines: [
          ok(`IPS Prevention Mode: ${(device.ipsMode || 'detect').toUpperCase()}`),
          ok(`Active Policy Rules (${firewallRules.length}):`),
          ...rows,
        ],
      };
    }
    if (lower === 'set ips block' || lower === 'set ips detect') {
      const mode = lower.endsWith('block') ? 'block' : 'detect';
      return {
        ...baseState,
        updatedIpsMode: mode,
        lines: [good(`NGFW IPS inline mode updated to: ${mode.toUpperCase()}`)],
      };
    }
    if (lower.startsWith('block ')) {
      const ipToBlock = cmd.slice(6).trim();
      const newRule: FirewallRule = {
        id: `acl-cli-${Date.now()}`,
        order: 5,
        name: `CLI Block ${ipToBlock}`,
        action: 'DENY',
        protocol: 'ANY',
        sourceIp: ipToBlock,
        destIp: 'ANY',
        destPort: 'ANY',
        enabled: true,
        hits: 0,
      };
      return {
        ...baseState,
        newFirewallRule: newRule,
        lines: [good(`Inserted priority rule [5]: DENY ANY from ${ipToBlock} -> ANY`)],
      };
    }
  }

  // Cisco IOS show commands
  if (lower === 'show ip interface brief' || lower === 'show interfaces' || lower === 'ip addr' || lower === 'ifconfig') {
    const header = ok('Interface              IP-Address      Mask             Zone   Status');
    const rows = device.interfaces.map((i) =>
      ok(
        `${i.name.padEnd(22)} ${(i.ip || 'unassigned').padEnd(15)} ${(i.mask || '-').padEnd(16)} ${i.zone.padEnd(6)} ${i.up ? 'up/up' : 'administratively down'}`
      )
    );
    return { ...baseState, lines: [header, ...rows] };
  }

  if (lower === 'show ip route' || lower === 'route -n') {
    const connected = device.interfaces
      .filter((i) => i.ip)
      .map((i) => ok(`C    ${i.ip} (${i.mask}) is directly connected, ${i.name}`));
    const statics = device.routes.map((r) =>
      ok(`S*   ${r.network} ${r.mask} via ${r.nextHop}, ${r.interfaceName}`)
    );
    return {
      ...baseState,
      lines: [
        ok(`Codes: C - connected, S - static`),
        ...connected,
        ...statics,
      ],
    };
  }

  if (lower === 'show cdp neighbors') {
    const peerLinks = links.filter((l) => l.sourceId === device.id || l.targetId === device.id);
    if (peerLinks.length === 0) {
      return { ...baseState, lines: [ok('No CDP neighbors discovered.')] };
    }
    const rows = peerLinks.map((l) => {
      const isSrc = l.sourceId === device.id;
      const peer = devices.find((d) => d.id === (isSrc ? l.targetId : l.sourceId));
      const localIf = isSrc ? l.sourceIf : l.targetIf;
      const remoteIf = isSrc ? l.targetIf : l.sourceIf;
      return ok(
        `${(peer?.hostname || 'Unknown').padEnd(18)} ${localIf.padEnd(12)} ${l.bandwidth.padEnd(10)} ${peer?.model || ''} (${remoteIf})`
      );
    });
    return {
      ...baseState,
      lines: [ok('Device ID          Local Intrfce  Speed      Platform (Port ID)'), ...rows],
    };
  }

  if (lower === 'show running-config') {
    const ifBlocks = device.interfaces.flatMap((i) => [
      ok(`interface ${i.name}`),
      ok(i.ip ? ` ip address ${i.ip} ${i.mask}` : ` no ip address`),
      ok(i.up ? ` no shutdown` : ` shutdown`),
      ok(`!`),
    ]);
    return {
      ...baseState,
      lines: [
        ok(`Building configuration...`),
        ok(`!`),
        ok(`hostname ${device.hostname}`),
        ok(`!`),
        ...ifBlocks,
        ok(`end`),
      ],
    };
  }

  // Linux host commands: curl & nmap
  if (lower.startsWith('curl ')) {
    const rawTarget = cmd.slice(5).trim().replace(/^https?:\/\//, '').split('/')[0];
    const targetDev = findDeviceByIp(devices, rawTarget);
    if (!targetDev) {
      return { ...baseState, lines: [err(`curl: (6) Could not resolve host: ${rawTarget}`)] };
    }
    const pathRes = findNetworkPath(device.id, targetDev.id, devices, links);
    if (!pathRes.reachable) {
      return { ...baseState, lines: [err(`curl: (7) Failed to connect to ${rawTarget}: ${pathRes.reason}`)] };
    }
    const fwEval = evaluateFirewallAlongPath(
      pathRes.path,
      devices,
      firewallRules,
      'HTTPS',
      getPrimaryIp(device),
      rawTarget,
      443,
      false
    );
    if (fwEval.verdict === 'BLOCKED') {
      return {
        ...baseState,
        lines: [err(`curl: (28) Connection timed out — blocked by ${fwEval.matchedRule?.name || 'firewall'}`)],
        triggerPing: {
          targetId: targetDev.id,
          protocol: 'HTTPS',
          dstPort: 443,
          payload: `TLSv1.3 ClientHello -> ${rawTarget}:443`,
        },
      };
    }
    return {
      ...baseState,
      lines: [
        good(`HTTP/2 200 OK`),
        ok(`server: nginx/1.26 (${targetDev.hostname})`),
        ok(`content-type: application/json`),
        ok(`{"status":"healthy","host":"${targetDev.hostname}"}`),
      ],
      triggerPing: {
        targetId: targetDev.id,
        protocol: 'HTTPS',
        dstPort: 443,
        payload: `TLSv1.3 GET / -> ${rawTarget}:443`,
      },
    };
  }

  if (lower.startsWith('nmap ')) {
    const targetIp = cmd.slice(5).trim();
    const targetDev = findDeviceByIp(devices, targetIp);
    if (!targetDev) {
      return { ...baseState, lines: [err(`Note: Host ${targetIp} seems down or missing from lab.`)] };
    }
    const pathRes = findNetworkPath(device.id, targetDev.id, devices, links);
    if (!pathRes.reachable) {
      return { ...baseState, lines: [err(`Nmap scan aborted: ${pathRes.reason}`)] };
    }
    const fwEval = evaluateFirewallAlongPath(
      pathRes.path,
      devices,
      firewallRules,
      'NMAP_SCAN',
      getPrimaryIp(device),
      targetIp,
      22,
      true
    );
    return {
      ...baseState,
      lines: [
        ok(`Starting Nmap 7.95 scan against ${targetIp} (${targetDev.hostname})`),
        fwEval.verdict === 'BLOCKED'
          ? err(`22/tcp   filtered  ssh   (dropped by firewall policy)`)
          : ok(`22/tcp   open      ssh`),
        ok(`443/tcp  open      https`),
        ok(`Nmap done: 1 IP address (1 host up) — telemetry forwarded to SOC SIEM.`),
      ],
      triggerPing: {
        targetId: targetDev.id,
        protocol: 'NMAP_SCAN',
        dstPort: 22,
        payload: `Nmap SYN Scan -> ${targetIp}:22,443`,
        isThreat: true,
      },
    };
  }

  // Configuration mode transitions
  if (lower === 'configure terminal' || lower === 'conf t') {
    return {
      nextConfigMode: true,
      nextActiveIfName: null,
      lines: [ok('Enter configuration commands, one per line. End with "exit".')],
    };
  }

  if (lower === 'exit' || lower === 'end') {
    if (activeIfName && lower === 'exit') {
      return { nextConfigMode: true, nextActiveIfName: null, lines: [] };
    }
    return { nextConfigMode: false, nextActiveIfName: null, lines: [] };
  }

  if (configMode) {
    if (lower.startsWith('hostname ')) {
      const newHost = cmd.slice(9).trim();
      if (!newHost) return { ...baseState, lines: [err('% Invalid hostname')] };
      return {
        ...baseState,
        updatedDevice: { ...device, hostname: newHost },
        lines: [good(`Hostname updated to ${newHost}`)],
      };
    }

    if (lower.startsWith('interface ') || lower.startsWith('int ')) {
      const ifTarget = cmd.split(/\s+/)[1]?.toLowerCase();
      const matched = device.interfaces.find(
        (i) => i.name.toLowerCase() === ifTarget || i.name.toLowerCase().startsWith(ifTarget || '')
      );
      if (!matched) {
        return {
          ...baseState,
          lines: [err(`% Invalid interface "${ifTarget}". Available: ${device.interfaces.map((i) => i.name).join(', ')}`)],
        };
      }
      return {
        nextConfigMode: true,
        nextActiveIfName: matched.name,
        lines: [ok(`Configuring interface ${matched.name}`)],
      };
    }

    if (activeIfName) {
      if (lower === 'shutdown' || lower === 'shut') {
        const updatedInterfaces = device.interfaces.map((i) =>
          i.name === activeIfName ? { ...i, up: false } : i
        );
        return {
          ...baseState,
          updatedDevice: { ...device, interfaces: updatedInterfaces },
          lines: [err(`%LINK-5-CHANGED: Interface ${activeIfName}, changed state to administratively down`)],
        };
      }
      if (lower === 'no shutdown' || lower === 'no shut') {
        const updatedInterfaces = device.interfaces.map((i) =>
          i.name === activeIfName ? { ...i, up: true } : i
        );
        return {
          ...baseState,
          updatedDevice: { ...device, interfaces: updatedInterfaces },
          lines: [good(`%LINK-3-UPDOWN: Interface ${activeIfName}, changed state to up`)],
        };
      }
      if (lower.startsWith('ip address ')) {
        const parts = cmd.split(/\s+/);
        if (parts.length < 4) {
          return { ...baseState, lines: [err('% Usage: ip address <ip> <mask>')] };
        }
        const newIp = parts[2];
        const newMask = parts[3];
        const updatedInterfaces = device.interfaces.map((i) =>
          i.name === activeIfName ? { ...i, ip: newIp, mask: newMask } : i
        );
        return {
          ...baseState,
          updatedDevice: { ...device, interfaces: updatedInterfaces },
          lines: [good(`Assigned ${newIp} ${newMask} to ${activeIfName}`)],
        };
      }
    }
  }

  return {
    ...baseState,
    lines: [err(`% Unrecognized command "${cmd}". Type "help" for available commands.`)],
  };
}

export function createNewDevice(
  type: DeviceType,
  existingCount: number,
  x: number,
  y: number
): NetworkDevice {
  const idx = existingCount + 1;
  const id = `dev-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`;
  const randHex = () => Math.floor(Math.random() * 200 + 16).toString(16).padStart(2, '0');

  const zoneByType: Record<DeviceType, SecurityZone> = {
    router: 'CORE',
    firewall: 'CORE',
    switch: 'LAN',
    server: 'DMZ',
    workstation: 'LAN',
    siem: 'SOC',
    attacker: 'WAN',
  };

  const metaByType: Record<
    DeviceType,
    { prefix: string; vendor: string; model: string; os: string; ifNames: string[]; baseSubnet: string }
  > = {
    router: {
      prefix: 'R',
      vendor: 'Cisco',
      model: 'ISR 4321',
      os: 'IOS-XE 17.9',
      ifNames: ['Gi0/0', 'Gi0/1', 'Gi0/2'],
      baseSubnet: '10.10.1',
    },
    firewall: {
      prefix: 'FW',
      vendor: 'Cisco / NGFW',
      model: 'Firepower 1120',
      os: 'FTD 7.4',
      ifNames: ['Gi0/0', 'Gi0/1', 'Gi0/2'],
      baseSubnet: '10.10.2',
    },
    switch: {
      prefix: 'SW',
      vendor: 'Cisco',
      model: 'Catalyst 9200',
      os: 'IOS-XE 17.6',
      ifNames: ['Gi1/0/1', 'Gi1/0/2', 'Gi1/0/3', 'Gi1/0/4'],
      baseSubnet: '10.10.20',
    },
    server: {
      prefix: 'SRV',
      vendor: 'Ubuntu Server',
      model: 'Compute VM',
      os: '24.04 LTS',
      ifNames: ['eth0', 'eth1'],
      baseSubnet: '172.16.10',
    },
    workstation: {
      prefix: 'PC',
      vendor: 'Workstation',
      model: 'Endpoint VM',
      os: 'Windows 11',
      ifNames: ['eth0'],
      baseSubnet: '10.10.20',
    },
    siem: {
      prefix: 'SIEM',
      vendor: 'Wazuh / Suricata',
      model: 'SOC Collector',
      os: '4.9.0',
      ifNames: ['eth0', 'eth1'],
      baseSubnet: '10.10.99',
    },
    attacker: {
      prefix: 'WAN-Node',
      vendor: 'Kali Linux',
      model: 'External VM',
      os: '2026.2',
      ifNames: ['eth0'],
      baseSubnet: '203.0.113',
    },
  };

  const m = metaByType[type];
  const interfaces = m.ifNames.map((name, i) => ({
    id: `${id}-if-${i}`,
    name,
    ip: i === 0 && type !== 'switch' ? `${m.baseSubnet}.${100 + idx}` : '',
    mask: i === 0 && type !== 'switch' ? '255.255.255.0' : '',
    mac: `52:54:00:${randHex()}:${randHex()}:${randHex()}`,
    zone: zoneByType[type],
    up: true,
  }));

  return {
    id,
    hostname: `${m.prefix}-${idx}`,
    type,
    vendor: m.vendor,
    model: m.model,
    osVersion: m.os,
    zone: zoneByType[type],
    x,
    y,
    interfaces,
    routes: [],
    ipsMode: type === 'firewall' ? 'detect' : undefined,
  };
}

export interface TransactionTrackerState {
  expectedSeqByStream: Record<string, number>;
  recentTimestampsBySource: Record<string, number[]>;
}

export interface TransactionEvaluationResult {
  transaction: TransactionRecord;
  nextTrackerState: TransactionTrackerState;
  autoBlockedIp?: string;
  generatedAlert?: SecurityAlert;
}

export function evaluateTransactionAndAnomalies(opts: {
  packet: PacketRecord;
  scenario: TrafficScenario;
  trackerState: TransactionTrackerState;
  guardConfig: AnomalyGuardConfig;
  autoBlockedIps: string[];
  devices: NetworkDevice[];
  nowEpochMs?: number;
}): TransactionEvaluationResult {
  const {
    packet,
    scenario,
    trackerState,
    guardConfig,
    autoBlockedIps,
    devices,
    nowEpochMs = Date.now(),
  } = opts;

  const streamKey = `${packet.sourceIp}->${packet.destIp}`;
  const expectedSeq = trackerState.expectedSeqByStream[streamKey] ?? 1001;

  // Determine incoming sequence number (simulate realistic sequence breaks or replays on attack)
  let incomingSeq = expectedSeq;
  if (scenario === 'seq_break_attack' || (packet.isThreat && packet.payloadSummary.includes('Seq Anomaly'))) {
    const roll = Math.random();
    if (roll < 0.45) {
      // Replay of older sequence number
      incomingSeq = Math.max(1000, expectedSeq - Math.floor(Math.random() * 5 + 1));
    } else {
      // Forward sequence jump / session hijack gap
      incomingSeq = expectedSeq + Math.floor(Math.random() * 14 + 3);
    }
  } else if (packet.protocol === 'NMAP_SCAN' || packet.protocol === 'SYN_FLOOD') {
    incomingSeq = expectedSeq + Math.floor(Math.random() * 4 + 2);
  }

  const sequenceGap = incomingSeq - expectedSeq;
  let sequenceStatus: SequenceStatus = 'VALID';
  if (guardConfig.detectSequenceBreaks && sequenceGap !== 0) {
    if (sequenceGap < 0) {
      sequenceStatus = 'REPLAY';
    } else if (sequenceGap > 1) {
      sequenceStatus = 'SEQUENCE_BREAK';
    } else {
      sequenceStatus = 'OUT_OF_ORDER';
    }
  }

  // Rolling 5-second window rate tracking per source IP
  const prevTimestamps = trackerState.recentTimestampsBySource[packet.sourceIp] || [];
  const windowTimestamps = [...prevTimestamps.filter((ts) => nowEpochMs - ts <= 5000), nowEpochMs];
  const rateInWindow = windowTimestamps.length;

  // Determine transaction type and bytes
  const txType: TransactionType =
    scenario === 'tx_spike' || packet.protocol === 'SYN_FLOOD'
      ? 'BURST_FLOOD'
      : sequenceStatus !== 'VALID'
        ? 'SEQ_PROBE'
        : packet.protocol === 'SSH'
          ? 'AUTH_SESSION'
          : packet.protocol === 'HTTPS'
            ? 'API_TRANSFER'
            : packet.protocol === 'SYSLOG'
              ? 'DB_COMMIT'
              : 'TLS_HANDSHAKE';

  const txBytes =
    scenario === 'tx_spike'
      ? Math.max(packet.bytes, guardConfig.maxBytesPerTx + 1400)
      : packet.bytes;

  const isRateSpike = rateInWindow >= guardConfig.spikeThresholdCount;
  const isOversized = txBytes > guardConfig.maxBytesPerTx;
  const isAlreadySpikeBlocked = autoBlockedIps.includes(packet.sourceIp);

  let verdict: TransactionVerdict = 'ALLOWED';
  let anomalyReason: string | undefined;
  let autoBlockedIp: string | undefined;

  if (packet.verdict === 'BLOCKED' || isAlreadySpikeBlocked) {
    verdict = isAlreadySpikeBlocked ? 'BLOCKED_SPIKE' : 'BLOCKED_POLICY';
    anomalyReason = isAlreadySpikeBlocked
      ? `Source ${packet.sourceIp} quarantined by Spike Blocker`
      : `Blocked by firewall policy (${packet.matchedRuleName || 'ACL'})`;
  } else if ((isRateSpike || isOversized) && guardConfig.autoBlockSpikes) {
    verdict = 'BLOCKED_SPIKE';
    autoBlockedIp = packet.sourceIp;
    anomalyReason = isRateSpike
      ? `Rate spike (${rateInWindow} tx/5s >= threshold ${guardConfig.spikeThresholdCount})`
      : `Abnormal payload (${txBytes}B > limit ${guardConfig.maxBytesPerTx}B)`;
  } else if (sequenceStatus !== 'VALID') {
    if (guardConfig.autoBlockSequenceBreaks) {
      verdict = 'BLOCKED_POLICY';
      autoBlockedIp = packet.sourceIp;
      anomalyReason = `${sequenceStatus}: incoming seq ${incomingSeq} vs expected ${expectedSeq}`;
    } else {
      verdict = 'FLAGGED_SEQ_BREAK';
      anomalyReason = `${sequenceStatus}: incoming seq ${incomingSeq} vs expected ${expectedSeq}`;
    }
  }

  // Advance expected sequence for next nominal packet (if valid or after resync on jump)
  const nextExpectedSeq =
    sequenceStatus === 'VALID' ? expectedSeq + 1 : Math.max(expectedSeq + 1, incomingSeq + 1);

  const nextTrackerState: TransactionTrackerState = {
    expectedSeqByStream: {
      ...trackerState.expectedSeqByStream,
      [streamKey]: nextExpectedSeq,
    },
    recentTimestampsBySource: {
      ...trackerState.recentTimestampsBySource,
      [packet.sourceIp]: windowTimestamps,
    },
  };

  const transaction: TransactionRecord = {
    id: `tx-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    timestamp: packet.timestamp,
    sourceId: packet.sourceId,
    sourceName: packet.sourceName,
    sourceIp: packet.sourceIp,
    targetId: packet.targetId,
    targetName: packet.targetName,
    destIp: packet.destIp,
    txType,
    txSeq: incomingSeq,
    expectedSeq,
    sequenceGap,
    sequenceStatus,
    bytes: txBytes,
    latencyMs: Math.max(1, packet.path.length * 2 + Math.floor(Math.random() * 4)),
    rateInWindow,
    verdict,
    anomalyReason,
  };

  let generatedAlert: SecurityAlert | undefined;
  const fwOrSiem =
    devices.find((d) => d.type === 'firewall') || devices.find((d) => d.type === 'siem');

  if (verdict === 'BLOCKED_SPIKE') {
    generatedAlert = {
      id: `alt-spk-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
      timestamp: packet.timestamp,
      severity: 'Critical',
      status: 'Mitigated',
      title: `Abnormal Transaction Spike Auto-Blocked (${packet.sourceIp})`,
      description: anomalyReason || `Transaction spike exceeded threshold on ${packet.destIp}.`,
      mitreId: 'T1499',
      mitreTactic: 'Impact',
      sourceIp: packet.sourceIp,
      targetIp: packet.destIp,
      sourceNodeId: packet.sourceId,
      targetNodeId: packet.targetId,
      sensorNodeId: fwOrSiem?.id || packet.sourceId,
      sensorName: fwOrSiem?.hostname || 'NGFW-Guard',
      signature: 'NETSENTINEL Adaptive Spike Blocker Triggered',
      eventCount: rateInWindow,
    };
  } else if (sequenceStatus !== 'VALID') {
    generatedAlert = {
      id: `alt-seq-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
      timestamp: packet.timestamp,
      severity: sequenceStatus === 'REPLAY' ? 'Critical' : 'High',
      status: verdict === 'BLOCKED_POLICY' ? 'Mitigated' : 'Open',
      title: `Protocol Sequence-Break Detected (${sequenceStatus})`,
      description: `Stream ${packet.sourceIp} -> ${packet.destIp} sent seq #${incomingSeq} (expected #${expectedSeq}).`,
      mitreId: 'T1557',
      mitreTactic: 'Credential Access / MitM',
      sourceIp: packet.sourceIp,
      targetIp: packet.destIp,
      sourceNodeId: packet.sourceId,
      targetNodeId: packet.targetId,
      sensorNodeId: fwOrSiem?.id || packet.sourceId,
      sensorName: fwOrSiem?.hostname || 'SOC-SIEM',
      signature:
        sequenceStatus === 'REPLAY'
          ? 'NETSENTINEL Duplicate Sequence Replay Detected'
          : 'NETSENTINEL Out-of-Sequence Session Gap Detected',
      eventCount: 1,
    };
  }

  return {
    transaction,
    nextTrackerState,
    autoBlockedIp,
    generatedAlert,
  };
}

