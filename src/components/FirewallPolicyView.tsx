import React, { useState } from 'react';
import { Plus, Shield, Trash2 } from 'lucide-react';
import { FirewallRule, NetworkDevice } from '../types/network';

interface FirewallPolicyViewProps {
  devices: NetworkDevice[];
  rules: FirewallRule[];
  onAddRule: (rule: FirewallRule) => void;
  onToggleRule: (ruleId: string) => void;
  onDeleteRule: (ruleId: string) => void;
  onUpdateIpsMode: (deviceId: string, mode: 'block' | 'detect') => void;
}

export function FirewallPolicyView({
  devices,
  rules,
  onAddRule,
  onToggleRule,
  onDeleteRule,
  onUpdateIpsMode,
}: FirewallPolicyViewProps) {
  const firewalls = devices.filter((d) => d.type === 'firewall');

  const [name, setName] = useState('');
  const [action, setAction] = useState<'ALLOW' | 'DENY' | 'ALERT'>('DENY');
  const [protocol, setProtocol] = useState<FirewallRule['protocol']>('TCP');
  const [sourceIp, setSourceIp] = useState('203.0.113.55');
  const [destIp, setDestIp] = useState('ANY');
  const [destPort, setDestPort] = useState('ANY');

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault();
    const maxOrder = rules.reduce((acc, r) => Math.max(acc, r.order), 0);
    onAddRule({
      id: `acl-${Date.now()}`,
      order: maxOrder + 10,
      name: name.trim() || `${action} ${protocol} ${sourceIp}`,
      action,
      protocol,
      sourceIp: sourceIp.trim() || 'ANY',
      destIp: destIp.trim() || 'ANY',
      destPort: destPort.trim() || 'ANY',
      enabled: true,
      hits: 0,
    });
    setName('');
  };

  return (
    <div className="flex-1 overflow-y-auto p-6 space-y-6 max-w-[1440px] w-full mx-auto">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">
            NGFW Firewall &amp; IPS Policy Matrix
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Rules are evaluated top-down by priority order whenever simulated traffic traverses a firewall node.
          </p>
        </div>

        {/* Inline IPS Controls for active Firewall devices */}
        <div className="flex flex-wrap items-center gap-3">
          {firewalls.map((fw) => (
            <div
              key={fw.id}
              className="flex items-center gap-3 px-3 py-1.5 bg-[#111827] border border-slate-800 rounded-md"
            >
              <Shield className="w-4 h-4 text-amber-400" aria-hidden="true" />
              <span className="text-xs font-medium text-slate-200">
                {fw.hostname} IPS:
              </span>
              <div className="inline-flex p-0.5 bg-slate-900 border border-slate-800 rounded">
                <button
                  type="button"
                  onClick={() => onUpdateIpsMode(fw.id, 'detect')}
                  className={`px-2 py-0.5 text-xs font-medium rounded ${
                    (fw.ipsMode || 'detect') === 'detect'
                      ? 'bg-amber-600 text-slate-950'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Detect
                </button>
                <button
                  type="button"
                  onClick={() => onUpdateIpsMode(fw.id, 'block')}
                  className={`px-2 py-0.5 text-xs font-medium rounded ${
                    fw.ipsMode === 'block'
                      ? 'bg-emerald-600 text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Block
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Add New Rule Form */}
      <form
        onSubmit={handleCreate}
        className="border border-slate-800 bg-[#111827] rounded-lg p-4 grid grid-cols-1 md:grid-cols-7 gap-3 items-end"
      >
        <div className="md:col-span-2">
          <label className="block text-[11px] font-medium text-slate-400 mb-1">
            Rule Name
          </label>
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Block External Recon"
            className="w-full bg-slate-900 border border-slate-700 rounded-md px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500"
          />
        </div>
        <div>
          <label className="block text-[11px] font-medium text-slate-400 mb-1">
            Action
          </label>
          <select
            value={action}
            onChange={(e) => setAction(e.target.value as FirewallRule['action'])}
            className="w-full bg-slate-900 border border-slate-700 rounded-md px-2.5 py-1.5 text-xs text-slate-100"
          >
            <option value="DENY">DENY</option>
            <option value="ALLOW">ALLOW</option>
            <option value="ALERT">ALERT</option>
          </select>
        </div>
        <div>
          <label className="block text-[11px] font-medium text-slate-400 mb-1">
            Protocol
          </label>
          <select
            value={protocol}
            onChange={(e) => setProtocol(e.target.value as FirewallRule['protocol'])}
            className="w-full bg-slate-900 border border-slate-700 rounded-md px-2.5 py-1.5 text-xs text-slate-100"
          >
            <option value="ANY">ANY</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
            <option value="HTTPS">HTTPS</option>
            <option value="SSH">SSH</option>
            <option value="SYSLOG">SYSLOG</option>
          </select>
        </div>
        <div>
          <label className="block text-[11px] font-medium text-slate-400 mb-1">
            Source IP / CIDR
          </label>
          <input
            type="text"
            value={sourceIp}
            onChange={(e) => setSourceIp(e.target.value)}
            className="w-full bg-slate-900 border border-slate-700 rounded-md px-2.5 py-1.5 text-xs font-mono text-slate-100"
          />
        </div>
        <div>
          <label className="block text-[11px] font-medium text-slate-400 mb-1">
            Dest IP / Port
          </label>
          <div className="flex gap-1.5">
            <input
              type="text"
              value={destIp}
              onChange={(e) => setDestIp(e.target.value)}
              placeholder="ANY"
              className="w-2/3 bg-slate-900 border border-slate-700 rounded-md px-2 py-1.5 text-xs font-mono text-slate-100"
            />
            <input
              type="text"
              value={destPort}
              onChange={(e) => setDestPort(e.target.value)}
              placeholder="ANY"
              className="w-1/3 bg-slate-900 border border-slate-700 rounded-md px-2 py-1.5 text-xs font-mono text-slate-100"
            />
          </div>
        </div>
        <div>
          <button
            type="submit"
            className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-sky-600 hover:bg-sky-500 text-white rounded-md transition-colors whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Add Rule</span>
          </button>
        </div>
      </form>

      {/* Policy Rules Table */}
      <div className="border border-slate-800 bg-[#111827] rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 bg-[#0F172A] text-[11px] font-semibold text-slate-400">
                <th className="py-3 px-4">Priority</th>
                <th className="py-3 px-4">Rule Name</th>
                <th className="py-3 px-4">Action</th>
                <th className="py-3 px-4">Protocol</th>
                <th className="py-3 px-4">Source</th>
                <th className="py-3 px-4">Destination</th>
                <th className="py-3 px-4 text-right">Port</th>
                <th className="py-3 px-4 text-right">Hit Count</th>
                <th className="py-3 px-4 text-right">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 text-xs">
              {rules
                .slice()
                .sort((a, b) => a.order - b.order)
                .map((rule) => (
                  <tr
                    key={rule.id}
                    className={`transition-colors ${
                      rule.enabled ? 'hover:bg-slate-900/50' : 'opacity-55 bg-slate-950/30'
                    }`}
                  >
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-400">
                      #{rule.order}
                    </td>
                    <td className="py-3 px-4 font-medium text-slate-100">{rule.name}</td>
                    <td
                      className={`py-3 px-4 font-mono font-semibold ${
                        rule.action === 'DENY'
                          ? 'text-rose-400'
                          : rule.action === 'ALERT'
                            ? 'text-amber-400'
                            : 'text-emerald-400'
                      }`}
                    >
                      {rule.action}
                    </td>
                    <td className="py-3 px-4 font-mono text-sky-300">{rule.protocol}</td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-300">
                      {rule.sourceIp}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-300">
                      {rule.destIp}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-right text-slate-300">
                      {rule.destPort}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-right text-slate-200">
                      {rule.hits}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onToggleRule(rule.id)}
                          className={`px-2.5 py-1 text-[11px] font-mono rounded border transition-colors ${
                            rule.enabled
                              ? 'bg-sky-950/60 border-sky-700 text-sky-300'
                              : 'bg-slate-900 border-slate-700 text-slate-400'
                          }`}
                        >
                          {rule.enabled ? 'ENABLED' : 'DISABLED'}
                        </button>
                        <button
                          type="button"
                          onClick={() => onDeleteRule(rule.id)}
                          aria-label={`Delete rule ${rule.name}`}
                          className="p-1 text-slate-400 hover:text-rose-400 rounded hover:bg-slate-800 transition-colors"
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
