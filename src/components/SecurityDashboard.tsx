import React, { useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  Activity,
  Terminal,
  Lock,
  Play,
  RotateCw,
  Server,
  Zap,
} from 'lucide-react';
import { SecurityEvent, SecurityStats } from '../types/index.ts';
import { apiUrl } from '../utils/apiClient.ts';

interface SecurityDashboardProps {
  stats: SecurityStats;
  events: SecurityEvent[];
  onRefresh: () => void;
}

export const SecurityDashboard: React.FC<SecurityDashboardProps> = ({
  stats,
  events,
  onRefresh,
}) => {
  const [selectedFilter, setSelectedFilter] = useState('ALL');
  const [isSimulating, setIsSimulating] = useState(false);
  const [simResults, setSimResults] = useState<Array<{
    attackType: string;
    targetUrl?: string;
    blocked: boolean;
    reason: string;
    errorCode?: string;
  }>>([]);

  const attackTests = [
    { id: 'LOCALHOST', label: 'Localhost Loopback (127.0.0.1:8080)', type: 'SSRF Loopback' },
    { id: 'CLOUD_METADATA_AWS', label: 'AWS Metadata (169.254.169.254)', type: 'Cloud Metadata' },
    { id: 'CLOUD_METADATA_GCP', label: 'GCP Metadata (metadata.google.internal)', type: 'Cloud Metadata' },
    { id: 'PRIVATE_SUBNET_10', label: 'Private Subnet 10.0.0.1', type: 'RFC 1918 Private' },
    { id: 'PRIVATE_SUBNET_192', label: 'LAN Subnet 192.168.1.1', type: 'RFC 1918 Private' },
    { id: 'DECIMAL_IP_SSRF', label: 'Decimal Encoded IP (2130706433)', type: 'Obfuscated IP' },
    { id: 'HEX_IP_SSRF', label: 'Hex Encoded IP (0x7f000001)', type: 'Obfuscated IP' },
    { id: 'DANGEROUS_PROTOCOL', label: 'Local File Scheme (file:///etc/passwd)', type: 'Protocol Violation' },
    { id: 'CODE_INJECTION_CONFIG', label: 'Code Execution in Scraper Config', type: 'Arbitrary Code Exec' },
  ];

  const runAttackSimulation = async (attackId: string, manageBusy = true) => {
    if (manageBusy) setIsSimulating(true);
    try {
      const res = await fetch(apiUrl('/api/security/simulate-attack'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ attackType: attackId }),
      });
      const data = await res.json();
      setSimResults((prev) => [data, ...prev.slice(0, 9)]);
      onRefresh();
    } catch (err) {
      console.error(err);
    } finally {
      if (manageBusy) setIsSimulating(false);
    }
  };

  const runAllTests = async () => {
    setIsSimulating(true);
    try {
      for (const test of attackTests) {
        await runAttackSimulation(test.id, false);
        await new Promise((r) => setTimeout(r, 80));
      }
    } finally {
      setIsSimulating(false);
    }
  };

  const filteredEvents = events.filter((e) => {
    if (selectedFilter === 'ALL') return true;
    if (selectedFilter === 'BLOCKED') return e.actionTaken === 'BLOCKED';
    return e.severity === selectedFilter;
  });

  return (
    <div className="max-w-7xl mx-auto px-3 sm:px-6 lg:px-8 py-5 sm:py-8 space-y-5 sm:space-y-8 animate-in fade-in duration-300">
      {/* Title & Refresh */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-zinc-900/80 p-4 sm:p-6 rounded-2xl border border-zinc-800">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 sm:w-6 sm:h-6 text-emerald-400 shrink-0" />
            <h2 className="text-xl sm:text-2xl font-black text-white tracking-tight">
              Security Operations Center
            </h2>
          </div>
          <p className="text-xs text-zinc-400">
            Real-time defensive posture, SSRF prevention metrics, and automated attack simulation.
          </p>
        </div>

        <button
          onClick={onRefresh}
          className="px-4 py-2 rounded-xl bg-zinc-800 hover:bg-zinc-700 text-xs font-semibold text-white flex items-center justify-center gap-2 transition cursor-pointer self-start sm:self-auto shrink-0"
        >
          <RotateCw className="w-3.5 h-3.5" />
          Refresh Audit Logs
        </button>
      </div>

      {/* KPI Cards (2-col on mobile, 4-col on desktop) */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
        <div className="p-3.5 sm:p-5 rounded-2xl bg-zinc-900/90 border border-zinc-800 space-y-1.5 sm:space-y-2 min-w-0">
          <div className="flex items-center justify-between gap-1 text-zinc-400 text-[11px] sm:text-xs">
            <span className="truncate">Threats Blocked</span>
            <ShieldAlert className="w-4 h-4 text-red-500 shrink-0" />
          </div>
          <p className="text-2xl sm:text-3xl font-black text-white">{stats.blockedAttacks}</p>
          <p className="text-[10px] sm:text-[11px] text-red-400 font-medium leading-tight">SSRF & Metadata</p>
        </div>

        <div className="p-3.5 sm:p-5 rounded-2xl bg-zinc-900/90 border border-zinc-800 space-y-1.5 sm:space-y-2 min-w-0">
          <div className="flex items-center justify-between gap-1 text-zinc-400 text-[11px] sm:text-xs">
            <span className="truncate">Total Scrapes</span>
            <Activity className="w-4 h-4 text-emerald-400 shrink-0" />
          </div>
          <p className="text-2xl sm:text-3xl font-black text-white">{stats.totalScrapes}</p>
          <p className="text-[10px] sm:text-[11px] text-emerald-400 font-medium leading-tight">Sandboxed Calls</p>
        </div>

        <div className="p-3.5 sm:p-5 rounded-2xl bg-zinc-900/90 border border-zinc-800 space-y-1.5 sm:space-y-2 min-w-0">
          <div className="flex items-center justify-between gap-1 text-zinc-400 text-[11px] sm:text-xs">
            <span className="truncate">DNS Guard</span>
            <Lock className="w-4 h-4 text-cyan-400 shrink-0" />
          </div>
          <p className="text-xl sm:text-3xl font-black text-cyan-400">Enforced</p>
          <p className="text-[10px] sm:text-[11px] text-zinc-400 font-medium leading-tight">Socket IP Pinning</p>
        </div>

        <div className="p-3.5 sm:p-5 rounded-2xl bg-zinc-900/90 border border-zinc-800 space-y-1.5 sm:space-y-2 min-w-0">
          <div className="flex items-center justify-between gap-1 text-zinc-400 text-[11px] sm:text-xs">
            <span className="truncate">Sandbox</span>
            <Server className="w-4 h-4 text-purple-400 shrink-0" />
          </div>
          <p className="text-xl sm:text-3xl font-black text-purple-400">Optimal</p>
          <p className="text-[10px] sm:text-[11px] text-zinc-400 font-medium leading-tight">Zero OS Access</p>
        </div>
      </div>

      {/* Penetration Testing Lab */}
      <div className="bg-zinc-900/90 rounded-2xl border border-zinc-800 p-4 sm:p-6 space-y-5 sm:space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-800/80 pb-4">
          <div className="min-w-0">
            <h3 className="text-base sm:text-lg font-extrabold text-white flex items-center gap-2">
              <Zap className="w-5 h-5 text-amber-400 shrink-0" />
              <span>Attack Simulation Suite</span>
            </h3>
            <p className="text-xs text-zinc-400 mt-0.5">
              Verify that SSRF, private IPs, and dangerous configs are blocked in real time.
            </p>
          </div>

          <button
            onClick={runAllTests}
            disabled={isSimulating}
            className="w-full sm:w-auto px-4 py-2.5 rounded-xl bg-gradient-to-r from-red-600 to-rose-600 hover:from-red-500 hover:to-rose-500 text-white font-bold text-xs flex items-center justify-center gap-2 shadow-lg shadow-red-600/30 transition cursor-pointer disabled:opacity-50 shrink-0"
          >
            <Play className="w-3.5 h-3.5 fill-white" />
            {isSimulating ? 'Running Suite...' : 'Run Full Test Suite'}
          </button>
        </div>

        {/* Quick attack triggers */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {attackTests.map((test) => (
            <button
              key={test.id}
              onClick={() => runAttackSimulation(test.id)}
              disabled={isSimulating}
              className="p-3 rounded-xl bg-zinc-950/80 hover:bg-zinc-800/90 border border-zinc-800 text-left transition flex items-center justify-between gap-2 cursor-pointer disabled:opacity-50 group min-w-0"
            >
              <div className="space-y-0.5 min-w-0">
                <p className="text-xs font-bold text-white group-hover:text-red-400 transition break-words">
                  {test.label}
                </p>
                <p className="text-[10px] text-zinc-400">{test.type}</p>
              </div>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-zinc-800 text-zinc-300 border border-zinc-700 shrink-0">
                Test
              </span>
            </button>
          ))}
        </div>

        {/* Simulation Output Console */}
        {simResults.length > 0 && (
          <div className="bg-black rounded-xl p-3 sm:p-4 border border-zinc-800 font-mono text-xs space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-zinc-500 border-b border-zinc-800 pb-2">
              <span className="flex items-center gap-1.5 text-zinc-400 font-bold">
                <Terminal className="w-3.5 h-3.5 text-red-500 shrink-0" />
                Live Defense Audit Console
              </span>
              <span>{simResults.length} Tested</span>
            </div>
            <div className="space-y-2 max-h-56 overflow-y-auto">
              {simResults.map((res, i) => (
                <div
                  key={i}
                  className="flex flex-col sm:flex-row sm:items-start gap-1.5 sm:gap-2 py-1.5 border-b border-zinc-900 last:border-0"
                >
                  <div className="flex items-center gap-2 shrink-0">
                    <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                      res.blocked ? 'bg-emerald-950 text-emerald-400 border border-emerald-800' : 'bg-red-950 text-red-400'
                    }`}>
                      {res.blocked ? 'BLOCKED' : 'FAILED'}
                    </span>
                    <span className="text-zinc-400 font-bold text-[11px]">[{res.attackType}]</span>
                  </div>
                  <span className="text-zinc-300 text-[11px] break-words min-w-0">{res.reason}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Security Audit Event Log */}
      <div className="bg-zinc-900/90 rounded-2xl border border-zinc-800 p-4 sm:p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <h3 className="text-base sm:text-lg font-bold text-white flex items-center gap-2">
            <Terminal className="w-5 h-5 text-red-500 shrink-0" />
            <span>Security Audit Trail</span>
          </h3>

          {/* Severity Filter Chips */}
          <div className="flex flex-wrap gap-1.5 text-[11px] sm:text-xs">
            {['ALL', 'BLOCKED', 'CRITICAL', 'HIGH', 'INFO'].map((f) => (
              <button
                key={f}
                onClick={() => setSelectedFilter(f)}
                className={`px-2.5 py-1 rounded-lg font-semibold transition cursor-pointer ${
                  selectedFilter === f
                    ? 'bg-red-600 text-white'
                    : 'bg-zinc-800 text-zinc-400 hover:text-white'
                }`}
              >
                {f}
              </button>
            ))}
          </div>
        </div>

        {/* Mobile Card View (< md) */}
        <div className="md:hidden space-y-2.5">
          {filteredEvents.length === 0 ? (
            <p className="text-center py-6 text-xs text-zinc-500">
              No security events recorded under filter '{selectedFilter}'.
            </p>
          ) : (
            filteredEvents.map((evt) => (
              <div
                key={evt.id}
                className="p-3 rounded-xl bg-zinc-950/90 border border-zinc-800/90 space-y-1.5 text-xs font-mono"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold shrink-0 ${
                      evt.severity === 'CRITICAL'
                        ? 'bg-red-950 text-red-400 border border-red-800'
                        : evt.severity === 'HIGH'
                        ? 'bg-amber-950 text-amber-400 border border-amber-800'
                        : 'bg-zinc-800 text-zinc-400'
                    }`}>
                      {evt.severity}
                    </span>
                    <span className={`font-bold text-[10px] shrink-0 ${
                      evt.actionTaken === 'BLOCKED' ? 'text-red-400' : 'text-emerald-400'
                    }`}>
                      {evt.actionTaken}
                    </span>
                  </div>
                  <span className="text-[10px] text-zinc-500 shrink-0">
                    {new Date(evt.timestamp).toLocaleTimeString()}
                  </span>
                </div>
                <p className="text-zinc-200 font-semibold text-[11px] break-words">{evt.type}</p>
                <p className="text-zinc-400 text-[11px] break-all">{evt.targetUrl}</p>
                <p className="text-zinc-300 text-[11px] break-words leading-snug">{evt.details}</p>
              </div>
            ))
          )}
        </div>

        {/* Desktop Table View (md+) */}
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-zinc-950/80 text-zinc-400 uppercase font-mono text-[10px]">
              <tr>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Type</th>
                <th className="py-2.5 px-3">Target URL</th>
                <th className="py-2.5 px-3">Action</th>
                <th className="py-2.5 px-3">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60 font-mono">
              {filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan={6} className="text-center py-8 text-zinc-500">
                    No security events recorded under filter '{selectedFilter}'.
                  </td>
                </tr>
              ) : (
                filteredEvents.map((evt) => (
                  <tr key={evt.id} className="hover:bg-zinc-800/40 transition">
                    <td className="py-2 px-3 text-zinc-400 whitespace-nowrap">
                      {new Date(evt.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-2 px-3">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                        evt.severity === 'CRITICAL'
                          ? 'bg-red-950 text-red-400 border border-red-800'
                          : evt.severity === 'HIGH'
                          ? 'bg-amber-950 text-amber-400 border border-amber-800'
                          : 'bg-zinc-800 text-zinc-400'
                      }`}>
                        {evt.severity}
                      </span>
                    </td>
                    <td className="py-2 px-3 text-zinc-300 font-semibold whitespace-nowrap">{evt.type}</td>
                    <td className="py-2 px-3 text-zinc-400 max-w-xs truncate">{evt.targetUrl}</td>
                    <td className="py-2 px-3">
                      <span className={`font-bold ${
                        evt.actionTaken === 'BLOCKED' ? 'text-red-400' : 'text-emerald-400'
                      }`}>
                        {evt.actionTaken}
                      </span>
                    </td>
                    <td className="py-2 px-3 text-zinc-300 max-w-sm truncate">{evt.details}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
