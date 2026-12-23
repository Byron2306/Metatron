import { useCallback, useEffect, useState } from 'react';
import axios from 'axios';
import { useAuth } from '../context/AuthContext';
import { Badge } from './ui/badge';
import { Button } from './ui/button';
import {
  ShieldCheck,
  AlertTriangle,
  Clock,
  HelpCircle,
  EyeOff,
  RefreshCw,
  KeyRound,
} from 'lucide-react';

const envBackendUrl = (process.env.REACT_APP_BACKEND_URL || '').trim();
const API =
  !envBackendUrl || envBackendUrl === 'undefined' || envBackendUrl === 'null'
    ? '/api'
    : envBackendUrl.replace(/\/+$/, '') + '/api';

const STATE_META = {
  IN_SYNC: {
    label: 'IN_SYNC',
    badgeClass: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    cardClass: 'border-emerald-500/30 bg-emerald-950/20',
    countClass: 'text-emerald-300',
    icon: ShieldCheck,
  },
  DRIFTED: {
    label: 'DRIFTED',
    badgeClass: 'bg-red-500/20 text-red-300 border-red-500/40',
    cardClass: 'border-red-500/30 bg-red-950/20',
    countClass: 'text-red-300',
    icon: AlertTriangle,
  },
  STALE: {
    label: 'STALE',
    badgeClass: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    cardClass: 'border-amber-500/30 bg-amber-950/20',
    countClass: 'text-amber-300',
    icon: Clock,
  },
  UNKNOWN: {
    label: 'UNKNOWN',
    badgeClass: 'bg-slate-700/60 text-slate-200 border-slate-500/40',
    cardClass: 'border-slate-700 bg-slate-900/50',
    countClass: 'text-slate-200',
    icon: HelpCircle,
  },
  NEVER_REPORTED: {
    label: 'NEVER_REPORTED',
    badgeClass: 'bg-purple-500/20 text-purple-300 border-purple-500/40',
    cardClass: 'border-purple-500/30 bg-purple-950/20',
    countClass: 'text-purple-300',
    icon: EyeOff,
  },
};

const shortHash = (val) => (val ? String(val).slice(0, 12) : '—');

export default function AgentDriftPanel({ compact = false }) {
  const { getAuthHeaders } = useAuth();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchDrift = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await axios.get(API + '/unified/agents/drift', {
        headers: getAuthHeaders(),
      });
      setData(res.data);
    } catch (err) {
      setError(err?.response?.data?.detail || err?.message || 'Failed to load agent drift telemetry');
    } finally {
      setLoading(false);
    }
  }, [getAuthHeaders]);

  useEffect(() => {
    fetchDrift();
    const timer = setInterval(fetchDrift, 30000);
    return () => clearInterval(timer);
  }, [fetchDrift]);

  const counts = {
    IN_SYNC: data?.in_sync_count ?? 0,
    DRIFTED: data?.drifted_count ?? 0,
    STALE: data?.stale_count ?? 0,
    UNKNOWN: data?.unknown_count ?? 0,
    NEVER_REPORTED: data?.never_reported_count ?? 0,
  };

  const agents = Array.isArray(data?.agents) ? data.agents : [];

  return (
    <div className="rounded-xl border border-cyan-500/25 bg-slate-950/80 p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-cyan-200 tracking-wide flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-cyan-400" />
            Q119 Five-State Config Drift &amp; Q117B Signed Heartbeats
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Truthful drift classification — STALE, UNKNOWN, and NEVER_REPORTED are never counted as IN_SYNC.
            {data?.stale_threshold_seconds ? ' Freshness window: ' + data.stale_threshold_seconds + 's.' : ''}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge className="bg-cyan-500/15 text-cyan-300 border border-cyan-500/35 font-mono text-xs flex items-center gap-1">
            <KeyRound className="w-3.5 h-3.5" />
            HMAC-SHA256 + Timestamp + Nonce (Q117B)
          </Badge>
          <Button variant="outline" size="sm" onClick={fetchDrift} disabled={loading}>
            <RefreshCw className={'w-3.5 h-3.5 mr-1.5' + (loading ? ' animate-spin' : '')} />
            Refresh
          </Button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-3 py-2 text-xs text-red-300">
          {error}
        </div>
      )}

      {/* Five explicit state counters */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
        {Object.keys(STATE_META).map((stateKey) => {
          const meta = STATE_META[stateKey];
          const Icon = meta.icon;
          return (
            <div key={stateKey} className={'rounded-lg border p-3 ' + meta.cardClass}>
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span className="font-mono">{meta.label}</span>
                <Icon className={'w-4 h-4 ' + meta.countClass} />
              </div>
              <div className={'text-2xl font-mono font-bold mt-1 ' + meta.countClass}>
                {loading && !data ? '—' : counts[stateKey]}
              </div>
            </div>
          );
        })}
      </div>

      {/* Per-agent table */}
      {!compact && (
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/90 text-slate-400 font-mono uppercase">
              <tr>
                <th className="px-3 py-2">Agent</th>
                <th className="px-3 py-2">Drift State</th>
                <th className="px-3 py-2">Reason</th>
                <th className="px-3 py-2">Age (s)</th>
                <th className="px-3 py-2">Config Ver / SHA-256</th>
                <th className="px-3 py-2">Expected SHA-256</th>
                <th className="px-3 py-2">Last Heartbeat</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 bg-slate-950/60 font-mono">
              {agents.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-3 py-6 text-center text-slate-500">
                    {loading ? 'Loading agent drift records...' : 'No unified agents registered.'}
                  </td>
                </tr>
              ) : (
                agents.map((row, idx) => {
                  const st = String(row.drift_state || 'UNKNOWN').toUpperCase();
                  const meta = STATE_META[st] || STATE_META.UNKNOWN;
                  return (
                    <tr key={(row.agent_id || 'agent') + '-' + idx} className="hover:bg-slate-900/50">
                      <td className="px-3 py-2 text-slate-200">
                        <div>{row.hostname || row.agent_name || row.agent_id}</div>
                        <div className="text-[10px] text-slate-500">{row.agent_id}</div>
                      </td>
                      <td className="px-3 py-2">
                        <Badge className={'border font-mono text-[10px] ' + meta.badgeClass}>{st}</Badge>
                      </td>
                      <td className="px-3 py-2 text-slate-300 max-w-[220px] truncate" title={row.reason || ''}>
                        {row.reason || '—'}
                      </td>
                      <td className="px-3 py-2 text-cyan-300">
                        {row.heartbeat_age_seconds != null ? row.heartbeat_age_seconds + 's' : '—'}
                      </td>
                      <td className="px-3 py-2 text-purple-300" title={row.config_sha256 || ''}>
                        {row.config_version ? 'v' + row.config_version + ' · ' : ''}
                        {shortHash(row.config_sha256)}
                      </td>
                      <td className="px-3 py-2 text-slate-300" title={row.expected_config_sha256 || ''}>
                        {shortHash(row.expected_config_sha256)}
                      </td>
                      <td className="px-3 py-2 text-slate-400">
                        {row.last_heartbeat ? new Date(row.last_heartbeat).toLocaleString() : 'Never'}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
