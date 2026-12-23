import { useCallback, useEffect, useMemo, useState } from 'react';
import axios from 'axios';
import { useAuth } from '../context/AuthContext';
import { Badge } from './ui/badge';
import { Button } from './ui/button';
import { Input } from './ui/input';
import { toast } from 'sonner';
import {
  Box,
  Play,
  Square,
  RotateCw,
  GitBranch,
  Lock,
  AlertTriangle,
  RefreshCw,
  CheckCircle2,
  XCircle,
  Search,
} from 'lucide-react';

const envBackendUrl = (process.env.REACT_APP_BACKEND_URL || '').trim();
const API =
  !envBackendUrl || envBackendUrl === 'undefined' || envBackendUrl === 'null'
    ? '/api'
    : envBackendUrl.replace(/\/+$/, '') + '/api';

const GROUP_META = {
  core: {
    title: 'Core SERAPH Services',
    accent: 'text-cyan-300',
    border: 'border-cyan-500/25',
  },
  integrations: {
    title: 'Integration Sensors & Sandboxes',
    accent: 'text-emerald-300',
    border: 'border-emerald-500/25',
  },
  safety_locked: {
    title: 'Safety-Locked Kernel & Host-Net Sensors',
    accent: 'text-amber-300',
    border: 'border-amber-500/35',
  },
};

function formatUptime(seconds) {
  if (seconds == null) return '—';
  if (seconds < 60) return seconds + 's';
  const mins = Math.floor(seconds / 60);
  if (mins < 60) return mins + 'm';
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return hrs + 'h ' + (mins % 60) + 'm';
  const days = Math.floor(hrs / 24);
  return days + 'd ' + (hrs % 24) + 'h';
}

export default function IntegrationContainersPanel() {
  const { getAuthHeaders } = useAuth();
  const [overview, setOverview] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busyContainer, setBusyContainer] = useState(null);
  const [search, setSearch] = useState('');
  const [filterMode, setFilterMode] = useState('all'); // all | running | attention | locked

  const fetchOverview = useCallback(async () => {
    setLoading(true);
    try {
      const res = await axios.get(API + '/containers/integrations', {
        headers: getAuthHeaders(),
      });
      setOverview(res.data);
    } catch (err) {
      toast.error(err?.response?.data?.detail || 'Failed to load integration container status');
    } finally {
      setLoading(false);
    }
  }, [getAuthHeaders]);

  useEffect(() => {
    fetchOverview();
    const timer = setInterval(fetchOverview, 30000);
    return () => clearInterval(timer);
  }, [fetchOverview]);

  const runAction = async (containerName, action) => {
    setBusyContainer(containerName + ':' + action);
    try {
      const res = await axios.post(
        API + '/containers/integrations/' + encodeURIComponent(containerName) + '/action',
        { action },
        { headers: getAuthHeaders() }
      );
      const stepCount = res.data?.steps?.length || 1;
      toast.success(
        action === 'start_with_dependencies'
          ? 'Started ' + containerName + ' with dependencies (' + stepCount + ' steps)'
          : 'Action ' + action + ' succeeded for ' + containerName
      );
      await fetchOverview();
    } catch (err) {
      const detail = err?.response?.data?.detail || err?.message || 'Container action failed';
      toast.error(detail);
    } finally {
      setBusyContainer(null);
    }
  };

  const filteredGroups = useMemo(() => {
    const groups = overview?.groups || { core: [], integrations: [], safety_locked: [] };
    const q = search.trim().toLowerCase();
    const matches = (c) => {
      if (filterMode === 'running' && !c.running) return false;
      if (filterMode === 'attention' && !c.crash_loop && c.dependencies_ready) return false;
      if (filterMode === 'locked' && !c.locked) return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        (c.role || '').toLowerCase().includes(q) ||
        (c.description || '').toLowerCase().includes(q)
      );
    };
    return {
      core: (groups.core || []).filter(matches),
      integrations: (groups.integrations || []).filter(matches),
      safety_locked: (groups.safety_locked || []).filter(matches),
    };
  }, [overview, search, filterMode]);

  const summary = overview?.summary;

  return (
    <div className="rounded-xl border border-emerald-500/25 bg-slate-950/80 p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-emerald-200 tracking-wide flex items-center gap-2">
            <Box className="w-5 h-5 text-emerald-400" />
            Streamlined Integration Container Manager
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Manage SERAPH core and integration containers with dependency-aware startup, crash-loop alerts, and hard safety locks on kernel/host-net sensors.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={fetchOverview} disabled={loading}>
          <RefreshCw className={'w-3.5 h-3.5 mr-1.5' + (loading ? ' animate-spin' : '')} />
          Refresh
        </Button>
      </div>

      {/* Docker unavailable graceful fallback banner */}
      {overview && !overview.docker_available && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/30 p-3 text-xs text-amber-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
          <span>
            Docker socket unavailable ({overview.docker_unavailable_reason || 'daemon unreachable'}). Showing declarative registry in read-only degraded mode.
          </span>
        </div>
      )}

      {/* Summary counters */}
      {summary && (
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 text-xs font-mono">
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5">
            <div className="text-slate-400">TOTAL</div>
            <div className="text-lg font-bold text-slate-100">{summary.total}</div>
          </div>
          <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-2.5">
            <div className="text-emerald-300">RUNNING</div>
            <div className="text-lg font-bold text-emerald-300">{summary.running}</div>
          </div>
          <div className="rounded-lg border border-slate-700 bg-slate-900/60 p-2.5">
            <div className="text-slate-400">STOPPED</div>
            <div className="text-lg font-bold text-slate-200">{summary.stopped}</div>
          </div>
          <div className={'rounded-lg border p-2.5 ' + (summary.crash_looping > 0 ? 'border-red-500/50 bg-red-950/30' : 'border-slate-800 bg-slate-900/60')}>
            <div className={summary.crash_looping > 0 ? 'text-red-300' : 'text-slate-400'}>CRASH-LOOP</div>
            <div className={'text-lg font-bold ' + (summary.crash_looping > 0 ? 'text-red-300' : 'text-slate-300')}>
              {summary.crash_looping}
            </div>
          </div>
          <div className="rounded-lg border border-purple-500/30 bg-purple-950/20 p-2.5">
            <div className="text-purple-300">DEP BLOCKED</div>
            <div className="text-lg font-bold text-purple-300">{summary.dependency_blocked}</div>
          </div>
          <div className="rounded-lg border border-amber-500/40 bg-amber-950/20 p-2.5">
            <div className="text-amber-300">SAFETY-LOCKED</div>
            <div className="text-lg font-bold text-amber-300">{summary.safety_locked}</div>
          </div>
        </div>
      )}

      {/* Search & filter controls */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter containers by name or role..."
            className="pl-8 h-8 text-xs bg-slate-900/80 border-slate-700"
          />
        </div>
        {[
          ['all', 'All'],
          ['running', 'Running'],
          ['attention', 'Crash-Loop / Missing Deps'],
          ['locked', 'Safety-Locked'],
        ].map(([key, label]) => (
          <Button
            key={key}
            size="sm"
            variant={filterMode === key ? 'default' : 'outline'}
            className="h-8 text-xs"
            onClick={() => setFilterMode(key)}
          >
            {label}
          </Button>
        ))}
      </div>

      {/* Grouped container lists */}
      <div className="space-y-4">
        {(['core', 'integrations', 'safety_locked']).map((groupKey) => {
          const items = filteredGroups[groupKey] || [];
          const meta = GROUP_META[groupKey];
          if (items.length === 0) return null;
          return (
            <div key={groupKey} className={'rounded-lg border bg-slate-900/40 p-3 space-y-2.5 ' + meta.border}>
              <div className={'text-xs font-mono uppercase font-semibold ' + meta.accent}>
                {meta.title} ({items.length})
              </div>
              <div className="grid grid-cols-1 xl:grid-cols-2 gap-2.5">
                {items.map((c) => {
                  const isBusy = busyContainer && busyContainer.startsWith(c.name + ':');
                  const hasDeps = c.depends_on && c.depends_on.length > 0;
                  return (
                    <div
                      key={c.name}
                      className={
                        'rounded-lg border p-3 flex flex-col justify-between gap-2.5 ' +
                        (c.locked
                          ? 'border-amber-500/40 bg-amber-950/15'
                          : c.crash_loop
                          ? 'border-red-500/50 bg-red-950/20'
                          : 'border-slate-800 bg-slate-950/70')
                      }
                    >
                      <div className="space-y-1.5">
                        <div className="flex items-start justify-between gap-2">
                          <div>
                            <div className="text-sm font-mono font-semibold text-slate-100 flex items-center gap-1.5 flex-wrap">
                              <span>{c.name}</span>
                              <span className="text-[10px] font-normal text-slate-400">· {c.role}</span>
                            </div>
                            <p className="text-xs text-slate-400 mt-0.5">{c.description}</p>
                          </div>
                          <div className="flex flex-col items-end gap-1 shrink-0">
                            {c.locked ? (
                              <Badge className="bg-amber-500/20 text-amber-300 border border-amber-500/40 font-mono text-[10px] flex items-center gap-1">
                                <Lock className="w-3 h-3" /> SAFETY-LOCKED
                              </Badge>
                            ) : c.running ? (
                              <Badge className="bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-mono text-[10px] flex items-center gap-1">
                                <CheckCircle2 className="w-3 h-3" /> {c.status.toUpperCase()} ({c.health})
                              </Badge>
                            ) : (
                              <Badge className="bg-slate-700/60 text-slate-300 border border-slate-600 font-mono text-[10px] flex items-center gap-1">
                                <XCircle className="w-3 h-3" /> {c.status.toUpperCase()}
                              </Badge>
                            )}
                            {c.crash_loop && (
                              <Badge className="bg-red-500/25 text-red-200 border border-red-500/50 font-mono text-[10px] flex items-center gap-1">
                                <AlertTriangle className="w-3 h-3" /> CRASH-LOOP ({c.restart_count} restarts)
                              </Badge>
                            )}
                          </div>
                        </div>

                        {/* Metadata & Dependency chips */}
                        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
                          <span>Uptime: <strong className="text-slate-200">{formatUptime(c.uptime_seconds)}</strong></span>
                          <span>Restarts: <strong className={c.restart_count >= 5 ? 'text-red-300' : 'text-slate-200'}>{c.restart_count}</strong></span>
                          {hasDeps && (
                            <span
                              className={
                                'px-1.5 py-0.5 rounded border text-[10px] ' +
                                (c.dependencies_ready
                                  ? 'border-emerald-500/30 bg-emerald-950/30 text-emerald-300'
                                  : 'border-purple-500/40 bg-purple-950/30 text-purple-200')
                              }
                            >
                              {c.dependency_summary}
                            </span>
                          )}
                        </div>

                        {c.locked && c.lock_reason && (
                          <div className="text-[11px] text-amber-300/90 bg-amber-950/30 border border-amber-500/25 rounded px-2 py-1">
                            {c.lock_reason}
                          </div>
                        )}
                      </div>

                      {/* Streamlined actions */}
                      <div className="flex flex-wrap items-center gap-1.5 pt-1 border-t border-slate-800/80">
                        {c.locked ? (
                          <span className="text-[11px] font-mono text-amber-400/90 flex items-center gap-1">
                            <Lock className="w-3 h-3" /> Lifecycle mutations hard-locked (HTTP 403)
                          </span>
                        ) : (
                          <>
                            <Button
                              size="sm"
                              variant="outline"
                              className="h-7 text-[11px] px-2"
                              disabled={isBusy || !overview?.docker_available || c.running}
                              onClick={() => runAction(c.name, 'start')}
                            >
                              <Play className="w-3 h-3 mr-1 text-emerald-400" /> Start
                            </Button>
                            {hasDeps && !c.dependencies_ready && (
                              <Button
                                size="sm"
                                variant="outline"
                                className="h-7 text-[11px] px-2 border-purple-500/40 text-purple-200 hover:bg-purple-500/15"
                                disabled={isBusy || !overview?.docker_available}
                                onClick={() => runAction(c.name, 'start_with_dependencies')}
                              >
                                <GitBranch className="w-3 h-3 mr-1 text-purple-300" /> Start with Deps
                              </Button>
                            )}
                            <Button
                              size="sm"
                              variant="outline"
                              className="h-7 text-[11px] px-2"
                              disabled={isBusy || !overview?.docker_available || !c.running}
                              onClick={() => runAction(c.name, 'restart')}
                            >
                              <RotateCw className="w-3 h-3 mr-1 text-cyan-400" /> Restart
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              className="h-7 text-[11px] px-2"
                              disabled={isBusy || !overview?.docker_available || !c.running}
                              onClick={() => runAction(c.name, 'stop')}
                            >
                              <Square className="w-3 h-3 mr-1 text-red-400" /> Stop
                            </Button>
                          </>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
