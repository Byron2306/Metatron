import { useCallback, useEffect, useState } from 'react';
import axios from 'axios';
import { useAuth } from '../context/AuthContext';
import { Badge } from './ui/badge';
import { Button } from './ui/button';
import {
  Shield,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  RefreshCw,
  BookOpen,
  Cpu,
  Lock,
} from 'lucide-react';

const envBackendUrl = (process.env.REACT_APP_BACKEND_URL || '').trim();
const API =
  !envBackendUrl || envBackendUrl === 'undefined' || envBackendUrl === 'null'
    ? '/api'
    : envBackendUrl.replace(/\/+$/, '') + '/api';

const PHASE_LABELS = {
  phase1: 'Phase 1 · Evidence Truth',
  phase2: 'Phase 2 · World Model & Governance',
  phase3: 'Phase 3 · Mesh, Kernel & Supply Chain',
  phase4: 'Phase 4 · AI Guardrails & RBA',
};

export default function SeraphQualificationPosturePanel() {
  const { getAuthHeaders } = useAuth();
  const [posture, setPosture] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchPosture = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await axios.get(API + '/seraph/qualification/posture', {
        headers: getAuthHeaders(),
      });
      setPosture(res.data);
    } catch (err) {
      setError(err?.response?.data?.detail || err?.message || 'Failed to load SERAPH qualification posture');
    } finally {
      setLoading(false);
    }
  }, [getAuthHeaders]);

  useEffect(() => {
    fetchPosture();
  }, [fetchPosture]);

  const catalogs = posture?.pinned_catalogs ? Object.values(posture.pinned_catalogs) : [];
  const modules = Array.isArray(posture?.phase_modules) ? posture.phase_modules : [];
  const q118 = posture?.q118_verifier_boundary;

  const groupedModules = ['phase1', 'phase2', 'phase3', 'phase4'].map((phaseKey) => ({
    key: phaseKey,
    title: PHASE_LABELS[phaseKey],
    items: modules.filter((m) => m.phase === phaseKey),
  }));

  return (
    <div className="rounded-xl border border-purple-500/25 bg-slate-950/80 p-5 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-purple-200 tracking-wide flex items-center gap-2">
            <Shield className="w-5 h-5 text-purple-400" />
            SERAPH Phase 1–4 Security Architecture &amp; Qualification Posture
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Live read-only inspection of pinned MITRE catalogs, in-process Phase 1–4 modules (userspace only, zero /sys/fs/bpf access), and Q118 verifier boundary status.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {posture?.modules_summary && (
            <Badge className="bg-emerald-500/15 text-emerald-300 border border-emerald-500/35 font-mono text-xs">
              Modules: {posture.modules_summary.ready}/{posture.modules_summary.total} Ready
            </Badge>
          )}
          <Button variant="outline" size="sm" onClick={fetchPosture} disabled={loading}>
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

      {/* Pinned Catalogs */}
      <div>
        <div className="text-xs font-mono uppercase text-slate-400 mb-2 flex items-center gap-1.5">
          <BookOpen className="w-3.5 h-3.5 text-cyan-400" />
          Pinned Threat &amp; Defense Catalogs
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {catalogs.length === 0 ? (
            <div className="text-xs text-slate-500 col-span-3">
              {loading ? 'Verifying pinned catalogs...' : 'No catalog data returned.'}
            </div>
          ) : (
            catalogs.map((cat) => (
              <div
                key={cat.name}
                className="rounded-lg border border-slate-800 bg-slate-900/60 p-3 flex items-center justify-between"
              >
                <div>
                  <div className="text-sm font-medium text-slate-100">{cat.name}</div>
                  <div className="text-xs font-mono text-slate-400">
                    Release: {cat.release || 'unknown'}
                    {cat.digest_short ? ' · ' + cat.digest_short : ''}
                  </div>
                </div>
                {cat.verified ? (
                  <Badge className="bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-mono text-[10px]">
                    PIN VALID
                  </Badge>
                ) : (
                  <Badge className="bg-red-500/20 text-red-300 border border-red-500/40 font-mono text-[10px]">
                    UNVERIFIED
                  </Badge>
                )}
              </div>
            ))
          )}
        </div>
      </div>

      {/* Phase 1-4 Modules */}
      <div>
        <div className="text-xs font-mono uppercase text-slate-400 mb-2 flex items-center gap-1.5">
          <Cpu className="w-3.5 h-3.5 text-purple-400" />
          Phase 1–4 Module Readiness
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {groupedModules.map((group) => (
            <div key={group.key} className="rounded-lg border border-slate-800 bg-slate-900/50 p-3 space-y-2">
              <div className="text-xs font-semibold text-cyan-300 font-mono">{group.title}</div>
              <div className="space-y-1.5">
                {group.items.map((mod) => (
                  <div key={mod.name} className="flex items-center justify-between text-xs">
                    <span className="text-slate-200 flex items-center gap-1.5">
                      {mod.ready ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                      ) : (
                        <XCircle className="w-3.5 h-3.5 text-red-400 shrink-0" />
                      )}
                      <span>{mod.name}</span>
                      {mod.userspace_dry_run_only && (
                        <span className="text-[10px] font-mono text-cyan-400/80">(dry-run / userspace)</span>
                      )}
                    </span>
                    <span className={'font-mono text-[10px] ' + (mod.ready ? 'text-emerald-400' : 'text-red-400')}>
                      {mod.ready ? 'READY' : 'UNAVAILABLE'}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Q118 V2I-011 Verifier Boundary Audit */}
      {q118 && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-950/15 p-3 space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-semibold text-amber-200 flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-amber-400" />
              Q118 V2I-011 Verifier Boundary Audit (Read-Only)
            </div>
            <div className="flex items-center gap-2 font-mono text-[10px]">
              <Badge
                className={
                  q118.repo_clean
                    ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                    : 'bg-red-500/20 text-red-300 border border-red-500/40'
                }
              >
                Repo ({q118.repo_path}): {q118.repo_clean ? 'CLEAN' : 'VIOLATIONS'}
              </Badge>
              <Badge className="bg-amber-500/20 text-amber-300 border border-amber-500/40 flex items-center gap-1">
                <AlertTriangle className="w-3 h-3" />
                Host /usr/lib/arda: {q118.installed_audit_status}
              </Badge>
            </div>
          </div>
          <p className="text-xs text-slate-300">{q118.note}</p>
        </div>
      )}
    </div>
  );
}
