import { AlertTriangle, ArrowRight, CheckCircle2, CircleHelp, RefreshCw, Server, ShieldCheck, XCircle } from 'lucide-react'
import { useCallback, useEffect, useMemo, useState } from 'react'

import { cn } from '@/lib/cn'

type Status = 'pass' | 'warn' | 'fail' | 'unknown'

interface SecurityCheck {
  id: string
  title: string
  category: string
  severity: string
  status: Status
  weight?: number
  detail: string
  recommendation: string
}

interface TopAction {
  id: string
  title: string
  status: Status
  severity: string
  recommendation: string
}

interface SecuritySnapshot {
  version?: number
  updatedAt: number | null
  hostname?: string
  score: number | null
  grade: string
  headline: string
  summary: { pass: number; warn: number; fail: number; unknown: number }
  checks: SecurityCheck[]
  topActions: TopAction[]
  publicPorts: { port: number; process?: string; reason?: string }[]
}

const STATUS_ORDER: Record<Status, number> = { fail: 1, warn: 2, unknown: 3, pass: 4 }

const STATUS_STYLE: Record<Status, string> = {
  pass: 'border-done/45 bg-done/10 text-done',
  warn: 'border-progress/45 bg-progress/10 text-progress',
  fail: 'border-danger/45 bg-danger/10 text-danger',
  unknown: 'border-line-strong bg-surface-2 text-muted',
}

function StatusIcon({ status, className = 'size-3.5' }: { status: Status; className?: string }) {
  if (status === 'pass') return <CheckCircle2 className={className} aria-hidden />
  if (status === 'fail') return <XCircle className={className} aria-hidden />
  if (status === 'warn') return <AlertTriangle className={className} aria-hidden />
  return <CircleHelp className={className} aria-hidden />
}

function fmtUpdated(ms: number | null | undefined): string {
  if (!ms) return 'never'
  try {
    return new Date(ms).toLocaleString()
  } catch {
    return 'unknown'
  }
}

function scoreTone(score: number | null): string {
  if (score === null) return 'text-muted'
  if (score >= 80) return 'text-done'
  if (score >= 65) return 'text-review'
  return 'text-danger'
}

export function ServerProtection() {
  const [snapshot, setSnapshot] = useState<SecuritySnapshot | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await fetch('/api/security', { headers: { Accept: 'application/json' }, cache: 'no-store' })
      if (!res.ok) throw new Error(`Server returned HTTP ${res.status}`)
      const data = (await res.json()) as SecuritySnapshot
      if (!data || typeof data !== 'object') throw new Error('Invalid security report')
      setSnapshot(data)
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load the security report')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const checks = useMemo(() => {
    const list = Array.isArray(snapshot?.checks) ? snapshot.checks : []
    return [...list].sort((a, b) => (STATUS_ORDER[a.status] ?? 9) - (STATUS_ORDER[b.status] ?? 9) || a.title.localeCompare(b.title))
  }, [snapshot])

  const hasAudit = Boolean(snapshot && snapshot.updatedAt !== null && checks.length > 0)
  const summary = snapshot?.summary ?? { pass: 0, warn: 0, fail: 0, unknown: 0 }
  const topActions = Array.isArray(snapshot?.topActions) ? snapshot.topActions : []

  return (
    <div className="h-full overflow-y-auto bg-bg text-fg">
      <div className="sticky top-0 z-20 border-b border-line bg-bg/92 backdrop-blur">
        <div className="mx-auto flex max-w-[1280px] flex-wrap items-center gap-2 px-3 py-2.5 sm:px-4">
          <div className="flex min-w-0 items-center gap-2.5">
            <span className="flex size-8 shrink-0 items-center justify-center border border-line-strong bg-surface-2 text-fg">
              <ShieldCheck className="size-4" aria-hidden />
            </span>
            <div className="min-w-0">
              <h1 className="truncate text-[14px] leading-tight font-medium text-fg">Server Protection</h1>
              <p className="truncate font-mono text-[9.5px] tracking-[0.08em] text-muted uppercase">Real host hardening audit · read-only</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading}
            className="ml-auto inline-flex h-8 items-center gap-1.5 border border-line-strong px-2.5 font-mono text-[10.5px] text-fg transition-colors hover:bg-surface-2 disabled:opacity-50"
          >
            <RefreshCw className={cn('size-3.5', loading && 'animate-spin')} aria-hidden />
            {loading ? 'Loading' : 'Refresh'}
          </button>
        </div>
      </div>

      <div className="mx-auto max-w-[1280px] px-3 pt-3 pb-8 sm:px-4">
        <div className="flex flex-wrap items-start gap-2 border border-line-strong bg-surface-2 px-3 py-2 text-[11.5px] leading-snug text-muted">
          <ShieldCheck className="mt-0.5 size-4 shrink-0 text-fg" aria-hidden />
          <p className="min-w-0 flex-1">
            <span className="font-medium text-fg">This page protects the real server.</span> It audits the host without changing SSH, firewall, sudo or packages. Read the report and apply each fix yourself with care. The Ops Center is only a training simulation and never touches this host.
          </p>
        </div>

        {error && (
          <div className="mt-3 flex flex-wrap items-start gap-2 border border-danger/45 bg-danger/10 px-3 py-2 text-[12px] text-danger">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden />
            <p className="min-w-0 flex-1">Could not load the security report: {error}</p>
          </div>
        )}

        {!snapshot && loading && (
          <div className="mt-6 border border-line bg-surface p-6 text-center font-mono text-xs text-muted">Loading Server Protection…</div>
        )}

        {snapshot && (
          <>
            <div className="mt-3 grid gap-3 lg:grid-cols-[minmax(0,1fr)_260px]">
              <section className="border border-line bg-surface p-4">
                <div className="flex flex-wrap items-start gap-4">
                  <div className={cn('flex size-20 shrink-0 flex-col items-center justify-center border border-line-strong bg-surface-2', hasAudit ? scoreTone(snapshot.score) : 'text-muted')}>
                    <span className="font-mono text-[30px] leading-none">{snapshot.score ?? '–'}</span>
                    <span className="mt-1 font-mono text-[9px] tracking-[0.1em] uppercase">score / 100</span>
                  </div>
                  <div className="min-w-0 flex-1">
                    <p className="font-mono text-[10px] tracking-[0.12em] text-faint uppercase">Host {snapshot.hostname || 'server'} · grade {snapshot.grade || '–'}</p>
                    <h2 className={cn('mt-1 text-[22px] leading-tight font-medium', hasAudit ? scoreTone(snapshot.score) : 'text-muted')}>
                      {hasAudit ? snapshot.headline : 'Not audited yet'}
                    </h2>
                    <p className="mt-2 text-[12px] leading-relaxed text-muted">
                      {hasAudit
                        ? 'Read-only audit of SSH, exposed ports, file permissions, sudo, kernel settings, updates and intrusion prevention on this host.'
                        : 'No security audit is saved yet. Run a scan on the server (press s in the TUI or run vulnwatch scan). The audit runs at the start of every scan.'}
                    </p>
                    <p className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px] text-faint">
                      <span className="inline-flex items-center gap-1.5"><Server className="size-3" aria-hidden /> {snapshot.hostname || 'server'}</span>
                      <span>Updated {fmtUpdated(snapshot.updatedAt)}</span>
                    </p>
                  </div>
                </div>
              </section>

              <section className="border border-line bg-surface p-4">
                <h2 className="font-mono text-[10.5px] tracking-[0.12em] text-muted uppercase">Check summary</h2>
                <div className="mt-3 grid grid-cols-2 gap-2">
                  {([
                    ['pass', 'Pass', summary.pass, 'text-done'],
                    ['warn', 'Warn', summary.warn, 'text-progress'],
                    ['fail', 'Fail', summary.fail, 'text-danger'],
                    ['unknown', 'Unknown', summary.unknown, 'text-muted'],
                  ] as const).map(([key, label, value, tone]) => (
                    <div key={key} className="border border-line bg-surface-2 px-2.5 py-2">
                      <p className="font-mono text-[9px] tracking-[0.1em] text-faint uppercase">{label}</p>
                      <p className={cn('mt-0.5 font-mono text-[20px] leading-none', tone)}>{value}</p>
                    </div>
                  ))}
                </div>
              </section>
            </div>

            {topActions.length > 0 && (
              <section className="mt-3 border border-line bg-surface">
                <header className="flex min-h-9 items-center gap-2 border-b border-line px-3 py-2">
                  <h2 className="font-mono text-[10.5px] font-medium tracking-[0.12em] text-muted uppercase">Top actions for this server</h2>
                  <span className="ml-auto font-mono text-[10px] text-faint">{topActions.length} item(s)</span>
                </header>
                <ol className="divide-y divide-line">
                  {topActions.map((action, idx) => (
                    <li key={action.id} className="flex flex-wrap items-start gap-x-3 gap-y-1 px-3 py-2.5">
                      <span className="mt-0.5 font-mono text-[11px] text-faint">{idx + 1}.</span>
                      <span className={cn('inline-flex shrink-0 items-center gap-1 border px-1.5 py-0.5 font-mono text-[9.5px] uppercase', STATUS_STYLE[action.status] ?? STATUS_STYLE.unknown)}>
                        <StatusIcon status={action.status} className="size-3" />
                        {action.status}
                      </span>
                      <div className="min-w-0 flex-1">
                        <p className="text-[12.5px] font-medium text-fg">{action.title}</p>
                        <p className="mt-0.5 text-[11.5px] leading-relaxed text-muted">{action.recommendation}</p>
                      </div>
                    </li>
                  ))}
                </ol>
              </section>
            )}

            <section className="mt-3 border border-line bg-surface">
              <header className="flex min-h-9 flex-wrap items-center gap-2 border-b border-line px-3 py-2">
                <h2 className="font-mono text-[10.5px] font-medium tracking-[0.12em] text-muted uppercase">All security checks</h2>
                <span className="ml-auto font-mono text-[10px] text-faint">{checks.length} checks · read-only</span>
              </header>
              {checks.length === 0 ? (
                <div className="px-3 py-6 text-center text-[12px] text-muted">
                  No checks yet. Run a scan from the TUI (press s) or run <span className="font-mono">vulnwatch scan</span> on the server.
                </div>
              ) : (
                <ul className="divide-y divide-line">
                  {checks.map((check) => (
                    <li key={check.id} className="px-3 py-3">
                      <div className="flex flex-wrap items-start gap-x-3 gap-y-1.5">
                        <span className={cn('inline-flex shrink-0 items-center gap-1 border px-1.5 py-0.5 font-mono text-[9.5px] uppercase', STATUS_STYLE[check.status] ?? STATUS_STYLE.unknown)}>
                          <StatusIcon status={check.status} className="size-3" />
                          {check.status}
                        </span>
                        <div className="min-w-0 flex-1">
                          <p className="text-[13px] font-medium text-fg">{check.title}</p>
                          <p className="mt-1 font-mono text-[9.5px] tracking-[0.08em] text-faint uppercase">
                            {check.category} · severity {check.severity}
                            {typeof check.weight === 'number' ? ` · weight ${check.weight}` : ''}
                          </p>
                        </div>
                      </div>
                      <p className="mt-2 text-[12px] leading-relaxed text-muted">{check.detail}</p>
                      {check.recommendation && (
                        <p className="mt-1.5 flex items-start gap-1.5 text-[12px] leading-relaxed text-fg">
                          <ArrowRight className="mt-0.5 size-3.5 shrink-0 text-faint" aria-hidden />
                          <span><span className="text-faint">Fix: </span>{check.recommendation}</span>
                        </p>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <p className="mt-3 border-t border-line pt-3 font-mono text-[10px] leading-relaxed text-faint">
              Server Protection only reads host facts and lists manual fixes. It does not run firewall, SSH, sudo or package commands from this page. Apply changes in a safe session, then run a new scan to confirm the score.
            </p>
          </>
        )}
      </div>
    </div>
  )
}
