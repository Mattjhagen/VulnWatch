import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Ban,
  BookOpen,
  CheckCircle2,
  Clock,
  FileText,
  Filter,
  Globe,
  Lightbulb,
  ListChecks,
  Lock,
  Pause,
  Play,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Target,
  Terminal,
  Timer,
  XCircle,
} from 'lucide-react'
import { type ReactNode, useEffect, useMemo, useState } from 'react'

import { cn } from '@/lib/cn'
import { Link } from '@/lib/router'
import {
  ACTION_BY_ID,
  ACTIONS,
  type ActionId,
  type CveDef,
  CVES,
  endShift,
  formatClock,
  getReport,
  getThreat,
  GLOSSARY,
  HOST_BY_ID,
  HOSTS,
  type HostDef,
  type Incident,
  type IncidentStatus,
  KILL_CHAIN,
  type LogSeverity,
  MAX_ACTIVE_INCIDENTS,
  newShift,
  type OpsState,
  patchCve,
  respond,
  returnHostToService,
  SEVERITY_ORDER,
  SHIFT_SECONDS,
  shiftRemaining,
  STORAGE_KEY,
  type Severity,
  type ShiftReport,
  tick,
  ZONE_LABELS,
  hostStatus,
} from './model'

const TONE_BORDER: Record<string, string> = {
  critical: 'border-danger/45 bg-danger/10 text-danger',
  high: 'border-progress/45 bg-progress/10 text-progress',
  medium: 'border-review/45 bg-review/10 text-review',
  low: 'border-line-strong bg-surface-2 text-muted',
  good: 'border-done/45 bg-done/10 text-done',
  info: 'border-line-strong bg-surface-2 text-muted',
  neutral: 'border-line-strong bg-surface-2 text-muted',
}

const SEV_COLOR: Record<Severity, string> = {
  critical: 'var(--c-blocked)',
  high: 'var(--c-progress)',
  medium: 'var(--c-review)',
  low: 'var(--c-muted)',
}

const STATUS_COLOR: Record<string, string> = {
  online: 'var(--c-done)',
  targeted: 'var(--c-progress)',
  compromised: 'var(--c-blocked)',
  isolated: 'var(--c-muted)',
}

const LOG_COLOR: Record<LogSeverity, string> = {
  info: 'text-faint',
  low: 'text-muted',
  medium: 'text-review',
  high: 'text-progress',
  critical: 'text-danger',
}

function loadState(): OpsState {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<OpsState>
      if (
        parsed &&
        parsed.version === 1 &&
        typeof parsed.tick === 'number' &&
        Array.isArray(parsed.incidents) &&
        Array.isArray(parsed.logs) &&
        parsed.hostStates &&
        typeof parsed.hostStates === 'object'
      ) {
        return parsed as OpsState
      }
    }
  } catch {
    /* ignore corrupt or blocked storage */
  }
  return newShift(1)
}

function Badge({ tone = 'neutral', children, className }: { tone?: string; children: ReactNode; className?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-1 border px-1.5 py-0.5 font-mono text-[9.5px] leading-none uppercase tracking-wide', TONE_BORDER[tone] ?? TONE_BORDER.neutral, className)}>
      {children}
    </span>
  )
}

function Panel({ title, meta, children, className, bodyClassName }: { title: ReactNode; meta?: ReactNode; children: ReactNode; className?: string; bodyClassName?: string }) {
  return (
    <section className={cn('border border-line bg-surface', className)}>
      <header className="flex min-h-9 items-center gap-2 border-b border-line px-3 py-2">
        <h2 className="font-mono text-[10.5px] font-medium tracking-[0.12em] text-muted uppercase">{title}</h2>
        {meta !== undefined && <div className="ml-auto flex items-center gap-2 text-[10px] text-faint">{meta}</div>}
      </header>
      <div className={bodyClassName}>{children}</div>
    </section>
  )
}

function ActionIcon({ id, className = 'size-3.5' }: { id: ActionId; className?: string }) {
  switch (id) {
    case 'isolate':
      return <Lock className={className} aria-hidden />
    case 'block':
      return <Ban className={className} aria-hidden />
    case 'patch':
      return <ShieldCheck className={className} aria-hidden />
    case 'reset':
      return <RotateCcw className={className} aria-hidden />
    case 'filter':
      return <Filter className={className} aria-hidden />
    case 'ignore':
      return <CheckCircle2 className={className} aria-hidden />
  }
}

function StatusIcon({ status }: { status: IncidentStatus }) {
  if (status === 'resolved') return <CheckCircle2 className="size-3.5 shrink-0 text-done" aria-hidden />
  if (status === 'missed') return <XCircle className="size-3.5 shrink-0 text-danger" aria-hidden />
  return <Activity className="size-3.5 shrink-0 text-progress" aria-hidden />
}

function LessonCard({ lesson }: { lesson: Incident['lesson'] }) {
  return (
    <div className="border border-line bg-surface-2/60 p-3">
      <p className="flex items-center gap-2 font-mono text-[10px] tracking-[0.12em] text-muted uppercase">
        <BookOpen className="size-3.5" aria-hidden /> What you learned
      </p>
      <p className="mt-1.5 text-[13px] font-medium text-fg">{lesson.title}</p>
      <p className="mt-1 text-[12px] leading-relaxed text-muted">{lesson.body}</p>
      <ul className="mt-2 space-y-1">
        {lesson.takeaways.map((item) => (
          <li key={item} className="flex gap-1.5 text-[11.5px] leading-snug text-fg/85">
            <span className="text-done" aria-hidden>✓</span>
            <span>{item}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

const MAP_POINTS: Record<string, { x: number; y: number }> = {
  attacker: { x: 68, y: 190 },
  ...Object.fromEntries(HOSTS.map((h) => [h.id, { x: h.x, y: h.y }])),
}

const STATIC_LINKS: [string, string][] = [
  ['attacker', 'fw-edge'],
  ['fw-edge', 'web-01'],
  ['fw-edge', 'mail-01'],
  ['fw-edge', 'vpn-01'],
  ['fw-edge', 'dc-01'],
  ['dc-01', 'ws-01'],
  ['dc-01', 'ws-02'],
  ['dc-01', 'db-01'],
  ['dc-01', 'file-01'],
  ['ws-01', 'file-01'],
  ['ws-02', 'backup-01'],
]

function NetworkMap({ state, openIncidents, onSelectHost }: { state: OpsState; openIncidents: Incident[]; onSelectHost: (id: string) => void }) {
  const activeAttacks = openIncidents.filter((inc) => !inc.benign)
  const blockedCount = state.blockedIps.length
  return (
    <Panel
      title="Network map"
      meta={<span>Click a node · red dashed path = open threat</span>}
      bodyClassName="p-0"
    >
      <div className="overflow-x-auto">
        <svg viewBox="0 0 880 380" className="h-auto min-w-[700px] w-full" role="img" aria-label="Simulated network map with edge, DMZ, core and data zones. Click a host to inspect it.">
          <rect x="8" y="8" width="120" height="364" fill="var(--c-bg)" stroke="var(--c-line)" />
          <text x="16" y="24" fontSize="9" fill="var(--c-faint)" fontFamily="Geist Mono, monospace" letterSpacing="1.2">
            INTERNET
          </text>
          {ZONE_LABELS.map((zone) => (
            <g key={zone.zone}>
              <rect x={zone.x} y="8" width={zone.width} height="364" fill="var(--c-bg)" stroke="var(--c-line)" />
              <text x={zone.x + 8} y="24" fontSize="9" fill="var(--c-faint)" fontFamily="Geist Mono, monospace" letterSpacing="1.2">
                {zone.label}
              </text>
            </g>
          ))}

          {STATIC_LINKS.map(([from, to]) => {
            const a = MAP_POINTS[from]
            const b = MAP_POINTS[to]
            if (!a || !b) return null
            return (
              <path
                key={`${from}-${to}`}
                d={`M ${a.x} ${a.y} Q ${(a.x + b.x) / 2} ${(a.y + b.y) / 2 + (from === 'attacker' ? 0 : 24)} ${b.x} ${b.y}`}
                fill="none"
                stroke="var(--c-line-strong)"
                strokeWidth="1"
                opacity="0.55"
              />
            )
          })}

          {activeAttacks.map((inc) => {
            const target = MAP_POINTS[inc.targetHostId]
            if (!target) return null
            const start = MAP_POINTS.attacker
            const midX = (start.x + target.x) / 2
            const midY = (start.y + target.y) / 2 + (target.y < 190 ? -28 : target.y > 190 ? 28 : 0)
            const color = SEV_COLOR[inc.severity]
            return (
              <g key={`attack-${inc.id}`}>
                <path
                  d={`M ${start.x} ${start.y} Q ${midX} ${midY} ${target.x} ${target.y}`}
                  fill="none"
                  stroke={color}
                  strokeWidth="1.6"
                  className="ops-attack-line"
                  opacity="0.85"
                />
                <circle cx={start.x} cy={start.y} r="4" fill={color} />
                <circle cx={target.x} cy={target.y} r="5" fill={color} opacity="0.7" />
              </g>
            )
          })}

          <g transform="translate(12 158)">
            <rect width="112" height="64" fill="var(--c-surface-2)" stroke="var(--c-line-strong)" strokeDasharray="4 3" />
            <text x="56" y="24" textAnchor="middle" fontSize="10.5" fontWeight="600" fill="var(--c-fg)" fontFamily="Geist, sans-serif">
              Internet
            </text>
            <text x="56" y="39" textAnchor="middle" fontSize="8.5" fill="var(--c-muted)" fontFamily="Geist, sans-serif">
              untrusted source
            </text>
            <text x="56" y="52" textAnchor="middle" fontSize="8" fill="var(--c-faint)" fontFamily="Geist Mono, monospace">
              simulated
            </text>
          </g>

          {HOSTS.map((host) => {
            const status = hostStatus(state, host.id)
            const selected = host.id === state.selectedHostId
            const color = STATUS_COLOR[status] ?? STATUS_COLOR.online
            return (
              <g
                key={host.id}
                transform={`translate(${host.x - 63}, ${host.y - 29})`}
                role="button"
                tabIndex={0}
                aria-label={`${host.name}, ${status}`}
                className="cursor-pointer outline-none"
                onClick={() => onSelectHost(host.id)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault()
                    onSelectHost(host.id)
                  }
                }}
              >
                {(status === 'targeted' || status === 'compromised') && (
                  <rect x="-3" y="-3" width="132" height="64" fill="none" stroke={color} strokeWidth="1" className="ops-node-ring" pointerEvents="none" />
                )}
                <rect
                  width="126"
                  height="58"
                  fill={selected ? 'var(--c-surface-2)' : 'var(--c-surface)'}
                  stroke={selected ? 'var(--c-fg)' : status === 'online' ? 'var(--c-line-strong)' : color}
                  strokeWidth={selected ? 2 : 1.2}
                />
                <circle cx="11" cy="13" r="3" fill={color} />
                <text x="19" y="17" fontSize="10.5" fontWeight="600" fill="var(--c-fg)" fontFamily="Geist, sans-serif">
                  {host.shortName}
                </text>
                <text x="8" y="33" fontSize="8.5" fill="var(--c-muted)" fontFamily="Geist, sans-serif">
                  {host.role.length > 24 ? `${host.role.slice(0, 23)}…` : host.role}
                </text>
                <text x="8" y="47" fontSize="8" fill="var(--c-faint)" fontFamily="Geist Mono, monospace">
                  {host.ip}
                </text>
                {status !== 'online' && (
                  <text x="118" y="17" textAnchor="end" fontSize="7" fill={color} fontFamily="Geist Mono, monospace" letterSpacing="0.5">
                    {status === 'compromised' ? 'BREACH' : status === 'isolated' ? 'ISOLATED' : 'TARGET'}
                  </text>
                )}
              </g>
            )
          })}
        </svg>
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-line px-3 py-2 text-[10.5px] text-muted">
        <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-done" /> Online</span>
        <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-progress" /> Targeted</span>
        <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-danger" /> Compromised</span>
        <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-muted" /> Isolated</span>
        <span className="ml-auto font-mono text-[10px] text-faint">blocklist {blockedCount} · simulated topology</span>
      </div>
    </Panel>
  )
}

function HostInspector({
  state,
  host,
  onReturn,
  onPatchCve,
}: {
  state: OpsState
  host: HostDef
  onReturn: (hostId: string) => void
  onPatchCve: (cveId: string) => void
}) {
  const status = hostStatus(state, host.id)
  const hostIncidents = state.incidents.filter((i) => i.targetHostId === host.id)
  const openAlerts = hostIncidents.filter((i) => i.status === 'open')
  const missed = hostIncidents.filter((i) => i.status === 'missed' && !i.remediated && !i.benign)
  const cves = host.cves.map((id) => CVES.find((c) => c.id === id)).filter((c): c is CveDef => Boolean(c))
  return (
    <Panel title="Host inspector" meta="simulated host" bodyClassName="p-3">
      <div className="flex items-start justify-between gap-2">
        <div>
          <h3 className="text-[15px] font-medium leading-tight text-fg">{host.name}</h3>
          <p className="mt-0.5 text-[11.5px] text-muted">{host.role}</p>
        </div>
        <Badge tone={status === 'online' ? 'good' : status === 'isolated' ? 'low' : status === 'compromised' ? 'critical' : 'high'}>{status}</Badge>
      </div>
      <dl className="mt-3 grid grid-cols-2 gap-x-3 gap-y-2 border-y border-line py-2 text-[11px]">
        <div>
          <dt className="font-mono text-[9px] tracking-wider text-faint uppercase">IP</dt>
          <dd className="mt-0.5 font-mono text-fg">{host.ip}</dd>
        </div>
        <div>
          <dt className="font-mono text-[9px] tracking-wider text-faint uppercase">Zone</dt>
          <dd className="mt-0.5 font-mono text-fg uppercase">{host.zone}</dd>
        </div>
        <div className="col-span-2">
          <dt className="font-mono text-[9px] tracking-wider text-faint uppercase">System</dt>
          <dd className="mt-0.5 text-fg">{host.os}</dd>
        </div>
        <div className="col-span-2">
          <dt className="font-mono text-[9px] tracking-wider text-faint uppercase">Services</dt>
          <dd className="mt-1 flex flex-wrap gap-1">
            {host.services.map((service) => (
              <span key={service} className="border border-line bg-surface-2 px-1.5 py-0.5 font-mono text-[9.5px] text-muted">{service}</span>
            ))}
          </dd>
        </div>
      </dl>

      <div className="mt-2.5">
        <p className="font-mono text-[9px] tracking-wider text-faint uppercase">Business importance</p>
        <div className="mt-1 flex gap-1" aria-label={`Criticality ${host.criticality} of 5`}>
          {[1, 2, 3, 4, 5].map((n) => (
            <span key={n} className={cn('h-1.5 flex-1', n <= host.criticality ? 'bg-fg/70' : 'bg-line')} />
          ))}
        </div>
      </div>

      <div className="mt-3">
        <p className="font-mono text-[9px] tracking-wider text-faint uppercase">Exposure and alerts</p>
        <div className="mt-1 space-y-1 text-[11px]">
          <p className="flex items-center justify-between gap-2">
            <span className="text-muted">Open alerts on host</span>
            <span className={cn('font-mono', openAlerts.length ? 'text-progress' : 'text-muted')}>{openAlerts.length}</span>
          </p>
          <p className="flex items-center justify-between gap-2">
            <span className="text-muted">Unresolved breaches</span>
            <span className={cn('font-mono', missed.length ? 'text-danger' : 'text-muted')}>{missed.length}</span>
          </p>
        </div>
      </div>

      {cves.length > 0 && (
        <div className="mt-3">
          <p className="font-mono text-[9px] tracking-wider text-faint uppercase">Simulated CVEs</p>
          <div className="mt-1 space-y-1">
            {cves.map((cve) => {
              const patched = state.patchedCves.includes(cve.id)
              return (
                <div key={cve.id} className="flex items-center gap-2 border border-line bg-bg px-2 py-1.5">
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-mono text-[10px] text-fg">{cve.id}</p>
                    <p className="truncate text-[10px] text-muted">{cve.title}</p>
                  </div>
                  {patched ? (
                    <Badge tone="good">patched</Badge>
                  ) : (
                    <button
                      type="button"
                      onClick={() => onPatchCve(cve.id)}
                      disabled={state.ended}
                      className="border border-line-strong px-2 py-1 font-mono text-[9.5px] text-fg transition-colors hover:bg-surface-2 disabled:opacity-40"
                    >
                      Patch
                    </button>
                  )}
                </div>
              )
            })}
          </div>
        </div>
      )}

      {(status === 'isolated' || status === 'compromised') && (
        <button
          type="button"
          onClick={() => onReturn(host.id)}
          className="mt-3 flex w-full items-center justify-center gap-2 border border-line-strong bg-surface-2 px-2.5 py-2 text-[12px] font-medium text-fg transition-colors hover:bg-raised active:translate-y-px"
        >
          <RotateCcw className="size-3.5" aria-hidden />
          {status === 'isolated' ? 'Return host to service' : 'Rebuild host from clean image'}
        </button>
      )}
      <p className="mt-3 text-[10.5px] leading-snug text-faint">Click a node on the map to inspect its role, services, flaws and status.</p>
    </Panel>
  )
}

function AlertQueue({
  state,
  openIncidents,
  historyIncidents,
  selectedId,
  onSelect,
}: {
  state: OpsState
  openIncidents: Incident[]
  historyIncidents: Incident[]
  selectedId: string | null
  onSelect: (id: string) => void
}) {
  return (
    <Panel title="Alert queue" meta={`${openIncidents.length} open · max ${MAX_ACTIVE_INCIDENTS}`} bodyClassName="p-2">
      {openIncidents.length === 0 && (
        <div className="border border-dashed border-line px-3 py-5 text-center">
          <ShieldCheck className="mx-auto size-5 text-done" aria-hidden />
          <p className="mt-2 text-[12px] font-medium text-fg">No open alerts</p>
          <p className="mt-1 text-[11px] leading-snug text-muted">Watch the telemetry, patch a simulated CVE, or wait for the next alert.</p>
        </div>
      )}
      <div className="space-y-1.5">
        {openIncidents.map((inc) => {
          const selected = inc.id === selectedId
          const left = Math.max(0, inc.dueTick - state.tick)
          return (
            <button
              key={inc.id}
              type="button"
              onClick={() => onSelect(inc.id)}
              aria-pressed={selected}
              className={cn(
                'block w-full border px-2.5 py-2 text-left transition-colors',
                selected ? 'border-fg/70 bg-surface-2' : 'border-line bg-bg hover:border-line-strong hover:bg-surface-2/60',
              )}
            >
              <span className="flex items-center gap-1.5">
                <Badge tone={inc.severity}>{inc.severity}</Badge>
                {inc.benign && <Badge tone="low">verify</Badge>}
                <span className={cn('ml-auto font-mono text-[10px]', left <= 20 ? 'text-danger' : left <= 45 ? 'text-progress' : 'text-muted')}>
                  <Clock className="mr-0.5 inline size-3" aria-hidden /> {formatClock(left)}
                </span>
              </span>
              <span className="mt-1.5 block text-[12.5px] leading-snug font-medium text-fg">{inc.title}</span>
              <span className="mt-1 block font-mono text-[10px] text-muted">
                {inc.targetHostName} · {inc.tactic}
              </span>
              {inc.feedback?.tone === 'bad' && (
                <span className="mt-1 block text-[10.5px] text-danger">Last action was not right. Read the hint and try again.</span>
              )}
            </button>
          )
        })}
      </div>

      {historyIncidents.length > 0 && (
        <div className="mt-2 border-t border-line pt-2">
          <p className="px-1 pb-1.5 font-mono text-[9.5px] tracking-[0.12em] text-faint uppercase">Recent outcomes</p>
          <div className="space-y-1">
            {historyIncidents.slice(0, 6).map((inc) => {
              const selected = inc.id === selectedId
              return (
                <button
                  key={inc.id}
                  type="button"
                  onClick={() => onSelect(inc.id)}
                  className={cn(
                    'flex w-full items-center gap-2 border px-2 py-1.5 text-left text-[11px] transition-colors',
                    selected ? 'border-fg/60 bg-surface-2 text-fg' : 'border-transparent text-muted hover:border-line hover:bg-surface-2/50 hover:text-fg',
                  )}
                >
                  <StatusIcon status={inc.status} />
                  <span className="min-w-0 flex-1 truncate">{inc.title}</span>
                  <span className={cn('shrink-0 font-mono text-[9px] uppercase', inc.status === 'resolved' ? 'text-done' : 'text-danger')}>{inc.status}</span>
                </button>
              )
            })}
          </div>
        </div>
      )}
    </Panel>
  )
}

function CveBoard({ state, onPatch }: { state: OpsState; onPatch: (cveId: string) => void }) {
  return (
    <Panel title="Vulnerability board" meta={`${state.patchedCves.length}/${CVES.length} patched · simulated CVEs`} bodyClassName="space-y-1.5 p-2">
      {CVES.map((cve) => {
        const patched = state.patchedCves.includes(cve.id)
        const hosts = cve.affectedHostIds.map((id) => HOST_BY_ID[id]?.shortName ?? id).join(', ')
        return (
          <div key={cve.id} className={cn('border p-2.5', patched ? 'border-line/70 bg-surface-2/40' : 'border-line bg-bg')}>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-mono text-[10.5px] font-medium text-fg">{cve.id}</span>
              <Badge tone={cve.severity}>{cve.severity}</Badge>
              {cve.kev && <Badge tone="high">KEV</Badge>}
              <span className="ml-auto font-mono text-[10px] text-muted">CVSS {cve.cvss.toFixed(1)}</span>
            </div>
            <p className="mt-1.5 text-[12px] leading-snug font-medium text-fg">{cve.title}</p>
            <p className="mt-1 text-[11px] leading-snug text-muted">{cve.summary}</p>
            <div className="mt-2 flex items-center gap-2">
              <span className="min-w-0 flex-1 truncate font-mono text-[10px] text-faint">{hosts} · fix: {cve.fixedIn}</span>
              {patched ? (
                <span className="flex shrink-0 items-center gap-1 font-mono text-[10px] text-done"><CheckCircle2 className="size-3" aria-hidden /> Patched</span>
              ) : (
                <button
                  type="button"
                  onClick={() => onPatch(cve.id)}
                  disabled={state.ended}
                  className="shrink-0 border border-line-strong px-2 py-1 font-mono text-[10px] text-fg transition-colors hover:bg-surface-2 active:translate-y-px disabled:opacity-40"
                >
                  Patch now
                </button>
              )}
            </div>
          </div>
        )
      })}
    </Panel>
  )
}

function ResponseConsole({
  state,
  incident,
  openIncidents,
  onRespond,
  onNext,
}: {
  state: OpsState
  incident: Incident | null
  openIncidents: Incident[]
  onRespond: (id: string, action: ActionId) => void
  onNext: (id: string) => void
}) {
  const [hintOpen, setHintOpen] = useState(false)
  useEffect(() => {
    setHintOpen(false)
  }, [incident?.id])

  if (!incident) {
    return (
      <Panel title="Response console" bodyClassName="flex min-h-[320px] flex-col items-center justify-center p-6 text-center">
        <Terminal className="size-6 text-muted" aria-hidden />
        <p className="mt-2 text-[13px] font-medium text-fg">Choose an alert to begin</p>
        <p className="mt-1 max-w-sm text-[11.5px] leading-snug text-muted">Read the evidence, pick the response that fits, and learn from the feedback. Every alert has a short lesson.</p>
      </Panel>
    )
  }

  const left = Math.max(0, incident.dueTick - state.tick)
  const cve = incident.cveId ? CVES.find((c) => c.id === incident.cveId) : undefined
  return (
    <Panel
      title="Response console"
      meta={
        <span className="flex items-center gap-1.5">
          <Target className="size-3" aria-hidden /> {incident.targetHostName}
        </span>
      }
      bodyClassName="p-3 sm:p-4"
    >
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge tone={incident.severity}>{incident.severity}</Badge>
        <Badge tone={incident.status === 'resolved' ? 'good' : incident.status === 'missed' ? 'critical' : 'high'}>
          {incident.status === 'open' ? `open · due ${formatClock(left)}` : incident.status}
        </Badge>
        {incident.benign && <Badge tone="low">verify context</Badge>}
        {cve && <Badge tone="neutral">{cve.id}</Badge>}
      </div>
      <h3 className="mt-2 text-[18px] leading-tight font-medium text-fg">{incident.title}</h3>
      <p className="mt-1.5 text-[12.5px] leading-relaxed text-muted">{incident.summary}</p>

      <div className="mt-3 grid gap-2 sm:grid-cols-2">
        {incident.evidence.map((item) => (
          <div key={item.label} className="border border-line bg-bg px-2.5 py-2">
            <p className="font-mono text-[9px] tracking-wider text-faint uppercase">{item.label}</p>
            <p className="mt-0.5 font-mono text-[10.5px] leading-snug break-words text-fg">{item.value}</p>
          </div>
        ))}
      </div>

      <div className="mt-3 flex flex-wrap gap-1.5">
        {incident.indicators.map((item) => (
          <span key={`${item.label}-${item.value}`} className="border border-line bg-surface-2 px-2 py-1 font-mono text-[10px] text-muted">
            <span className="text-faint">{item.label}:</span> <span className="text-fg">{item.value}</span>
          </span>
        ))}
      </div>

      <div className="mt-3 border border-line bg-bg p-2.5">
        <p className="flex items-center gap-2 font-mono text-[9.5px] tracking-[0.12em] text-faint uppercase">
          <Target className="size-3" aria-hidden /> MITRE ATT&CK style clue
        </p>
        <div className="mt-1.5 grid gap-1 sm:grid-cols-2">
          <p className="text-[11.5px] text-fg"><span className="text-muted">Tactic:</span> {incident.tactic}</p>
          <p className="text-[11.5px] text-fg"><span className="text-muted">Technique:</span> {incident.technique}</p>
          <p className="text-[11.5px] text-fg"><span className="text-muted">Kill-chain stage:</span> {KILL_CHAIN[incident.stage]?.name ?? 'Unknown'}</p>
          <p className="font-mono text-[10px] text-muted">attacker source {incident.attackerIp} ({incident.attacker})</p>
        </div>
        <p className="mt-1.5 text-[10.5px] leading-snug text-faint">MITRE ATT&CK is a public map of attacker goals (tactics) and methods (techniques). This range uses simplified labels.</p>
      </div>

      {incident.status === 'open' && (
        <div className="mt-3">
          <button
            type="button"
            onClick={() => setHintOpen((v) => !v)}
            aria-expanded={hintOpen}
            className="inline-flex items-center gap-1.5 border border-line bg-bg px-2.5 py-1.5 font-mono text-[10.5px] text-muted transition-colors hover:border-line-strong hover:text-fg"
          >
            <Lightbulb className={cn('size-3.5', hintOpen ? 'text-progress' : '')} aria-hidden />
            {hintOpen ? 'Hide analyst hint' : 'Show analyst hint'}
          </button>
          {hintOpen && <p className="mt-1.5 border border-progress/30 bg-progress/5 px-3 py-2 text-[12px] leading-relaxed text-fg">{incident.hint}</p>}
        </div>
      )}

      <div className="mt-3">
        <p className="flex items-center gap-1.5 font-mono text-[9.5px] tracking-[0.12em] text-faint uppercase">
          <ListChecks className="size-3" aria-hidden /> Response playbook
        </p>
        <ol className="mt-1.5 space-y-1">
          {incident.playbook.map((step, index) => (
            <li key={step} className="flex gap-2 text-[11.5px] leading-snug text-muted">
              <span className="font-mono text-[10px] text-faint">{index + 1}.</span>
              <span>{step}</span>
            </li>
          ))}
        </ol>
      </div>

      {incident.status === 'open' && incident.feedback?.tone === 'bad' && (
        <div role="status" className="mt-3 border border-danger/45 bg-danger/10 p-3">
          <p className="flex items-center gap-2 text-[12px] font-medium text-danger">
            <XCircle className="size-4" aria-hidden /> Not quite — the alert stays open
          </p>
          <p className="mt-1.5 text-[12px] leading-relaxed text-fg/90">{incident.feedback.text}</p>
          <p className="mt-1 font-mono text-[10px] text-muted">Score -15. Read the evidence again and pick another action.</p>
        </div>
      )}

      {incident.status === 'open' && (
        <div className="mt-4">
          <p className="font-mono text-[9.5px] tracking-[0.12em] text-faint uppercase">Choose your response</p>
          <div className="mt-2 grid gap-1.5 sm:grid-cols-2">
            {ACTIONS.map((action) => (
              <button
                key={action.id}
                type="button"
                onClick={() => onRespond(incident.id, action.id)}
                disabled={state.ended}
                className="group flex items-start gap-2.5 border border-line bg-bg p-2.5 text-left transition-colors hover:border-fg/45 hover:bg-surface-2 active:translate-y-px disabled:opacity-40"
              >
                <span className="mt-0.5 flex size-6 shrink-0 items-center justify-center border border-line bg-surface text-muted transition-colors group-hover:border-line-strong group-hover:text-fg">
                  <ActionIcon id={action.id} />
                </span>
                <span className="min-w-0">
                  <span className="block text-[12.5px] font-medium text-fg">{action.label}</span>
                  <span className="mt-0.5 block text-[11px] leading-snug text-muted">{action.description}</span>
                </span>
              </button>
            ))}
          </div>
        </div>
      )}

      {incident.status === 'resolved' && incident.outcome && (
        <div className="mt-3 space-y-2.5">
          <div className="border border-done/45 bg-done/10 p-3">
            <p className="flex items-center gap-2 text-[12.5px] font-medium text-done">
              <CheckCircle2 className="size-4" aria-hidden /> Resolved with {ACTION_BY_ID[incident.outcome.action].label} (+{incident.outcome.points} pts)
            </p>
            <p className="mt-1 text-[11.5px] leading-snug text-fg/85">
              Good response. {incident.outcome.action === 'isolate' ? 'The host is isolated. Use the host inspector to return it to service when you are ready.' : 'The response is logged and the threat level drops.'}
            </p>
          </div>
          <LessonCard lesson={incident.lesson} />
          {openIncidents.length > 0 && (
            <button
              type="button"
              onClick={() => onNext(openIncidents[0].id)}
              className="inline-flex items-center gap-2 border border-fg bg-invert px-3 py-2 text-[12px] font-medium text-invert-fg transition-colors hover:bg-invert/88 active:translate-y-px"
            >
              Next open alert <ArrowRight className="size-3.5" aria-hidden />
            </button>
          )}
        </div>
      )}

      {incident.status === 'missed' && (
        <div className="mt-3 space-y-2.5">
          <div className="border border-danger/45 bg-danger/10 p-3">
            <p className="flex items-center gap-2 text-[12.5px] font-medium text-danger">
              <AlertTriangle className="size-4" aria-hidden /> Time ran out — no response in time
            </p>
            <p className="mt-1 text-[11.5px] leading-snug text-fg/85">
              {incident.benign
                ? 'The benign alert expired. Close false positives so the queue stays clear.'
                : `${incident.targetHostName} is treated as compromised. Rebuild it from the host inspector after you read the lesson.`}
            </p>
          </div>
          <LessonCard lesson={incident.lesson} />
          {openIncidents.length > 0 && (
            <button
              type="button"
              onClick={() => onNext(openIncidents[0].id)}
              className="inline-flex items-center gap-2 border border-fg bg-invert px-3 py-2 text-[12px] font-medium text-invert-fg transition-colors hover:bg-invert/88 active:translate-y-px"
            >
              Next open alert <ArrowRight className="size-3.5" aria-hidden />
            </button>
          )}
        </div>
      )}
    </Panel>
  )
}

function TelemetryPanel({ state }: { state: OpsState }) {
  const [filter, setFilter] = useState<'all' | 'warnings'>('all')
  const logs = state.logs.filter((entry) => filter === 'all' || entry.severity !== 'info')
  const live = state.running && !state.ended
  return (
    <Panel
      title="Live telemetry"
      meta={
        <span className="flex items-center gap-1.5 font-mono">
          <span className={cn('size-1.5 rounded-full', live ? 'animate-pulse bg-done' : 'bg-muted')} />
          {state.ended ? 'ended' : live ? `${state.speed}x live` : 'paused'}
        </span>
      }
      bodyClassName="p-0"
    >
      <div className="flex items-center gap-1 border-b border-line px-2 py-1.5">
        {(['all', 'warnings'] as const).map((key) => (
          <button
            key={key}
            type="button"
            onClick={() => setFilter(key)}
            aria-pressed={filter === key}
            className={cn(
              'border px-2 py-1 font-mono text-[9.5px] uppercase tracking-wide transition-colors',
              filter === key ? 'border-line-strong bg-surface-2 text-fg' : 'border-transparent text-muted hover:text-fg',
            )}
          >
            {key === 'all' ? 'All events' : 'Alerts only'}
          </button>
        ))}
        <span className="ml-auto font-mono text-[9px] text-faint">{logs.length} shown</span>
      </div>
      <div className="max-h-[295px] space-y-1 overflow-y-auto p-2 font-mono text-[10px] leading-relaxed" aria-live="polite">
        {logs.length === 0 && <p className="px-1 py-3 text-[11px] text-muted">No events match this filter yet.</p>}
        {logs.slice(0, 70).map((entry) => (
          <div key={entry.id} className="flex items-start gap-1.5 border-b border-line/60 pb-1 last:border-0">
            <span className="w-10 shrink-0 text-faint">T+{formatClock(entry.tick)}</span>
            <span className={cn('w-11 shrink-0 uppercase', LOG_COLOR[entry.severity])}>{entry.source}</span>
            <span className={cn('min-w-0 break-words', entry.severity === 'info' ? 'text-muted' : 'text-fg')}>{entry.text}</span>
          </div>
        ))}
      </div>
    </Panel>
  )
}

function FieldGuide({ openIncidents }: { openIncidents: Incident[] }) {
  const [tab, setTab] = useState<'killchain' | 'glossary'>('killchain')
  const activeStages = useMemo(() => {
    const map = new Map<number, number>()
    for (const inc of openIncidents) {
      if (inc.benign) continue
      map.set(inc.stage, (map.get(inc.stage) ?? 0) + 1)
    }
    return map
  }, [openIncidents])
  return (
    <Panel title="Field guide" meta="learn the terms" bodyClassName="p-0">
      <div className="flex border-b border-line">
        {([['killchain', 'Kill chain'], ['glossary', 'Glossary']] as const).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setTab(key)}
            aria-pressed={tab === key}
            className={cn(
              'flex-1 border-b-2 px-2 py-2 font-mono text-[10px] uppercase tracking-wide transition-colors',
              tab === key ? 'border-fg text-fg' : 'border-transparent text-muted hover:text-fg',
            )}
          >
            {label}
          </button>
        ))}
      </div>
      {tab === 'killchain' ? (
        <div className="max-h-[330px] overflow-y-auto p-2.5">
          <p className="mb-2 text-[10.5px] leading-snug text-faint">A simplified kill chain shows how an intrusion can progress. Active stages highlight from open alerts. MITRE ATT&CK maps real tactics and techniques.</p>
          <ol className="space-y-1.5">
            {KILL_CHAIN.map((stage, index) => {
              const count = activeStages.get(index) ?? 0
              const active = count > 0
              return (
                <li key={stage.name} className={cn('border px-2.5 py-2', active ? 'border-progress/40 bg-progress/5' : 'border-line bg-bg')}>
                  <div className="flex items-center gap-2">
                    <span className={cn('flex size-4 shrink-0 items-center justify-center border font-mono text-[9px]', active ? 'border-progress/60 text-progress' : 'border-line-strong text-faint')}>{index + 1}</span>
                    <span className={cn('text-[11.5px] font-medium', active ? 'text-fg' : 'text-muted')}>{stage.name}</span>
                    {active && <span className="ml-auto font-mono text-[9px] text-progress">{count} active</span>}
                  </div>
                  <p className="mt-1 pl-6 text-[10.5px] leading-snug text-muted">{stage.description}</p>
                </li>
              )
            })}
          </ol>
        </div>
      ) : (
        <dl className="max-h-[330px] space-y-2 overflow-y-auto p-2.5">
          {GLOSSARY.map((item) => (
            <div key={item.term} className="border-b border-line/70 pb-1.5 last:border-0">
              <dt className="text-[11.5px] font-medium text-fg">{item.term}</dt>
              <dd className="mt-0.5 text-[10.5px] leading-snug text-muted">{item.definition}</dd>
            </div>
          ))}
        </dl>
      )}
    </Panel>
  )
}

function ReportModal({ report, shift, onClose, onNewShift }: { report: ShiftReport; shift: number; onClose: () => void; onNewShift: () => void }) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-scrim p-3 sm:p-5" role="dialog" aria-modal="true" aria-label="After-action report">
      <div className="max-h-[92vh] w-full max-w-2xl overflow-y-auto border border-line-strong bg-surface shadow-modal">
        <div className="flex items-start justify-between gap-3 border-b border-line px-4 py-3">
          <div>
            <p className="font-mono text-[10px] tracking-[0.14em] text-muted uppercase">Shift {shift} · after-action report</p>
            <h2 className="mt-0.5 text-[19px] font-medium text-fg">How did the shift go?</h2>
          </div>
          <button type="button" onClick={onClose} className="border border-line px-2.5 py-1.5 font-mono text-[10px] text-muted transition-colors hover:border-line-strong hover:text-fg">
            Review board
          </button>
        </div>
        <div className="space-y-4 p-4">
          <div className="flex flex-wrap items-end justify-between gap-3 border border-line bg-bg p-3">
            <div>
              <p className="font-mono text-[10px] tracking-wider text-faint uppercase">Rank</p>
              <p className="mt-0.5 text-[20px] font-medium text-fg">{report.rank}</p>
              <p className="mt-1 text-[11px] text-muted">Keep practicing to reach Incident Responder.</p>
            </div>
            <div className="text-right">
              <p className="font-mono text-[10px] tracking-wider text-faint uppercase">Score</p>
              <p className="font-mono text-[26px] leading-none text-fg">{report.score}</p>
              <p className="mt-1 font-mono text-[10px] text-muted">best streak {report.bestStreak}</p>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            {[
              { label: 'Resolved', value: report.resolved, tone: 'text-done' },
              { label: 'Missed', value: report.missed, tone: report.missed ? 'text-danger' : 'text-muted' },
              { label: 'Wrong actions', value: report.wrongActions, tone: report.wrongActions ? 'text-progress' : 'text-muted' },
              { label: 'Accuracy', value: report.hasDecisions ? `${report.accuracy}%` : '—', tone: 'text-fg' },
            ].map((item) => (
              <div key={item.label} className="border border-line bg-bg p-2.5">
                <p className="font-mono text-[9.5px] tracking-wider text-faint uppercase">{item.label}</p>
                <p className={cn('mt-1 font-mono text-[18px] leading-none', item.tone)}>{item.value}</p>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border border-line bg-bg px-3 py-2 font-mono text-[10.5px] text-muted">
            <span>CVEs patched {report.patchedCves}/{report.totalCves}</span>
            <span>Open alerts at end {report.open}</span>
            <span>Threat level {report.threat.value} · {report.threat.label}</span>
          </div>

          <div>
            <p className="flex items-center gap-2 font-mono text-[10px] tracking-[0.12em] text-muted uppercase">
              <BookOpen className="size-3.5" aria-hidden /> Lessons from this shift
            </p>
            {report.lessons.length === 0 ? (
              <p className="mt-2 border border-dashed border-line px-3 py-3 text-[12px] text-muted">No completed or missed alerts yet. Try a full shift to collect lessons.</p>
            ) : (
              <div className="mt-2 space-y-2">
                {report.lessons.map((lesson) => (
                  <div key={lesson.title} className="border border-line bg-bg p-2.5">
                    <p className="text-[12px] font-medium text-fg">{lesson.title}</p>
                    <p className="mt-0.5 text-[11.5px] leading-snug text-muted">{lesson.body}</p>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2 border-t border-line pt-4">
            <button
              type="button"
              onClick={onNewShift}
              className="inline-flex items-center gap-2 border border-invert bg-invert px-3 py-2 text-[12.5px] font-medium text-invert-fg transition-colors hover:bg-invert/88 active:translate-y-px"
            >
              <RotateCcw className="size-3.5" aria-hidden /> Start a new shift
            </button>
            <button type="button" onClick={onClose} className="border border-line-strong px-3 py-2 text-[12.5px] text-fg transition-colors hover:bg-surface-2">
              Review the board
            </button>
            <p className="ml-auto font-mono text-[10px] text-faint">Progress is saved in this browser only.</p>
          </div>
        </div>
      </div>
    </div>
  )
}

export function OpsCenter() {
  const [state, setState] = useState<OpsState>(loadState)
  const [reportOpen, setReportOpen] = useState(false)

  useEffect(() => {
    if (!state.running || state.ended) return
    const id = window.setInterval(() => setState((s) => tick(s)), Math.max(120, Math.round(1000 / state.speed)))
    return () => window.clearInterval(id)
  }, [state.running, state.ended, state.speed])

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state))
    } catch {
      /* storage can be full or blocked; the range still works for this tab */
    }
  }, [state])

  useEffect(() => {
    if (state.ended) setReportOpen(true)
  }, [state.ended])

  useEffect(() => {
    document.title = 'Ops Center · Vulnwatch training range'
  }, [])

  const openIncidents = useMemo(
    () =>
      state.incidents
        .filter((i) => i.status === 'open')
        .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.dueTick - b.dueTick),
    [state.incidents],
  )
  const historyIncidents = useMemo(
    () =>
      state.incidents
        .filter((i) => i.status !== 'open')
        .sort((a, b) => b.createdAtTick - a.createdAtTick),
    [state.incidents],
  )
  const selectedIncident = state.incidents.find((i) => i.id === state.selectedIncidentId) ?? openIncidents[0] ?? null
  const selectedHost = HOST_BY_ID[state.selectedHostId] ?? HOSTS[0]
  const threat = getThreat(state)
  const report = getReport(state)
  const remaining = shiftRemaining(state)
  const live = state.running && !state.ended

  const selectIncident = (id: string) => {
    setState((s) => ({ ...s, selectedIncidentId: id }))
  }
  const selectHost = (id: string) => {
    setState((s) => ({ ...s, selectedHostId: id }))
  }
  const chooseAction = (id: string, action: ActionId) => {
    setState((s) => respond(s, id, action))
  }
  const doPatchCve = (cveId: string) => {
    setState((s) => patchCve(s, cveId))
  }
  const doReturnHost = (hostId: string) => {
    setState((s) => returnHostToService(s, hostId))
  }
  const togglePause = () => {
    setState((s) => (s.ended ? s : { ...s, running: !s.running }))
  }
  const setSpeed = (speed: 1 | 2 | 4) => {
    setState((s) => ({ ...s, speed }))
  }
  const finishShift = () => {
    setState((s) => endShift(s))
  }
  const startNew = () => {
    if (!state.ended && (state.resolved > 0 || state.missed > 0 || state.wrongActions > 0 || state.tick > 10)) {
      if (!window.confirm('Start a new shift? Current progress will be lost.')) return
    }
    setState((s) => newShift(s.shift + 1, (Date.now() ^ ((s.shift + 1) * 2654435761)) >>> 0))
    setReportOpen(false)
  }
  const dismissReport = () => setReportOpen(false)

  const threatBar = threat.tone === 'critical' ? 'bg-danger' : threat.tone === 'elevated' ? 'bg-progress' : threat.tone === 'guarded' ? 'bg-review' : 'bg-done'
  const threatText = threat.tone === 'critical' ? 'text-danger' : threat.tone === 'elevated' ? 'text-progress' : threat.tone === 'guarded' ? 'text-review' : 'text-done'

  return (
    <div className="h-full overflow-y-auto bg-bg text-fg">
      <div className="sticky top-0 z-20 border-b border-line bg-bg/92 backdrop-blur">
        <div className="mx-auto flex max-w-[1500px] flex-wrap items-center gap-2 px-3 py-2.5 sm:px-4">
          <div className="flex min-w-0 items-center gap-2.5">
            <span className="flex size-8 shrink-0 items-center justify-center border border-line-strong bg-surface-2 text-fg">
              <ShieldAlert className="size-4" aria-hidden />
            </span>
            <div className="min-w-0">
              <h1 className="truncate text-[14px] leading-tight font-medium text-fg">Security Operations Center</h1>
              <p className="truncate font-mono text-[9.5px] tracking-[0.08em] text-muted uppercase">Vulnwatch training range · simulation</p>
            </div>
          </div>
          <span className="hidden items-center gap-1.5 border border-progress/40 bg-progress/10 px-2 py-1 font-mono text-[9.5px] tracking-wide text-progress uppercase sm:inline-flex">
            <AlertTriangle className="size-3" aria-hidden /> Simulation only
          </span>
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={togglePause}
              disabled={state.ended}
              aria-label={live ? 'Pause shift' : 'Resume shift'}
              className="inline-flex h-8 items-center gap-1.5 border border-line-strong px-2.5 font-mono text-[10.5px] text-fg transition-colors hover:bg-surface-2 disabled:opacity-40"
            >
              {live ? <Pause className="size-3.5" aria-hidden /> : <Play className="size-3.5" aria-hidden />}
              {state.ended ? 'Ended' : live ? 'Pause' : 'Resume'}
            </button>
            <div className="flex h-8 items-center border border-line-strong" role="group" aria-label="Simulation speed">
              {([1, 2, 4] as const).map((speed) => (
                <button
                  key={speed}
                  type="button"
                  onClick={() => setSpeed(speed)}
                  aria-pressed={state.speed === speed}
                  className={cn(
                    'h-full px-2 font-mono text-[10px] transition-colors',
                    state.speed === speed ? 'bg-invert text-invert-fg' : 'text-muted hover:text-fg',
                  )}
                >
                  {speed}x
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={finishShift}
              disabled={state.ended}
              className="inline-flex h-8 items-center gap-1.5 border border-line-strong px-2.5 font-mono text-[10.5px] text-fg transition-colors hover:bg-surface-2 disabled:opacity-40"
            >
              <Timer className="size-3.5" aria-hidden /> End shift
            </button>
            <button
              type="button"
              onClick={startNew}
              className="inline-flex h-8 items-center gap-1.5 border border-line-strong bg-surface-2 px-2.5 font-mono text-[10.5px] text-fg transition-colors hover:bg-raised active:translate-y-px"
            >
              <RotateCcw className="size-3.5" aria-hidden /> New shift
            </button>
          </div>
        </div>
      </div>

      <div className="mx-auto max-w-[1500px] px-3 pt-3 pb-8 sm:px-4">
        <div className="flex flex-wrap items-start gap-2 border border-progress/30 bg-progress/5 px-3 py-2 text-[11.5px] leading-snug text-muted">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-progress" aria-hidden />
          <p className="min-w-0 flex-1">
            <span className="font-medium text-fg">Training simulation.</span> No real hosts, traffic or exploits are used. Watch alerts arrive, read the evidence, pick the best response and read the lesson. Click hosts on the map to inspect them. Your progress is saved in this browser.
          </p>
          <Link
            to="/app/security"
            className="inline-flex min-h-8 shrink-0 items-center gap-1.5 border border-line-strong bg-surface px-2.5 font-mono text-[10px] text-fg transition-colors hover:bg-raised"
          >
            <ShieldCheck className="size-3.5" aria-hidden /> Real server protection <ArrowRight className="size-3" aria-hidden />
          </Link>
        </div>

        <div className="mt-3 grid grid-cols-2 gap-2 lg:grid-cols-4">
          <div className="border border-line bg-surface p-3">
            <div className="flex items-center justify-between gap-2">
              <p className="font-mono text-[9.5px] tracking-[0.12em] text-faint uppercase">Threat level</p>
              <Activity className={cn('size-3.5', threatText)} aria-hidden />
            </div>
            <div className="mt-1 flex items-end gap-2">
              <span className={cn('font-mono text-[23px] leading-none', threatText)}>{threat.value}</span>
              <span className={cn('pb-0.5 text-[12px] font-medium', threatText)}>{threat.label}</span>
            </div>
            <div className="mt-2 h-1.5 w-full overflow-hidden bg-surface-2">
              <div className={cn('h-full transition-all duration-500', threatBar)} style={{ width: `${threat.value}%` }} />
            </div>
            <p className="mt-1 text-[10.5px] text-muted">Open alerts and missed events raise this.</p>
          </div>

          <div className="border border-line bg-surface p-3">
            <div className="flex items-center justify-between gap-2">
              <p className="font-mono text-[9.5px] tracking-[0.12em] text-faint uppercase">Shift clock</p>
              <span className={cn('flex items-center gap-1 font-mono text-[9px] uppercase', live ? 'text-done' : state.ended ? 'text-muted' : 'text-progress')}>
                <span className={cn('size-1.5 rounded-full', live ? 'animate-pulse bg-done' : state.ended ? 'bg-muted' : 'bg-progress')} />
                {state.ended ? 'complete' : live ? 'live' : 'paused'}
              </span>
            </div>
            <div className="mt-1 flex items-end gap-2">
              <span className="font-mono text-[23px] leading-none text-fg">{formatClock(remaining)}</span>
              <span className="pb-0.5 text-[11px] text-muted">remaining</span>
            </div>
            <div className="mt-2 h-1.5 w-full overflow-hidden bg-surface-2">
              <div className="h-full bg-fg/70 transition-all duration-500" style={{ width: `${Math.min(100, (state.tick / SHIFT_SECONDS) * 100)}%` }} />
            </div>
            <p className="mt-1 font-mono text-[10px] text-muted">Shift {state.shift} · 15 min · speed {state.speed}x</p>
          </div>

          <div className="border border-line bg-surface p-3">
            <div className="flex items-center justify-between gap-2">
              <p className="font-mono text-[9.5px] tracking-[0.12em] text-faint uppercase">Analyst score</p>
              <Shield className="size-3.5 text-muted" aria-hidden />
            </div>
            <div className="mt-1 flex items-end gap-2">
              <span className="font-mono text-[23px] leading-none text-fg">{state.score}</span>
              <span className="pb-0.5 text-[11px] text-muted">pts</span>
            </div>
            <div className="mt-2 h-1.5 w-full overflow-hidden bg-surface-2">
              <div className="h-full bg-done transition-all duration-500" style={{ width: `${Math.min(100, state.score / 8)}%` }} />
            </div>
            <p className="mt-1 font-mono text-[10px] text-muted">streak {state.streak} · best {state.bestStreak} · wrong {state.wrongActions}</p>
          </div>

          <div className="border border-line bg-surface p-3">
            <div className="flex items-center justify-between gap-2">
              <p className="font-mono text-[9.5px] tracking-[0.12em] text-faint uppercase">Alerts and fixes</p>
              <ShieldCheck className="size-3.5 text-muted" aria-hidden />
            </div>
            <div className="mt-1 flex items-end gap-2">
              <span className="font-mono text-[23px] leading-none text-fg">{openIncidents.length}</span>
              <span className="pb-0.5 text-[11px] text-muted">open now</span>
            </div>
            <div className="mt-2 h-1.5 w-full overflow-hidden bg-surface-2">
              <div className="h-full bg-progress transition-all duration-500" style={{ width: `${state.incidents.length ? Math.min(100, (openIncidents.length / MAX_ACTIVE_INCIDENTS) * 100) : 0}%` }} />
            </div>
            <p className="mt-1 font-mono text-[10px] text-muted">resolved {state.resolved} · missed {state.missed} · CVEs {state.patchedCves.length}/{CVES.length}</p>
          </div>
        </div>

        {state.ended && !reportOpen && (
          <div className="mt-3 flex flex-wrap items-center gap-2 border border-line-strong bg-surface-2 px-3 py-2 text-[12px] text-fg">
            <ShieldAlert className="size-4 text-progress" aria-hidden />
            <span className="font-medium">Shift complete.</span>
            <span className="text-muted">The board is paused. Review the after-action report when you are ready.</span>
            <button type="button" onClick={() => setReportOpen(true)} className="ml-auto border border-line-strong bg-surface px-2.5 py-1.5 font-mono text-[10px] transition-colors hover:bg-raised">
              Open report
            </button>
            <button type="button" onClick={startNew} className="border border-invert bg-invert px-2.5 py-1.5 font-mono text-[10px] text-invert-fg transition-colors hover:bg-invert/88">
              New shift
            </button>
          </div>
        )}

        <div className="mt-3 grid gap-3 xl:grid-cols-[minmax(0,1fr)_290px]">
          <NetworkMap state={state} openIncidents={openIncidents} onSelectHost={selectHost} />
          <HostInspector state={state} host={selectedHost} onReturn={doReturnHost} onPatchCve={doPatchCve} />
        </div>

        <div className="mt-3 grid items-start gap-3 xl:grid-cols-[310px_minmax(0,1fr)_310px]">
          <div className="space-y-3">
            <AlertQueue state={state} openIncidents={openIncidents} historyIncidents={historyIncidents} selectedId={selectedIncident?.id ?? null} onSelect={selectIncident} />
            <CveBoard state={state} onPatch={doPatchCve} />
          </div>
          <ResponseConsole state={state} incident={selectedIncident} openIncidents={openIncidents} onRespond={chooseAction} onNext={selectIncident} />
          <div className="space-y-3">
            <TelemetryPanel state={state} />
            <FieldGuide openIncidents={openIncidents} />
          </div>
        </div>

        <footer className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-line pt-3 font-mono text-[10px] text-faint">
          <span className="flex items-center gap-1.5"><Globe className="size-3" aria-hidden /> Training data only</span>
          <span>IPs use documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)</span>
          <span>CVEs use SIM- prefix</span>
          <span className="ml-auto flex items-center gap-1.5"><FileText className="size-3" aria-hidden /> Saved locally in this browser</span>
        </footer>
      </div>

      {state.ended && reportOpen && <ReportModal report={report} shift={state.shift} onClose={dismissReport} onNewShift={startNew} />}
    </div>
  )
}
