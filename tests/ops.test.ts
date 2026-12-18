import { expect, test } from 'bun:test'

import {
  ACTION_BY_ID,
  CVES,
  endShift,
  getReport,
  getThreat,
  hostStatus,
  mulberry32,
  newShift,
  patchCve,
  respond,
  returnHostToService,
  tick,
} from '../src/ops/model'

test('new shift starts with simulated hosts, CVEs and open alerts', () => {
  const state = newShift(1, 42)
  expect(state.running).toBe(true)
  expect(state.ended).toBe(false)
  expect(state.incidents.length).toBe(3)
  expect(state.incidents.map((i) => i.templateId)).toEqual(['phishing', 'recon', 'vuln-web'])
  expect(state.incidents.every((i) => i.status === 'open')).toBe(true)
  for (const inc of state.incidents) {
    expect(inc.targetHostName.length).toBeGreaterThan(0)
    expect(inc.evidence.length).toBeGreaterThan(0)
    expect(inc.lesson.takeaways.length).toBeGreaterThan(0)
    expect(inc.dueTick).toBeGreaterThan(0)
    expect(inc.attackerIp).toMatch(/^(192\.0\.2|198\.51\.100|203\.0\.113|10\.10)\./)
    expect(hostStatus(state, inc.targetHostId)).toBe('targeted')
  }
  const selected = state.incidents.find((i) => i.id === state.selectedIncidentId)
  expect(selected?.severity).toBe('critical')
  expect(CVES.every((c) => c.id.startsWith('SIM-CVE-'))).toBe(true)
  expect(state.logs.some((entry) => entry.source === 'SOC')).toBe(true)
})

test('wrong action gives a hint, costs points and keeps the alert open', () => {
  const state = newShift(1, 42)
  const phishing = state.incidents.find((i) => i.templateId === 'phishing')!
  expect(phishing.bestAction).toBe('reset')

  const wrong = respond(state, phishing.id, 'isolate')
  const stillOpen = wrong.incidents.find((i) => i.id === phishing.id)!
  expect(stillOpen.status).toBe('open')
  expect(stillOpen.feedback?.tone).toBe('bad')
  expect(stillOpen.feedback?.text.toLowerCase()).toContain('password')
  expect(wrong.wrongActions).toBe(1)
  expect(wrong.score).toBe(0)
  expect(wrong.streak).toBe(0)

  const right = respond(wrong, phishing.id, 'reset')
  const resolved = right.incidents.find((i) => i.id === phishing.id)!
  expect(resolved.status).toBe('resolved')
  expect(resolved.outcome?.action).toBe('reset')
  expect(resolved.outcome?.points).toBe(100)
  expect(right.resolved).toBe(1)
  expect(right.score).toBe(100)
  expect(right.streak).toBe(1)
  expect(right.lessonsSeen).toContain('phishing')
  expect(hostStatus(right, phishing.targetHostId)).toBe('online')
  expect(respond(right, phishing.id, 'reset')).toBe(right)
})

test('tick advances the clock, logs benign activity, spawns alerts and respects the active cap', () => {
  const start = newShift(1, 7)
  const stillOpen = tick({ ...start, nextIncidentAt: 1, nextEventAt: 999 }, mulberry32(3))
  expect(stillOpen.incidents.length).toBe(3)
  expect(stillOpen.incidents.filter((i) => i.status === 'open').length).toBe(3)
  expect(stillOpen.nextIncidentAt).toBeGreaterThan(stillOpen.tick)

  let acted = start
  for (const inc of start.incidents) acted = respond(acted, inc.id, inc.bestAction)
  expect(acted.incidents.filter((i) => i.status === 'open').length).toBe(0)

  const before = { ...acted, nextIncidentAt: acted.tick + 1, nextEventAt: acted.tick + 1 }
  const next = tick(before, mulberry32(99))
  expect(next.tick).toBe(acted.tick + 1)
  expect(next.incidents.filter((i) => i.status === 'open').length).toBe(1)
  expect(next.logs[0].source).toBe('ALERT')
  const spawned = next.incidents.find((i) => i.status === 'open')!
  expect(spawned.targetHostName.length).toBeGreaterThan(0)
  expect(next.logs.some((entry) => entry.severity === 'info')).toBe(true)

  const pausedInput = { ...before, running: false }
  const paused = tick(pausedInput, mulberry32(1))
  expect(paused).toBe(pausedInput)
})

test('a missed deadline compromises the host and a rebuild returns it to service', () => {
  const start = newShift(1, 42)
  const vuln = start.incidents.find((i) => i.templateId === 'vuln-web')!
  const beforeThreat = getThreat(start).value
  const nearDeadline = { ...start, tick: vuln.dueTick - 1, nextIncidentAt: 999, nextEventAt: 999 }

  const missedState = tick(nearDeadline, mulberry32(2))
  const missed = missedState.incidents.find((i) => i.id === vuln.id)!
  expect(missed.status).toBe('missed')
  expect(missedState.missed).toBe(1)
  expect(missedState.score).toBe(0)
  expect(hostStatus(missedState, vuln.targetHostId)).toBe('compromised')
  expect(getThreat(missedState).value).toBeGreaterThan(beforeThreat)

  const rebuilt = returnHostToService(missedState, vuln.targetHostId)
  expect(hostStatus(rebuilt, vuln.targetHostId)).toBe('online')
  expect(rebuilt.incidents.find((i) => i.id === vuln.id)?.remediated).toBe(true)
  expect(rebuilt.logs[0].text.toLowerCase()).toContain('rebuilt')
  const after = tick({ ...rebuilt, nextIncidentAt: 999, nextEventAt: 999 }, mulberry32(2))
  expect(hostStatus(after, vuln.targetHostId)).toBe('online')
})

test('patching a CVE resolves a linked alert and gives remediation credit when there is no open alert', () => {
  const start = newShift(1, 42)
  const beforeThreat = getThreat(start).value
  const patched = patchCve(start, 'SIM-CVE-2026-1042')
  expect(patched.patchedCves).toContain('SIM-CVE-2026-1042')
  const vuln = patched.incidents.find((i) => i.templateId === 'vuln-web')!
  expect(vuln.status).toBe('resolved')
  expect(vuln.outcome?.action).toBe('patch')
  expect(patched.resolved).toBe(1)
  expect(patched.score).toBeGreaterThan(0)
  expect(getThreat(patched).value).toBeLessThan(beforeThreat)

  const noOp = patchCve(patched, 'SIM-CVE-2026-1042')
  expect(noOp).toBe(patched)

  const early = patchCve(start, 'SIM-CVE-2026-1210')
  expect(early.patchedCves).toContain('SIM-CVE-2026-1210')
  expect(early.score).toBe(30)
  expect(early.lessonsSeen).toContain('vuln-mgmt')
})

test('isolation keeps a host isolated until the analyst returns it, and ending a shift produces a report', () => {
  let state = newShift(1, 42)
  const isolateAction = Object.values(ACTION_BY_ID).find((a) => a.id === 'isolate')!
  expect(isolateAction.label).toBe('Isolate host')
  const phishing = state.incidents.find((i) => i.templateId === 'phishing')!
  const resolved = respond(state, phishing.id, 'reset')
  expect(hostStatus(resolved, phishing.targetHostId)).toBe('online')

  const isolated = {
    ...resolved,
    hostStates: { ...resolved.hostStates, 'web-01': { status: 'isolated' as const } },
  }
  const stillIsolated = respond(isolated, state.incidents.find((i) => i.templateId === 'vuln-web')!.id, 'patch')
  expect(hostStatus(stillIsolated, 'web-01')).toBe('isolated')
  const returned = returnHostToService(stillIsolated, 'web-01')
  expect(hostStatus(returned, 'web-01')).toBe('online')

  const ended = endShift(returned)
  expect(ended.ended).toBe(true)
  expect(ended.running).toBe(false)
  expect(tick(ended, mulberry32(1))).toBe(ended)
  expect(respond(ended, ended.incidents.find((i) => i.status === 'open')?.id ?? 'none', 'block')).toBe(ended)
  expect(patchCve(ended, 'SIM-CVE-2026-1088')).toBe(ended)

  const report = getReport(ended)
  expect(report.totalCves).toBe(CVES.length)
  expect(report.patchedCves).toBe(1)
  expect(report.resolved).toBe(2)
  expect(report.rank).toBe('Alert Triage Trainee')
  expect(report.lessons.some((lesson) => lesson.title === 'Credential phishing')).toBe(true)
  expect(report.lessons.some((lesson) => lesson.title === 'Vulnerability management')).toBe(true)
})

test('ops center simulation stays isolated from the live server and network', async () => {
  const { readFileSync } = await import('node:fs')
  const files = ['src/ops/model.ts', 'src/ops/OpsCenter.tsx'].map((path) => readFileSync(path, 'utf8'))
  for (const source of files) {
    expect(source).not.toMatch(/fetch\s*\(/)
    expect(source).not.toMatch(/XMLHttpRequest|WebSocket|EventSource|sendBeacon/)
    expect(source).not.toMatch(/\/api\//)
    expect(source).not.toMatch(/from ['"](?:\.\.\/)+server\//)
  }
  expect(files.join('\n')).not.toContain('/api/security')
})
