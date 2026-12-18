// Simulated Security Operations Center engine.
// Everything here is fictional training data. No network calls are made and
// documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are
// used so no address points at a real system.

export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type ActionId = 'isolate' | 'block' | 'patch' | 'reset' | 'filter' | 'ignore'
export type HostStatus = 'online' | 'targeted' | 'compromised' | 'isolated'
export type HostZone = 'edge' | 'dmz' | 'core' | 'data'
export type IncidentStatus = 'open' | 'resolved' | 'missed'
export type LogSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical'

export const SHIFT_SECONDS = 900
export const MAX_ACTIVE_INCIDENTS = 3
export const STORAGE_KEY = 'vulnwatch:ops:v1'

export const SEVERITY_POINTS: Record<Severity, number> = {
  critical: 150,
  high: 100,
  medium: 60,
  low: 30,
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
}

const DEADLINE_SECONDS: Record<Severity, number> = {
  critical: 80,
  high: 95,
  medium: 110,
  low: 120,
}

export interface HostDef {
  id: string
  name: string
  shortName: string
  role: string
  ip: string
  os: string
  services: string[]
  zone: HostZone
  criticality: number
  cves: string[]
  x: number
  y: number
}

export interface HostRuntime {
  status: HostStatus
}

export interface CveDef {
  id: string
  title: string
  severity: Severity
  cvss: number
  summary: string
  lesson: string
  affectedHostIds: string[]
  kev: boolean
  fixedIn: string
}

export interface EvidenceItem {
  label: string
  value: string
}

export interface Lesson {
  title: string
  body: string
  takeaways: string[]
}

export interface ActionDef {
  id: ActionId
  label: string
  short: string
  description: string
}

export interface IncidentTemplate {
  id: string
  kind: string
  title: string
  severity: Severity
  tactic: string
  technique: string
  stage: number
  summary: string
  hint: string
  bestAction: ActionId
  wrongHints?: Partial<Record<ActionId, string>>
  lesson: Lesson
  playbook: string[]
  targetHostIds: string[]
  attackerName: string
  fixedAttackerIp?: string
  cveId?: string
  benign?: boolean
  build: (ctx: { host: HostDef; attackerIp: string }) => { evidence: EvidenceItem[]; indicators: EvidenceItem[] }
}

export interface IncidentFeedback {
  tone: 'good' | 'bad' | 'warn'
  text: string
}

export interface Incident {
  id: string
  templateId: string
  kind: string
  title: string
  severity: Severity
  tactic: string
  technique: string
  stage: number
  targetHostId: string
  targetHostName: string
  targetIp: string
  attackerIp: string
  attacker: string
  summary: string
  evidence: EvidenceItem[]
  indicators: EvidenceItem[]
  playbook: string[]
  hint: string
  lesson: Lesson
  bestAction: ActionId
  wrongHints: Partial<Record<ActionId, string>>
  cveId?: string
  benign: boolean
  status: IncidentStatus
  createdAtTick: number
  dueTick: number
  feedback?: IncidentFeedback
  outcome?: { action: ActionId; atTick: number; points: number; quality: 'best' | 'late' }
  remediated?: boolean
}

export interface LogEntry {
  id: string
  tick: number
  source: string
  severity: LogSeverity
  text: string
}

export interface OpsState {
  version: 1
  shift: number
  tick: number
  running: boolean
  speed: 1 | 2 | 4
  ended: boolean
  score: number
  streak: number
  bestStreak: number
  resolved: number
  missed: number
  wrongActions: number
  incidents: Incident[]
  logs: LogEntry[]
  hostStates: Record<string, HostRuntime>
  blockedIps: string[]
  patchedCves: string[]
  selectedIncidentId: string | null
  selectedHostId: string
  nextIncidentAt: number
  nextEventAt: number
  nextId: number
  seed: number
  lessonsSeen: string[]
}

export interface ThreatInfo {
  value: number
  label: string
  tone: 'low' | 'guarded' | 'elevated' | 'critical'
}

export interface ShiftReport {
  score: number
  rank: string
  resolved: number
  missed: number
  open: number
  wrongActions: number
  accuracy: number
  hasDecisions: boolean
  bestStreak: number
  patchedCves: number
  totalCves: number
  threat: ThreatInfo
  lessons: Lesson[]
}

export const ACTIONS: ActionDef[] = [
  { id: 'isolate', label: 'Isolate host', short: 'Isolate', description: 'Cut the host off from the network to stop spread or attacker control.' },
  { id: 'block', label: 'Block source IP', short: 'Block IP', description: 'Deny the attacker address at the edge firewall.' },
  { id: 'patch', label: 'Patch service', short: 'Patch', description: 'Install the vendor fix for the vulnerable service.' },
  { id: 'reset', label: 'Reset credentials', short: 'Reset creds', description: 'Revoke active sessions, reset the password and require MFA.' },
  { id: 'filter', label: 'Enable DDoS filtering', short: 'Filter traffic', description: 'Turn on rate limits and upstream traffic scrubbing.' },
  { id: 'ignore', label: 'Close as false positive', short: 'False positive', description: 'Close the alert after checking the context shows it is benign.' },
]

export const ACTION_BY_ID: Record<ActionId, ActionDef> = Object.fromEntries(ACTIONS.map((a) => [a.id, a])) as Record<ActionId, ActionDef>

export const HOSTS: HostDef[] = [
  {
    id: 'fw-edge',
    name: 'Edge firewall',
    shortName: 'fw-edge',
    role: 'Internet gateway',
    ip: '10.10.0.1',
    os: 'pfSense 2.7 (simulated)',
    services: ['Firewall', 'NAT', 'VPN gateway'],
    zone: 'edge',
    criticality: 5,
    cves: [],
    x: 196,
    y: 190,
  },
  {
    id: 'web-01',
    name: 'Public web server',
    shortName: 'web-01',
    role: 'Public storefront and portal',
    ip: '10.10.20.10',
    os: 'Ubuntu 22.04 (simulated)',
    services: ['nginx', 'PHP-FPM', 'SSH'],
    zone: 'dmz',
    criticality: 5,
    cves: ['SIM-CVE-2026-1042'],
    x: 339,
    y: 62,
  },
  {
    id: 'mail-01',
    name: 'Mail gateway',
    shortName: 'mail-01',
    role: 'Email filtering and delivery',
    ip: '10.10.20.20',
    os: 'Debian 12 (simulated)',
    services: ['SMTP', 'IMAP', 'Spam filter'],
    zone: 'dmz',
    criticality: 4,
    cves: ['SIM-CVE-2026-1210'],
    x: 339,
    y: 190,
  },
  {
    id: 'vpn-01',
    name: 'Remote access VPN',
    shortName: 'vpn-01',
    role: 'Staff remote access',
    ip: '10.10.20.30',
    os: 'Virtual appliance (simulated)',
    services: ['OpenVPN', 'MFA portal'],
    zone: 'dmz',
    criticality: 5,
    cves: ['SIM-CVE-2026-1088'],
    x: 339,
    y: 318,
  },
  {
    id: 'dc-01',
    name: 'Domain controller',
    shortName: 'dc-01',
    role: 'Identity, DNS and group policy',
    ip: '10.10.30.5',
    os: 'Windows Server 2022 (simulated)',
    services: ['AD DS', 'DNS', 'Kerberos'],
    zone: 'core',
    criticality: 5,
    cves: [],
    x: 512,
    y: 62,
  },
  {
    id: 'ws-01',
    name: 'Finance workstation',
    shortName: 'ws-01',
    role: 'Finance team laptop dock',
    ip: '10.10.50.21',
    os: 'Windows 11 (simulated)',
    services: ['Browser', 'Office suite', 'EDR agent'],
    zone: 'core',
    criticality: 3,
    cves: ['SIM-CVE-2026-1199'],
    x: 512,
    y: 190,
  },
  {
    id: 'ws-02',
    name: 'HR workstation',
    shortName: 'ws-02',
    role: 'HR team desktop',
    ip: '10.10.50.22',
    os: 'Windows 11 (simulated)',
    services: ['Browser', 'Office suite', 'EDR agent'],
    zone: 'core',
    criticality: 2,
    cves: ['SIM-CVE-2026-1199'],
    x: 512,
    y: 318,
  },
  {
    id: 'db-01',
    name: 'Orders database',
    shortName: 'db-01',
    role: 'Customer order records',
    ip: '10.10.40.10',
    os: 'Ubuntu 22.04 (simulated)',
    services: ['PostgreSQL 14', 'Backup agent'],
    zone: 'data',
    criticality: 5,
    cves: ['SIM-CVE-2026-1125'],
    x: 741,
    y: 62,
  },
  {
    id: 'file-01',
    name: 'File server',
    shortName: 'file-01',
    role: 'Shared team documents',
    ip: '10.10.40.20',
    os: 'Windows Server 2022 (simulated)',
    services: ['SMB file shares', 'EDR agent'],
    zone: 'data',
    criticality: 4,
    cves: [],
    x: 741,
    y: 190,
  },
  {
    id: 'backup-01',
    name: 'Backup server',
    shortName: 'backup-01',
    role: 'Nightly clean backups',
    ip: '10.10.40.30',
    os: 'Debian 12 (simulated)',
    services: ['Restic repository', 'SSH'],
    zone: 'data',
    criticality: 5,
    cves: [],
    x: 741,
    y: 318,
  },
]

export const HOST_BY_ID: Record<string, HostDef> = Object.fromEntries(HOSTS.map((h) => [h.id, h]))

export const ZONE_LABELS: { zone: HostZone; label: string; x: number; width: number }[] = [
  { zone: 'edge', label: 'EDGE', x: 136, width: 120 },
  { zone: 'dmz', label: 'DMZ', x: 264, width: 150 },
  { zone: 'core', label: 'CORE', x: 422, width: 180 },
  { zone: 'data', label: 'DATA', x: 610, width: 262 },
]

export const CVES: CveDef[] = [
  {
    id: 'SIM-CVE-2026-1042',
    title: 'Remote code execution in public web portal',
    severity: 'critical',
    cvss: 9.8,
    summary: 'A crafted request to the public portal lets an unauthenticated attacker run commands on the web server.',
    lesson: 'A simulated KEV entry means attackers already use this flaw. Patch internet-facing systems first; a firewall rule is only a temporary control.',
    affectedHostIds: ['web-01'],
    kev: true,
    fixedIn: 'Portal 4.2.7 (simulated)',
  },
  {
    id: 'SIM-CVE-2026-1088',
    title: 'Authentication bypass in remote access VPN',
    severity: 'critical',
    cvss: 9.1,
    summary: 'A malformed login request can skip the MFA check on the remote access VPN appliance.',
    lesson: 'Remote access gateways are high-value targets. Apply the vendor fix quickly and watch for logins that skip MFA.',
    affectedHostIds: ['vpn-01'],
    kev: true,
    fixedIn: 'VPN firmware 7.4.2 (simulated)',
  },
  {
    id: 'SIM-CVE-2026-1125',
    title: 'Privilege escalation in database server',
    severity: 'high',
    cvss: 8.4,
    summary: 'A user with a normal database login can gain administrator rights through a flaw in the database service.',
    lesson: 'High CVSS flaws still matter when the host holds important data. Patch in a normal maintenance window and check who can reach it.',
    affectedHostIds: ['db-01'],
    kev: false,
    fixedIn: 'PostgreSQL 14.13 (simulated)',
  },
  {
    id: 'SIM-CVE-2026-1199',
    title: 'Memory corruption in workstation browser engine',
    severity: 'high',
    cvss: 8.1,
    summary: 'A malicious web page can crash the browser and possibly run code on the workstation.',
    lesson: 'Endpoints need patches too. Browser flaws are common initial access routes, especially on finance and HR systems.',
    affectedHostIds: ['ws-01', 'ws-02'],
    kev: false,
    fixedIn: 'Browser 132.0.4 (simulated)',
  },
  {
    id: 'SIM-CVE-2026-1210',
    title: 'Header parsing flaw in mail gateway',
    severity: 'medium',
    cvss: 7.2,
    summary: 'A specially crafted email header causes the mail filter to stop inspecting attachments.',
    lesson: 'Medium flaws can weaken another control, such as email filtering. Fix them before they become part of a larger attack.',
    affectedHostIds: ['mail-01'],
    kev: false,
    fixedIn: 'Mail gateway 9.3.1 (simulated)',
  },
]

export const CVE_BY_ID: Record<string, CveDef> = Object.fromEntries(CVES.map((c) => [c.id, c]))

export const VULN_MGMT_LESSON: Lesson = {
  title: 'Vulnerability management',
  body: 'You removed a known weakness before an alert became an incident. Good vulnerability management lowers the number of alerts you must handle later.',
  takeaways: ['Fix known-exploited flaws on internet-facing hosts first.', 'Track the simulated CVSS score and exposure together.', 'Patching early prevents the exploit alert from firing.'],
}

export const KILL_CHAIN: { name: string; description: string }[] = [
  { name: 'Reconnaissance', description: 'The attacker looks for open doors: ports, services and software versions.' },
  { name: 'Initial access', description: 'The attacker gets a first way in: phishing, a stolen password or a public exploit.' },
  { name: 'Persistence', description: 'The attacker leaves a way back in, such as a web shell or a new account.' },
  { name: 'Command and control', description: 'Malware on a host talks to an attacker server to receive orders.' },
  { name: 'Exfiltration', description: 'Stolen data leaves the network, often through allowed traffic such as DNS or HTTPS.' },
  { name: 'Impact', description: 'The attacker disrupts or destroys: ransomware, data wipe or denial of service.' },
]

export const GLOSSARY: { term: string; definition: string }[] = [
  { term: 'CVE', definition: 'A public ID for a known software weakness. This range uses simulated IDs that start with SIM-CVE.' },
  { term: 'CVSS', definition: 'A 0 to 10 score for how serious a weakness is. 9.0 or higher is critical.' },
  { term: 'KEV', definition: 'Known Exploited Vulnerabilities: a list of flaws that attackers already use. Fix these first.' },
  { term: 'MITRE ATT&CK', definition: 'A public map of attacker tactics (goals) and techniques (methods).' },
  { term: 'IOC', definition: 'Indicator of compromise: a clue such as an IP, domain, file hash or strange login.' },
  { term: 'Triage', definition: 'Sort alerts by severity, confidence and impact before you act.' },
  { term: 'False positive', definition: 'An alert that looks bad but is harmless after you check context.' },
  { term: 'Isolation', definition: 'Cut a host off from the network to stop spread or attacker control.' },
  { term: 'C2', definition: 'Command and control: the channel malware uses to talk to its operator.' },
  { term: 'MFA', definition: 'Multi-factor authentication: a password plus a second proof, such as a code or a key.' },
  { term: 'EDR', definition: 'Endpoint detection and response: tools that record and block activity on hosts.' },
  { term: 'SIEM', definition: 'Security information and event management: a system that collects and relates logs.' },
  { term: 'Playbook', definition: 'A step-by-step guide for handling one kind of incident.' },
  { term: 'Containment', definition: 'The first response step: stop the damage from spreading.' },
]

export const TEMPLATES: IncidentTemplate[] = [
  {
    id: 'phishing',
    kind: 'phishing',
    title: 'Phishing email stole a user password',
    severity: 'high',
    tactic: 'Initial Access',
    technique: 'Spearphishing Link (T1566.001)',
    stage: 1,
    summary: 'A Finance employee opened a fake invoice email and typed their password on a lookalike sign-in page. Mail logs show the same message went to six staff.',
    hint: 'The user typed a password into an attacker page. What must you invalidate before the attacker uses it?',
    bestAction: 'reset',
    wrongHints: {
      isolate: 'The workstation is not shown as compromised. Cutting it off causes disruption; the stolen password is the real risk.',
      block: 'Blocking the sender helps, but the stolen password still works. Reset it first.',
      patch: 'No software flaw is involved. The risk is the stolen credential.',
      ignore: 'A user entered a password on an attacker page. That is not benign.',
      filter: 'This is not a traffic flood. The problem is one stolen password.',
    },
    playbook: [
      'Confirm the user and time from mail gateway logs.',
      'Block the sender and URL at the mail gateway.',
      'Reset the user password and revoke active sessions.',
      'Require MFA and remind staff about invoice scams.',
    ],
    lesson: {
      title: 'Credential phishing',
      body: 'Attackers trick people into typing passwords on fake pages. A stolen password can work from anywhere. Reset it, revoke sessions and add MFA.',
      takeaways: ['A credential can be stolen without malware on the host.', 'Reset the password and revoke sessions together.', 'Block the sender and warn other recipients.'],
    },
    targetHostIds: ['ws-01'],
    attackerName: 'External phish kit',
    build: ({ host, attackerIp }) => ({
      evidence: [
        { label: 'Mail subject', value: 'Overdue invoice #4821 - action needed' },
        { label: 'Sender', value: 'billing@harborline-invoices[.]example' },
        { label: 'Fake login page', value: 'secure-harborline[.]example/login' },
        { label: 'Mail log', value: `6 recipients in Finance; 1 credential submitted from ${attackerIp}` },
        { label: 'Endpoint telemetry', value: `${host.name} shows no malicious process or file` },
      ],
      indicators: [
        { label: 'Sender', value: 'billing@harborline-invoices[.]example' },
        { label: 'URL', value: 'secure-harborline[.]example' },
        { label: 'Login source', value: attackerIp },
        { label: 'Target user', value: 'finance user on ' + host.shortName },
      ],
    }),
  },
  {
    id: 'recon',
    kind: 'port-scan',
    title: 'Port scan from the internet',
    severity: 'medium',
    tactic: 'Discovery',
    technique: 'Network Service Discovery (T1046)',
    stage: 0,
    summary: 'The edge firewall logged a fast scan of common service ports from one external address. No exploit payload or successful login followed.',
    hint: 'This is probing, not a break-in. How do you stop the source before it learns more?',
    bestAction: 'block',
    wrongHints: {
      isolate: 'A scan is probing, not an active break-in. Isolating the firewall or a public service causes an outage with no evidence of compromise.',
      ignore: 'This is suspicious reconnaissance. Block the source so it cannot continue.',
      reset: 'No login succeeded and no account was breached. There is no credential to reset.',
      patch: 'No specific vulnerable software was targeted yet. This is mapping activity.',
      filter: 'This is a small scan, not a denial-of-service flood. Block the source address.',
    },
    playbook: [
      'Read the firewall log to confirm the scan and the source address.',
      'Add the source address to the edge deny list.',
      'Check whether any scan target answered with a login or error.',
      'Watch for repeat scans from new addresses.',
    ],
    lesson: {
      title: 'Reconnaissance and blocking',
      body: 'A port scan maps which services are open. It is often the step before an exploit. Block the source and reduce public exposure where you can.',
      takeaways: ['A scan alone does not mean the attacker is inside.', 'Block known hostile sources at the edge.', 'Keep a short list of services that must face the internet.'],
    },
    targetHostIds: ['fw-edge'],
    attackerName: 'External scanner',
    build: ({ host, attackerIp }) => ({
      evidence: [
        { label: 'Firewall log', value: `1,240 SYN packets in 30 seconds from ${attackerIp}` },
        { label: 'Ports probed', value: '22, 80, 443, 3389, 8080' },
        { label: 'Target', value: `${host.name} public address` },
        { label: 'Follow-up', value: 'No successful login, no exploit payload, no shell detected' },
      ],
      indicators: [
        { label: 'Source IP', value: attackerIp },
        { label: 'Rate', value: '41 probes per second' },
        { label: 'Pattern', value: 'Sequential port sweep' },
      ],
    }),
  },
  {
    id: 'vuln-web',
    kind: 'vulnerable-service',
    title: 'Known-exploited flaw on public web server',
    severity: 'critical',
    tactic: 'Initial Access',
    technique: 'Exploit Public-Facing Application (T1190)',
    stage: 1,
    summary: 'Vulnwatch matched SIM-CVE-2026-1042 (a simulated KEV entry) to the public web server. The flaw allows remote code execution before login. A fix is available and is not installed.',
    hint: 'The vendor has a fix for the exact flaw in the alert. What removes the weakness for good?',
    bestAction: 'patch',
    wrongHints: {
      isolate: 'Isolation is a temporary control, but the service is still exposed later and the code stays weak. Apply the fix now.',
      block: 'Blocking one probe does not fix the vulnerable code. Other attackers can still exploit it.',
      ignore: 'This is a known-exploited flaw on a public host. Do not ignore it.',
      reset: 'No credential was stolen. The weakness is in the service code.',
      filter: 'There is no traffic flood. The host needs the security patch.',
    },
    playbook: [
      'Verify the exposed service version and the CVE match.',
      'Apply the vendor patch in the current window.',
      'Restart the service and check that it is healthy.',
      'Watch logs for exploitation attempts before and after the fix.',
    ],
    lesson: {
      title: 'Patch known-exploited vulnerabilities first',
      body: 'A simulated KEV entry means attackers already use this flaw. Internet-facing services with a critical KEV need the vendor fix quickly.',
      takeaways: ['KEV means known exploitation, not just a theoretical risk.', 'Patch the code; blocking one source is temporary.', 'Confirm the service is healthy after the patch.'],
    },
    targetHostIds: ['web-01'],
    attackerName: 'Opportunistic exploit bot',
    cveId: 'SIM-CVE-2026-1042',
    build: ({ host, attackerIp }) => ({
      evidence: [
        { label: 'Vulnerability match', value: `SIM-CVE-2026-1042 (CVSS 9.8, simulated KEV) on ${host.shortName}` },
        { label: 'Installed version', value: 'Portal 4.2.4; fixed in Portal 4.2.7 (simulated)' },
        { label: 'Exposure', value: 'Internet-facing HTTPS service; reachable from any address' },
        { label: 'Edge probe', value: `One exploit attempt logged from ${attackerIp}; no shell confirmed` },
      ],
      indicators: [
        { label: 'CVE', value: 'SIM-CVE-2026-1042' },
        { label: 'Probe source', value: attackerIp },
        { label: 'Affected host', value: host.name },
      ],
    }),
  },
  {
    id: 'webshell',
    kind: 'webshell',
    title: 'Web shell found on public web server',
    severity: 'critical',
    tactic: 'Persistence',
    technique: 'Server Software Component: Web Shell (T1505.003)',
    stage: 2,
    summary: 'A new PHP file in the upload folder is spawning shell commands and opening outbound connections. The web server is still serving traffic and the attacker may have live control.',
    hint: 'An attacker may control the host right now. What stops them moving or deleting evidence?',
    bestAction: 'isolate',
    wrongHints: {
      patch: 'The host may already be controlled. A patch does not remove the web shell or stop the live attacker.',
      block: 'Blocking one address helps, but the shell on the host still runs and can change address.',
      reset: 'Resetting logins does not remove a web shell that runs as the web service.',
      filter: 'This is not a traffic flood. The host needs to be cut off from the network.',
      ignore: 'A web shell is active attacker control. Do not ignore it.',
    },
    playbook: [
      'Isolate the host so the attacker loses network access.',
      'Preserve logs, the suspicious file and process memory for evidence.',
      'Find the entry point and apply the missing fix before rebuild.',
      'Rebuild or clean the host, then monitor it closely.',
    ],
    lesson: {
      title: 'Containment before cleanup',
      body: 'A web shell lets an attacker run commands through the web service. Isolate the host first so they cannot spread or destroy evidence. Then remove the shell and rebuild.',
      takeaways: ['Isolation is the safest first move on a potentially controlled host.', 'Preserve evidence before cleaning.', 'Patch the entry point or the shell returns.'],
    },
    targetHostIds: ['web-01'],
    attackerName: 'Web exploit actor',
    build: ({ attackerIp }) => ({
      evidence: [
        { label: 'New file', value: '/var/www/uploads/cache-status.php created 4 minutes ago' },
        { label: 'Process tree', value: `www-data spawned /bin/sh -c curl to ${attackerIp}` },
        { label: 'Outbound flow', value: `TLS to ${attackerIp}:443 every 30 seconds` },
        { label: 'Web logs', value: 'POST /uploads/cache-status.php from a rare browser agent' },
      ],
      indicators: [
        { label: 'File hash', value: '9f2c4a1e7b6d... (simulated SHA-256)' },
        { label: 'Command', value: '/bin/sh -c curl' },
        { label: 'C2 address', value: attackerIp },
      ],
    }),
  },
  {
    id: 'brute-force',
    kind: 'bruteforce',
    title: 'Password spray against VPN accounts',
    severity: 'high',
    tactic: 'Credential Access',
    technique: 'Brute Force: Password Spraying (T1110.003)',
    stage: 1,
    summary: 'The VPN logged 2,300 failed sign-ins from one external address. The attacker tried a few common passwords across many usernames. No login succeeded yet.',
    hint: 'No login succeeded. How do you stop the source before it guesses a valid password?',
    bestAction: 'block',
    wrongHints: {
      isolate: 'No login succeeded and the service is healthy. Isolating the VPN blocks remote staff for no gain. Block the source instead.',
      reset: 'No account was breached yet. Reset is not needed unless a sign-in succeeded; block the source first.',
      patch: 'The VPN is not being exploited with a software flaw. This is password guessing.',
      ignore: 'Password spraying is an active attack. Block the source and add rate limits.',
      filter: 'This is not a traffic flood. Block the attacker address at the firewall.',
    },
    playbook: [
      'Confirm that no sign-in succeeded from the source address.',
      'Block the source address at the firewall.',
      'Add rate limits and lockout thresholds to the VPN portal.',
      'Check whether any account shows a successful sign-in from elsewhere.',
    ],
    lesson: {
      title: 'Brute force and password spraying',
      body: 'Password spraying tries a few common passwords against many accounts so it stays under lockout limits. Block the source, add rate limits and check for success.',
      takeaways: ['Spraying targets many accounts with a few passwords.', 'No success means contain the source, not reset every account.', 'Rate limits and MFA make guessing much harder.'],
    },
    targetHostIds: ['vpn-01'],
    attackerName: 'Credential guesser',
    build: ({ host, attackerIp }) => ({
      evidence: [
        { label: 'VPN logs', value: `2,300 failed logins from ${attackerIp} in 9 minutes` },
        { label: 'Usernames', value: '40 staff names tried; 3 passwords per name' },
        { label: 'Success count', value: '0 successful sign-ins' },
        { label: 'Target', value: `${host.name} (${host.ip})` },
      ],
      indicators: [
        { label: 'Source IP', value: attackerIp },
        { label: 'Rate', value: '4 failed logins per second' },
        { label: 'Pattern', value: 'Few passwords across many users' },
      ],
    }),
  },
  {
    id: 'ddos',
    kind: 'ddos',
    title: 'Traffic flood against the public website',
    severity: 'high',
    tactic: 'Impact',
    technique: 'Network Denial of Service (T1498)',
    stage: 5,
    summary: 'Website latency jumped to 9 seconds. Edge logs show 8 Gbps of traffic from thousands of addresses, mostly HTTP request floods. The service is still online.',
    hint: 'Blocking one address will not stop a botnet. What control absorbs or limits a flood?',
    bestAction: 'filter',
    wrongHints: {
      block: 'The traffic comes from thousands of addresses. Blocking one IP will not reduce the flood. Use rate limits and upstream scrubbing.',
      isolate: 'Isolating the server takes the website offline, which is what the attacker wants. Filter the traffic instead.',
      reset: 'No account or password is involved. This is a traffic flood.',
      patch: 'There is no software flaw being exploited here; the attacker is sending too much traffic.',
      ignore: 'Users cannot use the website. This is an active availability attack.',
    },
    playbook: [
      'Confirm the traffic spike and that the server is still healthy.',
      'Enable edge rate limits and upstream scrubbing.',
      'Contact the hosting provider or ISP if the flood is large.',
      'Keep the site available and watch for a second motive behind the noise.',
    ],
    lesson: {
      title: 'Denial-of-service response',
      body: 'A DDoS uses many source addresses to overwhelm a service. Blocking one address is useless. Use rate limits, a scrubbing service or your provider, and keep the service online.',
      takeaways: ['DDoS is about availability, not stolen data.', 'Filter at the edge and use upstream help.', 'Do not isolate the server unless told to by the incident lead.'],
    },
    targetHostIds: ['web-01'],
    attackerName: 'Simulated botnet',
    build: ({ host, attackerIp }) => ({
      evidence: [
        { label: 'Edge throughput', value: '8 Gbps inbound, up from a 200 Mbps baseline' },
        { label: 'Request rate', value: '520,000 HTTP requests per minute from 4,800 addresses' },
        { label: 'Sample source', value: attackerIp },
        { label: 'Service check', value: `${host.name} responds slowly but is still up` },
      ],
      indicators: [
        { label: 'Traffic type', value: 'HTTP POST flood' },
        { label: 'Sources', value: 'Distributed across thousands of addresses' },
        { label: 'Symptom', value: 'Slow page loads and timeouts' },
      ],
    }),
  },
  {
    id: 'malware-c2',
    kind: 'malware',
    title: 'Malware calling home from a workstation',
    severity: 'critical',
    tactic: 'Command and Control',
    technique: 'Application Layer Protocol (T1071)',
    stage: 3,
    summary: 'Endpoint logs show a new unsigned program contacting a rare domain every 60 seconds over HTTPS. The user did not install it and no business service uses that domain.',
    hint: 'A malicious program is running and talking to an attacker. What stops the channel and keeps evidence?',
    bestAction: 'isolate',
    wrongHints: {
      patch: 'No software patch removes an active malicious program. Isolate the host and preserve evidence.',
      block: 'Blocking one address may stop one channel. The host still has malware running and can switch servers.',
      reset: 'The malware runs as the user or system, not just a stolen password. Isolate the host first.',
      filter: 'This is a small steady beacon, not a traffic flood. Isolate the workstation.',
      ignore: 'The program is calling a rare external domain with no business reason. Treat it as malicious.',
    },
    playbook: [
      'Isolate the workstation from the network.',
      'Capture the process, file hash and network logs.',
      'Find how the malware arrived and check other hosts for the same file.',
      'Remove it, rebuild the host and reset the user credential.',
    ],
    lesson: {
      title: 'Command and control (C2)',
      body: 'Malware often checks in with an attacker server on a regular schedule. Isolation cuts that channel and stops the attacker from sending new orders.',
      takeaways: ['Beaconing to a rare domain is a strong C2 clue.', 'Isolate the host and keep evidence.', 'Look for the initial entry point on other hosts too.'],
    },
    targetHostIds: ['ws-01', 'ws-02'],
    attackerName: 'Malware operator',
    build: ({ host, attackerIp }) => ({
      evidence: [
        { label: 'Process', value: 'C:\\Users\\Public\\syncsvc.exe (unsigned, created today)' },
        { label: 'DNS queries', value: 'cdn-sync-update[.]example every 60 seconds from ' + host.shortName },
        { label: 'Outbound flow', value: `HTTPS to ${attackerIp}, about 4 KB per minute` },
        { label: 'User report', value: 'User says they did not install new software' },
      ],
      indicators: [
        { label: 'Domain', value: 'cdn-sync-update[.]example' },
        { label: 'C2 address', value: attackerIp },
        { label: 'Beacon interval', value: '60 seconds' },
      ],
    }),
  },
  {
    id: 'dns-tunnel',
    kind: 'dns-tunnel',
    title: 'Suspicious DNS tunnel from a workstation',
    severity: 'high',
    tactic: 'Exfiltration',
    technique: 'Exfiltration Over Alternative Protocol (T1048)',
    stage: 4,
    summary: 'DNS logs show over 1,200 long TXT lookups from one workstation to random subdomains of a rare domain. The data volume is far above normal.',
    hint: 'Data is leaving through DNS. What cuts the host off while logs are captured?',
    bestAction: 'isolate',
    wrongHints: {
      block: 'Blocking the domain helps, but the malware on the host may switch domains. Isolate the host first.',
      patch: 'No software flaw is being patched here. A host is sending data out through DNS.',
      reset: 'The malware can keep running after a password reset. Stop its network access first.',
      filter: 'DNS tunneling is low-volume per query and not a flood. Isolate the host.',
      ignore: 'Long random DNS subdomains with high volume are a classic exfiltration sign.',
    },
    playbook: [
      'Isolate the workstation to stop more data leaving.',
      'Preserve DNS logs and the list of queried subdomains.',
      'Inspect the host for the process that generates the queries.',
      'Add the domain to a watch list and check other hosts.',
    ],
    lesson: {
      title: 'DNS tunneling and exfiltration',
      body: 'DNS is often allowed through firewalls, so attackers can hide stolen data in long subdomain names. Many unique TXT queries are a warning sign.',
      takeaways: ['Exfiltration means data is leaving the network.', 'Block the domain, but isolate the host first.', 'Keep DNS logs where analysts can review them.'],
    },
    targetHostIds: ['ws-02', 'ws-01'],
    attackerName: 'Data thief',
    build: ({ host, attackerIp }) => ({
      evidence: [
        { label: 'DNS volume', value: '1,260 TXT queries in 6 minutes from ' + host.shortName },
        { label: 'Query pattern', value: 'Random 40-character subdomains of telemetry-sync[.]example' },
        { label: 'Resolver log', value: `Queries forwarded to ${attackerIp} (authoritative server)` },
        { label: 'Baseline', value: 'Normal workstation sends about 30 DNS queries per minute' },
      ],
      indicators: [
        { label: 'Domain', value: 'telemetry-sync[.]example' },
        { label: 'Record type', value: 'TXT' },
        { label: 'Source host', value: host.name },
      ],
    }),
  },
  {
    id: 'ransomware',
    kind: 'ransomware',
    title: 'Ransomware encrypting shared files',
    severity: 'critical',
    tactic: 'Impact',
    technique: 'Data Encrypted for Impact (T1486)',
    stage: 5,
    summary: 'Shared team folders are changing to locked filenames at about nine files per second. Ransom notes appeared on the file server. The encryption is still running.',
    hint: 'Files are being encrypted right now. What stops it spreading to more hosts and backups?',
    bestAction: 'isolate',
    wrongHints: {
      patch: 'A patch will not stop files from encrypting right now. Isolate the file server immediately.',
      block: 'Blocking one address may not stop SMB encryption from another host. Isolate the target host.',
      reset: 'Resetting passwords takes too long and does not stop the encryption process. Isolate now.',
      filter: 'This is not a traffic flood. Cut the file server off from the network.',
      ignore: 'Files are being encrypted and ransom notes are present. This is a critical incident.',
    },
    playbook: [
      'Isolate the file server from the network right away.',
      'Do not pay the ransom and do not reconnect the host yet.',
      'Preserve the ransom note, logs and sample locked files.',
      'Clean the source host, then restore clean data from backup.',
    ],
    lesson: {
      title: 'Ransomware response',
      body: 'Ransomware encrypts data for impact. Isolate the affected host first so the encryption cannot spread to other shares or backups. Then rebuild and restore clean data.',
      takeaways: ['Isolation is the first action during active encryption.', 'Never pay the ransom in this training range.', 'Backups must be offline or separate to stay safe.'],
    },
    targetHostIds: ['file-01'],
    attackerName: 'Ransomware crew',
    build: ({ host, attackerIp }) => ({
      evidence: [
        { label: 'File changes', value: '9 files per second renamed to *.locked on shared folders' },
        { label: 'Ransom note', value: 'READ_ME_TO_RECOVER.txt in each shared folder' },
        { label: 'SMB activity', value: `Encrypted writes from ${host.shortName} to shares on ${host.ip}` },
        { label: 'External connection', value: `Outbound TLS to ${attackerIp} before encryption started` },
      ],
      indicators: [
        { label: 'File extension', value: '.locked' },
        { label: 'Ransom note', value: 'READ_ME_TO_RECOVER.txt' },
        { label: 'Affected shares', value: 'finance, hr, projects' },
      ],
    }),
  },
  {
    id: 'account-takeover',
    kind: 'account-takeover',
    title: 'Impossible travel login on remote access VPN',
    severity: 'high',
    tactic: 'Initial Access',
    technique: 'Valid Accounts (T1078)',
    stage: 1,
    summary: 'A Finance user signed in from a new device in another country 12 minutes after their last login. MFA was approved once, then a new mailbox forwarding rule appeared. The user says they did not travel.',
    hint: 'The attacker has a working password and an active session. What invalidates both?',
    bestAction: 'reset',
    wrongHints: {
      block: 'Blocking the source address helps, but the attacker still has valid credentials and tokens.',
      isolate: 'The account is the target, not the workstation. Revoke the session and reset the credentials.',
      patch: 'No software flaw was used. The attacker has a valid account.',
      filter: 'This is not a traffic flood. The account needs credential reset and session revocation.',
      ignore: 'The user did not travel and a new forwarding rule appeared. Treat this as account takeover.',
    },
    playbook: [
      'Call the user to confirm they did not sign in.',
      'Revoke active sessions and refresh tokens for the account.',
      'Reset the password and require MFA re-enrollment.',
      'Remove suspicious mailbox rules and check mailbox access.',
    ],
    lesson: {
      title: 'Valid account abuse',
      body: 'Attackers can use a real password instead of a software exploit. A new country, a new device and a mailbox rule are strong clues. Revoke sessions and reset credentials.',
      takeaways: ['Valid accounts can bypass many network defenses.', 'Revoke tokens as well as changing the password.', 'Check mailbox rules and recent sign-ins for other changes.'],
    },
    targetHostIds: ['vpn-01'],
    attackerName: 'Account takeover actor',
    build: ({ attackerIp }) => ({
      evidence: [
        { label: 'VPN sign-in', value: `Success from ${attackerIp} on a new device (Finance user)` },
        { label: 'Previous sign-in', value: 'Same user from the office network 12 minutes earlier' },
        { label: 'MFA prompt', value: 'One push approved; user says they did not approve it' },
        { label: 'Mailbox change', value: 'New rule forwards invoices to an external address' },
      ],
      indicators: [
        { label: 'Source IP', value: attackerIp },
        { label: 'Account', value: 'Finance mailbox and VPN account' },
        { label: 'New rule', value: 'Forward all invoices externally' },
      ],
    }),
  },
  {
    id: 'benign-scanner',
    kind: 'benign-scanner',
    title: 'Internal port scan from approved scanner',
    severity: 'low',
    tactic: 'Benign activity (verify first)',
    technique: 'Scheduled vulnerability scan',
    stage: 0,
    summary: 'A scheduled security scan from an internal address probed the web server. The scanner is in the approved asset list, the change ticket is open and the scan started at the planned time.',
    hint: 'Check the source, schedule and approval. Is there any evidence of harm or an unknown actor?',
    bestAction: 'ignore',
    wrongHints: {
      isolate: 'The scan comes from the approved internal scanner during its change window. Isolating the web server causes needless downtime.',
      block: 'Blocking the approved scanner stops security checks. Verify the approval and close this false positive.',
      patch: 'The scanner is checking for missing patches, not exploiting one. No patch action is needed for this alert.',
      reset: 'No login was attempted. This is a scheduled scan.',
      filter: 'This is a small internal scan, not a traffic flood.',
    },
    playbook: [
      'Check the source address against the approved scanner list.',
      'Confirm the change ticket and scan window.',
      'Check for exploit payloads or login attempts; there should be none.',
      'Close as a false positive and record the verification.',
    ],
    lesson: {
      title: 'False positives and verification',
      body: 'Not every scan is an attack. Approved scanners, change windows and known assets create expected noise. Verify context before you isolate a host or block a team.',
      takeaways: ['Check ownership, schedule and change records first.', 'A false positive closed as benign is a valid result.', 'Document why you closed it; future analysts learn from it.'],
    },
    targetHostIds: ['web-01', 'db-01'],
    attackerName: 'Approved internal scanner',
    fixedAttackerIp: '10.10.60.15',
    benign: true,
    build: ({ host, attackerIp }) => ({
      evidence: [
        { label: 'Source address', value: `${attackerIp} is on the approved scanner asset list` },
        { label: 'Change record', value: 'CHG-2048 approved for the weekly vulnerability scan window' },
        { label: 'Traffic', value: `GET requests and banner checks against ${host.shortName}; no exploit payloads` },
        { label: 'Timing', value: 'Started at 08:05 as scheduled; normal duration about 4 minutes' },
      ],
      indicators: [
        { label: 'Asset owner', value: 'Security engineering (approved tool)' },
        { label: 'Change ticket', value: 'CHG-2048' },
        { label: 'Scope', value: host.name },
      ],
    }),
  },
]

const ATTACKER_IPS = ['198.51.100.14', '203.0.113.66', '192.0.2.47', '198.51.100.89', '203.0.113.201', '192.0.2.118']

const AMBIENT_EVENTS: { source: string; text: string }[] = [
  { source: 'FW', text: 'Allowed outbound HTTPS from ws-01 to update.example (simulated).' },
  { source: 'DNS', text: 'Resolved 42 normal queries in the last window.' },
  { source: 'EDR', text: 'Heartbeat OK from 9 simulated endpoints.' },
  { source: 'MAIL', text: 'Delivered 18 messages; one newsletter held by policy.' },
  { source: 'AUTH', text: 'MFA challenge passed for user r.patel on vpn-01.' },
  { source: 'VULN', text: 'Threat feed sync: 5 simulated CVEs, 2 marked known-exploited.' },
  { source: 'BACKUP', text: 'Nightly backup job completed for backup-01 (simulated).' },
  { source: 'NET', text: 'No new deny-list hits at the edge firewall.' },
  { source: 'WEB', text: 'web-01 health check OK, 21 ms response (simulated).' },
  { source: 'DB', text: 'db-01 checkpoint completed with no errors.' },
  { source: 'DNS', text: 'DNS cache hit rate 91%.' },
  { source: 'EDR', text: 'Policy scan finished on ws-02 with no findings.' },
]

const DEFAULT_WRONG_HINT = 'That action does not fit the evidence. Read the evidence and ask what stops the attacker goal without extra harm.'

export function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

export function formatClock(totalSeconds: number): string {
  const safe = Math.max(0, Math.floor(totalSeconds))
  const m = Math.floor(safe / 60)
  const s = safe % 60
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
}

export function shiftRemaining(state: OpsState): number {
  return Math.max(0, SHIFT_SECONDS - state.tick)
}

export function hostStatus(state: OpsState, hostId: string): HostStatus {
  return state.hostStates[hostId]?.status ?? 'online'
}

function withLog(state: OpsState, source: string, severity: LogSeverity, text: string): OpsState {
  const entry: LogEntry = { id: `log-${state.nextId}`, tick: state.tick, source, severity, text }
  return { ...state, nextId: state.nextId + 1, logs: [entry, ...state.logs].slice(0, 120) }
}

function recomputeHostStatuses(state: OpsState): OpsState {
  const hostStates: Record<string, HostRuntime> = {}
  for (const host of HOSTS) {
    const current = state.hostStates[host.id]?.status ?? 'online'
    if (current === 'isolated') {
      hostStates[host.id] = { status: 'isolated' }
      continue
    }
    const mine = state.incidents.filter((i) => i.targetHostId === host.id)
    const compromised = mine.some((i) => i.status === 'missed' && !i.remediated && !i.benign)
    const targeted = mine.some((i) => i.status === 'open' && !i.benign)
    hostStates[host.id] = { status: compromised ? 'compromised' : targeted ? 'targeted' : 'online' }
  }
  return { ...state, hostStates }
}

function initialHostStates(): Record<string, HostRuntime> {
  const out: Record<string, HostRuntime> = {}
  for (const host of HOSTS) out[host.id] = { status: 'online' }
  return out
}

function createIncident(
  template: IncidentTemplate,
  host: HostDef,
  attackerIp: string,
  tick: number,
  id: string,
): Incident {
  const built = template.build({ host, attackerIp })
  return {
    id,
    templateId: template.id,
    kind: template.kind,
    title: template.title,
    severity: template.severity,
    tactic: template.tactic,
    technique: template.technique,
    stage: template.stage,
    targetHostId: host.id,
    targetHostName: host.name,
    targetIp: host.ip,
    attackerIp,
    attacker: template.attackerName,
    summary: template.summary,
    evidence: built.evidence,
    indicators: built.indicators,
    playbook: template.playbook,
    hint: template.hint,
    lesson: template.lesson,
    bestAction: template.bestAction,
    wrongHints: template.wrongHints ?? {},
    cveId: template.cveId,
    benign: template.benign === true,
    status: 'open',
    createdAtTick: tick,
    dueTick: tick + DEADLINE_SECONDS[template.severity],
  }
}

function targetsAvailable(template: IncidentTemplate, state: OpsState): HostDef[] {
  const allowed = template.targetHostIds
    .map((id) => HOST_BY_ID[id])
    .filter((h): h is HostDef => Boolean(h))
    .filter((h) => {
      const status = hostStatus(state, h.id)
      return status !== 'isolated' && status !== 'compromised'
    })
  const clean = allowed.filter((h) => !state.incidents.some((i) => i.status === 'open' && i.targetHostId === h.id))
  return clean.length ? clean : allowed
}

function pickFrom<T>(items: T[], rng: () => number): T {
  return items[Math.min(items.length - 1, Math.floor(rng() * items.length))]
}

function pickAttackerIp(state: OpsState, rng: () => number): string {
  const free = ATTACKER_IPS.filter((ip) => !state.blockedIps.includes(ip))
  if (free.length) return pickFrom(free, rng)
  return `198.51.100.${20 + ((state.nextId * 7) % 200)}`
}

export function newShift(shift = 1, seed = (Date.now() >>> 0) || 1): OpsState {
  const rng = mulberry32(seed)
  let state: OpsState = {
    version: 1,
    shift,
    tick: 0,
    running: true,
    speed: 1,
    ended: false,
    score: 0,
    streak: 0,
    bestStreak: 0,
    resolved: 0,
    missed: 0,
    wrongActions: 0,
    incidents: [],
    logs: [],
    hostStates: initialHostStates(),
    blockedIps: [],
    patchedCves: [],
    selectedIncidentId: null,
    selectedHostId: 'web-01',
    nextIncidentAt: 22,
    nextEventAt: 5,
    nextId: 1,
    seed,
    lessonsSeen: [],
  }

  state = withLog(state, 'SOC', 'info', `Shift ${shift} started. Training range is live. All hosts, IPs and CVEs are simulated.`)
  state = withLog(state, 'VULN', 'info', 'Threat feed loaded: 5 simulated CVEs, 2 marked known-exploited (training).')
  state = withLog(state, 'FW', 'info', 'Baseline ready: 10 simulated hosts online across edge, DMZ, core and data zones.')

  const preseed = ['phishing', 'recon', 'vuln-web']
  for (const templateId of preseed) {
    const template = TEMPLATES.find((t) => t.id === templateId)
    if (!template) continue
    const hosts = targetsAvailable(template, state)
    if (!hosts.length) continue
    const host = pickFrom(hosts, rng)
    const ip = template.fixedAttackerIp ?? pickAttackerIp(state, rng)
    const id = `inc-${state.nextId}`
    const incident = createIncident(template, host, ip, state.tick, id)
    state = {
      ...state,
      nextId: state.nextId + 1,
      incidents: [...state.incidents, incident],
      selectedIncidentId: state.selectedIncidentId ?? incident.id,
    }
    state = withLog(state, 'ALERT', template.severity, `New ${template.severity} alert: ${incident.title} (target ${host.name}).`)
  }

  state = recomputeHostStatuses(state)
  const first = [...state.incidents].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])[0]
  return { ...state, selectedIncidentId: first?.id ?? null }
}

export function spawnIncident(state: OpsState, rng: () => number = Math.random): OpsState {
  if (state.ended) return state
  const open = state.incidents.filter((i) => i.status === 'open')
  if (open.length >= MAX_ACTIVE_INCIDENTS) return state
  const openTemplates = new Set(open.map((i) => i.templateId))
  const recentTemplates = new Set(state.incidents.slice(-4).map((i) => i.templateId))
  const eligible = TEMPLATES.filter((template) => {
    if (openTemplates.has(template.id)) return false
    if (template.cveId && state.patchedCves.includes(template.cveId)) return false
    return targetsAvailable(template, state).length > 0
  })
  const fresh = eligible.filter((t) => !recentTemplates.has(t.id))
  const pool = fresh.length ? fresh : eligible
  if (!pool.length) return { ...state, nextIncidentAt: state.tick + 8 }

  const template = pickFrom(pool, rng)
  const host = pickFrom(targetsAvailable(template, state), rng)
  const attackerIp = template.fixedAttackerIp ?? pickAttackerIp(state, rng)
  const id = `inc-${state.nextId}`
  const incident = createIncident(template, host, attackerIp, state.tick, id)
  let next: OpsState = {
    ...state,
    nextId: state.nextId + 1,
    incidents: [...state.incidents, incident],
    selectedIncidentId: state.selectedIncidentId ?? incident.id,
    nextIncidentAt: state.tick + 18 + Math.floor(rng() * 16),
  }
  next = withLog(next, 'ALERT', template.severity, `New ${template.severity} alert: ${incident.title} (target ${host.name}).`)
  return recomputeHostStatuses(next)
}

export function tick(state: OpsState, rng: () => number = Math.random): OpsState {
  if (state.ended || !state.running) return state
  const t = state.tick + 1
  let next: OpsState = { ...state, tick: t }

  if (t >= next.nextEventAt) {
    const event = pickFrom(AMBIENT_EVENTS, rng)
    next = withLog(next, event.source, 'info', event.text)
    next = { ...next, nextEventAt: t + 4 + Math.floor(rng() * 5) }
  }

  for (const inc of state.incidents) {
    if (inc.status !== 'open' || inc.dueTick > t) continue
    const penalty = inc.benign ? 10 : 30
    next = {
      ...next,
      incidents: next.incidents.map((i) =>
        i.id === inc.id
          ? {
              ...i,
              status: 'missed' as const,
              feedback: {
                tone: 'warn' as const,
                text: inc.benign
                  ? 'This benign alert expired. Verify and close false positives to keep the queue clear.'
                  : 'Time ran out. The host is now treated as compromised. Read the lesson and rebuild the host.',
              },
            }
          : i,
      ),
      missed: next.missed + 1,
      score: Math.max(0, next.score - penalty),
      streak: 0,
      nextIncidentAt: Math.min(next.nextIncidentAt, t + 5),
    }
    next = withLog(
      next,
      'SOC',
      inc.benign ? 'low' : inc.severity,
      `MISSED: ${inc.title}. ${inc.benign ? 'Benign scan alert expired.' : `Target ${inc.targetHostName} is treated as compromised.`}`,
    )
  }

  if (t >= SHIFT_SECONDS) {
    next = { ...next, ended: true, running: false }
    next = withLog(next, 'SOC', 'info', 'Shift complete. Review the after-action report.')
    return recomputeHostStatuses(next)
  }

  if (t >= next.nextIncidentAt) {
    const active = next.incidents.filter((i) => i.status === 'open').length
    if (active >= MAX_ACTIVE_INCIDENTS) {
      next = { ...next, nextIncidentAt: t + 5 }
    } else {
      next = spawnIncident(next, rng)
    }
  }

  return recomputeHostStatuses(next)
}

function resolveIncident(state: OpsState, incident: Incident, action: ActionId): OpsState {
  const points = SEVERITY_POINTS[incident.severity] + Math.min(50, state.streak * 10)
  const lesson = incident.lesson
  let next: OpsState = {
    ...state,
    score: state.score + points,
    streak: state.streak + 1,
    bestStreak: Math.max(state.bestStreak, state.streak + 1),
    resolved: state.resolved + 1,
    lessonsSeen: state.lessonsSeen.includes(incident.templateId) ? state.lessonsSeen : [...state.lessonsSeen, incident.templateId],
    nextIncidentAt: Math.min(state.nextIncidentAt, state.tick + 5),
    incidents: state.incidents.map((i) =>
      i.id === incident.id
        ? {
            ...i,
            status: 'resolved' as const,
            feedback: undefined,
            outcome: { action, atTick: state.tick, points, quality: action === incident.bestAction ? ('best' as const) : ('late' as const) },
          }
        : i,
    ),
  }

  if (action === 'isolate') {
    next = {
      ...next,
      hostStates: { ...next.hostStates, [incident.targetHostId]: { status: 'isolated' } },
    }
    next = withLog(next, 'SOC', 'medium', `${incident.targetHostName} isolated from the network.`)
  } else if (action === 'block') {
    if (incident.attackerIp && !next.blockedIps.includes(incident.attackerIp)) {
      next = { ...next, blockedIps: [...next.blockedIps, incident.attackerIp] }
    }
    next = withLog(next, 'FW', 'info', `Blocked ${incident.attackerIp} at the edge firewall.`)
  } else if (action === 'patch') {
    if (incident.cveId && !next.patchedCves.includes(incident.cveId)) {
      next = { ...next, patchedCves: [...next.patchedCves, incident.cveId] }
    }
    next = withLog(next, 'VULN', 'info', `Applied vendor patch on ${incident.targetHostName}${incident.cveId ? ` for ${incident.cveId}` : ''} (simulated).`)
  } else if (action === 'reset') {
    next = withLog(next, 'AUTH', 'info', `Revoked sessions and reset credentials for the affected user on ${incident.targetHostName}.`)
  } else if (action === 'filter') {
    next = withLog(next, 'NET', 'info', `Enabled edge rate limits and upstream scrubbing for ${incident.targetHostName}.`)
  } else if (action === 'ignore') {
    next = withLog(next, 'SOC', 'info', `Verified and closed as a false positive: ${incident.title}.`)
  }

  next = withLog(next, 'SOC', 'info', `Resolved: ${incident.title} (+${points} pts). ${lesson.title}.`)
  return recomputeHostStatuses(next)
}

export function respond(state: OpsState, incidentId: string, action: ActionId): OpsState {
  if (state.ended) return state
  const incident = state.incidents.find((i) => i.id === incidentId)
  if (!incident || incident.status !== 'open') return state
  if (action !== incident.bestAction) {
    const hint = incident.wrongHints[action] ?? DEFAULT_WRONG_HINT
    let next: OpsState = {
      ...state,
      score: Math.max(0, state.score - 15),
      wrongActions: state.wrongActions + 1,
      streak: 0,
      incidents: state.incidents.map((i) =>
        i.id === incident.id ? { ...i, feedback: { tone: 'bad', text: hint } } : i,
      ),
    }
    next = withLog(next, 'SOC', 'medium', `Incorrect action (${ACTION_BY_ID[action].label}) on "${incident.title}". Try again.`)
    return next
  }
  return resolveIncident(state, incident, action)
}

export function patchCve(state: OpsState, cveId: string): OpsState {
  if (state.ended || state.patchedCves.includes(cveId)) return state
  const cve = CVE_BY_ID[cveId]
  if (!cve) return state
  let next: OpsState = {
    ...state,
    patchedCves: [...state.patchedCves, cveId],
    lessonsSeen: state.lessonsSeen.includes('vuln-mgmt') ? state.lessonsSeen : [...state.lessonsSeen, 'vuln-mgmt'],
  }
  next = withLog(
    next,
    'VULN',
    'info',
    `Applied vendor patch for ${cveId} on ${cve.affectedHostIds.map((id) => HOST_BY_ID[id]?.name ?? id).join(', ')} (simulated).`,
  )
  const linked = next.incidents.filter((i) => i.status === 'open' && i.cveId === cveId && i.bestAction === 'patch')
  if (linked.length) {
    for (const inc of linked) {
      const current = next.incidents.find((i) => i.id === inc.id)
      if (current && current.status === 'open') next = resolveIncident(next, current, 'patch')
    }
  } else {
    next = { ...next, score: next.score + 30 }
    next = withLog(next, 'SOC', 'info', `Remediation credit +30: patched ${cveId} before an alert fired.`)
  }
  return recomputeHostStatuses(next)
}

export function returnHostToService(state: OpsState, hostId: string): OpsState {
  const host = HOST_BY_ID[hostId]
  if (!host) return state
  const current = hostStatus(state, hostId)
  if (current !== 'isolated' && current !== 'compromised') return state
  let next: OpsState = {
    ...state,
    hostStates: { ...state.hostStates, [hostId]: { status: 'online' } },
    incidents: state.incidents.map((i) =>
      i.targetHostId === hostId && i.status === 'missed' && !i.remediated ? { ...i, remediated: true } : i,
    ),
  }
  next = withLog(
    next,
    'SOC',
    'info',
    current === 'isolated' ? `${host.name} returned to service. Isolation lifted.` : `${host.name} rebuilt from a clean image and returned to service.`,
  )
  return recomputeHostStatuses(next)
}

export function endShift(state: OpsState): OpsState {
  if (state.ended) return state
  let next: OpsState = { ...state, ended: true, running: false }
  next = withLog(next, 'SOC', 'info', 'Shift ended by analyst. Review the after-action report.')
  return next
}

export function getThreat(state: OpsState): ThreatInfo {
  const open = state.incidents.filter((i) => i.status === 'open' && !i.benign)
  const missed = state.incidents.filter((i) => i.status === 'missed' && !i.remediated && !i.benign)
  const weights: Record<Severity, number> = { critical: 20, high: 13, medium: 7, low: 2 }
  let value = 12
  for (const inc of open) value += weights[inc.severity]
  for (const inc of missed) value += weights[inc.severity] + 5
    for (const host of HOSTS) {
    if (state.hostStates[host.id]?.status === 'compromised') value += 5
  }
  value = Math.max(0, Math.min(100, Math.round(value)))
  if (value >= 75) return { value, label: 'Critical', tone: 'critical' }
  if (value >= 50) return { value, label: 'Elevated', tone: 'elevated' }
  if (value >= 25) return { value, label: 'Guarded', tone: 'guarded' }
  return { value, label: 'Low', tone: 'low' }
}

export function getReport(state: OpsState): ShiftReport {
  const decisions = state.resolved + state.wrongActions
  const accuracy = decisions ? Math.round((state.resolved / decisions) * 100) : 0
  const rank = state.score >= 600 && accuracy >= 80 ? 'Incident Responder' : state.score >= 300 ? 'SOC Analyst' : state.score >= 100 ? 'Alert Triage Trainee' : 'New Recruit'
  const lessonById = new Map<string, Lesson>()
  for (const inc of state.incidents) {
    if (inc.status !== 'open') lessonById.set(inc.templateId, inc.lesson)
  }
  if (state.patchedCves.length) lessonById.set('vuln-mgmt', VULN_MGMT_LESSON)
  return {
    score: state.score,
    rank,
    resolved: state.resolved,
    missed: state.missed,
    open: state.incidents.filter((i) => i.status === 'open').length,
    wrongActions: state.wrongActions,
    accuracy,
    hasDecisions: decisions > 0,
    bestStreak: state.bestStreak,
    patchedCves: state.patchedCves.length,
    totalCves: CVES.length,
    threat: getThreat(state),
    lessons: [...lessonById.values()],
  }
}
