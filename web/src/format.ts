import countries from 'i18n-iso-countries'
import en from 'i18n-iso-countries/langs/en.json'

countries.registerLocale(en)

export { countries }

/** 1,284 / 12.9K / 4.2M / 1.1B */
export function compact(n: number | null | undefined): string {
  if (n === null || n === undefined) return '—'
  const abs = Math.abs(n)
  const fmt = (v: number, s: string) => `${v >= 100 ? v.toFixed(0) : v.toFixed(1).replace(/\.0$/, '')}${s}`
  if (abs >= 1e9) return fmt(n / 1e9, 'B')
  if (abs >= 1e6) return fmt(n / 1e6, 'M')
  if (abs >= 1e4) return fmt(n / 1e3, 'K')
  return Math.round(n).toLocaleString()
}

export function full(n: number | null | undefined): string {
  return n === null || n === undefined ? '—' : Math.round(n).toLocaleString()
}

export function usd(n: number | null | undefined): string {
  return n === null || n === undefined ? '—' : `$${compact(n)}`
}

export function pct(part: number, whole: number): string {
  if (!whole) return '—'
  return `${Math.round((100 * part) / whole)}%`
}

// Short labels for taxonomy slugs; full descriptions come from /api/meta.
const LABELS: Record<string, string> = {
  centaur: 'Centaur (human-led, AI-assisted)',
  agent_led: 'Agent-led, human-directed',
  autonomous: 'Autonomous agent',
  rogue_agent: 'Rogue agent (no human attacker)',
  intrusion_ops: 'Agentic intrusion',
  malware_dev: "Malware / payloads ('vibe-coded')",
  exploit_dev: 'Exploit development / vuln research',
  runtime_llm_malware: 'Malware calling an LLM at runtime',
  social_engineering: 'AI-written phishing / lures',
  deepfake: 'Deepfake voice / video',
  recon: 'Reconnaissance',
  data_analysis: 'Analysis of stolen data',
  ops_automation: 'Ops automation / evasion',
  agent_hijack: "Victim's agent hijacked / prompt-injected",
  llmjacking: 'LLMjacking (stolen AI access)',
  state_sponsored: 'State-sponsored',
  state_affiliated: 'State-affiliated',
  criminal: 'Criminal',
  hacktivist: 'Hacktivist',
  official: 'Stated by a government',
  multiple: 'Two or more attributors',
  single: 'One attributor',
  phishing: 'Phishing / social engineering',
  vuln_exploit: 'Vulnerability exploit',
  stolen_credentials: 'Stolen credentials',
  brute_force: 'Brute force',
  misconfiguration: 'Misconfiguration',
  supply_chain: 'Supply chain / third party',
  insider: 'Insider',
  physical: 'Lost or stolen device',
  malware: 'Malware (non-phishing)',
  unknown: 'Not disclosed',
  ransomware: 'Ransomware',
  data_extortion: 'Data extortion',
  data_theft: 'Data theft',
  accidental_exposure: 'Accidental exposure',
  fraud: 'Fraud / skimming',
  other: 'Other',
  confirmed: 'Confirmed',
  suspected: 'Suspected',
  none_reported: 'None reported',
  vendor_breach: 'Vendor / business associate breached',
  software_supply_chain: 'Software supply chain',
  msp_it_provider: 'MSP, IT or SaaS provider',
  third_party_software: 'Mass exploit of third-party software',
  unspecified: 'Third party, kind not stated',
  zero_day: '0-day',
  n_day: 'n-day',
  legal_professional: 'Legal & professional',
  construction_real_estate: 'Construction & real estate',
  reported: 'reported cost',
  ransom_demand: 'ransom demanded',
  ransom_paid: 'ransom paid',
  fine: 'regulatory fine',
  global: 'global',
}

const SOURCE_LABELS: Record<string, string> = {
  hibp: 'Have I Been Pwned',
  ransomware_live: 'ransomware.live',
  news: 'News (RSS)',
  hackingincidents_ai: 'hackingincidents.ai',
  sec_tracker: 'SEC 8-K (Uptime Report)',
  ico_enforcement: 'UK ICO enforcement',
  ca_ag: 'California AG',
  wa_ag: 'Washington AG',
  de_ag: 'Delaware AG',
  ia_ag: 'Iowa AG',
  in_ag: 'Indiana AG',
  mt_doj: 'Montana DOJ',
  vt_ag: 'Vermont AG',
  courtlistener: 'CourtListener',
  gdelt: 'GDELT',
  hhs_ocr: 'HHS OCR',
  vcdb: 'VERIS (VCDB)',
  sec_8k: 'SEC 8-K',
  br_cvm: 'Brazil CVM filings',
  tw_mops: 'Taiwan MOPS announcements',
  ma_ocabr: 'Massachusetts OCABR',
  md_ag: 'Maryland AG',
  nh_doj: 'New Hampshire DOJ',
  sc_dca: 'South Carolina DCA',
  tx_ag: 'Texas AG',
  me_ag: 'Maine AG',
  or_doj: 'Oregon DOJ',
  ri_ag: 'Rhode Island AG',
}

export function label(slug: string | null | undefined): string {
  if (!slug) return 'Unknown'
  if (LABELS[slug]) return LABELS[slug]
  const s = slug.replace(/_/g, ' ')
  return s.charAt(0).toUpperCase() + s.slice(1)
}

export function sourceLabel(source: string): string {
  if (SOURCE_LABELS[source]) return SOURCE_LABELS[source]
  if (source.startsWith('news:')) return `News: ${source.slice(5)}`
  return source
}

export function countryName(code: string | null | undefined): string {
  if (!code || code === 'unknown') return 'Unknown'
  return SHORT_NAMES[code] ?? countries.getName(code, 'en', { select: 'alias' }) ?? code
}

// Common names where the library's alias is still the official form.
const SHORT_NAMES: Record<string, string> = {
  US: 'United States', GB: 'United Kingdom', RU: 'Russia', IR: 'Iran', CN: 'China', KP: 'North Korea',
  KR: 'South Korea', PS: 'Palestine', SY: 'Syria', VN: 'Vietnam', TW: 'Taiwan', VE: 'Venezuela', BO: 'Bolivia',
  TZ: 'Tanzania', MD: 'Moldova', LA: 'Laos', CD: 'DR Congo', INT: 'Intergovernmental',
}

/** Note qualifying a count: what it counts, or which jurisdiction ("US-WA only"). */
export function scopeNote(scope: string | null | undefined): string | null {
  if (!scope || scope === 'global') return null
  if (scope === 'records') return 'data records, not people'
  if (scope === 'accounts') return 'accounts / email addresses'
  return `${scope} only`
}

/** Jurisdiction-scoped counts (e.g. "US-WA") cover one state's residents: a lower bound. */
export function isLowerBound(scope: string | null | undefined): boolean {
  return !!scope && /^[A-Z]{2}-/.test(scope)
}
