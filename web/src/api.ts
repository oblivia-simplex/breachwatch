// Types and fetchers for the Breachcomber read API (src/breachcomber/api.py).
import { Engine, type CorePack, type DetailsPack } from './snapshot/engine'
import { unpack } from './snapshot/pack'

export interface Bucket {
  key: string
  incidents: number
  records: number | null
}

export interface Stats {
  totals: {
    incidents: number
    records_affected: number
    with_records: number
    records_scoped: number
    with_initial_access: number
    with_initial_access_inferred: number
    with_third_party: number
    third_party_eligible: number
    with_actor: number
    ai_confirmed: number
    ai_suspected: number
    cost_usd: number
    with_cost: number
  }
  initial_access: Bucket[]
  initial_access_inferred: Bucket[]
  third_party: Bucket[]
  third_party_yearly: ThirdPartyYear[]
  exploit_timing: Bucket[]
  exploit_timing_cves: { key: string; cves: number }[]
  attack_type: Bucket[]
  ai_involvement: Bucket[]
  sector: Bucket[]
  country: Bucket[]
  threat_actors: Bucket[]
  monthly: { month: string; incidents: number; records: number; leak_only: number }[]
  daily: Day[]
  ai_autonomy: { key: string; incidents: number }[]
  ai_roles: { key: string; incidents: number }[]
  ai_tools: { key: string; incidents: number }[]
  state_link: Bucket[]
  origin: Bucket[]
  cost_kinds: { key: string; incidents: number; usd: number }[]
}

export interface Day {
  day: string
  incidents: number
  records: number
  leak_only: number
  ai: number
  ai_centaur: number
  ai_agent_led: number
  ai_autonomous: number
  ai_rogue_agent: number
}

export interface AttributionClaim {
  actor: string
  country: string | null
  state_link: string | null
  scope: 'group' | 'individual' | 'affiliate'
  attributor: string
  attributor_country: string | null
  attributor_type: string | null
  language: string | null
  date: string | null
  basis: string | null
  source_url: string | null
  quote: string | null
  origin: 'reference' | 'misp'
}

export interface AttributorRef {
  name: string
  country: string | null
  type: string | null
}

export interface Attribution {
  totals: { incidents: number; attributed: number; contested: number; state_backed: number }
  flows: { origin: string; victim: string; incidents: number; state_backed: number }[]
  origins: { key: string; incidents: number; state_backed: number; contested: number }[]
  basis: { key: string; incidents: number }[]
  state_basis: { key: string; incidents: number }[]
  attributors: (AttributorRef & { incidents: number })[]
  attributor_countries: { key: string; incidents: number }[]
  reporting: { attributed: string; outlet_group: string; outlet_country: string; incidents: number }[]
}

export interface Incident {
  id: string
  org_name: string
  org_domain: string | null
  event_date: string | null
  reported_date: string | null
  country: string | null
  sector: string | null
  initial_access: string | null
  initial_access_confidence: number | null
  initial_access_basis: 'reported' | 'inferred' | null
  attack_type: string | null
  cves: string[]
  exploit_timing: string | null
  ai_involvement: string
  threat_actors: string[]
  records_affected: number | null
  records_scope: string | null
  cost_usd: number | null
  cost_kind: string | null
  data_types: string[]
  sources: string[]
  source_count: number
  summary: string | null
  updated_at: string
  ai_autonomy: string | null
  ai_roles: string[]
  ai_tools: string[]
  actor_country: string | null
  state_link: string | null
  state_basis: string | null
  attribution_basis: string | null
  attribution_contested: number
  attributors: AttributorRef[]
}

export interface Fact {
  field: string
  value: string
  qualifier: string
  method: 'structured' | 'rule' | 'llm'
  confidence: number
  evidence: string | null
}

export interface SourceRecord {
  id: number
  source: string
  source_key: string
  url: string | null
  org_name: string | null
  org_domain: string | null
  event_date: string | null
  reported_date: string | null
  title: string | null
  first_seen: string
  last_seen: string
  facts: Fact[]
}

export interface IncidentDetail {
  incident: Incident
  source_records: SourceRecord[]
}

export interface Page {
  total: number
  limit: number
  offset: number
  items: Incident[]
}

export interface Actor {
  canonical: string
  kind: string | null
  country: string | null
  aliases: string[]
  description: string | null
  incidents: number
}

export interface Meta {
  taxonomy: {
    initial_access: Record<string, string>
    attack_type: Record<string, string>
    ai_involvement: Record<string, string>
    exploit_timing: Record<string, string>
    third_party: Record<string, string>
    ai_autonomy: Record<string, string>
    ai_role: Record<string, string>
    state_link: Record<string, string>
    sectors: string[]
  }
  runs: { task: string; last_success: string | null; last_attempt: string; last_status: string | null }[]
  sources: { source: string; records: number; last_seen: string }[]
  last_update: string | null
  snapshot?: boolean
  start_date: string
  today: string
}

// A static snapshot (snapshot.ts) carries the data in the page and answers these calls itself.
export interface Snapshot {
  created: string
  search: string
}
declare global {
  interface Window {
    __BREACHCOMBER_SNAPSHOT__?: Snapshot
  }
}
export const snapshot = window.__BREACHCOMBER_SNAPSHOT__

let engine: Promise<Engine> | undefined
/** The snapshot's stand-in for the server, started on first use. */
function offline(): Promise<Engine> {
  return (engine ??= unpack<CorePack>('bc-core').then((core) => {
    const e = new Engine(core)
    // Incident details are a second pack: read it once the page has drawn, or as soon as one is opened.
    let started = false
    e.onDetailsWanted = () => {
      if (started) return
      started = true
      unpack<DetailsPack>('bc-details').then((d) => e.setDetails(d), (err) => e.setDetails(err instanceof Error ? err : new Error(String(err))))
    }
    setTimeout(e.onDetailsWanted, 1500)
    return e
  }))
}

async function get<T>(path: string, params?: URLSearchParams, signal?: AbortSignal): Promise<T> {
  const url = params && [...params].length ? `${path}?${params}` : path
  if (snapshot) return (await offline()).get(url) as Promise<T>
  const res = await fetch(url, { signal })
  if (!res.ok) throw new Error(`${res.status} ${res.statusText} for ${path}`)
  return (await res.json()) as T
}

export interface AiOperation {
  id: string
  date: string
  title: string
  actor: string
  actor_type: string
  targets: string
  ai_role: string[]
  autonomy: string
  confidence: string
  url: string
  incident_id: string | null
}

export interface VulnYear {
  year: number
  zero_day: number
  n_day: number
  unknown: number
  p0: number
  cisa: number
  zero_day_by_evidence: number
  median_days_to_exploit: number | null
  median_days_to_public_exploit: number | null
  ransomware_share: number
  total: number
}

export interface VulnSummary {
  years: VulnYear[]
  catalogs: { cisa_kev?: number; vulncheck_kev?: number; p0_itw?: number }
  updated_at: string | null
}

export interface ThirdPartyYear {
  year: string
  eligible: number
  eligible_in_campaign: number
  third_party: number
  in_campaign: number
  vendor_breach: number
  software_supply_chain: number
  msp_it_provider: number
  third_party_software: number
  unspecified: number
}

export interface ContextSeries {
  series: string
  unit: string | null
  source: string | null
  url: string | null
  rows: { period: string; value: number; breakdown: string; note: string | null }[]
}

export interface SupplyChainContext {
  series: ContextSeries[]
  campaigns: { name: string; kind: string; start: string; end: string; incidents: number }[]
}

export interface UkQuarter {
  quarter: string
  all: number
  cyber: number
  phishing: number
  ransomware: number
  unauthorised_access: number
  malware_brute_force_dos: number
  other_cyber: number
}

export interface UkBaseRates {
  categories: string[]
  quarters: UkQuarter[]
  source: string
  url: string
}

export interface CoverageRow {
  source: string
  year: string
  records: number
}

export const api = {
  stats: (p: URLSearchParams, s?: AbortSignal) => get<Stats>('/api/stats', p, s),
  incidents: (p: URLSearchParams, s?: AbortSignal) => get<Page>('/api/incidents', p, s),
  incident: (id: string, s?: AbortSignal) => get<IncidentDetail>(`/api/incidents/${encodeURIComponent(id)}`, undefined, s),
  actors: () => get<Actor[]>('/api/actors'),
  meta: () => get<Meta>('/api/meta'),
  coverage: () => get<CoverageRow[]>('/api/coverage'),
  ukBaseRates: (p: URLSearchParams, s?: AbortSignal) => get<UkBaseRates>('/api/uk-base-rates', p, s),
  supplyChainContext: () => get<SupplyChainContext>('/api/supply-chain/context'),
  vulnSummary: (p: URLSearchParams, s?: AbortSignal) => get<VulnSummary>('/api/vulns/summary', p, s),
  aiOperations: (p: URLSearchParams, s?: AbortSignal) => get<AiOperation[]>('/api/ai-operations', p, s),
  attribution: (p: URLSearchParams, s?: AbortSignal) => get<Attribution>('/api/attribution', p, s),
  attributionClaims: (actor: string, s?: AbortSignal) =>
    get<AttributionClaim[]>('/api/attribution/actors', new URLSearchParams({ actor }), s),
  aiOperationsSummary: (p: URLSearchParams, s?: AbortSignal) =>
    get<{ operations: number; ai_autonomy: { key: string; operations: number }[]; ai_roles: { key: string; operations: number }[]; ai_tools: { key: string; operations: number }[] }>(
      '/api/ai-operations/summary', p, s),
}
