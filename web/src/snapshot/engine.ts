// Answers the dashboard's API calls inside an offline snapshot, from the two data packs
// that src/breachcomber/offline.py builds. Each function mirrors an endpoint in
// src/breachcomber/api.py, down to how SQL treats missing values; web/scripts/snapshot-parity.mjs
// compares the two against a running server. Keep them in step when either changes.

type Maybe<T> = T | null
type Json = Record<string, unknown>

export interface CorePack {
  version: number
  stamp: string
  cols: Record<string, unknown[]>
  reporting: { inc: number[]; attributed: string[]; outlet_group: string[]; outlet_country: string[] }
  static: {
    meta: Json
    coverage: unknown
    actors: unknown
    supply_chain: unknown
    uk: { categories: string[]; quarters: { quarter: string }[]; source: string; url: string }
    vulns: { years: { year: number }[]; catalogs: unknown; updated_at: unknown }
    ai_ops: { event_date: Maybe<string> }[]
    ai_op_facts: [number, Maybe<string>, string, string][]
    claims: { actor: string }[]
    autonomy: string[]
    third_party: string[]
    tp_sources: string[]
  }
}

export interface DetailsPack {
  version: number
  stamp: string
  fields: string[]
  methods: string[]
  runs: [string, number][]
  rec: Record<'inc' | 'derive' | 'shape', number[]> &
    Record<'url' | 'title' | 'org_name' | 'source_key', Maybe<string>[]> &
    Record<'event_date' | 'reported_date', (string | 0 | null)[]>
  kinds: [number, number, number, Maybe<string>][]
  shapes: number[][]
  values: string[][]
  refs: number[]
  ev: string[]
  shared: string[]
}

// Stands for the incident's organization name inside a title, summary or evidence text.
const ORG = '\x01'
const RANSOMWARE_LIVE_URL = 'https://www.ransomware.live/id/'
const LISTED_BY = ' listed by '
const STATE_BACKED = new Set(['state_sponsored', 'state_affiliated'])
const MAX_FILTER_VALUES = 50

// SQLite's NOCASE and LIKE fold ASCII letters only.
const lower = (s: string) => s.replace(/[A-Z]+/g, (m) => m.toLowerCase())
const utf8 = new TextEncoder()

function sha1Hex(text: string): string {
  const msg = utf8.encode(text)
  const size = (((msg.length + 8) >> 6) + 1) << 6
  const data = new Uint8Array(size)
  data.set(msg)
  data[msg.length] = 0x80
  const view = new DataView(data.buffer)
  view.setUint32(size - 8, Math.floor(msg.length / 0x20000000))
  view.setUint32(size - 4, msg.length << 3)
  const h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]
  const w = new Int32Array(80)
  for (let o = 0; o < size; o += 64) {
    for (let t = 0; t < 16; t++) w[t] = view.getInt32(o + 4 * t)
    for (let t = 16; t < 80; t++) {
      const x = w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]
      w[t] = (x << 1) | (x >>> 31)
    }
    let [a, b, c, d, e] = h
    for (let t = 0; t < 80; t++) {
      const f = t < 20 ? (b & c) | (~b & d) : t < 40 ? b ^ c ^ d : t < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d
      const k = t < 20 ? 0x5a827999 : t < 40 ? 0x6ed9eba1 : t < 60 ? 0x8f1bbcdc : 0xca62c1d6
      const next = (((a << 5) | (a >>> 27)) + f + e + k + w[t]) | 0
      e = d
      d = c
      c = (b << 30) | (b >>> 2)
      b = a
      a = next
    }
    h[0] = (h[0] + a) | 0
    h[1] = (h[1] + b) | 0
    h[2] = (h[2] + c) | 0
    h[3] = (h[3] + d) | 0
    h[4] = (h[4] + e) | 0
  }
  return h.map((x) => (x >>> 0).toString(16).padStart(8, '0')).join('')
}

/** ransomware.live's page for "victim listed by group": the id is that pair in base64. */
function leakUrl(victim: string, group: string): string {
  let bin = ''
  for (const b of utf8.encode(`${victim}@${group}`)) bin += String.fromCharCode(b)
  return RANSOMWARE_LIVE_URL + btoa(bin)
}

function split(raw: Maybe<string>): Maybe<string[]> {
  if (!raw) return null
  const values = raw
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean)
    .slice(0, MAX_FILTER_VALUES)
  return values.length ? values : null
}

/** A SQL LIKE pattern as a test on ASCII-lowercased text. */
function like(pattern: string): (text: string) => boolean {
  const p = lower(pattern)
  const inner = p.slice(1, -1)
  // The usual case, "%text%" with no wildcards inside, is a substring search.
  if (p.length >= 2 && p.startsWith('%') && p.endsWith('%') && !/[%_]/.test(inner)) return (text) => text.includes(inner)
  const source = [...p].map((ch) => (ch === '%' ? '[\\s\\S]*' : ch === '_' ? '[\\s\\S]' : ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
  const re = new RegExp(`^${source.join('')}$`, 'u')
  return (text) => re.test(text)
}

interface Bucket {
  key: string
  incidents: number
  records?: Maybe<number>
}
const byCount = (a: Bucket, b: Bucket) => b.incidents - a.incidents || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0)
const quarter = (d: string) => `${d.slice(0, 4)}-Q${Math.floor((Number(d.slice(5, 7)) - 1) / 3) + 1}`

export class Engine {
  private n: number
  private c: Record<string, unknown[]>
  private s: CorePack['static']
  private reporting: CorePack['reporting']
  // Per incident: the date it is plotted by, people affected, reported third-party kind, ...
  private date: Maybe<string>[]
  private people: Maybe<number>[]
  private thirdParty: Maybe<string>[]
  private leakOnly: boolean[]
  private eligible: boolean[]
  private timing: string[]
  private stateBacked: Maybe<number>[]
  private position = new Map<string, number>()
  private text: Maybe<{ org: Maybe<string>[]; domain: Maybe<string>[]; summary: Maybe<string>[] }> = null
  private rowsCache = new Map<string, number[]>()
  private details: Maybe<Details> = null
  private detailsReady: Promise<void>
  private stamp: string
  private gotDetails!: () => void
  private noDetails!: (reason: Error) => void
  /** Called when a view first needs the details pack, so it can be loaded sooner. */
  onDetailsWanted: () => void = () => {}

  constructor(core: CorePack) {
    const c = (this.c = core.cols)
    this.s = core.static
    this.reporting = core.reporting
    const n = (this.n = c.id.length)
    const col = <T>(name: string) => c[name] as T[]
    const ids = col<Maybe<string>>('id')
    const orgs = col<Maybe<string>>('org_name')
    const leak = col<Maybe<string>>('leak')
    const summary = col<Maybe<string>>('summary')
    const eligible = new Set(core.static.tp_sources)
    this.date = new Array(n)
    this.people = new Array(n)
    this.thirdParty = new Array(n)
    this.leakOnly = new Array(n)
    this.eligible = new Array(n)
    this.timing = new Array(n)
    this.stateBacked = new Array(n)
    for (let i = 0; i < n; i++) {
      // Ids left out of the pack are the hash of the leak-site claim they are anchored on.
      if (ids[i] === null) ids[i] = 'bw-' + sha1Hex(`ransomware_live:${leakUrl(orgs[i] ?? 'None', leak[i]!)}`).slice(0, 12)
      this.position.set(ids[i]!, i)
      if (summary[i] && orgs[i]) summary[i] = summary[i]!.replace(ORG, () => orgs[i]!)
      this.date[i] = (c.reported_date[i] ?? c.event_date[i]) as Maybe<string>
      this.people[i] = c.records_scope[i] === 'records' ? null : (c.records_affected[i] as Maybe<number>)
      const basis = c.third_party_basis[i]
      this.thirdParty[i] = basis === 'reported' || basis === 'campaign' ? (c.third_party[i] as Maybe<string>) : null
      const sources = c.sources[i] as string[]
      this.leakOnly[i] = sources.length === 1 && sources[0] === 'ransomware_live'
      this.eligible[i] = sources.some((s) => eligible.has(s))
      this.timing[i] =
        c.exploit_timing[i] === 'zero_day' && c.exploit_timing_basis[i] === 'campaign'
          ? 'zero_day_campaign'
          : ((c.exploit_timing[i] as Maybe<string>) ?? 'unknown')
      const link = c.state_link[i] as Maybe<string>
      this.stateBacked[i] = link === null ? null : STATE_BACKED.has(link) ? 1 : 0
    }
    this.stamp = core.stamp
    this.detailsReady = new Promise((resolve, reject) => {
      this.gotDetails = resolve
      this.noDetails = reject
    })
    this.detailsReady.catch(() => {})
  }

  /** The details pack, or the reason it couldn't be read. */
  setDetails(pack: DetailsPack | Error) {
    // Details point at incidents by position, so a pack from another build would show the wrong ones.
    if (!(pack instanceof Error) && pack.stamp !== this.stamp) pack = new Error('this snapshot\'s two data packs are from different builds')
    if (pack instanceof Error) return this.noDetails(pack)
    this.details = new Details(pack, this.n)
    this.gotDetails()
  }

  /** The response the API would give for this path and query string. */
  async get(url: string): Promise<unknown> {
    const [path, query = ''] = url.split('?')
    const p = new URLSearchParams(query)
    switch (path) {
      case '/api/stats':
        return this.stats(p)
      case '/api/attribution':
        return this.attribution(p)
      case '/api/incidents':
        return this.incidents(p)
      case '/api/attribution/actors':
        return this.claims(p.get('actor') ?? '')
      case '/api/actors':
        return this.s.actors
      case '/api/meta':
        return this.s.meta
      case '/api/coverage':
        return this.s.coverage
      case '/api/supply-chain/context':
        return this.s.supply_chain
      case '/api/uk-base-rates':
        return this.ukBaseRates(p)
      case '/api/vulns/summary':
        return this.vulnSummary(p)
      case '/api/ai-operations':
        return this.aiOps(p)
      case '/api/ai-operations/summary':
        return this.aiOpsSummary(p)
    }
    if (path.startsWith('/api/incidents/')) return this.detail(decodeURIComponent(path.slice('/api/incidents/'.length)))
    throw new Error(`404 Not Found for ${path}`)
  }

  // --- filters (api.Filters) ---

  private rows(p: URLSearchParams): number[] {
    const key = [...p]
      .filter(([k]) => !['sort', 'order', 'limit', 'offset'].includes(k))
      .map(([k, v]) => `${k}=${v}`)
      .sort()
      .join('&')
    const hit = this.rowsCache.get(key)
    if (hit) return hit
    const tests = this.tests(p)
    const out: number[] = []
    rows: for (let i = 0; i < this.n; i++) {
      for (const test of tests) if (!test(i)) continue rows
      out.push(i)
    }
    if (this.rowsCache.size >= 8) this.rowsCache.delete(this.rowsCache.keys().next().value!)
    this.rowsCache.set(key, out)
    return out
  }

  private tests(p: URLSearchParams): ((i: number) => boolean)[] {
    const c = this.c
    const tests: ((i: number) => boolean)[] = []
    const from = p.get('from')
    const to = p.get('to')
    if (from) tests.push((i) => this.date[i] !== null && this.date[i]! >= from)
    if (to) tests.push((i) => this.date[i] !== null && this.date[i]! <= to)
    // "unknown" matches a missing value, so the UI can isolate what isn't known.
    const among = (param: string, value: (i: number) => unknown, missing: string, alsoLiteral: boolean) => {
      const values = split(p.get(param))
      if (!values) return
      const known = new Set(values.filter((v) => v !== missing))
      const wantMissing = values.includes(missing)
      tests.push((i) => {
        const v = value(i)
        return v === null ? wantMissing : known.has(v as string) || (wantMissing && alsoLiteral && v === missing)
      })
    }
    for (const [param, column] of [
      ['country', 'country'],
      ['sector', 'sector'],
      ['initial_access', 'initial_access'],
      ['exploit_timing', 'exploit_timing'],
      ['attack_type', 'attack_type'],
      ['ai', 'ai_involvement'],
      ['ai_autonomy', 'ai_autonomy'],
      ['origin', 'actor_country'],
      ['state', 'state_link'],
    ]) {
      among(param, (i) => c[column][i], 'unknown', true)
    }
    among('third_party', (i) => this.thirdParty[i], 'unknown', false)
    among('campaign', (i) => c.campaign[i], 'none', false)
    for (const [param, column] of [
      ['ai_role', 'ai_roles'],
      ['ai_tool', 'ai_tools'],
      ['actor', 'threat_actors'],
    ]) {
      const values = split(p.get(param))
      if (!values) continue
      const wanted = new Set(values.map(lower))
      tests.push((i) => (c[column][i] as string[]).some((v) => wanted.has(lower(String(v)))))
    }
    const q = p.get('q')
    if (q) {
      const matches = like(`%${q.trim()}%`)
      const text = (this.text ??= {
        org: (c.org_name as Maybe<string>[]).map((v) => v && lower(v)),
        domain: (c.org_domain as Maybe<string>[]).map((v) => v && lower(v)),
        summary: (c.summary as Maybe<string>[]).map((v) => v && lower(v)),
      })
      const has = (v: Maybe<string>) => v !== null && matches(v)
      tests.push(
        (i) => has(text.org[i]) || has(text.domain[i]) || has(text.summary[i]) || (c.cves[i] as string[]).some((v) => matches(lower(v))),
      )
    }
    return tests
  }

  // --- aggregates ---

  /** Incident counts per key, largest first; a missing key counts as "unknown". */
  private counts(rows: number[], key: (i: number) => unknown, withRecords = true): Bucket[] {
    const m = new Map<string, Bucket>()
    for (const i of rows) {
      const k = (key(i) ?? 'unknown') as string
      let b = m.get(k)
      if (!b) m.set(k, (b = withRecords ? { key: k, incidents: 0, records: null } : { key: k, incidents: 0 }))
      b.incidents++
      if (withRecords && this.people[i] !== null) b.records = (b.records ?? 0) + this.people[i]!
    }
    return [...m.values()].sort(byCount)
  }

  /** Counts per element of a list column: an incident counts once per element. */
  private listCounts(rows: number[], column: string, limit: number, withRecords = false): Bucket[] {
    const m = new Map<string, Bucket>()
    for (const i of rows) {
      for (const k of this.c[column][i] as string[]) {
        let b = m.get(k)
        if (!b) m.set(k, (b = withRecords ? { key: k, incidents: 0, records: null } : { key: k, incidents: 0 }))
        b.incidents++
        if (withRecords && this.people[i] !== null) b.records = (b.records ?? 0) + this.people[i]!
      }
    }
    return [...m.values()].sort(byCount).slice(0, limit)
  }

  private stats(p: URLSearchParams) {
    const c = this.c
    const rows = this.rows(p)
    const { people, thirdParty: tp, date } = this
    const totals = {
      incidents: rows.length, records_affected: 0, with_records: 0, records_scoped: 0, with_initial_access: 0,
      with_initial_access_inferred: 0, with_third_party: 0, third_party_eligible: 0, with_actor: 0,
      ai_confirmed: 0, ai_suspected: 0, cost_usd: 0, with_cost: 0,
    }
    const autonomy = this.s.autonomy
    const kinds = this.s.third_party
    const months = new Map<string, { month: string; incidents: number; records: number; leak_only: number }>()
    const days = new Map<string, Record<string, number>>()
    const years = new Map<string, { row: Record<string, number>; any: boolean }>()
    const costs = new Map<Maybe<string>, { key: Maybe<string>; incidents: number; usd: number }>()
    for (const i of rows) {
      const ppl = people[i]
      if (ppl !== null) {
        totals.records_affected += ppl
        totals.with_records++
      }
      if (/^[A-Z][A-Z]-/.test((c.records_scope[i] as Maybe<string>) ?? '')) totals.records_scoped++
      if (c.initial_access_basis[i] === 'reported') totals.with_initial_access++
      if (c.initial_access_basis[i] === 'inferred') totals.with_initial_access_inferred++
      if (tp[i] !== null) totals.with_third_party++
      if (this.eligible[i]) totals.third_party_eligible++
      if ((c.threat_actors[i] as string[]).length) totals.with_actor++
      if (c.ai_involvement[i] === 'confirmed') totals.ai_confirmed++
      if (c.ai_involvement[i] === 'suspected') totals.ai_suspected++
      const cost = c.cost_usd[i] as Maybe<number>
      if (cost !== null) {
        totals.cost_usd += cost
        totals.with_cost++
        const kind = c.cost_kind[i] as Maybe<string>
        let k = costs.get(kind)
        if (!k) costs.set(kind, (k = { key: kind, incidents: 0, usd: 0 }))
        k.incidents++
        k.usd += cost
      }
      const d = date[i]
      if (d === null) continue
      const leak = this.leakOnly[i] ? 1 : 0
      const month = d.slice(0, 7)
      let m = months.get(month)
      if (!m) months.set(month, (m = { month, incidents: 0, records: 0, leak_only: 0 }))
      m.incidents++
      m.records += ppl ?? 0
      m.leak_only += leak
      let day = days.get(d)
      if (!day) {
        days.set(d, (day = { incidents: 0, records: 0, leak_only: 0, ai: 0 }))
        for (const k of autonomy) day[`ai_${k}`] = 0
      }
      day.incidents++
      day.records += ppl ?? 0
      day.leak_only += leak
      if (c.ai_involvement[i] !== 'none_reported') day.ai++
      if (`ai_${c.ai_autonomy[i]}` in day) day[`ai_${c.ai_autonomy[i]}`]++
      const year = d.slice(0, 4)
      let y = years.get(year)
      if (!y) {
        years.set(year, (y = { row: { eligible: 0, eligible_in_campaign: 0, third_party: 0, in_campaign: 0 }, any: false }))
        for (const k of kinds) y.row[k] = 0
      }
      const r = y.row
      if (this.eligible[i]) r.eligible++
      if (this.eligible[i] && c.campaign[i] !== null) r.eligible_in_campaign++
      if (tp[i] !== null) {
        y.any = true
        r.third_party++
        if (c.campaign[i] !== null) r.in_campaign++
        if (tp[i]! in r) r[tp[i]!]++
      }
    }
    const byKey = <T>(m: Map<string, T>) => [...m.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))
    const ai = rows.filter((i) => c.ai_involvement[i] !== 'none_reported')
    const vuln = rows.filter((i) => c.initial_access[i] === 'vuln_exploit' && c.initial_access_basis[i] === 'reported')
    const cves = new Map<string, Set<string>>()
    for (const i of vuln) {
      for (const cve of c.cves[i] as string[]) {
        if (!cves.has(this.timing[i])) cves.set(this.timing[i], new Set())
        cves.get(this.timing[i])!.add(cve)
      }
    }
    const reported = (i: number) => (c.initial_access_basis[i] === 'reported' ? c.initial_access[i] : null)
    const inferred = (i: number) => (c.initial_access_basis[i] === 'inferred' ? c.initial_access[i] : null)
    return {
      totals,
      // Reported causes only; proxy-based guesses are listed separately.
      initial_access: this.counts(rows, reported),
      third_party: this.counts(rows, (i) => tp[i]).filter((b) => b.key !== 'unknown'),
      // SQL's sum over a year with no third-party incident at all is NULL, not 0.
      third_party_yearly: byKey(years).map(([year, y]) => ({
        year,
        ...y.row,
        ...(y.any ? {} : Object.fromEntries(kinds.map((k) => [k, null]))),
      })),
      initial_access_inferred: this.counts(rows, inferred).filter((b) => b.key !== 'unknown'),
      exploit_timing_cves: byKey(cves).map(([key, set]) => ({ key, cves: set.size })),
      exploit_timing: this.counts(vuln, (i) => this.timing[i]),
      attack_type: this.counts(rows, (i) => c.attack_type[i]),
      ai_involvement: this.counts(rows, (i) => c.ai_involvement[i]),
      sector: this.counts(rows, (i) => c.sector[i]),
      country: this.counts(rows, (i) => c.country[i]),
      threat_actors: this.listCounts(rows, 'threat_actors', 15, true),
      monthly: byKey(months).map(([, m]) => m),
      daily: byKey(days).map(([day, d]) => ({ day, ...d })),
      ai_autonomy: this.counts(ai, (i) => c.ai_autonomy[i], false),
      ai_roles: this.listCounts(ai, 'ai_roles', 20),
      ai_tools: this.listCounts(ai, 'ai_tools', 20),
      cost_kinds: [...costs.values()].sort((a, b) => b.usd - a.usd),
      state_link: this.counts(rows, (i) => c.state_link[i]),
      origin: this.counts(rows, (i) => c.actor_country[i]),
    }
  }

  private attribution(p: URLSearchParams) {
    const c = this.c
    const rows = this.rows(p)
    const attributed = rows.filter((i) => c.actor_country[i] !== null)
    // SQL's sum of "state link is one of ..." is NULL when no incident in the group has a state link.
    const add = (sum: Maybe<number>, v: Maybe<number>) => (v === null ? sum : (sum ?? 0) + v)
    const flows = new Map<string, { origin: string; victim: string; incidents: number; state_backed: Maybe<number> }>()
    const origins = new Map<string, { key: string; incidents: number; state_backed: Maybe<number>; contested: Maybe<number> }>()
    const attributors = new Map<Maybe<string>, { name: Maybe<string>; country: Maybe<string>; type: Maybe<string>; incidents: number }>()
    const attributorCountries = new Map<string, Bucket>()
    const totals = { incidents: rows.length, attributed: attributed.length, contested: 0, state_backed: 0 }
    for (const i of rows) {
      totals.contested += (c.attribution_contested[i] as Maybe<number>) ?? 0
      totals.state_backed += this.stateBacked[i] ?? 0
    }
    for (const i of attributed) {
      const origin = c.actor_country[i] as string
      const victim = c.country[i] as Maybe<string>
      if (victim !== null) {
        const k = `${origin} ${victim}`
        let f = flows.get(k)
        if (!f) flows.set(k, (f = { origin, victim, incidents: 0, state_backed: null }))
        f.incidents++
        f.state_backed = add(f.state_backed, this.stateBacked[i])
      }
      let o = origins.get(origin)
      if (!o) origins.set(origin, (o = { key: origin, incidents: 0, state_backed: null, contested: null }))
      o.incidents++
      o.state_backed = add(o.state_backed, this.stateBacked[i])
      o.contested = add(o.contested, c.attribution_contested[i] as Maybe<number>)
      // Who stands behind the attributions: an incident counts once per attributor.
      for (const a of c.attributors[i] as { name?: string; country?: string; type?: string }[]) {
        const name = a.name ?? null
        let who = attributors.get(name)
        if (!who) attributors.set(name, (who = { name, country: a.country ?? null, type: a.type ?? null, incidents: 0 }))
        who.incidents++
        const country = a.country ?? 'unknown'
        let b = attributorCountries.get(country)
        if (!b) attributorCountries.set(country, (b = { key: country, incidents: 0 }))
        b.incidents++
      }
    }
    // Which outlets carry incident-level attribution claims, among the incidents in view.
    const inView = new Uint8Array(this.n)
    for (const i of rows) inView[i] = 1
    const reporting = new Map<string, { attributed: string; outlet_group: string; outlet_country: string; incidents: number }>()
    const r = this.reporting
    for (let k = 0; k < r.inc.length; k++) {
      if (!inView[r.inc[k]]) continue
      const key = `${r.attributed[k]} ${r.outlet_group[k]} ${r.outlet_country[k]}`
      let row = reporting.get(key)
      if (!row) {
        row = { attributed: r.attributed[k], outlet_group: r.outlet_group[k], outlet_country: r.outlet_country[k], incidents: 0 }
        reporting.set(key, row)
      }
      row.incidents++
    }
    const most = <T extends { incidents: number }>(m: Map<unknown, T>) => [...m.values()].sort((a, b) => b.incidents - a.incidents)
    return {
      totals,
      flows: most(flows),
      origins: most(origins),
      basis: this.counts(attributed, (i) => c.attribution_basis[i], false),
      state_basis: this.counts(rows.filter((i) => this.stateBacked[i] === 1), (i) => c.state_basis[i], false),
      attributors: most(attributors).slice(0, 40),
      reporting: most(reporting),
      attributor_countries: most(attributorCountries),
    }
  }

  // --- incidents ---

  private incident(i: number): Json {
    const out: Json = {}
    for (const name in this.c) if (name !== 'leak') out[name] = this.c[name][i]
    return out
  }

  private incidents(p: URLSearchParams) {
    const c = this.c
    const sort = p.get('sort') ?? 'date'
    const column: Record<string, unknown[]> = {
      date: this.date, records: c.records_affected, org: c.org_name, cost: c.cost_usd, sources: c.source_count,
    }
    if (!(sort in column)) throw new Error(`400 sort must be one of ${Object.keys(column).sort()}`)
    const values = sort === 'org' ? (c.org_name as Maybe<string>[]).map((v) => v && lower(v)) : column[sort]
    const dir = (p.get('order') ?? 'desc').toLowerCase() === 'asc' ? 1 : -1
    const ids = c.id as string[]
    const limit = Math.min(500, Math.max(1, Number(p.get('limit') ?? 50)))
    const offset = Math.max(0, Number(p.get('offset') ?? 0))
    // Missing values last, then by value, then by id.
    const rows = [...this.rows(p)].sort((a, b) => {
      const x = values[a] as Maybe<string | number>
      const y = values[b] as Maybe<string | number>
      if (x === null || y === null) {
        if (x !== y) return x === null ? 1 : -1
      } else if (x !== y) {
        return x < y ? -dir : dir
      }
      return ids[a] < ids[b] ? -1 : 1
    })
    return { total: rows.length, limit, offset, items: rows.slice(offset, offset + limit).map((i) => this.incident(i)) }
  }

  private async detail(id: string) {
    const i = this.position.get(id)
    if (i === undefined) throw new Error('404 incident not found')
    if (!this.details) this.onDetailsWanted()
    await this.detailsReady
    const incident = this.incident(i)
    return { incident, source_records: this.details!.records(i, incident) }
  }

  private claims(actor: string) {
    const wanted = lower(actor)
    return this.s.claims.filter((r) => lower(r.actor) === wanted)
  }

  // --- context panels: stored whole, narrowed to the date range here ---

  private between(p: URLSearchParams): (d: Maybe<string>) => boolean {
    const from = p.get('from')
    const to = p.get('to')
    return (d) => (!from || (d !== null && d >= from)) && (!to || (d !== null && d <= to))
  }

  private ukBaseRates(p: URLSearchParams) {
    const lo = p.get('from') ? quarter(p.get('from')!) : '0000-Q0'
    const hi = p.get('to') ? quarter(p.get('to')!) : '9999-Q9'
    return { ...this.s.uk, quarters: this.s.uk.quarters.filter((q) => q.quarter >= lo && q.quarter <= hi) }
  }

  private vulnSummary(p: URLSearchParams) {
    const lo = p.get('from') ? Number(p.get('from')!.slice(0, 4)) : -Infinity
    const hi = p.get('to') ? Number(p.get('to')!.slice(0, 4)) : Infinity
    return { ...this.s.vulns, years: this.s.vulns.years.filter((y) => y.year >= lo && y.year <= hi) }
  }

  private aiOps(p: URLSearchParams) {
    const within = this.between(p)
    return this.s.ai_ops.filter((o) => within(o.event_date))
  }

  /** How AI was used across the ledger's operations (api.ai_operations_summary, resolve.tool_key/tool_names). */
  private aiOpsSummary(p: URLSearchParams) {
    const within = this.between(p)
    const suffix = /\s+(?:cli|agents?|sub-agents|assistant)$/i
    const toolKey = (name: string): Maybe<string> => {
      let n = name.trim().replace(/^openai\s+/i, '')
      for (let m = n.replace(suffix, ''); m !== n; m = n.replace(suffix, '')) n = m
      const first = n[0] ?? ''
      const isLower = first !== first.toUpperCase() && first === first.toLowerCase()
      if (n.length < 2 || n.split(/\s+/).filter(Boolean).length > 4 || (isLower && n.includes(' '))) return null
      return n.toLowerCase()
    }
    const byRec = new Map<number, [string, string][]>()
    for (const [rec, d, field, value] of this.s.ai_op_facts) {
      if (!within(d)) continue
      if (!byRec.has(rec)) byRec.set(rec, [])
      byRec.get(rec)!.push([field, value])
    }
    // Display spelling per tool: the most common one.
    const spellings = new Map<string, Map<string, number>>()
    for (const facts of byRec.values()) {
      for (const [field, value] of facts) {
        const k = field === 'ai_tool' ? toolKey(value) : null
        if (!k) continue
        if (!spellings.has(k)) spellings.set(k, new Map())
        const name = value.trim().replace(suffix, '')
        spellings.get(k)!.set(name, (spellings.get(k)!.get(name) ?? 0) + 1)
      }
    }
    const names = new Map<string, string>()
    for (const [k, seen] of spellings) names.set(k, [...seen].reduce((best, s) => (s[1] > best[1] ? s : best))[0])
    const counts: Record<string, Map<string, number>> = { ai_autonomy: new Map(), ai_role: new Map(), ai_tool: new Map() }
    for (const facts of byRec.values()) {
      const seen = new Set<string>()
      for (const [field, value] of facts) {
        const v = field === 'ai_tool' ? names.get(toolKey(value) ?? '') : value
        if (!v || seen.has(`${field} ${v}`)) continue
        seen.add(`${field} ${v}`)
        counts[field].set(v, (counts[field].get(v) ?? 0) + 1)
      }
    }
    const ranked = (m: Map<string, number>) =>
      [...m].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([key, operations]) => ({ key, operations }))
    const operations = this.s.ai_ops.filter((o) => within(o.event_date)).length
    const withAutonomy = [...counts.ai_autonomy.values()].reduce((a, b) => a + b, 0)
    return {
      operations,
      ai_autonomy: [...ranked(counts.ai_autonomy), ...(operations > withAutonomy ? [{ key: 'unspecified', operations: operations - withAutonomy }] : [])],
      ai_roles: ranked(counts.ai_role),
      ai_tools: ranked(counts.ai_tool).slice(0, 20),
    }
  }
}

/** The source records and facts behind each incident, unpacked for lookup by incident. */
class Details {
  private p: DetailsPack
  private source: string[] = []
  private inc: Int32Array
  // Per record: where its facts start. Per fact: its place in its field's values, and its evidence.
  private factStart: Int32Array
  private valueAt: Int32Array
  private evidence: Int32Array
  private start: Int32Array
  private order: Int32Array

  constructor(pack: DetailsPack, incidents: number) {
    const p = (this.p = pack)
    const n = p.rec.inc.length
    this.inc = new Int32Array(n)
    this.factStart = new Int32Array(n + 1)
    this.valueAt = new Int32Array(p.refs.length)
    this.evidence = new Int32Array(p.refs.length)
    const next = new Int32Array(p.fields.length)
    let rec = 0
    let fact = 0
    let inc = 0
    let fresh = 0
    for (const [source, count] of p.runs) {
      for (let k = 0; k < count; k++, rec++) {
        this.source.push(source)
        this.inc[rec] = inc += p.rec.inc[rec]
        this.factStart[rec] = fact
        for (const kind of p.shapes[p.rec.shape[rec]]) {
          this.valueAt[fact] = next[p.kinds[kind][0]]++
          // 0: none. 1: the next unseen text. Above: the one that many texts back. Below 0: a shared text.
          const ref = p.refs[fact]
          this.evidence[fact] = ref === 0 ? -1 : ref < 0 ? ref - 1 : ref === 1 ? fresh++ : fresh - (ref - 1)
          fact++
        }
      }
    }
    this.factStart[n] = fact
    // Records grouped by incident (they are stored grouped by source).
    this.start = new Int32Array(incidents + 1)
    for (let r = 0; r < n; r++) this.start[this.inc[r] + 1]++
    for (let i = 0; i < incidents; i++) this.start[i + 1] += this.start[i]
    const fill = this.start.slice()
    this.order = new Int32Array(n)
    for (let r = 0; r < n; r++) this.order[fill[this.inc[r]]++] = r
  }

  records(i: number, incident: Json) {
    const p = this.p
    const org = incident.org_name as Maybe<string>
    const unfold = (text: Maybe<string>) => (text && org ? text.replace(ORG, () => org) : text)
    const own = (v: string | 0 | null, k: string) => (v === 0 ? (incident[k] as string) : v)
    const out = []
    for (let k = this.start[i]; k < this.start[i + 1]; k++) {
      const r = this.order[k]
      const title = unfold(p.rec.title[r])
      const facts = []
      const kinds = p.shapes[p.rec.shape[r]]
      for (let f = this.factStart[r], j = 0; f < this.factStart[r + 1]; f++, j++) {
        const [field, method, confidence, qualifier] = p.kinds[kinds[j]]
        const ev = this.evidence[f]
        facts.push({
          field: p.fields[field],
          value: p.values[field][this.valueAt[f]],
          qualifier: qualifier ?? '',
          method: p.methods[method],
          confidence: confidence / 1000,
          evidence: ev === -1 ? null : unfold(ev < -1 ? p.shared[-ev - 2] : p.ev[ev]),
        })
      }
      const cut = title ? title.lastIndexOf(LISTED_BY) : -1
      out.push({
        id: r,
        source: this.source[r],
        source_key: p.rec.source_key[r],
        url: p.rec.derive[r] ? leakUrl(title!.slice(0, cut), title!.slice(cut + LISTED_BY.length)) : p.rec.url[r],
        org_name: p.rec.org_name[r],
        event_date: own(p.rec.event_date[r], 'event_date'),
        reported_date: own(p.rec.reported_date[r], 'reported_date'),
        title,
        facts,
      })
    }
    // Oldest report first, undated first, as the API lists them.
    const when = (r: { reported_date: Maybe<string>; event_date: Maybe<string> }) => r.reported_date ?? r.event_date ?? ''
    return out.sort((a, b) => (when(a) < when(b) ? -1 : when(a) > when(b) ? 1 : 0))
  }
}
