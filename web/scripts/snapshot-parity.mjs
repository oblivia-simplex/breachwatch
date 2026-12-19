// Checks that the offline snapshot's engine (src/snapshot/engine.ts) answers like the API.
// Usage: node scripts/snapshot-parity.mjs [http://127.0.0.1:8000]
// Fetches the snapshot's data packs from a running server, then asks both the same questions.
globalThis.self = globalThis
const { XzReadableStream } = (await import('xzwasm')).default
const { Engine } = await import('../src/snapshot/engine.ts')

const base = process.argv[2] ?? 'http://127.0.0.1:8000'

async function pack(part) {
  const res = await fetch(`${base}/api/snapshot/${part}`)
  if (!res.ok) throw new Error(`${res.status} for ${part}`)
  const reader = new XzReadableStream(res.body).getReader()
  const chunks = []
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    chunks.push(value.slice())
  }
  return JSON.parse(await new Blob(chunks).text())
}

let started = performance.now()
const core = await pack('core')
const engine = new Engine(core)
console.log(`core pack loaded and indexed in ${Math.round(performance.now() - started)} ms`)
started = performance.now()
engine.setDetails(await pack('details'))
console.log(`details pack loaded and indexed in ${Math.round(performance.now() - started)} ms`)

// Lists the API orders only by count: equal counts may come in any order, and a cut-off
// list may differ in which of the tied rows it keeps.
const TIED = new Set(['flows', 'origins', 'exploit_timing', 'exploit_timing_cves', 'reporting', 'attributors',
  'attributor_countries', 'cost_kinds', 'source_records', 'facts'])
const CUT = { attributors: 40 }
// Incident fields the snapshot leaves out.
const SKIP = new Set(['org_key', 'updated_at'])

const close = (a, b) => a === b || (typeof a === 'number' && typeof b === 'number' && Math.abs(a - b) <= 1e-6 * Math.max(1, Math.abs(a), Math.abs(b)))

function diff(mine, theirs, path, out) {
  if (out.length > 5) return
  if (Array.isArray(theirs)) {
    if (!Array.isArray(mine)) return out.push(`${path}: not a list`)
    const name = path.split('.').pop().replace(/\[\d+\]$/, '')
    if (TIED.has(name)) {
      // Sums of money differ in the last digits with the order they were added in.
      const key = (v) => JSON.stringify(v, (k, x) => (typeof x === 'number' ? Number(x.toPrecision(9)) : x))
      if (name === 'source_records') {
        // The snapshot keeps what the drawer shows: one of title / organization / key, and the listed fact fields.
        const shown = new Set(['initial_access', 'cve', 'threat_actor', 'attribution', 'ai_involvement', 'ai_autonomy',
          'ai_role', 'ai_tool', 'records_affected', 'cost_usd', 'country', 'sector', 'attack_type', 'data_type'])
        const view = (r) => ({
          source: r.source, url: r.url, label: r.title ?? r.org_name ?? r.source_key, event_date: r.event_date,
          reported_date: r.reported_date,
          facts: r.facts.filter((f) => shown.has(f.field)).map((f) => key({ ...f, qualifier: f.qualifier || '' })).sort(),
        })
        mine = mine.map(view)
        theirs = theirs.map(view)
      }
      const a = mine.map(key).sort()
      const b = theirs.map(key).sort()
      if (name in CUT && theirs.length === CUT[name]) {
        // Same counts in the same order; membership may differ among rows tied at the cut-off.
        const counts = (rows) => rows.map((r) => r.incidents).join(',')
        if (counts(mine) !== counts(theirs)) out.push(`${path}: counts differ`)
        return
      }
      if (a.length !== b.length) return out.push(`${path}: ${a.length} rows, API has ${b.length}`)
      for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return out.push(`${path}: ${a[i].slice(0, 200)} != ${b[i].slice(0, 200)}`)
      return
    }
    if (mine.length !== theirs.length) return out.push(`${path}: ${mine.length} items, API has ${theirs.length}`)
    theirs.forEach((v, i) => diff(mine[i], v, `${path}[${i}]`, out))
  } else if (theirs && typeof theirs === 'object') {
    if (!mine || typeof mine !== 'object') return out.push(`${path}: missing`)
    for (const k of Object.keys(theirs)) if (!SKIP.has(k)) diff(mine[k], theirs[k], `${path}.${k}`, out)
  } else if (!close(mine, theirs)) {
    out.push(`${path}: ${JSON.stringify(mine)} != ${JSON.stringify(theirs)}`)
  }
}

const meta = core.static.meta
const stats = await engine.get('/api/stats')
const top = (rows, n) => rows.filter((r) => r.key !== 'unknown').slice(0, n).map((r) => r.key)
const filters = [
  '', 'from=2024-01-01', 'to=2022-06-30', 'from=2023-03-01&to=2023-09-30', 'from=2026-12-01',
  ...top(stats.country, 6).map((v) => `country=${v}`), 'country=unknown', 'country=US,GB,unknown',
  ...top(stats.sector, 4).map((v) => `sector=${v}`), 'sector=unknown',
  ...Object.keys(meta.taxonomy.initial_access).map((v) => `initial_access=${v}`), 'initial_access=unknown',
  'exploit_timing=zero_day', 'exploit_timing=n_day', 'exploit_timing=unknown',
  ...top(stats.threat_actors, 5).map((v) => `actor=${encodeURIComponent(v)}`), 'actor=lockbit,QILIN',
  ...Object.keys(meta.taxonomy.attack_type).map((v) => `attack_type=${v}`), 'attack_type=unknown',
  'ai=confirmed,suspected', 'ai=confirmed', 'ai=suspected', 'ai=none_reported',
  ...Object.keys(meta.taxonomy.third_party).map((v) => `third_party=${v}`), 'third_party=unknown',
  'campaign=none', `campaign=${encodeURIComponent('MOVEit Transfer (2023)')}`, 'campaign=none,nothing',
  ...Object.keys(meta.taxonomy.ai_autonomy).map((v) => `ai_autonomy=${v}`),
  ...Object.keys(meta.taxonomy.ai_role).slice(0, 4).map((v) => `ai_role=${v}`),
  ...top(stats.ai_tools, 3).map((v) => `ai_tool=${encodeURIComponent(v)}`), 'ai_tool=claude%20code',
  ...top(stats.origin, 5).map((v) => `origin=${v}`), 'origin=unknown',
  'state=state_sponsored,state_affiliated', 'state=criminal', 'state=unknown',
  'q=bank', 'q=CVE-2023', 'q=.gov', 'q=Health%20System', 'q=a_b', 'q=100%25', 'q=%20', 'q=ÉCOLE', 'q=大同',
  'country=US&sector=healthcare&from=2024-01-01', 'country=GB&ai=confirmed,suspected', 'actor=Clop&third_party=third_party_software',
  'origin=RU&state=state_sponsored,state_affiliated&to=2024-12-31', 'country=,', 'q=ransom&country=DE&attack_type=ransomware',
]
const urls = []
for (const f of filters) {
  const q = f ? `?${f}` : ''
  urls.push(`/api/stats${q}`, `/api/attribution${q}`, `/api/incidents?${f}${f ? '&' : ''}limit=25`)
}
for (const sort of ['date', 'records', 'org', 'cost', 'sources']) {
  for (const order of ['asc', 'desc']) urls.push(`/api/incidents?sort=${sort}&order=${order}&limit=40&offset=${order === 'asc' ? 0 : 120}`)
}
urls.push('/api/incidents?country=US&sort=records&order=desc&limit=500&offset=1000', '/api/incidents?limit=25&offset=60000')
for (const range of ['', '?from=2024-01-01', '?to=2025-06-30', '?from=2025-02-10&to=2026-08-20']) {
  urls.push(`/api/uk-base-rates${range}`, `/api/vulns/summary${range}`, `/api/ai-operations${range}`, `/api/ai-operations/summary${range}`)
}
urls.push('/api/meta', '/api/coverage', '/api/supply-chain/context')
for (const a of [...top(stats.threat_actors, 12), 'apt28', 'Lazarus Group', 'nobody']) urls.push(`/api/attribution/actors?actor=${encodeURIComponent(a)}`)
// Incident details: a spread across the whole table, plus the multi-source ones at the top of a sort.
const total = stats.totals.incidents
for (let k = 0; k < 150; k++) {
  const page = await engine.get(`/api/incidents?sort=${k % 3 ? 'date' : 'sources'}&order=${k % 2 ? 'asc' : 'desc'}&limit=1&offset=${Math.floor((k * total) / 150)}`)
  if (page.items[0]) urls.push(`/api/incidents/${encodeURIComponent(page.items[0].id)}`)
}

let failed = 0
let slowest = [0, '']
for (const url of urls) {
  const res = await fetch(base + url)
  const theirs = res.ok ? await res.json() : null
  const t = performance.now()
  const mine = await engine.get(url).catch(() => null)
  const took = performance.now() - t
  if (took > slowest[0]) slowest = [took, url]
  const out = []
  // The actor list is cut to what the filter menu shows; AI operations carry an extra date.
  if (theirs === null || mine === null) {
    if (theirs !== mine) out.push(`one side failed (API status ${res.status})`)
  } else if (url.startsWith('/api/ai-operations') && !url.includes('summary')) {
    diff(mine.map(({ event_date: _, ...o }) => o), theirs, '', out)
  } else {
    diff(mine, theirs, '', out)
  }
  if (out.length) {
    failed++
    console.log(`DIFFERS ${url}\n  ${out.join('\n  ')}`)
  }
}
const actors = await (await fetch(`${base}/api/actors`)).json()
const out = []
diff(await engine.get('/api/actors'), actors.filter((a) => a.incidents).map((a) => ({ canonical: a.canonical, incidents: a.incidents })), 'actors', out)
if (out.length) {
  failed++
  console.log(`DIFFERS /api/actors\n  ${out.join('\n  ')}`)
}
console.log(`${urls.length + 1 - failed} of ${urls.length + 1} responses match; slowest engine answer ${Math.round(slowest[0])} ms (${slowest[1]})`)
process.exit(failed ? 1 : 0)
