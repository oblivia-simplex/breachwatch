import { useEffect, useState } from 'react'
import type { Actor, Meta } from '../api'
import { countryName, label } from '../format'
import { FILTER_KEYS, type FilterKey, type Filters } from '../state'

type Update = (changes: Partial<Record<FilterKey, string | null>>) => void

function iso(d: Date) {
  return d.toISOString().slice(0, 10)
}

function presets(start: string, today: string): { id: string; label: string; from: string | null; to: string | null }[] {
  const t = new Date(today)
  const ago = (days: number) => iso(new Date(t.getTime() - days * 86400000))
  const thisYear = t.getFullYear()
  const years = []
  for (let y = thisYear - 1; y >= Number(start.slice(0, 4)); y--) {
    years.push({ id: String(y), label: String(y), from: `${y}-01-01`, to: `${y}-12-31` })
  }
  return [
    { id: 'all', label: `All since ${start.slice(0, 4)}`, from: null, to: null },
    { id: '30d', label: 'Last 30 days', from: ago(30), to: null },
    { id: '90d', label: 'Last 90 days', from: ago(90), to: null },
    { id: '12m', label: 'Last 12 months', from: ago(365), to: null },
    { id: 'ytd', label: 'Year to date', from: `${thisYear}-01-01`, to: null },
    ...years,
  ]
}

export function FilterBar({
  filters,
  update,
  meta,
  actors,
  countryCodes,
  originCodes = [],
}: {
  filters: Filters
  update: Update
  meta: Meta | null
  actors: Actor[]
  countryCodes: string[]
  originCodes?: string[]
}) {
  const [q, setQ] = useState(filters.q ?? '')
  useEffect(() => setQ(filters.q ?? ''), [filters.q])
  // Debounce free-text search.
  useEffect(() => {
    if ((filters.q ?? '') === q) return
    const t = setTimeout(() => update({ q: q || null }), 350)
    return () => clearTimeout(t)
  }, [q]) // eslint-disable-line react-hooks/exhaustive-deps

  const start = meta?.start_date ?? '2020-01-01'
  const today = meta?.today ?? iso(new Date())
  const ps = presets(start, today)
  const current = ps.find((p) => (p.from ?? null) === (filters.from ?? null) && (p.to ?? null) === (filters.to ?? null))
  const tax = meta?.taxonomy

  const select = (key: FilterKey, name: string, options: [string, string][]) => (
    <label className="more">
      {name}
      <select value={filters[key] ?? ''} onChange={(e) => update({ [key]: e.target.value || null })}>
        <option value="">All</option>
        {/* A value set from a chart click (or URL) that isn't in the list still shows. */}
        {filters[key] && !options.some(([v]) => v === filters[key]) && <option value={filters[key]}>{filters[key]}</option>}
        {options.map(([v, l]) => (
          <option key={v} value={v}>
            {l}
          </option>
        ))}
      </select>
    </label>
  )

  const hasFilters = Object.keys(filters).length > 0
  // On narrow screens only Period and Search show until the rest are opened.
  const [open, setOpen] = useState(false)
  const active = Object.keys(filters).filter((k) => k !== 'q' && k !== 'from' && k !== 'to').length
  return (
    <form className={open ? 'filters open' : 'filters'} onSubmit={(e) => e.preventDefault()} aria-label="Filters">
      <label>
        Period
        <select
          value={current?.id ?? 'custom'}
          onChange={(e) => {
            const p = ps.find((x) => x.id === e.target.value)
            if (p) update({ from: p.from, to: p.to })
          }}
        >
          {ps.map((p) => (
            <option key={p.id} value={p.id}>
              {p.label}
            </option>
          ))}
          {!current && <option value="custom">Custom range</option>}
        </select>
      </label>
      <label className="more">
        From
        <input type="date" min={start} max={today} value={filters.from ?? start} onChange={(e) => update({ from: e.target.value === start ? null : e.target.value })} />
      </label>
      <label className="more">
        To
        <input type="date" min={start} max={today} value={filters.to ?? today} onChange={(e) => update({ to: e.target.value === today ? null : e.target.value })} />
      </label>
      {select('country', 'Country', [
        ...countryCodes.map((c) => [c, countryName(c)] as [string, string]).sort((a, b) => a[1].localeCompare(b[1])),
        ['unknown', 'Unknown'],
      ])}
      {select('sector', 'Sector', [...(tax?.sectors ?? []).map((s) => [s, label(s)] as [string, string]), ['unknown', 'Unknown']])}
      {select('initial_access', 'Initial access', Object.keys(tax?.initial_access ?? {}).map((k) => [k, label(k)]))}
      {select('exploit_timing', 'Exploit timing', [['zero_day', '0-day'], ['n_day', 'n-day'], ['unknown', 'Unknown']])}
      {select('actor', 'Threat actor', actors.filter((a) => a.incidents > 0).map((a) => [a.canonical, `${a.canonical} (${a.incidents})`]))}
      {select('third_party', 'Third party', [...Object.keys(tax?.third_party ?? {}).map((k) => [k, label(k)] as [string, string]), ['unknown', 'None reported']])}
      {select('attack_type', 'Attack type', [...Object.keys(tax?.attack_type ?? {}).map((k) => [k, label(k)] as [string, string]), ['unknown', 'Unknown']])}
      {select('ai', 'AI involvement', [
        ['confirmed,suspected', 'Confirmed or suspected'],
        ['confirmed', 'Confirmed'],
        ['suspected', 'Suspected only'], // set by clicking the "Suspected" bar
        ['none_reported', 'None reported'],
      ])}
      {select('ai_autonomy', 'AI autonomy', Object.keys(tax?.ai_autonomy ?? {}).map((k) => [k, label(k)]))}
      {select('ai_role', 'What AI did', Object.keys(tax?.ai_role ?? {}).map((k) => [k, label(k)]))}
      {select('state', 'State link', [
        ['state_sponsored,state_affiliated', 'State-backed (sponsored or affiliated)'],
        ...Object.keys(tax?.state_link ?? {}).map((k) => [k, label(k)] as [string, string]),
        ['unknown', 'None attributed'],
      ])}
      {select('origin', 'Attributed to', [
        ...originCodes.map((c) => [c, countryName(c)] as [string, string]).sort((a, b) => a[1].localeCompare(b[1])),
        ['unknown', 'Unattributed'],
      ])}
      <label>
        Search
        <input type="search" placeholder="Organization, domain, CVE…" value={q} onChange={(e) => setQ(e.target.value)} />
      </label>
      <button type="button" className="btn filters-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? 'Fewer filters' : active ? `More filters (${active} set)` : 'More filters'}
      </button>
      <span className="spacer" />
      {hasFilters && (
        <button
          type="button"
          className="btn"
          onClick={() =>
            update(Object.fromEntries(FILTER_KEYS.map((k) => [k, null])))
          }
        >
          Clear filters
        </button>
      )}
    </form>
  )
}
