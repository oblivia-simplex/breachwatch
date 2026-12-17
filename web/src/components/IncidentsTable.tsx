import type { Incident, Page } from '../api'
import { compact, countryName, label, scopeNote, sourceLabel, usd } from '../format'

const COLUMNS: { key: string; label: string; sort?: string; num?: boolean }[] = [
  { key: 'date', label: 'Date', sort: 'date' },
  { key: 'org', label: 'Organization', sort: 'org' },
  { key: 'country', label: 'Country' },
  { key: 'access', label: 'Initial access' },
  { key: 'actors', label: 'Threat actors' },
  { key: 'ai', label: 'AI' },
  { key: 'records', label: 'Records affected', sort: 'records', num: true },
  { key: 'cost', label: 'Cost', sort: 'cost', num: true },
  { key: 'sources', label: 'Sources', sort: 'sources', num: true },
]

export function Unknown({ text = 'unknown' }: { text?: string }) {
  return <span className="unknown">{text}</span>
}

function cell(i: Incident, key: string) {
  switch (key) {
    case 'date':
      return i.reported_date ?? i.event_date ?? <Unknown />
    case 'org':
      return (
        <>
          <div>{i.org_name}</div>
          {i.org_domain && <div className="muted" style={{ fontSize: 12 }}>{i.org_domain}</div>}
        </>
      )
    case 'country':
      return i.country ? countryName(i.country) : <Unknown />
    case 'access':
      if (!i.initial_access || i.initial_access === 'unknown') return <Unknown text="not disclosed" />
      return (
        <>
          {label(i.initial_access)}
          {i.initial_access_basis === 'inferred' && <span className="muted"> (inferred)</span>}
          {i.exploit_timing && <span className="pill" style={{ marginLeft: 4 }}>{label(i.exploit_timing)}</span>}
        </>
      )
    case 'actors':
      return i.threat_actors.length ? i.threat_actors.map((a) => <span key={a} className="pill">{a}</span>) : <Unknown text="not named" />
    case 'ai':
      return i.ai_involvement === 'none_reported' ? <span className="muted">—</span> : label(i.ai_involvement)
    case 'records':
      if (i.records_affected === null) return <Unknown text="not reported" />
      return (
        <>
          {compact(i.records_affected)}
          {scopeNote(i.records_scope) && <span className="scope">{scopeNote(i.records_scope)}</span>}
        </>
      )
    case 'cost':
      if (i.cost_usd === null) return <Unknown text="not reported" />
      return (
        <>
          {usd(i.cost_usd)}
          {i.cost_kind && <div className="scope">{label(i.cost_kind)}</div>}
        </>
      )
    case 'sources':
      return <span title={i.sources.map(sourceLabel).join(', ')}>{i.source_count}</span>
  }
}

export function IncidentsTable({
  page,
  sort,
  order,
  onSort,
  onPage,
  onOpen,
}: {
  page: Page | null
  sort: string
  order: string
  onSort: (sort: string, order: string) => void
  onPage: (offset: number) => void
  onOpen: (id: string) => void
}) {
  if (!page) return <div className="empty">Loading…</div>
  if (!page.total) return <div className="empty">No incidents match these filters</div>
  const end = Math.min(page.offset + page.limit, page.total)
  return (
    <>
      <div className="table-scroll">
        <table className="data">
          <thead>
            <tr>
              {COLUMNS.map((c) => {
                const active = c.sort === sort
                return (
                  <th
                    key={c.key}
                    className={`${c.num ? 'num' : ''} ${c.sort ? 'sortable' : ''}`}
                    aria-sort={active ? (order === 'asc' ? 'ascending' : 'descending') : undefined}
                    onClick={() => c.sort && onSort(c.sort, active && order === 'desc' ? 'asc' : 'desc')}
                  >
                    {c.label}
                    {active ? (order === 'asc' ? ' ↑' : ' ↓') : ''}
                  </th>
                )
              })}
            </tr>
          </thead>
          <tbody>
            {page.items.map((i) => (
              <tr
                key={i.id}
                className="clickable"
                tabIndex={0}
                onClick={() => onOpen(i.id)}
                onKeyDown={(e) => e.key === 'Enter' && onOpen(i.id)}
              >
                {COLUMNS.map((c) => (
                  <td key={c.key} className={c.num ? 'num' : ''}>
                    {cell(i, c.key)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="pager">
        <span>
          {(page.offset + 1).toLocaleString()}–{end.toLocaleString()} of {page.total.toLocaleString()}
        </span>
        <button className="btn" disabled={page.offset === 0} onClick={() => onPage(Math.max(0, page.offset - page.limit))}>
          Previous
        </button>
        <button className="btn" disabled={end >= page.total} onClick={() => onPage(page.offset + page.limit)}>
          Next
        </button>
      </div>
    </>
  )
}
