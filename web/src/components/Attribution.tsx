// Attacker attribution: who made the claims. Attribution is reported, not observed, and
// the attributing parties skew toward a few countries' governments and vendors, so the
// dashboard shows that mix next to the maps rather than leaving it implicit.
import { useEffect, useState } from 'react'
import { api, type Attribution } from '../api'
import { countryName, full, label, pct } from '../format'
import { BarList } from './charts'
import { TipBody, useTip } from './chrome'

export function useAttribution(fp: URLSearchParams) {
  const [data, setData] = useState<Attribution | null>(null)
  useEffect(() => {
    const ctl = new AbortController()
    api.attribution(fp, ctl.signal).then(setData, () => {})
    return () => ctl.abort()
  }, [fp])
  return data
}

const TYPE_LABEL: Record<string, string> = {
  government: 'Government',
  intergovernmental: 'Intergovernmental (UN, EU)',
  vendor: 'Security vendor',
  researcher: 'Researcher',
  media: 'Press',
  community: 'Community database (MISP, VERIS)',
  unknown: 'Not identified',
}

export function AttributorBreakdown({ data }: { data: Attribution }) {
  const t = data.totals
  const byType = new Map<string, number>()
  for (const a of data.attributors) byType.set(a.type ?? 'unknown', (byType.get(a.type ?? 'unknown') ?? 0) + a.incidents)
  const basis = (k: string) => data.basis.find((b) => b.key === k)?.incidents ?? 0
  return (
    <div className="stack" style={{ gap: 14 }}>
      <p className="summary-line">
        {full(t.attributed)} of {full(t.incidents)} incidents ({pct(t.attributed, t.incidents)}) have an attributed origin:{' '}
        {full(basis('incident'))} from the incident's own sources, {full(basis('actor'))} from the named group's attribution.{' '}
        {full(t.contested)} are contested (attributors name different countries). {full(t.state_backed)} involve a group described
        as state-backed;{' '}
        {data.state_basis
          .filter((b) => b.key !== 'unknown')
          .map((b) => `${full(b.incidents)} ${label(b.key).toLowerCase()}`)
          .join(', ')}
        .
      </p>
      <div>
        <div className="panel-title">Attributor's country (an incident counts once per attributor)</div>
        <BarList
          rows={data.attributor_countries.map((b) => ({
            key: b.key,
            label: b.key === 'INT' ? 'Intergovernmental' : b.key === 'unknown' ? 'Not identified' : countryName(b.key),
            value: b.incidents,
            muted: b.key === 'unknown',
          }))}
          maxRows={8}
        />
      </div>
      <div>
        <div className="panel-title">Attributor type</div>
        <BarList
          rows={[...byType.entries()]
            .sort((a, b) => b[1] - a[1])
            .map(([k, v]) => ({ key: k, label: TYPE_LABEL[k] ?? k, value: v, muted: k === 'unknown' }))}
        />
      </div>
      <div>
        <div className="panel-title">Most-cited attributors</div>
        <BarList
          rows={data.attributors.map((a) => ({
            key: a.name,
            label: a.name,
            title: `${a.name}${a.country ? ` (${a.country === 'INT' ? 'intergovernmental' : countryName(a.country)})` : ''}`,
            value: a.incidents,
          }))}
          maxRows={8}
        />
      </div>
    </div>
  )
}

// Fixed order and colors: the outlet group follows its identity, not its rank.
const OUTLET_GROUPS = [
  { key: 'state', label: 'State-owned or state-aligned', color: 'var(--series-2)' },
  { key: 'public', label: 'Public broadcaster', color: 'var(--series-3)' },
  { key: 'independent', label: 'Independent', color: 'var(--series-1)' },
  { key: 'exile', label: 'Exile, diaspora or foreign-funded', color: 'var(--series-5)' },
  { key: 'vendor', label: 'Security firm or CERT', color: 'var(--series-4)' },
  { key: 'unknown', label: 'Outlet not classified', color: 'var(--deemph)' },
]

/** Per attributed country: the ownership mix of the news outlets that carried the claims. */
export function ReportingMix({ data, maxRows = 10 }: { data: Attribution; maxRows?: number }) {
  const tip = useTip()
  const by = new Map<string, Map<string, Map<string, number>>>() // attributed -> group -> outlet country -> n
  for (const r of data.reporting) {
    const g = by.get(r.attributed) ?? new Map()
    const c = g.get(r.outlet_group) ?? new Map()
    c.set(r.outlet_country, (c.get(r.outlet_country) ?? 0) + r.incidents)
    g.set(r.outlet_group, c)
    by.set(r.attributed, g)
  }
  const sum = (m: Map<string, number>) => [...m.values()].reduce((a, b) => a + b, 0)
  const rows = [...by.entries()]
    .map(([k, g]) => ({ k, g, total: [...g.values()].reduce((a, c) => a + sum(c), 0) }))
    .sort((a, b) => b.total - a.total)
    .slice(0, maxRows)
  if (!rows.length) return <div className="empty">No news-reported attributions in this slice</div>
  const top = Math.max(...rows.map((r) => r.total))
  return (
    <div>
      <div style={{ display: 'grid', gridTemplateColumns: 'minmax(90px, 30%) 1fr', rowGap: 5, alignItems: 'center' }}>
        {rows.map((r) => (
          <div key={r.k} style={{ display: 'contents' }}>
            <span className="bar-name">{countryName(r.k)}</span>
            <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <span style={{ display: 'flex', gap: 2, width: `${Math.max(2, (85 * r.total) / top)}%` }}>
                {OUTLET_GROUPS.filter((o) => r.g.has(o.key)).map((o, i, arr) => {
                  const c = r.g.get(o.key)!
                  const n = sum(c)
                  const countries = [...c.entries()].sort((a, b) => b[1] - a[1])
                  return (
                    <span
                      key={o.key}
                      tabIndex={0}
                      className="mark"
                      aria-label={`${countryName(r.k)}: ${n} incidents reported by ${o.label.toLowerCase()} outlets`}
                      style={{
                        flex: n,
                        height: 12,
                        background: o.color,
                        borderRadius: i === arr.length - 1 ? '0 3px 3px 0' : 0,
                      }}
                      {...tip(() => (
                        <TipBody
                          title={`Attributed to ${countryName(r.k)}: ${o.label.toLowerCase()} outlets`}
                          rows={[
                            { value: full(n), label: 'incidents', color: o.color },
                            ...countries.slice(0, 6).map(([cc, v]) => ({
                              value: full(v),
                              label: cc === 'unknown' ? 'outlet country unknown' : `outlets based in ${countryName(cc)}`,
                            })),
                          ]}
                        />
                      ))}
                    />
                  )
                })}
              </span>
              <span className="bar-num">{full(r.total)}</span>
            </span>
          </div>
        ))}
      </div>
      <div className="legend">
        {OUTLET_GROUPS.map((o) => (
          <span key={o.key}>
            <span className="sw" style={{ background: o.color }} />
            {o.label}
          </span>
        ))}
      </div>
    </div>
  )
}
