// Third-party & supply-chain involvement: yearly counts split by membership in tagged
// mass campaigns, the share of eligible incidents, and corroborating published series.
import { max } from 'd3-array'
import { scaleBand, scaleLinear, scalePoint } from 'd3-scale'
import { line } from 'd3-shape'
import { useEffect, useState } from 'react'
import { api, type ContextSeries, type SupplyChainContext, type ThirdPartyYear } from '../api'
import { compact, full } from '../format'
import { TipBody, useTip, useWidth } from './chrome'

const M = { top: 8, right: 8, bottom: 22, left: 40 }
const RADIUS = 4

function topRounded(x: number, y: number, w: number, h: number) {
  const r = Math.min(RADIUS, w / 2, h)
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`
}

const pct = (part: number, whole: number) => (whole ? Math.round((100 * part) / whole) : 0)

/** Share of eligible incidents with third-party involvement, outside tagged campaigns. */
export function shareOutsideCampaigns(d: ThirdPartyYear) {
  return pct(d.third_party - d.in_campaign, d.eligible - d.eligible_in_campaign)
}

/** Stacked yearly columns: third-party incidents outside (bottom) and inside tagged campaigns. */
export function ThirdPartyColumns({ data, height = 220 }: { data: ThirdPartyYear[]; height?: number }) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const tip = useTip()
  const [hover, setHover] = useState<string | null>(null)
  const innerW = Math.max(0, width - M.left - M.right)
  const innerH = height - M.top - M.bottom
  const x = scaleBand<string>().domain(data.map((d) => d.year)).range([0, innerW]).paddingInner(0.35).paddingOuter(0.2)
  const y = scaleLinear().domain([0, max(data, (d) => d.third_party) || 1]).nice().range([innerH, 0])
  const bw = Math.min(40, x.bandwidth())
  return (
    <div ref={ref} className="measure">
      {width > 0 && (
        <svg width={width} height={height} role="img" aria-label="Incidents with third-party involvement per year">
          <g transform={`translate(${M.left},${M.top})`}>
            {y.ticks(4).filter(Number.isInteger).map((t) => (
              <g key={t} className="axis" transform={`translate(0,${y(t)})`}>
                {t !== 0 && <line x2={innerW} />}
                <text x={-6} dy="0.32em" textAnchor="end">
                  {compact(t)}
                </text>
              </g>
            ))}
            {data.map((d) => {
              const x0 = (x(d.year) ?? 0) + (x.bandwidth() - bw) / 2
              const outside = d.third_party - d.in_campaign
              const hOut = innerH - y(outside)
              const hIn = innerH - y(d.in_campaign)
              const gap = hOut > 0 && hIn > 0 ? 2 : 0 // 2px surface gap between stacked segments
              const cls = `mark ${hover === d.year ? 'hover' : ''}`
              const t = tip(() => (
                <TipBody
                  title={d.year}
                  rows={[
                    { value: full(d.third_party), label: 'with third-party involvement' },
                    { value: full(outside), label: 'outside tagged campaigns', color: 'var(--series-1)' },
                    { value: full(d.in_campaign), label: 'in tagged mass campaigns', color: 'var(--series-2)' },
                    { value: `${shareOutsideCampaigns(d)}%`, label: 'of eligible incidents, outside campaigns' },
                  ]}
                />
              ))
              return (
                <g key={d.year}>
                  {hOut > 0 &&
                    (hIn > 0 ? (
                      <rect className={cls} x={x0} y={y(outside)} width={bw} height={hOut} fill="var(--series-1)" />
                    ) : (
                      <path className={cls} d={topRounded(x0, y(outside), bw, hOut)} fill="var(--series-1)" />
                    ))}
                  {hIn - gap > 0 && (
                    <path className={cls} d={topRounded(x0, y(outside) - hIn, bw, hIn - gap)} fill="var(--series-2)" />
                  )}
                  <rect
                    className="hit"
                    x={x(d.year)}
                    width={x.bandwidth()}
                    height={innerH}
                    onPointerEnter={() => setHover(d.year)}
                    {...{ ...t, onPointerLeave: () => { setHover(null); t.onPointerLeave() } }}
                  />
                </g>
              )
            })}
            <line className="baseline" x2={innerW} y1={innerH} y2={innerH} />
            {data.map((d) => (
              <g key={d.year} className="axis" transform={`translate(${(x(d.year) ?? 0) + x.bandwidth() / 2},${innerH})`}>
                <text y={16} textAnchor="middle">
                  {d.year}
                </text>
              </g>
            ))}
          </g>
        </svg>
      )}
      <div className="legend">
        <span>
          <span className="sw" style={{ background: 'var(--series-1)' }} />
          Outside tagged campaigns
        </span>
        <span>
          <span className="sw" style={{ background: 'var(--series-2)' }} />
          In tagged mass campaigns
        </span>
      </div>
    </div>
  )
}

interface ShareLine {
  key: string
  label: string
  color: string
  points: { year: string; value: number }[]
}

/** Yearly percentage lines on one 0-100% axis (same unit, so no second axis). */
export function ShareLines({ lines, height = 180 }: { lines: ShareLine[]; height?: number }) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const tip = useTip()
  const [hi, setHi] = useState<string | null>(null)
  const years = [...new Set(lines.flatMap((l) => l.points.map((p) => p.year)))].sort()
  const innerW = Math.max(0, width - M.left - M.right)
  const innerH = height - M.top - M.bottom
  const x = scalePoint<string>().domain(years).range([0, innerW]).padding(0.3)
  const y = scaleLinear().domain([0, Math.max(50, max(lines.flatMap((l) => l.points.map((p) => p.value))) ?? 0)]).nice().range([innerH, 0])
  const path = line<{ year: string; value: number }>().x((p) => x(p.year) ?? 0).y((p) => y(p.value))
  const step = x.step()
  const t = tip(() =>
    hi ? (
      <TipBody
        title={hi}
        rows={lines.flatMap((l) => {
          const p = l.points.find((q) => q.year === hi)
          return p ? [{ value: `${p.value}%`, label: l.label, color: l.color }] : []
        })}
      />
    ) : null,
  )
  return (
    <div ref={ref} className="measure">
      {width > 0 && years.length > 0 && (
        <svg width={width} height={height} role="img" aria-label="Share of incidents with third-party involvement by year">
          <g transform={`translate(${M.left},${M.top})`}>
            {y.ticks(4).map((v) => (
              <g key={v} className="axis" transform={`translate(0,${y(v)})`}>
                {v !== 0 && <line x2={innerW} />}
                <text x={-6} dy="0.32em" textAnchor="end">
                  {v}%
                </text>
              </g>
            ))}
            {lines.map((l) => (
              <g key={l.key}>
                <path d={path(l.points) ?? ''} fill="none" stroke={l.color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
                {l.points.map((p) => (
                  <circle key={p.year} cx={x(p.year)} cy={y(p.value)} r={hi === p.year ? 4 : 0} fill={l.color} stroke="var(--surface-1)" strokeWidth={2} />
                ))}
              </g>
            ))}
            <line className="baseline" x2={innerW} y1={innerH} y2={innerH} />
            {years.map((yr, i) =>
              years.length <= 10 || i % 2 === 0 ? (
                <g key={yr} className="axis" transform={`translate(${x(yr)},${innerH})`}>
                  <text y={16} textAnchor="middle">
                    {yr}
                  </text>
                </g>
              ) : null,
            )}
            {years.map((yr) => (
              <rect
                key={yr}
                className="hit"
                x={(x(yr) ?? 0) - step / 2}
                width={step}
                height={innerH}
                onPointerEnter={() => setHi(yr)}
                onPointerMove={t.onPointerMove}
                onPointerLeave={() => {
                  setHi(null)
                  t.onPointerLeave()
                }}
              />
            ))}
          </g>
        </svg>
      )}
      <div className="legend">
        {lines.map((l) => (
          <span key={l.key}>
            <span className="sw" style={{ background: l.color }} />
            {l.label}
          </span>
        ))}
      </div>
    </div>
  )
}

const CONTEXT_ROWS: { series: string; label: string; breakdown?: string; fmt?: (v: number) => string }[] = [
  { series: 'itrc_supply_chain_attacks', label: 'ITRC: third-party/supply-chain attacks (US)' },
  { series: 'itrc_supply_chain_entities', label: 'ITRC: entities impacted by those attacks' },
  { series: 'itrc_supply_chain_victim_notices', label: 'ITRC: victim notices from those attacks', fmt: compact },
  { series: 'hhs_business_associate', label: 'HHS OCR: filings with a business associate' },
  { series: 'ossf_malicious_packages', label: 'OpenSSF: malicious-package reports (all ecosystems)', fmt: compact },
  { series: 'sonatype_malicious_packages', label: 'Sonatype: new malicious packages', fmt: compact },
  { series: 'dbir_third_party_share', label: 'Verizon DBIR: breaches with third-party involvement (report year)', fmt: (v) => `${v}%` },
  { series: 'itrc_third_party_share', label: 'ITRC: breaches involving a third party', fmt: (v) => `${v}%` },
]

/** Corroborating published series, one row each, with links; summed across breakdowns. */
export function ContextTable({ ctx, from }: { ctx: SupplyChainContext; from: string }) {
  const bySeries = new Map(ctx.series.map((s) => [s.series, s]))
  const rows = CONTEXT_ROWS.map((r) => ({ ...r, s: bySeries.get(r.series) })).filter(
    (r): r is typeof r & { s: ContextSeries } => !!r.s,
  )
  // Columns are calendar years (half-years kept apart); a source's own window, e.g.
  // "2024 (Nov 2023-Oct 2024)" or "2025 DBIR", goes under its year with the detail in a tooltip.
  const column = (period: string) => (/H\d/.test(period) ? period : period.slice(0, 4))
  const periodsOf = (s: ContextSeries) => {
    const sums = new Map<string, number>()
    const notes = new Map<string, string>()
    for (const p of s.rows) {
      if (p.breakdown && s.series !== 'ossf_malicious_packages') continue
      const c = column(p.period)
      sums.set(c, (sums.get(c) ?? 0) + p.value)
      notes.set(c, [p.period !== c ? p.period : '', p.note ?? ''].filter(Boolean).join(' · '))
    }
    return { sums, notes }
  }
  const fromYear = from.slice(0, 4)
  const periods = [...new Set(rows.flatMap((r) => [...periodsOf(r.s).sums.keys()]))]
    .filter((p) => p.slice(0, 4) >= fromYear)
    .sort()
  return (
    <div className="table-scroll">
      <table className="data">
        <thead>
          <tr>
            <th>Series</th>
            {periods.map((p) => (
              <th key={p} className="num">
                {p}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const { sums, notes } = periodsOf(r.s)
            return (
              <tr key={r.series}>
                <td>
                  <a href={r.s.url ?? undefined} target="_blank" rel="noreferrer">
                    {r.label}
                  </a>
                </td>
                {periods.map((p) => (
                  <td key={p} className="num" title={notes.get(p) || undefined}>
                    {sums.has(p) ? (r.fmt ?? full)(sums.get(p)!) : '—'}
                  </td>
                ))}
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

export function useSupplyChainContext() {
  const [ctx, setCtx] = useState<SupplyChainContext | null>(null)
  useEffect(() => {
    api.supplyChainContext().then(setCtx, () => setCtx({ series: [], campaigns: [] }))
  }, [])
  return ctx
}

/** HHS OCR business-associate share by year, as a ShareLine. */
export function hhsShareLine(ctx: SupplyChainContext | null, fromYear: string): ShareLine | null {
  const s = ctx?.series.find((x) => x.series === 'hhs_business_associate_share')
  if (!s) return null
  return {
    key: 'hhs',
    label: 'HHS OCR filings with a business associate (all years on file)',
    color: 'var(--series-2)',
    points: s.rows.filter((r) => !r.breakdown && r.period >= String(Math.min(2015, Number(fromYear)))).map((r) => ({ year: r.period, value: Math.round(r.value) })),
  }
}
