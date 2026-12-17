// CVE-level zero-day vs n-day by year (KEV catalogs + Project Zero), drawn to the same
// mark specs as charts.tsx: thin columns, 4px rounded data-end, 2px surface gaps,
// 2px line, >=8px markers, per-mark tooltips, legend for >=2 series.
import { max } from 'd3-array'
import { scaleBand, scaleLinear } from 'd3-scale'
import { line } from 'd3-shape'
import { useState } from 'react'
import type { VulnYear } from '../api'
import { compact, full } from '../format'
import { TipBody, useTip, useWidth } from './chrome'

const M = { top: 8, right: 8, bottom: 22, left: 40 }
const RADIUS = 4

const SEGMENTS = [
  { key: 'n_day', label: 'n-day (exploited after disclosure)', short: 'n-day', color: 'var(--series-1)' },
  { key: 'zero_day', label: '0-day (exploited before / at disclosure)', short: '0-day', color: 'var(--series-2)' },
  { key: 'unknown', label: 'Timing unknown', short: 'unknown', color: 'var(--deemph)' },
] as const

function topRounded(x: number, y: number, w: number, h: number) {
  const r = Math.min(RADIUS, w / 2, h)
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`
}

function pct(part: number, whole: number) {
  return whole ? `${Math.round((100 * part) / whole)}%` : '—'
}

export function VulnYearColumns({ data, height = 220 }: { data: VulnYear[]; height?: number }) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const tip = useTip()
  const [hover, setHover] = useState<number | null>(null)
  const innerW = Math.max(0, width - M.left - M.right)
  const innerH = height - M.top - M.bottom
  const x = scaleBand<number>().domain(data.map((d) => d.year)).range([0, innerW]).paddingInner(0.35).paddingOuter(0.2)
  const y = scaleLinear().domain([0, max(data, (d) => d.zero_day + d.n_day + d.unknown) || 1]).nice().range([innerH, 0])
  const bw = Math.min(40, x.bandwidth())
  return (
    <div ref={ref} className="measure">
      {width > 0 && (
        <svg width={width} height={height} role="img" aria-label="Exploited CVEs per year, zero-day vs n-day">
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
              const values = SEGMENTS.map((s) => d[s.key])
              const top = values.reduce((i, v, j) => (v > 0 ? j : i), -1)
              let acc = 0
              const cls = `mark ${hover === d.year ? 'hover' : ''}`
              const known = d.zero_day + d.n_day
              const t = tip(() => (
                <TipBody
                  title={String(d.year)}
                  rows={[
                    { value: full(d.zero_day + d.n_day + d.unknown), label: 'exploited CVEs' },
                    ...SEGMENTS.map((s) => ({ value: full(d[s.key]), label: s.short, color: s.color })),
                    { value: pct(d.zero_day, known), label: '0-day share of known timing' },
                    { value: full(d.p0), label: 'in Project Zero 0-day list' },
                  ]}
                />
              ))
              return (
                <g key={d.year}>
                  {SEGMENTS.map((s, j) => {
                    const v = values[j]
                    if (v <= 0) return null
                    const y1 = y(acc + v)
                    const h = y(acc) - y1
                    acc += v
                    const gap = j < top ? 2 : 0 // 2px surface gap above every segment but the top one
                    if (h - gap <= 0) return null
                    return j === top ? (
                      <path key={s.key} className={cls} d={topRounded(x0, y1, bw, h)} fill={s.color} />
                    ) : (
                      <rect key={s.key} className={cls} x={x0} y={y1 + gap} width={bw} height={h - gap} fill={s.color} />
                    )
                  })}
                  <rect
                    className="hit"
                    x={x(d.year)}
                    width={x.bandwidth()}
                    y={0}
                    height={innerH}
                    onPointerEnter={() => setHover(d.year)}
                    {...t}
                    onPointerLeave={() => {
                      setHover(null)
                      t.onPointerLeave()
                    }}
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
        {SEGMENTS.map((s) => (
          <span key={s.key}>
            <span className="sw" style={{ background: s.color }} />
            {s.label}
          </span>
        ))}
      </div>
    </div>
  )
}

/** Median days from publication to first exploitation evidence, n-days only. Its own chart, its own axis. */
export function VulnLagLine({ data, height = 140 }: { data: VulnYear[]; height?: number }) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const tip = useTip()
  const [hi, setHi] = useState<number | null>(null)
  const pts = data.filter((d) => d.median_days_to_exploit !== null)
  const innerW = Math.max(0, width - M.left - M.right)
  const innerH = height - M.top - M.bottom
  const x = scaleBand<number>().domain(data.map((d) => d.year)).range([0, innerW]).paddingInner(0.35).paddingOuter(0.2)
  const cx = (yr: number) => (x(yr) ?? 0) + x.bandwidth() / 2
  const y = scaleLinear().domain([0, max(pts, (d) => d.median_days_to_exploit!) || 1]).nice().range([innerH, 0])
  const path = line<VulnYear>().x((d) => cx(d.year)).y((d) => y(d.median_days_to_exploit!))
  return (
    <div ref={ref} className="measure">
      {width > 0 && pts.length > 0 && (
        <svg width={width} height={height} role="img" aria-label="Median days from CVE publication to first exploitation evidence, n-days">
          <g transform={`translate(${M.left},${M.top})`}>
            {y.ticks(3).map((t) => (
              <g key={t} className="axis" transform={`translate(0,${y(t)})`}>
                {t !== 0 && <line x2={innerW} />}
                <text x={-6} dy="0.32em" textAnchor="end">
                  {compact(t)}
                </text>
              </g>
            ))}
            <path d={path(pts) ?? ''} fill="none" stroke="var(--series-1)" strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
            {pts.map((d) => {
              const t = tip(() => (
                <TipBody
                  title={String(d.year)}
                  rows={[
                    { value: `${full(d.median_days_to_exploit!)} days`, label: 'median, publication → first exploitation evidence', color: 'var(--series-1)' },
                    ...(d.median_days_to_public_exploit !== null
                      ? [{ value: `${full(d.median_days_to_public_exploit)} days`, label: 'median, publication → first public exploit' }]
                      : []),
                  ]}
                />
              ))
              return (
                <g key={d.year}>
                  <circle
                    cx={cx(d.year)}
                    cy={y(d.median_days_to_exploit!)}
                    r={hi === d.year ? 5 : 4}
                    fill="var(--series-1)"
                    stroke="var(--surface-1)"
                    strokeWidth={2}
                  />
                  <rect
                    className="hit"
                    x={x(d.year)}
                    width={x.bandwidth()}
                    height={innerH}
                    onPointerEnter={() => setHi(d.year)}
                    {...t}
                    onPointerLeave={() => {
                      setHi(null)
                      t.onPointerLeave()
                    }}
                  />
                </g>
              )
            })}
            <line className="baseline" x2={innerW} y1={innerH} y2={innerH} />
            {data.map((d) => (
              <g key={d.year} className="axis" transform={`translate(${cx(d.year)},${innerH})`}>
                <text y={16} textAnchor="middle">
                  {d.year}
                </text>
              </g>
            ))}
          </g>
        </svg>
      )}
    </div>
  )
}
