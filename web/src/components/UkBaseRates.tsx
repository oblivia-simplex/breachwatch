// UK base rates: each quarter's ICO cyber breach reports by incident type, as shares
// of that quarter (stacked to 100%). Same mark specs as charts.tsx: thin columns, 4px
// rounded data-end, 2px surface gaps, per-mark tooltips, legend for >=2 series.
import { scaleBand, scaleLinear } from 'd3-scale'
import { useEffect, useState } from 'react'
import { api, type UkBaseRates, type UkQuarter } from '../api'
import { full } from '../format'
import { TipBody, useTip, useWidth } from './chrome'

const M = { top: 8, right: 8, bottom: 22, left: 40 }
const RADIUS = 4

// Fixed categorical order (palette slots 1-5), bottom of the stack first.
export const UK_SEGMENTS = [
  { key: 'phishing', label: 'Phishing', color: 'var(--series-1)' },
  { key: 'ransomware', label: 'Ransomware', color: 'var(--series-2)' },
  { key: 'unauthorised_access', label: 'Unauthorised access', color: 'var(--series-3)' },
  { key: 'malware_brute_force_dos', label: 'Malware, brute force, DoS', color: 'var(--series-4)' },
  { key: 'other_cyber', label: 'Other cyber', color: 'var(--series-5)' },
] as const

function topRounded(x: number, y: number, w: number, h: number) {
  const r = Math.min(RADIUS, w / 2, h)
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`
}

export function pct(part: number, whole: number) {
  return whole ? `${Math.round((100 * part) / whole)}%` : '—'
}

export function useUkBaseRates(from: string, to?: string) {
  const [data, setData] = useState<UkBaseRates | null>(null)
  useEffect(() => {
    const p = new URLSearchParams({ from })
    if (to) p.set('to', to)
    const ctl = new AbortController()
    api.ukBaseRates(p, ctl.signal).then(setData, () => ctl.signal.aborted || setData(null))
    return () => ctl.abort()
  }, [from, to])
  return data
}

/** Phishing share over the first vs last four quarters in range, for the summary line. */
export function phishingShift(quarters: UkQuarter[]) {
  const share = (qs: UkQuarter[]) => {
    const cyber = qs.reduce((a, q) => a + q.cyber, 0)
    return cyber ? qs.reduce((a, q) => a + q.phishing, 0) / cyber : 0
  }
  return quarters.length >= 8 ? { first: share(quarters.slice(0, 4)), last: share(quarters.slice(-4)) } : null
}

export function UkShareColumns({ quarters, height = 220 }: { quarters: UkQuarter[]; height?: number }) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const tip = useTip()
  const [hover, setHover] = useState<string | null>(null)
  if (!quarters.length) return <div className="empty">No ICO reports in this period</div>
  const innerW = Math.max(0, width - M.left - M.right)
  const innerH = height - M.top - M.bottom
  const x = scaleBand<string>().domain(quarters.map((q) => q.quarter)).range([0, innerW]).paddingInner(0.25)
  const y = scaleLinear().domain([0, 1]).range([innerH, 0])
  const bw = Math.min(24, Math.max(1, x.bandwidth()))
  return (
    <div ref={ref} className="measure">
      {width > 0 && (
        <svg width={width} height={height} role="img" aria-label="Share of UK cyber breach reports by type, per quarter">
          <g transform={`translate(${M.left},${M.top})`}>
            {[0, 0.25, 0.5, 0.75, 1].map((t) => (
              <g key={t} className="axis" transform={`translate(0,${y(t)})`}>
                {t !== 0 && <line x2={innerW} />}
                <text x={-6} dy="0.32em" textAnchor="end">
                  {Math.round(t * 100)}%
                </text>
              </g>
            ))}
            {quarters.map((q) => {
              const x0 = (x(q.quarter) ?? 0) + (x.bandwidth() - bw) / 2
              const values = UK_SEGMENTS.map((s) => (q.cyber ? q[s.key] / q.cyber : 0))
              const top = values.reduce((i, v, j) => (v > 0 ? j : i), -1)
              let acc = 0
              const cls = `mark ${hover === q.quarter ? 'hover' : ''}`
              const t = tip(() => (
                <TipBody
                  title={q.quarter.replace('-', ' ')}
                  rows={[
                    { value: full(q.cyber), label: `cyber reports (${pct(q.cyber, q.all)} of all ${full(q.all)})` },
                    ...UK_SEGMENTS.map((s) => ({ value: `${pct(q[s.key], q.cyber)} · ${full(q[s.key])}`, label: s.label, color: s.color })),
                  ]}
                />
              ))
              return (
                <g key={q.quarter}>
                  {UK_SEGMENTS.map((s, j) => {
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
                    x={x(q.quarter)}
                    width={x.bandwidth()}
                    y={0}
                    height={innerH}
                    onPointerEnter={() => setHover(q.quarter)}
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
            {quarters
              .filter((q) => q.quarter.endsWith('Q1'))
              .map((q) => (
                <g key={q.quarter} className="axis" transform={`translate(${x(q.quarter) ?? 0},${innerH})`}>
                  <line y2={4} />
                  <text y={16}>{q.quarter.slice(0, 4)}</text>
                </g>
              ))}
          </g>
        </svg>
      )}
      <div className="legend">
        {UK_SEGMENTS.map((s) => (
          <span key={s.key}>
            <span className="sw" style={{ background: s.color }} />
            {s.label}
          </span>
        ))}
      </div>
    </div>
  )
}
