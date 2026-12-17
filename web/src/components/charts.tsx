// Chart primitives drawn to the dataviz mark specs: thin bars with a 4px rounded
// data-end, 2px surface gaps, 2px lines with a ~10% area wash, hairline grid.
import { max } from 'd3-array'
import { scaleBand, scaleLinear } from 'd3-scale'
import { area, line } from 'd3-shape'
import { useState } from 'react'
import { compact, full } from '../format'
import { TipBody, useTip, useWidth } from './chrome'

const BAR = 14 // horizontal bar thickness (<= 24px)
const RADIUS = 4

export interface BarRow {
  key: string
  label: string
  value: number
  title?: string // longer description shown in the tooltip
  extra?: string // secondary tooltip line, e.g. records affected
  muted?: boolean // e.g. the "unknown" bucket, drawn in the de-emphasis gray
}

/** Horizontal bar list, one series. Rows are buttons: click to filter. */
export function BarList({
  rows,
  selected,
  onSelect,
  unit = 'incidents',
  maxRows = 12,
}: {
  rows: BarRow[]
  selected?: string
  onSelect?: (key: string) => void
  unit?: string
  maxRows?: number
}) {
  const tip = useTip()
  if (!rows.length) return <div className="empty">No incidents match these filters</div>
  const shown = rows.slice(0, maxRows)
  const top = Math.max(...shown.map((r) => r.value), 1)
  return (
    <div role="list" style={{ display: 'grid', gridTemplateColumns: 'minmax(90px, 38%) 1fr', rowGap: 4 }}>
      {shown.map((r) => {
        const isSel = selected?.split(',').includes(r.key)
        return (
          <button
            key={r.key}
            role="listitem"
            onClick={() => onSelect?.(r.key)}
            aria-pressed={isSel}
            aria-label={`${r.label}: ${full(r.value)} ${unit}`}
            {...tip(() => (
              <TipBody
                title={r.title ?? r.label}
                rows={[
                  { value: full(r.value), label: unit },
                  ...(r.extra ? [{ value: r.extra, label: '' }] : []),
                ]}
              />
            ))}
            style={{
              display: 'contents',
              cursor: onSelect ? 'pointer' : 'default',
            }}
          >
            <span
              style={{
                padding: '3px 8px 3px 0',
                whiteSpace: 'nowrap',
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                color: isSel ? 'var(--text-primary)' : 'var(--text-secondary)',
                fontWeight: isSel ? 600 : 400,
                fontSize: 12,
                textAlign: 'left',
              }}
            >
              {r.label}
            </span>
            <span style={{ display: 'flex', alignItems: 'center', gap: 6, padding: '3px 0' }}>
              <span
                className="mark"
                style={{
                  width: `${Math.max(0.5, (85 * r.value) / top)}%`,
                  height: BAR,
                  background: r.muted ? 'var(--deemph)' : 'var(--series-1)',
                  borderRadius: `0 ${RADIUS}px ${RADIUS}px 0`,
                  outline: isSel ? '2px solid var(--text-primary)' : undefined,
                  outlineOffset: 1,
                }}
              />
              <span style={{ fontSize: 12, fontVariantNumeric: 'tabular-nums' }}>{compact(r.value)}</span>
            </span>
          </button>
        )
      })}
      {rows.length > maxRows && (
        <span className="muted" style={{ gridColumn: '1 / -1', fontSize: 12, paddingTop: 4 }}>
          + {rows.length - maxRows} more (see table view)
        </span>
      )}
    </div>
  )
}

export interface Segment {
  key: string
  label: string
  value: number
  color: string
}

/** One horizontal part-to-whole bar with a 2px surface gap between segments. */
export function StackedBar({ segments, unit = 'incidents' }: { segments: Segment[]; unit?: string }) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const tip = useTip()
  const total = segments.reduce((s, d) => s + d.value, 0)
  const visible = segments.filter((s) => s.value > 0)
  const gap = 2
  const usable = Math.max(0, width - gap * (visible.length - 1))
  let x = 0
  return (
    <div ref={ref} className="measure">
      {total === 0 ? (
        <div className="muted" style={{ fontSize: 12 }}>
          No vulnerability-exploit incidents in this slice
        </div>
      ) : (
        <svg width={width} height={22} role="img" aria-label={segments.map((s) => `${s.label} ${s.value}`).join(', ')}>
          {visible.map((s, i) => {
            const w = (usable * s.value) / total
            const first = i === 0
            const last = i === visible.length - 1
            const x0 = x
            x += w + gap
            const labelText = `${s.label} ${compact(s.value)}`
            const fits = w > labelText.length * 6.5 + 12
            return (
              <g key={s.key} tabIndex={0} {...tip(() => (
                <TipBody title={s.label} rows={[{ value: `${full(s.value)} (${Math.round((100 * s.value) / total)}%)`, label: unit, color: s.color }]} />
              ))}>
                <path className="mark" d={roundedRect(x0, 2, w, 18, first ? RADIUS : 0, last ? RADIUS : 0)} fill={s.color} />
                {fits && (
                  <text x={x0 + 6} y={15} fontSize={11} fill={s.color === 'var(--deemph)' ? 'var(--text-primary)' : '#fff'}>
                    {labelText}
                  </text>
                )}
              </g>
            )
          })}
        </svg>
      )}
      <div className="legend">
        {segments.map((s) => (
          <span key={s.key}>
            <span className="sw" style={{ background: s.color }} />
            {s.label} · {full(s.value)}
          </span>
        ))}
      </div>
    </div>
  )
}

function roundedRect(x: number, y: number, w: number, h: number, rl: number, rr: number) {
  rl = Math.min(rl, w / 2)
  rr = Math.min(rr, w / 2)
  return `M${x + rl},${y}H${x + w - rr}Q${x + w},${y} ${x + w},${y + rr}V${y + h - rr}Q${x + w},${y + h} ${x + w - rr},${y + h}H${x + rl}Q${x},${y + h} ${x},${y + h - rl}V${y + rl}Q${x},${y} ${x + rl},${y}Z`
}

/** Column with a rounded top, square at the baseline. */
function columnPath(x: number, y: number, w: number, h: number) {
  const r = Math.min(RADIUS, w / 2, h)
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`
}

const M = { top: 8, right: 8, bottom: 22, left: 40 }

/** Counts are whole numbers: no fractional (or duplicate compact-rounded) ticks. */
function intTicks(y: ReturnType<typeof scaleLinear<number, number>>) {
  return y.ticks(4).filter((t) => Number.isInteger(t))
}

function monthLabel(m: string) {
  const [y, mo] = m.split('-').map(Number)
  return new Date(y, mo - 1, 1).toLocaleDateString(undefined, { month: 'short', year: 'numeric' })
}

/** Fill gaps so months with no incidents still occupy a slot (zero is data). */
export function fillMonths<T extends { month: string }>(rows: T[], zero: (m: string) => T): T[] {
  if (!rows.length) return rows
  const byMonth = new Map(rows.map((r) => [r.month, r]))
  const out: T[] = []
  let [y, m] = rows[0].month.split('-').map(Number)
  const end = rows[rows.length - 1].month
  for (;;) {
    const key = `${y}-${String(m).padStart(2, '0')}`
    out.push(byMonth.get(key) ?? zero(key))
    if (key >= end) break
    m += 1
    if (m > 12) {
      m = 1
      y += 1
    }
  }
  return out
}

/** Monthly column chart, single series. Each month's full-height band is its hit target. */
export function MonthlyColumns({
  data,
  height = 200,
  unit,
  split,
}: {
  data: { month: string; value: number; part?: number }[]
  height?: number
  unit: string
  /** Stack `part` (series 2, on top) over the remainder (series 1): labels for each. */
  split?: { rest: string; part: string }
}) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const tip = useTip()
  const [hover, setHover] = useState<string | null>(null)
  const innerW = Math.max(0, width - M.left - M.right)
  const innerH = height - M.top - M.bottom
  const x = scaleBand<string>().domain(data.map((d) => d.month)).range([0, innerW]).paddingInner(0)
  const y = scaleLinear().domain([0, max(data, (d) => d.value) || 1]).nice().range([innerH, 0])
  const bw = Math.min(24, Math.max(1, x.bandwidth() - 2)) // 2px surface gap
  const years = data.filter((d) => d.month.endsWith('-01'))
  return (
    <div ref={ref} className="measure">
      {width > 0 && (
        <svg width={width} height={height} role="img" aria-label={`${unit} per month`}>
          <g transform={`translate(${M.left},${M.top})`}>
            {intTicks(y).map((t) => (
              <g key={t} className="axis" transform={`translate(0,${y(t)})`}>
                {t !== 0 && <line x2={innerW} />}
                <text x={-6} dy="0.32em" textAnchor="end">
                  {compact(t)}
                </text>
              </g>
            ))}
            {data.map((d) => {
              const x0 = (x(d.month) ?? 0) + (x.bandwidth() - bw) / 2
              const part = split ? (d.part ?? 0) : 0
              const rest = d.value - part
              const hRest = innerH - y(rest)
              const hPart = innerH - y(d.value) - hRest
              const gap = hRest > 0 && hPart > 0 ? 2 : 0 // 2px surface gap between stacked segments
              const cls = `mark ${hover === d.month ? 'hover' : ''}`
              return (
                <g key={d.month}>
                  {hRest > 0 &&
                    (hPart > 0 ? (
                      <rect className={cls} x={x0} y={y(rest)} width={bw} height={hRest} fill="var(--series-1)" />
                    ) : (
                      <path className={cls} d={columnPath(x0, y(rest), bw, hRest)} fill="var(--series-1)" />
                    ))}
                  {hPart - gap > 0 && (
                    <path className={cls} d={columnPath(x0, y(d.value), bw, hPart - gap)} fill="var(--series-2)" />
                  )}
                  <rect
                    className="hit"
                    x={x(d.month)}
                    width={x.bandwidth()}
                    y={0}
                    height={innerH}
                    onPointerEnter={() => setHover(d.month)}
                    {...(() => {
                      const rows = split
                        ? [
                            { value: full(d.value), label: unit },
                            { value: full(rest), label: split.rest, color: 'var(--series-1)' },
                            { value: full(part), label: split.part, color: 'var(--series-2)' },
                          ]
                        : [{ value: full(d.value), label: unit }]
                      const t = tip(() => <TipBody title={monthLabel(d.month)} rows={rows} />)
                      return { ...t, onPointerLeave: () => { setHover(null); t.onPointerLeave() } }
                    })()}
                  />
                </g>
              )
            })}
            <line className="baseline" x2={innerW} y1={innerH} y2={innerH} />
            {years.map((d) => (
              <g key={d.month} className="axis" transform={`translate(${x(d.month) ?? 0},${innerH})`}>
                <line y2={4} />
                <text y={16}>{d.month.slice(0, 4)}</text>
              </g>
            ))}
          </g>
        </svg>
      )}
      {split && (
        <div className="legend">
          <span>
            <span className="sw" style={{ background: 'var(--series-1)' }} />
            {split.rest}
          </span>
          <span>
            <span className="sw" style={{ background: 'var(--series-2)' }} />
            {split.part}
          </span>
        </div>
      )}
    </div>
  )
}

/** Single-series monthly line with area wash and a snapping crosshair. */
export function MonthlyLine({
  data,
  height = 200,
  unit,
}: {
  data: { month: string; value: number }[]
  height?: number
  unit: string
}) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const tip = useTip()
  const [hi, setHi] = useState<number | null>(null)
  const innerW = Math.max(0, width - M.left - M.right)
  const innerH = height - M.top - M.bottom
  const x = scaleLinear().domain([0, Math.max(1, data.length - 1)]).range([0, innerW])
  const y = scaleLinear().domain([0, max(data, (d) => d.value) || 1]).nice().range([innerH, 0])
  const pathLine = line<{ value: number }>().x((_, i) => x(i)).y((d) => y(d.value))
  const pathArea = area<{ value: number }>().x((_, i) => x(i)).y0(innerH).y1((d) => y(d.value))
  const tipHandlers = tip(() => {
    if (hi === null || !data[hi]) return null
    return <TipBody title={monthLabel(data[hi].month)} rows={[{ value: full(data[hi].value), label: unit, color: 'var(--series-1)' }]} />
  })
  const onMove = (e: React.PointerEvent<SVGRectElement>) => {
    const r = e.currentTarget.getBoundingClientRect()
    setHi(Math.max(0, Math.min(data.length - 1, Math.round(x.invert(e.clientX - r.left)))))
    tipHandlers.onPointerMove(e)
  }
  return (
    <div ref={ref} className="measure">
      {width > 0 && data.length > 0 && (
        <svg width={width} height={height} role="img" aria-label={`${unit} per month`}>
          <g transform={`translate(${M.left},${M.top})`}>
            {intTicks(y).map((t) => (
              <g key={t} className="axis" transform={`translate(0,${y(t)})`}>
                {t !== 0 && <line x2={innerW} />}
                <text x={-6} dy="0.32em" textAnchor="end">
                  {compact(t)}
                </text>
              </g>
            ))}
            <path d={pathArea(data) ?? ''} fill="var(--series-1)" opacity={0.1} />
            <path d={pathLine(data) ?? ''} fill="none" stroke="var(--series-1)" strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
            <line className="baseline" x2={innerW} y1={innerH} y2={innerH} />
            {data.map((d, i) =>
              d.month.endsWith('-01') ? (
                <g key={d.month} className="axis" transform={`translate(${x(i)},${innerH})`}>
                  <line y2={4} />
                  <text y={16}>{d.month.slice(0, 4)}</text>
                </g>
              ) : null,
            )}
            {hi !== null && data[hi] && (
              <g pointerEvents="none">
                <line x1={x(hi)} x2={x(hi)} y2={innerH} stroke="var(--baseline)" />
                <circle cx={x(hi)} cy={y(data[hi].value)} r={4} fill="var(--series-1)" stroke="var(--surface-1)" strokeWidth={2} />
              </g>
            )}
            <rect
              className="hit"
              style={{ cursor: 'crosshair' }}
              width={innerW}
              height={innerH}
              onPointerMove={onMove}
              onPointerLeave={() => {
                setHi(null)
                tipHandlers.onPointerLeave()
              }}
            />
          </g>
        </svg>
      )}
    </div>
  )
}
