// Incident timeline: aligned panels (incidents, AI-involved share, people affected) over
// one zoomable time window. Bins coarsen with the window: months for long spans, weeks,
// then days. The overview strip below is a brush: drag to select, drag the window to
// pan, drag its edges to resize; arrow keys move or resize when a handle is focused.
import { max } from 'd3-array'
import { scaleBand, scaleLinear } from 'd3-scale'
import { useMemo, useRef, useState, type ReactNode } from 'react'
import type { Day } from '../api'
import { compact, full, label } from '../format'
import { TipBody, useTip, useWidth } from './chrome'

type Unit = 'day' | 'week' | 'month'
const DAY = 86_400_000
const M = { left: 48, right: 8 }
const RADIUS = 4
// A share over a handful of incidents is noise (one AI report in a quiet day reads 100%).
const MIN_SHARE_BASE = 5

const toT = (d: string) => Date.UTC(+d.slice(0, 4), +d.slice(5, 7) - 1, +d.slice(8, 10))
const isoDay = (t: number) => new Date(t).toISOString().slice(0, 10)

function binStart(t: number, unit: Unit) {
  const d = new Date(t)
  if (unit === 'day') return t
  if (unit === 'week') return t - ((d.getUTCDay() + 6) % 7) * DAY // ISO weeks start Monday
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1)
}
function nextBin(t: number, unit: Unit) {
  if (unit === 'day') return t + DAY
  if (unit === 'week') return t + 7 * DAY
  const d = new Date(t)
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1)
}
function unitFor(spanDays: number): Unit {
  return spanDays <= 120 ? 'day' : spanDays <= 900 ? 'week' : 'month'
}
const fmt = (t: number, o: Intl.DateTimeFormatOptions) => new Date(t).toLocaleDateString(undefined, { timeZone: 'UTC', ...o })
function binLabel(t: number, unit: Unit) {
  if (unit === 'month') return fmt(t, { month: 'short', year: 'numeric' })
  if (unit === 'week') return `Week of ${fmt(t, { day: 'numeric', month: 'short', year: 'numeric' })}`
  return fmt(t, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' })
}

export const AUTONOMY = [
  { key: 'centaur', color: 'var(--series-3)' },
  { key: 'agent_led', color: 'var(--series-4)' },
  { key: 'autonomous', color: 'var(--series-2)' },
  { key: 'rogue_agent', color: 'var(--series-5)' },
  { key: 'unspecified', color: 'var(--deemph)' },
] as const

interface Bin {
  t: number
  incidents: number
  leak_only: number
  disclosed: number
  records: number
  ai: number
  centaur: number
  agent_led: number
  autonomous: number
  rogue_agent: number
  unspecified: number
}

function emptyBin(t: number): Bin {
  return { t, incidents: 0, leak_only: 0, disclosed: 0, records: 0, ai: 0, centaur: 0, agent_led: 0, autonomous: 0, rogue_agent: 0, unspecified: 0 }
}

function binDays(days: Day[], lo: number, hi: number, unit: Unit): Bin[] {
  const out: Bin[] = []
  const at = new Map<number, Bin>()
  for (let t = binStart(lo, unit); t <= hi; t = nextBin(t, unit)) {
    const b = emptyBin(t)
    out.push(b)
    at.set(t, b)
  }
  for (const d of days) {
    const t = toT(d.day)
    if (t < lo || t > hi) continue
    const b = at.get(binStart(t, unit))
    if (!b) continue
    b.incidents += d.incidents
    b.leak_only += d.leak_only
    b.disclosed += d.incidents - d.leak_only
    b.records += d.records
    b.ai += d.ai
    b.centaur += d.ai_centaur
    b.agent_led += d.ai_agent_led
    b.autonomous += d.ai_autonomous
    b.rogue_agent += d.ai_rogue_agent
    b.unspecified += d.ai - d.ai_centaur - d.ai_agent_led - d.ai_autonomous - d.ai_rogue_agent
  }
  return out
}

/** Column with a rounded top, square at the baseline. */
function columnPath(x: number, y: number, w: number, h: number) {
  const r = Math.min(RADIUS, w / 2, h)
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`
}

/** Tick positions: period starts one level coarser than the bin, thinned to fit. */
function ticks(bins: Bin[], unit: Unit, bandwidth: number): { i: number; text: string }[] {
  const cands: { i: number; text: string }[] = []
  bins.forEach((b, i) => {
    const d = new Date(b.t)
    if (unit === 'month' && d.getUTCMonth() % 3 === 0)
      cands.push({ i, text: d.getUTCMonth() === 0 ? String(d.getUTCFullYear()) : fmt(b.t, { month: 'short' }) })
    else if (unit === 'week' && (i === 0 || new Date(bins[i - 1].t).getUTCMonth() !== d.getUTCMonth()))
      cands.push({ i, text: d.getUTCMonth() === 0 ? String(d.getUTCFullYear()) : fmt(b.t, { month: 'short' }) })
    else if (unit === 'day' && (d.getUTCDate() === 1 || (d.getUTCDay() === 1 && bandwidth * 7 >= 48)))
      cands.push({ i, text: d.getUTCDate() === 1 ? fmt(b.t, { month: 'short', year: 'numeric' }) : String(d.getUTCDate()) })
  })
  const out: typeof cands = []
  for (const c of cands) {
    // Year/month labels outrank the finer ones they would collide with.
    if (!out.length || (c.i - out[out.length - 1].i) * bandwidth >= 44) out.push(c)
  }
  return out
}

function Panel({
  title,
  bins,
  width,
  height,
  series,
  yFormat,
  hover,
  setHover,
  tipFor,
  ticksAt,
  axis,
}: {
  title: ReactNode
  bins: Bin[]
  width: number
  height: number
  series: { key: string; color: string; value: (b: Bin) => number }[]
  yFormat: (v: number) => string
  hover: number | null
  setHover: (i: number | null) => void
  tipFor: (b: Bin) => ReactNode
  ticksAt: { i: number; text: string }[]
  axis: boolean
}) {
  const tip = useTip()
  const bottom = axis ? 20 : 4
  const innerW = Math.max(0, width - M.left - M.right)
  const innerH = height - 6 - bottom
  const x = scaleBand<number>().domain(bins.map((_, i) => i)).range([0, innerW])
  const totals = bins.map((b) => series.reduce((s, d) => s + d.value(b), 0))
  const y = scaleLinear().domain([0, max(totals) || 1]).nice(4).range([innerH, 0])
  const bw = Math.max(1, Math.min(24, x.bandwidth() - (x.bandwidth() > 4 ? 2 : 0.5)))
  return (
    <div>
      <div className="panel-title">{title}</div>
      <svg width={width} height={height} role="img" aria-label={typeof title === 'string' ? title : undefined}>
        <g transform={`translate(${M.left},6)`}>
          {y.ticks(3).map((t) => (
            <g key={t} className="axis" transform={`translate(0,${y(t)})`}>
              {t !== 0 && <line x2={innerW} />}
              <text x={-6} dy="0.32em" textAnchor="end">
                {yFormat(t)}
              </text>
            </g>
          ))}
          {bins.map((b, i) => {
            const x0 = (x(i) ?? 0) + (x.bandwidth() - bw) / 2
            let top = innerH
            const segs = series.map((s) => ({ s, v: s.value(b) })).filter((d) => d.v > 0)
            const t = tip(() => tipFor(b))
            return (
              <g key={b.t}>
                {segs.map(({ s, v }, k) => {
                  const h = innerH - y(v)
                  const gap = k > 0 && h > 3 ? 2 : 0 // 2px surface gap between stacked segments
                  top -= h
                  const last = k === segs.length - 1
                  const cls = `mark ${hover === i ? 'hover' : ''}`
                  return last ? (
                    <path key={s.key} className={cls} d={columnPath(x0, top, bw, Math.max(0, h - gap))} fill={s.color} />
                  ) : (
                    <rect key={s.key} className={cls} x={x0} y={top} width={bw} height={Math.max(0, h - gap)} fill={s.color} />
                  )
                })}
                <rect
                  className="hit"
                  x={x(i)}
                  width={x.bandwidth()}
                  height={innerH}
                  onPointerEnter={() => setHover(i)}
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
          {axis &&
            ticksAt.map((k) => (
              <g key={k.i} className="axis" transform={`translate(${x(k.i) ?? 0},${innerH})`}>
                <line y2={4} />
                <text y={16} textAnchor="start" x={2}>
                  {k.text}
                </text>
              </g>
            ))}
        </g>
      </svg>
    </div>
  )
}

/** Overview strip with a draggable selection window. */
function Brush({
  days,
  domain,
  window: win,
  onChange,
  width,
  step,
}: {
  days: Day[]
  domain: [number, number]
  window: [number, number]
  onChange: (w: [number, number]) => void
  width: number
  step: number
}) {
  const height = 46
  const innerW = Math.max(0, width - M.left - M.right)
  const x = scaleLinear().domain([domain[0], domain[1] + DAY]).range([0, innerW])
  const months = useMemo(() => binDays(days, domain[0], domain[1], 'month'), [days, domain])
  const y = scaleLinear().domain([0, max(months, (b) => b.incidents) || 1]).range([height - 14, 2])
  const drag = useRef<{ mode: 'move' | 'l' | 'r' | 'new'; anchor: number; start: [number, number] } | null>(null)
  const clamp = (t: number) => Math.min(domain[1], Math.max(domain[0], t))
  const snap = (px: number) => clamp(Math.floor(x.invert(px) / DAY) * DAY)
  const minSpan = 7 * DAY

  const onDown = (e: React.PointerEvent<SVGRectElement>, mode: 'move' | 'l' | 'r' | 'new') => {
    e.stopPropagation()
    const svg = e.currentTarget.ownerSVGElement!
    svg.setPointerCapture(e.pointerId)
    const px = e.clientX - svg.getBoundingClientRect().left - M.left
    drag.current = { mode, anchor: snap(px), start: win }
    if (mode === 'new') onChange([snap(px), Math.min(domain[1], snap(px) + minSpan)])
  }
  const onMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const d = drag.current
    if (!d) return
    const t = snap(e.clientX - e.currentTarget.getBoundingClientRect().left - M.left)
    const [a, b] = d.start
    if (d.mode === 'move') {
      const span = b - a
      const lo = Math.min(domain[1] - span, Math.max(domain[0], a + (t - d.anchor)))
      onChange([lo, lo + span])
    } else if (d.mode === 'l') onChange([Math.min(t, b - minSpan), b])
    else if (d.mode === 'r') onChange([a, Math.max(t, a + minSpan)])
    else onChange(t < d.anchor ? [t, Math.max(d.anchor, t + minSpan)] : [d.anchor, Math.max(t, d.anchor + minSpan)])
  }
  const key = (which: 'l' | 'r' | 'move') => (e: React.KeyboardEvent) => {
    const dir = e.key === 'ArrowLeft' ? -1 : e.key === 'ArrowRight' ? 1 : 0
    if (!dir) return
    e.preventDefault()
    const [a, b] = win
    const s = dir * step
    if (which === 'move') {
      const lo = Math.min(domain[1] - (b - a), Math.max(domain[0], a + s))
      onChange([lo, lo + (b - a)])
    } else if (which === 'l') onChange([clamp(Math.min(a + s, b - minSpan)), b])
    else onChange([a, clamp(Math.max(b + s, a + minSpan))])
  }
  const x0 = x(win[0])
  const x1 = x(win[1] + DAY)
  const years: number[] = []
  for (let yr = new Date(domain[0]).getUTCFullYear() + 1; Date.UTC(yr, 0, 1) <= domain[1]; yr++) years.push(Date.UTC(yr, 0, 1))
  return (
    <svg
      width={width}
      height={height}
      className="brush"
      onPointerMove={onMove}
      onPointerUp={() => (drag.current = null)}
      aria-label="Zoom: drag to choose the time window shown above"
    >
      <g transform={`translate(${M.left},0)`}>
        <rect className="brush-bg" width={innerW} height={height - 12} onPointerDown={(e) => onDown(e, 'new')} />
        {months.map((b) => (
          <rect
            key={b.t}
            x={x(b.t)}
            y={y(b.incidents)}
            width={Math.max(0.5, x(nextBin(b.t, 'month')) - x(b.t) - 1)}
            height={height - 14 - y(b.incidents)}
            fill="var(--deemph)"
            pointerEvents="none"
          />
        ))}
        {years.map((t) => (
          <text key={t} className="brush-year" x={x(t) + 2} y={height - 1}>
            {new Date(t).getUTCFullYear()}
          </text>
        ))}
        <rect
          className="brush-window"
          x={x0}
          width={Math.max(2, x1 - x0)}
          height={height - 12}
          tabIndex={0}
          role="slider"
          aria-label="Time window (arrow keys pan)"
          aria-valuetext={`${isoDay(win[0])} to ${isoDay(win[1])}`}
          onPointerDown={(e) => onDown(e, 'move')}
          onKeyDown={key('move')}
        />
        {(['l', 'r'] as const).map((h) => (
          <rect
            key={h}
            className="brush-handle"
            x={(h === 'l' ? x0 : x1) - 4}
            width={8}
            y={6}
            height={height - 24}
            rx={2}
            tabIndex={0}
            role="slider"
            aria-label={h === 'l' ? 'Window start (arrow keys move)' : 'Window end (arrow keys move)'}
            aria-valuetext={isoDay(h === 'l' ? win[0] : win[1])}
            onPointerDown={(e) => onDown(e, h)}
            onKeyDown={key(h)}
          />
        ))}
      </g>
    </svg>
  )
}

export function Timeline({
  days,
  onApplyRange,
}: {
  days: Day[]
  /** Make the zoom window the dashboard-wide date filter. */
  onApplyRange: (from: string, to: string) => void
}) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const [zoom, setZoom] = useState<[number, number] | null>(null)
  const [hover, setHover] = useState<number | null>(null)
  const domain: [number, number] | null = days.length ? [toT(days[0].day), toT(days[days.length - 1].day)] : null
  // The measured container must exist from the first render, or its width is never observed.
  if (!domain)
    return (
      <div ref={ref} className="measure">
        <div className="empty">No incidents match these filters</div>
      </div>
    )
  // Keep a zoom window inside the (possibly re-filtered) domain.
  const win: [number, number] = zoom
    ? [Math.max(domain[0], Math.min(zoom[0], domain[1] - DAY)), Math.min(domain[1], Math.max(zoom[1], domain[0] + DAY))]
    : domain
  const span = (win[1] - win[0]) / DAY + 1
  const unit = unitFor(span)
  const bins = binDays(days, win[0], win[1], unit)
  const innerW = Math.max(0, width - M.left - M.right)
  const bandwidth = bins.length ? innerW / bins.length : 0
  const tk = ticks(bins, unit, bandwidth)
  const totalAi = bins.reduce((s, b) => s + b.ai, 0)
  const totalDisclosed = bins.reduce((s, b) => s + b.disclosed, 0)
  const pctFmt = (v: number) => (v === 0 ? '0' : v < 0.01 ? `${(v * 100).toFixed(1)}%` : `${Math.round(v * 100)}%`)

  const tipFor = (b: Bin) => (
    <TipBody
      title={binLabel(b.t, unit)}
      rows={[
        { value: full(b.incidents), label: 'incidents' },
        { value: full(b.disclosed), label: 'disclosed / reported', color: 'var(--series-1)' },
        { value: full(b.leak_only), label: 'leak-site claim only', color: 'var(--series-2)' },
        {
          value: `${full(b.ai)}${b.disclosed ? ` (${pctFmt(b.ai / b.disclosed)})` : ''}`,
          label: 'AI-involved (share of disclosed)',
        },
        ...AUTONOMY.filter((a) => b[a.key] > 0).map((a) => ({ value: full(b[a.key]), label: label(a.key), color: a.color })),
        { value: compact(b.records), label: 'people / accounts affected', color: 'var(--series-4)' },
      ]}
    />
  )
  const common = { bins, width, hover, setHover, tipFor, ticksAt: tk }
  const step = unit === 'day' ? DAY : unit === 'week' ? 7 * DAY : 30 * DAY
  const zoomTo = (daysBack: number) => setZoom([Math.max(domain[0], domain[1] - daysBack * DAY), domain[1]])

  return (
    <div ref={ref} className="measure">
      <div className="timeline-controls">
        <span className="muted">
          {isoDay(win[0])} – {isoDay(win[1])} · by {unit}
        </span>
        <span className="spacer" />
        {[
          ['90 days', 90],
          ['1 year', 365],
          ['3 years', 1095],
        ].map(([l, n]) => (
          <button key={l} type="button" className="btn small" onClick={() => zoomTo(n as number)}>
            {l}
          </button>
        ))}
        <button type="button" className="btn small" onClick={() => setZoom(null)} disabled={!zoom}>
          All
        </button>
        <button type="button" className="btn small" onClick={() => onApplyRange(isoDay(win[0]), isoDay(win[1]))} disabled={!zoom}>
          Filter dashboard to window
        </button>
      </div>
      {width > 0 && (
        <>
          <Panel
            {...common}
            title="Incidents"
            height={170}
            axis={false}
            yFormat={compact}
            series={[
              { key: 'disclosed', color: 'var(--series-1)', value: (b) => b.disclosed },
              { key: 'leak', color: 'var(--series-2)', value: (b) => b.leak_only },
            ]}
          />
          <div className="legend" style={{ marginTop: 0 }}>
            <span>
              <span className="sw" style={{ background: 'var(--series-1)' }} />
              Disclosed / reported
            </span>
            <span>
              <span className="sw" style={{ background: 'var(--series-2)' }} />
              Leak-site claim only
            </span>
          </div>
          <Panel
            {...common}
            title={
              <>
                AI-involved incidents, as a share of disclosed incidents{' '}
                <span className="muted">
                  ({full(totalAi)} of {full(totalDisclosed)} in window
                  {bins.some((b) => b.disclosed > 0 && b.disclosed < MIN_SHARE_BASE) &&
                    `; ${unit}s with fewer than ${MIN_SHARE_BASE} disclosed incidents are left blank`}
                  )
                </span>
              </>
            }
            height={120}
            axis={false}
            yFormat={pctFmt}
            series={AUTONOMY.map((a) => ({
              key: a.key,
              color: a.color,
              value: (b: Bin) => (b.disclosed >= MIN_SHARE_BASE ? b[a.key] / b.disclosed : 0),
            }))}
          />
          <div className="legend" style={{ marginTop: 0 }}>
            {AUTONOMY.map((a) => (
              <span key={a.key}>
                <span className="sw" style={{ background: a.color }} />
                {a.key === 'unspecified' ? 'AI use, autonomy not stated' : label(a.key)}
              </span>
            ))}
          </div>
          <Panel
            {...common}
            title="People / accounts affected (reported counts)"
            height={120}
            axis
            yFormat={compact}
            series={[{ key: 'records', color: 'var(--series-4)', value: (b) => b.records }]}
          />
          <Brush days={days} domain={domain} window={win} onChange={setZoom} width={width} step={step} />
        </>
      )}
    </div>
  )
}

/** Bins in the current full range, for the card's table view. */
export function timelineTable(days: Day[]) {
  if (!days.length) return { columns: [], rows: [] }
  const bins = binDays(days, toT(days[0].day), toT(days[days.length - 1].day), 'month')
  return {
    columns: [
      { key: 'm', label: 'Month' },
      { key: 'n', label: 'Incidents', num: true },
      { key: 'd', label: 'Disclosed / reported', num: true },
      { key: 'l', label: 'Leak-site claim only', num: true },
      { key: 'a', label: 'AI-involved', num: true },
      ...AUTONOMY.map((a) => ({ key: a.key, label: a.key === 'unspecified' ? 'AI, autonomy not stated' : label(a.key), num: true })),
      { key: 'r', label: 'People / accounts affected', num: true },
    ],
    rows: bins.map((b) => ({
      m: isoDay(b.t).slice(0, 7),
      n: full(b.incidents),
      d: full(b.disclosed),
      l: full(b.leak_only),
      a: full(b.ai),
      ...Object.fromEntries(AUTONOMY.map((a) => [a.key, full(b[a.key])])),
      r: full(b.records),
    })),
  }
}
