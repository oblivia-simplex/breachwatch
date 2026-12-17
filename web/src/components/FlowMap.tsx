// Origin -> victim flows: an arc from the country attackers are attributed to, to the
// victim's country, width by incident count (sqrt). Arcs bend clockwise so A->B and
// B->A don't overlap; the origin end carries a dot. Same-country attacks draw a ring.
import { geoArea, geoNaturalEarth1, geoPath } from 'd3-geo'
import { scaleSqrt } from 'd3-scale'
import type { Feature, FeatureCollection, MultiPolygon, Polygon } from 'geojson'
import { useMemo, useState } from 'react'
import { countryName, full } from '../format'
import { TipBody, useTip, useWidth } from './chrome'
import { useMapZoom } from './mapZoom'
import { features, shown } from './WorldMap'

export interface Flow {
  origin: string
  victim: string
  incidents: number
  state_backed: number
}

const MAX_FLOWS = 60
// Countries too small for the 110m atlas: [lon, lat].
const POINTS: Record<string, [number, number]> = {
  SG: [103.82, 1.35], HK: [114.17, 22.32], MO: [113.54, 22.2], MT: [14.4, 35.9], BH: [50.55, 26.07],
  LU: [6.13, 49.81], MU: [57.55, -20.35], MV: [73.22, 3.2], AD: [1.52, 42.5], MC: [7.42, 43.74],
  LI: [9.55, 47.16], BB: [-59.54, 13.19], BM: [-64.78, 32.3], KY: [-81.25, 19.31], GI: [-5.35, 36.14],
}

/** Largest polygon of a (multi)polygon feature, so overseas territories don't pull the anchor. */
function mainland(f: Feature): Feature {
  const g = f.geometry as Polygon | MultiPolygon
  if (g.type !== 'MultiPolygon') return f
  const polys = g.coordinates.map((c) => ({ type: 'Polygon', coordinates: c }) as Polygon)
  const best = polys.reduce((a, b) => (geoArea(b) > geoArea(a) ? b : a))
  return { ...f, geometry: best }
}

export function FlowMap({ flows, onSelect }: { flows: Flow[]; onSelect: (origin: string, victim: string) => void }) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const tip = useTip()
  const [hover, setHover] = useState<string | null>(null)
  const height = Math.round(width * 0.48)
  const zoom = useMapZoom(width, height)
  const k = zoom.k
  const { path, anchor } = useMemo(() => {
    const proj = geoNaturalEarth1().fitSize([width, height], shown as FeatureCollection)
    const path = geoPath(proj)
    const anchor = new Map<string, [number, number]>()
    for (const { f, code } of features) if (code) anchor.set(code, path.centroid(mainland(f as Feature)) as [number, number])
    for (const [code, ll] of Object.entries(POINTS)) if (!anchor.has(code)) anchor.set(code, proj(ll) as [number, number])
    return { path, anchor }
  }, [width, height])
  const drawn = flows.filter((f) => anchor.has(f.origin) && anchor.has(f.victim)).slice(0, MAX_FLOWS)
  const hidden = flows.length - drawn.length
  const w = scaleSqrt()
    .domain([0, Math.max(1, ...drawn.map((f) => f.incidents))])
    .range([0, 9])
  const origins = [...new Set(drawn.map((f) => f.origin))]

  const arc = (a: [number, number], b: [number, number]) => {
    const [mx, my] = [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2]
    const [dx, dy] = [b[0] - a[0], b[1] - a[1]]
    const bend = 0.22 // perpendicular offset as a share of length
    return `M${a[0]},${a[1]}Q${mx + dy * bend},${my - dx * bend} ${b[0]},${b[1]}`
  }

  return (
    <div ref={ref} className="measure">
      {width > 0 && (
        <svg width={width} height={height} role="img" aria-label="Attacks from attributed origin country to victim country" className="zoomable" {...zoom.svgProps}>
          <g transform={zoom.transform}>
          {features.map(({ f }, i) => (
            <path key={i} d={path(f as Feature) ?? ''} fill="var(--nodata)" stroke="var(--surface-1)" strokeWidth={0.5} vectorEffect="non-scaling-stroke" />
          ))}
          {[...drawn].reverse().map((f) => {
            const key = `${f.origin}>${f.victim}`
            const a = anchor.get(f.origin)!
            const b = anchor.get(f.victim)!
            const sw = Math.max(1, w(f.incidents))
            const dim = hover !== null && hover !== key && hover !== f.origin
            const handlers = tip(() => (
              <TipBody
                title={`${countryName(f.origin)} → ${countryName(f.victim)}`}
                rows={[
                  { value: full(f.incidents), label: 'incidents' },
                  { value: full(f.state_backed), label: 'by state-backed groups' },
                ]}
              />
            ))
            const common = {
              tabIndex: 0,
              style: { cursor: 'pointer' },
              'aria-label': `${countryName(f.origin)} to ${countryName(f.victim)}: ${f.incidents} incidents`,
              onClick: () => onSelect(f.origin, f.victim),
              onKeyDown: (e: React.KeyboardEvent) => e.key === 'Enter' && onSelect(f.origin, f.victim),
              onPointerEnter: () => setHover(key),
              ...handlers,
              onPointerLeave: () => {
                setHover(null)
                handlers.onPointerLeave()
              },
            }
            if (f.origin === f.victim) {
              return (
                <circle key={key} {...common} cx={b[0]} cy={b[1] - 7 / k} r={6 / k} fill="none" stroke="var(--series-2)"
                  strokeWidth={sw} vectorEffect="non-scaling-stroke" opacity={dim ? 0.15 : 0.75} />
              )
            }
            return (
              <g key={key} {...common} opacity={dim ? 0.12 : 0.75}>
                {/* wide transparent twin: a hit target bigger than thin arcs */}
                <path d={arc(a, b)} fill="none" stroke="transparent" strokeWidth={Math.max(10, sw + 6)} vectorEffect="non-scaling-stroke" />
                <path d={arc(a, b)} fill="none" stroke="var(--series-2)" strokeWidth={sw} strokeLinecap="round" vectorEffect="non-scaling-stroke" />
                <circle cx={b[0]} cy={b[1]} r={Math.max(2, sw / 2) / k} fill="var(--surface-1)" stroke="var(--series-2)" strokeWidth={1.5} vectorEffect="non-scaling-stroke" />
              </g>
            )
          })}
          {origins.map((o) => {
            const [x, y] = anchor.get(o)!
            return (
              <g key={o} onPointerEnter={() => setHover(o)} onPointerLeave={() => setHover(null)}>
                <circle cx={x} cy={y} r={5 / k} fill="var(--series-2)" stroke="var(--surface-1)" strokeWidth={2} vectorEffect="non-scaling-stroke" />
                <text x={x + 8 / k} y={y + 4 / k} className="map-label" style={{ fontSize: 11 / k, strokeWidth: 3 / k }}>
                  {countryName(o)}
                </text>
              </g>
            )
          })}
          </g>
        </svg>
      )}
      {width > 0 && zoom.controls}
      <div className="legend">
        <span>
          <span className="sw" style={{ background: 'var(--series-2)', borderRadius: '50%' }} />
          Attributed origin (dot) → victim country (ring); width ∝ incidents
        </span>
        {hidden > 0 && <span className="muted">· {full(hidden)} smaller flows in the table view</span>}
      </div>
    </div>
  )
}
