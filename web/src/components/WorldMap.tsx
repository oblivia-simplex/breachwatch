// Choropleth of incidents by victim country: one-hue sequential ramp, 5 log-spaced
// classes, explicit "no data" gray, scale legend. Topology is bundled (no CDN).
import { geoNaturalEarth1, geoPath } from 'd3-geo'
import type { Feature, FeatureCollection, Geometry } from 'geojson'
import { useMemo } from 'react'
import { feature } from 'topojson-client'
import type { GeometryCollection, Topology } from 'topojson-specification'
import world from 'world-atlas/countries-110m.json'
import type { Bucket } from '../api'
import { compact, countries, countryName, full } from '../format'
import { TipBody, useTip, useWidth } from './chrome'
import { useMapZoom } from './mapZoom'

const RAMPS = {
  seq: ['var(--seq-1)', 'var(--seq-2)', 'var(--seq-3)', 'var(--seq-4)', 'var(--seq-5)'],
  seqb: ['var(--seqb-1)', 'var(--seqb-2)', 'var(--seqb-3)', 'var(--seqb-4)', 'var(--seqb-5)'],
}
const NSTEPS = 5

const topo = world as unknown as Topology<{ countries: GeometryCollection<{ name: string }> }>
const land = feature(topo, topo.objects.countries) as FeatureCollection<Geometry, { name: string }>
// world-atlas ids are ISO 3166-1 numeric; a few territories have none.
export const shown: FeatureCollection<Geometry, { name: string }> = {
  type: 'FeatureCollection',
  features: land.features.filter((f) => f.properties.name !== 'Antarctica'),
}
export const features = shown.features.map((f) => ({ f, code: f.id ? countries.numericToAlpha2(String(f.id)) : undefined }))

/** Log-spaced class breaks so a few very large counts don't wash out the rest. */
function breaks(maxValue: number): number[] {
  if (maxValue <= 5) return [1, 2, 3, 4, 5].filter((b) => b <= maxValue)
  const out: number[] = [1]
  for (let i = 1; i < NSTEPS; i++) out.push(Math.max(out[i - 1] + 1, Math.round(Math.pow(maxValue, i / NSTEPS))))
  return out
}

export function WorldMap({
  data,
  selected,
  onSelect,
  ramp = 'seq',
  noun = 'incidents',
  ariaLabel = 'Incidents by country (choropleth)',
  unknownNote = 'incidents with unknown country (not shown)',
  extra,
}: {
  data: Bucket[]
  selected?: string
  onSelect: (code: string) => void
  ramp?: keyof typeof RAMPS
  noun?: string
  ariaLabel?: string
  unknownNote?: string
  /** Additional tooltip rows for a country. */
  extra?: (code: string) => { value: string; label: string }[]
}) {
  const STEPS = RAMPS[ramp]
  const [ref, width] = useWidth<HTMLDivElement>()
  const tip = useTip()
  const height = Math.round(width * 0.48)
  const zoom = useMapZoom(width, height)
  const counts = useMemo(() => new Map(data.map((d) => [d.key, d])), [data])
  const top = Math.max(0, ...data.filter((d) => d.key !== 'unknown').map((d) => d.incidents))
  const br = breaks(top)
  const cls = (n: number) => {
    let i = 0
    while (i + 1 < br.length && n >= br[i + 1]) i++
    return i
  }
  const path = useMemo(() => {
    const proj = geoNaturalEarth1().fitSize([width, height], shown as FeatureCollection)
    return geoPath(proj)
  }, [width, height])
  const unknown = counts.get('unknown')?.incidents ?? 0
  const selectedSet = new Set(selected?.split(','))

  return (
    <div ref={ref} className="measure">
      {width > 0 && (
        <svg width={width} height={height} role="img" aria-label={ariaLabel} className="zoomable" {...zoom.svgProps}>
          <g transform={zoom.transform}>
          {features.map(({ f, code }, i) => {
            const b = code ? counts.get(code) : undefined
            const fill = b ? STEPS[cls(b.incidents)] : 'var(--nodata)'
            const name = code ? countryName(code) : f.properties.name
            return (
              <path
                key={i}
                d={path(f as Feature) ?? ''}
                fill={fill}
                vectorEffect="non-scaling-stroke"
                stroke={selectedSet.has(code ?? '') ? 'var(--text-primary)' : 'var(--surface-1)'}
                strokeWidth={selectedSet.has(code ?? '') ? 1.5 : 0.5}
                style={{ cursor: b ? 'pointer' : 'default' }}
                tabIndex={b ? 0 : -1}
                aria-label={b ? `${name}: ${b.incidents} ${noun}` : undefined}
                onClick={() => b && code && onSelect(code)}
                onKeyDown={(e) => e.key === 'Enter' && b && code && onSelect(code)}
                {...tip(() => (
                  <TipBody
                    title={name}
                    rows={
                      b
                        ? [
                            { value: full(b.incidents), label: noun },
                            ...(b.records ? [{ value: compact(b.records), label: 'records affected (reported)' }] : []),
                            ...(code && extra ? extra(code) : []),
                          ]
                        : [{ value: '0', label: `${noun} in this slice` }]
                    }
                  />
                ))}
              />
            )
          })}
          </g>
        </svg>
      )}
      {width > 0 && zoom.controls}
      <div className="legend" aria-label="Map scale">
        <span>
          <span className="sw" style={{ background: 'var(--nodata)' }} />
          None
        </span>
        {br.map((b, i) => (
          <span key={i}>
            <span className="sw" style={{ background: STEPS[i] }} />
            {i + 1 < br.length ? (br[i + 1] - 1 > b ? `${compact(b)}–${compact(br[i + 1] - 1)}` : compact(b)) : `${compact(b)}+`}
          </span>
        ))}
        {unknown > 0 && <span className="muted">· {full(unknown)} {unknownNote}</span>}
      </div>
    </div>
  )
}
