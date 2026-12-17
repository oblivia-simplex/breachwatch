// How AI was used: autonomy, role and named tools, for AI-involved incidents (series 1;
// follows every filter) and for the hackingincidents.ai ledger's operations (series 2;
// campaign-level, follows only the date range). Rows are buttons: click to filter incidents.
import { useEffect, useState } from 'react'
import { api } from '../api'
import { full, label } from '../format'
import { TipBody, useTip } from './chrome'

interface Summary {
  operations: number
  ai_autonomy: { key: string; operations: number }[]
  ai_roles: { key: string; operations: number }[]
  ai_tools: { key: string; operations: number }[]
}

const BAR = 7

function PairedBars({
  title,
  incidents,
  operations,
  describe,
  name,
  selected,
  onSelect,
  maxRows = 10,
}: {
  title: string
  incidents: { key: string; incidents: number }[]
  operations: { key: string; operations: number }[]
  describe?: Record<string, string>
  name: (k: string) => string
  selected?: string
  onSelect?: (k: string) => void
  maxRows?: number
}) {
  const tip = useTip()
  const keys = [...new Set([...incidents.map((d) => d.key), ...operations.map((d) => d.key)])].filter((k) => k !== 'unknown')
  const inc = new Map(incidents.map((d) => [d.key, d.incidents]))
  const ops = new Map(operations.map((d) => [d.key, d.operations]))
  // Rank by the larger of the two shares so neither series' leaders drop off.
  const iTot = Math.max(1, ...inc.values())
  const oTot = Math.max(1, ...ops.values())
  const rows = keys
    .map((k) => ({ k, i: inc.get(k) ?? 0, o: ops.get(k) ?? 0 }))
    .sort((a, b) => Math.max(b.i / iTot, b.o / oTot) - Math.max(a.i / iTot, a.o / oTot))
    .slice(0, maxRows)
  if (!rows.length) return null
  return (
    <div>
      <div className="panel-title">{title}</div>
      <div role="list" style={{ display: 'grid', gridTemplateColumns: 'minmax(90px, 42%) 1fr', rowGap: 5 }}>
        {rows.map((r) => {
          const isSel = selected?.split(',').includes(r.k)
          return (
            <button
              key={r.k}
              role="listitem"
              aria-pressed={isSel}
              aria-label={`${name(r.k)}: ${r.i} incidents, ${r.o} ledger operations`}
              onClick={() => onSelect?.(r.k)}
              style={{ display: 'contents', cursor: onSelect ? 'pointer' : 'default' }}
              {...tip(() => (
                <TipBody
                  title={describe?.[r.k] ? `${name(r.k)} — ${describe[r.k]}` : name(r.k)}
                  rows={[
                    { value: full(r.i), label: 'AI-involved incidents', color: 'var(--series-1)' },
                    { value: full(r.o), label: 'ledger operations', color: 'var(--series-3)' },
                  ]}
                />
              ))}
            >
              <span className="bar-name" style={{ fontWeight: isSel ? 600 : 400, color: isSel ? 'var(--text-primary)' : undefined }}>
                {name(r.k)}
              </span>
              <span style={{ display: 'grid', gap: 2, alignContent: 'center' }}>
                {[
                  { v: r.i, tot: iTot, c: 'var(--series-1)' },
                  { v: r.o, tot: oTot, c: 'var(--series-3)' },
                ].map((d, j) => (
                  <span key={j} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <span
                      className="mark"
                      style={{
                        width: `${d.v ? Math.max(1, (80 * d.v) / d.tot) : 0}%`,
                        height: BAR,
                        background: d.c,
                        borderRadius: '0 3px 3px 0',
                        outline: isSel ? '2px solid var(--text-primary)' : undefined,
                      }}
                    />
                    <span className="bar-num">{full(d.v)}</span>
                  </span>
                ))}
              </span>
            </button>
          )
        })}
      </div>
    </div>
  )
}

export function AiUsage({
  from,
  to,
  incidents,
  describe,
  filters,
  toggle,
}: {
  from: string
  to?: string
  incidents: { autonomy: { key: string; incidents: number }[]; roles: { key: string; incidents: number }[]; tools: { key: string; incidents: number }[] }
  describe: { autonomy?: Record<string, string>; role?: Record<string, string> }
  filters: { ai_autonomy?: string; ai_role?: string; ai_tool?: string }
  toggle: (key: 'ai_autonomy' | 'ai_role' | 'ai_tool') => (v: string) => void
}) {
  const [ops, setOps] = useState<Summary | null>(null)
  useEffect(() => {
    const p = new URLSearchParams({ from })
    if (to) p.set('to', to)
    const ctl = new AbortController()
    api.aiOperationsSummary(p, ctl.signal).then(setOps, () => {})
    return () => ctl.abort()
  }, [from, to])
  const totalInc = incidents.autonomy.reduce((s, d) => s + d.incidents, 0)
  return (
    <>
      <p className="summary-line">
        {full(totalInc)} AI-involved incidents in this slice; {full(ops?.operations ?? 0)} operations in the ledger for these
        dates. Autonomy runs from centaur attacks (people using AI as a tool) to autonomous agents and rogue agents that acted
        with no human attacker.
      </p>
      <div className="legend" style={{ marginBottom: 10 }}>
        <span>
          <span className="sw" style={{ background: 'var(--series-1)' }} />
          AI-involved incidents (follow all filters; click to filter)
        </span>
        <span>
          <span className="sw" style={{ background: 'var(--series-3)' }} />
          hackingincidents.ai operations (date range only)
        </span>
      </div>
      <div className="split three">
        <PairedBars
          title="Who drove the attack"
          incidents={incidents.autonomy.map((d) => (d.key === 'unknown' ? { ...d, key: 'unspecified' } : d))}
          operations={ops?.ai_autonomy ?? []}
          describe={{ ...describe.autonomy, unspecified: 'AI use reported, autonomy not stated' }}
          name={(k) => (k === 'unspecified' ? 'Autonomy not stated' : label(k))}
          selected={filters.ai_autonomy}
          onSelect={(k) => k !== 'unspecified' && toggle('ai_autonomy')(k)}
        />
        <PairedBars
          title="What the AI did"
          incidents={incidents.roles}
          operations={ops?.ai_roles ?? []}
          describe={describe.role}
          name={label}
          selected={filters.ai_role}
          onSelect={toggle('ai_role')}
          maxRows={11}
        />
        <PairedBars
          title="Named AI tools, models and frameworks"
          incidents={incidents.tools}
          operations={ops?.ai_tools ?? []}
          name={(k) => k}
          selected={filters.ai_tool}
          onSelect={toggle('ai_tool')}
          maxRows={14}
        />
      </div>
    </>
  )
}
