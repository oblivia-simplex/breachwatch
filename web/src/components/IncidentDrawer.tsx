// Incident detail: every resolved field next to the source facts it came from.
import { useEffect, useState, type ReactNode } from 'react'
import { api, type AttributionClaim, type Fact, type IncidentDetail, type SourceRecord } from '../api'
import { compact, countryName, full, isLowerBound, label, scopeNote, sourceLabel, usd } from '../format'
import { Unknown } from './IncidentsTable'

interface ProvFact extends Fact {
  record: SourceRecord
}

function factsFor(detail: IncidentDetail, field: string): ProvFact[] {
  return detail.source_records
    .flatMap((r) => r.facts.filter((f) => f.field === field).map((f) => ({ ...f, record: r })))
    .sort((a, b) => b.confidence - a.confidence)
}

function factValue(f: Fact): string {
  switch (f.field) {
    case 'records_affected':
      return `${full(Number(f.value))}${scopeNote(f.qualifier) ? ` (${scopeNote(f.qualifier)})` : ''}`
    case 'cost_usd':
      return `${usd(Number(f.value))}${f.qualifier ? ` (${label(f.qualifier)})` : ''}`
    case 'country':
      return countryName(f.value)
    case 'attribution':
      return `${countryName(f.value)}${f.qualifier ? ` (${label(f.qualifier)})` : ''}`
    case 'initial_access':
    case 'attack_type':
    case 'ai_involvement':
    case 'ai_autonomy':
    case 'ai_role':
    case 'sector':
      return label(f.value)
    default:
      return f.qualifier ? `${f.value} (${f.qualifier})` : f.value
  }
}

function Provenance({ facts }: { facts: ProvFact[] }) {
  if (!facts.length) return null
  return (
    <>
      {facts.map((f, i) => (
        <div key={i} className="prov">
          <span className={`method ${f.method}`} title={methodTitle(f.method)}>
            {f.method}
          </span>
          {factValue(f)} · {Math.round(f.confidence * 100)}% ·{' '}
          {f.record.url ? (
            <a href={f.record.url} target="_blank" rel="noreferrer noopener">
              {sourceLabel(f.record.source)}
            </a>
          ) : (
            sourceLabel(f.record.source)
          )}
          {f.evidence && (
            <div>
              <q>{f.evidence}</q>
            </div>
          )}
        </div>
      ))}
    </>
  )
}

const SCOPE_NOTE: Record<string, string> = {
  individual: "a charged or identified member's nationality, not the group's base",
  affiliate: "another actor deploying this group's tools; says nothing about the group",
}

/** Every attribution claim on file for the incident's named groups, as published. */
function ActorClaims({ actors }: { actors: string[] }) {
  const [claims, setClaims] = useState<AttributionClaim[]>([])
  useEffect(() => {
    const ctl = new AbortController()
    Promise.all(actors.map((a) => api.attributionClaims(a, ctl.signal).catch(() => [] as AttributionClaim[]))).then(
      (rs) => setClaims(rs.flat()),
      () => {},
    )
    return () => ctl.abort()
  }, [actors])
  if (!claims.length) return null
  return (
    <>
      <h3>Attribution claims on file for {actors.join(', ')}</h3>
      {claims.map((c, i) => (
        <div key={i} className="prov">
          <strong>{c.country ? countryName(c.country) : 'No country'}</strong>
          {c.state_link && ` · ${label(c.state_link)}`} · {c.attributor}
          {c.attributor_country && ` (${countryName(c.attributor_country)})`}
          {c.attributor_type && `, ${c.attributor_type}`}
          {c.date && `, ${c.date}`}
          {c.language && c.language !== 'en' && ` · in ${c.language}`}
          {c.scope !== 'group' && <div className="muted">Not used for the map: {SCOPE_NOTE[c.scope]}</div>}
          {c.origin === 'misp' && <div className="muted">MISP galaxy country field (no per-claim source)</div>}
          {c.quote && (
            <div>
              <q>{c.quote}</q>
            </div>
          )}
          {c.source_url && (
            <a href={c.source_url} target="_blank" rel="noreferrer noopener">
              source
            </a>
          )}
        </div>
      ))}
    </>
  )
}

function methodTitle(m: string) {
  return m === 'structured'
    ? 'Read from a structured field published by the source'
    : m === 'rule'
      ? 'Extracted from text by a deterministic rule'
      : 'Extracted from text by a language model — verify against the source'
}

function Field({ name, value, facts, note }: { name: string; value: ReactNode; facts: ProvFact[]; note?: ReactNode }) {
  return (
    <div className="field">
      <div className="fname">{name}</div>
      <div className="fval">{value}</div>
      {note && <div className="muted" style={{ fontSize: 12 }}>{note}</div>}
      <Provenance facts={facts} />
    </div>
  )
}

export function IncidentDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const [detail, setDetail] = useState<IncidentDetail | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const ctl = new AbortController()
    setDetail(null)
    setError(null)
    api.incident(id, ctl.signal).then(setDetail, (e) => ctl.signal.aborted || setError(String(e)))
    return () => ctl.abort()
  }, [id])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const i = detail?.incident
  return (
    <>
      <div className="drawer-backdrop" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-modal="true" aria-label="Incident details">
        <button className="btn" style={{ float: 'right' }} onClick={onClose} autoFocus>
          Close
        </button>
        {error && <div className="error">Could not load incident: {error}</div>}
        {!detail && !error && <div className="empty">Loading…</div>}
        {detail && i && (
          <>
            <h2>{i.org_name}</h2>
            <div className="muted">
              {i.org_domain && <>{i.org_domain} · </>}
              Breach {i.event_date ?? 'date unknown'} · Reported {i.reported_date ?? 'date unknown'}
            </div>
            {i.summary && <p>{i.summary}</p>}

            <h3>Key facts</h3>
            <Field
              name="Initial access"
              value={
                i.initial_access && i.initial_access !== 'unknown' ? (
                  <>
                    {label(i.initial_access)}
                    {i.initial_access_basis === 'inferred' && (
                      <span className="scope">inferred from a proxy signal, not stated by a source</span>
                    )}
                    {i.initial_access_confidence !== null && (
                      <span className="muted" style={{ fontSize: 12 }}> · {Math.round(i.initial_access_confidence * 100)}% confidence</span>
                    )}
                  </>
                ) : (
                  <Unknown text="not disclosed" />
                )
              }
              facts={factsFor(detail, 'initial_access')}
            />
            <Field
              name="Vulnerabilities (CVEs)"
              value={i.cves.length ? i.cves.map((c) => (
                <a key={c} className="pill" href={`https://nvd.nist.gov/vuln/detail/${c}`} target="_blank" rel="noreferrer noopener">{c}</a>
              )) : <Unknown text="none identified" />}
              note={i.exploit_timing ? <>Exploit timing: <strong>{label(i.exploit_timing)}</strong> (derived from CVE publication vs. first exploitation evidence)</> : undefined}
              facts={factsFor(detail, 'cve')}
            />
            <Field
              name="Threat actors"
              value={i.threat_actors.length ? i.threat_actors.map((a) => <span key={a} className="pill">{a}</span>) : <Unknown text="not named" />}
              facts={factsFor(detail, 'threat_actor')}
            />
            <Field
              name="Attacker attributed to"
              value={
                i.actor_country ? (
                  <>
                    {countryName(i.actor_country)}
                    {i.state_link && <span className="scope">{label(i.state_link)}</span>}
                    {!!i.attribution_contested && <span className="scope">contested</span>}
                  </>
                ) : (
                  <Unknown text="no attribution" />
                )
              }
              note={
                i.actor_country &&
                `${i.attribution_basis === 'actor' ? "From the named group's attribution" : "From this incident's sources"}` +
                  (i.attributors.length
                    ? `, by ${i.attributors.map((a) => `${a.name}${a.country ? ` (${a.country === 'INT' ? 'intergovernmental' : a.country})` : ''}`).join(', ')}`
                    : '') +
                  (i.state_basis ? `. State link: ${label(i.state_basis).toLowerCase()}.` : '.')
              }
              facts={factsFor(detail, 'attribution')}
            />
            <Field name="AI involvement" value={label(i.ai_involvement)} facts={factsFor(detail, 'ai_involvement')} />
            {i.ai_involvement !== 'none_reported' && (
              <>
                <Field name="AI autonomy" value={i.ai_autonomy ? label(i.ai_autonomy) : <Unknown text="not stated" />} facts={factsFor(detail, 'ai_autonomy')} />
                <Field
                  name="What the AI did"
                  value={i.ai_roles.length ? i.ai_roles.map((r) => <span key={r} className="pill">{label(r)}</span>) : <Unknown text="not stated" />}
                  facts={factsFor(detail, 'ai_role')}
                />
                <Field
                  name="AI tools named"
                  value={i.ai_tools.length ? i.ai_tools.map((t) => <span key={t} className="pill">{t}</span>) : <Unknown text="none named" />}
                  facts={factsFor(detail, 'ai_tool')}
                />
              </>
            )}
            <Field
              name="People / records affected"
              value={
                i.records_affected !== null ? (
                  <>
                    {full(i.records_affected)} <span className="muted">({compact(i.records_affected)})</span>
                    {scopeNote(i.records_scope) && (
                      <span className="scope">
                        {scopeNote(i.records_scope)}
                        {isLowerBound(i.records_scope) ? ' — a lower bound' : ''}
                      </span>
                    )}
                  </>
                ) : (
                  <Unknown text="not reported" />
                )
              }
              facts={factsFor(detail, 'records_affected')}
            />
            <Field
              name="Cost"
              value={i.cost_usd !== null ? <>{usd(i.cost_usd)} {i.cost_kind && <span className="scope">{label(i.cost_kind)}</span>}</> : <Unknown text="not reported" />}
              facts={factsFor(detail, 'cost_usd')}
            />
            <Field name="Country" value={i.country ? countryName(i.country) : <Unknown />} facts={factsFor(detail, 'country')} />
            <Field name="Sector" value={i.sector ? label(i.sector) : <Unknown />} facts={factsFor(detail, 'sector')} />
            <Field name="Attack type" value={i.attack_type ? label(i.attack_type) : <Unknown />} facts={factsFor(detail, 'attack_type')} />
            <Field
              name="Data exposed"
              value={i.data_types.length ? i.data_types.map((d) => <span key={d} className="pill">{d}</span>) : <Unknown text="not reported" />}
              facts={factsFor(detail, 'data_type')}
            />

            {i.threat_actors.length > 0 && <ActorClaims actors={i.threat_actors} />}
            <h3>Sources ({detail.source_records.length})</h3>
            <table className="data">
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Item</th>
                  <th>Reported</th>
                </tr>
              </thead>
              <tbody>
                {detail.source_records.map((r) => (
                  <tr key={r.id}>
                    <td>{sourceLabel(r.source)}</td>
                    <td>
                      {r.url ? (
                        <a href={r.url} target="_blank" rel="noreferrer noopener">
                          {r.title ?? r.org_name ?? r.source_key}
                        </a>
                      ) : (
                        r.title ?? r.org_name ?? r.source_key
                      )}
                    </td>
                    <td>{r.reported_date ?? r.event_date ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="muted" style={{ fontSize: 12 }}>
              Methods: <span className="method structured">structured</span> published field ·{' '}
              <span className="method rule">rule</span> deterministic text rule · <span className="method llm">llm</span> language-model
              extraction (verify against source).
            </p>
          </>
        )}
      </aside>
    </>
  )
}
