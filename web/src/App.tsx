import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, snapshot, type Actor, type Bucket, type CoverageRow, type VulnSummary, type Meta, type Page, type Stats } from './api'
import { BarList, StackedBar, type BarRow } from './components/charts'
import { AiUsage } from './components/AiUsage'
import { AttributorBreakdown, ReportingMix, useAttribution } from './components/Attribution'
import { FlowMap } from './components/FlowMap'
import { Pattern } from './components/Masthead'
import { canExport, exportSnapshot } from './snapshot'
import { Timeline, timelineTable } from './components/Timeline'
import { ChartCard, TooltipProvider } from './components/chrome'
import { FilterBar } from './components/FilterBar'
import { IncidentDrawer } from './components/IncidentDrawer'
import { AiOperations } from './components/AiOperations'
import { CoverageTable } from './components/CoverageTable'
import { VulnLagLine, VulnYearColumns } from './components/VulnTiming'
import { ContextTable, hhsShareLine, shareOutsideCampaigns, ShareLines, ThirdPartyColumns, useSupplyChainContext } from './components/SupplyChain'
import { IncidentsTable } from './components/IncidentsTable'
import { pct as sharePct, phishingShift, UK_SEGMENTS, UkShareColumns, useUkBaseRates } from './components/UkBaseRates'
import { WorldMap } from './components/WorldMap'
import { compact, countryName, full, label, pct, sourceLabel, usd } from './format'
import { filterParams, useUrlState, type FilterKey } from './state'

const PAGE_SIZE = 25
const COST_KIND: Record<string, string> = {
  reported: 'reported losses',
  fine: 'fines',
  settlement: 'class-action settlements',
  ransom_paid: 'ransoms paid',
  ransom_demand: 'ransom demands',
}

function rows(buckets: Bucket[], name: (k: string) => string, describe?: Record<string, string>): BarRow[] {
  return buckets.map((b) => ({
    key: b.key,
    label: name(b.key),
    value: b.incidents,
    title: describe?.[b.key] ? `${name(b.key)} — ${describe[b.key]}` : name(b.key),
    extra: b.records ? `${compact(b.records)} records affected (reported)` : undefined,
    muted: b.key === 'unknown' || b.key === 'none_reported',
  }))
}

/** Unknown last, so the known categories rank first. */
function unknownLast(r: BarRow[]) {
  return [...r.filter((x) => !x.muted), ...r.filter((x) => x.muted)]
}

function bucketTable(buckets: Bucket[], name: (k: string) => string) {
  return {
    columns: [
      { key: 'k', label: 'Category' },
      { key: 'n', label: 'Incidents', num: true },
      { key: 'r', label: 'Records affected', num: true },
    ],
    rows: buckets.map((b) => ({ k: name(b.key), n: full(b.incidents), r: b.records ? full(b.records) : '—' })),
  }
}

function useTheme() {
  const [theme, setTheme] = useState<string>(() => {
    try {
      return localStorage.getItem('theme') ?? 'auto'
    } catch {
      return 'auto'
    }
  })
  useEffect(() => {
    if (theme === 'auto') document.documentElement.removeAttribute('data-theme')
    else document.documentElement.setAttribute('data-theme', theme)
    try {
      localStorage.setItem('theme', theme)
    } catch {
      /* storage unavailable; theme still applies for this session */
    }
  }, [theme])
  return [theme, () => setTheme(theme === 'auto' ? 'light' : theme === 'light' ? 'dark' : 'auto')] as const
}

export default function App() {
  const { params, filters, update } = useUrlState()
  const [theme, cycleTheme] = useTheme()
  const [meta, setMeta] = useState<Meta | null>(null)
  const [coverage, setCoverage] = useState<CoverageRow[]>([])
  const [vulns, setVulns] = useState<VulnSummary | null>(null)
  const [actors, setActors] = useState<Actor[]>([])
  const [countryCodes, setCountryCodes] = useState<string[]>([])
  const [originCodes, setOriginCodes] = useState<string[]>([])
  const [stats, setStats] = useState<Stats | null>(null)
  const [page, setPage] = useState<Page | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [exporting, setExporting] = useState(false)
  const onExport = () => {
    setExporting(true)
    exportSnapshot()
      .catch((e) => setError(`Export failed: ${e}`))
      .finally(() => setExporting(false))
  }

  const sort = params.get('sort') ?? 'date'
  const order = params.get('order') ?? 'desc'
  const offset = Number(params.get('page') ?? 0) * PAGE_SIZE
  const incident = params.get('incident')
  const start = meta?.start_date ?? '2020-01-01'

  // Reference data for the filter controls, fetched once.
  useEffect(() => {
    api.meta().then(setMeta, (e) => setError(String(e)))
    api.actors().then(setActors, () => {})
    api.coverage().then(setCoverage, () => {})
    api.stats(new URLSearchParams()).then((s) => setCountryCodes(s.country.map((c) => c.key).filter((k) => k !== 'unknown')), () => {})
    api.attribution(new URLSearchParams()).then((a) => setOriginCodes(a.origins.map((o) => o.key)), () => {})
  }, [])

  const filterKey = JSON.stringify(filters)
  const fp = useMemo(() => filterParams(filters, start), [filterKey, start]) // eslint-disable-line react-hooks/exhaustive-deps

  // CVE-level panel follows only the date range (other filters describe breaches).
  const vulnFrom = fp.get('from') ?? start
  const vulnTo = fp.get('to') ?? ''
  useEffect(() => {
    const p = new URLSearchParams({ from: vulnFrom })
    if (vulnTo) p.set('to', vulnTo)
    const ctl = new AbortController()
    api.vulnSummary(p, ctl.signal).then(setVulns, () => {})
    return () => ctl.abort()
  }, [vulnFrom, vulnTo])

  useEffect(() => {
    const ctl = new AbortController()
    setLoading(true)
    api.stats(fp, ctl.signal).then(
      (s) => {
        setStats(s)
        setError(null)
        setLoading(false)
      },
      (e) => {
        if (!ctl.signal.aborted) {
          setError(String(e))
          setLoading(false)
        }
      },
    )
    return () => ctl.abort()
  }, [fp])

  useEffect(() => {
    const ctl = new AbortController()
    const p = new URLSearchParams(fp)
    p.set('sort', sort)
    p.set('order', order)
    p.set('limit', String(PAGE_SIZE))
    p.set('offset', String(offset))
    api.incidents(p, ctl.signal).then(setPage, (e) => ctl.signal.aborted || setError(String(e)))
    return () => ctl.abort()
  }, [fp, sort, order, offset])

  /** Chart click: toggle that value as the filter. */
  const toggle = useCallback(
    (key: FilterKey) => (value: string) => update({ [key]: filters[key] === value ? null : value }),
    [filters, update],
  )
  const closeDrawer = useCallback(() => update({ incident: null }), [update])

  const t = stats?.totals
  const tax = meta?.taxonomy
  const attribution = useAttribution(fp)
  const scCtx = useSupplyChainContext()
  const tpYears = (stats?.third_party_yearly ?? []).filter((d) => d.year >= '2020')
  const hhsLine = hhsShareLine(scCtx, (filters.from ?? start).slice(0, 4))
  // When the latest year jumps, say whether CISA's curated list jumped with it or only VulnCheck's.
  const [vPrev, vLast] = vulns?.years.slice(-2) ?? []
  const vulnGrowth =
    vPrev && vLast && vLast.total > 1.3 * vPrev.total
      ? ` ${vLast.year} has ${full(vLast.total)} CVEs against ${full(vPrev.total)} in ${vPrev.year}, but CISA KEV went only from ${full(vPrev.cisa)} to ${full(vLast.cisa)}: most of the rise is CVEs listed by VulnCheck alone, so it may reflect VulnCheck listing more rather than more exploitation.`
      : ''
  const uk = useUkBaseRates(fp.get('from') ?? start, fp.get('to') ?? undefined)
  const ukShift = uk ? phishingShift(uk.quarters) : null
  const timingCves = (k: string) => stats?.exploit_timing_cves.find((b) => b.key === k)?.cves ?? 0
  const timing = (k: string) => stats?.exploit_timing.find((b) => b.key === k)?.incidents ?? 0
  const lastSuccess = meta?.runs.map((r) => r.last_success).filter(Boolean).sort().at(-1)

  return (
    <TooltipProvider>
      <Pattern />
      <header className="top">
        <h1>Breachcomber</h1>
        <div className="actions">
          {canExport && meta?.snapshot !== false && (
            <button className="btn" onClick={onExport} disabled={exporting} title="Download the whole dashboard as one self-contained HTML file that works offline">
              {exporting ? 'Exporting…' : 'Export snapshot'}
            </button>
          )}
          <button className="btn" onClick={cycleTheme} title="Cycle theme: auto / light / dark">
            Theme: {theme}
          </button>
        </div>
      </header>
      {snapshot && (
        <div className="snapshot-note">
          <p className="dateline">
            Data last updated {meta?.last_update ? `${meta.last_update.replace('T', ' ').slice(0, 16)} UTC` : 'unknown'} · snapshot
            taken {snapshot.created.replace('T', ' ').slice(0, 16)} UTC
          </p>
          <p>An offline copy of the whole dashboard as it stood then: every filter, search and incident works from this one file.</p>
        </div>
      )}
      <section className="band">
        <div>
          <p>
            Data breaches worldwide since {start.slice(0, 4)}: how attackers got in, whether AI was involved, who they were said to
            be and by whom, and who was hit. Every figure links back to the source that states it.
          </p>
        </div>
      </section>
      <div className="app">
        <FilterBar filters={filters} update={update} meta={meta} actors={actors} countryCodes={countryCodes} originCodes={originCodes} />

        {error && <div className="error">Could not load data: {error}</div>}

        <div className={`kpis ${loading && stats ? 'stale' : ''}`}>
          <div className="tile">
            <div className="label">Incidents</div>
            <div className="value">{t ? full(t.incidents) : '—'}</div>
            <div className="note">{t ? `${full(t.with_records)} with a reported victim count` : ''}</div>
          </div>
          <div className="tile">
            <div className="label">People / records affected</div>
            <div className="value">{t ? compact(t.records_affected) : '—'}</div>
            <div className="note">
              Sum of reported people/account counts (raw data-record counts excluded)
              {t && t.records_scoped ? `; ${full(t.records_scoped)} are single-jurisdiction lower bounds` : ''}
            </div>
          </div>
          <div className="tile">
            <div className="label">Initial access known</div>
            <div className="value">{t ? pct(t.with_initial_access, t.incidents) : '—'}</div>
            <div className="note">
              {t ? `${full(t.with_initial_access)} of ${full(t.incidents)} incidents, as reported by a source` : ''}
              {t && t.with_initial_access_inferred ? ` · ${full(t.with_initial_access_inferred)} more inferred` : ''}
            </div>
          </div>
          <div className="tile">
            <div className="label">Threat actor named</div>
            <div className="value">{t ? pct(t.with_actor, t.incidents) : '—'}</div>
            <div className="note">{t ? `${full(t.with_actor)} incidents attributed` : ''}</div>
          </div>
          <div className="tile">
            <div className="label">AI used in attack</div>
            <div className="value">{t ? full(t.ai_confirmed) : '—'}</div>
            <div className="note">{t ? `confirmed · ${full(t.ai_suspected)} more suspected` : ''}</div>
          </div>
          <div className="tile">
            <div className="label">Reported costs</div>
            <div className="value">{t ? usd(t.cost_usd) : '—'}</div>
            <div className="note">
              {t ? `across ${full(t.with_cost)} incidents with a stated figure` : ''}
              {stats?.cost_kinds.length
                ? `: ${stats.cost_kinds.map((k) => `${COST_KIND[k.key] ?? k.key} ${usd(k.usd)} (${full(k.incidents)})`).join(', ')}`
                : ''}
            </div>
          </div>
        </div>

        <div className="grid">
          <ChartCard
            className="span-12"
            title="Timeline"
            caption={
              <>
                By disclosure date (breach date where disclosure is unknown). Drag on the strip at the bottom to zoom; bars switch
                to weeks, then days, as the window narrows. <strong>Coverage grows over time:</strong> leak-site tracking is sparse in
                early years and our news coverage is recent, so rises partly reflect better tracking. AI involvement is shown as a
                share of disclosed incidents, since leak-site listings never say how an attack was carried out.
              </>
            }
            stale={loading}
            table={timelineTable(stats?.daily ?? [])}
          >
            <Timeline days={stats?.daily ?? []} onApplyRange={(from, to) => update({ from, to })} />
          </ChartCard>

          <ChartCard
            className="span-6"
            title="Initial access"
            caption="How attackers got in, where a source states it. Click a bar to filter."
            stale={loading}
            table={stats ? bucketTable(stats.initial_access, label) : undefined}
          >
            <BarList
              rows={unknownLast(rows(stats?.initial_access ?? [], label, tax?.initial_access))}
              selected={filters.initial_access}
              onSelect={toggle('initial_access')}
            />
            {!!stats?.initial_access_inferred.length && (
              <p className="caption" style={{ marginTop: 8 }}>
                Not counted above — inferred from proxy signals only:{' '}
                {stats.initial_access_inferred.map((b) => `${label(b.key)} ${full(b.incidents)}`).join(', ')}. Mostly HHS OCR
                flags (a business associate held the data; a hacked email account), which hint at a cause without stating
                it. Third-party involvement itself is counted in{' '}
                <a href="#third-party">Third-party &amp; supply-chain involvement</a>.
              </p>
            )}
            <div style={{ marginTop: 14 }}>
              <div className="caption" style={{ marginBottom: 4 }}>
                Vulnerability exploits: 0-day vs n-day
              </div>
              <StackedBar
                segments={[
                  { key: 'zero_day', label: '0-day', value: timing('zero_day'), color: 'var(--series-2)' },
                  { key: 'zero_day_campaign', label: '0-day by campaign window', value: timing('zero_day_campaign'), color: 'var(--series-4)' },
                  { key: 'n_day', label: 'n-day', value: timing('n_day'), color: 'var(--series-1)' },
                  { key: 'unknown', label: 'Timing unknown', value: timing('unknown'), color: 'var(--deemph)' },
                ]}
              />
              <p className="caption" style={{ marginTop: 6 }}>
                Distinct CVEs:{' '}
                {['zero_day', 'zero_day_campaign', 'n_day', 'unknown']
                  .map((k) => `${k === 'unknown' ? 'timing unknown' : k === 'zero_day_campaign' ? '0-day by campaign window' : label(k)} ${full(timingCves(k))}`)
                  .join(', ')}
                . 0-day / n-day: the victim's own breach date (from state AG filings, VERIS, the CVE's record) falls wholly before or
                after the fix. "By campaign window": no usable victim date, but the campaign's whole mass-exploitation wave preceded
                any patch (e.g. MOVEit, 27–31 May 2023), so its victims were hit before a fix existed. Leak-site posting dates are
                not breach dates and aren't used. One mass campaign can account for hundreds of victims; filter by campaign to
                see the rest.
              </p>
            </div>
          </ChartCard>

          <ChartCard
            className="span-6"
            title="Top threat actors"
            caption="Incidents attributed to each named group (an incident can name several)"
            stale={loading}
            table={stats ? bucketTable(stats.threat_actors, (k) => k) : undefined}
          >
            <BarList rows={rows(stats?.threat_actors ?? [], (k) => k)} selected={filters.actor} onSelect={toggle('actor')} maxRows={15} />
          </ChartCard>

          <ChartCard
            id="uk-base-rates"
            className="span-12"
            title="UK base rates: cyber breach reports to the ICO by type"
            caption={
              <>
                Every personal-data breach report UK organisations made to the ICO that it classed as a cyber incident,
                as shares of each quarter. Aggregate and anonymous (no named organisations), so it isn't part of the
                incident counts above; use it as a base rate for the reported initial-access mix.
                {ukShift &&
                  ` Phishing was ${Math.round(ukShift.first * 100)}% of cyber reports in the first four quarters shown and ${Math.round(ukShift.last * 100)}% in the last four.`}{' '}
                The ICO has moved most "unauthorised access" reports out of the cyber category since 2019, which lifts
                the other shares. Source:{' '}
                <a href="https://ico.org.uk/action-weve-taken/complaints-and-concerns-data-sets/data-security-incident-trends/" target="_blank" rel="noreferrer">
                  ICO data security incident trends
                </a>{' '}
                (Open Government Licence v3.0), as also charted by{' '}
                <a href="https://epoch.ai/data/uk-data-breaches" target="_blank" rel="noreferrer">
                  Epoch AI
                </a>
                .
              </>
            }
            table={
              uk
                ? {
                    columns: [
                      { key: 'q', label: 'Quarter' },
                      { key: 'all', label: 'All reports', num: true },
                      { key: 'cyber', label: 'Cyber', num: true },
                      ...UK_SEGMENTS.map((s) => ({ key: s.key, label: s.label, num: true })),
                    ],
                    rows: uk.quarters.map((q) => ({
                      q: q.quarter.replace('-', ' '),
                      all: full(q.all),
                      cyber: full(q.cyber),
                      ...Object.fromEntries(UK_SEGMENTS.map((s) => [s.key, `${full(q[s.key])} (${sharePct(q[s.key], q.cyber)})`])),
                    })),
                  }
                : undefined
            }
          >
            {uk ? <UkShareColumns quarters={uk.quarters} /> : <div className="empty">Loading…</div>}
          </ChartCard>

          <ChartCard
            className="span-12"
            id="third-party"
            title="Third-party & supply-chain involvement"
            caption={
              <>
                Incidents where a vendor, business associate, IT/SaaS provider or software supply chain figured in the breach, as
                a source states it (HHS's business-associate flag, VERIS coding, text, LLM) or as implied by membership in a
                tagged mass campaign. Shares are over incidents from sources that can report it ({full(t?.third_party_eligible ?? 0)}{' '}
                incidents); leak-site and state-AG listings can't. A few mass campaigns (MOVEit) add hundreds of incidents in one
                year, so they are shown separately.{' '}
                <button className="link" onClick={() => update({ campaign: filters.campaign === 'none' ? null : 'none' })}>
                  {filters.campaign === 'none' ? 'Include tagged campaigns' : 'Exclude tagged campaigns'}
                </button>
              </>
            }
            stale={loading}
            table={{
              columns: [
                { key: 'y', label: 'Year' },
                { key: 'e', label: 'Eligible incidents', num: true },
                { key: 'tp', label: 'Third-party', num: true },
                { key: 'c', label: 'In campaigns', num: true },
                { key: 's', label: 'Share outside campaigns', num: true },
                { key: 'v', label: 'Vendor breached', num: true },
                { key: 'sw', label: 'Software supply chain', num: true },
                { key: 'm', label: 'MSP/IT/SaaS', num: true },
                { key: 'x', label: 'Mass 3rd-party software exploit', num: true },
                { key: 'u', label: 'Kind not stated', num: true },
              ],
              rows: tpYears.map((d) => ({
                y: d.year,
                e: full(d.eligible),
                tp: full(d.third_party),
                c: full(d.in_campaign),
                s: `${shareOutsideCampaigns(d)}%`,
                v: full(d.vendor_breach),
                sw: full(d.software_supply_chain),
                m: full(d.msp_it_provider),
                x: full(d.third_party_software),
                u: full(d.unspecified),
              })),
            }}
          >
            <p className="summary-line">
              {t ? `${full(t.with_third_party)} incidents with third-party involvement: ${pct(t.with_third_party, t.third_party_eligible)} of the ${full(t.third_party_eligible)} incidents from sources that can report it.` : ''}
              {scCtx?.campaigns.some((c) => c.incidents) &&
                ` Tagged campaigns: ${scCtx.campaigns.filter((c) => c.incidents).map((c) => `${c.name} ${full(c.incidents)}`).join(', ')}.`}
            </p>
            <div className="split">
              <div>
                <div className="caption">Incidents per year</div>
                <ThirdPartyColumns data={tpYears} />
              </div>
              <div>
                <div className="caption">Share of eligible incidents with third-party involvement</div>
                <ShareLines
                  lines={[
                    {
                      key: 'ours',
                      label: 'This dashboard, outside tagged campaigns',
                      color: 'var(--series-1)',
                      points: tpYears.filter((d) => d.eligible - d.eligible_in_campaign > 0).map((d) => ({ year: d.year, value: shareOutsideCampaigns(d) })),
                    },
                    ...(hhsLine ? [hhsLine] : []),
                  ]}
                />
              </div>
            </div>
            <div className="caption" style={{ margin: '12px 0 4px' }}>
              Kind of involvement (click to filter)
            </div>
            <BarList rows={rows(stats?.third_party ?? [], label, tax?.third_party)} selected={filters.third_party} onSelect={toggle('third_party')} />
            <div className="caption" style={{ margin: '12px 0 4px' }}>
              Corroborating published series. Each source counts differently (ITRC counts each third-party compromise once; package
              counts are dominated by automated spam in 2025), so compare trends within a row, not across rows.
            </div>
            {scCtx && <ContextTable ctx={scCtx} from={filters.from ?? start} />}
          </ChartCard>

          <ChartCard
            className="span-6"
            title="Where breaches happened"
            caption="Incidents by victim country. Click a country to filter."
            stale={loading}
            table={stats ? bucketTable(stats.country, countryName) : undefined}
          >
            <WorldMap data={stats?.country ?? []} selected={filters.country} onSelect={toggle('country')} />
          </ChartCard>
          <ChartCard
            className="span-6"
            title="Where attackers are attributed to"
            caption={
              <>
                Country the attackers are attributed to, by the incident's own sources or by the named group's attribution.
                Attribution is a claim; see who made these claims below. Click a country to filter.
              </>
            }
            stale={loading}
            table={
              attribution
                ? {
                    columns: [
                      { key: 'c', label: 'Attributed to' },
                      { key: 'n', label: 'Incidents', num: true },
                      { key: 's', label: 'State-backed', num: true },
                      { key: 'x', label: 'Contested', num: true },
                    ],
                    rows: attribution.origins.map((o) => ({ c: countryName(o.key), n: full(o.incidents), s: full(o.state_backed), x: full(o.contested) })),
                  }
                : undefined
            }
          >
            <WorldMap
              data={(attribution?.origins ?? []).map((o) => ({ key: o.key, incidents: o.incidents, records: null }))}
              selected={filters.origin}
              onSelect={toggle('origin')}
              ramp="seqb"
              ariaLabel="Incidents by attributed attacker country (choropleth)"
              extra={(code) => {
                const o = attribution?.origins.find((x) => x.key === code)
                return o ? [{ value: full(o.state_backed), label: 'by state-backed groups' }, { value: full(o.contested), label: 'contested' }] : []
              }}
            />
            {attribution && (
              <div className="legend muted">
                {full(attribution.totals.incidents - attribution.totals.attributed)} incidents have no attributed origin (not shown)
              </div>
            )}
          </ChartCard>

          <ChartCard
            className="span-12"
            id="attribution"
            title="Attacker origin → victim"
            caption={
              <>
                Each arc joins the country attackers are attributed to with the victim's country. Most attributions come from a few
                governments and Western security vendors, and some groups are attributed only by the community databases; the
                panel on the right shows who stands behind these claims, so read the map with that mix in mind. Click an arc to filter.{' '}
                <button
                  className="link"
                  onClick={() => update({ state: filters.state === 'state_sponsored,state_affiliated' ? null : 'state_sponsored,state_affiliated' })}
                >
                  {filters.state === 'state_sponsored,state_affiliated' ? 'Show all groups' : 'State-backed groups only'}
                </button>
              </>
            }
            stale={loading}
            table={
              attribution
                ? {
                    columns: [
                      { key: 'o', label: 'Attributed to' },
                      { key: 'v', label: 'Victim country' },
                      { key: 'n', label: 'Incidents', num: true },
                      { key: 's', label: 'State-backed', num: true },
                    ],
                    rows: attribution.flows.map((f) => ({ o: countryName(f.origin), v: countryName(f.victim), n: full(f.incidents), s: full(f.state_backed) })),
                  }
                : undefined
            }
          >
            {attribution ? (
              <>
                <div className="split wide-left">
                  <FlowMap flows={attribution.flows} onSelect={(origin, victim) => update({ origin, country: victim })} />
                  <AttributorBreakdown data={attribution} />
                </div>
                <div className="panel-title" style={{ marginTop: 18 }}>
                  Who reports it: news outlets carrying attribution claims, by ownership
                </div>
                <p className="caption" style={{ marginTop: 0 }}>
                  For incidents attributed by their own news coverage, the outlets that carried the claim. An outlet's language
                  says little about its perspective: much Chinese- and Persian-language coverage comes from exile or
                  foreign-funded media, so read each row's mix before treating it as a national view. Hover a segment for the
                  outlets' home countries.
                </p>
                <ReportingMix data={attribution} />
              </>
            ) : (
              <div className="empty">Loading…</div>
            )}
          </ChartCard>

          <ChartCard
            className="span-4"
            title="AI involvement"
            caption="Whether AI tools or agents were reported in mounting the attack"
            stale={loading}
            table={stats ? bucketTable(stats.ai_involvement, label) : undefined}
          >
            <BarList
              rows={rows(
                ['confirmed', 'suspected', 'none_reported'].map(
                  (k) => stats?.ai_involvement.find((b) => b.key === k) ?? { key: k, incidents: 0, records: null },
                ),
                label,
                tax?.ai_involvement,
              )}
              selected={filters.ai}
              onSelect={toggle('ai')}
            />
          </ChartCard>
          <ChartCard className="span-4" title="Attack type" stale={loading} table={stats ? bucketTable(stats.attack_type, label) : undefined}>
            <BarList
              rows={unknownLast(rows(stats?.attack_type ?? [], label, tax?.attack_type))}
              selected={filters.attack_type}
              onSelect={toggle('attack_type')}
            />
          </ChartCard>
          <ChartCard
            className="span-4"
            title="Attacker's link to a state"
            caption="As attributors describe the group. Click to filter."
            stale={loading}
            table={stats ? bucketTable(stats.state_link, (k) => (k === 'unknown' ? 'Not attributed' : label(k))) : undefined}
          >
            <BarList
              rows={unknownLast(rows(stats?.state_link ?? [], (k) => (k === 'unknown' ? 'Not attributed' : label(k)), tax?.state_link))}
              selected={filters.state}
              onSelect={toggle('state')}
            />
          </ChartCard>

          <ChartCard
            className="span-12"
            id="ai-usage"
            title="How AI was used"
            caption={
              <>
                For AI-involved incidents: how autonomous the attack was, what the AI did, and which tools were named, as sources state
                them. The hackingincidents.ai ledger codes each operation's autonomy and AI role itself; incidents get these from that
                coding and from reading their articles. Small numbers: a single report moves these bars.
              </>
            }
            stale={loading}
          >
            <AiUsage
              from={fp.get('from') ?? start}
              to={fp.get('to') ?? undefined}
              incidents={{ autonomy: stats?.ai_autonomy ?? [], roles: stats?.ai_roles ?? [], tools: stats?.ai_tools ?? [] }}
              describe={{ autonomy: tax?.ai_autonomy, role: tax?.ai_role }}
              filters={filters}
              toggle={toggle}
            />
          </ChartCard>
          <ChartCard
            className="span-12"
            title="Sector"
            stale={loading}
            table={stats ? bucketTable(stats.sector, label) : undefined}
          >
            <BarList rows={unknownLast(rows(stats?.sector ?? [], label))} selected={filters.sector} onSelect={toggle('sector')} maxRows={16} />
          </ChartCard>
          <ChartCard
            className="span-12"
            title="AI-involved operations"
            caption={
              <>
                From the <a href="https://hackingincidents.ai/" target="_blank" rel="noreferrer">hackingincidents.ai</a> ledger, graded by
                its evidence. Most entries are campaigns against many targets, so they are listed here rather than counted as
                incidents; entries that name a victim also feed that incident's AI field.
              </>
            }
          >
            <AiOperations from={fp.get('from') ?? start} to={fp.get('to') ?? undefined} onOpen={(id) => update({ incident: id })} />
          </ChartCard>
          <ChartCard
            className="span-12"
            title="Exploited vulnerabilities: zero-day vs n-day"
            caption={
              <>
                <strong>CVE-level, not the breaches on this dashboard:</strong> every vulnerability with public evidence of
                exploitation anywhere (CISA KEV, VulnCheck KEV) plus Project Zero's in-the-wild 0-day list, by year of first
                public exploitation evidence. 0-day = in Project Zero's list, or exploitation evidence by the CVE's
                publication (+3 days). Retroactively assigned CVEs and missing dates count as unknown.
                {vulns?.catalogs.vulncheck_kev
                  ? ` Catalogs: CISA KEV ${full(vulns.catalogs.cisa_kev ?? 0)}, VulnCheck KEV ${full(vulns.catalogs.vulncheck_kev)}, Project Zero ${full(vulns.catalogs.p0_itw ?? 0)}.`
                  : ''}
                {vulnGrowth}
              </>
            }
            table={
              vulns
                ? {
                    columns: [
                      { key: 'y', label: 'Year' },
                      { key: 'z', label: '0-day', num: true },
                      { key: 'n', label: 'n-day', num: true },
                      { key: 'u', label: 'Unknown', num: true },
                      { key: 's', label: '0-day share (known)', num: true },
                      { key: 'p', label: 'In Project Zero list', num: true },
                      { key: 'c', label: 'In CISA KEV', num: true },
                      { key: 'd', label: 'Median days to exploitation (n-day)', num: true },
                      { key: 'x', label: 'Median days to public exploit', num: true },
                    ],
                    rows: vulns.years.map((v) => ({
                      y: v.year,
                      z: full(v.zero_day),
                      n: full(v.n_day),
                      u: full(v.unknown),
                      s: v.zero_day + v.n_day ? `${Math.round((100 * v.zero_day) / (v.zero_day + v.n_day))}%` : '—',
                      p: full(v.p0),
                      c: full(v.cisa),
                      d: v.median_days_to_exploit ?? '—',
                      x: v.median_days_to_public_exploit ?? '—',
                    })),
                  }
                : undefined
            }
          >
            {vulns?.years.length ? (
              <>
                <VulnYearColumns data={vulns.years} />
                <div className="caption" style={{ margin: '14px 0 4px', fontSize: 12 }}>
                  n-days: median days from CVE publication to first public exploitation evidence (by year of that evidence;
                  old CVEs first exploited late pull the median up)
                </div>
                <VulnLagLine data={vulns.years} />
              </>
            ) : (
              <div className="empty">No vulnerability data yet (run `breachcomber vulns`)</div>
            )}
          </ChartCard>
          <ChartCard
            className="span-12"
            title="Source coverage by year"
            caption="Records each source contributed per year (by breach date, else report date). Compare trends within a source, or across recent years; early years are thinly covered by some sources."
          >
            <CoverageTable rows={coverage} />
          </ChartCard>
          <ChartCard className="span-12" title="Incidents" caption="Click a row for details and the source of every field">
            <IncidentsTable
              page={page}
              sort={sort}
              order={order}
              onSort={(s, o) => update({ sort: s, order: o, page: null }, false)}
              onPage={(off) => update({ page: off ? String(off / PAGE_SIZE) : null }, false)}
              onOpen={(id) => update({ incident: id })}
            />
          </ChartCard>
        </div>

        <footer>
          <div>
            Breach data includes <a href="https://haveibeenpwned.com" target="_blank" rel="noreferrer">Have I Been Pwned</a> (CC BY 4.0);
            leak-site claims — Source: <a href="https://ransomware.live" target="_blank" rel="noreferrer">Ransomware.live</a> (non-commercial
            use); <a href="https://github.com/vz-risk/VCDB" target="_blank" rel="noreferrer">VERIS Community Database</a> (CC BY-SA 4.0,
            adapted); US state AG and consumer-protection breach portals (CA, DE, IA, IN, MA, MD, ME, MT, NH, OR, RI, SC, TX, VT, WA; WA via
            the Washington State Attorney General's Office Consumer Protection Division) and HHS OCR; SEC EDGAR; SEC Item 1.05 data:{' '}
            <a href="https://theuptimereport.com/sec-cybersecurity-incident-disclosures-8k-item-105/" target="_blank" rel="noreferrer">The Uptime Report</a>{' '}
            (CC BY 4.0); UK ICO enforcement notices and ICO data security incident trends (contains public sector information licensed
            under the <a href="https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/" target="_blank" rel="noreferrer">Open
            Government Licence v3.0</a>); CourtListener/RECAP (Free Law Project). Brazilian listed-company filings: Fonte: CVM –
            dados.cvm.gov.br (ODbL 1.0). Taiwanese material announcements: 臺灣證券交易所 and 證券櫃檯買賣中心 OpenAPI (TWSE and TPEx), under
            the Open Government Data License, version 1.0 (政府資料開放授權條款－第1版). News via{' '}
            <a href="https://www.gdeltproject.org/" target="_blank" rel="noreferrer">The GDELT Project</a> and outlet RSS feeds (each item
            links its publisher); AI operations: hackingincidents.ai, Unsupervised Learning (MIT). Vulnerabilities: CISA KEV, VulnCheck KEV,
            Google Project Zero "0day In the Wild", CVE® List (MITRE). Actors: MISP galaxy. Supply-chain context: OpenSSF
            malicious-packages, ITRC, Verizon DBIR, Sonatype (figures linked in place).
          </div>
          <div>
            {meta?.last_update ? `Incidents last rebuilt ${meta.last_update.replace('T', ' ').slice(0, 16)} UTC` : 'No data yet'}
            {lastSuccess ? ` · last successful source run ${lastSuccess.replace('T', ' ').slice(0, 16)} UTC` : ''}
            {meta?.sources.length ? ` · ${meta.sources.map((s) => `${sourceLabel(s.source)} (${full(s.records)})`).join(', ')}` : ''}
          </div>
          {meta?.runs.some((r) => r.last_status && !['ok', 'success'].includes(r.last_status)) && (
            <div>
              Failing sources: {meta.runs.filter((r) => r.last_status && !['ok', 'success'].includes(r.last_status)).map((r) => r.task).join(', ')}
            </div>
          )}
        </footer>
      </div>
      {incident && <IncidentDrawer id={incident} onClose={closeDrawer} />}
    </TooltipProvider>
  )
}
