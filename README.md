# Breachcomber

Aggregates and monitors data breaches worldwide since 2020: how attackers got
in, whether AI was involved, who did it, how many people were affected, what it
cost, and where it happened.

## How it works

```
sources ──fetch──▶ source_records ──extract──▶ facts ──resolve──▶ incidents ──▶ API + dashboard
 (raw, as published)          (one claim each, with      (records clustered
                               method, confidence,        into one breach, facts
                               evidence quote)            reconciled per field)
```

* **Sources** (`src/breachcomber/sources/`) fetch items and state only what their
  structured fields say (e.g. ransomware.live names the group; WA AG records the
  attack type and resident count).
* **Rules** (`enrich/rules.py`) read narrative text (news, HIBP write-ups, filings)
  for access vectors, CVEs, counts, costs and AI mentions, conservatively.
* **Actors** (`enrich/actors.py`) canonicalize names using ransomware.live and MISP
  galaxies (`lockbit3`, `LockBit 3.0` → `LockBit`).
* **CVE intel** (`enrich/cve.py`, VulnCheck) classifies exploited CVEs as zero-day
  or n-day from publication vs. first-exploitation dates and the incident date.
* **LLM** (`enrich/llm.py`, optional) reads narrative records the rules can't
  handle well and emits ordinary facts with quoted evidence.
* **Attribution** (`attribution.py`) keeps every attribution as a claim with its
  attributor, the attributor's country and type: actor-level claims from
  `reference/actor_attribution.csv` (governments, vendors and press across several
  countries and languages) with the MISP galaxy as fallback, and incident-level
  claims from each incident's own sources.
* **Exploitation windows** (`enrich/windows.py`, `reference/exploitation_windows.csv`)
  date mass-exploitation campaigns, so campaign victims can be classified 0-day or
  n-day from their own breach dates.
* **Resolve** (`resolve.py`) clusters records by normalized org name / domain
  within a 270-day window, attaches news articles, and reconciles facts
  (noisy-OR per value; widest-scope counts win; every value traceable).

Every number on the dashboard links back to the facts and sources behind it.

## Sources

| Source | What it gives | Key |
|---|---|---|
| ransomware.live | Leak-site victims since 2020, group, country, sector | none |
| Have I Been Pwned | Breaches with surfaced data, account counts, data classes | none (CC BY 4.0) |
| California AG | Every breach notified to CA residents | none |
| Washington AG | Notifications with attack type and resident counts | none |
| Montana DOJ | Notifications since 2015: breach start/end, Montanans affected, notice letter text | none |
| Indiana AG | Yearly reports: breach date, Indiana and total affected | none |
| Delaware DOJ | Notifications since 2021: breach dates, residents affected, notice letter text | none |
| Iowa AG | Notices for breaches affecting >500 Iowans, with letter text (breach window parsed from it) | none |
| Vermont AG | Notice letters Sept 2022–Apr 2026 (breach window parsed from text), then a summary table with counts | none |
| HHS OCR | US healthcare breaches ≥500 people, individuals affected | none |
| VCDB (VERIS) | Hand-coded incidents with actions, actors, impact | none |
| News RSS | Ongoing coverage (DataBreaches.net, The Record, etc.) | none |
| News RSS, outside the US/UK | About 90 feeds from inside other countries, keyword-filtered per language (zh, ar, fa, ru, tr, pt, es, id, vi, ko, ja): state media (Global Times, CGTN, China News Service; TASS, RIA, RT; IRNA, Mehr, Tehran Times; Anadolu, TRT; Al Arabiya, Al Jazeera; VnExpress, Antara), local press (Kommersant, Interfax, Izvestia, Asharq Al-Awsat, Al-Manar, The Hindu, Dawn, Detik, Rappler, Yonhap, TechCabal, ITWeb, G1, Infobae, Clarín, ...), security press (Anquanke, 4hou, SecurityLab, Habr, Siber Bülten, DailySecu, ScanNetSecurity, Security NEXT, Segu-Info) and vendors (NSFOCUS, Netlab 360, ThreatBook, Tencent; Kaspersky, Positive Technologies, BI.ZONE, F6, Solar via Habr; AhnLab ASEC). Every record carries `outlet_country` and `outlet_affiliation` (state, public, independent, exile, foreign_funded, vendor, cert); list and rejected outlets in `sources/news_rss.py` | none |
| GDELT DOC 2.0 | Historical news (2020–) by calendar quarter: state-attributed operations (English phrase sets per attributed state or small group of states: Israel, US/UK, Russia, China, Iran/North Korea, Ukraine/Belarus/India/Pakistan, Vietnam/Turkey/UAE/Hamas/Hezbollah/Sudan; same cap each), AI-assisted attacks, and Chinese, Arabic, Persian and Russian reporting via GDELT's translingual search; article text fetched per robots.txt; each article tagged with its outlet's country and affiliation from the domain table in `sources/outlets.py`. The API admits about one request in two minutes, so the backfill spreads over runs (`BREACHCOMBER_GDELT_REQUESTS` calls per run, default 40; settled quarters cached in `data/cache/gdelt`). Query list in `sources/gdelt.py` | none |
| hackingincidents.ai | Graded ledger of AI-involved attacks (mostly campaigns) | none |
| SEC 8-K Item 1.05 | Material cybersecurity incident filings | contact email (`BREACHCOMBER_CONTACT`) |
| VulnCheck | KEV + NVD for zero-day/n-day timing | `.api-keys/vulncheck-token` |
| Anthropic | Optional LLM extraction | `ant auth login` profile, or `.api-keys/anthropic-api-key` |

Keys are read from environment variables or one-per-file in `.api-keys/` (git-ignored).

Not ingested: Maine AG, Massachusetts OCABR and New Hampshire DOJ refuse non-browser
clients (403), Oregon DOJ's robots.txt disallows crawling, and Texas AG serves its list only
through a session-token API call (not automated here).

## Usage

```sh
uv sync --extra llm          # --extra llm only if you'll use the LLM pass
uv run breachcomber update    # first run backfills from 2020; later runs are incremental
uv run breachcomber status
uv run breachcomber serve     # http://127.0.0.1:8000
```

Other commands: `extract --force` (re-run rules after changing them), `resolve`,
`actors`, `cves`, `llm --budget N [--source S]`.

### Models

Narrative extraction defaults to **DeepSeek** (`deepseek-flash`, key in
`.api-keys/deepseek-api-key`), using the same prompt and schema as the Anthropic
pass. **Anthropic (Opus)** is the fallback for records DeepSeek fails on (about 2%)
or when DeepSeek is unavailable. Measured against stored Opus labels, DeepSeek agrees
94–100% on victims, actors, counts and AI involvement, and 88% on news access vectors,
at about 1/47 of the cost. A local model (llama-server, `BREACHCOMBER_LOCAL_LLM_URL`,
default `http://127.0.0.1:8080/v1` / `bonsai`) has a client in
`enrich/local_llm.py` but isn't in the pipeline: it over-grades AI involvement, and
as a triage gate it would save almost nothing at DeepSeek prices. Re-run the
comparisons with `scripts/eval_deepseek.py` and `scripts/eval_local_llm.py`.

### LLM spend

Every LLM run records its tokens and cost per model in the `llm_usage` table. Each
provider stops before its lifetime spend reaches its cap: `BREACHCOMBER_LLM_BUDGET_USD`
for Anthropic (default $50) and `BREACHCOMBER_DEEPSEEK_BUDGET_USD` (default $50). Check it with
`sqlite3 data/breachcomber.db "select sum(cost_usd) from llm_usage"`.

### Scheduling

```sh
cp deploy/*.service deploy/*.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now breachcomber-update.timer breachcomber-web.service
```

## Configuration

Everything is set in `breachcomber.toml` (commented; safe to commit). API keys are
referenced by file path, so the config holds no secrets:

```toml
[keys]
deepseek_file = ".api-keys/deepseek-api-key"   # a file holding just the key
```

Put each key in `.api-keys/` (git-ignored) under the name the config gives. Any
setting can be overridden by the environment variable noted next to it. Check
what's in effect, with keys masked:

```sh
uv run breachcomber config
```

## Deploying with Docker

`docker compose` runs four containers from one image:

| Service | What it does |
|---|---|
| `init` | On first start, builds `data/breachcomber.db` from the committed `snapshot/`, then exits |
| `web` | The dashboard and read-only JSON API: no API keys, read-only database connection, read-only filesystem |
| `updater` | `breachcomber schedule`: an update every `[schedule] update_interval_hours` |
| `caddy` | Optional (`--profile caddy`): the public front door on 80/443 with automatic Let's Encrypt HTTPS, for servers that don't already run a web server |

On the server:

```sh
git clone <your remote> breachcomber && cd breachcomber
$EDITOR breachcomber.toml          # [server] domain, budgets, schedule
mkdir -p .api-keys && chmod 700 .api-keys
echo -n 'sk-...' > .api-keys/deepseek-api-key   # and the others you use
chmod 600 .api-keys/*
docker compose up -d --build     # add --profile caddy on a bare server (below)
docker compose logs -f init updater
```

**Behind a web server you already run** (the default): the dashboard listens on
`127.0.0.1:8000` (set `BREACHCOMBER_PORT` in `.env` to change it). Proxy your site to
it, e.g. for nginx with certbot:

```nginx
server {
    server_name breachcomber.example.org;
    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        add_header Strict-Transport-Security "max-age=31536000" always;
    }
    location ~ ^/(docs|redoc|openapi\.json) { return 404; }
    listen 443 ssl;  # certbot fills in the certificate lines
}
```

**On a bare server**, let Caddy take ports 80/443 and get the certificate itself:
`docker compose --profile caddy up -d --build`. Point the domain's DNS at the server
and open ports 80 and 443 first.

**The database ships with the repo.** `snapshot/` holds every table as JSON Lines
(chunked, sorted by row id, so git stores small diffs), including the LLM spend
ledger, which keeps the spend caps meaningful on the new machine. `init` rebuilds
the database from it once; after that, `data/` is the live copy. To refresh the
snapshot from a machine with newer data:

```sh
uv run breachcomber db export      # rewrites snapshot/
git add snapshot && git commit -m "Update data snapshot"
```

To rebuild a server's database from a newer snapshot, stop the stack, move
`data/breachcomber.db` aside, and start it again.

**Operations.**

* `docker compose exec updater breachcomber status` shows record counts and the last run per source.
* `docker compose exec updater breachcomber update --source <name>` runs one source now.
* `git pull && docker compose up -d --build` deploys new code.
* Back up `data/breachcomber.db` with `sqlite3 ... ".backup ..."`, not a plain file copy.

**Hardening in place.** The web container holds no keys, opens the database
read-only, runs as a non-root user on a read-only filesystem with all capabilities
dropped, and caches the expensive statistics endpoints (with a cap on concurrent
scans). The updater refuses to fetch non-public addresses (localhost, private
networks, cloud metadata), including on redirects, and caps response sizes.
LLM-extracted facts are kept only if their verbatim evidence appears in the source.

**Before going public, check the sources' terms.** The dashboard republishes
structured facts and short quotes, never full articles or letters, but some sources
set conditions: Have I Been Pwned and The Uptime Report are CC BY 4.0 and ICO data is
OGL v3.0 (all credited in the footer); ransomware.live asks for attribution; leak-site
listings are criminals' claims, shown as such. Note that `snapshot/` contains the
fetched article and letter text, so keep the repository private unless you strip
those bodies first.

## Offline snapshot

**Export snapshot** in the dashboard's header downloads the whole site as one HTML file
(about 5 MB) that works from disk with no server: every filter, search, sort and incident
detail, as of the export. It is for passing around internally; `[server] public = true`
turns the button and its data endpoints off, since the file holds every incident,
including the ransomware.live claims, whose terms don't allow redistributing the dataset.

How it fits in 5 MB: the page doesn't carry saved responses but the data itself, as two
compressed packs (`src/breachcomber/offline.py`), and answers the dashboard's API calls
in the browser (`web/src/snapshot/engine.ts`). The packs hold only what the pages show
(no article or letter text), one array per column, with repeats and anything that can be
recomputed left out. The first export after the data changes takes about 12 seconds
while the server builds the packs; they are then cached in `data/snapshot-cache/`.

The engine mirrors `api.py` by hand. After changing either, check they still agree,
against a running server:

```sh
cd web && npm run parity -- http://127.0.0.1:8000
```

## Exploited vulnerabilities: zero-day vs n-day (CVE level)

Breach reports name CVEs mostly for famous campaigns, so zero-day vs n-day is also
measured per vulnerability (`breachcomber vulns`, run by `update`; `src/breachcomber/vulns.py`):

* **Exploited CVEs** come from CISA KEV plus VulnCheck KEV (full export via the backup
  endpoint), and **zero-days** from Project Zero's "0day In the Wild" sheet (All tab).
  Publication dates come from CVE List V5 (`datePublished`, fetched once per CVE).
* A CVE counts as a **0-day** if Project Zero lists it, or if public exploitation
  evidence (VulnCheck evidence or a KEV listing) is dated by publication + 3 days.
  It's an **n-day** if the first evidence came later. Retroactively assigned CVEs
  (published 2+ years after their ID year) with early evidence count as unknown.
* Caveats: KEV covers only exploitation that was publicly reported, and evidence
  dates are when evidence was published, not when exploitation started (this biases
  toward n-day). Project Zero dates are patch dates. VulnCheck KEV has grown fast,
  so recent years hold more CVEs.

## Caveats

* Leak-site listings are criminals' claims; groups flagged unreliable by
  ransomware.live get low confidence.
* State AG counts cover only that state's residents (shown as e.g. `US-WA`), except
  Indiana's total-affected column (`global`); HIBP
  counts are email addresses (`accounts`), not people.
* VCDB's counts are data records (rows), not people, and are kept out of people totals.
* Reported costs are rare in public sources; the dashboard shows only figures a
  source states (reported cost, ransom, fine), never modeled estimates. A few
  crypto heists dominate the total.
* **Initial access** is counted only where a source states it ("reported"). Proxy
  signals, such as HHS's business-associate flag, are kept apart as "inferred".
* **Zero-day vs n-day** per incident comes from (a) the CVE's publication and
  first-exploitation dates against the incident date, or (b) a mass campaign's
  documented exploitation window against the victim's own breach date (state AG
  filings, VERIS; never leak-site posting dates). Where a campaign's whole wave
  preceded any patch, undated victims are labelled "0-day by campaign window" and
  shown separately. Month- or year-only dates that straddle the cutoff give "unknown".
* **AI involvement** is graded (confirmed / suspected) and, where reported, broken
  down by autonomy (centaur: human-led, AI-assisted; agent-led; autonomous; rogue
  agent with no human attacker), by what the AI did, and by named tools. The
  hackingincidents.ai ledger's operations are campaign-level, so they're shown
  beside incidents rather than counted as incidents. AI share is computed over
  disclosed incidents (leak-site listings never say how an attack was done), and
  our news coverage is recent, so the trend is not yet comparable across years.
* **Attribution** is a claim, not an observation. Most claims on file come from a
  few governments and Western vendors, and from community databases (MISP, VERIS)
  that often derive a group's country from its name. The dashboard shows who made
  each claim and their country, marks incidents where attributors disagree as
  contested, and separates state links stated by a government ("official") from
  those resting on one or several non-government attributors.
* **Coverage grows over time**, especially for leak sites, so trends across years
  partly reflect better tracking. The dashboard splits leak-site-only incidents from
  disclosed ones and shows per-source coverage.

## Third-party & supply-chain involvement

Incidents carry `third_party` (kind), `third_party_basis` and `campaign`:

* **Kinds:** `vendor_breach` (a vendor or business associate holding the data was
  breached), `software_supply_chain` (a malicious package, update, installer, CI or
  extension), `msp_it_provider` (access through an MSP, IT or SaaS provider),
  `third_party_software` (mass exploitation of widely deployed products such as MOVEit),
  and `unspecified`.
* **Basis:** `reported` means a source states it: HHS OCR's business-associate flag,
  VERIS coding, text rules or the LLM. `campaign` means only membership in a tagged
  mass campaign implies it.
* **Campaigns:** `supplychain.CAMPAIGNS` tags Blackbaud, MOVEit, Change Healthcare,
  Snowflake, Salesloft Drift, Oracle EBS and others, by CVE or by text within a date
  window. The dashboard shows how much of each year comes from them.
* **Shares** are computed over incidents from sources that can report third-party
  involvement. Leak-site and state-AG listings can't.

Corroborating series live in the `context_series` table. Rebuild them with
`python -m breachcomber.supplychain`. They are:

* HHS OCR business-associate counts and shares for every year on file, from the
  cached CSVs.
* OpenSSF malicious-package reports by MAL-id year and ecosystem. This uses a blobless
  git clone, about 30 MB.
* `reference/supply_chain_figures.csv`: ITRC, Verizon DBIR and Sonatype figures, each
  quoted from its page, with URL and date read.

## Data licences and attribution

Every source's licence, required credit and restrictions are listed in
[reference/ATTRIBUTIONS.md](reference/ATTRIBUTIONS.md); the dashboard footer carries the required credits.
Points that constrain how Breachcomber can be shared:

* VCDB is CC BY-SA 4.0: records adapted from it that are shared publicly must carry CC BY-SA 4.0
  and say they were modified.
* CVM filings are ODbL 1.0: a database built from them that is shared publicly must be offered
  under ODbL.
* ransomware.live's terms forbid redistributing its data "as if via an API" and commercial use, and
  require a "Source: Ransomware.live" credit with a link wherever its data is shown.
* `snapshot/` holds full article and notice-letter text and raw ransomware.live records. Keep the
  repository private, or strip `body` and the ransomware.live payloads before publishing it.

## Manual state lists

Texas, Maine, Oregon and Rhode Island publish breach notices but forbid or block automated
access, so Breachcomber imports files a person exports from a browser into
`data/manual/<source>/`. Keep older files (repeated rows are merged); Texas drops notices
after a year, so export it every month or two.

| Source | Page | Folder |
|---|---|---|
| Texas AG | https://oag.my.site.com/datasecuritybreachreport/apex/DataSecurityReportsPage | `data/manual/tx_ag/` |
| Maine AG | https://www.maine.gov/agviewer/content/ag/985235c7-cb95-4be2-8792-a1252b4f8318/list.html | `data/manual/me_ag/` |
| Oregon DOJ | https://justice.oregon.gov/consumer/DataBreach/ (empty search lists all) | `data/manual/or_doj/` |
| Rhode Island AG | https://riag.ri.gov/news-events/data-breach-notifications | `data/manual/ri_ag/` |

These pages fill their tables with JavaScript, so "Save page" captures an empty table.
Instead, once the list has loaded, paste this in the DevTools console (set `NAME`). It
exports the largest table on the page, every row of a paged DataTables table included,
with each row's link:

```js
(() => {
  const NAME = 'tx_ag'; // tx_ag, me_ag, or_doj or ri_ag
  const jq = window.jQuery || window.$j;
  const text = (c) => c.innerText.replace(/\s+/g, ' ').trim();
  const tables = [...document.querySelectorAll('table')].map((tbl) => {
    const dt = jq && jq.fn && jq.fn.dataTable && jq.fn.dataTable.isDataTable(tbl) ? jq(tbl).DataTable() : null;
    const trs = dt ? dt.rows().nodes().toArray() : [...tbl.querySelectorAll('tbody tr, tr')].filter((tr) => tr.querySelector('td'));
    const headCells = dt ? dt.columns().header().toArray() : [...(tbl.querySelector('thead tr, tr') || { cells: [] }).cells];
    const head = [...headCells.map(text), 'Link'];
    const rows = trs.map((tr) => [...[...tr.cells].map(text), tr.querySelector('a[href]')?.href ?? '']);
    return { head, rows };
  }).filter((t) => t.rows.length);
  if (!tables.length) return console.error('No table with rows found: wait for the list to load, or show the full list first');
  const { head, rows } = tables.sort((a, b) => b.rows.length - a.rows.length)[0];
  const csv = [head, ...rows].map((r) => r.map((v) => '"' + String(v).replace(/"/g, '""') + '"').join(',')).join('\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
  a.download = `${NAME}-${new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)}.csv`;
  a.click();
  console.log(`Exported ${rows.length} rows; columns: ${head.join(' | ')}`);
})();
```

If a list loads one page at a time, run it on each page; the files are timestamped.
