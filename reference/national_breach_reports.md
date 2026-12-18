# National breach / ransomware report statistics — what regulators publish

Companion to `national_breach_reports.csv` (one row per country × regulator × period × metric [× sector]).
Purpose: compare leak-site victim counts per country with what national regulators/agencies record, and
explain the gap. Compiled 2026-12-17; Belgium, Finland, Brazil and Korea PIPC were added 2026-12-18. Every CSV row
comes from a document that was fetched (URLs in the CSV). Values read off chart images are flagged in `notes`.
Rows taken from press coverage, because the agency's own site blocks automated access, say "Secondary source" in
`notes`.

## How to read the metrics (comparability)

| metric | meaning | typical source |
|---|---|---|
| `ransomware_reports` | breach/incident **notifications** whose cause is ransomware | OAIC, ICO, CNIL, AP, KISA, NPA, WA AG, IC3, ANPD (BR), APD (BE, 2022 only) |
| `ransomware_cases` | ransomware **incidents/cases** an agency handled or identified (often deduplicated) | ANSSI, CSA SG, AP (attacks), ANCI, CCB (BE), NCSC-FI |
| `cyber_reports` | notifications caused by cyber attack / hacking / unauthorised access | most DPAs |
| `malicious_attack_reports` | broader "malicious or criminal" class incl. social engineering, insider theft | OAIC, PPC, OPC CA |
| `all_breach_reports` | all notifications regardless of cause | all |

Key caveats, all of which push regulator counts **away** from a one-row-per-victim leak-site count:

1. **Multiple reports per incident.** Under GDPR/UK GDPR, APPI, NZ Privacy Act, etc. every *controller* reports, so one
   ransomware attack on a processor (Capita, MOVEit, Manage My Health, a Japanese printing/IT vendor) can produce
   tens to thousands of notifications. Visible as spikes: ICO 2023-Q2 ransomware 511; NZ 2026-Q1 1,309 serious;
   JP FY2024 unauthorised-access 3,878 (2,018 of them "source unknown"/processor-related). OAIC dedupes (primary
   notifications only); the Dutch AP also publishes a deduplicated "attacks" count (2024: 127 attacks).
2. **Personal-data threshold.** DPAs only see ransomware that touches personal data *and* meets a risk threshold
   (AU "serious harm", CA "real risk of significant harm", EU/UK "risk"; South Africa: no threshold). Pure
   encryption events at manufacturers with no personal data never reach a DPA. Police/CERT counts (JP NPA, KR KISA,
   SG CSA, FR ANSSI, CL ANCI) capture these instead, but are voluntary and include non-leak-site victims.
3. **Leak-site victims ≠ reported ransomware.** Leak sites show only victims who did not pay (and some fabricated or
   recycled claims); regulators also count ransomware without data theft. Expect regulator ransomware counts to be
   *higher* than leak-site counts where reporting is mandatory and multi-controller (UK, NL, FR), and *lower* where it
   is voluntary/police-based (JP, SG, KR in some halves).
4. **Period definitions.** Most are calendar periods by *date reported/received*. Exceptions, encoded in `period` as
   `YYYY-MM/YYYY-MM`: Japan PPC fiscal year (Apr–Mar), Canada OPC/Alberta (Apr–Mar), NZ OPC (Jul–Jun),
   South Africa (Apr–Mar), Washington AG report year (`2025-07-24/2026-07-23`), Chile ANCI 2025-03/2025-12,
   NCSC-FI January–October year-to-date counts (`2024-01/2024-10`), and part-year rows for 2026 (BR ANPD
   `2026-01-01/2026-12-18`, BE CCB `2026-01-01/2026-09-28`). Japan
   PPC quarterly rows are mapped to calendar quarters (FY Q1 = calendar Q2). PPC counts at *processing* completion,
   not receipt. HHS OCR counts by breach year.
5. **Revisions.** Later reports revise earlier periods (OAIC 2024-H1 527→518; KISA 2024 ransomware 195→192; WA AG
   2023 ransomware 49→66). Rows record the value in the cited document.
6. **Thresholds and who must report vary a lot across the 2026-12-18 additions.**
   - Brazil (ANPD) and Korea (PIPC) count personal-data notifications, one per controller. Their volumes are
     small: hundreds a year, against thousands at the EU DPAs.
   - Korea requires a report for any hacking-caused leak, but otherwise only above 1,000 people or for
     sensitive data.
   - Belgium's APD and Finland's Ombudsman count GDPR Art.33 notifications. Vendor incidents fan out into many
     notifications, and the human-error share is about 40–50%.
   - Belgium's CCB and Finland's NCSC-FI count incidents reported to a CSIRT. These are attacks, not
     notifications, are mostly voluntary, and are not limited to personal data. Their ransomware counts
     (about 100–120 a year in BE, about 20–40 in FI) are the figures to set against leak-site victim counts.

## Country notes

### Australia — OAIC Notifiable Data Breaches (NDB) scheme
- **Publishes:** semi-annual NDB reports (PDF) through Jul–Dec 2024, with totals, source (malicious/criminal →
  cyber incident → ransomware, phishing, compromised credentials, hacking, malware...), top-5 sectors, and
  "breaches affecting >5,000 Australians by cause". From 2025 the PDF series stopped; replaced by an interactive
  NDB statistics dashboard (https://www.oaic.gov.au/privacy/notifiable-data-breaches/notifiable-data-breach-statistics-dashboard)
  and an xlsx on data.gov.au (dataset `notifiable-data-breaches-ndb-scheme`, CC BY 4.0) — the Jul–Dec 2025 xlsx has
  cyber incident totals but **no ransomware split**. 2025-H1 ransomware is only in the dashboard (not extracted).
  A second attempt on 2026-12-18 also failed. oaic.gov.au, cyber.gov.au (the ASD Annual Cyber Threat Report
  2025-26, which cites NDB figures) and computerweekly.com all returned 403 to automated clients. Pinsent Masons
  write-ups give no ransomware count. data.gov.au still holds only the Jul–Dec 2025 xlsx. **2025 ransomware
  counts remain open**; they need a manual read of the dashboard in a normal browser.
- **Ransomware notifications:** 2022-H2 64, 2023-H1 53, 2023-H2 56, 2024-H1 49, 2024-H2 60.
- **Counting:** primary notifications only (multi-entity incidents counted once; secondary notifications reported
  separately, e.g. 121 secondary in 2023-H2). Mandatory since 2018-02-22 for APP entities (>AUD 3m turnover plus
  health providers, credit reporting, TFN holders, Commonwealth agencies) — **small businesses are mostly exempt**,
  a big reason AU leak-site victims (many SMEs) exceed OAIC ransomware counts. Threshold: likely serious harm.
  Separate regime since 2025-05-30: ransomware *payment* reports to ASD (Cyber Security Act 2024) — not published.
- oaic.gov.au is behind a Cloudflare challenge; documents were fetched via web.archive.org.

### New Zealand — Office of the Privacy Commissioner
- **Publishes:** annual report (year to 30 June) with total notifications and a quarterly chart of serious vs
  not-serious notifications and serious breaches by sector. **No cause/ransomware breakdown.**
- 2024/25: 1,093 notifications; 2025/26: 2,231 (doubling driven by hundreds of medical practices notifying the
  Manage My Health and MediMap cyber breaches; 2026-Q1 serious = 1,309).
- **Counting:** mandatory since 2020-12-01 for breaches likely to cause serious harm; per-agency notifications
  (heavy multi-reporting). CERT NZ / NCSC NZ quarterly reports were not checked.

### Canada — OPC (federal) and Alberta OIPC
- **OPC** annual report to Parliament (fiscal Apr–Mar): PIPEDA breach reports 681 (2022-23), 693 (2023-24),
  686 (2024-25), 696 (2025-26); cyber incidents 278 (2022-23), 321 (2023-24); unauthorized access 451 / 555.
  No ransomware count. Federal institutions report under TBS policy (not law): 561 / 615 / 451, cyber 37 / 55 / 39.
  Mandatory under PIPEDA since 2018-11-01 (real risk of significant harm). Quebec (CAI, Law 25) and Alberta have their own regimes.
- **Alberta OIPC** annual reports: PIPA self-reported breach cases opened 313 / 380 / 388 / 421 (2022-23 → 2025-26);
  no cause split in statistics, though narrative mentions many ransomware files. OIPC AB historically published
  PIPA breach notification decisions naming organisations (https://oipc.ab.ca), but since 2024-04 most files close
  with template letters rather than published decisions.

### Japan — National Police Agency (警察庁) and PPC (個人情報保護委員会)
- **NPA** semi-annual 「サイバー空間をめぐる脅威の情勢等について」: ransomware damage reports from companies/organisations
  (ランサムウェア被害報告件数) since 2020-H2: 2022-H1 114, 2022-H2 116, 2023-H1 103, 2023-H2 94, 2024-H1 114, 2024-H2 108,
  2025-H1 116, 2025-H2 110, 2026-H1 123; plus separately counted "no-ware ransom" (data theft + extortion
  without encryption) since 2023 (9–21 per half). Annual breakdowns by size (SME/large/other organisations) and
  industry (manufacturing ~30–40%). Voluntary reports to police; one per victim — **the closest analogue to a
  leak-site victim count of any source here** (but includes victims never posted). Values read from the
  statistics-annex charts (`令和８年上半期` report p.139–142).
- **PPC** 漏えい等報告 under APPI Art.26 (mandatory since 2022-04-01): FY2022 7,685, FY2023 12,120, FY2024 19,056,
  FY2025 17,139 private-sector reports; quarterly processing reports (e.g. 2026-Q3: 5,333). Trigger No.3
  "malicious purpose" (不正の目的) 758–1,808 per quarter; cause "unauthorised access" only for reports filed directly
  with PPC (443 / 3,878 / 1,256 by FY). **No ransomware split.** Controller and processor both report; dominated by
  misdelivery of sensitive (medical/pharmacy) data, so `all_breach_reports` is not comparable with ransomware.
  Checked again 2026-12-18: the FY2024 annual report (070610_annual_report.pdf) and the 2026 quarterly 漏えい等報告
  PDFs mention ransomware only in case narratives. They give no count.

### South Korea — MSIT / KISA
- MSIT press releases (semi-annual and annual "사이버 위협 동향", hwpx attachments) give intrusion-incident reports
  (침해사고 신고) to KISA by type: total 473–1,349 per half; **ransomware 118 (2022-H1), 207, 134, 124, 92, 103, 82,
  192, 145 (2026-H1)**. Annual 2024 ransomware 192, 2025 274.
- Reporting mandatory for ICT service providers (Network Act Art.48-3; 24h), voluntary for others. Not limited to
  personal data.
- **PIPC/KISA** leak reports (개인정보 유출 신고, PIPA Art.34): 318 / 307 / 447 (2023–25). Hacking caused
  151 / 171 / 276 of them.
  - The 2025 figure for "ransomware and web shells etc." is 96. Ransomware is not separated, so there is no
    ransomware row.
  - Rows come from Byline Network coverage of the annual PIPC/KISA trend reports, because pipc.go.kr's
    robots.txt disallows its board pages.
  - Threshold (from prior knowledge): 1,000+ data subjects, sensitive data or unique identifiers, or any leak
    caused by hacking.
  - Press reports 1,019 leak reports for Jan–Oct 2026. No row was added for that.

### Singapore — CSA
- Singapore Cyber Landscape: ransomware cases reported to CSA 132 (2022), 132 (2023), 159 (2024), 165 (2025);
  top sectors manufacturing, construction/professional services; SMEs disproportionately hit. Incident cases, not
  notifications. PDPC (mandatory breach notification since 2021-02-01) does not publish regular counts — not found.

### Hong Kong — PCPD
- Data breach notifications 203 (2024), 246 (2025: 79 public, 167 private; 92 from schools/NPOs); hacking 61 / 81.
  **Notification is voluntary** in Hong Kong (PDPO has no mandatory regime), so counts are a floor.
  pcpd.org.hk serves a JS bot challenge; fetched via web.archive.org. HKCERT ransomware counts not extracted.

### South Africa — Information Regulator
- Security compromise notifications under POPIA s.22: 2,374 (2024/25), 3,412 (2025/26). **No threshold** — every
  compromise must be reported — and no published cause split. Reports filed via eServices portal since 2025.

### Chile — ANCI
- First year of Ley 21.663 incident reporting (from 2025-03-01, mandatory for essential services/OIV):
  18 ransomware cases 1 Mar–30 Dec 2025; account compromise 41% of reports. Total not given.

### Brazil — ANPD
- ANPD receives Comunicados de Incidente de Segurança (CIS) under LGPD art.48. Resolução CD/ANPD 15/2024 sets a
  3-working-day deadline (stated on the ANPD CIS page). Threshold: confirmed incident, personal data, and possible
  "risco ou dano relevante" to data subjects. Each controller files.
- Statistics are published **only as Power BI dashboards** linked from
  https://www.gov.br/anpd/pt-br/canais_atendimento/agente-de-tratamento/comunicado-de-incidente-de-seguranca-cis :
  "Painel BI CIS 2026", "Painel BI CIS 2025", a 2021–2026 panel and a PAI (investigation process) panel. The
  ANPD open-data page says ANPD publishes no open dataset ("não existe base de dados abertos específica"), and
  there is no CIS CSV. Values were read from the 2021–2026 report's own query responses in headless Chrome.
- **CIS per year:** 276 / 352 / 333 / 395 (2022–25). 2026 up to 18 Dec: 1,261.
- **Ransomware CIS:** 99 / 131 / 79 / 86 (2022–25), and 145 in 2026 so far. The form has two ransomware types:
  with data transfer or publication (56 / 61 / 30 / 41) and without (43 / 70 / 49 / 45). By half-year: 47, 52,
  67, 64, 44, 35, 55, 31.
- **Cyber CIS:** 206 / 254 / 243 / 297. This total is summed here from the cyber incident types.
- **Counting:** one record per CIS process. Preliminary and complementary filings of the same incident share
  one process; the distinct process count equals the record count. Each record has one incident-type field.
- **Volumes are tiny** for a country of 200m+ people, compared with 1,200–40,000 a year at the DPAs above. That
  suggests under-reporting or a high effective threshold. Compare with leak-site counts before drawing
  conclusions.
- 2026 jumped: Q4 alone had 720 CIS, against 74–122 per quarter in 2025. The rise is spread across sectors, and
  the dashboard gives no reason. Check the cause before comparing 2026 with earlier years.

### United States (aggregates complementing per-filing state-AG data)
- **FBI IC3** annual reports: ransomware complaints 2,385 (2022), 2,825 (2023), 3,156 (2024), 3,611 (2025), with
  critical-infrastructure sector splits. Voluntary complaints.
- **HHS OCR** reports to Congress: 500+ breaches 626 / 732 / 663 (CY2022–24), hacking/IT 462 / 590 / 534; no ransomware split.
- **Washington AG** annual data breach reports (report year 24 Jul–23 Jul) give ransomware counts (e.g. 113 in
  2024 report year) and the per-notice open dataset data.wa.gov `sb4j-ca4h` has a ransomware flag; calendar-year
  rows derived from it (2022 56 … 2025 95 ransomware).
- **California AG**: no aggregate report; calendar counts derived from the CSV export (455–642/yr, no cause field).
- SEC publishes no Item 1.05 count.

### United Kingdom — ICO
- Quarterly "data security incident trends" (already in Breachcomber DB, `context_series` / `ico_cyber_reports`);
  included in the CSV as GB rows (ransomware and total cyber, 2022-Q1 → 2026-Q3). Multi-controller spikes (2023-Q2).

### Not covered / nothing usable found in this pass
- India CERT-In (annual reports not published for recent years in fetchable form), Taiwan (資安署 publishes no
  ransomware counts found), Mexico (INAI dissolved 2025; successor publishes no breach statistics found),
  Colombia SIC, Kenya ODPC, Nigeria NDPC, UAE, Saudi NCA, Israel INCD: not checked in depth / no regulator count found.
  Still open: HKCERT, CERT NZ, Singapore PDPC, and Australia's 2025 ransomware counts (dashboard only, site blocked).
  Also open are the Belgian CCB counts for 2024–25 (site blocked) and full-year NCSC-FI counts. Japan PPC was
  checked: it publishes no ransomware split. Korea PIPC has no ransomware split either; it groups ransomware with
  web shells.

### Europe (GDPR DPAs plus national cyber agencies)
All EU/EEA data protection authorities count **GDPR Art.33 notifications** (personal data only, risk threshold,
72 hours, mandatory since 2018-05-25). Every client organisation of a hacked vendor files its own notification,
so vendor incidents dominate some years. National cyber agencies and police count **cases**, not notifications.

- **France.**
  - **CNIL:** yearly cybersecurity leaflet ("plaquette"). All notifications 4,088 / 4,668 / 5,629 / 6,167 (2022–25).
    Ransomware 1,228 / 1,006 / 596 / 539.
  - The 2025 total leaves out 11,635 notifications caused by two hacked software vendors.
  - CNIL's open data on data.gouv.fr (dataset `5cd42a86634f4147a23df1be`) has one row per notification, with
    cause and NAF sector but no organisation names. The quarterly rows and the cyber-by-sector rows are derived from
    it. The cyber category is "piratage/logiciel malveillant (rançongiciel)/hameçonnage" (hacking, malware including
    ransomware, phishing).
  - **ANSSI** Panorama: ransomware cases brought to ANSSI 109 / 143 / 144 (later revised to 141) / 128 (2022–25).
- **Netherlands, AP.**
  - Breach notifications 25,694 / 37,839 / 39,407 (2023–25). Bulk notifications have been allowed since 2024.
  - Cyber 1,309 / 6,944 / 2,428 (2023–25). 5,407 of the 2024 figure came from the single AddComm attack.
  - Ransomware notifications 283 in 2025.
  - The AP also gives deduplicated ransomware **attacks**: 127 (2024) and 136 (2025, which includes data theft
    without encryption). This is the best EU number to compare with leak-site counts.
  - autoriteitpersoonsgegevens.nl blocks scripts, so the reports were fetched through Wayback or a mirror.
- **Ireland, DPC.** Notifications 6,991 / 7,781 / 6,521 (2023–25), including ePrivacy and law-enforcement
  notifications. There is no cyber or ransomware count; the only figure is "hacking 5%" for 2024.
- **Germany.**
  - **BKA** Bundeslagebild Cybercrime: ransomware attacks reported to police 1,018 / 950 / 1,041 (2023–25). BKA
    also reports German victims on leak sites: 161 (2024) and 292 (2025).
  - Data protection is handled by state-level DPAs; none were extracted. The BSI Lagebericht leak-site figures are
    built from leak sites, so they are not an independent check.
- **Italy.**
  - **Garante:** 2,415 notifications in 2025; no ransomware split.
  - **ACN/CSIRT Italia:** ransomware events 198 (2024) and 197 (2025, of which 103 were confirmed incidents). ACN
    partly relies on monitoring leak sites.
- **Spain.**
  - **AEPD:** annual notifications 1,751 / 2,005 / 2,933 / 2,765 (2022–25).
  - AEPD's **monthly** reports have a cause field "Ciberincidente: dispositivo cifrado / secuestro de información"
    (encrypted device / data hijacking), which works as a ransomware count. Summed to quarters, 2022-Q1 to
    2026-Q3, with 2025-Q3 missing.
  - Those counts cover web-form notifications only. The cause field allows several answers, and follow-up
    notifications are counted in the month they arrive.
  - **INCIBE:** ransomware incidents handled 357 (2024) and 392 (2025). INCIBE covers the private sector and
    citizens; the public sector goes to CCN-CERT.
- **Nordics.**
  - **Sweden, IMY:** 5,331 / 5,961 / 6,514 / 12,276 (2022–25). The 2025 jump came from vendor incidents, several
    of them ransomware. The only cause split is 341 attacks by outsiders in 2022.
  - **Denmark, Datatilsynet:** 9,537 / 9,624 / 9,849 (2023–25).
  - **Norway, Datatilsynet:** 2,822 / 3,191 / 3,016 (2023–25). Intentional attacks 305 (2024) and 296 (2025).
- **Belgium.**
  - **APD/GBA** annual reports: breach notifications 1,426 / 1,292 / 1,455 / 1,216 (2022–25).
  - Only the 2022 report gives counts by cause: hacking, phishing and malware 361, of which 135 ransomware
    (37%). About 8% of those were municipalities and a similar share hospitals or care homes.
  - Later reports give only shares: hacking/phishing/malware 32% (2023) and 35% (2024). In 2025, phishing was
    9.85% under a new breach-type scheme. There are no ransomware counts.
  - **CCB** (national CSIRT; voluntary reports plus NIS2 since 2024-10): ransomware cases 101 (2022) and 120
    (2023), from CCB's analyst quoted by VRT. Cyber incident reports 372 (2024), 556 (2025) and 588 for
    Jan–28 Sep 2026, from the Brussels Times and ITdaily.
  - ccb.belgium.be and news.belgium.be return Akamai "Access Denied" to automated clients, so CCB's own pages were
    not fetched. Search-engine snippets of the CCB "Key figures 2025" page give ransomware incidents 105 (2025) and
    109 (2024). Those are **not verified**, so there are no rows for them.
- **Finland.**
  - **Tietosuojavaltuutettu:** breach notifications 5,446 / 6,894 / 7,152 / 7,355 (2022–25), from the annex
    tables of the annual reports. There is no cause split. The text says ransomware is reported "regularly",
    usually entering through firewalls or VPN devices.
  - **NCSC-FI** (Traficom): ransomware cases reported Jan–Oct 2024: 16; same period 2023: 25. About 40 a year on
    average. Full-year counts were not found in the monthly Kybersää issues, and the annual review gives only
    a strain ranking (Akira first). Total cyber incident reports were 20,890 in 2025, all types, with no row.
- **Not done:** the BSI Lagebericht, Garante totals before 2025, German state DPAs.
  NIS2 incident counts are not published yet, except INCIBE: 401 incidents at NIS2 operators in 2025.
- **Organisations named:**
  - Only through sanctions and decisions: the CNIL sanctions dataset, AEPD resolutions, Garante provvedimenti, AP
    fines, DPC decisions, IMY tillsynsbeslut and Datatilsynet decisions.
  - Listed victims disclose under MAR Art.17 (inside information): info-financiere.fr (France), the AFM register
    (Netherlands), EQS/DGAP ad-hoc announcements with RSS (Germany), 1Info/eMarket SDIR (Italy), CNMV "información
    privilegiada / otra información relevante" (Spain), Nasdaq Nordic and Oslo newsweb. ESMA's ESAP should
    centralise these from about 2027.
  - None of these feed URLs or their terms were verified in this session.


## Per-organisation disclosure sources (for victim-level matching)

Ranked by usefulness for matching leak-site victims. "Checked" = endpoint fetched in this session.

**Regulator registers / datasets naming organisations**
- **Washington AG** — data.wa.gov dataset `sb4j-ca4h` (Socrata JSON API, open): org name, dates, cause,
  cyberattack type incl. *Ransomware*, residents affected, industry. Best US source with a ransomware flag. (checked)
- **California AG** — CSV export https://oag.ca.gov/privacy/databreach/list-export (name, breach dates, reported
  date, sample notice PDF). (checked)
- **HHS OCR breach portal** — https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf; 500+ health breaches, CSV/XLS
  export via JSF form; narratives often name ransomware. Public domain.
- Other US AGs with lists: Maine (blocked to scripts), Texas, Vermont, Montana, New Hampshire, Massachusetts (not checked).
- **CNIL** open data (data.gouv.fr) is anonymous, which makes it useful for counts but not for matching. OAIC, PPC, KISA, AP, ICO do **not** name notifying organisations.
- **Japan PPC** names organisations only in enforcement actions (指導・勧告, published on ppc.go.jp); Japanese
  companies, however, routinely self-publish breach notices (お知らせ) — see TDnet below.

**Stock-exchange / securities-regulator feeds**
- **SEC EDGAR (US)** — full-text search API `https://efts.sec.gov/LATEST/search-index?q=...&forms=8-K` returns
  `items` (filter "1.05"; since May 2024 many incidents filed under 8.01); submissions API and nightly bulk zip.
  Free; ≤10 req/s with declared User-Agent. (checked)
- **Japan TDnet (適時開示情報閲覧サービス)** — https://www.release.tdnet.info/inbs/I_main_00.html, daily list pages
  `I_list_001_YYYYMMDD.html` (the free viewer keeps roughly one month; reachable). Listed companies disclose ransomware incidents
  (「ランサムウェア」「不正アクセス」) as timely disclosures. Bulk/history and API are paid (JPX data services / TDnet
  database service); scraping the public viewer is tolerated in practice but not licensed for redistribution.
- **Korea DART / OpenDART** — https://opendart.fss.or.kr (reachable): free API key, disclosure list API (`list.json`)
  by date/company/report type; cyber incidents appear as 주요사항보고/기타 수시공시 or 투자판단 관련 주요경영사항.
  KRX KIND (kind.krx.co.kr) for exchange disclosures. Very practical.
- **Hong Kong HKEXnews** — title search https://www1.hkexnews.hk/search/titlesearch.xhtml (reachable); inside-information
  announcements (Part XIVA SFO) often cover cyber incidents. No official free API; HKEX sells data feeds.
- **Taiwan MOPS 重大訊息** — https://mopsov.twse.com.tw/mops/web/t05st01 (reachable). TWSE material-information rules
  (from prior knowledge, not re-verified here) require listed companies to file material information on significant cybersecurity incidents (資安事件), so MOPS
  is a near-complete register of listed-company ransomware events in Taiwan. Free web; no official API (POST forms).
- **Brazil CVM** — dados.cvm.gov.br dataset `cia_aberta-doc-ipe` (checked): yearly zip/CSV index of all IPE documents
  incl. *Fato Relevante* and *Comunicado ao Mercado* with company, date, category, subject and document link;
  ODbL licence. Excellent and free.
- **Australia ASX** — per-company JSON `asx.api.markitdigital.com/asx-research/1.0/companies/{CODE}/announcements`
  (works); ASX terms forbid scraping/redistribution — licensed via ASX Information Services/vendors.
- **UK** — FCA National Storage Mechanism (https://data.fca.org.uk/#/nsm/nationalstoragemechanism, free, "any lawful
  purpose" terms; undocumented search backend), Investegate for RNS browsing; RNS itself is LSEG-licensed.
- **Canada SEDAR+** — https://www.sedarplus.ca (reachable); material change reports/news releases; no public API,
  terms restrict automated access. **Singapore SGX** company announcements (reachable; web JSON behind the page,
  no published API). **India NSE/BSE** corporate announcements (SEBI LODR requires disclosure of cyber incidents in
  the quarterly governance report and of material events; NSE/BSE web endpoints exist; feed terms not checked).
- **Chile CMF** hechos esenciales, **South Africa JSE SENS**, **NZX** announcements, **TASE MAYA**, **Saudi Tadawul**,
  **Mexico BMV eventos relevantes** — exist; not checked in this pass.
