# Actor attribution reference: methods note

File: `reference/actor_attribution.csv`, compiled 2026-12-15. It has one row per attribution claim: 350 rows, 263 for actors in our incidents and 87 for actors outside them. Disagreeing claims each get their own row and are left unresolved.

## Method
- **Input:** `actors_in_incidents.csv`, the actor names from our incidents with their MISP and ransomware.live metadata.
- **Who did the research:** six parallel research passes split by theme: DPRK and other APTs; Russia; China plus Chinese-language attributors; Iran, Israel and Arabic/Persian sources; and two passes on ransomware/crime (the top ~65 actors by incident count, plus crime and individual names from incidents).
- **Sourcing rule:** a row exists only if the source page was fetched in this session and supports the claim. Quotes are verbatim, and non-English quotes carry an English gloss.
- **Exceptions to "fetched directly":**
  - Some PDFs that WebFetch could not parse were read with pdftotext from the downloaded copy. These are the UN Panel S/2024/215, CERT-FR Pysa, an FBI PIN, the CSS ETH IT Army report and the 360 annual reports.
  - Three CERT-UA articles were read through the `cert.gov.ua/api/articles/byId` endpoint. Their `source_url` gives the human-readable article URL.
  - Each of these exceptions is marked in `notes`.
- **Claims relayed by the press:** where the primary page would not load, the row names the original claimant as attributor and its notes say "via <outlet>". Examples are DOJ/Europol pages that render with JavaScript, and EU Council pages that returned 403.
- **Ransomware/crime country rule:** a country is filled in only from government actions (indictments, sanctions, police or Europol statements) or explicit technical attribution. Many of these rows are about the nationality of named individuals, not the group, and their notes say so. Language and ecosystem hints such as "Russian-speaking" or a CIS exclusion stay in `notes`, with `attributed_country` empty.
- **Validation:** spot-checks re-fetched a sample of rows, including CERT-FR CTI-009, Cyble and CSIS, and all matched. A schema check confirmed enums, ISO2 codes and quote length.
- **Non-standard values:**
  - `attributor_country` is empty in 2 rows (ransomware.live and DeXpose) because the attributor's country could not be verified.
  - `confidence` keeps the attributor's own wording in a few rows, e.g. "highly likely" and "almost certain" (UK).

## Rows by attributor_country
US 109, CN 55, GB 27, RU 21, INT 17, TH 13, FR 12, IR 11, IL 9, JP 8, QA 8, KR 7, SK 7, IN 6, SG 6, UA 6, RO 5, ES 3, DE 3, AE 3, MA 2, MX 2, (unknown) 2, NZ 1, PL 1, CH 1, TW 1, LB 1, JO 1, ID 1, PH 1.

US and Israeli attributors account for 118 rows; the other 232 rows come from other attributors.

## Rows by attributor_type
government 159, vendor 138, media 29, intergovernmental 16, researcher 8.

## Languages
en 248, zh 46, ar 25, fa 7, ja 6, fr 6, uk 5, ru 4, ko 2, es 1.

## Attributors covered (main ones)
- **Governments and intergovernmental bodies:**
  - Europe: EU Council (2020 cyber sanctions; IRGC Shahid Kaveh sanctions 2026-12-14, via Sky News Arabia and Al Jazeera), UK NCSC/FCDO/NCA, France (C4/CERT-FR CTI-009, ANSSI), CERT Polska, Germany BKA (via press), Spain (police, INCIBE).
  - Ukraine: CERT-UA, Prosecutor General's Office, cyber police.
  - Asia-Pacific and North America: Japan NPA, ROK NIS/KNPA, NZ NCSC, Singapore CSA, Indonesia, US DOJ/OFAC/CISA/FBI/State.
  - UN DPRK Panel of Experts.
  - China: CVERC (国家计算机病毒应急处理中心), CNCERT, MSS, MFA, Harbin and Guangzhou police.
  - Russia: FSB/NKTsKI.
  - Iran: MFA, Passive Defense Organization, state media.
  - Middle East: UAE Cybersecurity Council, Jordan NCSC, Israel NBCTF/INCD.
- **Vendors:** Qihoo 360 (APT-C-xx), Antiy, Kaspersky, Solar 4RAYS, BI.ZONE, ESET, Bitdefender, Group-IB, Trend Micro, ETDA/ThaiCERT cards, Check Point, Cisco Talos, Mandiant/GTIG, Microsoft, Recorded Future, Sekoia, Seqrite, CloudSEK, AhnLab, KELA, Cyble, Elliptic, Halcyon, Sophos, Rapid7.
- **Arabic and Persian press:** Al Jazeera Arabic, Sky News Arabia, Asharq Al-Awsat, Annahar, Hespress, Iran International Arabic, Mehr, Tasnim/Hamshahri, IRNA and others.

## Coverage
- **In-incident actors:** 110 have at least one row, and 58 have at least one row naming a country. That count includes named individuals and generic labels such as "IT Army" and "pompompurin".
- **Priority-1 state-linked candidates (kind=apt or a non-empty MISP country):** all have rows except "APTIran" and "Unnamed Actor". Storm-0940 and UNC6508 have a single US attributor each.
- **Outside our incidents:** attributions by non-Western attributors of US operations (NSA/TAO at NWPU, the Harbin Asian Winter Games, the National Time Service Center; CIA APT-C-39; Triangulation per the FSB) and Taiwanese ones (ICEFCOM/资通电军, APT-C-01/62/64/65/67). Also China's Volt Typhoon counter-narrative, Shamoon, Stuxnet and Natanz, MuddyWater, OilRig, MirrorFace and others.

## Notable disagreements recorded
- **Poland energy-sector attack (Dec 2025):** ESET says Sandworm (GRU). CERT Polska, the UK and EU member states say FSB Centre 16 (Static Tundra / Berserk Bear).
- **Volt Typhoon:** US/Five Eyes say Chinese state actor. CVERC/MFA say it is a ransomware group ("暗黑力量" / Dark Power) and a US false flag.
- **Salt Typhoon / GhostEmperor:** the 12-nation advisory and OFAC name PRC firms tied to the MSS. The China MFA and the Chinese embassy in New Zealand deny it.
- **Predatory Sparrow (Gonjeshke Darande):** Iranian officials variously blamed "Americans and Zionists" (2021) and Israel (2023). Tasnim argued it was the US rather than Israel. Israel's NBCTF says it has no information on any link to Israeli authorities.
- **Z-Pentest:** the CISA-led advisory AA25-343A says it operates separately from the GRU. Cyble says it is "attributed to GRU".
- **MuddyWater sponsor:** ESET says MOIS; ETDA says IRGC.
- **IRGC-CEC refrigeration sabotage in France (2026):** France and the EU attribute it to IRGC-CEC Shahid Kaveh. Iran's MFA denies it.
- **Olympic Destroyer:** Kaspersky calls it a false flag and makes no attribution. The UK and EU fold it into Sandworm.
- **YoroTrooper:** Talos, Seqrite and CloudSEK say Kazakhstan. Group-IB's ShadowSilk names no country (Chinese- and Russian-speaking operators).
- **Wuhan Earthquake Monitoring Center:** the CVERC/360 investigation group names US intelligence. Police and the MFA said only "foreign government-backed".

## Merges in our actor data that look wrong
1. **DragonForce (ransomware, 666 incidents) is tagged MY.** This conflates it with the hacktivist DragonForce Malaysia. No attributor gives the ransomware cartel a country. Its hints (Russian-language rules, a no-USSR targeting rule) point away from Malaysia, and DragonForce Malaysia has denied involvement (Trend Micro). DragonForce Malaysia is recorded separately (MY, hacktivist, in_incidents=no).
2. **Ven0M (CN) is merged with Trend Micro's Earth Ammit / TIDRONE "VENOM".** This is a name collision. Ven0M is a new extortion leak site whose victims are mostly Swiss; "VENOM" was a 2023–24 espionage campaign against Taiwan and South Korea.
3. **SpaceBears (RU):** no government or technical basis. It apparently traces to a SOCRadar/Malpedia "believed to be based in Moscow".
4. **Vicesociety (RU) and Maze (RU):** no country basis. The sources (Microsoft, CISA, Sophos, Mandiant) say only "Russian-speaking" or nothing.
5. **Cl0p (RU) and the Cl0p = TA505/FIN11 merge:** the only government action found is the June 2021 Ukrainian cyber-police arrests (UA), which hit the laundering side. The merge rests on vendor convention; ETDA's TA505 card does not list Clop.
6. **Handala (PS):** no source names Palestine as a state. It is a pro-Palestinian persona that Check Point, the US DOJ/FBI and others attribute to Iran's MOIS (Void Manticore).
7. **KelvinSecurity (ES):** the arrested leader is Venezuelan. ES is the place of arrest (Alicante).
8. **Infrastructure Destruction Squad (RU, merged with Dark Engine):** KELA reports that the group denies the Dark Engine link and claims China-based members. Cyble calls it "Russia-linked".
9. **Silent Chollima umbrella:** MISP folds Lazarus, APT38, Andariel and Bluenoroff together, but the CISA/NCSC/NIS advisory and ETDA use Silent Chollima for Andariel only. ETDA's Lazarus card also absorbs TraderTraitor and UNC4736.
10. **GhostEmperor = Salt Typhoon = FamousSparrow:** the original Kaspersky and ESET reports don't make this link, and the joint advisory says the overlap is only "partial".
11. **Smaller cases:**
    - Babuk2 is not Babuk; Rapid7 says it is relabelled LockBit 3.0. Matveev's RU sanction applies to the original Babuk only.
    - Genesis (ransomware, 2025) is not Genesis Market.
    - Meow (2022, Conti-derived) and "Meow Leaks" may be different groups.
    - Royal and BlackSuit are treated as one actor.
    - SweetSpecter and Talos's SneakyChef are linked only through shared SugarGh0st malware.

## Known gaps and remaining biases
- **US-heavy:** US sources are still the single largest attributor group (31%). Many non-US government claims were only reachable through press, and English remains 71% of rows.
- **Chinese vendors rarely name a state:**
  - Qihoo 360 and Antiy use regions ("South Asia", "Southeast Asia", "Northeast Asia"), and Qi-An-Xin calls Lazarus "suspected Northeast Asian background". Those rows have the country empty and the region in notes. India and Vietnam are named only via Global Times coverage.
  - Chinese state bodies, by contrast, name the US and Taiwan explicitly.
- **Russian vendors almost never name a state:** Kaspersky and BI.ZONE do not; Solar 4RAYS is the exception. Positive Technologies pages failed on TLS errors, so there are no PT rows.
- **Arabic and Gulf coverage:** no direct Saudi NCA, Qatar NCSA, Egypt EG-CERT or Bahrain government attributions were found. Al Arabiya, Petra and BBC Arabic were blocked (403). Arabic rows are mostly press, plus statements from the UAE Cybersecurity Council and Jordan NCSC.
- **Missing actors:** none of the following has a row: APTIran, Dust Specter, Cyber Support Front, "Pro-Iran hackers", Noescape, Anonymous, Yaser Balaghi, and Nima Fazeli (no source found anywhere for this name; check its origin in our data).
- **Sources not reached:** justice.gov, europol.europa.eu, consilium.europa.eu, dfat.gov.au/asd.gov.au (so no Australian sanctions rows), ti.qianxin.com, pangulab.cn and fsb.ru failed to load. Australia, Canada and Germany are therefore under-represented.
- **Search budget:** the shared web-search budget ran out late in the run, so the Qilin Korean/Japanese reporting and Iranian statements on Unit 8200 are not covered.
- **Thin crime actors:** many small groups have a single vendor or media row characterising the group, with no country.
- **Matching caveat:** "Hezbollah" is mapped only via the ETDA card for Volatile Cedar; check that it matches what our incident means before joining.
- **Individuals vs groups:** country rows about individuals (affiliates, launderers, admins) should not be read as the group's home country; see `notes`.
