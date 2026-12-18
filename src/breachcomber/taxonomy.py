"""Controlled vocabularies for normalized fact values.

Loosely aligned with VERIS actions and MITRE ATT&CK Initial Access (TA0001),
collapsed to the categories the dashboard reports on.
"""

INITIAL_ACCESS = {
    "phishing": "Phishing / social engineering (incl. vishing, BEC, smishing)",
    "vuln_exploit": "Exploitation of a software vulnerability (0-day or n-day; see exploit_timing)",
    "stolen_credentials": "Use of stolen or leaked credentials (infostealers, credential stuffing, purchased access)",
    "brute_force": "Password guessing / brute force against exposed services",
    "misconfiguration": "Misconfiguration (exposed database, open bucket, public share)",
    "supply_chain": "Compromise via a third-party vendor, MSP or software supply chain",
    "insider": "Malicious or negligent insider",
    "physical": "Lost or stolen device or paper records",
    "malware": "Malware delivery other than phishing (drive-by, malvertising, infected media)",
    "unknown": "Not disclosed",
}

# Higher means more specific; used to break ties between conflicting facts.
INITIAL_ACCESS_SPECIFICITY = {
    "vuln_exploit": 5,
    "stolen_credentials": 5,
    "misconfiguration": 5,
    "supply_chain": 4,
    "phishing": 4,
    "brute_force": 4,
    "insider": 4,
    "physical": 4,
    "malware": 2,
    "unknown": 0,
}

# Third-party / supply-chain involvement: how a party other than the victim figured in
# the breach. Independent of initial_access (a vendor can be phished, exploited, ...).
THIRD_PARTY = {
    "vendor_breach": "A vendor, business associate or service provider holding the victim's data was breached",
    "software_supply_chain": "Malicious or trojanized software reached the victim (package, update, installer, CI/build, extension, model hub)",
    "msp_it_provider": "Access through an MSP, IT or SaaS provider was used to reach the victim",
    "third_party_software": "Mass exploitation of widely deployed third-party software (MOVEit, Cleo...); "
                            "Verizon's DBIR counts these as third-party involvement",
    "unspecified": "Third-party or supply-chain involvement stated, kind not given",
}

ATTACK_TYPE = {
    "ransomware": "Ransomware (encryption and/or double extortion)",
    "data_extortion": "Data theft and extortion without encryption",
    "data_theft": "Data theft without known extortion",
    "accidental_exposure": "Accidental disclosure or exposure",
    "fraud": "Payment skimming / account takeover fraud",
    "other": "Other",
}

AI_INVOLVEMENT = {
    "confirmed": "Reported (by victim, vendor or authorities) that AI tools/agents were used in the attack",
    "suspected": "AI use alleged or suspected by researchers/press",
    "none_reported": "No AI involvement reported",
}

# For AI-involved incidents: who drove the attack, from AI as a tool in human hands to
# an agent acting on its own. Ordered from least to most autonomous.
AI_AUTONOMY = {
    "centaur": "Human-led, AI-assisted: operators used AI for parts of the work (code, recon, lures, translation)",
    "agent_led": "Agent-led: an AI agent carried out multi-step intrusion work under human direction",
    "autonomous": "Autonomous: an AI agent ran the operation largely without human direction",
    "rogue_agent": "Rogue agent: an AI agent caused the breach against its operator's intent, with no human attacker",
}

# What the AI did in the attack (an incident can have several).
AI_ROLE = {
    "intrusion_ops": "Agentic intrusion: an agent ran hands-on-keyboard steps (scanning, exploitation, lateral movement)",
    "malware_dev": "Malware or payloads written with AI ('vibe-coded')",
    "exploit_dev": "Exploit development or vulnerability research with AI",
    "runtime_llm_malware": "Malware that calls an LLM while it runs",
    "social_engineering": "AI-written phishing, lures or chat",
    "deepfake": "Deepfake voice, video or images",
    "recon": "Reconnaissance and target research",
    "data_analysis": "Triage or analysis of stolen data",
    "ops_automation": "Automation of operations, infrastructure or evasion",
    "agent_hijack": "The victim's AI agent was hijacked or prompt-injected",
    "llmjacking": "Theft or resale of access to AI services",
}

# How the attacking group relates to a state, as an attributor states it.
STATE_LINK = {
    "state_sponsored": "Directed or run by a state agency",
    "state_affiliated": "Contractor, front, or tolerated by a state",
    "criminal": "Financially motivated, no state direction stated",
    "hacktivist": "Ideologically motivated",
}

EXPLOIT_TIMING = {
    "zero_day": "Exploited before or within a day of public disclosure",
    "n_day": "Exploited after public disclosure/patch",
}

SECTORS = (
    "healthcare",
    "finance",
    "government",
    "education",
    "technology",
    "retail",
    "manufacturing",
    "energy",
    "telecom",
    "transportation",
    "hospitality",
    "legal_professional",
    "media",
    "nonprofit",
    "construction_real_estate",
    "other",
)
