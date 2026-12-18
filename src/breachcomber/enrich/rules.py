"""Rule-based fact extraction from narrative text (title + body).

Deliberately conservative: each rule yields a fact with modest confidence and
the matching snippet as evidence. Resolution combines facts across sources,
and the optional LLM pass can supersede these with higher-confidence reads.
"""

import re

from ..models import Fact
from ..normalize import parse_number


def _rx(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.I)


INITIAL_ACCESS_RULES: list[tuple[str, re.Pattern, float]] = [
    ("phishing", _rx(r"\b(?:spear[- ]?)?phish(?:ing|ed)\b|\bvishing\b|\bsmishing\b|social[- ]engineer(?:ing|ed)"
                     r"|business email compromise|impersonat\w+ (?:an? )?(?:employee|IT|help ?desk|staff)"
                     r"|help ?desk (?:was |were )?(?:tricked|social)"), 0.5),
    ("vuln_exploit", _rx(r"\bzero[- ]?day\b|\b0[- ]?day\b|exploit(?:ed|ing|ation of)? (?:an? |the )?(?:\w+[- ]){0,4}"
                         r"(?:vulnerabilit(?:y|ies)|flaw|bug)|\bCVE-\d{4}-\d{4,}\b|unpatched|SQL injection"
                         r"|remote code execution"), 0.5),
    ("stolen_credentials", _rx(r"(?:stolen|compromised|leaked|purchased|valid) (?:\w+ )?(?:credentials|login|passwords?)"
                               r"|credential stuffing|info-?stealer|(?:lack of|no|without) (?:MFA|multi-factor)"
                               r"|initial access broker"), 0.5),
    ("brute_force", _rx(r"brute[- ]?forc\w*|password spray\w*"), 0.5),
    ("misconfiguration", _rx(r"misconfigur\w+|unsecured (?:\w+ )?(?:database|server|bucket|instance)"
                             r"|(?:publicly|openly) (?:accessible|exposed|available) (?:\w+ )?(?:database|server|bucket)"
                             r"|exposed (?:\w+ )?(?:elasticsearch|mongodb|s3|bucket|database)"
                             r"|left (?:open|exposed|unprotected)|without (?:any )?password protection"), 0.55),
    ("supply_chain", _rx(r"third[- ]party (?:vendor|provider|service|supplier)|supply[- ]chain (?:attack|compromise|breach)"
                         r"|(?:vendor|supplier|contractor)(?:'s)? (?:\w+ )?(?:was )?(?:breach|compromise|hack)"
                         r"|managed service provider|via (?:a|its) (?:vendor|supplier)"), 0.45),
    ("insider", _rx(r"(?:former|rogue|disgruntled|malicious) (?:employee|insider|contractor|staff)|insider threat"
                    r"|employee (?:improperly |wrongfully )?(?:accessed|stole|exfiltrated|downloaded)"), 0.55),
    ("physical", _rx(r"(?:stolen|lost|missing) (?:\w+ )?(?:laptop|device|hard drive|backup tapes?|computer|USB)"
                     r"|theft of (?:an? )?(?:\w+ )?(?:laptop|device|computer)|break-in"), 0.55),
    ("malware", _rx(r"malvertising|drive-by download|\btrojan(?:ized)?\b"), 0.3),
]

_PARTY = r"(?:third[- ]party|vendor|business associate|service provider|supplier|subcontractor|contractor)"
THIRD_PARTY_RULES: list[tuple[str, re.Pattern, float]] = [
    # A party holding the victim's data was breached.
    ("vendor_breach", _rx(rf"\b(?:a|an|its|our|their|the) (?:\w+[- ]){{0,3}}{_PARTY}(?:'s)?(?:, [^,.]{{1,40}},)? (?:\w+ ){{0,3}}"
                          rf"(?:was|were|had been|experienced|suffered|reported|disclosed|discovered|detected)\b[^.]{{0,60}}"
                          rf"\b(?:breach\w*|compromis\w*|hack\w*|attack\w*|security incident|cyber ?incident|ransomware|"
                          rf"unauthori[sz]ed (?:access|activity))"
                          rf"|notified (?:by )?(?:\w+ ){{0,2}}(?:by )?(?:a|an|its|our|their|the) (?:\w+ ){{0,2}}{_PARTY}"
                          rf"|{_PARTY} (?:\w+ ){{0,3}}(?:notified|informed|alerted) (?:us|the \w+|[A-Z]\w+)"
                          rf"|(?:held|maintained|stored|hosted|processed) by (?:a|an|its|our|their|the) (?:\w+[- ]){{0,3}}{_PARTY}"
                          rf"|{_PARTY}(?:'s)? (?:systems?|network|environment|platform|servers?|software)\b[^.]{{0,40}}"
                          rf"\b(?:breach\w*|compromis\w*|accessed|hacked|attack\w*)"), 0.5),
    ("software_supply_chain", _rx(r"software supply[- ]chain|supply[- ]chain (?:attack|compromise)"
                                  r"|trojani[sz]ed (?:\w+ ){0,2}(?:update|installer|version|package|build|app)"
                                  r"|malicious (?:\w+ ){0,2}(?:npm|pypi|package|update|extension|dependency|library)"
                                  r"|compromised (?:\w+ ){0,2}(?:software update|update server|build (?:system|pipeline)|npm|package|dependency)"
                                  r"|dependency confusion|typosquat\w*"), 0.5),
    ("msp_it_provider", _rx(r"managed (?:it )?service provider|\bMSPs?\b|(?:it|technology|software|saas|cloud) "
                            r"(?:service )?provider(?:'s)? (?:\w+ ){0,3}(?:was |were )?(?:breach\w*|compromis\w*|"
                            r"hack\w*|attack\w*|credentials|access)|remote (?:monitoring and management|management) "
                            r"(?:tool|software|platform)|\bRMM\b"), 0.45),
]

ATTACK_TYPE_RULES: list[tuple[str, re.Pattern, float]] = [
    ("ransomware", _rx(r"\bransomware\b|encrypted (?:\w+ )?(?:files|systems|servers)"), 0.5),
    ("data_extortion", _rx(r"extort\w*|ransom demand|leak site"), 0.4),
    ("accidental_exposure", _rx(r"(?:inadvertent|accidental)ly (?:\w+ )?(?:exposed|disclosed|sent|emailed)"
                                r"|mistakenly (?:sent|emailed|disclosed)|misdirected (?:mail|email)"), 0.5),
    ("fraud", _rx(r"(?:card|payment)[- ]skimm\w+|magecart|web skimmer"), 0.6),
]

CVE_RX = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.I)

_AI_TOOL = (r"(?:\bAI\b|artificial intelligence|\bLLMs?\b|large language models?|ChatGPT|\bGPT-\d|Claude|Gemini"
            r"|generative AI|\bGenAI\b|agentic|AI agents?|AI-(?:powered|generated|assisted|driven|enabled)"
            r"|deepfake\w*|voice[- ]clon\w+)")
# AI mentioned in the same sentence as the attacker doing something.
_ATTACKER = r"\b(?:attackers?|hackers?|threat actors?|criminals?|adversar\w+|scammers?|intruders?)\b"
# AI and the attacker in one sentence (either order), or AI used to carry out the attack.
_AI_ATTACK = (r"(?:\bAI\b|agentic|LLM)[- ](?:enabled|assisted|powered|driven|generated|orchestrated|automated)?[- ]?"
              r"(?:cyber[- ]?)?(?:attacks?|intrusions?|hacks?|hacking|breach|phishing|campaign|malware|ransomware|exploit\w*)\b")
_AI_TOOL_RX, _ATTACKER_RX, _AI_ATTACK_RX = _rx(_AI_TOOL), _rx(_ATTACKER), _rx(_AI_ATTACK)
_AI_USE_RX = _rx(r"\b(?:used|leveraged|employed|deployed|abused|generated|automated)\b")
_ATTACK_WORD_RX = _rx(r"\b(?:attack|intrusion|breach|phishing|campaign|exfiltrat\w+|extortion)")


def ai_sentence(text: str) -> re.Match | None:
    """First sentence (split on periods and newlines) tying AI to the attack.

    Tested sentence by sentence: one regex spanning whole sentences backtracks
    quadratically on long articles."""
    for m in re.finditer(r"[^.\n]+", text):
        s = m.group(0)
        if _AI_ATTACK_RX.search(s) or (_ATTACKER_RX.search(s) and _AI_TOOL_RX.search(s)):
            return m
        if (t := _AI_TOOL_RX.search(s)) and (u := _AI_USE_RX.search(s, t.end())) and _ATTACK_WORD_RX.search(s, u.end()):
            return m
    return None

_UNIT = (r"(?:people|persons|individuals|customers|patients|users|accounts|members|students|employees"
         r"|consumers|residents|subscribers|clients|records|policyholders|voters|citizens)")
RECORDS_RX = _rx(rf"(?:(?:more than|over|nearly|almost|about|approximately|roughly|up to|some)\s+)?"
                 rf"(\d[\d,\.]*\s*(?:million|billion|thousand|mn|bn|[mbk])?)\b\s+(?:\w+[- ]){{0,3}}?{_UNIT}\b")
RECORDS_CONTEXT = _rx(r"affect|impact|expos|compromis|stole|stolen|leak|breach|accessed|notif")

COST_RX = _rx(r"(?:US)?\$\s?(\d[\d,\.]*)\s*(million|billion|thousand|mn|bn|[mbk])?\b")
_COST_KINDS = [
    ("ransom_paid", _rx(r"\bpaid\b[^.]{0,60}ransom|ransom[^.]{0,40}\bpaid\b")),
    ("ransom_demand", _rx(r"ransom")),
    ("fine", _rx(r"\bfine[ds]?\b|penalt|settle")),
    ("reported", _rx(r"\bcost|\bloss(?:es)?\b|damages|expenses|impact|charge|hit to")),
]
# Consumer benefits offered in breach notices ("up to $1,000,000 of identity theft insurance")
# are coverage limits, not what the breach cost anyone.
_NOT_COST = _rx(r"insurance|reimburs|coverage|credit monitoring|identity (?:theft|restoration|protection)|"
                r"\bup to \$|per (?:person|claimant|class member|individual)")


_SENTENCE_END = re.compile(r"(?<!\d)[.!?](?:\s|$)|\n")


def _sentence(text: str, m: re.Match) -> str:
    """The sentence containing match `m` (decimal points don't end sentences)."""
    start = max((e.end() for e in _SENTENCE_END.finditer(text, 0, m.start())), default=0)
    end = _SENTENCE_END.search(text, m.end())
    return text[start: end.end() if end else len(text)]


def _snippet(text: str, m: re.Match, pad: int = 100) -> str:
    return text[max(0, m.start() - pad): m.end() + pad].replace("\n", " ").strip()


def extract(text: str, org_name: str | None = None) -> list[Fact]:
    """Facts from narrative `text`. `org_name` (the victim) is masked for the AI check so
    a breach *of* an AI company ("Muah.ai") isn't read as an attack *using* AI."""
    if not text:
        return []
    facts: list[Fact] = []

    def add(field, value, conf, m, qualifier=""):
        facts.append(Fact(field, str(value), "rule", conf, qualifier, _snippet(text, m)))

    for slug, rx, conf in INITIAL_ACCESS_RULES:
        if m := rx.search(text):
            add("initial_access", slug, conf, m)
    for slug, rx, conf in THIRD_PARTY_RULES:
        if m := rx.search(text):
            add("third_party", slug, conf, m)
    for slug, rx, conf in ATTACK_TYPE_RULES:
        if m := rx.search(text):
            add("attack_type", slug, conf, m)

    for m in CVE_RX.finditer(text):
        facts.append(Fact("cve", f"CVE-{m.group(1)}-{m.group(2)}", "rule", 0.6, "", _snippet(text, m)))

    ai_text = re.sub(re.escape(org_name), "the victim", text, flags=re.I) if org_name else text
    if m := ai_sentence(ai_text):
        # A headline pairing the attacker with AI is a much stronger signal than a passing mention.
        conf = 0.65 if m.start() < ai_text.find("\n") or "\n" not in ai_text else 0.35
        facts.append(Fact("ai_involvement", "suspected", "rule", conf, "", m.group(0).strip()[:400]))

    best_count = None
    for m in RECORDS_RX.finditer(text):
        sentence_window = text[max(0, m.start() - 150): m.end() + 150]
        if not RECORDS_CONTEXT.search(sentence_window):
            continue
        n = parse_number(m.group(1))
        if n is None or n < 10 or (1990 <= n <= 2035 and "," not in m.group(1)):
            continue  # skip tiny numbers and bare years
        if best_count is None or n > best_count[0]:
            best_count = (int(n), m)
    if best_count:
        add("records_affected", best_count[0], 0.4, best_count[1], qualifier="global")

    for m in COST_RX.finditer(text):
        n = parse_number(m.group(1) + " " + (m.group(2) or ""))
        if not n or n < 1000:
            continue
        window = _sentence(text, m)
        if _NOT_COST.search(window):
            continue
        for kind, rx in _COST_KINDS:
            if rx.search(window):
                add("cost_usd", int(n), 0.4, m, qualifier=kind)
                break
    return facts
