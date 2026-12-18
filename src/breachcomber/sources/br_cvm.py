"""Brazil CVM: listed companies' cyber-incident disclosures (Fato Relevante, Comunicado ao Mercado).

CVM open data (dados.cvm.gov.br, ODbL) publishes a yearly zipped CSV indexing every
IPE document a listed company files: company, CNPJ, CVM code, reference and
delivery dates, category, type, subject (Assunto) and a link to the document on
CVM's RAD system. We keep material facts and market notices whose subject names a
cyber incident. Subjects are short and specific ("Ataque Cibernético", "Atualização
sobre incidente cibernético"), so keywords on the subject alone are precise; the
gap is recall, since some notices have an empty or generic subject and are missed.

RAD (www.rad.cvm.gov.br) serves the document itself, usually a PDF. It is slow and
often unreachable from outside Brazil, so the body text is best effort: fetched for
matched documents only, cached on disk, and abandoned for the run on the first
network failure, leaving the subject as the body. Text stays in Portuguese.
"""

import csv
import hashlib
import io
import logging
import re
import unicodedata
import zipfile
from collections.abc import Iterator
from datetime import date

import httpx

from .. import http
from ..config import CACHE_DIR, START_DATE
from ..models import Fact, RawRecord
from .base import Source, structured
from .notice_letters import _clean, pdf_text

log = logging.getLogger("breachcomber.sources")

DATA = "https://dados.cvm.gov.br/dados/CIA_ABERTA/DOC/IPE/DADOS/ipe_cia_aberta_{year}.zip"
CATEGORIES = {"Fato Relevante", "Comunicado ao Mercado"}
MAX_BODY = 15_000
MAX_DOC_FETCHES = 50  # per run; there are only a few dozen matches a year

# Matched on the accent-folded, lowercased subject. Bare "segurança", "ataque" or
# "invasão" are too loose (security policies, MST land invasions), bare "cyber"
# catches deals ("Aquisição da CyberCo"), and "vazamento de informação" is usually
# a leak of market-sensitive news, not a breach.
_INCIDENT = re.compile(
    r"ciberne|cyberne|ciberata|cyber ?attack|cyber ?incident|hacker|ransomware|malware|sequestro de dados"
    r"|vazamento de dados|acesso (indevido|nao autorizado)|incidente de seguranca"
    r"|invasao (em|ao|a|no|nos|de) (seu |sua |nosso |nossa )?(ambiente|sistema|rede|servidor)"
    r"|incidente (em |nos |de |na )?(sistemas|tecnologia|ti|dados)\b|ataque (externo|aos? sistemas|de hackers?)"
)
# Governance filings that mention cybersecurity without an incident.
_NOT_INCIDENT = re.compile(r"\bpolitica\b|regimento|\bcomite de\b|\bmst\b")
# IT outages ("Interrupção de Sistemas", the Cosan group's March 2020 ransomware) are
# often how an attack is first announced, but just as often a plain outage. These are
# kept only when the document text names a cyber incident, so they need RAD.
_OUTAGE = re.compile(
    r"(interrupcao|indisponibilidade|instabilidade)\w* (temporaria )?(de |do |dos |no |nos |nas |em )?"
    r"(sistemas?|rede|ambiente|servicos bancarios)|operacoes de ti|^incidente$"
)


def fold(text: str) -> str:
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()


def match(subject: str) -> str | None:
    """'incident' for a subject naming a cyber incident, 'outage' for an IT outage, else None."""
    s = fold(subject)
    if _NOT_INCIDENT.search(s):
        return None
    if _INCIDENT.search(s):
        return "incident"
    return "outage" if _OUTAGE.search(s) else None


def names_cyber_incident(text: str) -> bool:
    # Can't tell "foi alvo de ataque cibernético" from "não há indícios de ataque
    # cibernético"; accepted, as outage notices rarely bother to deny one.
    return bool(_INCIDENT.search(fold(text)))


def parse(text: str, cutoff: str) -> Iterator[dict]:
    """Matching rows delivered on/after `cutoff`, one per document (latest version)."""
    best: dict[str, dict] = {}
    for row in csv.DictReader(io.StringIO(text), delimiter=";"):
        delivered = row.get("Data_Entrega") or ""
        subject = (row.get("Assunto") or "").strip()
        if row.get("Categoria") not in CATEGORIES or delivered < cutoff or not (kind := match(subject)):
            continue
        # A re-filing (RE - Reapresentação) gets a new protocol but replaces the original.
        key = f"{row['Codigo_CVM']}|{row['Data_Referencia']}|{fold(subject)}"
        if key not in best or int(row.get("Versao") or 0) >= int(best[key].get("Versao") or 0):
            best[key] = {**row, "Assunto": subject, "key": key, "match": kind}
    yield from best.values()


def record(row: dict) -> RawRecord:
    company = row["Nome_Companhia"].strip()
    return RawRecord(
        source_key=row["key"],
        payload=row,
        org_name=company,
        reported_date=row["Data_Entrega"] or row["Data_Referencia"],
        url=row.get("Link_Download") or None,
        title=f"{company}: {row['Categoria']} - {row['Assunto']}",
        body=row["Assunto"],
    )


def document_text(content: bytes, ctype: str) -> str:
    if "pdf" in ctype or content[:5] == b"%PDF-":
        text = pdf_text(content)
    elif "html" in ctype or "text" in ctype:
        from bs4 import BeautifulSoup

        text = BeautifulSoup(content, "lxml").get_text("\n")
    else:
        text = ""
    return _clean(text)[:MAX_BODY]


class BrazilCVM(Source):
    name = "br_cvm"
    description = "Brazil CVM listed-company cyber-incident disclosures (Fato Relevante / Comunicado ao Mercado; ODbL)"
    narrative = True

    def fetch(self, since):
        cutoff = max(since or START_DATE, START_DATE)
        self._rad_ok, self._fetched = True, 0
        for year in range(int(cutoff[:4]), date.today().year + 1):
            try:
                data = http.get(DATA.format(year=year), min_interval=2).content
            except httpx.HTTPStatusError as e:
                if e.response.status_code == 404:  # the new year's file appears some days into January
                    continue
                raise
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                name = next(n for n in z.namelist() if n.endswith(".csv"))
                text = z.read(name).decode("latin-1")
            for row in parse(text, cutoff):
                rec = record(row)
                body = self._body(rec.url)
                if row["match"] == "outage" and not names_cyber_incident(body):
                    continue
                if body:
                    rec.body = f"{row['Assunto']}\n\n{body}"
                yield rec

    def _body(self, url: str | None) -> str:
        """Document text, cached; empty when RAD is unreachable or the document isn't text."""
        if not url:
            return ""
        path = CACHE_DIR / "br_cvm" / (hashlib.sha1(url.encode()).hexdigest()[:20] + ".txt")
        if path.exists():
            return path.read_text()
        if not self._rad_ok or self._fetched >= MAX_DOC_FETCHES:
            return ""
        self._fetched += 1
        try:
            resp = http.get(url, min_interval=3, retries=1, timeout=httpx.Timeout(30.0, connect=10.0))
        except httpx.HTTPStatusError as e:
            if not 400 <= e.response.status_code < 500:
                return ""
            text = ""  # gone: cache as empty so it isn't refetched
        except httpx.TransportError as e:
            log.info("br_cvm: RAD unreachable, using subjects only this run: %r", e)
            self._rad_ok = False
            return ""
        else:
            text = document_text(resp.content, resp.headers.get("content-type", ""))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return text

    def extract(self, rec: RawRecord) -> list[Fact]:
        p = rec.payload
        # Registered with CVM, so Brazilian-listed; the incident itself can be abroad (JBS USA).
        return [structured("country", "BR", 0.6, evidence=f"CVM-registered company, CNPJ {p.get('CNPJ_Companhia')}")]
