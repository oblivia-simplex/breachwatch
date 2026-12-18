import io
import zipfile
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from breachcomber.sources import br_cvm
from breachcomber.sources.br_cvm import BrazilCVM, match, parse

# Real rows from CVM's IPE index (ODbL), kept in the published Latin-1 encoding.
FIX = Path(__file__).parent / "fixtures" / "br_cvm" / "ipe_sample.csv"


def sample() -> str:
    return FIX.read_bytes().decode("latin-1")


def test_match_keywords():
    assert match("Ataque cibernético") == "incident"
    assert match("Identificação de alteração em ambiente de tecnologia da informação indicando um ransomware") == "incident"
    assert match("Braskem comunica sobre invasão em seu ambiente de Tecnologia da Informação") == "incident"
    assert match("Incidente TI") == "incident" and match("Incidente de Dados Smiles") == "incident"
    assert match("Interrupção de sistemas") == "outage" and match("Indisponibilidade temporária de sistemas") == "outage"
    for subject in ("Política de Segurança da Informação", "ESCLARECIMENTO SOBRE INVASÃO DO MST", "Vazamento de Informação",
                    "Incorporação da Cyberco Brasil pela TIS", "Seguregação e alienação dos serviços de Cybersegurança",
                    "Vale informa sobre incidente na ferrovia EFVM", "Indisponibilidade financeira determinada pela Justiça"):
        assert match(subject) is None, subject


def test_parse_filters_and_keeps_latest_version():
    rows = list(parse(sample(), "2020-01-01"))
    subjects = sorted((r["Nome_Companhia"], r["match"]) for r in rows)
    assert subjects == [
        ("COSAN S.A.", "outage"), ("FLEURY SA", "incident"), ("GOL LINHAS AEREAS INTELIGENTES SA", "incident"),
        ("METALFRIO SOLUTIONS S/A", "incident"), ("ULTRAPAR PARTICIPAÇÕES SA", "incident"),
    ]
    metalfrio = next(r for r in rows if r["Nome_Companhia"].startswith("METALFRIO"))
    assert metalfrio["Versao"] == "2" and metalfrio["Tipo_Apresentacao"].startswith("RE")
    assert [r["Nome_Companhia"] for r in parse(sample(), "2024-01-01")] == ["METALFRIO SOLUTIONS S/A", "GOL LINHAS AEREAS INTELIGENTES SA"]


@pytest.fixture
def offline(monkeypatch, tmp_path):
    """Serve the fixture as every year's zip; documents come from `docs` (URL -> response or exception)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("ipe_cia_aberta_2024.csv", FIX.read_bytes())
    docs = {}

    def get(url, **kw):
        if url.startswith("https://dados.cvm.gov.br/"):
            if "_2024." not in url:
                raise httpx.HTTPStatusError("404", request=None, response=SimpleNamespace(status_code=404))
            return SimpleNamespace(content=buf.getvalue(), headers={})
        doc = docs.get(url, httpx.ConnectTimeout("timed out"))
        if isinstance(doc, Exception):
            raise doc
        return doc

    monkeypatch.setattr(br_cvm.http, "get", get)
    monkeypatch.setattr(br_cvm, "CACHE_DIR", tmp_path)
    return docs


def _link(company: str) -> str:
    return next(r["Link_Download"] for r in parse(sample(), "2020-01-01") if r["Nome_Companhia"].startswith(company))


def test_fetch_without_rad_uses_subject_and_drops_outages(offline):
    recs = list(BrazilCVM().fetch("2020-01-01"))
    assert [r.org_name for r in recs] == ["ULTRAPAR PARTICIPAÇÕES SA", "FLEURY SA", "METALFRIO SOLUTIONS S/A",
                                          "GOL LINHAS AEREAS INTELIGENTES SA"]
    fleury = recs[1]
    assert fleury.reported_date == "2023-05-08" and fleury.body == "Ataque cibernético"
    assert fleury.title == "FLEURY SA: Fato Relevante - Ataque cibernético"
    assert fleury.url.startswith("https://www.rad.cvm.gov.br/ENET/frmDownloadDocumento.aspx")
    assert {(f.field, f.value) for f in BrazilCVM().extract(fleury)} == {("country", "BR")}


def test_fetch_with_document_text_confirms_outage(offline, tmp_path):
    html = "<html><body><p>A Cosan informa que identificou um ataque cibernético (ransomware) em seus sistemas.</p></body></html>"
    offline[_link("COSAN")] = SimpleNamespace(content=html.encode(), headers={"content-type": "text/html"})
    offline[_link("FLEURY")] = SimpleNamespace(content=b"<p>O Grupo Fleury sofreu um ataque.</p>", headers={"content-type": "text/html"})
    # Documents are fetched in file order (Cosan, Ultrapar, Fleury...): Ultrapar's timeout ends RAD
    # fetching for the run, so make it answer too.
    offline[_link("ULTRAPAR")] = SimpleNamespace(content=b"%PDF-broken", headers={"content-type": "application/pdf"})
    recs = {r.org_name: r for r in BrazilCVM().fetch(None)}
    assert "ransomware" in recs["COSAN S.A."].body and recs["COSAN S.A."].body.startswith("Interrupção de sistemas\n\n")
    assert recs["FLEURY SA"].body.endswith("O Grupo Fleury sofreu um ataque.")
    assert recs["ULTRAPAR PARTICIPAÇÕES SA"].body == "Incidente cibernético"  # unreadable PDF: subject only
    assert len(list((tmp_path / "br_cvm").iterdir())) == 3  # Metalfrio timed out and isn't cached; GOL was never tried
