"""Source collector interface and registry.

A source yields RawRecords (`fetch`) and turns one of its own records into
facts it can state with confidence from structured fields (`extract`).
Free-text interpretation of `title`/`body` is left to the generic rule and
LLM extractors in `breachcomber.enrich`, which run over every source.
"""

from collections.abc import Iterator

from ..models import Fact, RawRecord

REGISTRY: dict[str, type["Source"]] = {}


class Source:
    name: str = ""
    description: str = ""
    # Sources that only publish news text (no structured victim fields) set this
    # so resolution matches them to incidents instead of creating new ones from
    # every article.
    is_news: bool = False
    # Whether title/body narrate the incident itself (news, disclosures, breach
    # write-ups), so the generic rule/LLM extractors should run on them. False
    # for sources whose text is unrelated boilerplate (e.g. a victim's "about us").
    narrative: bool = False

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        if cls.name:
            REGISTRY[cls.name] = cls

    def available(self) -> str | None:
        """Return a reason string if this source can't run (e.g. missing key), else None."""
        return None

    def fetch(self, since: str | None) -> Iterator[RawRecord]:
        """Yield records published on/after `since` (ISO date). `since=None` means full backfill."""
        raise NotImplementedError

    def extract(self, rec: RawRecord) -> list[Fact]:
        return []


def structured(field: str, value, confidence: float = 0.9, qualifier: str = "", evidence: str | None = None) -> Fact:
    return Fact(field=field, value=str(value), method="structured", confidence=confidence,
                qualifier=qualifier, evidence=evidence)
