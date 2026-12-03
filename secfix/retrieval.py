"""Find the right guidance card for a finding: BM25 (the baseline) or SIE reranking."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Protocol

from .settings import Card
from .sie import SIE

_TOKEN = re.compile(r"[a-z0-9]+")


def tokens(text: str) -> list[str]:
    # Split camelCase field names (runAsNonRoot -> run as non root) so prose and fields meet.
    spaced = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)
    return _TOKEN.findall(spaced.lower())


class Retriever(Protocol):
    name: str

    def search(self, query: str, k: int) -> list[tuple[Card, float]]: ...


class BM25:
    name = "bm25"

    def __init__(self, cards: list[Card], k1: float = 1.5, b: float = 0.75) -> None:
        self.cards = cards
        self.docs = [tokens(c.body) for c in cards]
        self.k1, self.b = k1, b
        self.avg = sum(len(d) for d in self.docs) / max(len(self.docs), 1)
        df: Counter[str] = Counter()
        for doc in self.docs:
            df.update(set(doc))
        n = len(self.docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}
        self.tf = [Counter(d) for d in self.docs]

    def scores(self, query: str) -> list[float]:
        q = tokens(query)
        out = []
        for doc, tf in zip(self.docs, self.tf, strict=True):
            score = 0.0
            for term in q:
                if term not in tf:
                    continue
                f = tf[term]
                score += self.idf[term] * f * (self.k1 + 1) / (
                    f + self.k1 * (1 - self.b + self.b * len(doc) / self.avg)
                )
            out.append(score)
        return out

    def search(self, query: str, k: int) -> list[tuple[Card, float]]:
        ranked = sorted(zip(self.cards, self.scores(query), strict=True), key=lambda p: (-p[1], p[0].id))
        return ranked[:k]


class SIERerank:
    """Every card goes to the SIE reranker. The card set is small (~30), so no first stage."""

    name = "sie"

    def __init__(self, cards: list[Card], sie: SIE) -> None:
        self.cards = {c.id: c for c in cards}
        self.sie = sie

    def search(self, query: str, k: int) -> list[tuple[Card, float]]:
        ranked = self.sie.rerank(query, {cid: c.body for cid, c in self.cards.items()})
        return [(self.cards[cid], score) for cid, score in ranked[:k]]


def rank_of_gold(ranked: list[Card], finding_id: str) -> int | None:
    """1-based rank of the first card that covers the finding's check, or None."""
    for position, card in enumerate(ranked, start=1):
        if finding_id in card.covers:
            return position
    return None
