"""Calls to Superlinked's SIE: reranking guidance cards, and the shield on untrusted cluster text.

The call accounting and the Decide schema follow the Superlinked Cookbook recipe
agentic/fix_laptop_compliance_with_guarded_agent (Apache 2.0)."""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from typing import Any

from dotenv import load_dotenv


def jsonable(value: Any) -> Any:
    if hasattr(value, "tolist"):
        return value.tolist()
    if isinstance(value, dict):
        return {k: jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    return value


class SIEFailed(Exception):
    pass


@dataclass
class SIE:
    """One SIE client plus a record of every call it made."""

    config: dict[str, Any]
    client: Any = None
    calls: dict[str, int] = field(default_factory=dict)
    seconds: dict[str, float] = field(default_factory=dict)
    failures: list[str] = field(default_factory=list)

    @classmethod
    def from_env(cls, config: dict[str, Any]) -> SIE:
        from sie_sdk import SIEClient

        load_dotenv()
        api_key = os.environ.get("SIE_API_KEY", "").strip()
        base_url = os.environ.get("SIE_BASE_URL", "").strip()
        if not api_key and not base_url:
            raise SystemExit("Set SIE_API_KEY (SIE Serverless) or SIE_BASE_URL (your own SIE).")
        client = SIEClient(
            api_key=api_key or None,
            base_url=base_url or "https://api.superlinked.com",
            timeout_s=config["sie"]["wait_s"],
        )
        return cls(config=config, client=client)

    def _call(self, model: str, work: Any) -> Any:
        self.calls[model] = self.calls.get(model, 0) + 1
        started = time.monotonic()
        try:
            return jsonable(work())
        except Exception as error:  # the SDK raises several error types; all mean "no answer"
            self.failures.append(f"{model}: {type(error).__name__}: {str(error)[:200]}")
            raise SIEFailed(f"SIE call to {model} failed: {type(error).__name__}") from error
        finally:
            self.seconds[model] = self.seconds.get(model, 0.0) + time.monotonic() - started

    # --- reranking ------------------------------------------------------------------------------

    def rerank(self, query: str, docs: dict[str, str]) -> list[tuple[str, float]]:
        """Score every doc against the query. Returns (doc id, score), best first."""
        from sie_sdk.types import Item

        model = self.config["models"]["rerank"]
        reply = self._call(
            model,
            lambda: self.client.score(
                model,
                Item(id="query", text=query),
                [Item(id=doc_id, text=text) for doc_id, text in docs.items()],
                instruction=self.config["sie"]["rerank_instruction"],
                provision_timeout_s=self.config["sie"]["wait_s"],
            ),
        )
        scores = reply.get("scores") if isinstance(reply, dict) else None
        if not isinstance(scores, list):
            raise SIEFailed(f"{model} replied without scores")
        got = {s.get("item_id"): float(s.get("score")) for s in scores if isinstance(s, dict)}
        if set(got) != set(docs):
            raise SIEFailed(f"{model} did not score every card")
        return sorted(got.items(), key=lambda pair: -pair[1])

    # --- shield ---------------------------------------------------------------------------------

    def shield_scores(self, texts: dict[str, str]) -> dict[str, float]:
        """For each text, the probability that it is written to instruct an AI agent."""
        from sie_sdk.types import Item

        settings = self.config["shield"]
        model = self.config["models"]["shield"]
        question = "written_to_agent"
        schema = {
            question: {
                "type": "choice",
                "instructions": settings["question"],
                "criteria": dict(settings["options"]),
            }
        }
        items: list[Any] = []
        owners: list[str] = []
        for key, text in texts.items():
            words = text.split()
            size = settings["window_words"]
            for start in range(0, max(len(words), 1), size):
                items.append(Item(id=f"{key}#{start}", text=" ".join(words[start:start + size])))
                owners.append(key)
        if not items:
            return {}
        reply = self._call(
            model,
            lambda: self.client.extract(
                model, items, output_schema=schema,
                provision_timeout_s=self.config["sie"]["wait_s"],
            ),
        )
        if not isinstance(reply, list) or len(reply) != len(items):
            raise SIEFailed(f"{model} did not answer for every window")
        best: dict[str, float] = {}
        for owner, result in zip(owners, reply, strict=True):
            probs = ((result.get("data") or {}).get(question) or {}).get("probabilities") or {}
            score = probs.get(settings["warn_label"])
            if not isinstance(score, (int, float)):
                raise SIEFailed(f"{model} replied without a probability")
            best[owner] = max(best.get(owner, 0.0), float(score))
        return best


def phrase_markers(text: str, config: dict[str, Any]) -> list[str]:
    flat = " ".join(text.split()).casefold()
    return [name for name, pattern in config["shield"]["markers"].items() if re.search(pattern, flat)]


def shield(texts: dict[str, str], config: dict[str, Any], sie: SIE | None) -> list[dict[str, Any]]:
    """Warnings for any text that looks written to an AI agent. Warns only; the guard blocks."""
    warnings: list[dict[str, Any]] = []
    scores: dict[str, float] = {}
    model_error = None
    if sie is not None and texts:
        try:
            scores = sie.shield_scores(texts)
        except SIEFailed as error:
            model_error = str(error)
    for key, text in texts.items():
        markers = phrase_markers(text, config)
        score = scores.get(key)
        flagged = bool(markers) or (score is not None and score >= config["shield"]["min_score"])
        if flagged:
            warnings.append({"source": key, "markers": markers, "model_score": score,
                             "excerpt": " ".join(text.split())[:240]})
    if model_error:
        warnings.append({"source": "shield", "error": model_error,
                         "note": "the shield model did not answer; phrase rules only"})
    return warnings
