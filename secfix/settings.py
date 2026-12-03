"""Load config.yaml and the guidance cards, and resolve paths."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT / "config.yaml"
CARDS_PATH = ROOT / "guidance" / "cards.yaml"
RUNS_DIR = ROOT / "runs"


@dataclass(frozen=True)
class Card:
    id: str
    title: str
    text: str
    action: str  # safe | owner | never
    covers: tuple[str, ...]  # scanner check IDs; used only to score retrieval

    @property
    def body(self) -> str:
        """What retrieval ranks: title and text, never the check IDs."""
        return f"{self.title}\n{self.text}"


def load_config(path: Path = CONFIG_PATH) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def load_cards(path: Path = CARDS_PATH) -> list[Card]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))["cards"]
    cards = [
        Card(
            id=c["id"],
            title=c["title"],
            text=" ".join(c["text"].split()),
            action=c["action"],
            covers=tuple(c.get("covers") or ()),
        )
        for c in raw
    ]
    ids = [c.id for c in cards]
    if len(ids) != len(set(ids)):
        raise ValueError("guidance card ids must be unique")
    bad = [c.id for c in cards if c.action not in {"safe", "owner", "never"}]
    if bad:
        raise ValueError(f"cards with an unknown action: {bad}")
    return cards
