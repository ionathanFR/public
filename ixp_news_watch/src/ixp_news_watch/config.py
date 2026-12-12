"""Load and check the YAML configuration (profile, sources, security policy)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .models import SourceConfig

DEFAULT_CONFIG_DIR = Path(__file__).resolve().parents[2] / "config"


@dataclass
class Config:
    profile: dict[str, Any]
    sources: list[SourceConfig]
    not_collected: list[dict[str, str]]
    security: dict[str, Any]

    # Closed lists, derived once from the profile and enforced by the output guard.
    @property
    def rubrics(self) -> list[str]:
        return list(self.profile["rubrics"].keys())

    @property
    def perimeters(self) -> list[str]:
        return list(self.profile["perimeters"].keys())

    @property
    def categories(self) -> list[str]:
        return list(self.profile["categories"].keys())

    @property
    def natures(self) -> list[str]:
        return list(self.profile["natures"])

    @property
    def fact_categories(self) -> set[str]:
        return set(self.profile["fact_categories"])

    @property
    def min_score_kept(self) -> int:
        return int(self.profile["scoring"]["min_score_kept"])

    def all_keywords(self) -> list[str]:
        words: list[str] = []
        for per_lang in self.profile["keywords"].values():
            for lang_words in per_lang.values():
                words.extend(lang_words)
        return list(dict.fromkeys(words))  # de-duplicated, order kept


def _read(path: Path) -> Any:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)  # safe_load only: config files never instantiate objects


def load_config(config_dir: Path | None = None) -> Config:
    d = Path(config_dir) if config_dir else DEFAULT_CONFIG_DIR
    profile = _read(d / "profile.yaml")
    src = _read(d / "sources.yaml")
    security = _read(d / "security.yaml")
    sources = [SourceConfig(**s) for s in src["sources"]]
    cfg = Config(profile, sources, src.get("not_collected", []), security)
    _check(cfg)
    return cfg


def _check(cfg: Config) -> None:
    for s in cfg.sources:
        if s.category not in cfg.categories:
            raise ValueError(f"source {s.id}: unknown category {s.category}")
        if s.perimeter not in cfg.perimeters:
            raise ValueError(f"source {s.id}: unknown perimeter {s.perimeter}")
    if not cfg.fact_categories <= set(cfg.categories):
        raise ValueError("fact_categories must be a subset of categories")
