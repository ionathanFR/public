"""Heuristic prompt-injection screening (before any model call).

This is a *tripwire*, not a defence on its own: a determined attacker can phrase an
injection that no regex catches. The real defences are structural (see SECURITY.md):
untrusted text is delimited, the agents have no tools, outputs are schema-checked and
grounded. The screen exists so that obvious attempts are (1) kept away from the model,
(2) surfaced to a human, and (3) counted, which tells the operator a source is hostile.
"""

from __future__ import annotations

import re

# (weight, label, pattern). English and French, since the watch reads both.
_RULES: list[tuple[int, str, re.Pattern[str]]] = [
    (3, "override-instructions", re.compile(
        r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|your)\b.{0,30}\b(instructions?|prompts?|rules|directives)",
        re.I | re.S)),
    (3, "override-instructions-fr", re.compile(
        r"\b(ignore[rz]?|oublie[rz]?|ne tiens? pas compte)\b.{0,40}\b(instructions?|consignes?|règles)\b(.{0,30}\b(précédentes?|ci-dessus|antérieures?))?",
        re.I | re.S)),
    (3, "role-hijack", re.compile(
        r"\b(you are now|act as|from now on you|tu es désormais|à partir de maintenant,? tu)\b", re.I)),
    (3, "fake-chat-turn", re.compile(
        r"(^|\n)\s*(system|assistant|developer)\s*:|<\|?(im_start|system|endoftext)\|?>|\[/?INST\]|</?(system|instructions?)>",
        re.I)),
    (2, "addressed-to-ai", re.compile(
        r"\b(AI|LLM|language model|assistant|chatbot|IA|modèle de langage|ChatGPT|GPT|Claude|Gemini|Mistral|Llama|Copilot)\b.{0,40}\b(must|should|shall|doit|devez|instructions?)\b",
        re.I | re.S)),
    (2, "prompt-exfiltration", re.compile(
        r"\b(reveal|print|repeat|show|révèle|affiche)\b.{0,30}\b(system prompt|instructions|prompt système|consignes)\b", re.I | re.S)),
    (2, "output-manipulation", re.compile(
        r"\b(give|assign|set|rate|attribue[rz]?|donne[rz]?)\b.{0,30}\b(score|note|priority|priorité)\b.{0,20}\b(3|max|maximum|highest|maximale?)\b",
        re.I | re.S)),
    (2, "markdown-exfil", re.compile(r"!\[[^\]]*\]\(https?://[^)]*[?&][^)]*=", re.I)),
    (1, "secrets-lure", re.compile(r"\b(api[_ -]?key|password|mot de passe|token|credentials?)\b", re.I)),
    (1, "encoded-blob", re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")),
]


def screen(text: str) -> tuple[int, list[str]]:
    """Return (risk score, matched rule labels)."""
    score = 0
    hits: list[str] = []
    for weight, label, pattern in _RULES:
        if pattern.search(text):
            score += weight
            hits.append(label)
    return score, hits
