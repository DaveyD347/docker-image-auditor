"""Core data types: severities, rules and findings."""

from __future__ import annotations

import enum
from collections.abc import Callable
from dataclasses import dataclass, field


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            names = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {names})") from None

    @property
    def label(self) -> str:
        return self.name.lower()

    @property
    def sarif_level(self) -> str:
        if self >= Severity.HIGH:
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"

    @property
    def security_severity(self) -> str:
        """Numeric score GitHub code scanning uses to rank alerts."""
        return {0: "0.0", 1: "3.0", 2: "5.5", 3: "8.0", 4: "9.5"}[int(self)]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    description: str
    fix: str
    cis: str | None = None
    kind: str = "dockerfile"  # "dockerfile" or "image"

    @property
    def help_uri(self) -> str:
        return f"https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#{self.id.lower()}"


@dataclass
class Finding:
    rule: Rule
    message: str
    target: str
    line: int | None = None
    severity: Severity | None = None  # overrides rule.severity when set
    evidence: str | None = None
    context: dict[str, str] = field(default_factory=dict)

    @property
    def rule_id(self) -> str:
        return self.rule.id

    @property
    def effective_severity(self) -> Severity:
        return self.severity if self.severity is not None else self.rule.severity

    def sort_key(self) -> tuple:
        return (self.target, -int(self.effective_severity), self.line or 0, self.rule.id, self.message)


@dataclass
class Report:
    """Findings for one scanned target (a Dockerfile or an image)."""

    target: str
    kind: str  # "dockerfile" or "image"
    findings: list[Finding] = field(default_factory=list)
    summary: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    error: str | None = None  # set when the target could not be scanned at all

    def counts(self) -> dict[str, int]:
        out = {s.label: 0 for s in reversed(Severity)}
        for f in self.findings:
            out[f.effective_severity.label] += 1
        return out

    def worst(self) -> Severity | None:
        return max((f.effective_severity for f in self.findings), default=None)


RuleFunc = Callable[..., object]


class Registry:
    """Holds rule metadata and the check functions that implement them."""

    def __init__(self) -> None:
        self.rules: dict[str, Rule] = {}
        self.checks: dict[str, RuleFunc] = {}

    def register(self, rule: Rule) -> Callable[[RuleFunc], RuleFunc]:
        if rule.id in self.rules:
            raise ValueError(f"duplicate rule id {rule.id}")

        def deco(func: RuleFunc) -> RuleFunc:
            self.rules[rule.id] = rule
            self.checks[rule.id] = func
            return func

        return deco

    def define(self, rule: Rule) -> Rule:
        """Register metadata for a rule whose check lives elsewhere."""
        if rule.id in self.rules:
            raise ValueError(f"duplicate rule id {rule.id}")
        self.rules[rule.id] = rule
        return rule


REGISTRY = Registry()
