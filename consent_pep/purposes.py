"""Purpose hierarchies, inheritance and conflict resolution.

Two ideas, both taken from current work on consent-based access control:

1. Consent is granted for a purpose that sits in a tree. A consent for a broad
   purpose covers the narrower purposes beneath it. A consent for a narrow
   purpose never covers its parent, so nothing widens by accident. Anything the
   tree does not know is refused.

2. When several sources report different states for the same purpose, the
   restrictive one wins. A withdrawal from one source is not overridden by a
   "given" from another; it is flagged for reconciliation instead, and
   processing stays off until a human settles it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

DEFAULT_TREE: dict[str, str | None] = {
    "pp_employment_administration": None,
    "pp_payroll_processing": "pp_employment_administration",
    "pp_payroll_analytics": "pp_payroll_processing",
    "pp_statutory_reporting": "pp_payroll_processing",
    "pp_benefits_administration": "pp_employment_administration",
    "pp_marketing": None,
    "pp_recruitment": None,
}

GIVEN = "given"
WITHDRAWN = "withdrawn"
DENIED = "denied"
EXPIRED = "expired"
UNKNOWN = "unknown"

RESTRICTIVE_ORDER = (WITHDRAWN, DENIED, EXPIRED)


class PurposeTree:
    def __init__(self, edges: dict[str, str | None] | None = None) -> None:
        self._parent = dict(edges or DEFAULT_TREE)
        self._children: dict[str, set[str]] = {}
        for child, parent in self._parent.items():
            if parent is not None:
                self._children.setdefault(parent, set()).add(child)
        for node in self._parent.values():
            if node is not None and node not in self._parent:
                raise ValueError(f"purpose {node!r} is used as a parent but not declared")

    def known(self, purpose: str) -> bool:
        return purpose in self._parent

    def parent(self, purpose: str) -> str | None:
        return self._parent.get(purpose)

    def ancestors(self, purpose: str) -> list[str]:
        seen: list[str] = []
        node = self._parent.get(purpose)
        while node is not None and node not in seen:
            seen.append(node)
            node = self._parent.get(node)
        return seen

    def descendants(self, purpose: str) -> set[str]:
        found: set[str] = set()
        stack = list(self._children.get(purpose, ()))
        while stack:
            node = stack.pop()
            if node in found:
                continue
            found.add(node)
            stack.extend(self._children.get(node, ()))
        return found

    def covers(self, granted: Iterable[str], requested: str) -> bool:
        """True when a consent for one of ``granted`` authorises ``requested``."""
        if not self.known(requested):
            return False
        for purpose in granted:
            if purpose == requested:
                return True
            if purpose in self._parent and requested in self.descendants(purpose):
                return True
        return False

    def path(self, purpose: str) -> str:
        chain = [purpose, *self.ancestors(purpose)]
        return " < ".join(reversed(chain))


@dataclass
class Resolution:
    status: str
    needs_reconciliation: bool
    sources: dict[str, str]

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "needs_reconciliation": self.needs_reconciliation,
            "sources": self.sources,
        }


class PurposeLedger:
    """Per-source consent state for one principal and purpose."""

    def __init__(self, store) -> None:
        self._store = store

    def record(self, principal_ref: str, purpose_id: str, source: str, status: str, sequence: int, at: str) -> None:
        if status not in (GIVEN, WITHDRAWN, DENIED, EXPIRED):
            raise ValueError(f"unknown consent status {status!r}")
        self._store.record_purpose_state(principal_ref, purpose_id, source, status, sequence, at)

    def resolve(self, principal_ref: str, purpose_id: str) -> Resolution:
        rows = self._store.purpose_states(principal_ref, purpose_id)
        latest: dict[str, tuple[int, str]] = {}
        for row in rows:
            current = latest.get(row["source"])
            if current is None or int(row["sequence"]) > current[0]:
                latest[row["source"]] = (int(row["sequence"]), row["status"])
        if not latest:
            return Resolution(UNKNOWN, False, {})
        sources = {source: status for source, (_, status) in latest.items()}
        restrictive = [status for status in RESTRICTIVE_ORDER if status in sources.values()]
        if restrictive:
            status = restrictive[0]
            needs_reconciliation = GIVEN in sources.values()
            return Resolution(status, needs_reconciliation, sources)
        return Resolution(GIVEN, False, sources)
