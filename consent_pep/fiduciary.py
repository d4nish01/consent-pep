"""A small stand-in for a data fiduciary's own API.

The point of the demo is the gate in front of the data, so the data itself is
deliberately boring: monthly payroll rows for a handful of synthetic
principals. Nothing here is derived from a real person or a real employer.
"""

from __future__ import annotations

from typing import Any

CATEGORY = "payroll"
FIELDS = ("month", "gross", "deductions", "net")


class PayrollRecords:
    def __init__(self) -> None:
        self._rows: dict[str, list[dict[str, Any]]] = {}

    def seed(self, principal_ref: str, months: int = 24, start_year: int = 2025) -> None:
        rows: list[dict[str, Any]] = []
        year, month = start_year, 1
        for _ in range(months):
            gross = 85000 + (month * 137)
            deductions = 6200 + (month * 41)
            rows.append(
                {
                    "month": f"{year:04d}-{month:02d}",
                    "gross": gross,
                    "deductions": deductions,
                    "net": gross - deductions,
                }
            )
            month += 1
            if month == 13:
                month = 1
                year += 1
        self._rows[principal_ref] = rows

    def fetch(self, principal_ref: str, from_date: str, to_date: str) -> list[dict[str, Any]]:
        rows = self._rows.get(principal_ref, [])
        return [row for row in rows if from_date[:7] <= row["month"] <= to_date[:7]]
