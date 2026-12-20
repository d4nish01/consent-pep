from __future__ import annotations

from consent_pep.purposes import DENIED, GIVEN, UNKNOWN, WITHDRAWN, PurposeLedger, PurposeTree


def test_inheritance_runs_downwards_only():
    tree = PurposeTree()
    assert tree.covers(["pp_employment_administration"], "pp_payroll_analytics")
    assert not tree.covers(["pp_payroll_analytics"], "pp_payroll_processing")
    assert not tree.covers(["pp_payroll_analytics"], "pp_marketing")


def test_unknown_purpose_is_never_covered():
    tree = PurposeTree()
    assert not tree.covers(["pp_payroll_analytics"], "pp_invented")


def test_path_and_descendants():
    tree = PurposeTree()
    assert tree.path("pp_payroll_analytics") == (
        "pp_employment_administration < pp_payroll_processing < pp_payroll_analytics"
    )
    assert "pp_payroll_analytics" in tree.descendants("pp_employment_administration")


def test_ledger_unknown_without_rows(service):
    ledger = PurposeLedger(service.store)
    assert ledger.resolve("pr_nobody", "pp_payroll_analytics").status == UNKNOWN


def test_withdrawal_wins_and_flags_reconciliation(service):
    ledger = PurposeLedger(service.store)
    ledger.record("pr_1", "pp_payroll_analytics", "cm:a", GIVEN, 1, "2026-12-01T00:00:00Z")
    ledger.record("pr_1", "pp_payroll_analytics", "cm:b", WITHDRAWN, 1, "2026-12-02T00:00:00Z")
    resolution = ledger.resolve("pr_1", "pp_payroll_analytics")
    assert resolution.status == WITHDRAWN
    assert resolution.needs_reconciliation is True
    assert resolution.sources == {"cm:a": GIVEN, "cm:b": WITHDRAWN}


def test_lower_sequence_is_ignored(service):
    ledger = PurposeLedger(service.store)
    ledger.record("pr_2", "pp_payroll_analytics", "cm:a", WITHDRAWN, 5, "2026-12-01T00:00:00Z")
    ledger.record("pr_2", "pp_payroll_analytics", "cm:a", GIVEN, 4, "2026-12-02T00:00:00Z")
    assert ledger.resolve("pr_2", "pp_payroll_analytics").status == WITHDRAWN


def test_denied_is_restrictive(service):
    ledger = PurposeLedger(service.store)
    ledger.record("pr_3", "pp_payroll_analytics", "cm:a", GIVEN, 1, "2026-12-01T00:00:00Z")
    ledger.record("pr_3", "pp_payroll_analytics", "cm:b", DENIED, 1, "2026-12-01T00:00:00Z")
    resolution = ledger.resolve("pr_3", "pp_payroll_analytics")
    assert resolution.status == DENIED
    assert resolution.needs_reconciliation is True
