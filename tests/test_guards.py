"""Authorization guard auditor tests."""

from __future__ import annotations

from pathlib import Path

from crg.guards.analyzer import audit_guards, discover_routes


def test_discovers_fastapi_flask_express_and_next_routes(sample_app: Path) -> None:
    routes = discover_routes(sample_app)
    frameworks = {route.framework for route in routes}
    assert "fastapi" in frameworks
    assert "flask" in frameworks
    assert "express" in frameworks
    assert "nextjs" in frameworks
    methods = {(route.framework, route.method, route.path) for route in routes}
    assert ("fastapi", "POST", "/invoices/{invoice_id}/pay") in methods
    assert ("flask", "DELETE", "/orders/<order_id>") in methods
    assert ("express", "DELETE", "/users/:id") in methods


def test_flags_missing_auth_and_tenant_scope(sample_app: Path) -> None:
    findings, routes = audit_guards(sample_app)
    assert routes
    rule_ids = {f.rule_id for f in findings}
    assert "CRG-AUTH-001" in rule_ids
    assert "CRG-AUTH-002" in rule_ids
    assert "CRG-AUTH-003" in rule_ids
    pay = next(r for r in routes if r.path == "/invoices/{invoice_id}/pay")
    assert pay.is_state_changing
    assert not pay.has_auth
    assert pay.has_resource_id
    assert pay.is_sensitive_business
