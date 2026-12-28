"""Map findings onto OWASP ASVS, UK Cyber Essentials, and UK GDPR Article 32."""

from __future__ import annotations

from crg.models import Category, Finding, FrameworkMapping

# High-signal default mappings used when a rule does not declare its own.
_CATEGORY_DEFAULTS: dict[Category, FrameworkMapping] = {
    Category.SECRET: FrameworkMapping(
        owasp_asvs=["V2.10.4", "V6.4.1", "V14.3.3"],
        uk_cyber_essentials=["Secure configuration", "User access control"],
        uk_gdpr_article_32=["Art. 32(1)(a) confidentiality", "Art. 32(1)(b) integrity"],
    ),
    Category.CODE: FrameworkMapping(
        owasp_asvs=["V5.2.4", "V5.5.2", "V14.2.1"],
        uk_cyber_essentials=["Secure configuration", "Security update management"],
        uk_gdpr_article_32=["Art. 32(1)(b) integrity", "Art. 32(1)(d) testing and evaluation"],
    ),
    Category.CONFIG: FrameworkMapping(
        owasp_asvs=["V14.1.1", "V14.3.2", "V14.4.1"],
        uk_cyber_essentials=["Secure configuration", "Firewalls"],
        uk_gdpr_article_32=["Art. 32(1)(b) confidentiality and integrity"],
    ),
    Category.DEPENDENCY: FrameworkMapping(
        owasp_asvs=["V14.2.1", "V14.2.2", "V14.2.3"],
        uk_cyber_essentials=["Security update management"],
        uk_gdpr_article_32=["Art. 32(1)(d) regular testing", "Art. 32(1)(b) resilience"],
    ),
    Category.DOCKER: FrameworkMapping(
        owasp_asvs=["V1.14.4", "V14.1.1", "V14.2.5"],
        uk_cyber_essentials=["Secure configuration", "User access control"],
        uk_gdpr_article_32=["Art. 32(1)(b) integrity and availability"],
    ),
    Category.AUTHORIZATION: FrameworkMapping(
        owasp_asvs=["V4.1.1", "V4.1.2", "V4.2.1", "V4.2.2"],
        uk_cyber_essentials=["User access control"],
        uk_gdpr_article_32=["Art. 32(1)(a) pseudonymisation and confidentiality"],
    ),
    Category.BUSINESS_LOGIC: FrameworkMapping(
        owasp_asvs=["V11.1.1", "V11.1.4", "V8.3.4", "V7.1.1"],
        uk_cyber_essentials=["User access control", "Secure configuration"],
        uk_gdpr_article_32=["Art. 32(1)(b) integrity", "Art. 32(1)(d) testing"],
    ),
    Category.CRYPTO: FrameworkMapping(
        owasp_asvs=["V6.2.1", "V6.2.5", "V9.1.1", "V9.2.1"],
        uk_cyber_essentials=["Secure configuration"],
        uk_gdpr_article_32=["Art. 32(1)(a) encryption of personal data"],
    ),
    Category.WEB: FrameworkMapping(
        owasp_asvs=["V14.4.3", "V14.4.4", "V14.5.3", "V9.1.2"],
        uk_cyber_essentials=["Secure configuration", "Firewalls"],
        uk_gdpr_article_32=["Art. 32(1)(b) confidentiality"],
    ),
    Category.POLICY: FrameworkMapping(
        owasp_asvs=["V1.1.1", "V14.1.1"],
        uk_cyber_essentials=["Secure configuration"],
        uk_gdpr_article_32=["Art. 32(1)(d) testing and evaluation"],
    ),
}

_RULE_OVERRIDES: dict[str, FrameworkMapping] = {
    "CRG-SEC-001": FrameworkMapping(
        owasp_asvs=["V2.10.4", "V6.4.1", "V14.3.3"],
        uk_cyber_essentials=["Secure configuration", "User access control"],
        uk_gdpr_article_32=["Art. 32(1)(a) confidentiality"],
    ),
    "CRG-AUTH-001": FrameworkMapping(
        owasp_asvs=["V4.1.1", "V4.1.3", "V3.5.3"],
        uk_cyber_essentials=["User access control"],
        uk_gdpr_article_32=["Art. 32(1)(a) confidentiality"],
    ),
    "CRG-AUTH-002": FrameworkMapping(
        owasp_asvs=["V4.2.1", "V4.2.2", "V4.1.3"],
        uk_cyber_essentials=["User access control"],
        uk_gdpr_article_32=["Art. 32(1)(a) confidentiality", "Art. 32(1)(b) integrity"],
    ),
    "CRG-AUTH-003": FrameworkMapping(
        owasp_asvs=["V11.1.4", "V11.1.6"],
        uk_cyber_essentials=["Secure configuration"],
        uk_gdpr_article_32=["Art. 32(1)(b) integrity"],
    ),
    "CRG-CODE-005": FrameworkMapping(
        owasp_asvs=["V9.1.1", "V9.2.1", "V9.2.2"],
        uk_cyber_essentials=["Secure configuration"],
        uk_gdpr_article_32=["Art. 32(1)(a) encryption in transit"],
    ),
    "CRG-DOCKER-001": FrameworkMapping(
        owasp_asvs=["V1.14.4", "V14.1.3"],
        uk_cyber_essentials=["User access control", "Secure configuration"],
        uk_gdpr_article_32=["Art. 32(1)(b) integrity"],
    ),
}


def mapping_for(rule_id: str, category: Category) -> FrameworkMapping:
    """Return the compliance mapping for a rule, falling back to category defaults."""
    if rule_id in _RULE_OVERRIDES:
        return _RULE_OVERRIDES[rule_id]
    return _CATEGORY_DEFAULTS.get(category, _CATEGORY_DEFAULTS[Category.POLICY])


def apply_mapping(finding: Finding) -> Finding:
    """Fill empty framework fields from the built-in control catalogue."""
    mapped = mapping_for(finding.rule_id, finding.category)
    current = finding.frameworks
    finding.frameworks = FrameworkMapping(
        owasp_asvs=current.owasp_asvs or mapped.owasp_asvs,
        uk_cyber_essentials=current.uk_cyber_essentials or mapped.uk_cyber_essentials,
        uk_gdpr_article_32=current.uk_gdpr_article_32 or mapped.uk_gdpr_article_32,
    )
    if not finding.business_impact:
        finding.business_impact = _impact_for(finding)
    return finding


def _impact_for(finding: Finding) -> str:
    impacts = {
        Category.SECRET: (
            "Exposed credentials can lead to unauthorized access to production systems "
            "and personal data, creating regulatory and customer-trust risk."
        ),
        Category.AUTHORIZATION: (
            "Missing authorization lets a caller act on another tenant's records, "
            "which is a direct confidentiality and integrity failure."
        ),
        Category.BUSINESS_LOGIC: (
            "Unprotected financial or approval flows can be replayed or abused, "
            "causing monetary loss and incomplete audit trails."
        ),
        Category.DEPENDENCY: (
            "Unpinned or unmanaged libraries make it difficult to prove which "
            "components are in production when a vulnerability is disclosed."
        ),
        Category.DOCKER: (
            "Containers running as root or on floating tags expand blast radius "
            "and undermine reproducible, least-privilege deployments."
        ),
        Category.CRYPTO: (
            "Weak cryptography or disabled TLS verification exposes personal data "
            "in transit or at rest to interception and tampering."
        ),
        Category.WEB: (
            "Permissive browser security policy increases the chance of cross-origin "
            "data theft and clickjacking against authenticated users."
        ),
        Category.CONFIG: (
            "Insecure defaults such as debug mode leak internals and weaken the "
            "production security posture required by policy."
        ),
        Category.CODE: (
            "Unsafe language features can turn untrusted input into code execution "
            "or data corruption inside the application process."
        ),
        Category.POLICY: (
            "A custom policy rule failed, indicating the codebase drifted from "
            "the organisation's declared secure-engineering baseline."
        ),
    }
    return impacts.get(finding.category, impacts[Category.POLICY])


CONTROL_CATALOGUE = {
    "owasp_asvs": {
        "V2.10.4": "Secrets are not included in source code or build artefacts.",
        "V4.1.1": "Access control is enforced on a trusted service layer.",
        "V4.2.1": "Sensitive data and APIs are protected against IDOR.",
        "V5.2.4": "Untrusted data is not evaluated as code.",
        "V6.2.1": "Approved cryptographic modules and algorithms are used.",
        "V9.1.1": "TLS is used for all client connectivity.",
        "V14.2.1": "Components are current and free of known issues.",
        "V14.4.3": "Security headers are set on HTTP responses.",
    },
    "uk_cyber_essentials": {
        "Firewalls": "Boundary and device firewalls restrict inbound services.",
        "Secure configuration": "Systems are hardened; unnecessary services removed.",
        "User access control": "Accounts and privileges follow least privilege.",
        "Malware protection": "Malware defences are applied where applicable.",
        "Security update management": "Supported software is patched promptly.",
    },
    "uk_gdpr_article_32": {
        "Art. 32(1)(a)": "Pseudonymisation and encryption of personal data.",
        "Art. 32(1)(b)": "Ongoing confidentiality, integrity, availability, and resilience.",
        "Art. 32(1)(c)": "Ability to restore availability and access in a timely manner.",
        "Art. 32(1)(d)": "Regular testing and evaluation of technical measures.",
    },
}
