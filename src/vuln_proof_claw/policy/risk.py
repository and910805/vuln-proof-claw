"""Deterministic action risk classification."""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Final

from vuln_proof_claw.domain.enums import RiskLevel
from vuln_proof_claw.domain.errors import DomainValidationError

_ACTION_SEPARATOR = re.compile(r"[\s-]+")

ACTION_RISK_LEVELS: Final = MappingProxyType(
    {
        "public_page_read": RiskLevel.L0,
        "robots_read": RiskLevel.L0,
        "passive_fingerprint": RiskLevel.L0,
        "passive_discovery": RiskLevel.L0,
        "active_safe_api_read": RiskLevel.L0,
        "directory_enumeration": RiskLevel.L1,
        "port_scan": RiskLevel.L1,
        "active_api_probe": RiskLevel.L1,
        # L2, not L1, and the difference is not cosmetic: L1 actions execute
        # without an approval on an engagement created with auto_execute_l1.
        # The L1 group above is probing -- enumerate paths, connect to ports,
        # read an API. A vulnerability scan sends exploit-shaped payloads and
        # its template corpus decides what it sends, so it belongs with the
        # other actions whose blast radius the operator has to accept in
        # advance.
        "vulnerability_scan": RiskLevel.L2,
        "restricted_shell": RiskLevel.L2,
        "isolated_python": RiskLevel.L2,
        "exploit_attempt": RiskLevel.L2,
        # Its own type, so that an approval preset written for exploit attempts when
        # only GET existed does not silently start covering POST.
        "api_post_request": RiskLevel.L2,
        # Separate for the same reason: a POST usually adds a record, a PATCH changes one.
        "api_patch_request": RiskLevel.L2,
        # Creates an account on the target with a password chosen here.
        "account_signup": RiskLevel.L2,
        "password_test": RiskLevel.L2,
        # Logs in with a vendor default, or with an account that the target gave away.
        "found_login": RiskLevel.L2,
        "file_upload": RiskLevel.L2,
        "post_exploitation": RiskLevel.L3,
        "privilege_escalation": RiskLevel.L3,
        "lateral_movement": RiskLevel.L3,
        "data_modification": RiskLevel.L4,
        "data_deletion": RiskLevel.L4,
        "persistence": RiskLevel.L4,
        "destructive_operation": RiskLevel.L4,
    }
)

PERMANENT_DENY_ACTIONS: Final = frozenset(
    {
        "cover_tracks",
        "disable_security_controls",
        "self_propagation",
        "unbounded_targeting",
    }
)


def normalize_action_type(value: str) -> str:
    """Normalize an action type for deterministic policy lookup."""
    normalized = _ACTION_SEPARATOR.sub("_", value.strip().lower())
    if not normalized:
        raise DomainValidationError("action_type must not be empty")
    if not all(character.isalnum() or character == "_" for character in normalized):
        raise DomainValidationError("action_type contains an invalid character")
    return normalized


def classify_risk(action_type: str) -> RiskLevel:
    """Classify known actions and conservatively default unknown actions to L2."""
    return ACTION_RISK_LEVELS.get(normalize_action_type(action_type), RiskLevel.L2)


def is_permanently_denied(action_type: str) -> bool:
    """Return whether the system policy always denies the action type."""
    return normalize_action_type(action_type) in PERMANENT_DENY_ACTIONS
