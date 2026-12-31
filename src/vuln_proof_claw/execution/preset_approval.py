"""Turn an approver-authored preset into one exact, single-use approval.

The API and the model-driven hunter both apply presets. They share this function so a
preset cannot mean one thing to an operator and another to an agent: what the approver
wrote is matched in one place, and every use still leaves its own approval record.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from vuln_proof_claw.audit import record_audit_event
from vuln_proof_claw.domain.action_state import transition_action
from vuln_proof_claw.domain.enums import ActionState
from vuln_proof_claw.domain.models import Action, Approval
from vuln_proof_claw.persistence.models import ApprovalPresetRecord
from vuln_proof_claw.persistence.repositories import (
    ActionRepository,
    ApprovalRepository,
    EngagementRepository,
    Stored,
)


class PresetRefusedError(Exception):
    """The preset does not cover this action. ``code`` is stable and safe to show."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def target_matches_prefix(target: str, prefix: str) -> bool:
    """Return whether a target sits under a preset prefix, on a path boundary."""
    target_url = urlsplit(target)
    prefix_url = urlsplit(prefix)
    target_port = target_url.port or (443 if target_url.scheme == "https" else 80)
    prefix_port = prefix_url.port or (443 if prefix_url.scheme == "https" else 80)
    prefix_path = prefix_url.path.rstrip("/") or "/"
    path_matches = prefix_path in {"/", target_url.path} or target_url.path.startswith(
        f"{prefix_path}/"
    )
    return (
        target_url.scheme == prefix_url.scheme
        and target_url.hostname == prefix_url.hostname
        and target_port == prefix_port
        and path_matches
    )


def require_preset_covers(preset: ApprovalPresetRecord, action: Action) -> None:
    """Raise unless the preset covers this exact action."""
    if not preset.enabled:
        raise PresetRefusedError("approval_preset_disabled")
    if action.action_type not in preset.action_types:
        raise PresetRefusedError("preset_action_type_mismatch")
    if not any(
        target_matches_prefix(action.normalized_target, prefix)
        for prefix in preset.target_prefixes
    ):
        raise PresetRefusedError("preset_target_mismatch")
    if int(action.risk_level.value[1]) > int(preset.maximum_risk[1]):
        raise PresetRefusedError("preset_risk_exceeded")


def apply_preset(
    session: Session,
    stored_action: Stored[Action],
    preset: ApprovalPresetRecord,
    *,
    actor: str,
    at: datetime,
) -> tuple[Stored[Action], Approval]:
    """Approve and queue one pending action. The caller owns the transaction."""
    action = stored_action.entity
    require_preset_covers(preset, action)
    engagement = EngagementRepository(session).get(action.engagement_id)
    if engagement is None:
        raise PresetRefusedError("engagement_missing")
    approval = Approval(
        engagement_id=action.engagement_id,
        action_type=action.action_type,
        normalized_target=action.normalized_target,
        parameter_digest=action.parameter_digest,
        risk_level=action.risk_level,
        expires_at=min(
            at + timedelta(seconds=preset.approval_ttl_seconds), engagement.entity.ends_at
        ),
        permitted_executions=1,
        approver=preset.created_by,
        approved_at=at,
    )
    ApprovalRepository(session).add(approval)
    queued = transition_action(action, ActionState.QUEUED, approval=approval, at=at)
    saved = ActionRepository(session).save(queued, expected_version=stored_action.version)
    record_audit_event(
        session,
        action.engagement_id,
        "approval_preset.applied",
        actor,
        {"preset_id": preset.id, "action_id": action.id, "approval_id": approval.id},
        at=at,
    )
    return saved, approval


__all__ = [
    "PresetRefusedError",
    "apply_preset",
    "require_preset_covers",
    "target_matches_prefix",
]
