"""Phase 3 RL Adaptive Deception Engine REST API endpoints (mounted at /api/v1)."""

from math import ceil
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from backend.app.api.deps import get_rl_service
from backend.app.core.exceptions import (
    CrossTenantAccessDeniedException,
    ResourceNotFoundException,
)
from backend.app.core.ingest_auth import verify_ingest_or_service_api_key
from backend.app.core.security import verify_service_api_key
from backend.app.schemas.rl import (
    PaginatedRLDecisionsResponse,
    RLDecideRequest,
    RLDecideResponse,
    RLFeedbackRequest,
    RLFeedbackResponse,
    RLPolicyConfigResponse,
    RLPolicyConfigUpdate,
)
from backend.app.services.rl_service import RLService

router = APIRouter()


@router.post(
    "/rl/decide",
    response_model=RLDecideResponse,
    summary="Select an adaptive deception action for an active session under tenant guardrails",
)
def rl_decide(
    request: Request,
    payload: RLDecideRequest,
    rl_service: RLService = Depends(get_rl_service),
    _authorized: bool = Depends(verify_ingest_or_service_api_key),
):
    ingest_ctx = getattr(request.state, "ingest_token", None)
    if ingest_ctx:
        # Enforce strict single-asset binding when token is not a multi-asset persona token
        bound_asset_id = ingest_ctx.get("asset_id")
        if bound_asset_id and not ingest_ctx.get("persona"):
            if payload.asset_id and payload.asset_id.strip() != bound_asset_id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=(
                        f"Ingest token is bound to asset '{bound_asset_id}' "
                        f"and cannot request RL decisions for '{payload.asset_id}'"
                    ),
                )
            payload = payload.model_copy(update={"asset_id": bound_asset_id})
    try:
        log_entry = rl_service.decide(payload)
        return RLDecideResponse(
            decision_id=log_entry.decision_id,
            tenant_id=log_entry.tenant_id,
            session_id=log_entry.session_id,
            action=log_entry.executed_action,
            action_id=log_entry.executed_action_id,
            recommended_action=log_entry.recommended_action,
            recommended_action_id=log_entry.recommended_action_id,
            directive_payload=log_entry.directive_payload or {},
            confidence=log_entry.confidence,
            execution_mode=log_entry.execution_mode,
            guardrail_override=log_entry.guardrail_override,
            guardrail_reason=log_entry.guardrail_reason,
            ineligible_reasons=log_entry.ineligible_reasons or {},
            action_scores=log_entry.action_scores or {},
            policy_version=log_entry.policy_version,
            policy_type=log_entry.policy_type,
            reasoning=log_entry.reasoning,
            state_snapshot=log_entry.state_snapshot or {},
            created_at=log_entry.created_at,
        )
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ResourceNotFoundException as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post(
    "/rl/feedback",
    response_model=RLFeedbackResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest step outcome or session termination feedback and log ExperienceLog transition",
)
def rl_feedback(
    request: Request,
    response: Response,
    payload: RLFeedbackRequest,
    rl_service: RLService = Depends(get_rl_service),
    _authorized: bool = Depends(verify_ingest_or_service_api_key),
):
    ingest_ctx = getattr(request.state, "ingest_token", None)
    bound_asset_id = None
    if ingest_ctx and ingest_ctx.get("asset_id") and not ingest_ctx.get("persona"):
        bound_asset_id = ingest_ctx["asset_id"]
    try:
        exp_entry, model_updated, created = rl_service.record_feedback(
            payload,
            bound_asset_id=bound_asset_id,
        )
        if not created:
            response.status_code = status.HTTP_200_OK
        return RLFeedbackResponse(
            experience_id=exp_entry.experience_id,
            tenant_id=exp_entry.tenant_id,
            session_id=exp_entry.session_id,
            decision_id=exp_entry.decision_id,
            action=exp_entry.action,
            action_name=exp_entry.action_name,
            reward=exp_entry.reward,
            reward_breakdown=exp_entry.reward_breakdown or {},
            done=exp_entry.done,
            policy_version=exp_entry.policy_version,
            model_updated=model_updated,
            created_at=exp_entry.created_at,
        )
    except CrossTenantAccessDeniedException as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ResourceNotFoundException as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get(
    "/rl/policy",
    response_model=RLPolicyConfigResponse,
    summary="View active RL policy version, guardrails, execution mode, and evaluation metrics",
)
def get_rl_policy(
    rl_service: RLService = Depends(get_rl_service),
    _authorized: bool = Depends(verify_service_api_key),
):
    return rl_service.get_policy_config()


@router.patch(
    "/rl/policy",
    response_model=RLPolicyConfigResponse,
    summary="Update tenant RL execution mode (disabled, shadow, active) and guardrail parameters",
)
def update_rl_policy(
    payload: RLPolicyConfigUpdate,
    rl_service: RLService = Depends(get_rl_service),
    _authorized: bool = Depends(verify_service_api_key),
):
    try:
        return rl_service.update_policy_config(payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get(
    "/rl/decisions",
    response_model=PaginatedRLDecisionsResponse,
    summary="List recent tenant-scoped RL decisions for dashboard explainability",
)
def list_rl_decisions(
    rl_service: RLService = Depends(get_rl_service),
    _authorized: bool = Depends(verify_service_api_key),
    page: int = Query(1, ge=1, description="Page number"),
    page_size: int = Query(20, ge=1, le=100, description="Items per page"),
    limit: Optional[int] = Query(None, ge=1, le=100, description="Alias for page_size"),
    session_id: Optional[str] = Query(None, description="Filter by session ID"),
    execution_mode: Optional[str] = Query(None, description="Filter by mode (disabled, shadow, active)"),
    action: Optional[str] = Query(None, description="Filter by executed action name"),
):
    effective_page_size = limit if limit is not None else page_size
    items, total = rl_service.list_decisions(
        page=page,
        page_size=effective_page_size,
        session_id=session_id,
        execution_mode=execution_mode,
        action=action,
    )
    total_pages = ceil(total / effective_page_size) if total > 0 else 1
    return PaginatedRLDecisionsResponse(
        total=total,
        page=page,
        page_size=effective_page_size,
        limit=effective_page_size,
        total_pages=total_pages,
        items=[it.to_dict() for it in items],
    )
