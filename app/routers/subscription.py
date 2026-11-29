from datetime import UTC, datetime as dt

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import select

from app.billing.hiddify import build_unified_hiddify_profile
from app.billing.trusttunnel import decrypt_active_deeplink
from app.db import AsyncSession, ClientAccount, ClientTrustTunnelAccess, get_db
from app.models.settings import Application, ConfigFormat
from app.models.stats import UserUsageStatsList
from app.models.user import SubscriptionUserResponse
from app.operation import OperatorType
from app.operation.subscription import SubscriptionOperation
from app.settings import subscription_settings
from config import subscription_env_settings

from .dependencies import get_subscription_headers, get_subscription_usage_query

router = APIRouter(tags=["Subscription"], prefix=f"/{subscription_env_settings.path}")
subscription_operator = SubscriptionOperation(operator_type=OperatorType.API)


@router.get("/{token}/")
@router.get("/{token}", include_in_schema=False)
async def user_subscription(
    request: Request,
    token: str,
    db: AsyncSession = Depends(get_db),
    user_agent: str = Header(default=""),
    headers=Depends(get_subscription_headers),
):
    """Provides a subscription link based on the user agent (Clash, V2Ray, etc.)."""
    return await subscription_operator.user_subscription(
        db,
        token=token,
        accept_header=request.headers.get("Accept", ""),
        user_agent=user_agent,
        ip=request.client.host if request.client else None,
        request_url=str(request.url),
        **headers.model_dump(),
    )


@router.head("/{token}/")
@router.head("/{token}", include_in_schema=False)
async def user_subscription_headers(
    request: Request,
    token: str,
    db: AsyncSession = Depends(get_db),
    user_agent: str = Header(default=""),
):
    """Provides subscription headers without response body."""
    response_headers = await subscription_operator.user_subscription_headers(
        db,
        token=token,
        accept_header=request.headers.get("Accept", ""),
        user_agent=user_agent,
        request_url=str(request.url),
    )
    return Response(headers=response_headers)


@router.get("/{token}/info", response_model=SubscriptionUserResponse)
async def user_subscription_info(request: Request, token: str, db: AsyncSession = Depends(get_db)):
    """Retrieves detailed information about the user's subscription."""
    user_data, response_headers = await subscription_operator.user_subscription_info(
        db, token=token, ip=request.client.host if request.client else None
    )
    return JSONResponse(content=user_data.model_dump(mode="json"), headers=response_headers)


@router.get("/{token}/raw")
async def user_subscription_raw(request: Request, token: str, db: AsyncSession = Depends(get_db)):
    return await subscription_operator.user_subscription_raw(db, token=token, request_url=str(request.url))


@router.get("/{token}/apps", response_model=list[Application])
async def user_subscription_apps(token: str, db: AsyncSession = Depends(get_db)):
    """
    Get applications available for user's subscription.
    """
    return await subscription_operator.user_subscription_apps(db, token)


@router.get("/{token}/usage", response_model=UserUsageStatsList)
async def get_sub_user_usage(
    token: str,
    query=Depends(get_subscription_usage_query),
    db: AsyncSession = Depends(get_db),
):
    """Fetches the usage statistics for the user within a specified date range."""
    return await subscription_operator.get_user_usage(db, token=token, query=query)


@router.get("/{token}/hiddify", include_in_schema=False)
async def user_hiddify_subscription(
    request: Request,
    token: str,
    db: AsyncSession = Depends(get_db),
):
    """Return a token-scoped sing-box profile with the active TrustTunnel route."""
    sub_settings = await subscription_settings()
    if not sub_settings.manual_sub_request.sing_box:
        raise HTTPException(status.HTTP_406_NOT_ACCEPTABLE, "Sing-box subscriptions are disabled")

    db_user = await subscription_operator.get_validated_sub(
        db,
        token=token,
        load_admin_role=True,
        **subscription_operator._SUB_CONFIG_LOAD,
    )
    user = await subscription_operator.validated_user(db_user)
    await subscription_operator.validate_and_register_hwid(
        db,
        db_user.id,
        db_user.hwid_limit,
        db_user.admin.role.hwid if db_user.admin and db_user.admin.role else None,
        request.headers.get("x-hwid"),
        request.headers.get("x-device-os"),
        request.headers.get("x-ver-os"),
        request.headers.get("x-device-model"),
        is_manual_sub=True,
    )

    account_id = (
        await db.execute(select(ClientAccount.id).where(ClientAccount.pasarguard_user_id == db_user.id))
    ).scalar_one_or_none()
    access = await db.get(ClientTrustTunnelAccess, account_id) if account_id else None
    deeplink = decrypt_active_deeplink(access, account_id, dt.now(UTC)) if account_id else None
    if not deeplink:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "TrustTunnel access is not active")

    try:
        profile = await build_unified_hiddify_profile(subscription_operator, user, deeplink)
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "TrustTunnel cannot be represented safely in the Hiddify profile",
        ) from exc

    return Response(
        content=profile,
        media_type="application/json",
        headers={
            "Cache-Control": "no-store, max-age=0",
            "Pragma": "no-cache",
            "Content-Disposition": 'inline; filename="planb-hiddify.json"',
        },
    )


@router.get("/{token}/{client_type}")
async def user_subscription_with_client_type(
    request: Request,
    token: str,
    client_type: ConfigFormat,
    db: AsyncSession = Depends(get_db),
    headers=Depends(get_subscription_headers),
):
    """Provides a subscription link based on the specified client type (e.g., Clash, V2Ray)."""
    return await subscription_operator.user_subscription_with_client_type(
        db,
        token=token,
        client_type=client_type,
        request_url=str(request.url),
        **headers.model_dump(),
    )
