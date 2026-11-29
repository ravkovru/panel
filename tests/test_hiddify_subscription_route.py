import json
from types import SimpleNamespace
from typing import ClassVar

import pytest
from fastapi import HTTPException, Request

from app.db import ClientTrustTunnelAccess
from app.routers import subscription as subscription_router


@pytest.mark.asyncio
async def test_hiddify_route_uses_the_existing_subscription_token_and_returns_no_store(monkeypatch):
    deeplink = "tt://?AQEBAg"
    linked_user = SimpleNamespace(id=412, hwid_limit=None, admin=None)
    trust_access = object()
    account_scope = {}

    class FakeOperation:
        _SUB_CONFIG_LOAD: ClassVar[dict[str, bool]] = {"load_lifetime_used_traffic": True}

        async def get_validated_sub(self, db, *, token, load_admin_role, **kwargs):
            account_scope["token"] = token
            return linked_user

        async def validated_user(self, db_user):
            assert db_user is linked_user
            return "validated-subscription-user"

        async def validate_and_register_hwid(self, db, user_id, *args, **kwargs):
            account_scope["user_id"] = user_id

    class FakeDB:
        async def execute(self, statement):
            assert "pasarguard_user_id" in str(statement)
            return SimpleNamespace(scalar_one_or_none=lambda: "account-412")

        async def get(self, model, account_id):
            assert model is ClientTrustTunnelAccess
            assert account_id == "account-412"
            return trust_access

    async def fake_profile(operation, user, link):
        assert user == "validated-subscription-user"
        assert link == deeplink
        return json.dumps({"outbounds": [{"type": "trusttunnel"}]})

    async def fake_settings():
        return SimpleNamespace(manual_sub_request=SimpleNamespace(sing_box=True))

    monkeypatch.setattr(subscription_router, "subscription_operator", FakeOperation())
    monkeypatch.setattr(subscription_router, "subscription_settings", fake_settings)
    monkeypatch.setattr(subscription_router, "decrypt_active_deeplink", lambda access, account_id, now: deeplink)
    monkeypatch.setattr(subscription_router, "build_unified_hiddify_profile", fake_profile)
    request = Request({"type": "http", "headers": [(b"x-hwid", b"device-1")]})

    response = await subscription_router.user_hiddify_subscription(request, "secret-sub-token", FakeDB())

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store, max-age=0"
    assert response.media_type == "application/json"
    assert account_scope == {"token": "secret-sub-token", "user_id": 412}


@pytest.mark.asyncio
async def test_hiddify_route_fails_closed_when_trusttunnel_access_is_not_active(monkeypatch):
    linked_user = SimpleNamespace(id=412, hwid_limit=None, admin=None)

    class FakeOperation:
        _SUB_CONFIG_LOAD: ClassVar[dict[str, bool]] = {"load_lifetime_used_traffic": True}

        async def get_validated_sub(self, db, **kwargs):
            return linked_user

        async def validated_user(self, db_user):
            return object()

        async def validate_and_register_hwid(self, db, user_id, *args, **kwargs):
            return None

    class FakeDB:
        async def execute(self, statement):
            return SimpleNamespace(scalar_one_or_none=lambda: "account-412")

        async def get(self, model, account_id):
            return None

    async def fake_settings():
        return SimpleNamespace(manual_sub_request=SimpleNamespace(sing_box=True))

    monkeypatch.setattr(subscription_router, "subscription_operator", FakeOperation())
    monkeypatch.setattr(subscription_router, "subscription_settings", fake_settings)
    monkeypatch.setattr(subscription_router, "decrypt_active_deeplink", lambda access, account_id, now: None)
    request = Request({"type": "http", "headers": []})

    with pytest.raises(HTTPException) as error:
        await subscription_router.user_hiddify_subscription(request, "secret-sub-token", FakeDB())

    assert error.value.status_code == 404
