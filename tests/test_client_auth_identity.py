import asyncio
import base64
import json
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import func, insert, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.db.models import (
    ClientAccount,
    ClientAppSetting,
    ClientAuthRateLimit,
    ClientEmailChallenge,
    ClientIdentity,
    ClientSession,
    Group,
)
from app.middlewares.request_logging import _client_family_for_log, _safe_path_for_log
from app.routers.client_auth import (
    BonusSubscriptionUpdate,
    EmailCodeRequest,
    _digest,
    _link_identity,
    _resolve_account,
    _slug,
    _valid_bonus_subscription_url,
)
from config import ClientAuthSettings, DatabaseSettings


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def test_email_request_normalizes_email_and_name():
    request = EmailCodeRequest(email="  Viktor.Ravkov@Example.COM ", name="  Viktor   Ravkov ")

    assert request.email == "viktor.ravkov@example.com"
    assert request.name == "Viktor Ravkov"


def test_email_request_rejects_malformed_address():
    with pytest.raises(ValidationError):
        EmailCodeRequest(email="not-an-email", name="Viktor")


def test_bonus_subscription_requires_https_and_clean_url():
    assert _valid_bonus_subscription_url("https://subscriptions.example.net/personal/abc")
    assert not _valid_bonus_subscription_url("http://subscriptions.example.net/personal/abc")
    assert not _valid_bonus_subscription_url("https://user:pass@example.net/sub")
    assert BonusSubscriptionUpdate(enabled=True).enabled is True


def test_owner_saved_bonus_link_is_used_for_member_opt_in(monkeypatch):
    from fastapi import Request

    from app.routers import client_auth

    async def scenario():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as connection:
            await connection.run_sync(ClientAccount.__table__.create)
            await connection.run_sync(ClientAppSetting.__table__.create)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as db:
            account = ClientAccount(email=None, display_name="Member")
            db.add(account)
            await db.commit()
            monkeypatch.setattr(client_auth.settings, "hmac_secret", "test-secret-" * 5)
            async def authenticated_account(*_args, **_kwargs):
                return account, None
            monkeypatch.setattr(client_auth, "_authenticated_account", authenticated_account)
            await client_auth.admin_set_bonus_subscription(
                client_auth.BonusSubscriptionAdminUpdate(
                    url="https://subscriptions.example.net/owner", sharing_enabled=True
                ), db, None
            )
            result = await client_auth.update_bonus_subscription(
                BonusSubscriptionUpdate(enabled=True),
                Request({"type": "http", "headers": []}), db, authorization="Bearer test", planb_session=None
            )
            assert result["bonus_subscription_enabled"] is True
            assert result["bonus_subscription_url"] == "https://subscriptions.example.net/owner"
            await client_auth.admin_set_bonus_subscription(
                client_auth.BonusSubscriptionAdminUpdate(
                    url="https://subscriptions.example.net/owner", sharing_enabled=False
                ), db, None
            )
            with pytest.raises(HTTPException) as error:
                await client_auth.update_bonus_subscription(
                    BonusSubscriptionUpdate(enabled=True),
                        Request({"type": "http", "headers": []}), db, authorization="Bearer test", planb_session=None
                )
            assert error.value.status_code == 503
        await engine.dispose()

    asyncio.run(scenario())


def test_access_log_path_drops_sensitive_query_parameters():
    assert _safe_path_for_log({
        "path": "/api/client/auth/yandex/callback",
        "query_string": b"code=one-time-code&state=csrf-state",
    }) == "/api/client/auth/yandex/callback"


def test_access_log_masks_client_ip_to_address_family():
    assert _client_family_for_log({"client": ("203.0.113.27", 12345)}) == "IPv4"
    assert _client_family_for_log({"client": ("2001:db8::17", 12345)}) == "IPv6"
    assert _client_family_for_log({"client": ("invalid", 0)}) == "unknown"


def test_unlinked_provider_cannot_claim_an_account_by_matching_email():
    async def scenario():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as connection:
            await connection.run_sync(ClientAccount.__table__.create)
            await connection.run_sync(ClientIdentity.__table__.create)

        session_factory = async_sessionmaker(engine, expire_on_commit=False)
        async with session_factory() as db:
            existing = ClientAccount(email="owner@example.com", display_name="Owner")
            db.add(existing)
            await db.flush()
            existing_id = existing.id
            db.add(ClientIdentity(account_id=existing.id, provider="yandex", subject="stable-yandex-subject"))
            await db.commit()

            with pytest.raises(HTTPException) as error:
                await _resolve_account(db, "owner@example.com", "Owner", "email", "owner@example.com")
            assert error.value.status_code == 409
            await db.rollback()
            assert await db.scalar(select(func.count()).select_from(ClientAccount)) == 1
            identities = list((await db.execute(select(ClientIdentity))).scalars().all())
            assert [(row.provider, row.subject, row.account_id) for row in identities] == [
                ("yandex", "stable-yandex-subject", existing_id)
            ]

        await engine.dispose()

    asyncio.run(scenario())


def test_verified_email_can_be_explicitly_linked_to_current_account_without_duplicate():
    async def scenario():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as connection:
            await connection.run_sync(ClientAccount.__table__.create)
            await connection.run_sync(ClientIdentity.__table__.create)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as db:
            account = ClientAccount(email=None, display_name="Owner", state="active")
            db.add(account)
            await db.flush()
            account_id = account.id
            db.add(ClientIdentity(account_id=account.id, provider="telegram", subject="telegram-stable-id"))
            await db.commit()

            linked = await _link_identity(
                db, account_id=account_id, provider="email", subject="owner@example.com", email="owner@example.com"
            )
            assert linked.id == account_id
            assert await db.scalar(select(func.count()).select_from(ClientAccount)) == 1
            identities = list((await db.execute(select(ClientIdentity).order_by(ClientIdentity.provider))).scalars())
            assert [(row.provider, row.account_id) for row in identities] == [
                ("email", account_id), ("telegram", account_id)
            ]
        await engine.dispose()

    asyncio.run(scenario())


def test_email_otp_links_existing_authenticated_account_without_provisioning(monkeypatch):
    from starlette.requests import Request
    from starlette.responses import Response

    from app.routers import client_auth

    async def scenario():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as connection:
            for model in (ClientAccount, ClientIdentity, ClientEmailChallenge, ClientAuthRateLimit, ClientSession):
                await connection.run_sync(model.__table__.create)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        sent = {}
        async with factory() as db:
            account = ClientAccount(email=None, display_name="Owner", state="active")
            db.add(account)
            await db.flush()
            account_id = account.id
            db.add(ClientIdentity(account_id=account.id, provider="telegram", subject="existing-tg-id"))
            await db.commit()
            monkeypatch.setattr(client_auth.settings, "enabled", True)
            monkeypatch.setattr(client_auth.settings, "hmac_secret", "x" * 48)
            monkeypatch.setattr(client_auth, "_email_enabled", lambda: True)
            async def authenticated_account(session, *_args, **_kwargs):
                return await session.get(ClientAccount, account_id), None
            monkeypatch.setattr(client_auth, "_authenticated_account", authenticated_account)
            monkeypatch.setattr(client_auth, "_send_email_sync", lambda address, code: sent.update(address=address, code=code))
            request = Request({"type": "http", "headers": [], "client": ("127.0.0.1", 1234)})

            await client_auth.request_email_code(
                EmailCodeRequest(email="owner@example.com", client_type="android"),
                request,
                db,
                authorization="Bearer current-session",
            )
            result = await client_auth.verify_email_code(
                client_auth.EmailCodeVerify(email="owner@example.com", code=sent["code"], client_type="android"),
                request,
                Response(),
                db,
                authorization="Bearer current-session",
            )
            assert result["token_type"] == "bearer"
            assert await db.scalar(select(func.count()).select_from(ClientAccount)) == 1
            linked = list((await db.execute(select(ClientIdentity).where(ClientIdentity.account_id == account_id))).scalars())
            assert {(row.provider, row.subject) for row in linked} == {
                ("telegram", "existing-tg-id"), ("email", "owner@example.com")
            }
            assert await db.scalar(select(func.count()).select_from(ClientSession)) == 1
            challenge = await db.get(ClientEmailChallenge, "owner@example.com")
            assert challenge.link_account_id == account_id
            assert challenge.attempts == 5
        await engine.dispose()

    asyncio.run(scenario())


def test_legacy_note_match_stops_before_provisioning_without_linking():
    async def scenario():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as connection:
            await connection.run_sync(ClientAccount.__table__.create)
            await connection.run_sync(ClientIdentity.__table__.create)
            await connection.exec_driver_sql("CREATE TABLE users (id INTEGER PRIMARY KEY, note VARCHAR(500))")
            await connection.exec_driver_sql(
                "INSERT INTO users (note) VALUES (?)", ("Email: owner@example.com\nLegacy user",)
            )

        session_factory = async_sessionmaker(engine, expire_on_commit=False)
        async with session_factory() as db:
            with pytest.raises(HTTPException) as error:
                await _resolve_account(db, "owner@example.com", "Owner", "yandex", "new-yandex-subject")
            assert error.value.status_code == 409
            await db.rollback()
            assert await db.scalar(select(func.count()).select_from(ClientAccount)) == 0
            assert await db.scalar(select(func.count()).select_from(ClientIdentity)) == 0

        await engine.dispose()

    asyncio.run(scenario())


def test_parallel_first_login_reuses_one_app_account(tmp_path, monkeypatch):
    from app.routers import client_auth

    async def scenario():
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'client-auth-race.db'}", connect_args={"timeout": 5})
        async with engine.begin() as connection:
            await connection.run_sync(ClientAccount.__table__.create)
            await connection.run_sync(ClientIdentity.__table__.create)
            await connection.exec_driver_sql("CREATE TABLE users (id INTEGER PRIMARY KEY, note VARCHAR(500))")

        async def fake_provision(db, account):
            account.pasarguard_user_id = 987654321
            account.state = "active"
            await db.commit()

        monkeypatch.setattr(client_auth, "_require_provisioning", lambda: None)
        monkeypatch.setattr(client_auth, "_provision_user", fake_provision)
        session_factory = async_sessionmaker(engine, expire_on_commit=False)

        async def login():
            async with session_factory() as db:
                return await _resolve_account(db, "race@example.com", "Race User", "telegram", "tg-subject-1")

        accounts = await asyncio.gather(login(), login())
        assert accounts[0].id == accounts[1].id

        async with session_factory() as db:
            assert await db.scalar(select(func.count()).select_from(ClientAccount)) == 1
            assert await db.scalar(select(func.count()).select_from(ClientIdentity)) == 1
        await engine.dispose()

    asyncio.run(scenario())


def test_username_is_stable_human_readable_and_scoped_to_app_account():
    account_id = "de305d54-75b4-431b-adb2-eb6b9e546014"

    assert _slug("Виктор Равков", account_id) == "viktor_ravkov_de305d54"
    assert _slug("Виктор Равков", account_id) == _slug("Виктор Равков", account_id)


def test_secret_digest_is_domain_separated():
    from app.routers import client_auth

    key = client_auth.settings.hmac_secret
    client_auth.settings.hmac_secret = "test-secret-for-unit-test-only-32-bytes"
    try:
        assert _digest("otp", "same-value") != _digest("rate-limit", "same-value")
        assert _digest("otp", "same-value") != "same-value"
    finally:
        client_auth.settings.hmac_secret = key


def test_telegram_oidc_token_requires_valid_signature_audience_and_nonce(monkeypatch):
    from app.routers import client_auth

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = private_key.public_key().public_numbers()
    monkeypatch.setattr(client_auth.settings, "telegram_client_id", "test-bot-client")
    monkeypatch.setattr(client_auth, "_telegram_https_json", lambda _url: {"keys": [{
        "kid": "test-key",
        "kty": "RSA",
        "n": _b64url(public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, "big")),
        "e": _b64url(public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, "big")),
    }]})

    nonce = "random-nonce-for-one-login"
    header = _b64url(json.dumps({"alg": "RS256", "kid": "test-key"}, separators=(",", ":")).encode())
    claims = _b64url(json.dumps({
        "iss": "https://oauth.telegram.org",
        "aud": "test-bot-client",
        "sub": "telegram-user-123",
        "iat": int(time.time()),
        "exp": int(time.time()) + 120,
        "nonce": nonce,
        "name": "Test User",
    }, separators=(",", ":")).encode())
    signing_input = f"{header}.{claims}"
    signature = _b64url(private_key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256()))
    token = f"{signing_input}.{signature}"

    profile = client_auth._verify_telegram_id_token(token, client_auth._sha256_hex(nonce))
    assert profile == {"subject": "telegram-user-123", "name": "Test User", "phone": None, "avatar": None}

    with pytest.raises(ValueError, match="nonce"):
        client_auth._verify_telegram_id_token(token, client_auth._sha256_hex("another-login"))


@pytest.mark.parametrize("algorithm", ["ES256", "ES256K", "EdDSA"])
def test_telegram_oidc_accepts_official_non_rsa_signing_algorithms(monkeypatch, algorithm):
    from app.routers import client_auth

    if algorithm == "EdDSA":
        private_key = ed25519.Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        jwk = {
            "kid": "test-key",
            "kty": "OKP",
            "crv": "Ed25519",
            "x": _b64url(public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)),
        }
    else:
        curve = ec.SECP256R1() if algorithm == "ES256" else ec.SECP256K1()
        curve_name = "P-256" if algorithm == "ES256" else "secp256k1"
        private_key = ec.generate_private_key(curve)
        public_numbers = private_key.public_key().public_numbers()
        jwk = {
            "kid": "test-key",
            "kty": "EC",
            "crv": curve_name,
            "x": _b64url(public_numbers.x.to_bytes(32, "big")),
            "y": _b64url(public_numbers.y.to_bytes(32, "big")),
        }
    monkeypatch.setattr(client_auth.settings, "telegram_client_id", "test-bot-client")
    monkeypatch.setattr(client_auth, "_telegram_https_json", lambda _url: {"keys": [jwk]})

    nonce = "random-nonce-for-one-login"
    header = _b64url(json.dumps({"alg": algorithm, "kid": "test-key"}, separators=(",", ":")).encode())
    claims = _b64url(json.dumps({
        "iss": "https://oauth.telegram.org",
        "aud": "test-bot-client",
        "sub": "telegram-user-123",
        "iat": int(time.time()),
        "exp": int(time.time()) + 120,
        "nonce": nonce,
        "name": "Test User",
    }, separators=(",", ":")).encode())
    signing_input = f"{header}.{claims}"
    if algorithm == "EdDSA":
        signature = private_key.sign(signing_input.encode())
    else:
        der = private_key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(der)
        signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    token = f"{signing_input}.{_b64url(signature)}"

    result = client_auth._verify_telegram_id_token(token, client_auth._sha256_hex(nonce))
    assert result == {"subject": "telegram-user-123", "name": "Test User", "phone": None, "avatar": None}


def test_provider_sign_in_flags_do_not_depend_on_new_subscription_policy(monkeypatch):
    from app.routers import client_auth

    monkeypatch.setattr(client_auth, "_email_enabled", lambda: True)
    monkeypatch.setattr(client_auth, "_yandex_enabled", lambda: True)
    monkeypatch.setattr(client_auth, "_telegram_enabled", lambda: False)
    monkeypatch.setattr(client_auth.settings, "provisioning_ready", False)
    monkeypatch.setattr(client_auth.settings, "group_ids", [])

    options = asyncio.run(client_auth.auth_options())
    assert options == {
        "email_enabled": True,
        "yandex_enabled": True,
        "telegram_enabled": False,
        "registration_enabled": False,
        "web_enabled": False,
        "subscription_policy": None,
    }


def test_telegram_login_is_enabled_when_provider_is_configured(monkeypatch):
    from app.routers import client_auth

    monkeypatch.setattr(client_auth.settings, "telegram_ready", True)
    assert client_auth._telegram_enabled() is True


def test_email_login_remains_disabled_without_explicit_enable(monkeypatch):
    from app.routers import client_auth

    monkeypatch.setattr(client_auth.settings, "email_login_enabled", False)
    monkeypatch.setattr(client_auth.settings, "email_ready", True)
    assert client_auth._email_enabled() is False


def test_client_subscription_nodes_queries_groups_without_async_lazy_loading():
    from types import SimpleNamespace

    from app.routers.client_auth import _client_subscription_nodes

    class Result:
        def __init__(self, rows):
            self.rows = rows

        def scalars(self):
            return self

        def all(self):
            return self.rows

        def __iter__(self):
            return iter(self.rows)

    host = SimpleNamespace(remark="Primary", address={"node.example", "backup.example"}, port=443)
    inbound = SimpleNamespace(tag="planb-inbound", hosts=[host])

    class FakeAsyncSession:
        calls = 0

        async def execute(self, _statement):
            self.calls += 1
            return Result(["planb-inbound"] if self.calls == 1 else [inbound])

    nodes = asyncio.run(_client_subscription_nodes(FakeAsyncSession(), SimpleNamespace(id=42)))

    assert nodes == [
        {"name": "Primary", "server": "backup.example", "port": 443},
        {"name": "Primary", "server": "node.example", "port": 443},
    ]


def test_web_oauth_ticket_is_returned_only_in_url_fragment(monkeypatch):
    from urllib.parse import urlparse

    from app.routers import client_auth

    monkeypatch.setattr(client_auth, "_web_enabled", lambda: True)
    monkeypatch.setattr(client_auth.settings, "web_callback_uri", "https://planb.ravicom.ru/auth/callback/")

    callback = urlparse(client_auth._client_callback_uri("web", "yandex", ticket="one-time-ticket"))

    assert callback.scheme == "https"
    assert callback.netloc == "planb.ravicom.ru"
    assert callback.path == "/auth/callback/"
    assert callback.query == ""
    assert "one-time-ticket" in callback.fragment


def test_web_oauth_rejects_non_site_origin(monkeypatch):
    from app.routers import client_auth

    monkeypatch.setattr(client_auth, "_web_enabled", lambda: True)

    with pytest.raises(HTTPException) as error:
        client_auth._require_web_origin("https://attacker.example")

    assert error.value.status_code == 403


def test_monthly_subscription_policy_uses_30_day_reset_and_named_group(monkeypatch):
    from app.routers import client_auth

    async def scenario():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as connection:
            await connection.run_sync(Group.__table__.create)
            await connection.execute(insert(Group).values(name="planb_users", is_disabled=False))
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as db:
            monkeypatch.setattr(client_auth.settings, "provisioning_ready", True)
            monkeypatch.setattr(client_auth.settings, "group_ids", [])
            monkeypatch.setattr(client_auth.settings, "group_names", ["planb_users"])
            monkeypatch.setattr(client_auth.settings, "data_limit_bytes", 50 * 1024**3)
            monkeypatch.setattr(client_auth.settings, "expire_days", 30)
            monkeypatch.setattr(client_auth.settings, "data_limit_reset_strategy", "month")
            monkeypatch.setattr(client_auth, "_email_enabled", lambda: False)
            monkeypatch.setattr(client_auth, "_yandex_enabled", lambda: True)
            monkeypatch.setattr(client_auth, "_telegram_enabled", lambda: False)
            assert await client_auth._resolve_group_ids(db) == [1]
            options = await client_auth.auth_options(db)
            assert options["registration_enabled"] is True
            assert options["subscription_policy"] == {
                "group": "planb_users",
                "data_limit_bytes": 50 * 1024**3,
                "expire_days": 30,
                "reset_strategy": "month",
            }
        await engine.dispose()

    asyncio.run(scenario())


def test_email_readiness_requires_credentials_for_authenticated_submission():
    incomplete = ClientAuthSettings(
        CLIENT_AUTH_ENABLED=True,
        CLIENT_AUTH_HMAC_SECRET="h" * 48,
        CLIENT_AUTH_SMTP_HOST="smtp.planb.example",
        CLIENT_AUTH_SMTP_FROM="Plan B <login@planb.example>",
    )
    ready = ClientAuthSettings(
        CLIENT_AUTH_ENABLED=True,
        CLIENT_AUTH_HMAC_SECRET="h" * 48,
        CLIENT_AUTH_SMTP_HOST="smtp.planb.example",
        CLIENT_AUTH_SMTP_USERNAME="planb-login",
        CLIENT_AUTH_SMTP_PASSWORD="smtp-test-credential",
        CLIENT_AUTH_SMTP_FROM="Plan B <login@planb.example>",
    )

    assert incomplete.email_ready is False
    assert ready.email_ready is True


def test_monthly_named_group_provisioning_settings_are_ready():
    settings = ClientAuthSettings(
        CLIENT_AUTH_ADMIN_USERNAME="owner",
        CLIENT_AUTH_GROUP_NAMES="planb_users",
        CLIENT_AUTH_DATA_LIMIT_BYTES=50 * 1024**3,
        CLIENT_AUTH_EXPIRE_DAYS=30,
        CLIENT_AUTH_DATA_LIMIT_RESET_STRATEGY="month",
    )

    assert settings.provisioning_ready
    assert settings.group_names == ["planb_users"]
    assert settings.data_limit_bytes == 50 * 1024**3
    assert settings.expire_days == 30
    assert settings.data_limit_reset_strategy == "month"


@pytest.mark.parametrize("overrides", [
    {"CLIENT_AUTH_GROUP_NAMES": "group1"},
    {"CLIENT_AUTH_GROUP_IDS": "1", "CLIENT_AUTH_GROUP_NAMES": ""},
    {"CLIENT_AUTH_DATA_LIMIT_BYTES": 50_000_000_000},
    {"CLIENT_AUTH_EXPIRE_DAYS": 31},
    {"CLIENT_AUTH_DATA_LIMIT_RESET_STRATEGY": "no_reset"},
])
def test_provisioning_stays_closed_for_unapproved_group_or_quota(overrides):
    values = {
        "CLIENT_AUTH_ADMIN_USERNAME": "owner",
        "CLIENT_AUTH_GROUP_NAMES": "planb_users",
        "CLIENT_AUTH_DATA_LIMIT_BYTES": 50 * 1024**3,
        "CLIENT_AUTH_EXPIRE_DAYS": 30,
        "CLIENT_AUTH_DATA_LIMIT_RESET_STRATEGY": "month",
        **overrides,
    }

    assert not ClientAuthSettings(**values).provisioning_ready


def test_mounted_auth_secret_files_override_legacy_environment(tmp_path, monkeypatch):
    (tmp_path / "CLIENT_AUTH_HMAC_SECRET").write_text("mounted-hmac-test-value")
    (tmp_path / "CLIENT_AUTH_YANDEX_CLIENT_SECRET").write_text("mounted-yandex-test-value")
    (tmp_path / "CLIENT_AUTH_SMTP_PASSWORD").write_text("mounted-smtp-test-value")
    monkeypatch.setenv("CLIENT_AUTH_HMAC_SECRET", "legacy-env-test-value")
    monkeypatch.setenv("CLIENT_AUTH_YANDEX_CLIENT_SECRET", "legacy-env-test-value")
    monkeypatch.setenv("CLIENT_AUTH_SMTP_PASSWORD", "legacy-env-test-value")

    settings = ClientAuthSettings(_secrets_dir=tmp_path)

    assert settings.hmac_secret == "mounted-hmac-test-value"
    assert settings.yandex_client_secret == "mounted-yandex-test-value"
    assert settings.smtp_password == "mounted-smtp-test-value"


def test_mounted_general_settings_override_legacy_environment(tmp_path, monkeypatch):
    (tmp_path / "SQLALCHEMY_DATABASE_URL").write_text("sqlite+aiosqlite:///mounted.db")
    monkeypatch.setenv("SQLALCHEMY_DATABASE_URL", "sqlite+aiosqlite:///legacy.db")

    settings = DatabaseSettings(_secrets_dir=tmp_path)

    assert settings.url == "sqlite+aiosqlite:///mounted.db"


def test_unavailable_or_disabled_named_group_keeps_registration_blocked(monkeypatch):
    from app.routers import client_auth

    async def scenario():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as connection:
            await connection.run_sync(Group.__table__.create)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as db:
            monkeypatch.setattr(client_auth.settings, "provisioning_ready", True)
            monkeypatch.setattr(client_auth.settings, "group_ids", [])
            monkeypatch.setattr(client_auth.settings, "group_names", ["planb_users"])
            with pytest.raises(HTTPException, match="Группа подписки отсутствует"):
                await client_auth._resolve_group_ids(db)
        await engine.dispose()

    asyncio.run(scenario())
