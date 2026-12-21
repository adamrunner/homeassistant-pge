"""Simulate the initial and renewed PGE sessions without a real account."""

from dataclasses import replace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from custom_components.pge_energy import config_flow as flow
from custom_components.pge_energy import device_registration as devices
from custom_components.pge_energy import portal_auth as portal
from custom_components.pge_energy.exceptions import PGEAuthenticationError, PGEConnectionError

LOGIN = portal.PortalAuthResult(
    "original", "person", ["123456"], None, "first-refresh", "fresh-key", "temporary-access", "temporary-group"
)
INPUT = {"email": "test@example.org", "password": "ephemeral", "account_id": "123456", "register_device": True}


@pytest.fixture
def mocks(monkeypatch):
    calls = MagicMock()
    calls.login = AsyncMock(return_value=LOGIN)
    calls.confirm = AsyncMock(return_value=(200, {"UserConfirmationNecessary": True}))
    calls.refresh = AsyncMock(return_value=replace(LOGIN, access_token="renewed", refresh_credential="rotated"))
    calls.forget = AsyncMock(return_value=True)
    calls.usage = AsyncMock()
    monkeypatch.setattr(portal, "async_login_or_refresh", calls.login)
    monkeypatch.setattr(portal, "_post_json", calls.confirm)
    monkeypatch.setattr(portal, "_refresh_with_cognito_token", calls.refresh)
    monkeypatch.setattr(devices, "forget", calls.forget)
    monkeypatch.setattr(flow, "_validate_usage_for_account", calls.usage)
    monkeypatch.setattr(flow, "_async_discover_billing_ids", AsyncMock(return_value={}))
    return calls


async def setup(data):
    config = flow.PGEConfigFlow()
    config.hass = MagicMock()
    with (
        patch.object(config, "async_set_unique_id", AsyncMock()),
        patch.object(config, "_abort_if_unique_id_configured"),
    ):
        return await config.async_step_credential(data)


async def test_opt_in_is_required(mocks):
    data = {k: v for k, v in INPUT.items() if k != devices.OPT_IN}
    assert flow.STEP_USER_DATA_SCHEMA(data)[devices.OPT_IN] is False
    response = await setup(data)
    assert response["errors"] == {"base": "registration_required"}
    mocks.confirm.assert_not_called()
    mocks.forget.assert_not_called()


async def test_opt_in_checks_usage_with_renewed_token_and_saves_no_device_secret(mocks):
    result = await setup(INPUT)
    assert result["type"] == "create_entry"
    data = result["data"]
    assert data["bearer_token"] == "renewed"
    assert data["refresh_credential"] == "rotated"
    assert data["cognito_device_key"] == "fresh-key"
    assert data[devices.DEVICE_NAME].startswith("Home Assistant PGE ")
    assert all(s not in str(data) for s in ("ephemeral", "temporary-access", "temporary-group", "PasswordVerifier"))
    assert mocks.usage.await_args.kwargs["token"] == "renewed"
    mocks.confirm.assert_awaited_once()
    assert mocks.confirm.await_args.kwargs["headers"]["X-Amz-Target"].endswith(".ConfirmDevice")
    assert mocks.refresh.await_args.kwargs["device_key"] == "fresh-key"
    mocks.forget.assert_not_called()


@pytest.mark.parametrize("failure", ["confirm", "refresh", "usage"])
async def test_failure_cleans_only_new_device(mocks, failure):
    getattr(mocks, failure).side_effect = PGEConnectionError()
    result = await setup(INPUT)
    assert result["errors"] == {"base": "registration_failed"}
    assert mocks.forget.await_args.args[1:] == ("temporary-access", "fresh-key")


async def test_replacement_keeps_old_registration_until_success(mocks):
    hass = MagicMock()
    hass.config_entries.async_reload = AsyncMock()
    entry = MagicMock()
    entry.data = {
        "account_id": "123456",
        "account_key": "stable",
        "cognito_device_key": "old-key",
        devices.DEVICE_NAME: "previous",
    }
    mocks.refresh.side_effect = PGEAuthenticationError()
    with pytest.raises(devices.RegistrationError):
        await flow._replace_credentials(hass, entry, LOGIN, INPUT)
    hass.config_entries.async_update_entry.assert_not_called()
    assert mocks.forget.await_args.args[-1] == "fresh-key"
    mocks.refresh.side_effect = None
    await flow._replace_credentials(hass, entry, LOGIN, INPUT)
    assert mocks.forget.await_args.args[-1] == "old-key"
    assert hass.config_entries.async_update_entry.call_args.kwargs["data"]["account_key"] == "stable"


async def test_removal_only_for_owned_device(mocks):
    data = {"refresh_credential": "rotated", "cognito_device_key": "fresh-key"}
    hass = MagicMock()
    with patch.object(portal, "_cognito_refresh", AsyncMock(return_value={"AccessToken": "fresh-access"})) as refresh:
        await devices.remove_owned(hass, data)
        refresh.assert_not_called()
        await devices.remove_owned(hass, {**data, devices.DEVICE_NAME: "registered"})
        assert refresh.await_args.args[1:] == ("rotated", "fresh-key")
        assert mocks.forget.await_args.args[1:] == ("fresh-access", "fresh-key")


async def test_failed_removal_warns_without_secrets(mocks):
    mocks.forget.return_value = False
    with patch.object(devices.persistent_notification, "async_create") as warn:
        await devices.remove_owned(
            MagicMock(), {devices.DEVICE_NAME: "owned", "cognito_device_key": "private-key"}, "private-access"
        )
    assert "owned" in warn.call_args.args[1]
    assert "private" not in warn.call_args.args[1]
