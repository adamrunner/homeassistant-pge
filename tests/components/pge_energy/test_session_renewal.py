"""Interactive sign-in and renewal invariants."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from custom_components.pge_energy import config_flow
from custom_components.pge_energy.auth import PGEAuthManager
from custom_components.pge_energy.exceptions import PGEAuthenticationError
from custom_components.pge_energy.portal_auth import PortalAuthResult


@pytest.mark.parametrize("step", ["credential", "credentials", "reauth_credential"])
async def test_missing_refresh_leaves_entry_untouched(step):
    flow = config_flow.PGEOptionsFlow() if step == "credentials" else config_flow.PGEConfigFlow()
    flow.hass = MagicMock()
    flow.handler = "entry"
    result = PortalAuthResult("access", "person", ["123456"], None, None)
    with patch.object(config_flow.portal_auth, "async_login_or_refresh", AsyncMock(return_value=result)):
        response = await getattr(flow, f"async_step_{step}")(
            {"email": "test@example.org", "password": "temporary", "account_id": "123456"}
        )
    assert response["errors"] == {"base": "missing_refresh"}
    assert not hasattr(flow, "_password")
    flow.hass.config_entries.async_update_entry.assert_not_called()


async def test_reauth_discards_legacy_password_and_rotates_token():
    flow = config_flow.PGEConfigFlow()
    flow.hass = MagicMock()
    flow.hass.config_entries.async_reload = AsyncMock()
    entry = MagicMock()
    entry.data = {"account_id": "123456", "password": "old", "refresh_credential": "previous"}
    result = PortalAuthResult(
        access_token="access",
        encrypted_person_id="person",
        account_ids=["123456"],
        expires_at=None,
        refresh_credential="replacement",
    )
    with (
        patch.object(flow, "_get_reauth_entry", return_value=entry),
        patch.object(config_flow.portal_auth, "async_login_or_refresh", AsyncMock(return_value=result)),
        patch.object(config_flow, "_async_discover_billing_ids", AsyncMock(return_value={})),
    ):
        await flow.async_step_reauth_credential({"email": "test@example.org", "password": "temporary"})
    data = flow.hass.config_entries.async_update_entry.call_args.kwargs["data"]
    assert "password" not in data
    assert data["refresh_credential"] == "replacement"


async def test_expired_token_without_refresh_requires_sign_in():
    auth = PGEAuthManager("", "person", "123456", auth_mode="credential")
    with pytest.raises(PGEAuthenticationError, match="Missing refresh"):
        await auth.ensure_valid_token()


@pytest.mark.parametrize("accounts", [[], ["999999"]])
async def test_reauth_requires_matching_account(accounts):
    flow = config_flow.PGEConfigFlow()
    flow.hass = MagicMock()
    entry = MagicMock()
    entry.data = {"account_id": "123456"}
    result = PortalAuthResult("access", "person", accounts, None, "new")
    with (
        patch.object(flow, "_get_reauth_entry", return_value=entry),
        patch.object(config_flow.portal_auth, "async_login_or_refresh", AsyncMock(return_value=result)),
    ):
        response = await flow.async_step_reauth_credential({"email": "test@example.org", "password": "temporary"})
    assert response["errors"] == {"base": "account_not_found"}
    flow.hass.config_entries.async_update_entry.assert_not_called()
