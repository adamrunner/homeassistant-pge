"""Security invariants to keep when merging upstream."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from custom_components.pge_energy import config_flow
from custom_components.pge_energy.auth import PGEAuthManager
from custom_components.pge_energy.bill_pdf import _bills_dir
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


def test_statements_outside_public_directory(tmp_path):
    hass = MagicMock()
    hass.config.path.side_effect = tmp_path.joinpath
    assert _bills_dir(hass, "abcdef0123456789").is_relative_to(tmp_path / ".storage")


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


async def test_services_reject_non_admin_users():
    from homeassistant.exceptions import Unauthorized

    from custom_components.pge_energy import _async_setup_services

    hass = MagicMock()
    hass.auth.async_get_user = AsyncMock(return_value=MagicMock(is_admin=False))
    _async_setup_services(hass)
    call = MagicMock()
    call.context.user_id = "standard-user"
    registrations = hass.services.async_register.call_args_list
    assert len(registrations) >= 9
    for registration in registrations:
        with pytest.raises(Unauthorized):
            await registration.args[2](call)
    hass.async_run_hass_job.assert_not_called()


@pytest.mark.parametrize("user_id", [None, "administrator"])
async def test_services_accept_internal_and_admin_calls(user_id):
    from custom_components.pge_energy import _async_setup_services

    hass = MagicMock()
    hass.auth.async_get_user = AsyncMock(return_value=MagicMock(is_admin=True))
    hass.async_run_hass_job.return_value = None
    _async_setup_services(hass)
    call = MagicMock()
    call.context.user_id = user_id
    registrations = hass.services.async_register.call_args_list
    for registration in registrations:
        await registration.args[2](call)
    assert hass.async_run_hass_job.call_count == len(registrations)
    if user_id is None:
        hass.auth.async_get_user.assert_not_awaited()
