"""Service authorization checks."""

from unittest.mock import AsyncMock, MagicMock

import pytest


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
