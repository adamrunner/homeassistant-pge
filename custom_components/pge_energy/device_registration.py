"""Explicit PGE device registration and best-effort removal."""

from __future__ import annotations

import asyncio
import logging
import secrets
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from typing import Any

import aiohttp
from homeassistant.components import persistent_notification
from homeassistant.core import HomeAssistant
from pycognito.aws_srp import generate_hash_device

from . import portal_auth as portal
from .const import CONF_COGNITO_DEVICE_KEY, CONF_REFRESH_CREDENTIAL
from .exceptions import PGEError

_LOGGER = logging.getLogger(__name__)
OPT_IN = "register_device"
DEVICE_NAME = "registered_device_name"


class RegistrationError(Exception):
    """A safe HA translation key, never provider text."""


async def forget(session: aiohttp.ClientSession, access: str, key: str) -> bool:
    """Forget only the device issued by this run. Cognito returns an empty 200."""
    for attempt in range(2):
        try:
            async with session.post(
                portal.COGNITO_URL,
                headers=portal._cognito_headers("AWSCognitoIdentityProviderService.ForgetDevice"),
                json={"AccessToken": access, "DeviceKey": key},
                allow_redirects=False,
            ) as response:
                if response.status == 200:
                    return True
                if response.status < 500:
                    return False
        except (TimeoutError, aiohttp.ClientError):
            pass
        if attempt == 0:
            await asyncio.sleep(1)
    return False


def _warn(hass: HomeAssistant, name: str) -> None:
    _LOGGER.warning("PGE device removal unverified for %s", name)
    persistent_notification.async_create(
        hass,
        f"Check with PGE about removing the device {name}. Removal could not be verified.",
        title="PGE device cleanup",
    )


async def remove_owned(hass: HomeAssistant, data: Mapping[str, Any], access: str | None = None) -> None:
    """Only remove a key explicitly registered by this integration, never an issued key alone."""
    name = data.get(DEVICE_NAME)
    key = data.get(CONF_COGNITO_DEVICE_KEY)
    if not name or not key:
        return
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as session:
            if not access and data.get(CONF_REFRESH_CREDENTIAL):
                tokens = await portal._cognito_refresh(session, data[CONF_REFRESH_CREDENTIAL], key)
                access = tokens.get("AccessToken")
            if access and await forget(session, access, key):
                return
    except (PGEError, TimeoutError, aiohttp.ClientError):
        pass
    _warn(hass, name)


@asynccontextmanager
async def verified(
    hass: HomeAssistant, login: portal.PortalAuthResult, allowed: bool, account_id: str
) -> AsyncIterator[tuple[portal.PortalAuthResult, str | None]]:
    """Keep a new registration only after the caller validates and commits the entry."""
    key = login.device_key
    if not key:
        yield login, None
        return
    if allowed is not True:
        raise RegistrationError("registration_required")
    if account_id not in login.account_ids:
        raise RegistrationError("account_not_found")
    access, group, refresh = login.cognito_access, login.device_group, login.refresh_credential
    if not all(isinstance(v, str) and v for v in (access, group, refresh)):
        raise RegistrationError("registration_failed")
    name = f"Home Assistant PGE {secrets.token_hex(4)}"
    # The random device password is discarded. No UpdateDeviceStatus call.
    verifier = (await asyncio.to_thread(generate_hash_device, group, key))[1]
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        keep = False
        try:
            status, _ = await portal._post_json(
                session,
                portal.COGNITO_URL,
                headers=portal._cognito_headers("AWSCognitoIdentityProviderService.ConfirmDevice"),
                body={
                    "AccessToken": access,
                    "DeviceKey": key,
                    "DeviceName": name,
                    "DeviceSecretVerifierConfig": verifier,
                },
            )
            if status != 200:
                raise RegistrationError("registration_failed")
            renewed = await portal._refresh_with_cognito_token(session, refresh_credential=refresh, device_key=key)
            if account_id not in renewed.account_ids or not renewed.refresh_credential:
                raise RegistrationError("registration_failed")
            yield renewed, name
            keep = True
        except (PGEError, TimeoutError, aiohttp.ClientError) as exc:
            raise RegistrationError("registration_failed") from exc
        finally:
            if not keep and not await forget(session, access, key):
                _warn(hass, name)
