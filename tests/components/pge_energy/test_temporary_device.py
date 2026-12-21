"""Check the explicit registration probe without any live network requests."""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest

from scripts import temporary_device_test as probe


def _session(*responses):
    session = MagicMock()
    contexts = []
    for status, payload in responses:
        context = MagicMock()
        response = context.__aenter__.return_value
        response.status = status
        response.json = AsyncMock(return_value=payload)
        contexts.append(context)
    session.post.side_effect = contexts
    return session


def _result():
    return {
        "AccessToken": "fake-access",
        "RefreshToken": "fake-refresh",
        "NewDeviceMetadata": {"DeviceKey": "new-key", "DeviceGroupKey": "fake-group"},
    }


@pytest.mark.parametrize("ok", [True, False])
async def test_one_temporary_device_with_cleanup(ok, capsys):
    renewal = (
        (200, {"AuthenticationResult": {"IdToken": "fake-id"}})
        if ok
        else (400, {"__type": "NotAuthorizedException", "message": "private detail"})
    )
    session = _session((200, {"UserConfirmationNecessary": True}), renewal, (200, None))
    assert await probe._check(session, _result()) == (0 if ok else 1)
    calls = session.post.call_args_list
    assert [c.kwargs["headers"]["X-Amz-Target"].split(".")[-1] for c in calls] == [
        "ConfirmDevice",
        "GetTokensFromRefreshToken",
        "ForgetDevice",
    ]
    for call in calls:
        assert call.args == (probe.portal.COGNITO_URL,)
        assert call.kwargs["allow_redirects"] is False
        assert call.kwargs["json"]["DeviceKey"] == "new-key"
    assert calls[-1].kwargs["json"] == {"DeviceKey": "new-key", "AccessToken": "fake-access"}
    output = capsys.readouterr().out
    assert "CLEANUP_OK" in output
    assert ("REFRESH_OK" in output) == ok
    assert all(x not in output for x in ("fake-", "new-key", "private detail"))


async def test_failed_cleanup_overrides_success(capsys):
    session = _session((200, {}), (200, {"AuthenticationResult": {"IdToken": "fake-id"}}), (403, {}))
    assert await probe._check(session, _result()) == 2
    assert "CLEANUP_UNVERIFIED" in capsys.readouterr().out


@pytest.mark.parametrize("error", [asyncio.CancelledError, probe.portal.PGEConnectionError])
async def test_cleanup_on_cancellation_or_ambiguous_confirmation(error):
    session = _session((200, None))
    with patch.object(probe.portal, "_post_json", side_effect=error), pytest.raises(error):
        await probe._check(session, _result())
    assert session.post.call_count == 1
    assert session.post.call_args.kwargs["headers"]["X-Amz-Target"].endswith(".ForgetDevice")


async def test_cleanup_retries_timeout_once():
    session = _session((200, None))
    session.post.side_effect = [aiohttp.ClientConnectionError(), next(session.post.side_effect)]
    with patch.object(probe.asyncio, "sleep", AsyncMock()):
        assert await probe._forget(session, "access", "issued")
    assert session.post.call_count == 2


async def test_no_registration_without_fresh_metadata_or_consent():
    session = _session()
    assert await probe._check(session, {}) == 1
    session.post.assert_not_called()
    with patch("builtins.input", return_value="no"), patch.object(probe.portal, "_srp_sign_in") as login:
        assert await probe.run() == 1
        login.assert_not_called()
