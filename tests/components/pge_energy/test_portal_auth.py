from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest

from custom_components.pge_energy.exceptions import (
    PGEAuthenticationError,
    PGECaptchaUnsupportedError,
    PGEConnectionError,
    PGEMfaUnsupportedError,
    PGERateLimitError,
)
from custom_components.pge_energy.portal_auth import (
    _classify_cognito_error,
    _cognito_initiate_auth,
    _extract_accounts,
    _extract_detail_list_accounts,
    _merge_account_ids,
    _total_accounts_from_meta,
    async_login_or_refresh,
    classify_challenge,
)


class TestClassifyCognitoError:
    def test_too_many_requests(self):
        with pytest.raises(PGERateLimitError) as excinfo:
            _classify_cognito_error({"__type": "TooManyRequestsException", "message": "Too many requests"})
        assert excinfo.value.retry_after == 60.0

    def test_password_attempts_exceeded_before_not_authorized(self):
        with pytest.raises(PGERateLimitError) as excinfo:
            _classify_cognito_error(
                {
                    "__type": "NotAuthorizedException",
                    "message": "Password attempts exceeded",
                }
            )
        assert excinfo.value.retry_after == 900.0

    def test_incorrect_password_still_auth_error(self):
        with pytest.raises(PGEAuthenticationError):
            _classify_cognito_error(
                {
                    "__type": "NotAuthorizedException",
                    "message": "Incorrect username or password.",
                }
            )


@pytest.mark.asyncio
async def test_cognito_json_401_still_maps_rate_limit() -> None:
    session = _mock_session_post([(401, {"__type": "TooManyRequestsException", "message": "Too many requests"})])
    with pytest.raises(PGERateLimitError):
        await _cognito_initiate_auth(
            session,
            auth_flow="USER_PASSWORD_AUTH",
            auth_parameters={"USERNAME": "user", "PASSWORD": "secret"},
        )


class TestClassifyChallenge:
    def test_mfa_generic_key(self):
        with pytest.raises(PGEMfaUnsupportedError):
            classify_challenge({"mfaRequired": True})

    def test_mfa_challenge_name(self):
        with pytest.raises(PGEMfaUnsupportedError):
            classify_challenge({"ChallengeName": "SMS_MFA"})

    def test_mfa_status(self):
        with pytest.raises(PGEMfaUnsupportedError):
            classify_challenge({"status": "MFA_REQUIRED"})

    def test_captcha(self):
        with pytest.raises(PGECaptchaUnsupportedError):
            classify_challenge({"captchaRequired": True})

    def test_clean(self):
        classify_challenge({"ok": True})


def _mock_session_post(responses: list[tuple[int, dict]]):
    """Build an aiohttp ClientSession mock that returns queued JSON responses."""
    queue = list(responses)

    class _Resp:
        def __init__(self, status: int, payload: dict):
            self.status = status
            self._payload = payload

        async def json(self, content_type=None):  # noqa: ANN001
            return self._payload

        async def text(self) -> str:
            return ""

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):  # noqa: ANN002
            return False

    session = MagicMock()

    def _post(url, **kwargs):  # noqa: ANN003
        assert queue, f"unexpected request to {url}"
        status, payload = queue.pop(0)
        return _Resp(status, payload)

    session.post = MagicMock(side_effect=_post)
    session.__aenter__ = AsyncMock(return_value=session)
    session.__aexit__ = AsyncMock(return_value=False)
    return session


def _mock_session_post_with_connection_errors(num_initial_errors: int, responses: list[tuple[int, dict]]):
    """Build a session mock that raises aiohttp.ClientError on the first
    ``num_initial_errors`` post() calls, then returns queued responses.
    Used to test exponential-backoff retry behavior for connection errors.
    """
    queue = list(responses)
    call_count = [0]

    class _Resp:
        def __init__(self, status: int, payload: dict):
            self.status = status
            self._payload = payload

        async def json(self, content_type=None):  # noqa: ANN001
            return self._payload

        async def text(self) -> str:
            return ""

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):  # noqa: ANN002
            return False

    session = MagicMock()

    def _post(url, **kwargs):  # noqa: ANN003
        call_count[0] += 1
        if call_count[0] <= num_initial_errors:
            raise aiohttp.ClientConnectorError("connection refused", OSError("connection refused"))
        if not queue:
            raise AssertionError(f"unexpected request to {url}")
        status, payload = queue.pop(0)
        return _Resp(status, payload)

    session.post = MagicMock(side_effect=_post)
    session.__aenter__ = AsyncMock(return_value=session)
    session.__aexit__ = AsyncMock(return_value=False)
    return session


class TestLoginOrRefresh:
    @pytest.mark.asyncio
    async def test_password_login_success(self):
        session = _mock_session_post(
            [
                (200, _srp_challenge()),
                (
                    200,
                    {
                        "AuthenticationResult": {
                            "IdToken": "id.jwt.token",
                            "AccessToken": "access.jwt.token",
                            "RefreshToken": "refresh-token-value",
                            "ExpiresIn": 3600,
                            "TokenType": "Bearer",
                        }
                    },
                ),
                (200, {"access_token": "apigee-bearer", "expires_at": 1893456000}),
                (
                    200,
                    {
                        "data": {
                            "getAccountInfo": {
                                "encryptedPersonId": "enc-person",
                                "groups": [
                                    {
                                        "defaultAccount": {
                                            "accountNumber": "0000000000",
                                            "encryptedPersonId": "enc-person",
                                        }
                                    }
                                ],
                            }
                        }
                    },
                ),
            ]
        )
        with patch(
            "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
            return_value=session,
        ):
            result = await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential=None,
            )
        assert result.access_token == "apigee-bearer"
        assert result.encrypted_person_id == "enc-person"
        assert result.account_ids == ["0000000000"]
        assert result.refresh_credential == "refresh-token-value"
        assert result.expires_at == datetime.fromtimestamp(1893456000, tz=UTC)

    @pytest.mark.asyncio
    async def test_mfa_challenge_fails_closed(self):
        session = _mock_session_post([(200, {"ChallengeName": "SOFTWARE_TOKEN_MFA", "Session": "sess"})])
        with (
            patch(
                "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
                return_value=session,
            ),
            pytest.raises(PGEMfaUnsupportedError),
        ):
            await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential=None,
            )

    @pytest.mark.asyncio
    async def test_not_authorized(self):
        session = _mock_session_post(
            [
                (
                    400,
                    {
                        "__type": "NotAuthorizedException",
                        "message": "Incorrect username or password.",
                    },
                )
            ]
        )
        with (
            patch(
                "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
                return_value=session,
            ),
            pytest.raises(PGEAuthenticationError),
        ):
            await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential=None,
            )

    @pytest.mark.asyncio
    async def test_rate_limit_does_not_fall_back_to_refresh(self):
        session = _mock_session_post(
            [
                (
                    400,
                    {
                        "__type": "TooManyRequestsException",
                        "message": "Too many requests",
                    },
                )
            ]
        )
        with (
            patch(
                "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
                return_value=session,
            ),
            pytest.raises(PGERateLimitError),
        ):
            await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential="must-not-be-used",
            )
        # Only the password InitiateAuth — no refresh InitiateAuth / Apigee / GraphQL.
        assert session.post.call_count == 1

    @pytest.mark.asyncio
    async def test_refresh_credential_path(self):
        session = _mock_session_post(
            [
                (
                    200,
                    {
                        "AuthenticationResult": {
                            "IdToken": "id.jwt.token",
                            "AccessToken": "access.jwt.token",
                            "ExpiresIn": 3600,
                            "TokenType": "Bearer",
                        }
                    },
                ),
                (200, {"access_token": "apigee-bearer-2", "expires_at": 1893456000}),
                (
                    200,
                    {
                        "data": {
                            "getAccountInfo": {
                                "encryptedPersonId": "enc-person",
                                "groups": [],
                            }
                        }
                    },
                ),
            ]
        )
        with patch(
            "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
            return_value=session,
        ):
            result = await async_login_or_refresh(
                email="user@example.com",
                password=None,
                refresh_credential="prior-refresh",
            )
        assert result.access_token == "apigee-bearer-2"
        assert result.refresh_credential == "prior-refresh"
        request = session.post.call_args_list[0].kwargs
        assert request["headers"]["X-Amz-Target"].endswith(".GetTokensFromRefreshToken")
        assert set(request["json"]) == {"ClientId", "RefreshToken"}
        assert request["json"]["RefreshToken"] == "prior-refresh"

    @pytest.mark.asyncio
    async def test_password_preferred_over_refresh(self):
        """When password is present, login with password (not Cognito refresh)."""
        session = _mock_session_post(
            [
                (
                    200,
                    {
                        "AuthenticationResult": {
                            "IdToken": "id.jwt.token",
                            "AccessToken": "access.jwt.token",
                            "RefreshToken": "refresh-from-password",
                            "NewDeviceMetadata": {"DeviceKey": "example-key"},
                            "ExpiresIn": 3600,
                            "TokenType": "Bearer",
                        }
                    },
                ),
                (200, {"access_token": "apigee-from-password", "expires_at": 1893456000}),
                (
                    200,
                    {
                        "data": {
                            "getAccountInfo": {
                                "encryptedPersonId": "enc-person",
                                "groups": [
                                    {
                                        "defaultAccount": {
                                            "accountNumber": "111",
                                            "encryptedPersonId": "enc-person",
                                        }
                                    }
                                ],
                            }
                        }
                    },
                ),
            ]
        )
        with patch(
            "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
            return_value=session,
        ):
            result = await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential="stale-refresh-should-not-be-used",
            )
        assert result.access_token == "apigee-from-password"
        assert result.refresh_credential == "refresh-from-password"
        assert result.device_key == "example-key"
        assert "example-key" not in repr(result)

    @pytest.mark.asyncio
    async def test_connection_error_retries_then_succeeds(self, caplog):
        """ClientConnectorError is retried; succeeds on the second attempt."""
        import logging

        caplog.set_level(logging.DEBUG)
        session = _mock_session_post_with_connection_errors(
            num_initial_errors=1,
            responses=[
                (
                    200,
                    {
                        "AuthenticationResult": {
                            "IdToken": "id.jwt.token",
                            "AccessToken": "access.jwt.token",
                            "RefreshToken": "refresh-token-value",
                            "ExpiresIn": 3600,
                            "TokenType": "Bearer",
                        }
                    },
                ),
                (200, {"access_token": "apigee-bearer", "expires_at": 1893456000}),
                (
                    200,
                    {
                        "data": {
                            "getAccountInfo": {
                                "encryptedPersonId": "enc-person",
                                "groups": [
                                    {
                                        "defaultAccount": {
                                            "accountNumber": "0000000000",
                                            "encryptedPersonId": "enc-person",
                                        }
                                    }
                                ],
                            }
                        }
                    },
                ),
            ],
        )
        with (
            patch(
                "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
                return_value=session,
            ),
            patch(
                "custom_components.pge_energy.portal_auth.asyncio.sleep",
                new_callable=AsyncMock,
            ) as mock_sleep,
        ):
            result = await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential=None,
            )
        assert result.access_token == "apigee-bearer"
        assert result.account_ids == ["0000000000"]
        # One connection error → one retry → one sleep with exponential backoff
        assert mock_sleep.call_count == 1
        delay = mock_sleep.call_args[0][0]
        assert delay == 1  # first retry: 2^0 = 1s

        # Logging assertions: exactly one INFO record, zero WARNING records
        pge_logs = [r for r in caplog.records if r.name == "custom_components.pge_energy.portal_auth"]
        info_logs = [r for r in pge_logs if r.levelno == logging.INFO]
        warning_logs = [r for r in pge_logs if r.levelno == logging.WARNING]
        assert len(info_logs) == 1
        assert len(warning_logs) == 0
        assert "PGE Cognito connection error on attempt 1 of 5" in info_logs[0].message
        assert "retrying in 1s" in info_logs[0].message
        assert "ClientConnectorError" in info_logs[0].message
        # No credentials, email, or query string in log
        assert "secret" not in info_logs[0].message
        assert "user@example.com" not in info_logs[0].message

    @pytest.mark.asyncio
    async def test_connection_error_exhausts_retries(self, caplog):
        """After the max connection-error retries, raises PGEConnectionError."""
        import logging

        caplog.set_level(logging.DEBUG)
        session = _mock_session_post_with_connection_errors(
            num_initial_errors=5,
            responses=[],
        )
        with (
            patch(
                "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
                return_value=session,
            ),
            patch(
                "custom_components.pge_energy.portal_auth.asyncio.sleep",
                new_callable=AsyncMock,
            ),
            pytest.raises(PGEConnectionError),
        ):
            await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential=None,
            )
        # 5 connection errors → 5 Cognito post calls, 4 sleeps between them
        assert session.post.call_count == 5

        # Logging assertions: exactly one WARNING record with the underlying message
        pge_logs = [r for r in caplog.records if r.name == "custom_components.pge_energy.portal_auth"]
        warning_logs = [r for r in pge_logs if r.levelno == logging.WARNING]
        info_logs = [r for r in pge_logs if r.levelno == logging.INFO]
        assert len(warning_logs) == 1
        assert len(info_logs) == 4  # 4 retry attempts logged at INFO
        assert "PGE Cognito connection failed after 5 attempts" in warning_logs[0].message
        assert "ClientConnectorError" in warning_logs[0].message
        # No credentials, email, or query string in log
        assert "secret" not in warning_logs[0].message
        assert "user@example.com" not in warning_logs[0].message

    @pytest.mark.asyncio
    async def test_connection_error_uses_exponential_backoff(self):
        """Backoff delays follow 1s, 2s, 4s, 8s across 5 failed attempts."""
        session = _mock_session_post_with_connection_errors(
            num_initial_errors=5,
            responses=[],
        )
        with (
            patch(
                "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
                return_value=session,
            ),
            patch(
                "custom_components.pge_energy.portal_auth.asyncio.sleep",
                new_callable=AsyncMock,
            ) as mock_sleep,
            pytest.raises(PGEConnectionError),
        ):
            await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential=None,
            )
        delays = [call[0][0] for call in mock_sleep.call_args_list]
        assert delays == [1, 2, 4, 8]

    @pytest.mark.asyncio
    async def test_auth_error_does_not_retry(self):
        """PGEAuthenticationError (password rejection) does not retry — 1 post, 0 sleeps."""
        session = _mock_session_post(
            [
                (
                    400,
                    {
                        "__type": "NotAuthorizedException",
                        "message": "Incorrect username or password.",
                    },
                )
            ]
        )
        with (
            patch(
                "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
                return_value=session,
            ),
            patch(
                "custom_components.pge_energy.portal_auth.asyncio.sleep",
                new_callable=AsyncMock,
            ) as mock_sleep,
            pytest.raises(PGEAuthenticationError),
        ):
            await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential=None,
            )
        assert session.post.call_count == 1
        assert mock_sleep.call_count == 0


class TestAccountDiscoveryMerge:
    def test_merge_preserves_order_and_dedupes(self):
        assert _merge_account_ids(["111"], ["111", "222"], ["333", "222"]) == ["111", "222", "333"]

    def test_extract_defaults_ignores_non_default_shape(self):
        person, ids = _extract_accounts(
            {
                "encryptedPersonId": "enc-person",
                "accountMeta": {"totalAccounts": 2, "hasInactiveAccounts": False},
                "groups": [
                    {
                        "numberOfAccounts": 2,
                        "defaultAccount": {"accountNumber": "1122334455"},
                    }
                ],
            }
        )
        assert person == "enc-person"
        assert ids == ["1122334455"]

    def test_extract_detail_list_collects_all_rows(self):
        person, ids = _extract_detail_list_accounts(
            {
                "totalCount": 2,
                "accounts": [
                    {"accountNumber": "1122334455", "encryptedPersonId": "enc-a"},
                    {"accountNumber": "9988776655", "encryptedPersonId": "enc-b"},
                ],
            }
        )
        assert person == "enc-a"
        assert ids == ["1122334455", "9988776655"]

    @pytest.mark.asyncio
    async def test_login_merges_non_default_detail_list_account(self):
        """Issue #20: second ACTIVE account is only on getAccountDetailList."""
        session = _mock_session_post(
            [
                (
                    200,
                    {
                        "AuthenticationResult": {
                            "IdToken": "id.jwt.token",
                            "AccessToken": "access.jwt.token",
                            "RefreshToken": "refresh-token-value",
                            "ExpiresIn": 3600,
                            "TokenType": "Bearer",
                        }
                    },
                ),
                (200, {"access_token": "apigee-bearer", "expires_at": 1893456000}),
                (
                    200,
                    {
                        "data": {
                            "getAccountInfo": {
                                "encryptedPersonId": "enc-person",
                                "accountMeta": {"totalAccounts": 2, "hasInactiveAccounts": False},
                                "groups": [
                                    {
                                        "groupId": "g1",
                                        "numberOfAccounts": 2,
                                        "isDefault": True,
                                        "defaultAccount": {
                                            "accountNumber": "1122334455",
                                            "encryptedPersonId": "enc-person",
                                        },
                                    }
                                ],
                            }
                        }
                    },
                ),
                (
                    200,
                    {
                        "data": {
                            "getAccountDetailList": {
                                "totalCount": 2,
                                "accounts": [
                                    {"accountNumber": "1122334455", "encryptedPersonId": "enc-person"},
                                    {"accountNumber": "9988776655", "encryptedPersonId": "enc-person"},
                                ],
                            }
                        }
                    },
                ),
            ]
        )
        with patch(
            "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
            return_value=session,
        ):
            result = await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential=None,
            )
        assert result.account_ids == ["1122334455", "9988776655"]
        assert session.post.call_count == 4

    @pytest.mark.asyncio
    async def test_login_soft_fails_detail_list_keeps_defaults(self):
        session = _mock_session_post(
            [
                (
                    200,
                    {
                        "AuthenticationResult": {
                            "IdToken": "id.jwt.token",
                            "AccessToken": "access.jwt.token",
                            "RefreshToken": "refresh-token-value",
                            "ExpiresIn": 3600,
                            "TokenType": "Bearer",
                        }
                    },
                ),
                (200, {"access_token": "apigee-bearer", "expires_at": 1893456000}),
                (
                    200,
                    {
                        "data": {
                            "getAccountInfo": {
                                "encryptedPersonId": "enc-person",
                                "groups": [
                                    {
                                        "defaultAccount": {
                                            "accountNumber": "1122334455",
                                            "encryptedPersonId": "enc-person",
                                        }
                                    }
                                ],
                            }
                        }
                    },
                ),
                (500, {"errors": [{"message": "boom"}]}),
            ]
        )
        with patch(
            "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
            return_value=session,
        ):
            result = await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential=None,
            )
        assert result.account_ids == ["1122334455"]

    @pytest.mark.asyncio
    async def test_login_multi_group_defaults_plus_detail_list(self):
        session = _mock_session_post(
            [
                (
                    200,
                    {
                        "AuthenticationResult": {
                            "IdToken": "id.jwt.token",
                            "AccessToken": "access.jwt.token",
                            "RefreshToken": "refresh-token-value",
                            "ExpiresIn": 3600,
                            "TokenType": "Bearer",
                        }
                    },
                ),
                (200, {"access_token": "apigee-bearer", "expires_at": 1893456000}),
                (
                    200,
                    {
                        "data": {
                            "getAccountInfo": {
                                "encryptedPersonId": "enc-person",
                                "accountMeta": {"totalAccounts": 3, "hasInactiveAccounts": False},
                                "groups": [
                                    {
                                        "numberOfAccounts": 1,
                                        "defaultAccount": {"accountNumber": "1111111111"},
                                    },
                                    {
                                        "numberOfAccounts": 2,
                                        "defaultAccount": {"accountNumber": "2222222222"},
                                    },
                                ],
                            }
                        }
                    },
                ),
                (
                    200,
                    {
                        "data": {
                            "getAccountDetailList": {
                                "totalCount": 3,
                                "accounts": [
                                    {"accountNumber": "1111111111"},
                                    {"accountNumber": "2222222222"},
                                    {"accountNumber": "3333333333"},
                                ],
                            }
                        }
                    },
                ),
            ]
        )
        with patch(
            "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
            return_value=session,
        ):
            result = await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential=None,
            )
        assert result.account_ids == ["1111111111", "2222222222", "3333333333"]

    @pytest.mark.asyncio
    async def test_login_skips_detail_list_when_total_accounts_covered(self):
        """Single-account login (totalAccounts=1) must not make the extra detail-list call."""
        session = _mock_session_post(
            [
                (
                    200,
                    {
                        "AuthenticationResult": {
                            "IdToken": "id.jwt.token",
                            "AccessToken": "access.jwt.token",
                            "RefreshToken": "refresh-token-value",
                            "ExpiresIn": 3600,
                            "TokenType": "Bearer",
                        }
                    },
                ),
                (200, {"access_token": "apigee-bearer", "expires_at": 1893456000}),
                (
                    200,
                    {
                        "data": {
                            "getAccountInfo": {
                                "encryptedPersonId": "enc-person",
                                "accountMeta": {"totalAccounts": 1, "hasInactiveAccounts": False},
                                "groups": [
                                    {
                                        "defaultAccount": {
                                            "accountNumber": "1122334455",
                                            "encryptedPersonId": "enc-person",
                                        }
                                    }
                                ],
                            }
                        }
                    },
                ),
            ]
        )
        with patch(
            "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
            return_value=session,
        ):
            result = await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential=None,
            )
        assert result.account_ids == ["1122334455"]
        # Cognito + Apigee token + getAccountInfo only — no detail-list round-trip.
        assert session.post.call_count == 3

    @pytest.mark.asyncio
    async def test_login_detail_list_mfa_challenge_fails_closed(self):
        """MFA challenge on the detail-list call must fail closed, not soft-fail."""
        session = _mock_session_post(
            [
                (
                    200,
                    {
                        "AuthenticationResult": {
                            "IdToken": "id.jwt.token",
                            "AccessToken": "access.jwt.token",
                            "RefreshToken": "refresh-token-value",
                            "ExpiresIn": 3600,
                            "TokenType": "Bearer",
                        }
                    },
                ),
                (200, {"access_token": "apigee-bearer", "expires_at": 1893456000}),
                (
                    200,
                    {
                        "data": {
                            "getAccountInfo": {
                                "encryptedPersonId": "enc-person",
                                "accountMeta": {"totalAccounts": 2, "hasInactiveAccounts": False},
                                "groups": [
                                    {
                                        "defaultAccount": {
                                            "accountNumber": "1122334455",
                                            "encryptedPersonId": "enc-person",
                                        }
                                    }
                                ],
                            }
                        }
                    },
                ),
                (200, {"ChallengeName": "SOFTWARE_TOKEN_MFA", "Session": "sess"}),
            ]
        )
        with (
            patch(
                "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
                return_value=session,
            ),
            pytest.raises(PGEMfaUnsupportedError),
        ):
            await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential=None,
            )

    @pytest.mark.asyncio
    async def test_login_detail_list_captcha_challenge_fails_closed(self):
        """CAPTCHA challenge on the detail-list call must fail closed, not soft-fail."""
        session = _mock_session_post(
            [
                (
                    200,
                    {
                        "AuthenticationResult": {
                            "IdToken": "id.jwt.token",
                            "AccessToken": "access.jwt.token",
                            "RefreshToken": "refresh-token-value",
                            "ExpiresIn": 3600,
                            "TokenType": "Bearer",
                        }
                    },
                ),
                (200, {"access_token": "apigee-bearer", "expires_at": 1893456000}),
                (
                    200,
                    {
                        "data": {
                            "getAccountInfo": {
                                "encryptedPersonId": "enc-person",
                                "accountMeta": {"totalAccounts": 2, "hasInactiveAccounts": False},
                                "groups": [
                                    {
                                        "defaultAccount": {
                                            "accountNumber": "1122334455",
                                            "encryptedPersonId": "enc-person",
                                        }
                                    }
                                ],
                            }
                        }
                    },
                ),
                (200, {"captchaRequired": True}),
            ]
        )
        with (
            patch(
                "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
                return_value=session,
            ),
            pytest.raises(PGECaptchaUnsupportedError),
        ):
            await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential=None,
            )

    @pytest.mark.asyncio
    async def test_detail_list_request_uses_minimal_document_and_bearer(self):
        """Discovery must send the minimal document with a fresh bearer, not the billing overfetch."""
        session = _mock_session_post(
            [
                (
                    200,
                    {
                        "AuthenticationResult": {
                            "IdToken": "id.jwt.token",
                            "AccessToken": "access.jwt.token",
                            "RefreshToken": "refresh-token-value",
                            "ExpiresIn": 3600,
                            "TokenType": "Bearer",
                        }
                    },
                ),
                (200, {"access_token": "apigee-bearer", "expires_at": 1893456000}),
                (
                    200,
                    {
                        "data": {
                            "getAccountInfo": {
                                "encryptedPersonId": "enc-person",
                                "accountMeta": {"totalAccounts": 2, "hasInactiveAccounts": False},
                                "groups": [
                                    {
                                        "defaultAccount": {
                                            "accountNumber": "1122334455",
                                            "encryptedPersonId": "enc-person",
                                        }
                                    }
                                ],
                            }
                        }
                    },
                ),
                (
                    200,
                    {
                        "data": {
                            "getAccountDetailList": {
                                "totalCount": 2,
                                "accounts": [
                                    {"accountNumber": "1122334455", "encryptedPersonId": "enc-person"},
                                    {"accountNumber": "9988776655", "encryptedPersonId": "enc-person"},
                                ],
                            }
                        }
                    },
                ),
            ]
        )
        with patch(
            "custom_components.pge_energy.portal_auth.aiohttp.ClientSession",
            return_value=session,
        ):
            result = await async_login_or_refresh(
                email="user@example.com",
                password="secret",
                refresh_credential=None,
            )
        assert result.account_ids == ["1122334455", "9988776655"]
        detail_call = session.post.call_args_list[3]
        assert detail_call.kwargs["headers"]["Authorization"] == "Bearer apigee-bearer"
        query = detail_call.kwargs["json"]["query"]
        assert "totalCount" in query and "accountNumber" in query
        assert "billInfo" not in query and "autoPay" not in query


class TestTotalAccountsFromMeta:
    def test_none_when_absent(self):
        assert _total_accounts_from_meta(None) is None
        assert _total_accounts_from_meta({}) is None

    def test_int_and_string(self):
        assert _total_accounts_from_meta({"totalAccounts": 2}) == 2
        assert _total_accounts_from_meta({"totalAccounts": "3"}) == 3

    def test_none_when_garbage(self):
        assert _total_accounts_from_meta({"totalAccounts": "two"}) is None


async def test_refresh_rejection_never_blames_password():
    session = _mock_session_post([(400, {"__type": "NotAuthorizedException", "message": "sensitive detail"})])
    with pytest.raises(PGEAuthenticationError, match="rejected the refresh token") as error:
        await _cognito_initiate_auth(session, auth_flow="REFRESH_TOKEN_AUTH", auth_parameters={})
    assert "sensitive detail" not in str(error.value)
    assert session.post.call_count == 1


async def test_rotation_survives_portal_failure():
    from custom_components.pge_energy.auth import PGEAuthManager

    auth = PGEAuthManager(
        "access", "person", "123", email="test@example.org", refresh_credential="old", device_key="issued-key"
    )
    saved = []
    auth.on_rotation = lambda: saved.append(auth.persistable_auth_data()["refresh_credential"])
    session = _mock_session_post([(200, {"AuthenticationResult": {"IdToken": "id", "RefreshToken": "new"}})])
    with (
        patch("custom_components.pge_energy.portal_auth.aiohttp.ClientSession", return_value=session),
        patch("custom_components.pge_energy.portal_auth._apigee_exchange_id_token", side_effect=PGEConnectionError),
        pytest.raises(PGEConnectionError),
    ):
        await auth.force_renew()
    assert saved == ["new"]
    assert auth.refresh_credential == "new"
    request = session.post.call_args.kwargs
    assert request["json"]["DeviceKey"] == "issued-key"
    assert request["allow_redirects"] is False
    assert session.post.call_count == 1


async def test_device_error_does_not_expose_provider_text():
    session = _mock_session_post([(400, {"__type": "NotAuthorizedException", "message": "Invalid device private-key"})])
    with (
        patch("custom_components.pge_energy.portal_auth.aiohttp.ClientSession", return_value=session),
        pytest.raises(PGEAuthenticationError, match="valid device") as error,
    ):
        await async_login_or_refresh(email="test@example.org", password=None, refresh_credential="refresh")
    assert "private-key" not in str(error.value)
    assert session.post.call_count == 1


def _srp_challenge():
    return {
        "ChallengeName": "PASSWORD_VERIFIER",
        "Session": "session-for-proof",
        "ChallengeParameters": {
            "USER_ID_FOR_SRP": "internal-user",
            "SRP_B": "123456789abc",
            "SALT": "abcdef",
            "SECRET_BLOCK": "dGVzdA==",
        },
    }


async def test_srp_sign_in_uses_local_proof_and_stops_on_mfa():
    session = _mock_session_post([(200, _srp_challenge()), (200, {"ChallengeName": "SMS_MFA"})])
    with (
        patch("custom_components.pge_energy.portal_auth.aiohttp.ClientSession", return_value=session),
        patch("boto3.client", side_effect=AssertionError("unexpected SDK network client")),
        pytest.raises(PGEMfaUnsupportedError),
    ):
        await async_login_or_refresh(email="test@example.org", password="test-passphrase", refresh_credential=None)
    start, finish = session.post.call_args_list
    initial = start.kwargs["json"]
    assert initial["AuthFlow"] == "USER_SRP_AUTH"
    assert set(initial["AuthParameters"]) == {"USERNAME", "SRP_A"}
    assert finish.kwargs["headers"]["X-Amz-Target"].endswith(".RespondToAuthChallenge")
    assert finish.kwargs["allow_redirects"] is False
    proof = finish.kwargs["json"]
    assert proof["Session"] == "session-for-proof"
    assert proof["ChallengeResponses"]["USERNAME"] == "internal-user"
    assert proof["ChallengeResponses"]["PASSWORD_CLAIM_SIGNATURE"]
    assert "test-passphrase" not in str(session.post.call_args_list)


async def test_bad_srp_challenge_stops_before_proof():
    challenge = _srp_challenge()
    challenge["ChallengeParameters"]["SRP_B"] = "0"
    session = _mock_session_post([(200, challenge)])
    with (
        patch("custom_components.pge_energy.portal_auth.aiohttp.ClientSession", return_value=session),
        pytest.raises(PGEAuthenticationError, match="Invalid Cognito SRP challenge"),
    ):
        await async_login_or_refresh(email="test@example.org", password="test-passphrase", refresh_credential=None)
    assert session.post.call_count == 1


_REFRESHED = (200, {"AuthenticationResult": {"IdToken": "id"}})
_EXCHANGED = (200, {"access_token": "bearer", "expires_at": 1893456000})


async def _renew(responses):
    session = _mock_session_post(responses)
    with (
        patch("custom_components.pge_energy.portal_auth.aiohttp.ClientSession", return_value=session),
        patch("custom_components.pge_energy.portal_auth._REFRESH_RETRY_DELAY_SECONDS", 0),
    ):
        try:
            await async_login_or_refresh(email="test@example.org", password=None, refresh_credential="old")
        finally:
            _renew.calls = session.post.call_count


@pytest.mark.parametrize(
    "responses",
    [
        [(500, {"__type": "InternalErrorException"})] * 2,
        [_REFRESHED, (503, {"fault": "down"})],
        [_REFRESHED, (200, {})],
        [_REFRESHED, _EXCHANGED, (503, {})],
        [_REFRESHED, _EXCHANGED, (200, {"errors": [{"message": "timeout"}]})],
    ],
)
async def test_outage_during_renewal_is_not_a_credential_rejection(responses):
    with pytest.raises(PGEConnectionError):
        await _renew(responses)
    assert _renew.calls == len(responses)


@pytest.mark.parametrize(
    "responses",
    [
        [(400, {"__type": "NotAuthorizedException", "message": "Refresh Token has expired"})],
        [_REFRESHED, _EXCHANGED, (401, {})],
    ],
)
async def test_real_rejection_during_renewal_still_asks_for_sign_in(responses):
    with pytest.raises(PGEAuthenticationError):
        await _renew(responses)
    assert _renew.calls == len(responses)


@pytest.mark.parametrize("lost", [TimeoutError(), PGEConnectionError("dropped"), (502, {})])
async def test_lost_refresh_reply_is_retried_immediately(lost):
    from custom_components.pge_energy import portal_auth

    post = AsyncMock(side_effect=[lost, _REFRESHED])
    with patch.object(portal_auth, "_post_json", post), patch.object(portal_auth, "_REFRESH_RETRY_DELAY_SECONDS", 0):
        assert await portal_auth._cognito_refresh(MagicMock(), "old", "key") == {"IdToken": "id"}
    assert post.await_count == 2
    assert post.await_args_list[0] == post.await_args_list[1]
