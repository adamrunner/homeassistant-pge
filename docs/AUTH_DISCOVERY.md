# Auth discovery (PGE Cognito → Apigee)

Protocol notes for the unofficial Portland General Electric portal login chain used by `portal_auth.py`. Do not invent request fields beyond live capture / public portal assets.

## Happy path

1. Cognito `InitiateAuth` with `USER_SRP_AUTH` and a local SRP proof for `PASSWORD_VERIFIER` (public client id from portal bundle).
2. Exchange Cognito `IdToken` at Apigee `pg-token-implicit-aws/token` → short-lived bearer + `expires_at`.
3. GraphQL account discovery with the Apigee bearer:
   - `getAccountInfo` → encrypted person id + each group's `defaultAccount` number.
   - `getAccountDetailList` (`groupId: ALL_ACCTS`, `accountStatus: ACTIVE`) → full ACTIVE account list for the login, via a minimal document (`totalCount`, `accounts { accountNumber encryptedPersonId }`). Gated on `accountMeta.totalAccounts`: skipped when the group defaults already cover every account (single-account logins avoid the extra round-trip); unknown `totalAccounts` still enumerates.
   - Merge (union, defaults first) so non-default accounts on a shared login are selectable in config flow. Soft-fail transient detail-list errors and keep `getAccountInfo` defaults; MFA/CAPTCHA challenges on the detail-list call fail closed.
4. Runtime renewal uses [GetTokensFromRefreshToken](https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_GetTokensFromRefreshToken.html) with the refresh token and any device key issued during login. A new refresh token replaces the prior one before the PGE exchange. The interactive HA forms can explicitly opt in to [device confirmation](#opt-in-registration-for-ongoing-sync). Background renewal never confirms devices.

MFA / CAPTCHA challenges fail closed at setup and in the options flow (`PGEMfaUnsupportedError` / `PGECaptchaUnsupportedError`). A runtime poll that raises `PGECaptchaUnsupportedError` keeps already downloaded data and does not ask for the password again. That is containment, not CAPTCHA support. A usage 401 whose renewal returns MFA raises `ConfigEntryAuthFailed` and does not use the password soft-fail reauth.

Sanitized DEBUG diagnostics log discovery counts and account-number last-4 digits only (never full numbers, encrypted ids, or tokens).

## Cognito rate limits (live probe 2026-07-29)

Probe script: `scripts/probe_cognito_rate_limit.py` (opt-in `--env-file`, hard stop, ≤25 InitiateAuth calls). Stop live HA before probing.

### Observed

| Condition | Result |
| --- | --- |
| 25 sequential valid `USER_PASSWORD_AUTH` (~2.5 RPS) | No throttle |
| ~20-way parallel valid `USER_PASSWORD_AUTH` | `TooManyRequestsException` / `"Too many requests"` (HTTP 400); **no** `Retry-After` |
| Same parallel wave | Some requests still succeed while peers are throttled (shed, not hard account ban) |
| 5 wrong passwords | `NotAuthorizedException` / `"Incorrect username or password."` |
| 6th wrong password | `NotAuthorizedException` / `"Password attempts exceeded"` (temporary lockout; short initial recovery) |

AWS published baselines (pool/WAF may differ): ~10 InitiateAuth per user per second; failed-password exponential lockout after 5 fails (max ~15 minutes; 15 minutes quiet resets).

Fixtures:

- `tests/fixtures/auth/cognito_initiate_auth_too_many_requests.json`
- `tests/fixtures/auth/cognito_password_attempts_exceeded.json`

### Integration behavior

- Cognito throttle / password-attempt lockout → `PGERateLimitError` (not `PGEAuthenticationError`).
- No password→refresh InitiateAuth fallback on rate-limit (would amplify load).
- Shared per-email cooldown in `hass.data[DOMAIN]["cognito_rate_limit_until"]` (default **60s** for `TooManyRequests`, **900s** for password-attempt lockout; cap 900s).
- Coordinator soft-fails with retained sensors; **does not** open reauth UI for Cognito rate-limit.
- Ordinary poll authentication failures log `Authentication failed: <safe cause> [<exception class>]` and request one reauth flow until a later token acquisition clears the debounce.
- A poll CAPTCHA logs that re-entering the password will not clear the device challenge, keeps retained sensors, and raises `UpdateFailed` only when nothing has been downloaded. It does not reset an existing reauth debounce by itself.
- Usage GraphQL authentication is classified to a fixed category (`unauthenticated`, rejected access token, or generic authentication). The server message is not copied into the exception, because it can contain emails, ids, tokens, or passwords.
- Poll `update_interval` stretches to remaining cooldown when longer than the normal/catch-up schedule.
- Concurrent `force_renew` waiters coalesce onto one Cognito login when a peer already replaced the token.

## Related docs

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — runtime auth / soft-fail flows
- [`../SECURITY.md`](../SECURITY.md) — credential storage
- [`../README.md`](../README.md) — user-facing auth diagram
- [`LIVE_TESTING.md`](LIVE_TESTING.md) — CLI / fixture sanitization

## Upgrading existing entries

Setup removes old passwords before contacting PGE. If the saved session cannot renew, sign in again through Home Assistant. Existing account keys and history stay in place. Protect backups containing legacy passwords or current tokens.

## Offline and interactive checks

Run `bash scripts/run_tests.sh` offline. Only the account owner should run live checks.

For a live, read-only check on a trusted terminal, use a clean shell without PGE environment variables. With `--ask`, both prompts take precedence over saved login values. The password prompt hides input. No HA server or token is required.

```sh
.venv/bin/python -m custom_components.pge_energy.cli --ask validate
```

This uses USER_SRP_AUTH for initial sign-in, computes the password proof locally, forces a Cognito refresh using GetTokensFromRefreshToken and the device key if issued, and requests yesterday’s hourly data for the first discovered account. It prints SIGN_IN_OK after account discovery and REFRESH_OK after password-free renewal. A subsequent failure does not imply an incorrect password. It prints a masked account and usage summary. Check that the clipped interval count is plausible for the local day. An empty day can reflect publication lag. No credentials are saved by this command. A successful check does not establish the token lifetime. Stop on MFA or CAPTCHA challenges and keep account protections enabled.

## Opt-in registration for ongoing sync

The setup, reauthentication and credential update forms include an unchecked **Register Home Assistant for automatic sign-in** option. PGE may treat a confirmed device as trusted. Home Assistant cannot complete an MFA challenge. Only enable it if you accept that possibility. The integration never explicitly requests remembered status. If PGE issues a device key and registration is unchecked, setup stops without confirming it.

After account discovery, the integration confirms a fresh device named Home Assistant PGE with a random suffix. It discards the random device password, requests a fresh token, checks the account again and requests hourly usage with the renewed session. The config entry retains the registration name and device key for cleanup and renewal. The Cognito access token and device group used for confirmation are transient. Normal restarts and background polls do not confirm devices.

A failed verification triggers a removal attempt. A successful credential replacement requests removal of the previous registration after saving its replacement. Deleting the entry requests removal of the registered device and retains upstream behavior of clearing the entry’s external statistics. Reloading or disabling does not remove the registration. If cleanup cannot be verified, check HA notifications for the device name and contact PGE as needed. Token expiration, a crash or an interrupted setup can leave an orphan registration.

## Optional temporary device test

Run `.venv/bin/python -m scripts.temporary_device_test` only when intentionally testing registration with PGE. This local script lives outside the HA integration. Enter TEST at the prompt to opt in. It uses the email and hidden password prompts only, without loading environment credentials or writing tokens to disk.

The script makes one SRP sign-in and uses only the fresh device metadata from that response. It registers a unique temporary device, tries one Cognito refresh, then requests removal in a finally block. It discards the random device password and never requests remembered status. [Cognito settings](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-device-tracking.html) may still remember the device automatically. PGE may retain a sign-in history. No other device is listed or changed.

Keep the terminal open through CLEANUP_OK, which means Cognito accepted ForgetDevice. Cleanup is best effort. If registration began and cleanup is unverified, save the printed temporary name and check with PGE before another test. An interrupted or ambiguous request can leave a device behind. REFRESH_OK verifies immediate Cognito renewal only. This test does not contact HA, import readings or establish long-term token validity.
