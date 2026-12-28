# Security fork

Use `codex/hardened-ha` for the combined HA build (fork version 0.12.24, upstream 0.12.21 at dd78665). Keep `codex/security-hardening` at 48d7a8a as the original rollback reference. The `main` branch mirrors the upstream baseline. The starting point is spencerthayer/homeassistant-pge v0.12.19 at b73463f. Releases and HACS instructions for the original repository can reinstall upstream behavior.

## Before installation

Use Python 3.14 and Node 20.6 or newer. From the checkout, create a virtual environment if needed, install the pinned test dependencies and run the suite.

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements_test.txt
bash scripts/run_tests.sh
```

For a live, read-only check on a trusted terminal, use a clean shell without PGE environment variables. With `--ask`, both prompts take precedence over saved login values. The password prompt hides input. No HA server or token is required.

```sh
.venv/bin/python -m custom_components.pge_energy.cli --ask validate
```

This uses USER_SRP_AUTH for initial sign-in, computes the password proof locally, forces a Cognito refresh using GetTokensFromRefreshToken and the device key if issued, and requests yesterday’s hourly data for the first discovered account. It prints SIGN_IN_OK after account discovery and REFRESH_OK after password-free renewal. A subsequent failure does not imply an incorrect password. It prints a masked account and usage summary. Check that the clipped interval count is plausible for the local day. An empty day can reflect publication lag. No credentials are saved by this command. A successful check does not establish the token lifetime. Stop on MFA or CAPTCHA challenges and keep account protections enabled.

## Opt-in registration for ongoing sync

The setup, reauthentication and credential update forms include an unchecked **Register Home Assistant for automatic sign-in** option. PGE may treat a confirmed device as trusted. Home Assistant cannot complete an MFA challenge. Only enable it if you accept that possibility. The integration never explicitly requests remembered status. If PGE issues a device key and registration is unchecked, setup stops without confirming it.

After account discovery, the integration confirms a fresh device named Home Assistant PGE with a random suffix. It discards the random device password, requests a fresh token, checks the account again and requests hourly usage with the renewed session. The config entry retains the registration name and device key for cleanup and renewal. The Cognito access token and device group used for confirmation are transient. Normal restarts and background polls do not confirm devices.

A failed verification triggers a removal attempt. A successful credential replacement requests removal of the previous registration after saving its replacement. Deleting the entry requests removal of the registered device and retains upstream behavior of clearing the entry’s external statistics. Reloading or disabling does not remove the registration. If cleanup cannot be verified, check HA notifications for the device name and contact PGE as needed. Token expiration, a crash or an interrupted setup can leave an orphan registration.

Registration does not make the session permanent. On the observed account PGE rejected renewal five days after each sign-in. Because the password is never stored, someone has to sign in again. **Sign-in expiring** warns a day ahead; use Configure → Update credentials before it lapses.

## Optional temporary device test

Run `.venv/bin/python -m scripts.temporary_device_test` only when intentionally testing registration with PGE. This local script lives outside the HA integration. Enter TEST at the prompt to opt in. It uses the email and hidden password prompts only, without loading environment credentials or writing tokens to disk.

The script makes one SRP sign-in and uses only the fresh device metadata from that response. It registers a unique temporary device, tries one Cognito refresh, then requests removal in a finally block. It discards the random device password and never requests remembered status. [Cognito settings](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-device-tracking.html) may still remember the device automatically. PGE may retain a sign-in history. No other device is listed or changed.

Keep the terminal open through CLEANUP_OK, which means Cognito accepted ForgetDevice. Cleanup is best effort. If registration began and cleanup is unverified, save the printed temporary name and check with PGE before another test. An interrupted or ambiguous request can leave a device behind. REFRESH_OK verifies immediate Cognito renewal only. This test does not contact HA, import readings or establish long-term token validity.

## What remains sensitive

- Setup and reauthentication send the password over the HA connection to the integration, which computes an SRP proof for Cognito. The ordinary validate command never registers a device. On accounts requiring device confirmation, this command can fail at refresh even when the credentials work. Use HTTPS or a trusted local tunnel. The integration discards the password after login. It requires a refresh token and prompts for another sign-in when renewal fails.
- HA stores access and refresh tokens, any issued Cognito device key, email, account number and billing identifiers in its config entry. Protect the config directory and backups. The tokens have portal access without a documented read-only scope. Removing a legacy password from an entry cannot erase historical backups.
- Service calls from users require administrator privileges. HA internal automations can still call them. HA administrators can see account details. Sensor labels show only the last four digits. Existing entity IDs, statistics and historical records are preserved.
- Bill downloads default to off. New PDFs stay under `.storage/pge_energy/` without public links. Files already under `www/` are untouched. Tariff updates still parse public PDFs. Check the pinned pypdf release for advisories whenever updating.
- Authenticated requests reject redirects and API host overrides are limited to HTTPS subdomains of portlandgeneral.com. A provider change can require a code update.

## Bringing in updates

Keep the fork branch as a sequence of commits over upstream history. Use a review branch so the tested version remains available.

```sh
git fetch upstream --tags
git switch codex/hardened-ha
git switch -c codex/review-pge-update
git log --oneline HEAD..upstream/main
git merge --no-ff --no-commit upstream/main
```

For a release upgrade substitute its reviewed tag for upstream/main. Inspect the staged diff and resolve conflicts, especially auth, storage, service permissions, dependencies and any new network destinations. Reinstall test dependencies and rerun the suite above. Check the fork security tests, recorder tests and frontend results. Review release notes for migration changes. Use `git merge --abort` to cancel an in-progress merge. Once verified, commit the merge, fast-forward the fork branch to the review branch and push that branch to origin. Avoid force pushes. Use a new review branch name each time.
