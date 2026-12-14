"""Interactive, single-use Cognito registration and renewal check. No HA writes."""

from __future__ import annotations

import asyncio
import getpass
import secrets
import sys
import warnings

import aiohttp
from pycognito.aws_srp import generate_hash_device

from custom_components.pge_energy import portal_auth as portal
from custom_components.pge_energy.exceptions import PGEAuthenticationError, PGEError


async def _forget(session: aiohttp.ClientSession, access: str, key: str) -> bool:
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


async def _check(session: aiohttp.ClientSession, result: dict) -> int:
    metadata = result.get("NewDeviceMetadata")
    if not isinstance(metadata, dict):
        print("STOPPED: Sign-in did not issue a new device. No registration attempted.")
        return 1
    key = metadata.get("DeviceKey")
    group = metadata.get("DeviceGroupKey")
    access = result.get("AccessToken")
    refresh = result.get("RefreshToken")
    if not all(isinstance(value, str) and value for value in (key, group, access, refresh)):
        print("STOPPED: Incomplete sign-in response. No registration attempted.")
        return 1

    name = f"PGE temporary renewal test {secrets.token_hex(3)}"
    # Only the verifier goes to Cognito. Discard the random device password.
    verifier = (await asyncio.to_thread(generate_hash_device, group, key))[1]
    print(f"Temporary device: {name}. Keep this terminal open until cleanup finishes.", flush=True)
    success = False
    try:
        status, payload = await portal._post_json(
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
            print(f"CONFIRM_FAILED: HTTP {status}. No refresh attempted.")
        else:
            print("CONFIRM_OK: Registration accepted. No request to remember the device was sent.")
            try:
                await portal._cognito_refresh(session, refresh, key)
            except PGEAuthenticationError as exc:
                print(f"REFRESH_FAILED: {exc}")
            else:
                success = True
                print("REFRESH_OK: Cognito issued a new ID token.")
    finally:
        # A timeout can leave registration status ambiguous. Attempt cleanup even then.
        print("CLEANUP: Requesting removal of this test device.", flush=True)
        removed = await _forget(session, access, key)
        if removed:
            print("CLEANUP_OK: Cognito accepted removal.")
        else:
            print(f"CLEANUP_UNVERIFIED: Check PGE for '{name}' before any further tests.", flush=True)
    if not removed:
        return 2
    return 0 if success else 1


async def run() -> int:
    print("This registers one temporary PGE device, tests renewal, then requests removal.")
    print("PGE may automatically remember it. Interruptions can prevent removal.")
    if input("Type TEST to proceed: ").strip() != "TEST":
        print("Cancelled before sign-in.")
        return 1
    email = input("PGE_EMAIL: ").strip()
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        password = getpass.getpass("PGE_PASSWORD: ")
    if not email or not password:
        print("Missing credentials. Nothing sent.")
        return 1
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as session:
        result = await portal._srp_sign_in(session, email, password)
        del password
        return await _check(session, result)


def main() -> int:
    if len(sys.argv) != 1 or not sys.stdin.isatty():
        print("Run interactively without arguments. No credentials are read from files or environment.")
        return 1
    try:
        return asyncio.run(run())
    except (KeyboardInterrupt, EOFError, getpass.GetPassWarning):
        print("Stopped. If registration began, check the cleanup result before retrying.")
    except PGEError as exc:
        print(f"STOPPED: {type(exc).__name__}. Check the cleanup result if registration began.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
