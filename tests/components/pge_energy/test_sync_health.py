"""Account-scoped sync health and stalled-poll detection."""

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from custom_components.pge_energy import backfill
from custom_components.pge_energy.binary_sensor import PGEAuthenticationRequired, PGEDataStale, PGESignInExpiring
from custom_components.pge_energy.sensor import PGEAuthFailureCountSensor, PGESignInExpirationSensor
from custom_components.pge_energy.store import ImportStoreData
from custom_components.pge_energy.time_util import today_local

from .test_coordinator import _full_day_intervals, _make_coordinator


def test_auth_health_restores_without_retained_usage():
    coord = MagicMock(last_update_success=False, has_retained_state=False)
    coord.import_store = ImportStoreData.from_dict({})
    required = PGEAuthenticationRequired(coord, "key")
    count = PGEAuthFailureCountSensor(coord, "key")
    assert required.available and count.available
    assert not required.is_on and count.native_value == 0
    coord.import_store.consecutive_auth_failures = 2
    coord.import_store = ImportStoreData.from_dict(coord.import_store.to_dict())
    assert required.is_on and count.native_value == 2
    assert required.unique_id == "key_authentication_required"
    assert count.unique_id == "key_consecutive_auth_failures"


@pytest.mark.parametrize(
    "options,minutes",
    [
        ({}, 480),
        ({"polling_interval": 15}, 60),
        ({"polling_interval": 90}, 180),
        ({"polling_interval": 2, "polling_interval_unit": "days"}, 5760),
    ],
)
def test_staleness_uses_poll_interval_even_without_a_new_coordinator_update(options, minutes):
    coord = MagicMock()
    coord.entry.options = options
    coord.entry.data = {}
    now = datetime.now(UTC)
    coord.entry.created_at = now
    coord.freshness.last_successful_update = None
    sensor = PGEDataStale(coord, "key")
    assert sensor.extra_state_attributes == {"threshold_minutes": minutes}
    deadline = now + timedelta(minutes=minutes)
    assert not sensor._stale_at(deadline - timedelta(seconds=1))
    assert sensor._stale_at(deadline)
    sensor.hass = MagicMock()
    sensor.hass.states.is_state.return_value = False
    sensor.entity_id = "binary_sensor.pge_stale"
    with patch.object(sensor, "async_write_ha_state") as write:
        sensor._tick(deadline)
        write.assert_called_once()
    coord.freshness.last_successful_update = deadline
    assert not sensor._stale_at(deadline)


def test_sign_in_warning_window():
    signed_in = datetime(2026, 12, 21, 12, tzinfo=UTC)
    coord = MagicMock()
    coord.entry.data = {"signed_in_at": signed_in.isoformat()}
    warning = PGESignInExpiring(coord, "key")
    expires = signed_in + timedelta(days=5)
    assert PGESignInExpirationSensor(coord, "key").native_value == expires
    assert not warning._expiring_at(expires - timedelta(days=1, seconds=1))
    assert warning._expiring_at(expires - timedelta(days=1))
    assert warning._expiring_at(expires)
    assert not warning._expiring_at(expires + timedelta(days=1, seconds=1))
    warning.hass = MagicMock()
    warning.hass.states.is_state.return_value = False
    warning.entity_id = "binary_sensor.pge_sign_in_expiring"
    with patch.object(warning, "async_write_ha_state") as write:
        warning._tick(expires)
        write.assert_called_once()


@pytest.mark.parametrize("data", [{}, {"signed_in_at": None}, {"signed_in_at": "bad"}, {"signed_in_at": "2026-12-21"}])
def test_sign_in_expiry_is_unknown_without_a_recorded_sign_in(data):
    coord = MagicMock()
    coord.entry.data = data
    assert PGESignInExpirationSensor(coord, "key").native_value is None
    assert not PGESignInExpiring(coord, "key").is_on


def test_renewal_does_not_move_the_sign_in_time():
    coord = _make_coordinator()
    coord.entry.data["signed_in_at"] = "2026-12-21T12:00:00+00:00"
    coord.persist_auth_to_entry()
    saved = coord.hass.config_entries.async_update_entry.call_args.kwargs["data"]
    assert saved["bearer_token"] == "tok"
    assert saved["signed_in_at"] == "2026-12-21T12:00:00+00:00"


@pytest.mark.asyncio
@pytest.mark.parametrize("hours,status", [(1, "complete"), (0, "failed")])
async def test_backfill_waits_for_a_partly_published_yesterday(hours, status):
    """An empty list may be a transport failure, so only partial data is pending."""
    coord = _make_coordinator()
    yesterday = today_local() - timedelta(days=1)
    coord._import_store.failed_local_dates = [yesterday.isoformat()]
    start = datetime.combine(yesterday, datetime.min.time(), UTC) + timedelta(hours=12)
    fetched = AsyncMock(return_value=(yesterday, _full_day_intervals(yesterday)[:hours]))
    with (
        patch.object(backfill, "async_fetch_hourly_day", fetched),
        patch.object(backfill, "async_save_import_state", AsyncMock()),
        patch("custom_components.pge_energy.coordinator.async_save_import_state", AsyncMock()),
    ):
        await backfill.async_backfill_range(coord.hass, "entry1", coord, start, start + timedelta(hours=1))
    assert fetched.await_count == 1
    assert coord.sync_progress.status == status
    assert (yesterday.isoformat() in coord._import_store.failed_local_dates) is (status == "failed")
    assert yesterday.isoformat() not in coord._import_store.completed_local_dates
