"""Account-scoped sync health and stalled-poll detection."""

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest

from custom_components.pge_energy.binary_sensor import PGEAuthenticationRequired, PGEDataStale
from custom_components.pge_energy.sensor import PGEAuthFailureCountSensor
from custom_components.pge_energy.store import ImportStoreData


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
