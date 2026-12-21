"""Private statement storage."""

from unittest.mock import MagicMock

from custom_components.pge_energy.bill_pdf import _bills_dir


def test_statements_outside_public_directory(tmp_path):
    hass = MagicMock()
    hass.config.path.side_effect = tmp_path.joinpath
    assert _bills_dir(hass, "abcdef0123456789").is_relative_to(tmp_path / ".storage")


def test_legacy_files_and_symlinks_are_never_served(tmp_path):
    import pytest

    from custom_components.pge_energy.bill_pdf import _resolve_bill_pdf_path, bill_pdf_full_relpath

    hass = MagicMock()
    hass.config.path.side_effect = tmp_path.joinpath
    key = "abcdef0123456789"
    relpath = bill_pdf_full_relpath(key, "2026-01-01", "detailed")
    legacy = tmp_path / "www" / relpath
    legacy.parent.mkdir(parents=True)
    legacy.touch()
    with pytest.raises(FileNotFoundError):
        _resolve_bill_pdf_path(hass, key, relpath)
    private = tmp_path / ".storage" / relpath
    private.parent.mkdir(parents=True)
    private.symlink_to(legacy)
    with pytest.raises(ValueError, match="symlink"):
        _resolve_bill_pdf_path(hass, key, relpath)
    assert legacy.exists()


def test_panel_keeps_parse_status_without_public_url():
    from custom_components.pge_energy.bill_pdf_models import BillPdfIndexEntry
    from custom_components.pge_energy.bill_pdf_sync import build_bill_pdf_summary

    entry = BillPdfIndexEntry(bill_date="2026-01-01", encrypted_bill_id="opaque")
    entry.files["detailed"] = MagicMock(relpath="statement.pdf", source_sha256="abc")
    store = MagicMock(bill_pdf_index={entry.bill_date: entry})
    summary = build_bill_pdf_summary(store, "detailed")
    assert "url" not in summary
    assert summary["parse_status"]
