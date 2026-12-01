"""tableWrap tables are marked for js/table-filter.js, and the page loads that script (LM#1623)."""
from pathlib import Path

_WEBUI = Path(__file__).resolve().parents[2] / "WebUI"


def test_table_wrap_marks_tables_and_script_is_loaded():
    """The shared helper emits data-lm-sortfilter; index.html loads the script that acts on it."""
    helper = (_WEBUI / "js" / "pxmx-console.js").read_text()
    assert "<table class=\"w-full text-sm\" data-lm-sortfilter>" in helper
    assert "js/table-filter.js" in (_WEBUI / "index.html").read_text()
    script = (_WEBUI / "js" / "table-filter.js").read_text()
    assert "table[data-lm-sortfilter]" in script and "innerHTML" not in script


def test_vm_bulk_actions_skip_rows_the_filter_hides():
    """Select all and the bulk action ignore checkboxes in hidden rows, so Delete never reaches unseen VMs."""
    src = (_WEBUI / "js" / "pxmx-console.js").read_text()
    assert "if (!_pxmxRowHidden(cb)) cb.checked = checked" in src
    assert ".pxmx-vm-sel:checked')).filter(cb => !_pxmxRowHidden(cb))" in src
