"""Static security checks for client-side JavaScript and shared templates."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_static_js_contains_zero_unsafe_html_sinks():
    js_files = sorted((ROOT / "static" / "js").glob("*.js"))
    assert len(js_files) >= 5
    for js in js_files:
        src = js.read_text(encoding="utf-8")
        for sink in (".innerHTML", ".outerHTML", "insertAdjacentHTML", "document.write("):
            assert sink not in src, f"Unsafe DOM sink {sink} in {js.name}"


def test_templates_reference_shared_macros():
    assert (ROOT / "templates" / "_macros.html").exists()
    for name in ("dashboard.html", "audit_results.html", "permissions.html", "users.html"):
        text = (ROOT / "templates" / name).read_text(encoding="utf-8")
        assert "_macros.html" in text
