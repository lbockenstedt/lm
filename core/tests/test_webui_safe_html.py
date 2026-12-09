"""safeHtml / rawHtml (WebUI/js/core/safe-html.js), run under node.

safeHtml is the WebUI's escaping template tag (docs/webui.md, "How to write
markup"). Hostile data on the OS Updates page itself is covered in the browser
by test_webui_os_updates_view.py.
"""
import json
import shutil
import subprocess

import pytest

from webui_src import WEBUI

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(not NODE, reason="node not installed")

SAFE_HTML = (WEBUI / "js" / "core" / "safe-html.js").as_uri()


def _run(js):
    """Run an ES-module snippet under node; it prints one JSON value."""
    out = subprocess.run([NODE, "--input-type=module", "-e", js],
                         capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def _with_helper(body):
    return f"import {{ safeHtml, rawHtml }} from {json.dumps(SAFE_HTML)};\n" + body


def test_values_are_escaped_and_nesting_is_not_reescaped():
    out = _run(_with_helper(r"""
        const inner = safeHtml`<i>${'a&b'}</i>`;
        console.log(JSON.stringify({
            esc: String(safeHtml`<b>${`<img src=x onerror="a('1')">`}</b>`),
            nested: String(safeHtml`<p>${inner}</p>`),
            list: String(safeHtml`<ul>${['<x>', 'y'].map(v => safeHtml`<li>${v}</li>`)}</ul>`),
            empty: String(safeHtml`[${null}${undefined}${false}${0}]`),
            raw: String(safeHtml`${rawHtml('<hr>')}`),
            inString: `x${safeHtml`<b>${'<'}</b>`}y`,
        }));
    """))
    assert out["esc"] == "<b>&lt;img src=x onerror=&quot;a(&#39;1&#39;)&quot;&gt;</b>"
    assert out["nested"] == "<p><i>a&amp;b</i></p>"
    assert out["list"] == "<ul><li>&lt;x&gt;</li><li>y</li></ul>"
    assert out["empty"] == "[0]"
    assert out["raw"] == "<hr>"
    assert out["inString"] == "x<b>&lt;</b>y"


def test_llm_key_controls_issue_and_confirm_reset():
    module = (WEBUI / "js" / "views" / "llm-keys.js").as_uri()
    out = _run(f"""
        globalThis.window = {{location: {{origin: 'https://hub.example'}}}};
        globalThis.lmViews = {{}};
        const root = {{isConnected: true, innerHTML: '', addEventListener() {{}}}};
        globalThis.document = {{getElementById: id => id === 'llm-key-controls' ? root : null}};
        globalThis.isAdmin = () => true;
        globalThis.loadApiTokens = () => {{}};
        globalThis.showToast = () => {{}};
        let confirm = false;
        globalThis.showConfirmToast = async () => confirm;
        const calls = [];
        let openaiPath = '/api/llm/openai/%3CLab%20A%3E/v1';
        globalThis.apiJson = async (url, opts = {{}}) => {{
            calls.push([url, opts.body || null]);
            if (url.endsWith('/tenants')) return {{tenants: [{{id: 'lab-a', name: '<Lab A>'}}]}};
            if (url === '/auth/token/llm') return {{access_token: 'synthetic-key', openai_path: openaiPath}};
            return {{status: 'ok'}};
        }};
        await import({json.dumps(module)});
        await lmViews.llmKeys('llm-key-controls');
        const escaped = root.innerHTML.includes('&lt;Lab A&gt;');
        root._lmActions.name({{value: 'CLI'}});
        root._lmActions.pick({{value: 'lab-a'}});
        const selected = root.innerHTML.includes('value="lab-a" selected');
        await root._lmActions.create();
        const shown = root.innerHTML.includes('synthetic-key');
        const urlShown = root.innerHTML.includes('https://hub.example/api/llm/openai/%3CLab%20A%3E/v1');
        openaiPath = null;
        await root._lmActions.create();
        const hintShown = root.innerHTML.includes('unique URL-safe name') && !root.innerHTML.includes('https://hub.example/api/llm/openai');
        await root._lmActions.reset();
        const refused = calls.filter(c => c[0].endsWith('/reset')).length === 0;
        confirm = true;
        await root._lmActions.reset();
        console.log(JSON.stringify({{escaped, selected, shown, urlShown, hintShown, refused,
            cleared: !root.innerHTML.includes('synthetic-key'), calls}}));
    """)
    assert out["escaped"] and out["selected"] and out["shown"] and out["urlShown"] and out["hintShown"] and out["refused"] and out["cleared"]
    assert out["calls"][1] == ["/auth/token/llm", '{"tenant":"lab-a","name":"CLI"}']
    assert out["calls"][3] == ["/auth/token/llm/reset", '{"revoke_all_llm_keys":true}']
