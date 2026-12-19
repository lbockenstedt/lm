"""Password-generator defaults, unsaved-input handling and stale-request guards."""
import json

from test_webui_safe_html import _run
from webui_src import WEBUI


def test_generator_defaults_and_optional_choices_fill_only_the_input():
    """Generation requests metadata only and keeps the new password out of markup."""
    module = (WEBUI / "js/core/password-generator.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        const toasts = [];
        globalThis.showToast = (...args) => toasts.push(args);
        const {{passwordGeneratorMarkup, passwordGeneratorAction}} = await import({json.dumps(module)});
        const markup = String(passwordGeneratorMarkup());
        const fields = {{generator_length: {{value: '24'}}, generator_numbers: {{checked: true}},
            generator_specials: {{checked: true}}}};
        const root = {{isConnected: true, querySelector: selector =>
            fields[selector.match(/name="([^"]+)"/)[1]]}};
        const button = {{disabled: false, closest: () => root}};
        const input = {{value: '', isConnected: true}};
        const calls = [];
        globalThis.fetch = async (url, options) => {{
            const body = JSON.parse(options.body);
            calls.push([url, body, options.cache]);
            return {{ok: true, json: async () => ({{password:
                body.numbers || body.specials ? 'aA1!'.repeat(body.length / 4) : 'aB'.repeat(body.length / 2)}})}};
        }};
        const action = passwordGeneratorAction('t1', () => input, () => true);
        await action(button);
        const first = input.value === 'aA1!'.repeat(6);
        fields.generator_numbers.checked = false;
        fields.generator_length.value = '32';
        await action(button);
        const custom = input.value.length === 32;
        fields.generator_specials.checked = false;
        await action(button);
        console.log(JSON.stringify({{first, custom, second: input.value === 'aB'.repeat(16),
            defaults: markup.includes('value="24"') && (markup.match(/checked/g) || []).length === 2,
            hidden: !markup.includes('aA1!aA1!'), calls, ready: !button.disabled}}));
    """)
    assert all(result[k] for k in ("first", "custom", "second", "defaults", "hidden", "ready"))
    assert result["calls"] == [
        ["/tenant/cred-vault/password/generate", {"bucket": "t1", "length": 24, "numbers": True, "specials": True}, "no-store"],
        ["/tenant/cred-vault/password/generate", {"bucket": "t1", "length": 32, "numbers": False, "specials": True}, "no-store"],
        ["/tenant/cred-vault/password/generate", {"bucket": "t1", "length": 32, "numbers": False, "specials": False}, "no-store"],
    ]


def test_generator_ignores_navigation_and_input_replacement():
    """A late password cannot land in another tenant or a replacement/API-key field."""
    module = (WEBUI / "js/core/password-generator.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        globalThis.showToast = () => {{}};
        const {{passwordGeneratorAction}} = await import({json.dumps(module)});
        const fields = {{generator_length: {{value: '24'}}, generator_numbers: {{checked: true}},
            generator_specials: {{checked: true}}}};
        const root = {{isConnected: true, querySelector: selector =>
            fields[selector.match(/name="([^"]+)"/)[1]]}};
        const button = {{disabled: false, closest: () => root}};
        const old = {{value: '', isConnected: true}}, replacement = {{value: '', isConnected: true}};
        let active = true, current = old, finish;
        globalThis.fetch = () => new Promise(resolve => {{finish = resolve;}});
        const action = passwordGeneratorAction('t1', () => current, () => active);
        const first = action(button);
        active = false;
        finish({{ok: true, json: async () => ({{password: 'aA1!'.repeat(6)}})}});
        await first;
        active = true;
        const second = action(button);
        current = replacement;
        finish({{ok: true, json: async () => ({{password: 'aA1!'.repeat(6)}})}});
        await second;
        console.log(JSON.stringify({{old: old.value, replacement: replacement.value}}));
    """)
    assert result == {"old": "", "replacement": ""}


def test_generator_errors_do_not_replace_a_typed_password():
    """Invalid choices and unavailable APIs surface an error without clearing user input."""
    module = (WEBUI / "js/core/password-generator.js").as_uri()
    result = _run(f"""
        globalThis.window = {{}};
        const errors = [];
        globalThis.showToast = (message, type) => errors.push([message, type]);
        const {{passwordGeneratorAction}} = await import({json.dumps(module)});
        const root = {{isConnected: true, querySelector: () => ({{value: '7', checked: true}})}};
        const button = {{disabled: false, closest: () => root}};
        const input = {{value: 'typed-test-password', isConnected: true}};
        globalThis.fetch = async () => ({{ok: false, json: async () =>
            ({{detail: 'Password length must be an integer from 8 to 128'}})}});
        await passwordGeneratorAction('t1', () => input, () => true)(button);
        console.log(JSON.stringify({{preserved: input.value === 'typed-test-password',
            ready: !button.disabled, errors}}));
    """)
    assert result["preserved"] and result["ready"]
    assert result["errors"][0][1] == "error"
