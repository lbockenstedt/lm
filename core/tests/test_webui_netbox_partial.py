"""Incomplete NetBox cleanup must not appear successful in Setup."""

import subprocess
from pathlib import Path


def test_cleanup_partial_results_are_visible():
    """Pending sweeps and dedupe groups are not reported as completed."""
    script = Path(__file__).resolve().parents[2] / "WebUI/js/sync-sources.js"
    js = r"""
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const elements = {'netbox-dedupe-status': {innerHTML: ''}};
const toasts = [];
let dedupe = {status: 'PARTIAL', groups: [{survivor_id: 1, duplicate_ids: [2]}],
              scanned: 2, merged: 0, ownership_pending: [2]};
global.document = {getElementById: id => elements[id] || null};
global.window = {};
global.escapeHtml = String;
global.showToast = (message, type) => toasts.push({message, type});
global.confirm = () => true;
global.apiJson = async url => url.includes('dedupe')
  ? {result: dedupe}
  : {summary: {status: 'partial', errors: 0}};
vm.runInThisContext(fs.readFileSync(process.argv[1], 'utf8'));
global.loadStalenessSweepStatus = async () => {};
(async () => {
  await runNetboxDedupe(true);
  assert.equal(toasts[0].type, 'info');
  assert.match(toasts[0].message, /incomplete/);
  assert.match(elements['netbox-dedupe-status'].innerHTML, /1 pending/);
  assert.doesNotMatch(elements['netbox-dedupe-status'].innerHTML, /merged #2/);
  await runStalenessSweepNow();
  assert.equal(toasts[1].type, 'info');
  assert.match(toasts[1].message, /incomplete/);
  dedupe = {status: 'SUCCESS', groups: [], ownership_pending: 'bad'};
  await runNetboxDedupe(false);
  assert.equal(toasts[2].type, 'info');
  assert.doesNotMatch(elements['netbox-dedupe-status'].innerHTML, /No duplicate devices found/);
  dedupe = {status: 'SUCCESS', groups: [], ownership_pending: []};
  await runNetboxDedupe(false);
  assert.equal(toasts[3].type, 'success');
  assert.match(elements['netbox-dedupe-status'].innerHTML, /No duplicate devices found/);
})().catch(err => { console.error(err); process.exitCode = 1; });
"""
    subprocess.run(["node", "-e", js, str(script)], check=True, timeout=30)
