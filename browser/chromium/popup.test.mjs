// Copyright 2026 Gian Paolo Franceschini. See LICENSE.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {assess, inspect, message, wire} from './popup.mjs';
const tab = url => ({active: true, status: 'complete', url});
test('HTTPS is not a safety verdict', () => {
  assert.equal(assess('https://example.invalid/').status, 'no-selected-indicators');
  assert.match(message(assess('https://example.invalid/')), /does not establish safety/);
});
test('structural signals', () => {
  assert.deepEqual(assess('http://a:b@127.0.0.1:8080/').reasons,
    ['Unencrypted HTTP', 'Embedded credentials', 'IP address host', 'Nonstandard port']);
  assert.deepEqual(assess('https://xn--bcher-kva.invalid/').reasons, ['Internationalized domain']);
  assert.deepEqual(assess('https://[::1]/').reasons, ['IP address host']);
});
test('unsupported and malformed inputs abstain', () => {
  for (const x of [null, '', 'chrome://settings', 'file:///x', 'https://', 'https://a.invalid/ x', 'https://a.invalid/\\x', 'https://a.invalid/' + 'x'.repeat(2048)]) {
    assert.equal(assess(x).status, 'unavailable');
  }
});
test('only current active tab requested', async () => {
  let count = 0;
  const r = await inspect(async opts => {count++; assert.deepEqual(opts, {active:true,currentWindow:true}); return [tab('https://example.invalid')];});
  assert.equal(count, 1); assert.equal(r.status, 'no-selected-indicators');
});
test('missing, denied, ambiguous and pending tabs abstain', async () => {
  for (const x of [[], [tab('https://a.invalid'),tab('https://b.invalid')], [null], [{active:true,status:'complete'}], [{...tab('https://a.invalid'),pendingUrl:'https://b.invalid'}], [{...tab('https://a.invalid'),status:'loading'}], [{...tab('https://a.invalid'),active:false}]]) {
    assert.equal((await inspect(async () => x)).status, 'unavailable');
  }
  assert.equal((await inspect(async () => {throw Error('FAKE-CANARY');})).status, 'unavailable');
});
test('no raw URL or private data returned', async () => {
  const r = await inspect(async () => [tab('https://FAKE-CANARY:secret@example.invalid/?token=FAKE-CANARY')]);
  assert.equal(r.status, 'review'); assert.doesNotMatch(JSON.stringify(r)+message(r), /FAKE-CANARY|secret|example\.invalid/);
});
test('UI only queries on explicit click; concurrent click ignored', async () => {
  let handler, count=0, release;
  const button = {disabled:false,addEventListener(event, fn){assert.equal(event,'click');handler=fn;}};
  const output = {textContent:''};
  wire(button, output, () => {count++;return new Promise(resolve=>{release=resolve;});});
  assert.equal(count,0); const first=handler(); await handler(); assert.equal(count,1);
  release([tab('http://example.invalid')]); await first;
  assert.equal(button.disabled,false); assert.match(output.textContent,/Unencrypted HTTP/);
  assert.doesNotMatch(output.textContent,/example\.invalid/);
});
test('least-privilege manifest and popup wiring', () => {
  const m=JSON.parse(readFileSync(new URL('./manifest.json',import.meta.url),'utf8'));
  assert.equal(m.manifest_version,3); assert.deepEqual(m.permissions,['activeTab']);
  for (const k of ['host_permissions','optional_permissions','optional_host_permissions','background','content_scripts','externally_connectable','web_accessible_resources']) assert.equal(k in m,false);
  assert.match(m.content_security_policy.extension_pages,/connect-src 'none'/);
  const html=readFileSync(new URL('./popup.html',import.meta.url),'utf8');
  assert.equal(m.action.default_popup,'popup.html'); assert.match(html,/src="popup.mjs"/);
  assert.doesNotMatch(html,/https?:\/\/|onclick=|<iframe|<form/i);
});
