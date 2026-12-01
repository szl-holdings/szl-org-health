// Exercise the shipped inline renderer with a small DOM adapter.
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const vm = require('node:vm');

const html = readFileSync('static/index.html', 'utf8');
const script = html.split('<script>')[1].split('</script>')[0];
const elements = new Map();
const document = {
  getElementById(id) {
    if (!elements.has(id)) elements.set(id, {value: '', style: {}, addEventListener() {}});
    return elements.get(id);
  },
  querySelectorAll() { return []; }
};
const ctx = vm.createContext({ document, fetch: () => new Promise(() => {}) });
vm.runInContext(script, ctx);
const data = {
  summary: { total: 7, archived: 2, active: 4, active_ci: { success: 1, failure: 1, pending: 1, unknown: 1 } },
  discovery: { complete: false, scope: 'public-projection' },
  repos: { retired: { archived: true, ci: 'success' } },
};
const subset = { ok: false, diagnostic_state: 'PUBLIC_SUBSET', error: null, data };
function render(github, projection = true) {
  ctx.render({ exposure: projection ? 'public' : undefined, projection_schema: 'szl.estate-public-projection/v1', sources: { github } });
  return elements.get('content').innerHTML;
}
let page = render(subset);
assert.match(page, /public subset/);
assert.match(page, /4 active public repositories observed · 2 archived · 1 with unknown archive status/);
for (const text of ['Passing 1', 'Failing 1', 'Pending 1', 'Unknown 1']) assert.ok(page.includes(text));
assert.match(page, /class="ci-bar" aria-hidden="true"/);
assert.match(page, /class="chip info">archived/);
const withSummary = summary => render({ ...subset, data: { ...data, summary } });
const empty = withSummary({ ...data.summary, active: 0, total: 2, active_ci: { success: 0, failure: 0, pending: 0, unknown: 0 } });
assert.match(empty, /No active public repositories observed/);
assert.doesNotMatch(empty, /class="ci-bar"/);
for (const summary of [
  { ...data.summary, active_ci: undefined }, { ...data.summary, active: 5 },
  { ...data.summary, active_ci: { success: 1, failure: 1, pending: true, unknown: 1 } },
]) {
  page = withSummary(summary);
  assert.match(page, /CI distribution unavailable/);
  assert.doesNotMatch(page, /class="ci-bar"/);
}
for (const github of [{...subset, error: 'stale'}, {...subset, diagnostic_state: 'SOURCE_UNAVAILABLE'}, {...subset, ok: true}]) {
  page = render(github);
  assert.match(page, /GitHub source unavailable/);
  assert.doesNotMatch(page, /class="ci-bar"|retired/);
}
page = render({ok: true, data: {summary: {ci_green: 5}}}, false);
assert.match(page, /class="chip unk">unknown/);
assert.match(page, /CI distribution unavailable/);

function renderHuggingFace(data) {
  ctx.render({sources: {huggingface: {ok: true, data}}});
  return elements.get('content').innerHTML;
}
for (const value of [undefined, null, true, -1, '2']) {
  assert.equal(ctx.countClass(value, value), 'unk');
}
assert.equal(ctx.countClass(0, 0), 'unk');
assert.equal(ctx.countClass(3, 2), 'unk');
assert.equal(ctx.countClass(1, 2), 'warn');
assert.equal(ctx.countClass(2, 2), 'ok');
assert.match(ctx.manifestChip(undefined, 2), /chip bad.*2 incomplete/);
assert.match(ctx.manifestChip(2, 0), /chip ok.*verified/);
assert.match(ctx.manifestChip(0, 0), /chip unk.*none observed/);
page = renderHuggingFace({});
assert.doesNotMatch(page, /chip ok/);
assert.match(page, /UNKNOWN.*models, datasets, spaces, kernels, collections, buckets/);
const group = {public_total: 1, covered: 1, missing: []};
function collectionBadge(collection_coverage) {
  const html = renderHuggingFace({collection_coverage});
  return html.split('>Collection coverage<')[1].split('Asset-class coverage')[0];
}
assert.match(collectionBadge({models: group}), /chip unk.*unknown/);
assert.match(collectionBadge({models: {...group, missing: ['observed-gap']}}), /chip warn.*gaps/);
assert.match(collectionBadge({models: group, datasets: group, spaces: group}), /chip ok.*complete/);
const contradictory = {...group, missing: ['observed-gap']};
assert.match(collectionBadge({models: contradictory, datasets: group, spaces: group}), /chip warn.*gaps/);
page=render({ok:true,data:{}},false);
assert.match(page, /GitHub repositories<\/div><div class="value">UNKNOWN</);
assert.doesNotMatch(page, /GitHub repositories · 0/);
