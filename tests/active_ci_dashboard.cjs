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
