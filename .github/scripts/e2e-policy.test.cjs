// SPDX-FileCopyrightText: 2026 The Crossplane Authors <https://crossplane.io>
// SPDX-License-Identifier: CC0-1.0
'use strict';

const assert = require('node:assert/strict');
const {test} = require('node:test');
const {readFileSync} = require('node:fs');
const {authorize, parseCommand, report} = require('./e2e-policy.cjs');

const approvedSha = 'a'.repeat(40);
const repo = {id: 42, full_name: 'gitkb/provider', fork: true};

function fixture() {
  const calls = [];
  const outputs = {};
  const context = {
    eventName: 'issue_comment', repo: {owner: 'gitkb', repo: 'provider'},
    serverUrl: 'https://github.com', runId: 123,
    payload: {action: 'created', repository: {...repo}, issue: {number: 7, pull_request: {}},
      comment: {body: `/test-examples="examples/zone" sha=${approvedSha}`, user: {login: 'maintainer'}}},
  };
  const pr = {number: 7, state: 'open', merged: false,
    head: {repo: {...repo}, sha: approvedSha}, base: {repo: {...repo}}};
  const tree = {truncated: false, tree: [
    {type: 'blob', mode: '100644', path: 'examples/zone/zone.yaml'},
    {type: 'blob', mode: '100644', path: 'examples/zone/config.yaml'},
    {type: 'blob', mode: '120000', path: 'examples/zone/link.yaml'},
    {type: 'blob', mode: '100644', path: 'examples/other.yaml'},
  ]};
  const grant = {permission: 'write'};
  const github = {rest: {
    repos: {
      getCollaboratorPermissionLevel: async args => {calls.push(['permission', args]); return {data: grant};},
      createCommitStatus: async args => {calls.push(['status', args]);},
    },
    pulls: {get: async args => {calls.push(['pr', args]); return {data: pr};}},
    git: {getTree: async args => {calls.push(['tree', args]); return {data: tree};}},
  }};
  return {github, context, core: {setOutput: (key, value) => {outputs[key] = value;}},
    calls, outputs, pr, tree, grant, runAttempt: '1'};
}

async function rejects(f, pattern) {
  await assert.rejects(authorize(f), pattern);
  assert.equal(f.outputs.allowed, 'false');
  assert.equal(f.outputs.head_sha, undefined);
  assert.ok(!f.calls.some(([name]) => name === 'status'));
}

test('authorized internal PR produces immutable SHA and regular example files only', async () => {
  const f = fixture();
  await authorize(f);
  assert.equal(f.outputs.allowed, 'true');
  assert.equal(f.outputs.head_sha, approvedSha);
  assert.equal(f.outputs.example_list, 'examples/zone/config.yaml,examples/zone/zone.yaml');
  assert.match(f.outputs.status_context, /^Uptest-[a-f0-9]{16}$/);
  assert.deepEqual(f.calls.map(([name]) => name), ['permission', 'pr', 'tree']);
  assert.equal(f.calls[2][1].tree_sha, approvedSha);
});

test('explicit selector order is preserved and overlapping selections are deduplicated', async () => {
  const f = fixture();
  f.context.payload.comment.body = `/test-examples="examples/other.yaml,examples/zone,examples/zone/config.yaml" sha=${approvedSha}`;
  await authorize(f);
  assert.equal(f.outputs.allowed, 'true');
  assert.equal(f.outputs.example_list, 'examples/other.yaml,examples/zone/config.yaml,examples/zone/zone.yaml');
});

test('unrelated comments and non-PR events do not call any API', async () => {
  for (const mutate of [f => {f.context.payload.comment.body = 'please test this';},
    f => {delete f.context.payload.issue.pull_request;},
    f => {f.context.eventName = 'pull_request';},
    f => {f.context.payload.action = 'edited';}]) {
    const f = fixture(); mutate(f); await authorize(f);
    assert.equal(f.outputs.allowed, 'false'); assert.deepEqual(f.calls, []);
  }
});

test('full explicit approval SHA is required', async () => {
  for (const body of ['/test-examples="examples/zone"', '/test-examples="examples/zone" sha=abc',
    `/test-examples="examples/zone" sha=${approvedSha}\nanything`,
    `please /test-examples="examples/zone" sha=${approvedSha}`]) {
    const f = fixture(); f.context.payload.comment.body = body;
    if (body.startsWith('please')) {await authorize(f); assert.deepEqual(f.calls, []);}
    else await rejects(f, /Use \/test-examples/);
  }
});

test('path traversal, option injection, shell syntax and arbitrary namespaces are denied', () => {
  for (const path of ['../examples', 'examples/../secret', 'examples/-exec', '-exec',
    '.github', 'examples/x;id', 'examples/a b', 'examples/a\nfoo', 'examples//zone', 'examples/zone,']) {
    assert.throws(() => parseCommand(`/test-examples="${path}" sha=${approvedSha}`));
  }
});

test('read-only and non-collaborators never reach PR lookup', async () => {
  for (const permission of ['read', 'triage', 'none', undefined]) {
    const f = fixture(); f.grant.permission = permission;
    await rejects(f, /write or admin/);
    assert.deepEqual(f.calls.map(([name]) => name), ['permission']);
  }
});

test('fork PR is denied even with the right SHA and a maintainer command', async () => {
  for (const foreign of [{id: 43, full_name: repo.full_name}, {id: repo.id, full_name: 'attacker/provider'}]) {
    const f = fixture(); f.pr.head.repo = foreign;
    await rejects(f, /forks and deleted/);
    assert.ok(!f.calls.some(([name]) => name === 'tree'));
  }
});

test('deleted head repository, foreign base, closed or merged PR are denied', async () => {
  for (const mutate of [f => {f.pr.head.repo = null;}, f => {f.pr.base.repo.id = 99;},
    f => {f.pr.state = 'closed';}, f => {f.pr.merged = true;}, f => {f.pr.number = 8;}]) {
    const f = fixture(); mutate(f); await rejects(f, /forks and deleted|open, unmerged/);
  }
});

test('a push after approval cannot substitute the new head', async () => {
  const f = fixture(); f.pr.head.sha = 'b'.repeat(40);
  await rejects(f, /not the current PR head/);
  assert.ok(!f.calls.some(([name]) => name === 'tree'));
});

test('missing event repository identity is denied', async () => {
  const f = fixture(); delete f.context.payload.repository.id;
  await rejects(f, /repository identity/); assert.deepEqual(f.calls, []);
});

test('truncated trees, symlink-only paths and absent paths are denied', async () => {
  const truncated = fixture(); truncated.tree.truncated = true;
  await rejects(truncated, /complete approved commit tree/);
  for (const path of ['examples/zone/link.yaml', 'examples/missing']) {
    const f = fixture(); f.context.payload.comment.body = `/test-examples="${path}" sha=${approvedSha}`;
    await rejects(f, /No regular YAML/);
  }
});

test('unsafe tree filenames cannot become uptest arguments', async () => {
  const f = fixture(); f.tree.tree.push({type: 'blob', mode: '100644', path: 'examples/zone/a,b.yaml'});
  await rejects(f, /filename cannot safely/);
});

test('API errors fail closed', async () => {
  const f = fixture(); f.github.rest.pulls.get = async () => {throw new Error('API unavailable');};
  await rejects(f, /API unavailable/);
});

test('reporting writes status only to the approved SHA and validates all inputs', async () => {
  const f = fixture();
  await report({...f, headSha: approvedSha, statusContext: 'Uptest-0123456789abcdef', state: 'failure'});
  assert.deepEqual(f.calls, [['status', {owner: 'gitkb', repo: 'provider', sha: approvedSha,
    context: 'Uptest-0123456789abcdef-123-1', state: 'failure',
    target_url: 'https://github.com/gitkb/provider/actions/runs/123', description: 'Failed'}]]);
  for (const bad of [{headSha: 'main'}, {statusContext: 'untrusted\ncontext'}, {state: 'skipped'}]) {
    await assert.rejects(report({...f, headSha: approvedSha, statusContext: 'Uptest-0123456789abcdef', state: 'success', ...bad}), /Invalid approved/);
  }
});

test('separate runs and partial rerun attempts cannot overwrite each other statuses', async () => {
  const f = fixture();
  const approval = {headSha: approvedSha, statusContext: 'Uptest-0123456789abcdef'};
  await report({...f, ...approval, state: 'pending'});
  await report({...f, ...approval, context: {...f.context, runId: 124}, state: 'failure'});
  await report({...f, ...approval, state: 'success'});
  // A successful admission output reused by "rerun failed jobs" remains a
  // path key; the reporting job scopes the new result to its current attempt.
  await report({...f, ...approval, runAttempt: '2', state: 'success'});
  const statuses = f.calls.filter(([name]) => name === 'status').map(([, args]) => args);
  assert.equal(statuses[0].context, statuses[2].context);
  assert.notEqual(statuses[1].context, statuses[2].context);
  assert.notEqual(statuses[2].context, statuses[3].context);
  assert.equal(statuses[3].context, 'Uptest-0123456789abcdef-123-2');
  assert.ok(statuses.every(status => status.context.length <= 64));
  await report({...f, ...approval, context: {...f.context, runId: Number.MAX_SAFE_INTEGER},
    runAttempt: '999999999', state: 'success'});
  assert.ok(f.calls.at(-1)[1].context.length <= 64);
});

test('missing or malformed trusted run identity is denied before reporting', async () => {
  for (const runAttempt of [undefined, '0', '01', '1\nother', '9999999999']) {
    const f = fixture();
    await assert.rejects(report({...f, headSha: approvedSha, statusContext: 'Uptest-0123456789abcdef', state: 'success', runAttempt}), /Invalid approved/);
    assert.deepEqual(f.calls, []);
  }
  for (const runId of [undefined, 0, -1, NaN, Infinity, 1.5]) {
    const f = fixture(); f.context.runId = runId;
    await assert.rejects(report({...f, headSha: approvedSha, statusContext: 'Uptest-0123456789abcdef', state: 'success'}), /Invalid approved/);
    assert.deepEqual(f.calls, []);
  }
});

test('workflow isolates trusted policy/reporting code from PR execution', () => {
  const workflow = readFileSync(new URL('../workflows/e2e.yaml', `file://${__filename}`), 'utf8');
  const admission = workflow.split('  authorize:\n')[1].split('\n  pending:\n')[0];
  const pending = workflow.split('  pending:\n')[1].split('\n  uptest:\n')[0];
  const execution = workflow.split('  uptest:\n')[1].split('\n  result:\n')[0];
  const result = workflow.split('  result:\n')[1];
  for (const trusted of [admission, pending, result]) {
    assert.match(trusted, /ref: \$\{\{ github\.workflow_sha \}\}/);
    assert.doesNotMatch(trusted, /make |gh pr checkout|submodules: true/);
    assert.match(trusted, /persist-credentials: false/);
  }
  assert.match(execution, /ref: \$\{\{ needs\.authorize\.outputs\.head_sha \}\}/);
  assert.match(execution, /persist-credentials: false/);
  assert.match(execution, /permissions:\n      contents: read/);
  assert.doesNotMatch(execution, /statuses: write|pull-requests: write|GH_TOKEN:|GITHUB_TOKEN:|gh pr checkout/);
  assert.match(execution, /concurrency:\n      group: privileged-e2e-\$\{\{ github\.repository \}\}\n      cancel-in-progress: false\n      queue: max/);
  assert.doesNotMatch(workflow, /^concurrency:/m);
  for (const reporter of [pending, result]) assert.match(reporter, /runAttempt: process\.env\.GITHUB_RUN_ATTEMPT/);
  for (const trusted of [admission, pending, result]) assert.doesNotMatch(trusted, /concurrency:/);
  assert.doesNotMatch(workflow, /echo "\$\{\{ secrets\./);
});
