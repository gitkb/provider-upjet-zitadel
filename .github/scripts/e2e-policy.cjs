// SPDX-FileCopyrightText: 2026 The Crossplane Authors <https://crossplane.io>
// SPDX-License-Identifier: CC0-1.0
'use strict';

const {createHash} = require('node:crypto');

const SHA = /^[a-f0-9]{40}$/;
const STATUS_CONTEXT = /^Uptest-[a-f0-9]{16}$/;

function parseCommand(body) {
  const match = /^\/test-examples="([^"\r\n]+)" sha=([a-f0-9]{40})$/.exec(body.trim());
  if (!match) {
    throw new Error('Use /test-examples="examples/path[,examples/other]" sha=<full 40-character current PR head SHA>.');
  }
  const selectors = match[1].split(',').map(value => value.replace(/\/$/, ''));
  if (selectors.length > 20 || selectors.some(value => {
    const parts = value.split('/');
    return !['examples', 'examples-generated'].includes(parts[0]) || parts.some(part =>
      !/^[A-Za-z0-9_][A-Za-z0-9_.-]*$/.test(part) || part === '.' || part === '..');
  })) {
    throw new Error('Select at most 20 repository-relative paths under examples/ or examples-generated/.');
  }
  return {selectors, headSha: match[2]};
}

async function requirePrivateRepository({github, context}) {
  const repository = context.payload?.repository;
  const {owner, repo} = context.repo;
  if (!Number.isSafeInteger(repository?.id) || repository.id <= 0 ||
      repository.full_name !== `${owner}/${repo}`) {
    throw new Error('The event repository identity is missing or inconsistent.');
  }
  const {data: live} = await github.rest.repos.get({owner, repo});
  if (live.id !== repository.id || live.full_name !== repository.full_name) {
    throw new Error('The live repository identity differs from the event; post a new request.');
  }
  if (live.private !== true || live.visibility !== 'private' || repository.private !== true) {
    throw new Error('Privileged E2E requires a private repository executor. It is intentionally unavailable for public repositories; ordinary pull-request CI remains available.');
  }
}

async function authorize({github, context, core}) {
  core.setOutput('allowed', 'false');
  core.setOutput('private_repository', 'false');
  const {payload} = context;
  const body = payload.comment?.body;
  if (context.eventName !== 'issue_comment' || payload.action !== 'created' ||
      !payload.issue?.pull_request || typeof body !== 'string' ||
      !body.trim().startsWith('/test-examples')) {
    return;
  }
  // Public PR workflows can select/cancel repository concurrency groups. An
  // admission check cannot make a public-repository cloud executor isolated.
  await requirePrivateRepository({github, context});
  const {selectors, headSha} = parseCommand(body);
  const {owner, repo} = context.repo;
  const repository = payload.repository;
  const username = payload.comment?.user?.login;
  if (!username || !Number.isSafeInteger(payload.issue.number)) {
    throw new Error('The comment author or PR number is missing.');
  }
  const {data: grant} = await github.rest.repos.getCollaboratorPermissionLevel({owner, repo, username});
  if (!['admin', 'write'].includes(grant.permission)) {
    throw new Error('Only a collaborator with write or admin permission may approve E2E execution.');
  }
  const {data: pr} = await github.rest.pulls.get({owner, repo, pull_number: payload.issue.number});
  if (pr.state !== 'open' || pr.merged || pr.number !== payload.issue.number) {
    throw new Error('E2E execution requires the requested open, unmerged PR.');
  }
  for (const source of [pr.head?.repo, pr.base?.repo]) {
    if (!source || source.id !== repository.id || source.full_name !== repository.full_name) {
      throw new Error('Privileged E2E execution is restricted to branches in this repository; forks and deleted repositories are denied.');
    }
  }
  if (!SHA.test(pr.head?.sha || '') || pr.head.sha !== headSha) {
    throw new Error('The approved SHA is not the current PR head. Review the new head and post a new command with its full SHA.');
  }
  const {data: tree} = await github.rest.git.getTree({owner, repo, tree_sha: headSha, recursive: 'true'});
  if (tree.truncated || !Array.isArray(tree.tree)) {
    throw new Error('The complete approved commit tree could not be read.');
  }
  const candidates = tree.tree.filter(entry => entry.type === 'blob' &&
    ['100644', '100755'].includes(entry.mode) && typeof entry.path === 'string' &&
    entry.path.endsWith('.yaml'));
  const selected = new Set();
  for (const selector of selectors) {
    const matches = candidates.filter(entry => entry.path === selector || entry.path.startsWith(`${selector}/`))
      .sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
    if (matches.length === 0) {
      throw new Error(`No regular YAML examples found for ${selector} at the approved commit.`);
    }
    for (const entry of matches) {
      if (!/^(examples|examples-generated)\/[A-Za-z0-9_./-]+\.yaml$/.test(entry.path) ||
          entry.path.split('/').some(part => part === '.' || part === '..')) {
        throw new Error('An example filename cannot safely be passed to uptest.');
      }
      selected.add(entry.path);
    }
  }
  // Preserve the caller's resource order: uptest deletion hooks can depend on it.
  const exampleList = [...selected].join(',');
  if (exampleList.length > 16384) {
    throw new Error('Too many examples selected; use a narrower path.');
  }
  core.setOutput('head_sha', headSha);
  core.setOutput('example_list', exampleList);
  core.setOutput('status_context', `Uptest-${createHash('sha256').update(exampleList).digest('hex').slice(0, 16)}`);
  core.setOutput('private_repository', 'true');
  core.setOutput('allowed', 'true');
}

async function report({github, context, headSha, statusContext, state}) {
  if (!SHA.test(headSha || '') || !STATUS_CONTEXT.test(statusContext || '') ||
      !['pending', 'success', 'failure', 'error'].includes(state) ||
      !Number.isSafeInteger(context.runId) || context.runId <= 0 ||
      !Number.isSafeInteger(context.runNumber) || context.runNumber <= 0) {
    throw new Error('Invalid approved commit, status context, result, or workflow run identity.');
  }
  await requirePrivateRepository({github, context});
  // The caller holds the per-SHA/selection reporting concurrency group while
  // reading and writing. GITHUB_RUN_NUMBER increases for this workflow and is
  // stable across retries. Retain one context so a fresh success clears an
  // earlier failure, while an older approval cannot overwrite a newer owner.
  const statuses = await github.paginate(github.rest.repos.listCommitStatusesForRef,
    {...context.repo, ref: headSha, per_page: 100});
  let owner = 0;
  for (const status of statuses.filter(status => status.context === statusContext)) {
    const match = /^E2E run ([1-9][0-9]*): /.exec(status.description || '');
    if (match) {
      const number = Number(match[1]);
      if (!Number.isSafeInteger(number)) throw new Error('Invalid prior E2E status ownership metadata.');
      owner = Math.max(owner, number);
    }
  }
  if (owner > context.runNumber) return {published: false, owner};
  const label = {pending: 'Pending', success: 'Passed', failure: 'Failed', error: 'Could not complete'}[state];
  await github.rest.repos.createCommitStatus({
    ...context.repo,
    sha: headSha,
    context: statusContext,
    state,
    target_url: `${context.serverUrl}/${context.repo.owner}/${context.repo.repo}/actions/runs/${context.runId}`,
    description: `E2E run ${context.runNumber}: ${label}`,
  });
  return {published: true, owner: context.runNumber};
}

module.exports = {authorize, parseCommand, report, requirePrivateRepository};
