const origin = 'https://sentry.io';
const marker = 'sentry_write_public_placeholder';
const slug = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const issueId = /^[1-9][0-9]{0,19}$/;
const shortIdPattern = /^[A-Z0-9][A-Z0-9_-]{0,80}-[A-Z0-9]{1,16}$/;
const statuses = new Set(['resolved', 'unresolved', 'ignored']);
const responseLimit = 1024 * 1024;

class WriterError extends Error {}

function session(mode) {
  const env = process.env;
  const policy = JSON.parse(Buffer.from(env.RUNBOX_POLICY, 'base64url').toString());
  const { SENTRY_ORG: organization, SENTRY_PROJECT: project } = policy.profile.environment;
  const proxy = new URL(env.HTTPS_PROXY);
  if (policy.mode !== mode || env.SENTRY_VAULT_TRANSPORT !== 'agent-vault' ||
      env.SENTRY_AUTH_TOKEN !== marker || env.SENTRY_ORG !== organization ||
      env.SENTRY_PROJECT !== project || !slug.test(organization ?? '') || !slug.test(project ?? '') ||
      proxy.protocol !== 'http:' || proxy.host !== policy.profile.session.proxy ||
      !proxy.username || !proxy.password || proxy.pathname !== '/' || proxy.search || proxy.hash ||
      env.HTTP_PROXY !== env.HTTPS_PROXY ||
      ['http_proxy', 'https_proxy'].some(key => env[key] && env[key] !== env.HTTPS_PROXY) ||
      env.NO_PROXY || env.no_proxy || env.NODE_TLS_REJECT_UNAUTHORIZED === '0' ||
      env.NODE_EXTRA_CA_CERTS !== policy.runtime['ca-file'] || !env.NODE_EXTRA_CA_CERTS ||
      env.NODE_USE_ENV_PROXY !== '1' || !process.execArgv.includes('--use-env-proxy')) {
    throw new WriterError('Expected the reviewed Sentry writer session.');
  }
  return { project, url: new URL(`/api/0/projects/${organization}/${project}/issues/`, origin) };
}

async function request(url, body) {
  const headers = { Accept: 'application/json', Authorization: `Bearer ${marker}` };
  if (body) headers['Content-Type'] = 'application/json';
  return fetch(url, {
    method: body ? 'PUT' : 'GET',
    headers,
    body: body && JSON.stringify(body),
    redirect: 'error',
    signal: AbortSignal.timeout(15000),
  });
}

async function readJson(response, message) {
  if (response.status !== 200 || response.headers.get('x-agent-vault-decision') !== 'brokered' ||
      !response.body) {
    await response.body?.cancel();
    throw new WriterError(message);
  }
  const reader = response.body.getReader();
  const chunks = [];
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.length;
      if (length > responseLimit) {
        await reader.cancel();
        throw new WriterError(message);
      }
      chunks.push(value);
    }
    return JSON.parse(Buffer.concat(chunks, length).toString('utf8'));
  } finally {
    reader.releaseLock();
  }
}

function updatePayload(action, value) {
  if (action === 'status' && statuses.has(value)) return { status: value };
  if (action === 'assign' && /^(user|team):[1-9][0-9]{0,19}$/.test(value ?? '')) {
    return { assignedTo: value };
  }
  throw new WriterError('Choose a reviewed status or a user:<id> or team:<id> assignment.');
}

function matchesUpdate(record, body) {
  if (!record) return false;
  if (body.status) return record.status === body.status;
  const [type, id] = body.assignedTo.split(':');
  return record.assignedTo?.type === type && String(record.assignedTo.id) === id;
}

async function writeIssue({ url, project }, shortId, body) {
  const lookup = new URL(url);
  lookup.search = new URLSearchParams({ query: shortId, shortIdLookup: '1', limit: '1', statsPeriod: '' });
  const response = await request(lookup);
  const lookupFailed = 'Sentry could not verify that this issue belongs to the reviewed project.';
  const issues = await readJson(response, lookupFailed);
  const issue = issues?.[0];
  if (!Array.isArray(issues) || issues.length !== 1 ||
      response.headers.get('x-sentry-direct-hit') !== '1' || issue?.shortId !== shortId ||
      issue?.project?.slug !== project || typeof issue.id !== 'string' || !issueId.test(issue.id)) {
    throw new WriterError(lookupFailed);
  }
  if (matchesUpdate(issue, body)) return false;

  const target = new URL(url);
  target.searchParams.set('id', issue.id);
  const unconfirmed = 'Sentry did not confirm the update. Check the issue before attempting it again.';
  try {
    const updated = await readJson(await request(target, body), unconfirmed);
    if (!matchesUpdate(updated, body)) throw new WriterError(unconfirmed);
  } catch {
    throw new WriterError(unconfirmed);
  }
  return true;
}

async function main() {
  const [mode, shortId, action, value, ...extra] = process.argv.slice(2);
  if (mode === 'check' && process.argv.length === 3) {
    const { url } = session('probe');
    url.search = new URLSearchParams({ limit: '1', statsPeriod: '' });
    const issues = await readJson(await request(url), 'Sentry writer read-only check failed.');
    if (!Array.isArray(issues)) throw new WriterError('Sentry writer read-only check failed.');
    return { ok: true, read_only: true, credential_mode: 'public-placeholder' };
  }
  if (mode !== 'write' || extra.length || !shortIdPattern.test(shortId ?? '')) {
    throw new WriterError('Provide exactly one Sentry issue short ID and one update.');
  }
  const body = updatePayload(action, value);
  const changed = await writeIssue(session('run'), shortId, body);
  return { ok: true, issue: shortId, changed };
}

try {
  console.log(JSON.stringify(await main()));
} catch (error) {
  console.error(error instanceof WriterError ? error.message : 'Sentry writer failed; details withheld.');
  process.exitCode = 1;
}
