'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const a = require('../dist/index.js');

function captureStdout(fn) {
  const chunks = [];
  const orig = process.stdout.write;
  process.stdout.write = (c) => { chunks.push(String(c)); return true; };
  return fn().finally(() => { process.stdout.write = orig; }).then((r) => ({ r, out: chunks.join('') }));
}

test('parseEnvInput reads names from env and NAME=value literally', () => {
  const out = a.parseEnvInput('# c\nDB_URL\nMODE=prod\n\nTOKEN=a=b', { DB_URL: 'postgres://x' });
  assert.deepStrictEqual(out, { DB_URL: 'postgres://x', MODE: 'prod', TOKEN: 'a=b' });
});
test('parseEnvInput refuses bad names, unset names and empty lists', () => {
  assert.throws(() => a.parseEnvInput('1BAD=x', {}), /not a valid variable name/);
  assert.throws(() => a.parseEnvInput('MISSING', {}), /not set/);
  assert.throws(() => a.parseEnvInput('  \n# nothing', {}), /No variables/);
});
test('encrypt/decrypt round trip, bound to project and token id', () => {
  const kp = crypto.generateKeyPairSync('x25519');
  const raw = kp.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64');
  const env = a.encryptPayload(raw, Buffer.from('{"env":{"A":"1"}}'), 'prj_1', 'jti-1');
  assert.strictEqual(a.decryptPayload(kp.privateKey, env, 'prj_1', 'jti-1').toString(), '{"env":{"A":"1"}}');
  assert.throws(() => a.decryptPayload(kp.privateKey, env, 'prj_2', 'jti-1'));
  assert.throws(() => a.decryptPayload(kp.privateKey, env, 'prj_1', 'jti-2'));
  assert.ok(!JSON.stringify(env).includes('"A"'));
});
test('maskValues registers every value and each line of multi-line values', async () => {
  const { out } = await captureStdout(async () => a.maskValues({ A: 'one', B: 'l1\nl2' }));
  for (const v of ['one', 'l1', 'l2']) assert.ok(out.includes(`::add-mask::${v}`), v);
});
test('requestOidcToken explains the missing permission', async () => {
  await assert.rejects(a.requestOidcToken({}), /id-token: write/);
});

function fakeGithub(project) {
  const kp = crypto.generateKeyPairSync('x25519');
  const pub = kp.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64');
  const calls = [];
  let n = 0;
  const jwt = (jti) => `h.${Buffer.from(JSON.stringify({ jti })).toString('base64url')}.s`;
  const fetchFn = async (url, opts = {}) => {
    calls.push({ url, opts });
    const res = (status, body) => ({ ok: status < 400, status, json: async () => body });
    if (url.includes('oidc.example')) return res(200, { value: jwt(`jti-${++n}`) });
    if (url.endsWith('/deploy/github/public-key')) return res(200, { success: true, public_key: pub, project_id: project });
    if (url.endsWith('/api/v1/deploy/github')) return res(200, { success: true, set: ['SECRET_A'], changed: [], deleted: [], unchanged: [], build_id: 'b1' });
    return res(404, {});
  };
  return { kp, calls, fetchFn };
}

test('run: requests two tokens, encrypts locally, sends names only, never the value in the clear', async () => {
  const gh = fakeGithub('prj_9');
  const env = {
    INPUT_PROJECT: 'my-proj', INPUT_CONTAINER: 'web', INPUT_ENV: 'SECRET_A', INPUT_REDEPLOY: 'true',
    'INPUT_DRY-RUN': 'false', 'INPUT_REMOVE-UNLISTED': 'true', 'INPUT_API-URL': 'https://console.example',
    SECRET_A: 'fake-test-value-123', ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.example/token?x=1', ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'rt',
  };
  const { r, out } = await captureStdout(() => a.run(env, gh.fetchFn));
  assert.strictEqual(r.build_id, 'b1');
  const post = gh.calls.find((c) => c.url.endsWith('/api/v1/deploy/github'));
  const body = JSON.parse(post.opts.body);
  assert.strictEqual(body.redeploy, true);
  assert.strictEqual(body.remove_unlisted, true);
  assert.strictEqual(body.dry_run, false);
  assert.ok(!post.opts.body.includes('fake-test-value-123'));
  assert.strictEqual(post.opts.headers.Authorization.startsWith('Bearer h.'), true);
  const plain = JSON.parse(a.decryptPayload(gh.kp.privateKey, body.payload, 'prj_9', 'jti-2'));
  assert.deepStrictEqual(plain, { env: { SECRET_A: 'fake-test-value-123' } });
  assert.ok(out.includes('::add-mask::fake-test-value-123'));
  assert.ok(out.indexOf('::add-mask::fake-test-value-123') < out.indexOf('Syncing'));
  assert.ok(out.includes('SECRET_A'));
  assert.ok(!out.split('::add-mask::fake-test-value-123').join('').includes('fake-test-value-123'));
  const tokenCalls = gh.calls.filter((c) => c.url.includes('oidc.example'));
  assert.strictEqual(tokenCalls.length, 2);
  assert.ok(tokenCalls[0].url.includes('audience=pgbhub'));
});

test('run: dry-run flag is sent and refusals surface the server message', async () => {
  const gh = fakeGithub('prj_9');
  const env = { INPUT_PROJECT: 'p', INPUT_CONTAINER: 'c', INPUT_ENV: 'A=1', 'INPUT_DRY-RUN': 'true',
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.example/t', ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'rt' };
  await captureStdout(() => a.run(env, gh.fetchFn));
  assert.strictEqual(JSON.parse(gh.calls.find((c) => c.url.endsWith('/api/v1/deploy/github')).opts.body).dry_run, true);
  const refuse = async (url) => (url.includes('oidc.example')
    ? { ok: true, status: 200, json: async () => ({ value: 'h.e30.s' }) }
    : { ok: false, status: 403, json: async () => ({ success: false, code: 'NOT_TRUSTED', error: 'not trusted' }) });
  await assert.rejects(captureStdout(() => a.run(env, refuse)), /NOT_TRUSTED/);
});
