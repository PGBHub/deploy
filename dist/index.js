'use strict';
// PGB Deploy action. No dependencies: Node's built-in crypto/fetch only, so dist/index.js is the source and needs no build step.
// Flow: OIDC token -> project public key -> encrypt the env locally (X25519 + HKDF-SHA256 + AES-256-GCM) -> POST.
// Secrets are registered with core.setSecret before anything is printed, and only variable NAMES are ever printed.
const crypto = require('node:crypto');
const fs = require('node:fs');

const AUDIENCE = 'pgbhub';
const HKDF_INFO = Buffer.from('pgb-github-deploy-v1');
const SPKI_X25519_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

// Workflow commands (the @actions/core subset we need).
function esc(s) { return String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A'); }
const core = {
  setSecret(v) { if (v) process.stdout.write(`::add-mask::${esc(v)}\n`); },
  info(m) { process.stdout.write(`${m}\n`); },
  error(m) { process.stdout.write(`::error::${esc(m)}\n`); },
  setFailed(m) { process.exitCode = 1; core.error(m); },
  setOutput(name, value) {
    const file = process.env.GITHUB_OUTPUT;
    if (file) fs.appendFileSync(file, `${name}=${String(value)}\n`);
  },
};

function input(name, env = process.env) {
  return String(env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`] || '').trim();
}
function flag(name, env = process.env) { return /^(true|1|yes|on)$/i.test(input(name, env)); }

// "NAME" reads process.env[NAME]; "NAME=value" is taken literally. Blank lines and # comments are skipped.
function parseEnvInput(text, env = process.env) {
  const out = {};
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    const name = (eq === -1 ? line : line.slice(0, eq)).trim();
    if (!NAME_RE.test(name)) throw new Error(`"${name.slice(0, 60)}" is not a valid variable name.`);
    if (eq === -1) {
      if (env[name] === undefined) throw new Error(`${name} is listed but not set. Pass it with env: ${name}: \${{ secrets.${name} }} on the step.`);
      out[name] = String(env[name]);
    } else {
      out[name] = line.slice(eq + 1);
    }
  }
  if (!Object.keys(out).length) throw new Error('No variables listed. Set the "env" input to the names to sync.');
  return out;
}

function maskValues(values) {
  for (const v of Object.values(values)) {
    core.setSecret(v);
    for (const part of String(v).split(/\r?\n/)) core.setSecret(part.trim());
  }
}

function jwtClaims(token) {
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
}

// X25519 ECIES; mirrors engines/github_deploy.py encrypt_payload/decrypt_payload exactly.
function aadFor(projectId, jti) { return Buffer.from(`pgb-ghd|${projectId}|${jti}`); }
function derive(shared, epk, recipient) {
  return Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.concat([epk, recipient]), HKDF_INFO, 32));
}
function rawPublic(keyObject) { return keyObject.export({ type: 'spki', format: 'der' }).subarray(-32); }
function publicFromRaw(raw) {
  return crypto.createPublicKey({ key: Buffer.concat([SPKI_X25519_PREFIX, raw]), format: 'der', type: 'spki' });
}

function encryptPayload(recipientB64, plaintext, projectId, jti) {
  const recipient = Buffer.from(recipientB64, 'base64');
  if (recipient.length !== 32) throw new Error('The project public key is not valid.');
  const eph = crypto.generateKeyPairSync('x25519');
  const epk = Buffer.from(rawPublic(eph.publicKey));
  const shared = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: publicFromRaw(recipient) });
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', derive(shared, epk, recipient), nonce);
  cipher.setAAD(aadFor(projectId, jti));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return { v: 1, epk: epk.toString('base64'), nonce: nonce.toString('base64'), ct: ct.toString('base64') };
}

// Test/tooling counterpart of the server's decrypt.
function decryptPayload(privateKeyObject, envelope, projectId, jti) {
  const recipient = Buffer.from(rawPublic(crypto.createPublicKey(privateKeyObject)));
  const epk = Buffer.from(envelope.epk, 'base64');
  const shared = crypto.diffieHellman({ privateKey: privateKeyObject, publicKey: publicFromRaw(epk) });
  const ct = Buffer.from(envelope.ct, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', derive(shared, epk, recipient), Buffer.from(envelope.nonce, 'base64'));
  decipher.setAAD(aadFor(projectId, jti));
  decipher.setAuthTag(ct.subarray(-16));
  return Buffer.concat([decipher.update(ct.subarray(0, -16)), decipher.final()]);
}

async function requestOidcToken(env = process.env, fetchFn = fetch) {
  const url = env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const bearer = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!url || !bearer) {
    throw new Error('No OIDC token available. Add "permissions: id-token: write" to the job (or workflow) that uses this action.');
  }
  const sep = url.includes('?') ? '&' : '?';
  const res = await fetchFn(`${url}${sep}audience=${encodeURIComponent(AUDIENCE)}`, { headers: { Authorization: `Bearer ${bearer}` } });
  if (!res.ok) throw new Error(`GitHub refused to issue an OIDC token (HTTP ${res.status}).`);
  const body = await res.json();
  if (!body.value) throw new Error('GitHub returned no OIDC token.');
  core.setSecret(body.value);
  return body.value;
}

async function callApi(fetchFn, method, url, token, body) {
  const res = await fetchFn(url, {
    method,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', Accept: 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data = {};
  try { data = await res.json(); } catch { /* non-JSON error page */ }
  if (!res.ok || data.success === false) {
    throw new Error(`PGB refused the request (HTTP ${res.status}${data.code ? `, ${data.code}` : ''}): ${data.error || 'no details'}`);
  }
  return data;
}

async function run(env = process.env, fetchFn = fetch) {
  const project = input('project', env);
  const container = input('container', env);
  if (!project || !container) throw new Error('"project" and "container" are required.');
  const apiUrl = (input('api-url', env) || 'https://console.pgbhub.com').replace(/\/+$/, '');
  if (!/^https:\/\//.test(apiUrl) && !/^http:\/\/(localhost|127\.0\.0\.1)/.test(apiUrl)) throw new Error('"api-url" must be https.');

  const values = parseEnvInput(input('env', env), env);
  maskValues(values);
  const names = Object.keys(values).sort();
  const dryRun = flag('dry-run', env);

  const keyToken = await requestOidcToken(env, fetchFn);
  const keyInfo = await callApi(fetchFn, 'GET', `${apiUrl}/api/v1/projects/${encodeURIComponent(project)}/deploy/github/public-key`, keyToken);

  // A fresh token for the apply call: the server accepts each one once, and the payload is bound to its jti.
  const token = await requestOidcToken(env, fetchFn);
  const jti = jwtClaims(token).jti;
  const payload = encryptPayload(keyInfo.public_key, Buffer.from(JSON.stringify({ env: values })), keyInfo.project_id, jti);

  core.info(`${dryRun ? 'Dry run: checking' : 'Syncing'} ${names.length} variable(s) to ${project}/${container}: ${names.join(', ')}`);
  const result = await callApi(fetchFn, 'POST', `${apiUrl}/api/v1/deploy/github`, token, {
    project, container, payload,
    redeploy: flag('redeploy', env), dry_run: dryRun, remove_unlisted: flag('remove-unlisted', env),
  });

  for (const [label, key] of [['added', 'set'], ['changed', 'changed'], ['removed', 'deleted'], ['unchanged', 'unchanged']]) {
    if ((result[key] || []).length) core.info(`  ${label}: ${result[key].join(', ')}`);
  }
  if (result.build_id) { core.info(`Redeploy started (build ${result.build_id}).`); core.setOutput('build-id', result.build_id); }
  if (result.note) core.info(result.note);
  return result;
}

if (require.main === module) {
  run().catch((err) => core.setFailed(err && err.message ? err.message : String(err)));
}

module.exports = { run, parseEnvInput, encryptPayload, decryptPayload, requestOidcToken, maskValues, input, flag, core };
