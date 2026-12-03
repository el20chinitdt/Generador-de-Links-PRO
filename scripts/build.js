const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

function parseSimpleYaml(text) {
  const root = {};
  let section = root;
  let currentListKey = null;
  for (const rawLine of String(text).split(/\r?\n/)) {
    const clean = rawLine.replace(/^\s*#.*$/, '');
    if (!clean.trim()) continue;
    const indent = rawLine.search(/\S/);
    const trimmed = clean.trim();
    if (trimmed.startsWith('- ') && currentListKey && Array.isArray(section[currentListKey])) {
      let v = trimmed.slice(2).trim();
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
      section[currentListKey].push(v);
      continue;
    }
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx === -1) continue;
    const key = trimmed.slice(0, colonIdx).trim();
    let val = trimmed.slice(colonIdx + 1).trim();
    if (indent === 0 && val === '') {
      root[key] = {};
      section = root[key];
      currentListKey = null;
      continue;
    }
    if (val === '') {
      section[key] = [];
      currentListKey = key;
      continue;
    }
    currentListKey = null;
    if (val === '[]') section[key] = [];
    else if (val === 'true') section[key] = true;
    else if (val === 'false') section[key] = false;
    else if (/^-?\d+(\.\d+)?$/.test(val)) section[key] = Number(val);
    else {
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) val = val.slice(1, -1);
      section[key] = val;
    }
  }
  return root;
}

const rootDir = process.cwd();

function resolveInput(relSrc, relRoot) {
  const p1 = path.join(rootDir, relSrc);
  if (fs.existsSync(p1)) return p1;
  const p2 = path.join(rootDir, relRoot);
  if (fs.existsSync(p2)) return p2;
  throw new Error(`No se encontró ${relSrc} ni ${relRoot}`);
}

const cfgPath = path.join(rootDir, 'config.yml');
const cfg = fs.existsSync(cfgPath)
  ? parseSimpleYaml(fs.readFileSync(cfgPath, 'utf8'))
  : { defaults: { allowedDomains: [], blockDirect: true, rotationHours: 4, graceMinutes: 90, tokenizeOutgoing: true, tokenParam: 't', binBlockSize: 2048 }, security: { requireMasterSecret: true }, build: { obfuscate: true } };

const masterSecret = (process.env.MASTER_SECRET || '').trim();
if (cfg.security?.requireMasterSecret && !masterSecret) {
  console.error('Falta el Secret MASTER_SECRET en GitHub Actions.');
  process.exit(1);
}

function decryptVaultBin(buf, secret) {
  if (buf.length < 48 || buf.subarray(0, 4).toString('ascii') !== 'ELCB') {
    throw new Error('vault.bin inválido o corrupto.');
  }
  const salt = buf.subarray(4, 20);
  const iv = buf.subarray(20, 32);
  const tag = buf.subarray(buf.length - 16);
  const enc = buf.subarray(32, buf.length - 16);
  const key = crypto.pbkdf2Sync(secret, salt, 150000, 32, 'sha256');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from('elchini-vault-v1', 'utf8'));
  decipher.setAuthTag(tag);
  return JSON.parse(Buffer.concat([decipher.update(enc), decipher.final()]).toString('utf8'));
}

let store = { domains: cfg.defaults?.allowedDomains || [], channels: [] };
const vaultFile = path.join(rootDir, 'vault.bin');
if (fs.existsSync(vaultFile)) {
  store = decryptVaultBin(fs.readFileSync(vaultFile), masterSecret);
}

let ownerPasskey = null;
const ownerFile = path.join(rootDir, 'owner-auth.json');
if (fs.existsSync(ownerFile)) {
  try { ownerPasskey = JSON.parse(fs.readFileSync(ownerFile, 'utf8')); } catch {}
}

const allowedDomains = Array.isArray(store.domains)
  ? store.domains
  : (cfg.defaults?.allowedDomains || []);

const rotationHours = Number(cfg.defaults?.rotationHours ?? 4);
const graceMinutes = Number(cfg.defaults?.graceMinutes ?? 90);
const windowMs = rotationHours * 3600 * 1000;
const baseEpoch = Math.floor(Date.now() / windowMs);
const keyVersion = (process.env.KEY_VERSION || '').trim();
const epochId = keyVersion ? `${baseEpoch}-${keyVersion}` : String(baseEpoch);
const expiresAt = (baseEpoch + 1) * windowMs + graceMinutes * 60 * 1000;

const rotatingKey = masterSecret
  ? crypto.createHmac('sha256', masterSecret).update(`elchini-4h:${epochId}`).digest()
  : crypto.randomBytes(32);

const keyFingerprint = crypto.createHash('sha256').update(rotatingKey).digest('hex').slice(0, 8).toUpperCase();
const epochMagic = crypto.createHmac('sha256', rotatingKey).update(`magic:${epochId}`).digest().subarray(0, 4);

function tokenizeOutgoingCode(rawHtml, epochKey, ep, exp, paramName) {
  return String(rawHtml).replace(
    /\b(src|href)\s*=\s*(["'])(https?:\/\/[^"']+)\2/gi,
    (full, attr, quote, urlStr) => {
      try {
        const u = new URL(urlStr);
        const sig = crypto.createHmac('sha256', epochKey)
          .update(`${u.origin}${u.pathname}|${ep}|${exp}`)
          .digest('base64url').slice(0, 24);
        u.searchParams.set(paramName || 't', sig);
        u.searchParams.set('ep', String(ep));
        u.searchParams.set('exp', String(exp));
        return `${attr}=${quote}${u.toString()}${quote}`;
      } catch { return full; }
    }
  );
}

function buildChannelBin(slug, rawCode, domains, allowDirect) {
  const binNonce = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const perBinKey = crypto
    .createHmac('sha256', rotatingKey)
    .update(Buffer.concat([Buffer.from(`${slug}|`, 'utf8'), binNonce]))
    .digest();

  const domainsBuf = Buffer.from(JSON.stringify(domains), 'utf8');
  const codeBuf = Buffer.from(rawCode, 'utf8');
  const headerLen = 15;
  const contentLen = headerLen + domainsBuf.length + codeBuf.length;

  const blockSize = Math.max(512, Number(cfg.defaults?.binBlockSize ?? 2048));
  const paddedLen = Math.ceil(contentLen / blockSize) * blockSize;
  const plain = Buffer.alloc(paddedLen);

  const hi = Math.floor(expiresAt / 4294967296);
  const lo = expiresAt >>> 0;
  plain.writeUInt32BE(hi, 0);
  plain.writeUInt32BE(lo, 4);
  plain.writeUInt8(allowDirect ? 1 : 0, 8);
  plain.writeUInt16BE(domainsBuf.length, 9);
  plain.writeUInt32BE(codeBuf.length, 11);

  domainsBuf.copy(plain, headerLen);
  codeBuf.copy(plain, headerLen + domainsBuf.length);
  if (paddedLen > contentLen) {
    crypto.randomFillSync(plain, contentLen, paddedLen - contentLen);
  }

  const cipher = crypto.createCipheriv('aes-256-gcm', perBinKey, iv);
  cipher.setAAD(Buffer.from(`${epochId}|${slug}`, 'utf8'));
  const enc = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();

  return Buffer.concat([epochMagic, binNonce, iv, enc, tag]);
}

function obfuscateHtml(html) {
  if (!cfg.build?.obfuscate) return html;
  return html.replace(/<script>([\s\S]*?)<\/script>/, (_, js) => {
    const key = crypto.randomBytes(32);
    const buf = Buffer.from(js, 'utf8');
    const out = Buffer.allocUnsafe(buf.length);
    for (let i = 0; i < buf.length; i++) out[i] = buf[i] ^ key[i % key.length];
    return `<script>(function(){var d=function(s){var b=atob(s),u=new Uint8Array(b.length);for(var i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;};var p=d("${out.toString('base64')}"),k=d("${key.toString('base64')}");for(var i=0;i<p.length;i++)p[i]^=k[i%k.length];(0,eval)(new TextDecoder().decode(p));})();</script>`;
  });
}

const distDir = path.join(rootDir, 'dist');
const binsDir = path.join(distDir, 'bins');
fs.mkdirSync(binsDir, { recursive: true });

const watchConfig = {
  rk: rotatingKey.toString('base64'),
  ep: epochId,
  fp: keyFingerprint,
  exp: expiresAt,
  allowedDomains,
  blockDirect: Boolean(cfg.defaults?.blockDirect ?? true)
};

let watchHtml = fs.readFileSync(resolveInput('src/watch.html', 'watch.html'), 'utf8');
watchHtml = watchHtml.replace('/*__CHINI_CONFIG__*/null', () => JSON.stringify(watchConfig));
fs.writeFileSync(path.join(distDir, 'watch.html'), obfuscateHtml(watchHtml), 'utf8');

const panelConfig = {
  ep: epochId,
  fp: keyFingerprint,
  exp: expiresAt,
  allowedDomains,
  ownerPasskey
};

let indexHtml = fs.readFileSync(resolveInput('src/index.html', 'index.html'), 'utf8');
indexHtml = indexHtml.replace('/*__CHINI_CONFIG__*/null', () => JSON.stringify(panelConfig));
fs.writeFileSync(path.join(distDir, 'index.html'), obfuscateHtml(indexHtml), 'utf8');

const channels = Array.isArray(store.channels) ? store.channels : [];
let count = 0;

for (const ch of channels) {
  const safeSlug = String(ch.slug || '').replace(/[^a-zA-Z0-9_-]/g, '');
  if (!safeSlug || !ch.code) continue;

  const rawCode = cfg.defaults?.tokenizeOutgoing !== false
    ? tokenizeOutgoingCode(ch.code, rotatingKey, epochId, expiresAt, cfg.defaults?.tokenParam || 't')
    : String(ch.code);

  const binBuf = buildChannelBin(
    safeSlug,
    rawCode,
    allowedDomains,
    !(cfg.defaults?.blockDirect ?? true)
  );

  const binId = crypto
    .createHmac('sha256', rotatingKey)
    .update(`bin:${safeSlug}`)
    .digest('hex')
    .slice(0, 32);

  fs.writeFileSync(path.join(binsDir, `${binId}.bin`), binBuf);
  count++;
}

console.log(`Build OK | Epoch: ${epochId} | FP: ${keyFingerprint} | Bins: ${count} | Dominios: ${allowedDomains.length}`);
