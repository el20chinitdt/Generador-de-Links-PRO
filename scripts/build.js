const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const yaml = require('js-yaml');
const JavaScriptObfuscator = require('javascript-obfuscator');

const rootDir = process.cwd();

function findFileInsensitive(targetName, optional = false) {
  const lower = targetName.toLowerCase();
  const dirs = [path.join(rootDir, 'src'), rootDir];
  for (const dir of dirs) {
    if (!fs.existsSync(dir)) continue;
    for (const entry of fs.readdirSync(dir)) {
      if (entry.toLowerCase() === lower) {
        return path.join(dir, entry);
      }
    }
  }
  if (optional) return null;
  throw new Error(`No se encontró ${targetName} ni en src/ ni en la raíz.`);
}

function normalizeDomain(d) {
  return String(d || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0]
    .split(':')[0];
}

const cfgPath = findFileInsensitive('config.yml', true);
const cfg = cfgPath ? (yaml.load(fs.readFileSync(cfgPath, 'utf8')) || {}) : {};
const masterSecret = (process.env.MASTER_SECRET || '').trim();

if (cfg.security?.requireMasterSecret && !masterSecret) {
  console.error('Falta el Secret MASTER_SECRET en GitHub Actions.');
  process.exit(1);
}

function decryptVaultBin(buf, secret) {
  if (buf.length < 48) throw new Error('vault.bin inválido o corrupto.');
  const magic = buf.subarray(0, 4).toString('ascii');
  let iterations = 0;
  let aad = '';
  if (magic === 'ELC2') {
    iterations = 600000;
    aad = 'elchini-vault-v2';
  } else if (magic === 'ELCB') {
    iterations = 150000;
    aad = 'elchini-vault-v1';
  } else {
    throw new Error('vault.bin inválido o corrupto.');
  }
  const salt = buf.subarray(4, 20);
  const iv = buf.subarray(20, 32);
  const tag = buf.subarray(buf.length - 16);
  const enc = buf.subarray(32, buf.length - 16);
  const key = crypto.pbkdf2Sync(secret, salt, iterations, 32, 'sha256');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(tag);
  return JSON.parse(Buffer.concat([decipher.update(enc), decipher.final()]).toString('utf8'));
}

let store = { domains: [], channels: [] };
const vaultFile = path.join(rootDir, 'vault.bin');
const hasVault = fs.existsSync(vaultFile);
if (hasVault) {
  store = decryptVaultBin(fs.readFileSync(vaultFile), masterSecret);
}

let ownerPasskey = null;
const ownerFile = path.join(rootDir, 'owner-auth.json');
if (fs.existsSync(ownerFile)) {
  try { ownerPasskey = JSON.parse(fs.readFileSync(ownerFile, 'utf8')); } catch {}
}

// Toma siempre los dominios del panel (vault.bin)
const rawDomains = hasVault
  ? (Array.isArray(store.domains) ? store.domains : [])
  : (Array.isArray(cfg.defaults?.allowedDomains) ? cfg.defaults.allowedDomains : []);

const allowedDomains = [...new Set(
  rawDomains
    .map(normalizeDomain)
    .filter(d => d && d !== '*')
)];

const blockDirect = Boolean(cfg.defaults?.blockDirect ?? true);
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

// Empaqueta cada .bin atado criptográficamente al dominio permitido
function buildDomainBoundBin(slug, boundDomain, rawCode, domains, allowDirect) {
  const binNonce = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const perBinKey = crypto
    .createHmac('sha256', rotatingKey)
    .update(Buffer.concat([Buffer.from(`${slug}|${boundDomain}|`, 'utf8'), binNonce]))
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
  cipher.setAAD(Buffer.from(`${epochId}|${slug}|${boundDomain}`, 'utf8'));
  const enc = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();

  return Buffer.concat([epochMagic, binNonce, iv, enc, tag]);
}

function obfuscateHtml(html) {
  if (!cfg.build?.obfuscate) return html;
  return html.replace(/<script>([\s\S]*?)<\/script>/, (_, js) => {
    const out = JavaScriptObfuscator.obfuscate(js, {
      compact: true,
      identifierNamesGenerator: 'hexadecimal',
      controlFlowFlattening: true,
      controlFlowFlatteningThreshold: 0.75,
      deadCodeInjection: true,
      deadCodeInjectionThreshold: 0.25,
      numbersToExpressions: true,
      simplify: true,
      stringArray: true,
      stringArrayEncoding: ['rc4'],
      stringArrayThreshold: 1,
      stringArrayShuffle: true,
      stringArrayWrappersCount: 2,
      splitStrings: true,
      splitStringsChunkLength: 6,
      renameGlobals: false,
      selfDefending: false,
      debugProtection: false
    }).getObfuscatedCode();
    return `<script>${out}</script>`;
  });
}

const distDir = path.join(rootDir, 'dist');
const binsDir = path.join(distDir, 'bins');
fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(binsDir, { recursive: true });

const watchConfig = {
  rk: rotatingKey.toString('base64'),
  ep: epochId,
  fp: keyFingerprint,
  exp: expiresAt,
  allowedDomains,
  blockDirect
};

let watchHtml = fs.readFileSync(findFileInsensitive('watch.html'), 'utf8');
watchHtml = watchHtml.replace('/*__CHINI_CONFIG__*/null', () => JSON.stringify(watchConfig));
fs.writeFileSync(path.join(distDir, 'watch.html'), obfuscateHtml(watchHtml), 'utf8');

const panelConfig = {
  ep: epochId,
  fp: keyFingerprint,
  exp: expiresAt,
  allowedDomains,
  ownerPasskey
};

let indexHtml = fs.readFileSync(findFileInsensitive('index.html'), 'utf8');
indexHtml = indexHtml.replace('/*__CHINI_CONFIG__*/null', () => JSON.stringify(panelConfig));
fs.writeFileSync(path.join(distDir, 'index.html'), obfuscateHtml(indexHtml), 'utf8');

const channels = Array.isArray(store.channels) ? store.channels : [];
const targetDomains = [...allowedDomains];
if (!blockDirect) targetDomains.push('__direct__');

let count = 0;

if (channels.length > 0 && targetDomains.length === 0) {
  console.warn('AVISO: Hay canales en vault.bin pero no hay dominios permitidos cargados. No se generaron .bin abiertos.');
}

for (const ch of channels) {
  const safeSlug = String(ch.slug || '').replace(/[^a-zA-Z0-9_-]/g, '');
  if (!safeSlug || !ch.code) continue;

  const rawCode = cfg.defaults?.tokenizeOutgoing !== false
    ? tokenizeOutgoingCode(ch.code, rotatingKey, epochId, expiresAt, cfg.defaults?.tokenParam || 't')
    : String(ch.code);

  for (const dom of targetDomains) {
    const binBuf = buildDomainBoundBin(
      safeSlug,
      dom,
      rawCode,
      allowedDomains,
      !blockDirect
    );

    const binId = crypto
      .createHmac('sha256', rotatingKey)
      .update(`bin:${safeSlug}|${dom}`)
      .digest('hex')
      .slice(0, 32);

    fs.writeFileSync(path.join(binsDir, `${binId}.bin`), binBuf);
    count++;
  }
}

console.log(`Build OK | Epoch: ${epochId} | FP: ${keyFingerprint} | Bins: ${count} | Dominios: ${allowedDomains.length}`);
