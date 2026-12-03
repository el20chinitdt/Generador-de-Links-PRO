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

  const blockSize = Math.max(512,
