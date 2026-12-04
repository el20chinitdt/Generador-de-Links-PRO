const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const yaml = require('js-yaml');
const JavaScriptObfuscator = require('javascript-obfuscator');

const subtle = crypto.webcrypto.subtle;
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

function obfuscateHtml(html, cfg) {
  if (!cfg.build?.obfuscate) return html;
  return html.replace(/<script>([\s\S]*?)<\/script>/, (_, js) => {
    const out = JavaScriptObfuscator.obfuscate(js, {
      compact: true,
      identifierNamesGenerator: 'hexadecimal',
      controlFlowFlattening: true,
      controlFlowFlatteningThreshold: 0.65,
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

(async () => {
  const cfgPath = findFileInsensitive('config.yml', true);
  const cfg = cfgPath ? (yaml.load(fs.readFileSync(cfgPath, 'utf8')) || {}) : {};
  const masterSecret = (process.env.MASTER_SECRET || '').trim();

  if (cfg.security?.requireMasterSecret && !masterSecret) {
    console.error('Falta el Secret MASTER_SECRET en GitHub Actions.');
    process.exit(1);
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

  // rotatingKey nunca sale de GitHub Actions
  const rotatingKey = masterSecret
    ? crypto.createHmac('sha512', masterSecret).update(`elchini-4h:${epochId}`).digest()
    : crypto.randomBytes(64);

  const epochSalt = crypto.createHmac('sha512', rotatingKey).update(`public-salt:${epochId}`).digest();
  const keyFingerprint = crypto.createHash('sha256').update(rotatingKey).digest('hex').slice(0, 8).toUpperCase();
  const epochMagic = crypto.createHmac('sha512', epochSalt).update(`magic:${epochId}`).digest().subarray(0, 4);

  // Llaves asimétricas P-384 por época (privadas quedan en Actions)
  const ecdsaPair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify']);
  const ecdsaPubB64 = Buffer.from(await subtle.exportKey('spki', ecdsaPair.publicKey)).toString('base64');

  const ecdhServerPair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
  const ecdhServerPubB64 = Buffer.from(await subtle.exportKey('spki', ecdhServerPair.publicKey)).toString('base64');

  async function buildCascadeBin(slug, boundDomain, rawCode, allowDirect) {
    const binNonce1 = crypto.randomBytes(16);
    const binNonce2 = crypto.randomBytes(16);
    const binSalt3 = crypto.randomBytes(16);
    const gcmIv = crypto.randomBytes(12);
    const ctrIv = crypto.randomBytes(16);
    ctrIv.fill(0, 8); // 64-bit counter inicia en 0

    // KDF 1: HMAC-SHA512
    const step1 = crypto.createHmac('sha512', epochSalt)
      .update(Buffer.concat([Buffer.from(`k1|${epochId}|${slug}|${boundDomain}|`, 'utf8'), binNonce1]))
      .digest();

    // KDF 2: PBKDF2-SHA512 (80.000 iteraciones)
    const step2 = crypto.pbkdf2Sync(step1, binNonce2, 80000, 64, 'sha512');

    // KDF 3: HKDF-SHA512 (separación de llaves)
    const hkdfBase = await subtle.importKey('raw', step2, 'HKDF', false, ['deriveBits']);
    const kekBytes = new Uint8Array(await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-512', salt: binSalt3, info: Buffer.from('l2:aes-256-kw', 'utf8') },
      hkdfBase, 256
    ));
    const outerGcmBytes = new Uint8Array(await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-512', salt: binSalt3, info: Buffer.from('l3:aes-256-gcm', 'utf8') },
      hkdfBase, 256
    ));
    const innerMixSalt = new Uint8Array(await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-512', salt: binSalt3, info: Buffer.from('l1:mix-salt', 'utf8') },
      hkdfBase, 256
    ));

    // ECDH P-384 efímero por .bin
    const binEcdhPair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
    const binPrivPkcs8 = Buffer.from(await subtle.exportKey('pkcs8', binEcdhPair.privateKey));
    const ecdhShared = new Uint8Array(await subtle.deriveBits(
      { name: 'ECDH', public: binEcdhPair.publicKey },
      ecdhServerPair.privateKey,
      384
    ));

    // Llave aleatoria envuelta con AES-256-KW (RFC 3394)
    const rawContentKey = crypto.randomBytes(32);
    const ckObj = await subtle.importKey('raw', rawContentKey, { name: 'AES-GCM', length: 256 }, true, ['encrypt']);
    const kekObj = await subtle.importKey('raw', kekBytes, { name: 'AES-KW', length: 256 }, false, ['wrapKey']);
    const wrappedCk = Buffer.from(await subtle.wrapKey('raw', ckObj, kekObj, 'AES-KW'));

    // Mezcla ECDH + ContentKey con HKDF-SHA512 para capa interna
    const innerIk = await subtle.importKey('raw', Buffer.concat([ecdhShared, rawContentKey]), 'HKDF', false, ['deriveBits']);
    const innerCtrBytes = new Uint8Array(await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-512', salt: innerMixSalt, info: Buffer.from('inner:aes-256-ctr', 'utf8') },
      innerIk, 256
    ));
    const innerHmacBytes = new Uint8Array(await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-512', salt: innerMixSalt, info: Buffer.from('inner:hmac-sha512', 'utf8') },
      innerIk, 512
    ));

    // Plaintext interno con padding aleatorio
    const domainsBuf = Buffer.from(JSON.stringify([boundDomain]), 'utf8');
    const codeBuf = Buffer.from(rawCode, 'utf8');
    const headerLen = 15;
    const contentLen = headerLen + domainsBuf.length + codeBuf.length;
    const blockSize = Math.max(512, Number(cfg.defaults?.binBlockSize ?? 2048));
    const paddedLen = Math.ceil(contentLen / blockSize) * blockSize;
    const innerPlain = Buffer.alloc(paddedLen);

    const hi = Math.floor(expiresAt / 4294967296);
    const lo = expiresAt >>> 0;
    innerPlain.writeUInt32BE(hi, 0);
    innerPlain.writeUInt32BE(lo, 4);
    innerPlain.writeUInt8(allowDirect ? 1 : 0, 8);
    innerPlain.writeUInt16BE(domainsBuf.length, 9);
    innerPlain.writeUInt32BE(codeBuf.length, 11);
    domainsBuf.copy(innerPlain, headerLen);
    codeBuf.copy(innerPlain, headerLen + domainsBuf.length);
    if (paddedLen > contentLen) crypto.randomFillSync(innerPlain, contentLen, paddedLen - contentLen);

    // Capa interna: AES-256-CTR + HMAC-SHA512 (Encrypt-then-MAC)
    const ctrKeyObj = await subtle.importKey('raw', innerCtrBytes, { name: 'AES-CTR', length: 256 }, false, ['encrypt']);
    const innerCipher = Buffer.from(await subtle.encrypt(
      { name: 'AES-CTR', counter: ctrIv, length: 64 },
      ctrKeyObj,
      innerPlain
    ));
    const hmacKeyObj = await subtle.importKey('raw', innerHmacBytes, { name: 'HMAC', hash: 'SHA-512' }, false, ['sign']);
    const innerMac = Buffer.from(await subtle.sign('HMAC', hmacKeyObj, Buffer.concat([ctrIv, innerCipher])));

    // Empaqueta capa externa
    const metaLens = Buffer.alloc(4);
    metaLens.writeUInt16BE(wrappedCk.length, 0);
    metaLens.writeUInt16BE(binPrivPkcs8.length, 2);
    const outerPlain = Buffer.concat([metaLens, wrappedCk, binPrivPkcs8, ctrIv, innerMac, innerCipher]);

    // Capa externa: AES-256-GCM con AAD
    const gcmKeyObj = await subtle.importKey('raw', outerGcmBytes, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const outerCipherAndTag = Buffer.from(await subtle.encrypt(
      { name: 'AES-GCM', iv: gcmIv, additionalData: Buffer.from(`${epochId}|${slug}|${boundDomain}`, 'utf8'), tagLength: 128 },
      gcmKeyObj,
      outerPlain
    ));

    const bodyToSign = Buffer.concat([epochMagic, binNonce1, binNonce2, binSalt3, gcmIv, outerCipherAndTag]);

    // Firma ECDSA P-384 + SHA-512 sobre todo el paquete (IEEE P1363, 96 bytes)
    const sigInput = Buffer.concat([Buffer.from(`${epochId}|${slug}|${boundDomain}|`, 'utf8'), bodyToSign]);
    const ecdsaSig = Buffer.from(await subtle.sign(
      { name: 'ECDSA', hash: 'SHA-512' },
      ecdsaPair.privateKey,
      sigInput
    ));

    return Buffer.concat([bodyToSign, ecdsaSig]);
  }

  const distDir = path.join(rootDir, 'dist');
  const binsDir = path.join(distDir, 'bins');
  fs.rmSync(distDir, { recursive: true, force: true });
  fs.mkdirSync(binsDir, { recursive: true });

  const watchConfig = {
    es: epochSalt.toString('base64'),
    ep: epochId,
    exp: expiresAt,
    epk: ecdsaPubB64,
    edk: ecdhServerPubB64,
    blockDirect
  };

  let watchHtml = fs.readFileSync(findFileInsensitive('watch.html'), 'utf8');
  watchHtml = watchHtml.replace('/*__CHINI_CONFIG__*/null', () => JSON.stringify(watchConfig));
  fs.writeFileSync(path.join(distDir, 'watch.html'), obfuscateHtml(watchHtml, cfg), 'utf8');

  const panelConfig = {
    ep: epochId,
    fp: keyFingerprint,
    exp: expiresAt,
    ownerPasskey
  };

  let indexHtml = fs.readFileSync(findFileInsensitive('index.html'), 'utf8');
  indexHtml = indexHtml.replace('/*__CHINI_CONFIG__*/null', () => JSON.stringify(panelConfig));
  fs.writeFileSync(path.join(distDir, 'index.html'), obfuscateHtml(indexHtml, cfg), 'utf8');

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
      const binBuf = await buildCascadeBin(safeSlug, dom, rawCode, !blockDirect);
      const binId = crypto
        .createHmac('sha512', epochSalt)
        .update(`bin:${epochId}|${safeSlug}|${dom}`)
        .digest('hex')
        .slice(0, 32);

      fs.writeFileSync(path.join(binsDir, `${binId}.bin`), binBuf);
      count++;
    }
  }

  console.log(`Build OK | Epoch: ${epochId} | FP: ${keyFingerprint} | Bins: ${count} | Dominios: ${allowedDomains.length}`);
})().catch(err => {
  console.error(err);
  process.exit(1);
});
