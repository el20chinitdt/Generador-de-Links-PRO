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

function compileScriptCode(js, cfg, antiDebug = false) {
  const code = cfg.build?.obfuscate
    ? JavaScriptObfuscator.obfuscate(js, {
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
        selfDefending: antiDebug,
        debugProtection: antiDebug,
        debugProtectionInterval: antiDebug ? 2500 : 0,
        disableConsoleOutput: antiDebug
      }).getObfuscatedCode()
    : js;
  return `(()=>{${code}})();`;
}

function injectCsp(html, cspValue) {
  const metaTag = `<meta http-equiv="Content-Security-Policy" content="${cspValue}" />`;
  if (/<meta\s+http-equiv=["']Content-Security-Policy["'][^>]*>/i.test(html)) {
    return html.replace(/<meta\s+http-equiv=["']Content-Security-Policy["'][^>]*>/i, () => metaTag);
  }
  return html.replace(/<head>/i, () => `<head>\n  ${metaTag}`);
}

const DEFAULT_PREVIEW_HTML = `<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="base-uri 'self'; object-src 'none';" />
  <title>Vista previa</title>
  <style>*{box-sizing:border-box}html,body{margin:0;padding:0;width:100%;height:100%;overflow:hidden;background:#000}iframe{position:absolute;top:0;left:0;width:100%;height:100%;border:0;display:block}</style>
</head>
<body>
  <script>
    (() => {
      if (window.parent === window) return;
      window.addEventListener('message', e => {
        if (e.origin !== location.origin || e.source !== window.parent) return;
        if (!e.data || e.data.type !== 'chini-preview' || typeof e.data.code !== 'string') return;
        document.body.innerHTML = '';
        const frame = document.createElement('iframe');
        frame.setAttribute('allow', 'encrypted-media; autoplay; fullscreen; picture-in-picture');
        frame.setAttribute('allowfullscreen', 'true');
        document.body.appendChild(frame);
        const doc = frame.contentDocument || frame.contentWindow.document;
        doc.open();
        doc.write('<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><style>*{box-sizing:border-box!important}html,body{margin:0!important;padding:0!important;width:100%!important;height:100%!important;overflow:hidden!important;background:#000!important}iframe,video{width:100%!important;height:100%!important;border:0!important}</style></head><body>' + e.data.code + '</body></html>');
        doc.close();
      });
      window.parent.postMessage({ type: 'chini-preview-ready' }, location.origin);
    })();
  </script>
</body>
</html>`;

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

  const rotatingKey = masterSecret
    ? crypto.createHmac('sha512', masterSecret).update(`elchini-4h:${epochId}`).digest()
    : crypto.randomBytes(64);

  const epochSalt = crypto.createHmac('sha512', rotatingKey).update(`public-salt:${epochId}`).digest();
  const keyFingerprint = crypto.createHash('sha256').update(rotatingKey).digest('hex').slice(0, 8).toUpperCase();
  const epochMagic = crypto.createHmac('sha512', epochSalt).update(`magic:${epochId}`).digest().subarray(0, 4);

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
    ctrIv.fill(0, 8);

    const step1 = crypto.createHmac('sha512', epochSalt)
      .update(Buffer.concat([Buffer.from(`k1|${epochId}|${slug}|${boundDomain}|`, 'utf8'), binNonce1]))
      .digest();

    const step2 = await new Promise((resolve, reject) => {
      crypto.pbkdf2(step1, binNonce2, 80000, 64, 'sha512', (err, dk) => err ? reject(err) : resolve(dk));
    });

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

    const binEcdhPair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
    const binPrivPkcs8 = Buffer.from(await subtle.exportKey('pkcs8', binEcdhPair.privateKey));
    const ecdhShared = new Uint8Array(await subtle.deriveBits(
      { name: 'ECDH', public: binEcdhPair.publicKey },
      ecdhServerPair.privateKey,
      384
    ));

    const rawContentKey = crypto.randomBytes(32);
    const ckObj = await subtle.importKey('raw', rawContentKey, { name: 'AES-GCM', length: 256 }, true, ['encrypt']);
    const kekObj = await subtle.importKey('raw', kekBytes, { name: 'AES-KW', length: 256 }, false, ['wrapKey']);
    const wrappedCk = Buffer.from(await subtle.wrapKey('raw', ckObj, kekObj, 'AES-KW'));

    const innerIk = await subtle.importKey('raw', Buffer.concat([ecdhShared, rawContentKey]), 'HKDF', false, ['deriveBits']);
    const innerCtrBytes = new Uint8Array(await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-512', salt: innerMixSalt, info: Buffer.from('inner:aes-256-ctr', 'utf8') },
      innerIk, 256
    ));
    const innerHmacBytes = new Uint8Array(await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-512', salt: innerMixSalt, info: Buffer.from('inner:hmac-sha512', 'utf8') },
      innerIk, 512
    ));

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

    const ctrKeyObj = await subtle.importKey('raw', innerCtrBytes, { name: 'AES-CTR', length: 256 }, false, ['encrypt']);
    const innerCipher = Buffer.from(await subtle.encrypt(
      { name: 'AES-CTR', counter: ctrIv, length: 64 },
      ctrKeyObj,
      innerPlain
    ));
    const hmacKeyObj = await subtle.importKey('raw', innerHmacBytes, { name: 'HMAC', hash: 'SHA-512' }, false, ['sign']);
    const innerMac = Buffer.from(await subtle.sign('HMAC', hmacKeyObj, Buffer.concat([ctrIv, innerCipher])));

    const metaLens = Buffer.alloc(4);
    metaLens.writeUInt16BE(wrappedCk.length, 0);
    metaLens.writeUInt16BE(binPrivPkcs8.length, 2);
    const outerPlain = Buffer.concat([metaLens, wrappedCk, binPrivPkcs8, ctrIv, innerMac, innerCipher]);

    const gcmKeyObj = await subtle.importKey('raw', outerGcmBytes, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const outerCipherAndTag = Buffer.from(await subtle.encrypt(
      { name: 'AES-GCM', iv: gcmIv, additionalData: Buffer.from(`${epochId}|${slug}|${boundDomain}`, 'utf8'), tagLength: 128 },
      gcmKeyObj,
      outerPlain
    ));

    const bodyToSign = Buffer.concat([epochMagic, binNonce1, binNonce2, binSalt3, gcmIv, outerCipherAndTag]);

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

  const playerCsp = "default-src 'self' https: http: blob: data:; script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval' https: http: blob:; connect-src 'self' https: http: wss: ws: blob:; style-src 'self' 'unsafe-inline' https: http: data:; img-src 'self' https: http: data: blob:; frame-src 'self' https: http: blob:; media-src 'self' https: http: blob: data:; worker-src 'self' blob:; form-action 'none'; base-uri 'self'; object-src 'none';";

  const previewPath = findFileInsensitive('preview.html', true);
  let previewHtml = previewPath ? fs.readFileSync(previewPath, 'utf8') : DEFAULT_PREVIEW_HTML;
  previewHtml = injectCsp(previewHtml, playerCsp);
  fs.writeFileSync(path.join(distDir, 'preview.html'), previewHtml, 'utf8');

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
  const watchMatch = watchHtml.match(/<script>([\s\S]*?)<\/script>/);
  if (!watchMatch) throw new Error('No se encontró <script> en watch.html');
  const finalWatchJs = compileScriptCode(watchMatch[1], cfg, true);
  const watchJsFile = `watch.${crypto.createHash('sha256').update(finalWatchJs, 'utf8').digest('hex').slice(0, 12)}.js`;
  fs.writeFileSync(path.join(distDir, watchJsFile), finalWatchJs, 'utf8');
  watchHtml = watchHtml.replace(/<script>([\s\S]*?)<\/script>/, () => `<script src="./${watchJsFile}"></script>`);
  watchHtml = injectCsp(watchHtml, playerCsp);
  fs.writeFileSync(path.join(distDir, 'watch.html'), watchHtml, 'utf8');

  const panelConfig = {
    ep: epochId,
    fp: keyFingerprint,
    exp: expiresAt,
    ownerPasskey
  };

  let indexHtml = fs.readFileSync(findFileInsensitive('index.html'), 'utf8');
  indexHtml = indexHtml.replace('/*__CHINI_CONFIG__*/null', () => JSON.stringify(panelConfig));
  const idxMatch = indexHtml.match(/<script>([\s\S]*?)<\/script>/);
  if (!idxMatch) throw new Error('No se encontró <script> en index.html');
  const finalIndexJs = compileScriptCode(idxMatch[1], cfg, false);
  const indexScriptHash = crypto.createHash('sha256').update(finalIndexJs, 'utf8').digest('base64');
  indexHtml = indexHtml.replace(/<script>([\s\S]*?)<\/script>/, () => `<script>${finalIndexJs}</script>`);
  indexHtml = injectCsp(
    indexHtml,
    `default-src 'self'; script-src 'sha256-${indexScriptHash}'; connect-src 'self' https://api.github.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; frame-src 'self'; media-src 'self'; form-action 'none'; base-uri 'self'; object-src 'none';`
  );
  fs.writeFileSync(path.join(distDir, 'index.html'), indexHtml, 'utf8');

  const channels = Array.isArray(store.channels) ? store.channels : [];
  const targetDomains = [...allowedDomains];
  if (!blockDirect) targetDomains.push('__direct__');

  const tasks = [];
  for (const ch of channels) {
    const safeSlug = String(ch.slug || '').replace(/[^a-zA-Z0-9_-]/g, '');
    if (!safeSlug || !ch.code) continue;

    const rawCode = cfg.defaults?.tokenizeOutgoing !== false
      ? tokenizeOutgoingCode(ch.code, rotatingKey, epochId, expiresAt, cfg.defaults?.tokenParam || 't')
      : String(ch.code);

    for (const dom of targetDomains) {
      tasks.push({ safeSlug, dom, rawCode });
    }
  }

  if (channels.length > 0 && targetDomains.length === 0) {
    console.warn('AVISO: Hay canales en vault.bin pero no hay dominios permitidos cargados. No se generaron .bin abiertos.');
  }

  const CONCURRENCY = 8;
  for (let i = 0; i < tasks.length; i += CONCURRENCY) {
    const chunk = tasks.slice(i, i + CONCURRENCY);
    await Promise.all(chunk.map(async ({ safeSlug, dom, rawCode }) => {
      const binBuf = await buildCascadeBin(safeSlug, dom, rawCode, !blockDirect);
      const binId = crypto
        .createHmac('sha512', epochSalt)
        .update(`bin:${epochId}|${safeSlug}|${dom}`)
        .digest('hex')
        .slice(0, 32);

      await fs.promises.writeFile(path.join(binsDir, `${binId}.bin`), binBuf);
    }));
  }

  console.log(`Build OK | Epoch: ${epochId} | FP: ${keyFingerprint} | Bins: ${tasks.length} | Dominios: ${allowedDomains.length}`);
})().catch(err => {
  console.error(err);
  process.exit(1);
});
