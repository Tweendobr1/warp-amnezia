'use strict';

// Generates AmneziaWG obfuscation parameters that stay compatible with the
// standard WireGuard server running behind Cloudflare WARP:
//   - header types stay 1..4 and S1..S4 stay 0 (WARP does not speak AWG framing)
//   - junk packets (Jc/Jmin/Jmax) and CPS junk packets (I1) are ignored by WARP
//   - AWG 3.x padding/timers and 3.1 flags are tolerated by WARP
// The I1 packet is a syntactically valid QUIC v1 Initial packet carrying a TLS
// ClientHello, so DPI sees a plausible browser handshake.

const crypto = require('node:crypto');

const SNI_DOMAINS = [
  'www.microsoft.com',
  'www.apple.com',
  'cdn.jsdelivr.net',
  'www.cloudflare.com',
  'www.amazon.com',
  'www.icloud.com',
];

const QUIC_V1_SALT = Buffer.from('38762cf7f55934b34d179ae6a4c80cadccbb7f0a', 'hex');

function randInt(min, max) {
  return crypto.randomInt(min, max + 1);
}

function pick(list) {
  return list[crypto.randomInt(0, list.length)];
}

function quicVarint(value) {
  if (value < 0x40) {
    return Buffer.from([value]);
  }
  if (value < 0x4000) {
    const b = Buffer.alloc(2);
    b.writeUInt16BE(0x4000 | value, 0);
    return b;
  }
  if (value < 0x40000000) {
    const b = Buffer.alloc(4);
    b.writeUInt32BE((0x80000000 + value) >>> 0, 0);
    return b;
  }
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE((0xc000000000000000n + BigInt(value)) & 0xffffffffffffffffn, 0);
  return b;
}

function hkdfExtract(salt, ikm) {
  return crypto.createHmac('sha256', salt).update(ikm).digest();
}

function hkdfExpand(secret, info, length) {
  let previous = Buffer.alloc(0);
  const chunks = [];
  let produced = 0;
  let counter = 1;
  while (produced < length) {
    previous = crypto.createHmac('sha256', secret).update(Buffer.concat([previous, info, Buffer.from([counter])])).digest();
    chunks.push(previous);
    produced += previous.length;
    counter++;
  }
  return Buffer.concat(chunks).subarray(0, length);
}

function hkdfExpandLabel(secret, label, length) {
  const fullLabel = Buffer.from('tls13 ' + label, 'ascii');
  const info = Buffer.concat([
    Buffer.from([(length >> 8) & 0xff, length & 0xff]),
    Buffer.from([fullLabel.length]),
    fullLabel,
    Buffer.from([0x00]),
  ]);
  return hkdfExpand(secret, info, length);
}

function u16(value) {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(value, 0);
  return b;
}

function buildClientHello(host) {
  const hostBuf = Buffer.from(host, 'ascii');
  const sniEntry = Buffer.concat([Buffer.from([0x00]), u16(hostBuf.length), hostBuf]);
  const sniList = Buffer.concat([u16(sniEntry.length), sniEntry]);

  const alpnList = Buffer.concat([
    Buffer.from([0x02, 0x68, 0x32]), // h2
    Buffer.from([0x08, 0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e, 0x31]), // http/1.1
  ]);

  const extensions = [];
  const addExt = (type, data) => {
    extensions.push(u16(type), u16(data.length), data);
  };
  addExt(0x0000, sniList);
  addExt(0x000a, Buffer.from([0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19]));
  addExt(0x000b, Buffer.from([0x01, 0x00]));
  addExt(0x000d, Buffer.from([0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01]));
  addExt(0x0010, Buffer.concat([u16(alpnList.length), alpnList]));
  addExt(0x002b, Buffer.from([0x02, 0x03, 0x04]));
  addExt(0x002d, Buffer.from([0x01, 0x01]));
  addExt(0x0033, Buffer.concat([u16(36), u16(0x001d), u16(32), crypto.randomBytes(32)]));
  const extBuf = Buffer.concat(extensions);

  // Eight cipher suites: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
  // TLS_CHACHA20_POLY1305_SHA256 and five common ECDHE suites.
  const cipherSuites = Buffer.concat([
    u16(16),
    u16(0x1301), u16(0x1302), u16(0x1303),
    u16(0xc02b), u16(0xc02f), u16(0xc02c), u16(0xc030), u16(0x009c),
  ]);

  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]),
    crypto.randomBytes(32),
    Buffer.from([32]), crypto.randomBytes(32),
    cipherSuites,
    Buffer.from([0x01, 0x00]),
    u16(extBuf.length), extBuf,
  ]);
  const header = Buffer.alloc(4);
  header[0] = 0x01;
  header.writeUIntBE(body.length, 1, 3);
  return Buffer.concat([header, body]);
}

// buildQuicInitialPacket returns a 1200-byte QUIC v1 client Initial packet.
function buildQuicInitialPacket(host) {
  const dcid = crypto.randomBytes(8);
  const hello = buildClientHello(host);
  const cryptoFrame = Buffer.concat([Buffer.from([0x06]), quicVarint(0), quicVarint(hello.length), hello]);

  const initialSecret = hkdfExtract(QUIC_V1_SALT, dcid);
  const clientSecret = hkdfExpandLabel(initialSecret, 'client in', 32);
  const key = hkdfExpandLabel(clientSecret, 'quic key', 16);
  const iv = hkdfExpandLabel(clientSecret, 'quic iv', 12);
  const hp = hkdfExpandLabel(clientSecret, 'quic hp', 16);

  const pn = Buffer.from([0x00]);
  const pnLen = pn.length;
  // first byte + version + dcid len + dcid + scid len + token len
  const prefixLen = 1 + 4 + 1 + dcid.length + 1 + 1;
  let plaintextLen = 1200 - (prefixLen + 2 + pnLen) - 16;
  let lengthField = quicVarint(pnLen + plaintextLen + 16);
  plaintextLen = 1200 - (prefixLen + lengthField.length + pnLen) - 16;
  lengthField = quicVarint(pnLen + plaintextLen + 16);
  if (cryptoFrame.length > plaintextLen) {
    throw new Error('QUIC ClientHello is too large');
  }

  const plaintext = Buffer.concat([cryptoFrame, Buffer.alloc(plaintextLen - cryptoFrame.length)]);
  const header = Buffer.concat([
    Buffer.from([0xc0 | (pnLen - 1)]),
    Buffer.from([0x00, 0x00, 0x00, 0x01]),
    Buffer.from([dcid.length]), dcid,
    Buffer.from([0x00, 0x00]),
    lengthField,
    pn,
  ]);

  const cipher = crypto.createCipheriv('aes-128-gcm', key, Buffer.from(iv)); // pn=0 => nonce == iv
  cipher.setAAD(header);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  if (ciphertext.length < 4 - pnLen + 16) {
    throw new Error('QUIC packet is too short to sample');
  }

  const sampleOffset = 4 - pnLen;
  const sample = ciphertext.subarray(sampleOffset, sampleOffset + 16);
  const hpCipher = crypto.createCipheriv('aes-128-ecb', hp, null);
  hpCipher.setAutoPadding(false);
  const mask = Buffer.concat([hpCipher.update(sample), hpCipher.final()]);

  const protectedHeader = Buffer.from(header);
  protectedHeader[0] ^= mask[0] & 0x0f;
  for (let i = 0; i < pnLen; i++) {
    protectedHeader[protectedHeader.length - pnLen + i] ^= mask[1 + i];
  }
  return Buffer.concat([protectedHeader, ciphertext]);
}

function generateI1(domain) {
  const host = domain || pick(SNI_DOMAINS);
  const packet = buildQuicInitialPacket(host);
  return { spec: '<b 0x' + packet.toString('hex') + '>', domain: host, bytes: packet.length };
}

function rangeStr(loMin, loMax, hiMin, hiMax) {
  return `${randInt(loMin, loMax)}-${randInt(hiMin, hiMax)}`;
}

/**
 * Generates randomized AmneziaWG parameters for the given preset.
 * @param {'3.1'|'3.0'|'2.0'} preset
 */
function generateObfuscation(preset) {
  const jmin = randInt(28, 180);
  const jmax = Math.min(1180, jmin + randInt(140, 840));
  const i1 = generateI1();
  const obf = {
    preset,
    jc: randInt(4, 36),
    jmin,
    jmax,
    s1: 0,
    s2: 0,
    s3: 0,
    s4: 0,
    h1: 1,
    h2: 2,
    h3: 3,
    h4: 4,
    i1: i1.spec,
  };
  if (preset === '3.0' || preset === '3.1') {
    obf.contentPaddingAddition = rangeStr(4, 40, 50, 110);
    obf.rekeyAfterTime = rangeStr(60, 99, 100, 150);
    obf.rekeyTimeout = rangeStr(3, 9, 10, 15);
    obf.rejectAfterTime = rangeStr(110, 149, 150, 220);
    obf.keepaliveTimeout = rangeStr(5, 10, 11, 25);
    obf.maxHandshakeAttempts = rangeStr(5, 24, 25, 40);
  }
  if (preset === '3.1') {
    obf.randomTrailers = true;
    obf.disableCookies = true;
  }
  return {
    obf,
    meta: { jc: obf.jc, jmin: obf.jmin, jmax: obf.jmax, sni: i1.domain, i1Bytes: i1.bytes, i1Len: obf.i1.length },
  };
}

const PRESET_LABELS = {
  '3.1': 'AmneziaWG 3.1',
  '3.0': 'AmneziaWG 3.0',
  '2.0': 'AmneziaWG 2.0',
};

function parseDnsList(value) {
  if (Array.isArray(value)) {
    return value.map((v) => String(v).trim()).filter(Boolean);
  }
  return String(value || '')
    .split(/[,\s]+/)
    .map((v) => v.trim())
    .filter(Boolean);
}

function renderConfig({
  account,
  endpoint,
  obf,
  preset,
  mtu = 1280,
  keepalive = 25,
  dns = ['1.1.1.1', '1.0.0.1'],
  ipv6 = true,
}) {
  const p = preset || obf.preset || '3.1';
  const dnsList = parseDnsList(dns);
  const lines = [];
  lines.push('[Interface]');
  const addresses = [`${account.ipv4}/32`];
  const useV6 = ipv6 !== false && !!account.ipv6;
  if (useV6) {
    addresses.push(`${account.ipv6}/128`);
  }
  lines.push(`Address = ${addresses.join(', ')}`);
  lines.push(`PrivateKey = ${account.private_key}`);
  lines.push(`DNS = ${dnsList.join(', ')}`);
  lines.push(`MTU = ${mtu}`);
  lines.push(`Jc = ${obf.jc}`);
  lines.push(`Jmin = ${obf.jmin}`);
  lines.push(`Jmax = ${obf.jmax}`);
  lines.push(`S1 = ${obf.s1}`);
  lines.push(`S2 = ${obf.s2}`);
  lines.push(`S3 = ${obf.s3}`);
  lines.push(`S4 = ${obf.s4}`);
  lines.push(`H1 = ${obf.h1}`);
  lines.push(`H2 = ${obf.h2}`);
  lines.push(`H3 = ${obf.h3}`);
  lines.push(`H4 = ${obf.h4}`);
  lines.push(`I1 = ${obf.i1}`);
  if (p === '3.0' || p === '3.1') {
    lines.push(`ContentPaddingAddition = ${obf.contentPaddingAddition}`);
    lines.push(`RekeyAfterTime = ${obf.rekeyAfterTime}`);
    lines.push(`RekeyTimeout = ${obf.rekeyTimeout}`);
    lines.push(`RejectAfterTime = ${obf.rejectAfterTime}`);
    lines.push(`KeepaliveTimeout = ${obf.keepaliveTimeout}`);
    lines.push(`MaxHandshakeAttempts = ${obf.maxHandshakeAttempts}`);
  }
  if (p === '3.1') {
    if (obf.randomTrailers) {
      lines.push('RandomTrailers = on');
    }
    if (obf.disableCookies) {
      lines.push('DisableCookies = on');
    }
  }
  lines.push('');
  lines.push('[Peer]');
  lines.push(`PublicKey = ${account.peer_public_key}`);
  lines.push(useV6 ? 'AllowedIPs = 0.0.0.0/0, ::/0' : 'AllowedIPs = 0.0.0.0/0');
  lines.push(`Endpoint = ${endpoint}`);
  if (keepalive > 0) {
    lines.push(`PersistentKeepalive = ${keepalive}`);
  }
  return lines.join('\n') + '\n';
}

function replaceEndpointInConfig(conf, endpoint) {
  return conf.replace(/^Endpoint\s*=\s*.*$/m, `Endpoint = ${endpoint}`);
}

// endpointFromAccount builds the WARP API endpoint host:port using a preferred
// port (default 2408) from the ports list returned by registration.
function endpointFromAccount(account, port = 2408) {
  const host = account.endpoint_v4 || '162.159.192.1';
  return `${host}:${port}`;
}

module.exports = {
  SNI_DOMAINS,
  PRESET_LABELS,
  generateObfuscation,
  generateI1,
  buildQuicInitialPacket,
  renderConfig,
  parseDnsList,
  replaceEndpointInConfig,
  endpointFromAccount,
};
