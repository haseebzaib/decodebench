// TLS error codes from device logs. No DOM in here, so the tests can import it.
// The codes and their official texts come from tls-codes.js. The advice in this file is written by hand.
import { MBED, FLAGS, ALERTS, PSA, ESP, EAI, OPENSSL } from './tls-codes.js';
export { MBED, FLAGS, ALERTS, PSA, ESP, EAI, OPENSSL };

// Advice, by the name in Mbed TLS: [title, what it means, what to check, level]
const CA = 'Use the certificate of the CA that signed the server certificate, not the server certificate itself. Check for a missing line or a wrong line end in the PEM text.';
const CLOCK = 'Set the device clock before the connection, for example with SNTP. Without it many devices start in 1970.';
const HELP = {
  SSL_NO_CLIENT_CERTIFICATE: ['The client sent no certificate', 'The server requires a client certificate, and the client did not send one.', ['Configure the client certificate and its key on the device.']],
  SSL_FATAL_ALERT_MESSAGE: ['The other side ended the connection with an alert', 'The peer refused something and said why in a TLS alert. The alert number is not part of this code.', ['Find the alert number: raise the Mbed TLS debug level to 1 or more, or look in the server log. Paste that line here too.', 'For AWS IoT and similar servers, first check the client certificate: is it registered, active and allowed to connect?']],
  X509_CERT_VERIFY_FAILED: ['The certificate check failed', 'The device does not accept the certificate of the server. The reason is in the verification flags, which are not part of this code.', [CA, CLOCK, 'Print the flags with mbedtls_ssl_get_verify_result() and paste them here. They name the exact reason.']],
  SSL_PEER_CLOSE_NOTIFY: ['The other side closed the connection', 'This is the normal end of a TLS connection, not a failure.', ['If it comes too early, look at the protocol above TLS: a refused login, a keep-alive that is too long, or a second client with the same ID.'], 'info'],
  SSL_CONN_EOF: ['The connection was cut without a goodbye', 'The other side closed the TCP connection without a TLS message.', ['During the handshake, servers do this when they dislike the request. Check the server name (SNI), the TLS version and the client certificate.', 'Check that the port really speaks TLS. MQTT uses 8883 for TLS and 1883 without.']],
  SSL_WANT_READ: ['Not an error: more data is needed', 'The call would have to wait for data from the network.', ['Call the same function again when the socket has data. Do not close the connection.'], 'info'],
  SSL_WANT_WRITE: ['Not an error: the send buffer is full', 'The call would have to wait until the network can take more data.', ['Call the same function again with the same arguments. Do not close the connection.'], 'info'],
  SSL_TIMEOUT: ['The other side did not answer in time', 'No TLS data arrived before the timeout.', ['Check that the server and port can be reached and speak TLS.', 'Allow more time: a handshake over NB-IoT, or with a slow microcontroller, can take many seconds.']],
  SSL_ALLOC_FAILED: ['Not enough memory for TLS', 'A buffer could not be allocated. With default settings, one connection needs roughly 30 to 50 KB of heap.', ['Print the free heap and the largest free block just before the connection.', 'Make the record buffers smaller (MBEDTLS_SSL_IN_CONTENT_LEN and MBEDTLS_SSL_OUT_CONTENT_LEN), if the server sends small records.', 'On ESP32, turn on dynamic buffers, or move the allocation to PSRAM.']],
  SSL_BAD_INPUT_DATA: ['A TLS function was called with a wrong argument', 'This is a mistake in the program or its configuration, not in the network.', ['Check that the TLS context is set up before it is used, and not used after it was freed.', 'A send of 0 bytes, or a missing certificate pointer, also gives this.']],
  SSL_INVALID_RECORD: ['The answer is not valid TLS', 'The device received something that is not a TLS record, or is larger than its buffer.', ['Check the port. An answer in plain HTTP or MQTT gives this error.', 'If it happens in the middle of a transfer, the server may send records larger than MBEDTLS_SSL_IN_CONTENT_LEN.']],
  SSL_INVALID_MAC: ['A message could not be verified', 'The checksum of an encrypted record is wrong.', ['With PSK, compare the key on both sides.', 'Check that two tasks do not use the same TLS connection at the same time.']],
  SSL_UNEXPECTED_MESSAGE: ['A message came at the wrong time', 'The peer sent a TLS message that does not fit the current step.', ['Check that both sides agree on the TLS version, and on client and server role.']],
  SSL_HANDSHAKE_FAILURE: ['No common security settings', 'Client and server could not agree on a TLS version, cipher suite or curve.', ['Compare the cipher suites and curves enabled in your build with the ones the server offers.', 'A server with an ECDSA certificate needs ECDSA support and its curve on the device.']],
  SSL_BAD_PROTOCOL_VERSION: ['No common TLS version', 'The server does not offer a TLS version that the device allows.', ['Many servers accept only TLS 1.2 and 1.3. Turn on TLS 1.2 or newer in the build.', 'Mbed TLS 2.28 has no complete TLS 1.3, so it needs a server with TLS 1.2.']],
  SSL_BUFFER_TOO_SMALL: ['A TLS buffer is too small', 'A message does not fit into the configured buffer. Often this is a long certificate chain.', ['Increase MBEDTLS_SSL_IN_CONTENT_LEN or MBEDTLS_SSL_OUT_CONTENT_LEN.']],
  SSL_CA_CHAIN_REQUIRED: ['No CA certificate is set', 'The device must check the server but has nothing to check it with.', ['Pass a CA certificate or a certificate bundle to the TLS configuration.']],
  SSL_PRIVATE_KEY_REQUIRED: ['The private key is missing', 'A certificate is set, but not the key that belongs to it.', ['Set the certificate and the private key together.']],
  SSL_NO_RNG: ['No random number generator is set', 'TLS cannot work without random numbers.', ['Call mbedtls_ssl_conf_rng() with a seeded generator before the handshake.']],
  SSL_CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME: ['The server name was not set', 'Mbed TLS refuses to check a certificate without knowing which name it should have.', ['Call mbedtls_ssl_set_hostname() with the name of the server before the handshake.']],
  SSL_UNKNOWN_IDENTITY: ['The PSK identity is not known', 'The server does not know the identity that the client sent.', ['Compare the PSK identity on both sides, character by character.']],
  NET_UNKNOWN_HOST: ['The server name was not found', 'DNS gave no address for the name.', ['Check the spelling, without https:// and without a path.', 'Check that the network is up and a DNS server is set.']],
  NET_CONNECT_FAILED: ['No TCP connection', 'The server could not be reached, so TLS did not even start.', ['Check address and port, and whether a firewall blocks the port.']],
  NET_CONN_RESET: ['The connection was reset', 'The other side ended the TCP connection at once.', ['During the handshake, servers do this when they refuse the client. Check the client certificate, the server name (SNI) and the port.']],
  NET_RECV_FAILED: ['Receiving from the network failed', 'The socket reported an error while reading.', ['Check the network link. The socket may already be closed by another task.']],
  NET_SEND_FAILED: ['Sending to the network failed', 'The socket reported an error while writing.', ['The other side may have closed the connection already. Connect again.']],
  PEM_NO_HEADER_FOOTER_PRESENT: ['The certificate or key text is not complete', 'There is no BEGIN or END line.', ['Pass the length with the final zero byte: strlen(pem) + 1. Mbed TLS needs it for PEM text.', 'Check that every line ends with \\n inside the C string.']],
  PEM_INVALID_DATA: ['The certificate or key text is damaged', 'The PEM text is not as expected.', ['Compare the text in the firmware with the original file, line by line.']],
  PEM_PASSWORD_REQUIRED: ['The key is protected by a password', 'The private key is encrypted and no password was given.', ['Pass the password, or store the key without one.']],
  X509_INVALID_FORMAT: ['This is not a valid certificate', 'The certificate could not be read.', ['For PEM text, the length must include the final zero byte: strlen(pem) + 1.', 'Paste the certificate into the certificate checker to see whether it is damaged.']],
  X509_UNKNOWN_SIG_ALG: ['The signature algorithm is not enabled', 'The certificate is signed with an algorithm that is not part of this build.', ['Turn on the hash and key type of the certificate, for example SHA-384 or ECDSA.']],
  X509_ALLOC_FAILED: ['Not enough memory for the certificate', 'Reading a certificate needs memory on the heap.', ['Print the free heap before the call.']],
  PK_KEY_INVALID_FORMAT: ['The private key could not be read', 'The format of the key is not valid or not supported.', ['For PEM text, the length must include the final zero byte: strlen(pem) + 1.', 'Check that the file is the private key and not the certificate.']],
  PK_TYPE_MISMATCH: ['Key and certificate do not fit', 'The key has a different type than expected.', ['Check in the certificate checker whether this key belongs to this certificate.']],
  PK_UNKNOWN_NAMED_CURVE: ['The elliptic curve is not enabled', 'The key uses a curve that is not part of this build.', ['Turn on the curve in the configuration, for example secp384r1.']],
  PK_FEATURE_UNAVAILABLE: ['The key type is not enabled', 'This build cannot use this kind of key.', ['Turn on RSA or the needed elliptic curve in the configuration.']],
  RSA_PRIVATE_FAILED: ['The RSA calculation failed', 'Work with the private key did not succeed.', ['If the low part of the code says "allocate", the device ran out of memory.', 'Check that the key belongs to the certificate.']],
  RSA_PUBLIC_FAILED: ['The RSA calculation failed', 'Checking a signature did not succeed.', ['If the low part of the code says "allocate", the device ran out of memory. RSA needs several KB for a moment.']],
  CTR_DRBG_ENTROPY_SOURCE_FAILED: ['No random numbers', 'The source of randomness failed.', ['Check that the hardware random number generator is on and connected to Mbed TLS.']],
};
// Same trouble, other name
for (const [a, b] of Object.entries({ SSL_BAD_HS_PROTOCOL_VERSION: 'SSL_BAD_PROTOCOL_VERSION', SSL_NO_CIPHER_CHOSEN: 'SSL_HANDSHAKE_FAILURE', SSL_PEER_VERIFY_FAILED: 'X509_CERT_VERIFY_FAILED', SSL_CERTIFICATE_REQUIRED: 'SSL_NO_CLIENT_CERTIFICATE', PK_ALLOC_FAILED: 'X509_ALLOC_FAILED' })) HELP[a] = HELP[b];
const FLAG_HELP = {
  BADCERT_EXPIRED: ['The certificate has expired', 'By the clock of the device, the certificate is no longer valid.', [CLOCK, 'If the clock is right, the server or CA certificate must be renewed.']],
  BADCERT_FUTURE: ['The certificate is not valid yet', 'By the clock of the device, the validity has not started. The clock is probably wrong.', [CLOCK]],
  BADCERT_CN_MISMATCH: ['The certificate is for another name', 'The name you connect to is not in the certificate of the server.', ['Connect with the name in the certificate, not with an IP address.', 'Check the name passed to mbedtls_ssl_set_hostname(), or common_name in ESP-TLS.']],
  BADCERT_NOT_TRUSTED: ['The device does not trust the server certificate', 'It is not signed by a CA certificate on the device.', [CA, 'The server must send its intermediate certificates too. If it does not, add them on the device.', 'The CA may have changed. Compare the issuer of the server certificate with your CA certificate.']],
  BADCERT_REVOKED: ['The certificate has been revoked', 'It is on the revocation list of its CA.', ['The certificate must be replaced. Do not switch the check off.']],
  BADCERT_MISSING: ['No certificate was sent', 'The other side sent no certificate.', ['Configure a certificate on the other side.']],
  BADCERT_SKIP_VERIFY: ['The certificate was not checked', 'The check is switched off. Anyone between device and server can read and change the traffic.', ['Set MBEDTLS_SSL_VERIFY_REQUIRED and give the device a CA certificate.']],
  BADCERT_BAD_KEY: ['The key of the certificate is not accepted', 'The key is too short, or its curve is not allowed by the security profile.', ['Use RSA with at least 2048 bits or a P-256 key, or allow the curve in the profile.']],
  BADCERT_BAD_MD: ['The hash of the certificate is not accepted', 'The certificate is signed with a hash that is not allowed or not built in. SHA-1 is refused by default.', ['Replace the certificate with one that uses SHA-256, or turn on the needed hash.']],
  BADCERT_KEY_USAGE: ['The certificate is not allowed for this use', 'The key usage extension does not fit.', ['Issue the certificate again with the right key usage.']],
  BADCERT_EXT_KEY_USAGE: ['The certificate is not allowed for this use', 'The extended key usage does not contain server or client authentication.', ['A server needs serverAuth, a device that logs in needs clientAuth.']],
};
const ALERT_HELP = {
  0: ['The other side closed the connection normally', 'close_notify is the regular end of TLS.', [], 'info'],
  20: ['The other side could not verify a message', 'bad_record_mac: an encrypted message was damaged, or the keys differ.', ['With PSK, compare the key on both sides.']],
  40: ['The server refuses the handshake', 'handshake_failure: the server found no acceptable combination of settings, or it wants a client certificate.', ['Compare TLS version, cipher suites and curves with what the server supports.', 'Check that the device sends the right server name (SNI) and, if needed, a client certificate.']],
  42: ['The server cannot use the client certificate', 'bad_certificate: the certificate is damaged, or its signature is wrong.', ['Check certificate and key in the certificate checker.', 'For AWS IoT, check that the certificate is registered and active.']],
  43: ['The server does not support this kind of certificate', 'unsupported_certificate.', ['Check the key type, and that the certificate allows client authentication.']],
  44: ['The client certificate has been revoked', 'certificate_revoked.', ['The device needs a new certificate.']],
  45: ['The client certificate has expired', 'certificate_expired.', ['Renew the certificate on the device.']],
  46: ['The server rejects the client certificate', 'certificate_unknown: the server does not give the exact reason.', ['Check that the certificate is registered and active on the server.', 'Check the server log. It normally has the reason.']],
  47: ['A value in the handshake is not allowed', 'illegal_parameter.', ['Update the TLS library. Both sides disagree about the protocol.']],
  48: ['The server does not know your CA', 'unknown_ca: the client certificate is signed by a CA that the server does not trust.', ['Register the CA or the certificate on the server.', 'Send the intermediate certificates together with the device certificate.', 'If this alert was sent by your device, then the device does not trust the server: check the CA certificate on the device.']],
  49: ['The server denies access', 'access_denied: the certificate is valid but has no permission.', ['Check the policy or access rules of this certificate on the server.']],
  50: ['A message could not be read', 'decode_error.', ['Check the length of certificates and messages. Update the TLS library.']],
  51: ['A signature or key exchange was wrong', 'decrypt_error: the proof that belongs to the certificate or PSK is wrong.', ['Check that the private key belongs to the certificate.', 'With PSK, compare the key on both sides.']],
  70: ['The server does not support this TLS version', 'protocol_version.', ['Turn on TLS 1.2 or 1.3 in the build of the device.']],
  71: ['The offered security is too weak', 'insufficient_security.', ['Turn on stronger cipher suites or a longer key.']],
  80: ['The server has an internal problem', 'internal_error: not caused by the protocol.', ['Check the server log.']],
  112: ['The server does not know this name', 'unrecognized_name: the name sent in SNI is not served here.', ['Check the host name. Do not use an IP address.']],
  115: ['The PSK identity is not known', 'unknown_psk_identity.', ['Compare the identity on both sides, character by character.']],
  116: ['The server requires a client certificate', 'certificate_required: the device sent none.', ['Configure a client certificate and its key on the device.']],
  120: ['No common application protocol', 'no_application_protocol: the ALPN names do not match.', ['For AWS IoT on port 443, the ALPN name must be x-amzn-mqtt-ca.']],
};
const OSSL_HELP = { 10: 'BADCERT_EXPIRED', 9: 'BADCERT_FUTURE', 62: 'BADCERT_CN_MISMATCH', 64: 'BADCERT_CN_MISMATCH', 23: 'BADCERT_REVOKED', 2: 'BADCERT_NOT_TRUSTED', 18: 'BADCERT_NOT_TRUSTED', 19: 'BADCERT_NOT_TRUSTED', 20: 'BADCERT_NOT_TRUSTED', 21: 'BADCERT_NOT_TRUSTED' };
const ESP_HELP = {
  1: ['The server name was not found', 'DNS gave no address for the name.', HELP.NET_UNKNOWN_HOST[2]], 4: ['No TCP connection', 'The server could not be reached, so TLS did not even start.', HELP.NET_CONNECT_FAILED[2]],
  6: ['The connection timed out', 'The server did not answer in time.', ['Check address, port and firewall.', 'Increase timeout_ms.']], 8: ['The server closed the connection', 'The TCP connection was closed in a clean way.', HELP.SSL_CONN_EOF[2]],
  9: ['The TLS handshake took too long', 'The handshake did not finish in time.', HELP.SSL_TIMEOUT[2]], 0x15: ['A certificate could not be read', 'mbedtls_x509_crt_parse failed.', HELP.X509_INVALID_FORMAT[2]], 0x19: ['The private key could not be read', 'mbedtls_pk_parse_key failed.', HELP.PK_KEY_INVALID_FORMAT[2]],
  0x1a: ['The TLS handshake failed', 'This is only the summary. The Mbed TLS code in the lines above has the reason.', ['Paste the line with "mbedtls_ssl_handshake returned" too.']],
};
const ERRNO = { 11: 'EAGAIN: try again', 104: 'ECONNRESET: connection reset by the other side', 111: 'ECONNREFUSED: nothing listens on this port', 113: 'ECONNABORTED: connection aborted', 116: 'ETIMEDOUT: timed out', 118: 'EHOSTUNREACH: host cannot be reached', 119: 'EINPROGRESS: connection still in progress', 128: 'ENOTCONN: not connected' };
const PHRASES = [ // texts that ESP-IDF prints
  [/No server verification option set/i, 'bad', 'No way to check the server is configured', 'ESP-TLS refuses to connect, because it could not verify who the server is.', ['Set crt_bundle_attach = esp_crt_bundle_attach, or give a CA certificate in cacert_pem.']],
  [/No matching trusted root certificate found/i, 'bad', 'The CA of the server is not in the certificate bundle', 'The bundle on the device has no root certificate for this server.', ['Use the full bundle instead of the common one, or give the CA certificate in cacert_pem.', 'For a private server, its own CA must be added.']],
  [/Certificate matched.*signature verification failed/i, 'bad', 'A CA with this name is on the device, but the signature does not fit', 'The server certificate names a CA from the bundle, but was not signed by its key.', ['Someone may be intercepting the connection, or the CA has a newer key. Update the bundle.']],
  [/couldn't get hostname for/i, 'bad', 'The server name was not found', 'DNS gave no address for the name.', HELP.NET_UNKNOWN_HOST[2]],
  [/select\(\) timeout/i, 'bad', 'The connection timed out', 'The server did not answer before the timeout.', ESP_HELP[6][2]],
];
const hex = v => '0x' + v.toString(16).toUpperCase().padStart(4, '0');
const low = v => v & 0x7f, high = v => v & 0xff80;
// v is the positive value of a negative Mbed TLS code. As in mbedtls_strerror(), an alert has no low part.
export function mbed(v) {
  const find = c => (c ? MBED.filter(x => x[0] === c) : []), whole = find(v); if (whole.length) return { v, high: whole, low: [] };
  const h = find(high(v)), l = high(v) === 0x7780 ? [] : find(low(v)); return h.length || l.length ? { v, high: h, low: l, partial: (high(v) && !h.length) || (low(v) && !l.length) } : null;
}
const official = x => `MBEDTLS_ERR_${x[1]}: ${x[2]}${x[3] ? ` (Mbed TLS ${x[3] === 2 ? '2.28' : '3.6'})` : ''}`;
const clean = s => s.replace(/^\* /, '');

// A whole number: a longer or different token is never cut short to make it fit
const NUM = '(-?(?:0x[0-9a-f]+|\\d+))(?!\\w|\\.\\d)', number = t => (/0x/i.test(t) ? (t[0] === '-' ? -1 : 1) * parseInt(t.replace('-', ''), 16) : +t), re = s => new RegExp(s, 'i');
const VERIFY = re(`(?:verify error(?:[ :=]+num)?|verify[ _]return[ _]code)[ :=]*${NUM}`), VERIFY_RESULT = re(`(?:verify|verification)[ _](?:result|error|status)[^0-9\\-]{0,90}?${NUM}`), MASK = re(`(?:flags?|verify[ _]result|verification result)[^0-9\\-]{0,12}?${NUM}`);
const ALERT = [['got', re(`alert number[ :=]*${NUM}`)], ['got', re(`got an alert message, type: \\[\\d+:${NUM}\\]`)], [null, re(`\\balert\\b[^\\n[]{0,30}\\[\\d+:${NUM}\\]`)],
  [null, re(`\\blevel\\b.*?\\b(?:description|desc|message|msg|code|number)\\b[^0-9\\n]{0,60}?${NUM}`)], [null, re(`\\bdescription\\b[^0-9\\n]{0,60}?${NUM}`)], [null, re(`\\balert(?: (?!level|severity|type|length)[a-z_]+)?[ :=]+\\(?${NUM}`)]];
// The number of an alert and who sent it, if the line tells
function findAlert(line) {
  if (/content type/i.test(line) || !(/\balert/i.test(line) || /^description\b.*\(\d+\)$/i.test(line))) return null;
  const out = /\b(send|sent|sending|write|wrote|writing|outgoing)\b|>>>/i.test(line), inc = /\b(got|get|receive[ds]?|receiving|recv|read|incoming)\b|<<</i.test(line), dir = out === inc ? null : out ? 'sent' : 'got';
  for (const [d, x] of ALERT) { const m = line.match(x); if (m) return { m, n: number(m[1]), dir: d && !out ? d : dir }; }
  const l = line.match(/\balert (?:level|severity)[ :=]*\(?(\d+|warning|fatal)/i); return l ? { none: `Alert level ${l[1]}${l[1] === '2' ? ' (fatal)' : l[1] === '1' ? ' (warning)' : ''}. The line does not have the alert number, which says what happened` } : null;
}
export function decodeTls(input) {
  const rows = [], hits = [], text = input.replace(/\x1b\[[0-9;]*[A-Za-z]/g, ''); let unknown = 0;
  const wide = text.trim().split(/\s+/).length <= 3; // only a code, without any log around it
  text.split(/\r\n|\r|\n/).forEach((raw, i) => {
    const line = raw.trim(); if (!line) return; const row = { line: i + 1, raw: line, facts: [], kind: 'plain' }; rows.push(row);
    const hit = (rank, level, key, help, fact, extra = {}) => { row.facts.push(clean(fact)); row.kind = level === 'info' ? 'info' : 'bad'; if (help) hits.push({ rank, level, key, title: help[0], text: help[1], checks: help[2], line: row.line, ...extra }); };
    const tlsy = /mbedtls|tls|ssl|x509|x\.509|cert|handshake|psa|alert/i.test(line);
    const used = []; const take = m => { for (const [a, b] of used) if (m.index < b && m.index + m[0].length > a) return false; used.push([m.index, m.index + m[0].length]); return true; };
    const al = findAlert(line); let m;
    if (al?.none) row.facts.push(al.none); else if (al && take(al.m)) alert(al.n, hit, al.dir || (/0x7780/i.test(text) ? 'got' : null));
    // OpenSSL has a list of single errors, Mbed TLS adds flags together. The name of the library or the text next to the number tells which one it is.
    const said = OPENSSL.filter(x => x[1].length > 11 && line.toLowerCase().includes(x[1].toLowerCase())).sort((x, y) => y[1].length - x[1].length)[0], ossl = said || /openssl|x509_v_|curl/i.test(line) || (/openssl/i.test(text) && !/mbedtls/i.test(text));
    m = line.match(VERIFY) || (ossl && line.match(VERIFY_RESULT));
    if (m && take(m)) opensslHit(number(m[1]), said, row, hit); else if (said && /verif|openssl|ssl certificate/i.test(line)) opensslHit(said[0], said, row, hit);
    // Verification flags, as a number or as text
    m = line.match(MASK);
    if (m && take(m)) { const v = number(m[1]); if (v >= -1 && v <= 0xffffffff) { flags(v >>> 0, row, hit); const o = !/0x/i.test(m[1]) && v > 0 && OPENSSL.find(x => x[0] === v); if (o && /verif/i.test(m[0]) && !/mbedtls/i.test(text)) row.facts.push(`Read as Mbed TLS flags. If the number comes from OpenSSL, it means: ${o[1]}`); } }
    for (const [v, name, t] of FLAGS) if (line.toLowerCase().includes(t.replace(/\.$/, '').toLowerCase())) flag(v, name, t, hit);
    // Names
    for (const x of line.matchAll(/MBEDTLS_ERR_([A-Z0-9_]+)|\b(ESP_ERR_(?:ESP_TLS|MBEDTLS)_[A-Z0-9_]+)|\b(PSA_ERROR_[A-Z_]+)|MBEDTLS_X509_(BAD(?:CERT|CRL)_[A-Z_]+)/g)) {
      if (!take(x)) continue;
      if (x[1]) { const e = MBED.find(c => c[1] === x[1]); if (e) mbedHit({ v: e[0], high: [e], low: [] }, hit); else { row.facts.push(`${x[0]} is not in Mbed TLS 2.28 or 3.6`); unknown++; } }
      else if (x[2]) { const e = ESP.find(c => c[1] === x[2]); if (e) espHit(e, hit); } else if (x[3]) { const e = PSA.find(c => c[1] === x[3]); if (e) psaHit(e, hit); } else { const e = FLAGS.find(c => c[1] === x[4]); if (e) flag(...e, hit); }
    }
    // getaddrinfo and errno
    m = line.match(/getaddrinfo\(?\)?\D{0,12}(\d{3})\b/i); if (m && take(m)) { const e = EAI.find(x => x[0] === +m[1]); if (e) row.facts.push(`getaddrinfo in lwIP: ${e[1]}`); }
    m = line.match(/errno\D{0,8}(\d{1,3})\b/i); if (m && take(m) && +m[1]) row.facts.push(ERRNO[m[1]] ? `errno ${m[1]} on ESP-IDF and newlib is ${ERRNO[m[1]]}` : `errno ${m[1]}`);
    for (const [re, level, ...help] of PHRASES) if (re.test(line)) hit(4, level, help[0], help, help[0]);
    // Numbers: -0x2700, 0x2700, -9984, 0x801a
    for (const x of line.matchAll(/(?<![\w.])(-?)\s?0x([0-9a-f]{1,8})\b|(?<![\w.-])(?<!\d:)-(\d{1,5})\b(?!\w|\.\d)/gi)) {
      if (!take(x)) continue; let v, neg;
      if (x[3] !== undefined) { v = +x[3]; neg = true; } else { v = parseInt(x[2], 16); neg = x[1] === '-'; if (!neg && v > 0xffff0000) { v = 2 ** 32 - v; neg = true; } }
      if (x[3] !== undefined && !wide && !/(?:return(?:ed|s)?|ret(?:val)?|rc|err(?:or)?|code|failed|status)\b\W{0,4}$/i.test(line.slice(0, x.index))) continue; // -65 can be anything, such as a signal level
      if (!v || v > 0xffff) continue; const word = wide || tlsy;
      const e = !neg && ESP.find(c => c[0] === v); if (e) { espHit(e, hit); continue; }
      const p = neg && v >= 132 && v <= 160 && PSA.find(c => c[0] === -v); if (p) { if (word) psaHit(p, hit); continue; }
      if (!word) continue; const r = v < 0x8000 ? mbed(v) : null;
      if (r && (high(v) || neg || wide)) mbedHit(r, hit); else if (neg || wide) { row.facts.push(`${neg ? '-' : ''}${hex(v)} is not a known code of Mbed TLS 2.28 or 3.6`); unknown++; }
    }
  });
  if (!rows.some(r => r.facts.length)) return { ok: false, rows, message: 'No TLS error found. Paste a code such as -0x2700, or the log lines around the failed connection.' };
  // The most exact reason first. A general code adds nothing when its reason is already known.
  const best = new Map(); for (const h of hits) { const o = best.get(h.title); if (!o || h.rank > o.rank) best.set(h.title, { ...h, line: o ? Math.min(o.line, h.line) : h.line }); }
  let list = [...best.values()].sort((a, b) => b.rank - a.rank || a.line - b.line); const top = list[0]?.rank ?? 0, has = f => hits.some(f);
  if (has(h => h.isFlag) || top >= 5) list = list.filter(h => h.key !== 'X509_CERT_VERIFY_FAILED' || h === list[0]);
  if (has(h => h.isAlert && h.level !== 'info')) list = list.filter(h => h.key !== 'SSL_FATAL_ALERT_MESSAGE');
  if (top > 1) list = list.filter(h => h.rank > 1);
  const summary = list.map(({ level, title, text: t, checks }) => ({ level, title, text: t, checks }));
  if (!summary.length) summary.push({ level: 'info', title: unknown ? 'This code is not known' : 'Values decoded', text: unknown ? 'It is not an error code of Mbed TLS 2.28 or 3.6. It may come from another library, or from the application itself.' : 'The lines below have the details.', checks: unknown ? ['Look for the function that returned it, and search for the number in its header file.'] : [] });
  return { ok: true, rows, summary, unknown };
}
function alert(n, hit, dir) {
  const e = ALERTS.find(x => x[0] === n), h = ALERT_HELP[n], cert = n >= 42 && n <= 48 && n !== 47;
  if (!e) { hit(2, 'bad', `a${n}`, [`Alert ${n} is not in the standard list`, 'The number is not a known TLS alert.', []], `TLS alert ${n}: not known`); return; }
  const name = e[1].toLowerCase();
  if (dir === 'sent') {
    const help = n === 0 ? ['The device closed the TLS connection normally', 'It sent close_notify, the regular end of TLS. This is not an error.', ['If it closes too early, look at the program above TLS: a timeout, or a finished request.']]
      : [cert ? 'The device rejected the certificate of the other side' : `The device ended the connection: ${name}`, `It sent alert ${n} (${name}) and closed the connection.`, cert ? [CA, CLOCK] : ['The Mbed TLS code in the same log has the reason.']];
    hit(n === 0 ? 2 : cert ? 3 : 4, n === 0 ? 'info' : 'bad', `s${n}`, help, `The device sent TLS alert ${n}: ${name}`); return;
  }
  if (dir === 'got' || !h) { hit(6, h?.[3] || 'bad', `a${n}`, h || [`TLS alert ${n}: ${name}`, 'One side ended the connection with this alert.', ['Check the logs of both sides.']], `TLS alert ${n}: ${name}`, { isAlert: true }); return; }
  // The advice depends on who sent it, and this line does not tell
  hit(6, h[3] || 'bad', `a${n}`, n === 0 ? ['A TLS connection was closed normally', 'close_notify is the regular end of TLS, not an error.', []]
    : [`TLS alert ${n}: ${name}`, `The log does not show which side sent it. If the other side did: ${h[0][0].toLowerCase()}${h[0].slice(1)}.${cert ? ' If your device did: it rejected the certificate of the other side.' : ''}`, h[2]], `TLS alert ${n}: ${name}`, { isAlert: true });
}
function opensslHit(v, said, row, hit) {
  if (v === 0 && !said) { row.facts.push('The certificate check passed'); row.kind = 'good'; return; }
  const e = OPENSSL.find(x => x[0] === v);
  if (said && said[0] !== v) { hit(4, 'bad', `v${v}`, ['Number and text do not agree', `The line has the number ${v}, but the text "${said[1]}" belongs to error ${said[0]} of OpenSSL.`, ['Copy the line again. The numbers can also differ in very old versions.']], `OpenSSL verification error ${v}, but the text is that of ${said[0]}`); return; }
  if (!e) { hit(4, 'bad', `v${v}`, [`Verification error ${v} is not known`, 'The certificate check did not pass, but this number is not in the list of OpenSSL.', ['Look at the text next to the number.']], `OpenSSL verification error ${v}: not known`); return; }
  const f = OSSL_HELP[v]; hit(5, 'bad', `v${v}`, f ? FLAG_HELP[f] : [`Certificate check failed: ${e[1]}`, 'OpenSSL gives this reason.', ['Check the certificate and its chain in the certificate checker.']], `OpenSSL verification error ${v}: ${e[1]}`);
}
function flag(v, name, t, hit) { hit(5, 'bad', name, FLAG_HELP[name] || [`Certificate check: ${t.replace(/\.$/, '')}`, 'This is one of the verification flags of Mbed TLS.', []], `Flag ${hex(v)}: ${t.replace(/\.$/, '')}`, { isFlag: true }); }
function flags(v, row, hit) { if (v === 0) { row.facts.push('No verification flag is set'); return; } if (v === 0xffffffff) { row.facts.push('0xFFFFFFFF: the certificate check has not run'); return; } let rest = v; for (const [b, name, t] of FLAGS) if (v & b) { flag(b, name, t, hit); rest &= ~b; } if (rest) row.facts.push(`Unknown flag bits: ${hex(rest >>> 0)}`); }
function espHit(e, hit) { const n = e[0] - 0x8000; hit(ESP_HELP[n] && n !== 0x1a ? 3 : 1, 'bad', e[1], ESP_HELP[n] || [`ESP-TLS: ${e[2]}`, `The code is ${e[1]}.`, ['The Mbed TLS code in the lines above has the reason.']], `${hex(e[0])} is ${e[1]}`); }
const PSA_HELP = { '-141': ['Not enough memory for the crypto operation', 'PSA Crypto could not allocate memory, or all key slots are in use.', ['Print the free heap. Destroy keys that are no longer needed.']], '-149': ['A signature or MAC is wrong', 'The check of a signature failed. The data was changed, or the key is not the right one.', ['Check that key and data belong together.']], '-137': ['PSA Crypto was not started', 'BAD_STATE often means that psa_crypto_init() was not called.', ['Call psa_crypto_init() once before any TLS or crypto function.']], '-134': ['The crypto feature is not enabled', 'This build does not support the algorithm or key type.', ['Turn on the needed algorithm in the configuration.']] };
function psaHit(e, hit) { hit(3, 'bad', e[1], PSA_HELP[e[0]] || [`PSA Crypto: ${e[1].slice(10).toLowerCase().replace(/_/g, ' ')}`, `The code ${e[0]} is ${e[1]}.`, []], `PSA Crypto ${e[0]}: ${e[1]}`); }
function mbedHit(r, hit) {
  const all = [...r.high, ...r.low], names = r.high.length ? r.high : r.low, h = names.map(x => [x, HELP[x[1]]]).filter(x => x[1]), code = `-${hex(r.v)}`;
  const mem = r.low.find(x => /ALLOC_FAILED/.test(x[1])) && r.high.length; // out of memory hides in the low part
  const facts = `${code} is ${all.map(official).join(r.high.length > 1 || r.low.length > 1 ? '; or ' : '; caused by ')}${r.partial ? '. The rest of the code is not known' : ''}`;
  if (mem) { hit(4, 'bad', 'mem', ['The device ran out of memory', `${code} has two parts. The first is ${r.high[0][1]}, and the second says that memory could not be allocated.`, HELP.SSL_ALLOC_FAILED[2]], facts); return; }
  const two = names.length > 1 && names[0][3] !== names[1][3] && names[0][2] !== names[1][2];
  const help = h.length && !(two && h.length < names.length) ? h[0][1] : two ? [`${code} depends on the version of Mbed TLS`, names.map(x => `In version ${x[3] === 2 ? '2.28' : '3.6'}: ${clean(x[2]).replace(/\.$/, '')}.`).join(' '), ['Check which version your SDK uses. ESP-IDF 4 has Mbed TLS 2, ESP-IDF 5 has Mbed TLS 3.', ...h.flatMap(x => x[1][2])]] : [clean(names[0][2]).replace(/\.$/, ''), `The code ${code} is MBEDTLS_ERR_${names[0][1]}.`, []];
  const key = names[0][1], info = help[3] === 'info'; hit(info ? 2 : /VERIFY_FAILED|FATAL_ALERT/.test(key) ? 3 : 4, info ? 'info' : 'bad', key, help, facts);
}
export const alertText = n => ALERT_HELP[n]?.[0] || null;
