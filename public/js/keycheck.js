// Number theory for key checks. This is for looking at keys, not for signing:
// it is not constant time, so do not reuse it where timing could leak a secret.
const B = h => BigInt('0x' + h);
const big = b => { let v = 0n; for (const x of b) v = (v << 8n) | BigInt(x); return v; };
const mod = (a, m) => { const r = a % m; return r < 0n ? r + m : r; };
function inv(a, m) { let [r0, r1, s0, s1] = [mod(a, m), m, 1n, 0n]; while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; } return mod(s0, m); }
function pow(b, e, m) { let r = 1n; b = mod(b, m); while (e) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; } return r; }
const CURVES = {
  '1.2.840.10045.3.1.7': [32, 'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff', 'ffffffff00000001000000000000000000000000fffffffffffffffffffffffc', '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b', '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296', '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5'],
  '1.3.132.0.34': [48, 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff', 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc', 'b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef', 'aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7', '3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f'],
  '1.3.132.0.35': [66, '01' + 'ff'.repeat(65), '01' + 'ff'.repeat(64) + 'fc', '0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00', '00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66', '011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650'],
  '1.3.132.0.10': [32, 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f', '00', '07', '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8'],
};
export function curve(oid) { const c = CURVES[oid]; return c ? { size: c[0], p: B(c[1]), a: B(c[2]), b: B(c[3]), g: [B(c[4]), B(c[5])] } : null; }
const rhs = (c, x) => mod(x * x * x + c.a * x + c.b, c.p);
export function onCurve(c, pt) {
  if (pt[0] === 2 || pt[0] === 3) return pt.length === c.size + 1 && decompress(c, pt) !== null;
  if (pt[0] !== 4 || pt.length !== 1 + 2 * c.size) return false;
  const x = big(pt.subarray(1, 1 + c.size)), y = big(pt.subarray(1 + c.size)); return x < c.p && y < c.p && mod(y * y, c.p) === rhs(c, x);
}
const bytes = (v, n) => Uint8Array.from(v.toString(16).padStart(n * 2, '0').match(/../g), x => parseInt(x, 16));
const encode = (c, [x, y]) => Uint8Array.from([4, ...bytes(x, c.size), ...bytes(y, c.size)]);
export function decompress(c, pt) { const x = big(pt.subarray(1)), r = rhs(c, x); let y = pow(r, (c.p + 1n) / 4n, c.p); if (x >= c.p || (y * y) % c.p !== r) return null; if ((y & 1n) !== BigInt(pt[0] & 1)) y = c.p - y; return encode(c, [x, y]); }
function plus(c, P, Q) { if (!P) return Q; if (!Q) return P; let l; if (P[0] === Q[0]) { if (mod(P[1] + Q[1], c.p) === 0n) return null; l = (3n * P[0] * P[0] + c.a) * inv(2n * P[1], c.p); } else l = (Q[1] - P[1]) * inv(Q[0] - P[0], c.p); const x = mod(l * l - P[0] - Q[0], c.p); return [x, mod(l * (P[0] - x) - P[1], c.p)]; }
export function publicFromPrivate(c, d) { let k = big(d), P = c.g, R = null; while (k) { if (k & 1n) R = plus(c, R, P); P = plus(c, P, P); k >>= 1n; } return R ? encode(c, R) : new Uint8Array(1); }

// ROCA (CVE-2017-15361): vulnerable moduli are a power of 65537 modulo every one of these primes
const PRIMES = [11, 13, 17, 19, 37, 53, 61, 71, 73, 79, 97, 103, 107, 109, 127, 151, 157];
const GROUP = PRIMES.map(p => { const s = new Set(); let v = 1; do { s.add(v); v = (v * (65537 % p)) % p; } while (v !== 1); return s; });
export const roca = n => { const v = big(n); return PRIMES.every((p, i) => GROUP[i].has(Number(v % BigInt(p)))); };
function sqrt(n) { let x = 1n << BigInt(n.toString(2).length + 1 >> 1); for (;;) { const y = (x + n / x) >> 1n; if (y >= x) return x; x = y; } }
export function closePrimes(b) { const n = big(b); if (n < 9n || !(n & 1n)) return true; let a = sqrt(n); if (a * a < n) a++; for (let i = 0; i < 200; i++, a++) { const d = a * a - n, r = sqrt(d); if (r * r === d) return true; } return false; }
export function rsaPrivateProblems(parts) {
  if (parts.length < 8) return 'the RSA key is missing some of its numbers';
  const [n, e, d, p, q, dp, dq, qi] = parts.map(big);
  if (p * q !== n) return 'the two primes do not multiply to the modulus';
  if ((e * d) % (p - 1n) !== 1n || (e * d) % (q - 1n) !== 1n) return 'the private exponent does not belong to the public exponent';
  if (dp !== d % (p - 1n) || dq !== d % (q - 1n) || (qi * q) % p !== 1n) return 'the values for faster calculation (CRT) are wrong';
  return null;
}
// MD5, only for the fingerprint. Browsers do not offer it.
export function md5(msg) {
  const K = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0), S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  const len = msg.length, buf = new Uint8Array(((len + 8 >> 6) + 1) * 64); buf.set(msg); buf[len] = 128; const dv = new DataView(buf.buffer); dv.setUint32(buf.length - 8, len * 8 >>> 0, true); dv.setUint32(buf.length - 4, Math.floor(len / 536870912), true);
  let h = [0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476];
  for (let o = 0; o < buf.length; o += 64) { let [a, b, c, d] = h; for (let i = 0; i < 64; i++) { const r = i >> 4; let f, g; if (r === 0) { f = (b & c) | (~b & d); g = i; } else if (r === 1) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; } else if (r === 2) { f = b ^ c ^ d; g = (3 * i + 5) % 16; } else { f = c ^ (b | ~d); g = (7 * i) % 16; } f = (f + a + K[i] + dv.getInt32(o + g * 4, true)) | 0; const s = S[r * 4 + (i & 3)]; a = d; d = c; c = b; b = (b + ((f << s) | (f >>> (32 - s)))) | 0; } h = [h[0] + a | 0, h[1] + b | 0, h[2] + c | 0, h[3] + d | 0]; }
  const out = new Uint8Array(16), v = new DataView(out.buffer); h.forEach((x, i) => v.setInt32(i * 4, x, true)); return out;
}
