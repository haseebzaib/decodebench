# Compares every decoded field with pyca/cryptography and the openssl command, on a large set of files.
# Needs: pip install cryptography cryptography_vectors certifi
import base64, json, subprocess, sys, warnings, hashlib, collections
from pathlib import Path
import cryptography_vectors, certifi
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as S
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448
from cryptography.x509.oid import ExtensionOID as X
warnings.filterwarnings('ignore')
V = Path(cryptography_vectors.__file__).parent; here = Path(__file__).parent
certs, crls, csrs = {}, {}, {}; skipped = collections.Counter()
def load(p):
    b = p.read_bytes()
    for kind, pem, der, store in (('cert', x509.load_pem_x509_certificate, x509.load_der_x509_certificate, certs), ('crl', x509.load_pem_x509_crl, x509.load_der_x509_crl, crls), ('csr', x509.load_pem_x509_csr, x509.load_der_x509_csr, csrs)):
        for f in (pem, der):
            try: o = f(b); store.setdefault(o.public_bytes(S.Encoding.DER), (p.name, o)); return
            except Exception: pass
    skipped[p.suffix] += 1
for p in sorted((V / 'x509').rglob('*')):
    if p.suffix in ('.pem', '.der', '.crt', '.crl'): load(p)
for f in (certifi.where(), '/etc/ssl/certs/ca-certificates.crt'):
    for c in x509.load_pem_x509_certificates(Path(f).read_bytes()): certs.setdefault(c.public_bytes(S.Encoding.DER), ('root', c))
def node(ders):
    r = subprocess.run(['node', str(here / 'compare_openssl.mjs')], input='\n'.join(base64.b64encode(d).decode() for d in ders) + '\n', capture_output=True, text=True); assert r.returncode == 0, r.stderr
    return [json.loads(l) for l in r.stdout.splitlines()]
fails = collections.defaultdict(list); checks = 0
def eq(name, what, a, b):
    global checks; checks += 1
    if a != b: fails[what].append((name, a, b))
col = lambda b: b.hex(':'); up = lambda b: b.hex(':').upper()
def attempt(f):
    try: return f()
    except Exception: return None
def common(n, o, r):
    if r.get('crash'): fails['crash'].append((n, r['crash'][:300], '')); return False
    if not r.get('kind'): fails['not decoded'].append((n, r.get('errors'), '')); return False
    want = 'crl' if isinstance(o, x509.CertificateRevocationList) else 'csr' if isinstance(o, x509.CertificateSigningRequest) else 'cert'
    if r['kind'] != want: fails['wrong type'].append((n, r['kind'], want)); return False
    eq(n, 'junk text', r['bad'] or r['treeBad'], False); eq(n, 'signature', r['sig'], o.signature.hex()); return True
# pyca writes these keys again in another form, so its hash is not that of the file
REENCODED = {'rsa_pss.pem', 'rsa_pss_cert.pem', 'rsa_pss_cert_invalid_mgf.der', 'rsa_pss_cert_no_sig_params.der', 'rsa_pss_cert_unsupported_mgf_hash.der', 'rsa_pss_sha256_no_null.pem', 'ec_no_named_curve.pem'}
def key(n, k, r):
    if isinstance(k, rsa.RSAPublicKey): eq(n, 'modulus', int(r['key']['n'], 16), k.public_numbers().n); eq(n, 'exponent', int(r['rows']['Public key|Exponent'].split()[0]) if r['rows']['Public key|Exponent'].split()[0].isdigit() else None, k.public_numbers().e)
    if isinstance(k, ec.EllipticCurvePublicKey) and 'Public key|X' in r['rows']: q = k.public_numbers(); eq(n, 'EC point', (int(r['rows']['Public key|X'].replace(':', ''), 16), int(r['rows']['Public key|Y'].replace(':', ''), 16)), (q.x, q.y)); eq(n, 'on curve', 'Public key is not on its curve' in r['titles'], False)
    if k: eq(n, 'pin', r['rows']['Public key|Pin (base64), for certificate pinning'], base64.b64encode(hashlib.sha256(k.public_bytes(S.Encoding.DER, S.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()) if n not in REENCODED and r['key']['id'] and ':02' not in r['key']['id'] and ':03' not in r['key']['id'] else None
def exts(n, o, r):
    es = attempt(lambda: list(o.extensions))
    if es is None: return
    eq(n, 'extension list', [(k, v['critical']) for k, v in r['ext'].items()], [(e.oid.dotted_string, e.critical) for e in es])
    for e in es:
        d, v = r['ext'].get(e.oid.dotted_string), e.value; t = ' '.join(d['lines'])
        if isinstance(v, x509.UnrecognizedExtension): continue  # shown as raw bytes
        if type(v).__name__ == 'Admissions': continue  # German profession extension, shown as raw bytes
        if d.get('error'): fails['extension error'].append((n, e.oid.dotted_string, d.get('error'))); continue
        if isinstance(v, x509.UnrecognizedExtension): continue
        if d['undecoded']: fails['extension not decoded'].append((n, e.oid.dotted_string, type(v).__name__)); continue
        want = []
        if isinstance(v, (x509.CRLDistributionPoints, x509.FreshestCRL)): want = [str(g.value) for p in v for g in (p.full_name or []) if not isinstance(g, (x509.DirectoryName,))]; eq(n, 'distribution points', len(d['lines']), len(list(v)))
        elif isinstance(v, x509.AuthorityInformationAccess): want = [str(a.access_location.value) for a in v if not isinstance(a.access_location, x509.DirectoryName)]
        elif isinstance(v, x509.CertificatePolicies): want = [p.policy_identifier.dotted_string for p in v] + [q if isinstance(q, str) else (q.explicit_text or '') for p in v for q in (p.policy_qualifiers or [])]
        elif isinstance(v, x509.ExtendedKeyUsage): want = [u.dotted_string for u in v]
        elif isinstance(v, x509.SubjectKeyIdentifier): want = [col(v.digest)]
        elif isinstance(v, x509.AuthorityKeyIdentifier): want = [col(v.key_identifier)] if v.key_identifier else []
        elif isinstance(v, x509.NameConstraints): want = [str(g.value) for g in (v.permitted_subtrees or []) + (v.excluded_subtrees or []) if isinstance(g, (x509.DNSName, x509.RFC822Name, x509.UniformResourceIdentifier))]
        elif isinstance(v, x509.PrecertificateSignedCertificateTimestamps): want = [x for s in v for x in (col(s.log_id), s.timestamp.isoformat()[:19])]
        elif isinstance(v, x509.KeyUsage): eq(n, 'key usage', sorted(d['lines'][0].split(', ')) if d['lines'][0] != 'none' else [], sorted([w for a, w in (('digital_signature', 'digital signature'), ('content_commitment', 'non-repudiation'), ('key_encipherment', 'key encipherment'), ('data_encipherment', 'data encipherment'), ('key_agreement', 'key agreement'), ('key_cert_sign', 'certificate signing'), ('crl_sign', 'CRL signing')) if getattr(v, a)] + [w for a, w in (('encipher_only', 'encipher only'), ('decipher_only', 'decipher only')) if v.key_agreement and getattr(v, a)]))
        elif isinstance(v, x509.SubjectAlternativeName): want = [str(g.value) for g in v if isinstance(g, (x509.DNSName, x509.RFC822Name, x509.UniformResourceIdentifier, x509.IPAddress))]; eq(n, 'SAN count', len(d['lines']), len(list(v)))
        elif isinstance(v, x509.CRLNumber): eq(n, 'CRL number', int(t) if t.isdigit() else int(t.replace(':', ''), 16), v.crl_number)
        elif isinstance(v, x509.PolicyConstraints): want = [str(z) for z in (v.require_explicit_policy, v.inhibit_policy_mapping) if z is not None]
        elif isinstance(v, x509.InhibitAnyPolicy): want = [str(v.skip_certs)]
        for w in want: eq(n, type(v).__name__, w in t, True) if w else None
        if any(w and w not in t for w in want): fails[type(v).__name__][-1] = (n, t[:200], want)
items = list(certs.items())
for (der, (n, c)), r in zip(items, node([d for d, _ in items])):
    if not common(n, c, r): continue
    R = r['rows']; eq(n, 'fingerprints', [R['Fingerprints|' + a] for a in ('SHA-256', 'SHA-1', 'SHA-512', 'MD5')], [up(hashlib.new(a, der).digest()) for a in ('sha256', 'sha1', 'sha512', 'md5')])
    s = attempt(lambda: c.serial_number); eq(n, 'serial', int(R['Certificate|Serial number (decimal)'].split()[-1]), s) if s is not None and s > 0 else None
    eq(n, 'dates', (R['Validity|Not before'][:19], R['Validity|Not after'][:19]), (c.not_valid_before_utc.isoformat()[:19], c.not_valid_after_utc.isoformat()[:19]))
    h = subprocess.run(['openssl', 'x509', '-inform', 'DER', '-noout', '-subject_hash', '-issuer_hash'], input=der, capture_output=True).stdout.decode().split()
    if len(h) == 2: eq(n, 'openssl hashes', [R['Certificate|OpenSSL subject hash'], R['Certificate|OpenSSL issuer hash']], h)
    a = subprocess.run(['openssl', 'asn1parse', '-inform', 'DER'], input=der, capture_output=True); import re as _re
    if a.returncode == 0:
        t = _re.findall(r'^\s*(\d+):d=(\d+)\s+hl=(\d+)\s+l=\s*(\d+)', a.stdout.decode('latin1'), _re.M); have = {tuple(x.split()[:3]) for x in r['tree']}
        eq(n, 'ASN.1 tree', [x for x in t if (x[0], x[2], x[3]) not in have], []); eq(n, 'ASN.1 times', set(_re.findall(r'(?:UTCTIME|GENERALIZEDTIME)\s*:(\S+)', a.stdout.decode('latin1'))) - set(r['time']), set())
    key(n, attempt(c.public_key), r); exts(n, c, r)
items = list(csrs.items())
for (der, (n, c)), r in zip(items, node([d for d, _ in items])):
    if common(n, c, r): key(n, attempt(c.public_key), r); exts(n, c, r); eq(n, 'csr signature', 'Request signature is valid' in r['titles'], b'verify OK' in (lambda z: z.stdout + z.stderr)(subprocess.run(['openssl', 'req', '-inform', 'DER', '-noout', '-verify'], input=der, capture_output=True))) if any(t.startswith('Request signature') for t in r['titles']) else None
items = list(crls.items())
for (der, (n, c)), r in zip(items, node([d for d, _ in items])):
    if not common(n, c, r): continue
    exts(n, c, r); eq(n, 'crl dates', r['rows']['List|This update'][:19], c.last_update_utc.isoformat()[:19])
    rv = attempt(lambda: list(c))
    if rv is not None: eq(n, 'revoked', [(int(a.replace(':', ''), 16), b) for a, b, _ in r['revoked']], [(q.serial_number % 256 if q.serial_number < 0 else q.serial_number, q.revocation_date_utc.isoformat()[:19]) for q in rv])
# signature verdicts: every certificate against each possible issuer with the same name
by, pairs = collections.defaultdict(list), []
for d, (n, c) in certs.items(): by[attempt(lambda: c.subject.public_bytes())].append((d, c))
def self_signed(c):
    try: c.verify_directly_issued_by(c); return True
    except Exception: return False
for d, (n, c) in certs.items():
    if self_signed(c): continue  # its real issuer is itself, not the other one with the same name
    for d2, i in by.get(attempt(lambda: c.issuer.public_bytes()), [])[:3]:
        if d2 == d: continue
        try: i.public_key(); c.verify_directly_issued_by(i); ok = True
        except (ValueError, TypeError): continue
        except Exception as e: ok = False if type(e).__name__ == 'InvalidSignature' else None
        if ok is not None: pairs.append((n, (c.public_bytes(S.Encoding.PEM) + i.public_bytes(S.Encoding.PEM)), ok))
verdicts = collections.Counter()
for (n, _, ok), r in zip(pairs, node([p[1] for p in pairs])): verdicts[(ok, r.get('sigOk'))] += 1; eq(n, 'signature verdict', r.get('sigOk'), ok) if r.get('sigOk') is not None else None
print('signature verdicts (openssl, ours):', dict(verdicts))
# keys: matching public numbers, missing public part, damaged keys
ks = []
for cv, der in ((ec.SECP256R1, 0), (ec.SECP384R1, 0), (ec.SECP521R1, 0), (ec.SECP256K1, 0)):
    for _ in range(5):
        k = ec.generate_private_key(cv()); full = k.private_bytes(S.Encoding.DER, S.PrivateFormat.TraditionalOpenSSL, S.NoEncryption()); q = k.public_key().public_bytes(S.Encoding.X962, S.PublicFormat.UncompressedPoint); ks.append((cv.name, full, q, False))
        size = (k.curve.key_size + 7) // 8; oid = full[full.index(b'\x04') + 2 + size:]; oidpart = oid[:2 + oid[1]]; body = b'\x02\x01\x01\x04' + bytes([size]) + k.private_numbers().private_value.to_bytes(size, 'big') + oidpart; ks.append((cv.name + ' no public part', b'\x30' + (bytes([len(body)]) if len(body) < 128 else b'\x81' + bytes([len(body)])) + body, q, True))
for (n, _, q, d), r in zip(ks, node([k[1] for k in ks])): eq(n, 'EC key', (r.get('key', {}).get('id', '') or '').split(':')[-1], q.hex()); eq(n, 'EC derived', r.get('key', {}).get('derived'), d); eq(n, 'EC consistent', r.get('key', {}).get('inconsistent'), None)
for size in (2048, 3072):
    k = rsa.generate_private_key(65537, size); d = k.private_bytes(S.Encoding.DER, S.PrivateFormat.TraditionalOpenSSL, S.NoEncryption()); bad = bytearray(d); bad[-3] ^= 1; a, b = node([d, bytes(bad)]); eq('rsa', 'RSA good', a['key']['inconsistent'], None); eq('rsa', 'RSA damaged', bool(b['key']['inconsistent']), True); eq('rsa', 'false alarms', [t for t in a['titles'] if 'ROCA' in t or 'broken' in t], [])
# weak keys made on purpose
import random, math
def prime(n, w=20):
    if n % 2 == 0: return False
    d, s = n - 1, 0
    while d % 2 == 0: d //= 2; s += 1
    for _ in range(w):
        x = pow(random.randrange(2, n - 1), d, n)
        if x in (1, n - 1): continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1: break
        else: return False
    return True
def pub(n): return rsa.RSAPublicNumbers(65537, n).public_key().public_bytes(S.Encoding.DER, S.PublicFormat.SubjectPublicKeyInfo)
ps, c = [], 2
while len(ps) < 71:
    if all(c % p for p in ps if p * p <= c): ps.append(c)
    c += 1
M = math.prod(ps)
def roca():
    while True:
        p = random.getrandbits(1024 - M.bit_length()) * M + pow(65537, random.getrandbits(60), M)
        if p.bit_length() == 1024 and prime(p, 8): return p
near = random.getrandbits(1024) | 1 | 3 << 1022
while not prime(near, 8): near += 2
near2 = near + 2
while not prime(near2, 8): near2 += 2
import textwrap
def pubpem(n): return ('-----BEGIN PUBLIC KEY-----\n' + '\n'.join(textwrap.wrap(base64.b64encode(pub(n)).decode(), 64)) + '\n-----END PUBLIC KEY-----\n').encode()
a, b = node([pubpem(roca() * roca()), pubpem(near * near2)]); eq('roca', 'ROCA found', a['titles'], ['Key has the ROCA weakness']); eq('close', 'close primes found', b['titles'], ['RSA key can be broken'])
print(f'{len(certs)} certificates, {len(crls)} CRLs, {len(csrs)} requests, {checks} comparisons, skipped {dict(skipped)}')
for k, v in fails.items(): print(f'\nFAIL {k}: {len(v)}'); [print('   ', str(x)[:420]) for x in v[:4]]
sys.exit(bool(fails))
