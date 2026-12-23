# Creates test certificates and the answers from pyca/cryptography (OpenSSL).
# Usage: python3 tests/make_certs.py   (needs: pip install cryptography)
import json, glob, datetime as D, ipaddress, warnings
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as S
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, padding
from cryptography.x509.oid import NameOID as N, ExtendedKeyUsageOID as E
from pathlib import Path
warnings.filterwarnings('ignore')
out = Path(__file__).parent / 'certs'; out.mkdir(exist_ok=True)
T = lambda y: D.datetime(y, 3, 1, 12, 30, 15)
nm = lambda cn: x509.Name([x509.NameAttribute(N.COUNTRY_NAME, 'DE'), x509.NameAttribute(N.ORGANIZATION_NAME, 'Müller Geräte'), x509.NameAttribute(N.COMMON_NAME, cn)])
pem = lambda c: c.public_bytes(S.Encoding.PEM).decode()
def key(k, f=S.PrivateFormat.PKCS8): return k.private_bytes(S.Encoding.PEM, f, S.NoEncryption()).decode()
def mk(cn, k, icn, ik, ca=None, path=None, eku=None, ku=None, san=None, y=(2025, 2035), h=hashes.SHA256(), pss=False, serial=None):
    b = x509.CertificateBuilder().subject_name(nm(cn)).issuer_name(nm(icn)).public_key(k.public_key()).serial_number(serial or x509.random_serial_number()).not_valid_before(T(y[0])).not_valid_after(T(y[1]))
    if ca is not None: b = b.add_extension(x509.BasicConstraints(ca, path), True)
    if eku: b = b.add_extension(x509.ExtendedKeyUsage(eku), False)
    if ku: b = b.add_extension(x509.KeyUsage(**{n: n in ku for n in ['digital_signature','content_commitment','key_encipherment','data_encipherment','key_agreement','key_cert_sign','crl_sign','encipher_only','decipher_only']}), True)
    if san: b = b.add_extension(x509.SubjectAlternativeName(san), False)
    b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False)
    if isinstance(ik, ed25519.Ed25519PrivateKey): h = None
    return b.sign(ik, h, rsa_padding=padding.PSS(padding.MGF1(h), 32) if pss else None)
f = {}
p256 = lambda: ec.generate_private_key(ec.SECP256R1())
rk, ik, dk, other = p256(), ec.generate_private_key(ec.SECP384R1()), p256(), p256()
root = mk('Root', rk, 'Root', rk, True, 1, ku=['key_cert_sign', 'crl_sign']); inter = mk('Issuing CA', ik, 'Root', rk, True, 0)
CL = [E.CLIENT_AUTH]
dev = mk('device-0001', dk, 'Issuing CA', ik, False, eku=CL, ku=['digital_signature'], h=hashes.SHA384())
f['good_chain'] = pem(dev) + pem(inter) + pem(root) + key(dk)
f['good_sec1'] = pem(dev) + key(dk, S.PrivateFormat.TraditionalOpenSSL)
f['wrong_key'] = pem(dev) + key(other)
f['wrong_order'] = pem(root) + pem(inter) + pem(dev)
f['fake_issuer'] = pem(dev) + pem(mk('Issuing CA', other, 'Root', rk, True, 0))
f['expired'] = pem(mk('old', dk, 'Root', rk, False, y=(2020, 2021))) + pem(root)
f['future'] = pem(mk('new', dk, 'Root', rk, False, y=(2040, 2060))) + pem(root)
f['server_only'] = pem(mk('srv', dk, 'Root', rk, False, eku=[E.SERVER_AUTH], san=[x509.DNSName('a.example.com'), x509.IPAddress(ipaddress.ip_address('192.168.1.5')), x509.IPAddress(ipaddress.ip_address('fe80::1:0:0:1')), x509.IPAddress(ipaddress.ip_address('::1')), x509.UniformResourceIdentifier('urn:dev:1'), x509.RFC822Name('a@b.c')])) + pem(root)
f['no_san'] = pem(mk('srv2', dk, 'Root', rk, False, eku=[E.SERVER_AUTH])) + pem(root)
f['not_ca'] = pem(mk('x', dk, 'y', other, False)) + pem(mk('y', other, 'Root', rk, False)) + pem(root)
i2 = p256(); f['path_len'] = pem(mk('x', dk, 'sub2', i2, False)) + pem(mk('sub2', i2, 'Issuing CA', ik, True, h=hashes.SHA384())) + pem(inter) + pem(root)
f['no_sign_ku'] = pem(mk('x', dk, 'Root', rk, False, ku=['key_encipherment']))
r2, r1 = rsa.generate_private_key(65537, 2048), rsa.generate_private_key(65537, 1024)
f['rsa'] = pem(mk('rsa-dev', r2, 'R', r2, False)) + key(r2, S.PrivateFormat.TraditionalOpenSSL)
f['rsa1024'] = pem(mk('short', r1, 'R', r2)) + key(r1)
f['pss'] = pem(mk('pss-leaf', dk, 'pss-ca', r2, False, pss=True)) + pem(mk('pss-ca', r2, 'pss-ca', r2, True, pss=True))
ed = ed25519.Ed25519PrivateKey.generate(); f['ed25519'] = pem(mk('ed', ed, 'ed', ed, True)) + key(ed)
p5 = ec.generate_private_key(ec.SECP521R1()); f['p521'] = pem(mk('p521', p5, 'p521', p5, True, h=hashes.SHA512())) + key(p5)
csr = x509.CertificateSigningRequestBuilder().subject_name(nm('device-0002')).add_extension(x509.SubjectAlternativeName([x509.DNSName('dev2.local')]), False).sign(dk, hashes.SHA256())
f['csr'] = csr.public_bytes(S.Encoding.PEM).decode() + key(dk)
f['encrypted'] = pem(dev) + dk.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.BestAvailableEncryption(b'x')).decode()
crl = x509.CertificateRevocationListBuilder().issuer_name(nm('Root')).last_update(T(2026)).next_update(T(2027))
def rev(serial, r=None):
    b = x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(T(2026)); return (b.add_extension(x509.CRLReason(r), False) if r else b).build()
leaf = mk('bad-device', dk, 'Root', rk, False, serial=0x1234)
crl = crl.add_revoked_certificate(rev(0x1234, x509.ReasonFlags.key_compromise)).add_revoked_certificate(rev(77)).add_extension(x509.CRLNumber(5), False).sign(rk, hashes.SHA256())
f['revoked'] = pem(leaf) + pem(root) + crl.public_bytes(S.Encoding.PEM).decode()
from cryptography.hazmat.primitives.serialization import pkcs7
f['bundle'] = pkcs7.serialize_certificates([root, inter], S.Encoding.PEM).decode(); (out / 'bundle.p7b').write_bytes(pkcs7.serialize_certificates([root, inter], S.Encoding.DER))
from cryptography.hazmat.primitives.serialization import pkcs12
(out / 'keystore.p12').write_bytes(pkcs12.serialize_key_and_certificates(b'x', dk, dev, [inter], S.BestAvailableEncryption(b'x')))
f['ec_key_enc'] = pem(mk('x', dk, 'Root', rk, False, ku=['digital_signature', 'key_encipherment']))
def crl_case(ca_key, ca_cert, dev_cert, serial=0x1234, idp=None, critical=None, reason=x509.ReasonFlags.key_compromise, issuer=None):
    b = x509.CertificateRevocationListBuilder().issuer_name(nm('Root')).last_update(T(2026)).next_update(T(2027))
    e = x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(T(2026)).add_extension(x509.CRLReason(reason), False)
    if issuer: e = e.add_extension(x509.CertificateIssuer([x509.DirectoryName(nm(issuer))]), True)
    b = b.add_revoked_certificate(e.build())
    if idp: b = b.add_extension(x509.IssuingDistributionPoint(None, None, idp == 'user', idp == 'ca', None, issuer is not None, False), True)
    if critical: b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier('1.2.3.4'), b'\x05\x00'), True)
    return pem(dev_cert) + pem(ca_cert) + b.sign(ca_key, hashes.SHA256()).public_bytes(S.Encoding.PEM).decode()
f['crl_ca_only'] = crl_case(rk, root, leaf, idp='ca')
f['crl_scope_ok'] = crl_case(rk, root, leaf, idp='user')
f['crl_unknown_critical'] = crl_case(rk, root, leaf, critical=True)
f['crl_other_issuer'] = crl_case(rk, root, leaf, idp='user', issuer='Somebody else')
f['crl_hold'] = crl_case(rk, root, leaf, reason=x509.ReasonFlags.certificate_hold)
nr = mk('Root', rk, 'Root', rk, True, 1, ku=['key_cert_sign']); f['crl_no_right'] = crl_case(rk, nr, leaf)
root2 = mk('Root', other, 'Root', other, True, 1, ku=['key_cert_sign', 'crl_sign']); f['crl_same_name'] = crl_case(other, root2, leaf) + pem(root)
for n, t in f.items(): (out / f'{n}.pem').write_text(t)
# Reference answers for every certificate, plus the public roots on this system
allc = [c for t in f.values() if 'BEGIN CERTIFICATE-' in t for c in x509.load_pem_x509_certificates(t.encode())]
for p in ['/etc/ssl/certs/ca-certificates.crt']:
    if Path(p).exists(): allc += x509.load_pem_x509_certificates(Path(p).read_bytes())
try:
    import certifi; allc += x509.load_pem_x509_certificates(Path(certifi.where()).read_bytes())
except ImportError: pass
def info(c):
    k = c.public_key(); g = lambda t: next((e.value for e in c.extensions if isinstance(e.value, t)), None)
    kt = ['RSA', k.key_size] if isinstance(k, rsa.RSAPublicKey) else ['EC', k.key_size] if isinstance(k, ec.EllipticCurvePublicKey) else ['Ed25519', None]
    bc, san, ski, aki, ku = g(x509.BasicConstraints), g(x509.SubjectAlternativeName), g(x509.SubjectKeyIdentifier), g(x509.AuthorityKeyIdentifier), g(x509.KeyUsage)
    return dict(pem=pem(c), serial=c.serial_number.to_bytes((c.serial_number.bit_length()+7)//8 or 1,'big').hex(':'), nb=c.not_valid_before_utc.isoformat()[:19], na=c.not_valid_after_utc.isoformat()[:19],
      subject=[a.value for a in c.subject], issuer=[a.value for a in c.issuer], sha256=c.fingerprint(hashes.SHA256()).hex(':').upper(), key=kt, sig=c.signature_algorithm_oid.dotted_string,
      hash=c.signature_hash_algorithm.name if c.signature_hash_algorithm else None, ca=bc.ca if bc else None, path=bc.path_length if bc else None, ski=ski.digest.hex() if ski else None, aki=aki.key_identifier.hex() if aki and aki.key_identifier else None,
      san=['|'.join(a.value for a in x.value) if isinstance(x, x509.DirectoryName) else str(x.value) for x in san] if san else None, sign=ku.key_cert_sign if ku else None, ds=ku.digital_signature if ku else None, next=len(c.extensions), selfissued=c.subject == c.issuer)
(out / 'expected.json').write_text(json.dumps([info(c) for c in allc])); print(len(allc), 'certificates')
