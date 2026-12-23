#!/usr/bin/env python3
"""Creates public/js/sunspec-models.js, public/js/tls-codes.js and public/js/mcuboot-keys.js from the official sources.
   python3 tools/make_data.py <sunspec/models> <mbedtls 2.28> <mbedtls 3.6> <esp-idf> <esp-lwip> <mcuboot>
Needs gcc, OpenSSL's libcrypto and the Python package cryptography. Nothing in these files is typed by hand."""
import ctypes, ctypes.util, glob, json, os, re, subprocess, sys, tempfile
sun, m2, m3, idf, lwip, boot = sys.argv[1:7]
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'public', 'js')
js = lambda v: json.dumps(v, ensure_ascii=False, separators=(',', ':'))

# SunSpec: [label, group]; group = [name, count, points, groups]; point = [name, type, size, label, units, sf, symbols]
def trim(p):
    while p and p[-1] in (None, '', 0): p.pop()
    return p
def point(p):
    lab = (p.get('label') or '').strip()
    return trim([p['name'], p['type'], p['size'], lab if lab != p['name'] else '', (p.get('units') or '').strip(), p.get('sf'), [[s['value'], s['name']] for s in p.get('symbols', [])] or None])
def group(g): return trim([g['name'], g.get('count', 1), [point(p) for p in g.get('points', [])], [group(x) for x in g.get('groups', [])] or None])
models = {}
for f in glob.glob(os.path.join(sun, 'json', 'model_*.json')):
    d = json.load(open(f)); models[d['id']] = [(d['group'].get('label') or d['group']['name']).strip(), group(d['group'])]
with open(os.path.join(out, 'sunspec-models.js'), 'w') as f:
    f.write('// SunSpec information models, reduced from https://github.com/sunspec/models by tools/make_data.py.\n// Copyright SunSpec Alliance, Apache License 2.0: see ../licenses/Apache-2.0.txt\nexport const MODELS = {\n')
    f.write(',\n'.join(f'{k}:{js(models[k])}' for k in sorted(models)) + '\n};\n')

def compiled(names, headers, incs, defs=()):
    with tempfile.TemporaryDirectory() as t:
        src = ''.join(f'#include <{h}>\n' for h in headers) + '#include <stdio.h>\nint main(void){\n' + ''.join(f'#ifdef {n}\nprintf("{n} %ld\\n",(long)({n}));\n#endif\n' for n in names) + '}\n'
        open(t + '/x.c', 'w').write(src)
        subprocess.run(['gcc', *(f'-I{i}' for i in incs), *(f'-D{d}' for d in defs), t + '/x.c', '-o', t + '/x'], check=True)
        return {a: int(b) for a, b in (l.split() for l in subprocess.run([t + '/x'], capture_output=True, text=True, check=True).stdout.splitlines())}
def mbed(root):
    err = open(root + '/library/error.c').read(); pairs = re.findall(r'case -\((MBEDTLS_ERR_\w+)\):\s*return\(\s*"((?:[^"\\]|\\.)*)"\s*\)', err)
    heads = sorted(set(re.findall(r'#include "(mbedtls/\w+\.h)"', err))); heads = [h for h in heads if os.path.exists(f'{root}/include/{h}')]
    val = compiled([n for n, _ in pairs], heads, [root + '/include'])
    short = lambda t: t if len(t) < 160 else t.split('. ')[0]
    return {n: (val[n], re.sub(r'\.? \(see [^)]*\)', '', short(d.split(' - ', 1)[1].lstrip('* ')))) for n, d in pairs}
a, b = mbed(m2), mbed(m3); codes = []
for n in sorted(set(a) | set(b), key=lambda n: (-(b.get(n) or a.get(n))[0], n)):
    x, y = a.get(n), b.get(n)
    if x and y and x[0] == y[0]: codes.append([-y[0], n[12:], y[1]])
    else:
        if x: codes.append([-x[0], n[12:], x[1], 2])
        if y: codes.append([-y[0], n[12:], y[1], 3])
x509 = open(m3 + '/include/mbedtls/x509.h').read()
info = {n[13:]: s for n, s in re.findall(r'(MBEDTLS_X509_BAD\w+),[\s\\]*"MBEDTLS_X509_\w+",[\s\\]*"([^"]+)"', open(m3 + '/include/mbedtls/x509_crt.h').read())}
flags = [[int(v, 16), n, info[n]] for n, v in re.findall(r'#define MBEDTLS_X509_(BAD(?:CERT|CRL)_\w+)\s+(0x[0-9a-fA-F]+)', x509)]
alerts = [[int(v), n] for n, v in re.findall(r'#define MBEDTLS_SSL_ALERT_MSG_(\w+)\s+(\d+)', open(m3 + '/include/mbedtls/ssl.h').read())]
pv = open(m3 + '/include/psa/crypto_values.h').read(); names = sorted(set(re.findall(r'#define (PSA_ERROR_\w+)', pv)))
psa = sorted(([v, n] for n, v in compiled(names, ['psa/crypto.h'], [m3 + '/include']).items()), reverse=True)
et = open(idf + '/components/esp-tls/esp_tls_errors.h').read()
esp = [[0x8000 + int(v, 16), n, re.sub(r'\s+', ' ', c).strip()] for n, v, c in re.findall(r'#define (ESP_ERR_\w+)\s+\(ESP_ERR_ESP_TLS_BASE \+ (0x[0-9A-Fa-f]+)\)\s*/\*!?<(.*?)\*/', et)]
eai = [[int(v), n] for n, v in re.findall(r'#define (EAI_\w+|HOST_NOT_FOUND|NO_DATA|NO_RECOVERY|TRY_AGAIN)\s+(\d+)', open(lwip + '/src/include/lwip/netdb.h').read())]
c = ctypes.CDLL(ctypes.util.find_library('crypto')); c.X509_verify_cert_error_string.restype = ctypes.c_char_p; c.X509_verify_cert_error_string.argtypes = [ctypes.c_long]
ossl = [[i, c.X509_verify_cert_error_string(i).decode()] for i in range(1, 100)]; ossl = [x for x in ossl if 'unknown' not in x[1]]
with open(os.path.join(out, 'tls-codes.js'), 'w') as f:
    f.write('// Error codes read from the sources of Mbed TLS 2.28 and 3.6, ESP-IDF, lwIP and OpenSSL by tools/make_data.py.\n// Copyright of the texts: their authors, Apache License 2.0 (see ../licenses/Apache-2.0.txt). lwIP: BSD.\n')
    for n, v, note in [('MBED', codes, '[positive code, name after MBEDTLS_ERR_, text, only in version 2 or 3]'), ('FLAGS', flags, 'certificate verification flags'), ('ALERTS', alerts, 'TLS alert numbers'), ('PSA', psa, 'PSA Crypto status'), ('ESP', esp, 'ESP-TLS'), ('EAI', eai, 'getaddrinfo in lwIP'), ('OPENSSL', ossl, 'OpenSSL certificate verification')]:
        assert v, n; f.write(f'// {note}\nexport const {n} = [\n' + ',\n'.join(js(x) for x in v) + '\n];\n')
print(len(models), 'models,', len(codes), 'Mbed TLS codes,', len(flags), 'flags,', len(alerts), 'alerts,', len(psa), 'PSA,', len(esp), 'ESP,', len(eai), 'EAI,', len(ossl), 'OpenSSL')

# The example keys of MCUboot. Their private parts are public, so a signature made with them protects nothing.
from cryptography.hazmat.primitives import serialization as ser
import base64
seen = {}
for f in sorted(glob.glob(boot + '/root-*.pem')):
    raw = open(f, 'rb').read(); key = ser.load_pem_public_key(raw) if b'PUBLIC KEY' in raw else ser.load_pem_private_key(raw, None).public_key()
    der = base64.b64encode(key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)).decode(); seen.setdefault(der, os.path.basename(f))
with open(os.path.join(out, 'mcuboot-keys.js'), 'w') as f:
    f.write('// Public parts of the example keys in the MCUboot repository, written by tools/make_data.py.\nexport const EXAMPLES = [\n' + ',\n'.join(js([n, d]) for d, n in seen.items()) + '\n];\n')
print(len(seen), 'MCUboot example keys')
