"""Creates cases.json: the same bytes printed by xxd, hexdump and od, and HEX files checked by the Python package intelhex."""
import json, os, random, subprocess, io, shutil
from intelhex import IntelHex, IntelHexError
os.chdir(os.path.dirname(os.path.abspath(__file__))); random.seed(8); out = {'dumps': [], 'hex': []}
def run(c, b): return subprocess.run(c, input=b, capture_output=True, check=True).stdout.decode('latin-1')
data = [b'ABCDEFGHIJKLMNOP', b'Hello world\r\nabcdef 0123 ffff\r\n', b'ab cd ef 00 11 22', b'   three spaces   ', b'|pipes|  and  gaps |', bytes(range(256))]
data += [bytes(random.randrange(256) for _ in range(random.randrange(5, 90))) for _ in range(25)] + [bytes(random.choice(b'abcdef0123456789 |.') for _ in range(random.randrange(9, 70))) for _ in range(40)]
for b in data:
    for c in (['xxd'], ['xxd', '-g1'], ['xxd', '-c8', '-g1'], ['xxd', '-p'], ['hexdump', '-vC'], ['od', '-v', '-An', '-tx1'], ['od', '-v', '-Ax', '-tx1z']):
        if shutil.which(c[0]): out['dumps'].append([' '.join(c), b.hex(), run(c, b)])
def rec(t, a, d): r = bytes([len(d), a >> 8, a & 255, t]) + d; return ':' + (r + bytes([-sum(r) & 255])).hex().upper()
for n in range(300):
    lines = []; k = random.random()
    for _ in range(random.randrange(1, 6)):
        if random.random() < .5: lines.append(rec(4, 0, bytes([0, random.randrange(3)])))
        lines.append(rec(0, random.randrange(0, 60), bytes(random.randrange(256) if k < .3 else 0xAA for _ in range(random.randrange(1, 17)))))
    text = '\n'.join(lines + [rec(1, 0, b'')])
    try: h = IntelHex(); h.loadhex(io.StringIO(text)); d = h.todict(); d.pop('start_addr', None); res = {str(a): v for a, v in d.items()}
    except IntelHexError: res = None
    out['hex'].append([text, res])
json.dump(out, open('cases.json', 'w'), separators=(',', ':')); print(len(out['dumps']), 'dumps,', sum(r is None for _, r in out['hex']), 'of', len(out['hex']), 'HEX files refused by intelhex')
