#!/bin/sh
# Signs a small fake firmware in many ways with the official imgtool. Usage: sh make.sh <mcuboot source>
# manifest.txt has the answer of "imgtool verify" for every file.
set -e; K=$1; cd "$(dirname "$0")"; rm -f *.bin *.hex *.pem manifest.txt
python3 -c "
import struct,random; random.seed(3)
open('fw.raw','wb').write(struct.pack('<II',0x20008000,0x0000c5e1)+bytes(random.randrange(256) for _ in range(1500)))"
S="imgtool sign --align 8 -H 512 --pad-header -S 0x4000"
for k in root-rsa-2048 root-rsa-3072 root-ec-p256 root-ec-p384 root-ed25519; do $S -v 1.2.3+4 -k $K/$k.pem fw.raw ex_$k.bin; done
for t in rsa-2048 rsa-3072 ecdsa-p256 ecdsa-p384 ed25519; do imgtool keygen -k own.key -t $t; imgtool getpub -k own.key -e pem > own_$t.pem; $S -v 2.0.1 -k own.key fw.raw own_$t.bin; [ $t = ecdsa-p256 ] && { $S -v 2.0.1 -k own.key --public-key-format full fw.raw own_fullkey.bin; imgtool getpub -k own.key -e lang-c > own_c.txt; } ; [ $t = ed25519 ] && { $S -v 2.0.1 -k own.key --pure fw.raw own_pure.bin; $S -v 2.0.1 -k own.key --sha 512 fw.raw own_ed512.bin; } ; rm own.key; done
$S -v 0.0.0 fw.raw unsigned.bin
$S -v 1.0.0 -s 7 -d "(1, 1.2.3+0)" --custom-tlv 0x00a5 0x1234 -k $K/root-ec-p256.pem fw.raw protected.bin
$S -v 1.0.0 -k $K/root-ec-p256.pem --pad fw.raw pad.bin
$S -v 1.0.0 -k $K/root-ec-p256.pem --confirm fw.raw confirm.bin
imgtool sign --align 32 --max-align 32 -H 512 --pad-header -S 0x4000 -v 1.0.0 -k $K/root-ec-p256.pem --confirm fw.raw confirm32.bin
$S -v 1.0.0 -k $K/root-ec-p256.pem -E $K/enc-ec256-pub.pem fw.raw encrypted.bin
$S -v 1.0.0 -k $K/root-ec-p256.pem -F 0x10000 -x 0x10000 fw.raw signed.hex
python3 -c "
b=bytearray(open('ex_root-ec-p256.bin','rb').read()); c=bytearray(b); c[900]^=1; open('changed.bin','wb').write(c)
open('cut.bin','wb').write(b[:1200]); open('cut_tlv.bin','wb').write(b[:-20]); open('notlv.bin','wb').write(b[:2020])
d=bytearray(b); d[-10]^=1; open('badsig.bin','wb').write(d)
open('merged.bin','wb').write(b'\\xff'*4096+bytes(b)+b'\\xff'*((-len(b))%4096)+open('own_ed25519.bin','rb').read())"
mv fw.raw plain.bin
for f in *.bin *.hex; do for k in none $K/root-rsa-2048 $K/root-rsa-3072 $K/root-ec-p256 $K/root-ec-p384 $K/root-ed25519; do if [ $k = none ]; then r=$(imgtool verify $f 2>&1 | tr '\n' ' ' || true); else r=$(imgtool verify -k $k.pem $f 2>&1 | tr '\n' ' ' || true); fi; echo "$f|$(basename $k)|$r"; done; done > manifest.txt
