#!/usr/bin/env python3
"""Independent strict-NFC test corpus using Python's Unicode 15.1 database
restricted to the original STASH Unicode 15.0 assigned repertoire."""
import bisect, json, pathlib, random, unicodedata as ud
base=pathlib.Path(__file__).resolve().parents[1]
assert ud.unidata_version=='15.1.0'
golden=json.loads((base/'tests/vectors/canonpath-original.json').read_text())
ranges=golden['assigned15']; ends=[end for _,end in ranges]
def assigned(cp):
 i=bisect.bisect_left(ends,cp);return i<len(ranges) and ranges[i][0]<=cp

def valid(b):
 if not 1<=len(b)<=4096:return False
 try:s=b.decode('utf-8')
 except UnicodeDecodeError:return False
 if any(c in ('','.','..') for c in s.split('/')):return False
 if any(ord(c)<32 or 127<=ord(c)<=159 or c=='\\' or not assigned(ord(c)) for c in s):return False
 return ud.normalize('NFC',s)==s
cases={bytes.fromhex(c['path_hex']) for c in golden['paths']}
for c in golden['paths']:assert valid(bytes.fromhex(c['path_hex']))==c['valid']
# Test decomposition and composition of the entire assigned repertoire,
# including all 11,172 algorithmic Hangul syllables.
for lo,hi in ranges:
 for cp in range(lo,hi+1):
  if 0xd800<=cp<=0xdfff:continue
  ch=chr(cp);d=ud.normalize('NFD',ch)
  if d!=ch:cases.update([ch.encode(),d.encode(),ud.normalize('NFC',d).encode()])
r=random.Random(0x15_0006)
starters=list('aeiouxyABZ')+list('éÅǺ\u1100\u1161\u11a8\uac00\u1f00')
marks=[chr(cp) for lo,hi in ranges for cp in range(lo,hi+1) if ud.combining(chr(cp))]
for _ in range(4096):
 s=r.choice(starters)+''.join(r.choice(marks+starters) for _ in range(r.randrange(1,12)))
 cases.add(s.encode());cases.add(ud.normalize('NFC',s).encode())
# The explicit stream-safe divergence is kept separate from common cases.
for n in [29,30,31,32,100]:cases.add(('x'+'\u0301'*n).encode())
cases.update([b'a'*4096,b'a'*4097,b'abc\x00',b'\xff',b'\xed\xa0\x80',b'\xc0\xaf'])
with (base/'tests/vectors/paths_spec.tsv').open('w') as f:
 for b in sorted(cases): f.write(f'{int(valid(b))}\t{b.hex()}\n')
# All Unicode scalar values: bitmap indexed by code point. Surrogates are zero.
bitmap=bytearray(0x110000//8)
for cp in range(0x110000):
 if 0xd800<=cp<=0xdfff:continue
 if valid(chr(cp).encode()):bitmap[cp//8]|=1<<(cp%8)
(base/'tests/vectors/scalars_spec.bin').write_bytes(bitmap)
print('path sequences',len(cases),'scalar checks',0x110000-0x800)
