# Writes the decoder test streams: python make.py <this folder>. Needs Python 3.14 for compression.zstd.
import lzma
import os
import sys
from compression import zstd
from compression.zstd import CompressionParameter

WORDS = [b'store', b'chunk', b'depot', b'frame', b'block', b'window', b'offset', b'length', b'literal', b'stream',
         b'table', b'symbol', b'state', b'weight', b'header', b'footer', b'match', b'repeat', b'output', b'input',
         b'brovan', b'guest', b'kernel', b'thread', b'handle', b'section', b'mapping', b'device', b'driver', b'queue',
         b'event', b'timer']


class Rng:
    def __init__(self, seed):
        self.x = seed

    def next(self):
        x = self.x
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= x >> 17
        x ^= (x << 5) & 0xFFFFFFFF
        self.x = x
        return x


def text(rng, out, size):
    while len(out) < size:
        out += WORDS[rng.next() % len(WORDS)]
        out += b'\n' if rng.next() % 16 == 0 else b' '


def make(kind, size, seed=0x2545F491):
    rng = Rng(seed)
    out = bytearray()
    if kind == 'text':
        text(rng, out, size)
    elif kind == 'random':
        while len(out) < size:
            out.append(rng.next() & 0xFF)
    elif kind == 'zeros':
        out = bytearray(size)
    elif kind == 'mixed':
        while len(out) < size:
            r = rng.next() % 4
            if r == 0:
                text(rng, out, len(out) + 2000)
            elif r == 1:
                for _ in range(500):
                    out.append(rng.next() & 0xFF)
            elif r == 2 and len(out) > 0:
                start = rng.next() % len(out)
                out += out[start:start + 3000]
            else:
                out += bytes(300)
    return bytes(out[:size])


def lzma_raw(data, preset, lc, lp, pb):
    dict_size = 1 << 20
    raw = lzma.compress(data, format=lzma.FORMAT_RAW,
                        filters=[{'id': lzma.FILTER_LZMA1, 'preset': preset, 'dict_size': dict_size, 'lc': lc, 'lp': lp,
                                  'pb': pb}])
    props = bytes([(pb * 5 + lp) * 9 + lc]) + dict_size.to_bytes(4, 'little')
    return props + raw


out_dir = sys.argv[1]
os.makedirs(out_dir, exist_ok=True)
if len(sys.argv) > 2 and sys.argv[2] == 'sample':
    for kind in ('text', 'random', 'mixed'):
        print(kind, make(kind, 64)[:48])
    sys.exit()

zstd_vectors = [
    ('text', 200000, 1, {}), ('text', 200000, 3, {}), ('text', 200000, 19, {}),
    ('text', 200000, 3, {CompressionParameter.checksum_flag: 1}),
    ('text', 200000, 3, {CompressionParameter.content_size_flag: 0}),
    ('random', 30000, 3, {}), ('zeros', 300000, 3, {}),
    ('mixed', 300000, 1, {}), ('mixed', 300000, 9, {}), ('mixed', 300000, -3, {}),
    ('text', 1, 3, {}), ('text', 60, 3, {}),
]
for kind, size, level, extra in zstd_vectors:
    options = {CompressionParameter.compression_level: level, **extra}
    tag = '-sum' if CompressionParameter.checksum_flag in extra else '-nosize' if extra else ''
    name = f'zstd-{kind}-{size}-l{level}{tag}.zst'
    open(os.path.join(out_dir, name), 'wb').write(zstd.compress(make(kind, size), options=options))

lzma_vectors = [
    ('text', 200000, 6, 3, 0, 2), ('text', 200000, 0, 3, 0, 2), ('mixed', 300000, 9, 3, 0, 2),
    ('mixed', 300000, 6, 0, 2, 0), ('mixed', 300000, 6, 4, 0, 4), ('mixed', 300000, 6, 1, 3, 1),
    ('random', 30000, 6, 3, 0, 2), ('zeros', 300000, 6, 3, 0, 2), ('text', 1, 6, 3, 0, 2),
]
for kind, size, preset, lc, lp, pb in lzma_vectors:
    name = f'lzma-{kind}-{size}-p{preset}-{lc}{lp}{pb}.lzma'
    open(os.path.join(out_dir, name), 'wb').write(lzma_raw(make(kind, size), preset, lc, lp, pb))

for name in sorted(os.listdir(out_dir)):
    print(name, os.path.getsize(os.path.join(out_dir, name)))
