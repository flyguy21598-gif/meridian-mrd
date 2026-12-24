"""Pure-Python BLAKE3 (port of the official reference_impl.rs). Hash mode only, with XOF."""
import struct
M = 0xFFFFFFFF
IV = [0x6A09E667,0xBB67AE85,0x3C6EF372,0xA54FF53A,0x510E527F,0x9B05688C,0x1F83D9AB,0x5BE0CD19]
PERM = [2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8]
CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8

def _rr(x, n): return ((x >> n) | (x << (32 - n))) & M

def _g(s, a, b, c, d, mx, my):
    s[a] = (s[a] + s[b] + mx) & M; s[d] = _rr(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M;      s[b] = _rr(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & M; s[d] = _rr(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M;      s[b] = _rr(s[b] ^ s[c], 7)

def _round(s, m):
    _g(s,0,4,8,12,m[0],m[1]); _g(s,1,5,9,13,m[2],m[3]); _g(s,2,6,10,14,m[4],m[5]); _g(s,3,7,11,15,m[6],m[7])
    _g(s,0,5,10,15,m[8],m[9]); _g(s,1,6,11,12,m[10],m[11]); _g(s,2,7,8,13,m[12],m[13]); _g(s,3,4,9,14,m[14],m[15])

def _compress(cv, block_words, counter, block_len, flags):
    s = list(cv) + IV[:4] + [counter & M, (counter >> 32) & M, block_len, flags]
    m = list(block_words)
    for r in range(7):
        _round(s, m)
        if r < 6: m = [m[i] for i in PERM]
    for i in range(8):
        s[i] ^= s[i + 8]; s[i + 8] ^= cv[i]
    return s

def _words(b):
    b = b + b"\0" * (64 - len(b))
    return list(struct.unpack("<16I", b))

class _Out:
    def __init__(s, cv, bw, counter, bl, fl): s.cv, s.bw, s.counter, s.bl, s.fl = cv, bw, counter, bl, fl
    def chaining(s): return _compress(s.cv, s.bw, s.counter, s.bl, s.fl)[:8]
    def root(s, n):
        out = b""; blk = 0
        while len(out) < n:
            w = _compress(s.cv, s.bw, blk, s.bl, s.fl | ROOT)
            out += struct.pack("<16I", *w); blk += 1
        return out[:n]

def _chunk_out(chunk, key, counter):
    cv = list(key); blocks = [chunk[i:i+64] for i in range(0, len(chunk), 64)] or [b""]
    for i, b in enumerate(blocks[:-1]):
        fl = CHUNK_START if i == 0 else 0
        cv = _compress(cv, _words(b), counter, 64, fl)[:8]
    last = blocks[-1]
    fl = (CHUNK_START if len(blocks) == 1 else 0) | CHUNK_END
    return _Out(cv, _words(last), counter, len(last), fl)

def _parent_out(l, r, key): return _Out(list(key), l + r, 0, 64, PARENT)

def blake3(data: bytes, n: int = 32) -> bytes:
    chunks = [data[i:i+1024] for i in range(0, len(data), 1024)] or [b""]
    stack = []
    for i, ch in enumerate(chunks[:-1]):
        cv = _chunk_out(ch, IV, i).chaining()
        t = i + 1
        while t & 1 == 0:
            cv = _parent_out(stack.pop(), cv, IV).chaining(); t >>= 1
        stack.append(cv)
    out = _chunk_out(chunks[-1], IV, len(chunks) - 1)
    while stack:
        out = _parent_out(stack.pop(), out.chaining(), IV)
    return out.root(n)

if __name__ == "__main__":
    import blake3 as ref
    assert blake3(b"").hex() == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    for n in [0,1,63,64,65,1023,1024,1025,2048,2049,3000,5000,10240,31337]:
        d = bytes((i*7+n) & 255 for i in range(n))
        for ol in (32, 100, 200):
            assert blake3(d, ol) == ref.blake3(d).digest(length=ol), (n, ol)
    print("blake3_ref OK")
