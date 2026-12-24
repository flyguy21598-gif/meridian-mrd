"""Independent Python oracle for Meridian consensus primitives (exact big-int math)."""
import struct
from blake3_ref import blake3
M64 = (1 << 64) - 1
U256 = (1 << 256) - 1

def u32(x): return struct.pack("<I", x)
def u64(x): return struct.pack("<Q", x & M64)

def hash_domain(d: bytes, data: bytes): return blake3(u32(len(d)) + d + data)
def hash_parts(d: bytes, parts): return blake3(u32(len(d)) + d + b"".join(u64(len(p)) + p for p in parts))
def xof(d: bytes, seed: bytes, n: int): return blake3(u32(len(d)) + d + seed, n)

def merkle_root(items):
    if not items: return hash_domain(b"meridian/merkle/empty/v1", b"")
    lvl = [hash_domain(b"meridian/merkle/leaf/v1", i) for i in items]
    while len(lvl) > 1:
        nxt = []
        for i in range(0, len(lvl), 2):
            if i + 1 < len(lvl): nxt.append(hash_domain(b"meridian/merkle/node/v1", lvl[i] + lvl[i+1]))
            else: nxt.append(hash_domain(b"meridian/merkle/promote/v1", lvl[i]))
        lvl = nxt
    return lvl[0]

# ---- targets (exact) ----
def bits_to_target_int(bits):
    exp = bits >> 24; man = bits & 0x7fffff
    if exp == 0 or man == 0: return 0
    if exp > 32: return U256
    mb = man.to_bytes(3, "big")
    t = bytearray(32)
    if exp <= 3:
        for i in range(exp): t[32 - exp + i] = mb[i]
    else:
        s = 32 - exp
        for i in range(3):
            if s + i < 32: t[s + i] = mb[i]
    return int.from_bytes(t, "big")

def target_to_bits_int(t, max_bits=0x200fffff):
    b = t.to_bytes(32, "big")
    nz = next((i for i, x in enumerate(b) if x), None)
    if nz is None: return 0
    exp = 32 - nz
    man = (b[nz] << 16) | ((b[nz+1] << 8) if nz + 1 < 32 else 0) | (b[nz+2] if nz + 2 < 32 else 0)
    if man & 0x800000: man >>= 8; exp += 1
    if exp > 0x20: return max_bits
    return (exp << 24) | (man & 0x7fffff)

def block_work_exact(bits):
    """floor(2^256/(target+1)), saturating at u128::MAX; 0 for zero target."""
    t = bits_to_target_int(bits)
    if t == 0: return 0
    w = (1 << 256) // (t + 1)
    return min(w, (1 << 128) - 1)

def lwma_exact(hist, spacing, window, max_bits):
    if len(hist) < 3: return hist[-1][1] if hist else 0x1f0fffff
    n = min(len(hist) - 1, window)
    sl = hist[len(hist) - (n + 1):]
    sp = max(spacing, 1)
    wst = wsum = 0; tsum = 0
    for i in range(1, n + 1):
        dt = min(max(sl[i][0] - sl[i-1][0], 1), 6 * sp)
        wst += i * dt; wsum += i
        tsum += bits_to_target_int(sl[i][1])
    avg = tsum // n
    exp_w = wsum * sp
    num = min(max(wst, exp_w // 2), exp_w * 2)
    nt = avg * num // exp_w
    max_t = bits_to_target_int(max_bits)
    if nt > max_t: nt = max_t
    if nt == 0: nt = 1
    return target_to_bits_int(nt)

# ---- subsidy ----
ARCS = 100_000_000
def phase1(h):
    e = h // 262_800
    if e > 200: return 0
    s = 50 * ARCS
    for _ in range(e):
        s = s * 92 // 100
        if s == 0: return 0
    return s
def tail(fees):
    tgt = 150_000_000
    if fees >= tgt: return 50_000_000
    return 200_000_000 - (150_000_000 * fees) // tgt
def subsidy(h, fees):
    return 0 if h == 0 else max(phase1(h - 1), tail(fees))

# ---- DAG / hybrid PoW ----
def rotl(x, n): n &= 63; return ((x << n) | (x >> (64 - n))) & M64 if n else x
def rotr(x, n): return rotl(x, 64 - (n & 63))
def words(b): return list(struct.unpack("<8Q", b))
def unwords(w): return struct.pack("<8Q", *w)

def epoch_seed(epoch, boundary: bytes): return hash_parts(b"meridian/pow/epoch-seed/v1", [u64(epoch), boundary])

def gen_dag(seed: bytes, size_kib):
    n = max(size_kib, 64) * 1024 // 64
    nodes = [None] * n
    boot = xof(b"meridian/pow/dag-bootstrap/v1", seed, 256)
    for i in range(4): nodes[i] = boot[i*64:(i+1)*64]
    for i in range(4, n):
        prev = nodes[i-1]
        ia = struct.unpack("<Q", prev[0:8])[0] % i
        ib = struct.unpack("<Q", prev[8:16])[0] % i
        pw, aw, bw = words(prev), words(nodes[ia]), words(nodes[ib])
        out = []
        for k in range(8):
            v = (((pw[k] + rotl(aw[k], (7*k+5) & 63)) & M64) * 0x9E3779B97F4A7C15 & M64) ^ rotr(bw[k], (11*k+3) & 63) ^ ((i * 0xBF58476D1CE4E5B9) & M64)
            out.append(v)
        node = unwords(out)
        if i & 15 == 0: node = blake3(node, 64)
        nodes[i] = node
    return nodes

def mix(state: bytes, lane: bytes, step):
    s, l = words(state), words(lane)
    for i in range(8):
        nxt = s[(i+1) & 7]
        s[i] = (s[i] + l[i] + (step * 0x9E3779B97F4A7C15 & M64)) & M64
        s[i] ^= rotl(nxt, (i*9+7) & 63)
        s[i] = (s[i] * 0xD6E8FEB86659FD93) & M64
        s[i] ^= s[i] >> 32
    return unwords(s)

def hybrid(commit: bytes, nonce, dag, scratch=256, mem_rounds=24, comp_rounds=12):
    lanes_n = max(scratch, 16); n = len(dag)
    st = xof(b"meridian/pow/hybrid/init/v1", commit + u64(nonce), 64)
    lanes = [None] * lanes_n; lanes[0] = st
    for i in range(1, lanes_n):
        st = mix(st, dag[struct.unpack("<Q", st[0:8])[0] % n], i); lanes[i] = st
    for r in range(mem_rounds):
        di = struct.unpack("<Q", st[0:8])[0] % n
        ri = struct.unpack("<Q", st[8:16])[0] % lanes_n
        wi = struct.unpack("<Q", st[16:24])[0] % lanes_n
        rl = lanes[ri]
        st = mix(st, dag[di], r); st = mix(st, rl, r ^ 0xA5A55A5A)
        lanes[wi] = bytes(a ^ b for a, b in zip(lanes[wi], st))
    vec = list(struct.unpack("<4Q", st[:32])); mat = [0] * 16
    for row in range(4):
        ln = lanes[vec[row] % lanes_n]
        for col in range(4):
            o = col * 8
            a = struct.unpack("<Q", ln[o:o+8])[0]; b = struct.unpack("<Q", ln[o+32:o+40])[0]
            mat[row*4+col] = a ^ rotl(b, 13)
    M128 = (1 << 128) - 1
    for r in range(comp_rounds):
        nv = [0] * 4
        for row in range(4):
            acc = (r * 0x9E3779B97F4A7C15) & M128
            for col in range(4):
                prod = ((mat[row*4+col] | 1) * vec[col]) & M128
                acc = (acc + (prod ^ (prod >> 64))) & M128
            nv[row] = rotl(acc & M64, (row*13+7) & 63) ^ (acc >> 64)
        for i in range(4): mat[i*4+i] = (mat[i*4+i] + nv[(i+1) & 3]) & M64
        vec = nv
    folded = st + b"".join(u64(x) for x in vec)
    return hash_parts(b"meridian/pow/hybrid/final/v1", [folded, commit, u64(nonce)])
