package verifier

import (
	"encoding/binary"
	"math/bits"
)

var b3IV = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

var b3Perm = [16]int{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}

const (
	flagChunkStart = 1
	flagChunkEnd   = 2
	flagParent     = 4
	flagRoot       = 8
)

func g(s *[16]uint32, a, b, c, d int, mx, my uint32) {
	s[a] = s[a] + s[b] + mx
	s[d] = bits.RotateLeft32(s[d]^s[a], -16)
	s[c] = s[c] + s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], -12)
	s[a] = s[a] + s[b] + my
	s[d] = bits.RotateLeft32(s[d]^s[a], -8)
	s[c] = s[c] + s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], -7)
}

func b3Compress(cv [8]uint32, block [16]uint32, counter uint64, blockLen, flags uint32) [16]uint32 {
	s := [16]uint32{
		cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
		b3IV[0], b3IV[1], b3IV[2], b3IV[3],
		uint32(counter), uint32(counter >> 32), blockLen, flags,
	}
	m := block
	for r := 0; r < 7; r++ {
		g(&s, 0, 4, 8, 12, m[0], m[1])
		g(&s, 1, 5, 9, 13, m[2], m[3])
		g(&s, 2, 6, 10, 14, m[4], m[5])
		g(&s, 3, 7, 11, 15, m[6], m[7])
		g(&s, 0, 5, 10, 15, m[8], m[9])
		g(&s, 1, 6, 11, 12, m[10], m[11])
		g(&s, 2, 7, 8, 13, m[12], m[13])
		g(&s, 3, 4, 9, 14, m[14], m[15])
		if r < 6 {
			var nm [16]uint32
			for i := 0; i < 16; i++ {
				nm[i] = m[b3Perm[i]]
			}
			m = nm
		}
	}
	for i := 0; i < 8; i++ {
		s[i] ^= s[i+8]
		s[i+8] ^= cv[i]
	}
	return s
}

func wordsFromBlock(b []byte) [16]uint32 {
	var padded [64]byte
	copy(padded[:], b)
	var w [16]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.LittleEndian.Uint32(padded[i*4 : i*4+4])
	}
	return w
}

type b3Out struct {
	cv       [8]uint32
	bw       [16]uint32
	counter  uint64
	blockLen uint32
	flags    uint32
}

func (o b3Out) chaining() [8]uint32 {
	w := b3Compress(o.cv, o.bw, o.counter, o.blockLen, o.flags)
	var cv [8]uint32
	copy(cv[:], w[:8])
	return cv
}

func (o b3Out) root(n int) []byte {
	out := make([]byte, 0, ((n+63)/64)*64)
	for blk := uint64(0); len(out) < n; blk++ {
		w := b3Compress(o.cv, o.bw, blk, o.blockLen, o.flags|flagRoot)
		for i := 0; i < 16; i++ {
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], w[i])
			out = append(out, b[:]...)
		}
	}
	return out[:n]
}

func chunkOut(chunk []byte, counter uint64) b3Out {
	cv := b3IV
	if len(chunk) == 0 {
		return b3Out{cv: cv, bw: [16]uint32{}, counter: counter, blockLen: 0, flags: flagChunkStart | flagChunkEnd}
	}
	off := 0
	for len(chunk)-off > 64 {
		fl := uint32(0)
		if off == 0 {
			fl = flagChunkStart
		}
		w := b3Compress(cv, wordsFromBlock(chunk[off:off+64]), counter, 64, fl)
		copy(cv[:], w[:8])
		off += 64
	}
	fl := uint32(flagChunkEnd)
	if off == 0 {
		fl |= flagChunkStart
	}
	last := chunk[off:]
	return b3Out{cv: cv, bw: wordsFromBlock(last), counter: counter, blockLen: uint32(len(last)), flags: fl}
}

func parentOut(l, r [8]uint32) b3Out {
	var bw [16]uint32
	copy(bw[:8], l[:])
	copy(bw[8:], r[:])
	return b3Out{cv: b3IV, bw: bw, counter: 0, blockLen: 64, flags: flagParent}
}

// Blake3XOF computes pure-Go BLAKE3 with arbitrary output length n.
func Blake3XOF(data []byte, n int) []byte {
	if len(data) <= 1024 {
		return chunkOut(data, 0).root(n)
	}
	var stack [][8]uint32
	totalChunks := (len(data) + 1023) / 1024
	for i := 0; i < totalChunks-1; i++ {
		cv := chunkOut(data[i*1024:(i+1)*1024], uint64(i)).chaining()
		t := i + 1
		for t&1 == 0 {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			cv = parentOut(top, cv).chaining()
			t >>= 1
		}
		stack = append(stack, cv)
	}
	out := chunkOut(data[(totalChunks-1)*1024:], uint64(totalChunks-1))
	for len(stack) > 0 {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		out = parentOut(top, out.chaining())
	}
	return out.root(n)
}

func HashDomain(domain string, data []byte) [32]byte {
	buf := make([]byte, 4+len(domain)+len(data))
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(domain)))
	copy(buf[4:], domain)
	copy(buf[4+len(domain):], data)
	var out [32]byte
	copy(out[:], Blake3XOF(buf, 32))
	return out
}

func HashDomainParts(domain string, parts ...[]byte) [32]byte {
	total := 4 + len(domain)
	for _, p := range parts {
		total += 8 + len(p)
	}
	buf := make([]byte, 0, total)
	var b4 [4]byte
	binary.LittleEndian.PutUint32(b4[:], uint32(len(domain)))
	buf = append(buf, b4[:]...)
	buf = append(buf, domain...)
	var b8 [8]byte
	for _, p := range parts {
		binary.LittleEndian.PutUint64(b8[:], uint64(len(p)))
		buf = append(buf, b8[:]...)
		buf = append(buf, p...)
	}
	var out [32]byte
	copy(out[:], Blake3XOF(buf, 32))
	return out
}

func XofDomain(domain string, seed []byte, n int) []byte {
	buf := make([]byte, 4+len(domain)+len(seed))
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(domain)))
	copy(buf[4:], domain)
	copy(buf[4+len(domain):], seed)
	return Blake3XOF(buf, n)
}
