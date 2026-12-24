package verifier

import (
	"encoding/binary"
	"math/big"
	"math/bits"
)

func ComputeMerkleRoot(items [][32]byte) [32]byte {
	if len(items) == 0 {
		return HashDomain("meridian/merkle/empty/v1", nil)
	}
	lvl := make([][32]byte, len(items))
	for i, it := range items {
		lvl[i] = HashDomain("meridian/merkle/leaf/v1", it[:])
	}
	for len(lvl) > 1 {
		nxt := make([][32]byte, 0, (len(lvl)+1)/2)
		for i := 0; i < len(lvl); i += 2 {
			if i+1 < len(lvl) {
				var pair [64]byte
				copy(pair[:32], lvl[i][:])
				copy(pair[32:], lvl[i+1][:])
				nxt = append(nxt, HashDomain("meridian/merkle/node/v1", pair[:]))
			} else {
				nxt = append(nxt, HashDomain("meridian/merkle/promote/v1", lvl[i][:]))
			}
		}
		lvl = nxt
	}
	return lvl[0]
}

func BitsToTarget(b uint32) *big.Int {
	exp := int(b >> 24)
	man := b & 0x007FFFFF
	if exp == 0 || man == 0 {
		return big.NewInt(0)
	}
	var t [32]byte
	if exp > 32 {
		for i := range t {
			t[i] = 0xFF
		}
		return new(big.Int).SetBytes(t[:])
	}
	mb := [3]byte{byte(man >> 16), byte(man >> 8), byte(man)}
	if exp <= 3 {
		for i := 0; i < exp; i++ {
			t[32-exp+i] = mb[i]
		}
	} else {
		s := 32 - exp
		for i := 0; i < 3 && s+i < 32; i++ {
			t[s+i] = mb[i]
		}
	}
	return new(big.Int).SetBytes(t[:])
}

func TargetToBits(t *big.Int, maxBits uint32) uint32 {
	if t.Sign() <= 0 {
		return 0
	}
	var b [32]byte
	raw := t.Bytes()
	if len(raw) > 32 {
		return maxBits
	}
	copy(b[32-len(raw):], raw)
	nz := 0
	for nz < 32 && b[nz] == 0 {
		nz++
	}
	if nz == 32 {
		return 0
	}
	exp := 32 - nz
	man := uint32(b[nz]) << 16
	if nz+1 < 32 {
		man |= uint32(b[nz+1]) << 8
	}
	if nz+2 < 32 {
		man |= uint32(b[nz+2])
	}
	if man&0x00800000 != 0 {
		man >>= 8
		exp++
	}
	if exp > 0x20 {
		return maxBits
	}
	return (uint32(exp) << 24) | (man & 0x007FFFFF)
}

func BlockWorkExact(b uint32) *big.Int {
	t := BitsToTarget(b)
	if t.Sign() == 0 {
		return big.NewInt(0)
	}
	two256 := new(big.Int).Lsh(big.NewInt(1), 256)
	den := new(big.Int).Add(t, big.NewInt(1))
	w := new(big.Int).Div(two256, den)
	maxU128 := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	if w.Cmp(maxU128) > 0 {
		return maxU128
	}
	return w
}

func ComputeNextBitsLWMA(hist [][2]uint64, spacing uint64, window int, maxBits uint32) uint32 {
	if len(hist) < 3 {
		if len(hist) == 0 {
			return 0x1f0fffff
		}
		return uint32(hist[len(hist)-1][1])
	}
	n := len(hist) - 1
	if n > window {
		n = window
	}
	sl := hist[len(hist)-(n+1):]
	if spacing < 1 {
		spacing = 1
	}
	var wst, wsum uint64
	tsum := big.NewInt(0)
	for i := 1; i <= n; i++ {
		var dt uint64
		if sl[i][0] > sl[i-1][0] {
			dt = sl[i][0] - sl[i-1][0]
		}
		if dt < 1 {
			dt = 1
		}
		if dt > 6*spacing {
			dt = 6 * spacing
		}
		wst += uint64(i) * dt
		wsum += uint64(i)
		tsum.Add(tsum, BitsToTarget(uint32(sl[i][1])))
	}
	avg := new(big.Int).Div(tsum, big.NewInt(int64(n)))
	expW := wsum * spacing
	num := wst
	if num < expW/2 {
		num = expW / 2
	}
	if num > expW*2 {
		num = expW * 2
	}
	nt := new(big.Int).Mul(avg, new(big.Int).SetUint64(num))
	nt.Div(nt, new(big.Int).SetUint64(expW))
	maxT := BitsToTarget(maxBits)
	if nt.Cmp(maxT) > 0 {
		nt = maxT
	}
	if nt.Sign() == 0 {
		nt = big.NewInt(1)
	}
	return TargetToBits(nt, maxBits)
}

func ConsensusBlockSubsidy(height, avgFees uint64) uint64 {
	if height == 0 {
		return 0
	}
	epoch := (height - 1) / 262800
	var p1 uint64
	if epoch <= 200 {
		s := uint64(50 * 100_000_000)
		for e := uint64(0); e < epoch; e++ {
			s = (s * 92) / 100
			if s == 0 {
				break
			}
		}
		p1 = s
	}
	const minTail = 50_000_000
	const maxTail = 200_000_000
	const tgtFee = 150_000_000
	var tail uint64
	if avgFees >= tgtFee {
		tail = minTail
	} else {
		red := (uint64(maxTail-minTail) * avgFees) / tgtFee
		tail = maxTail - red
	}
	if p1 > tail {
		return p1
	}
	return tail
}

func GenerateDag(seed [32]byte, sizeKiB int) [][64]byte {
	if sizeKiB < 64 {
		sizeKiB = 64
	}
	n := sizeKiB * 1024 / 64
	nodes := make([][64]byte, n)
	boot := XofDomain("meridian/pow/dag-bootstrap/v1", seed[:], 256)
	for i := 0; i < 4; i++ {
		copy(nodes[i][:], boot[i*64:(i+1)*64])
	}
	for i := 4; i < n; i++ {
		prev := nodes[i-1]
		ia := binary.LittleEndian.Uint64(prev[0:8]) % uint64(i)
		ib := binary.LittleEndian.Uint64(prev[8:16]) % uint64(i)
		na, nb := nodes[ia], nodes[ib]
		var mixed [64]byte
		for k := 0; k < 8; k++ {
			o := k * 8
			p := binary.LittleEndian.Uint64(prev[o : o+8])
			a := binary.LittleEndian.Uint64(na[o : o+8])
			b := binary.LittleEndian.Uint64(nb[o : o+8])
			v := (p+bits.RotateLeft64(a, (k*7+5)&63))*0x9E3779B97F4A7C15 ^
				bits.RotateLeft64(b, -((k*11+3)&63)) ^
				(uint64(i) * 0xBF58476D1CE4E5B9)
			binary.LittleEndian.PutUint64(mixed[o:o+8], v)
		}
		if i&15 == 0 {
			copy(mixed[:], Blake3XOF(mixed[:], 64))
		}
		nodes[i] = mixed
	}
	return nodes
}

func mixState64(st *[64]byte, lane *[64]byte, step uint64) {
	var s, l [8]uint64
	for i := 0; i < 8; i++ {
		o := i * 8
		s[i] = binary.LittleEndian.Uint64(st[o : o+8])
		l[i] = binary.LittleEndian.Uint64(lane[o : o+8])
	}
	for i := 0; i < 8; i++ {
		nxt := s[(i+1)&7]
		s[i] = s[i] + l[i] + step*0x9E3779B97F4A7C15
		s[i] ^= bits.RotateLeft64(nxt, (i*9+7)&63)
		s[i] *= 0xD6E8FEB86659FD93
		s[i] ^= s[i] >> 32
	}
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint64(st[i*8:i*8+8], s[i])
	}
}

func EvalHybrid(commit [32]byte, nonce uint64, dag [][64]byte, scratchLanes, memRounds, compRounds int) [32]byte {
	if scratchLanes < 16 {
		scratchLanes = 16
	}
	var seedIn [40]byte
	copy(seedIn[:32], commit[:])
	binary.LittleEndian.PutUint64(seedIn[32:], nonce)
	var st [64]byte
	copy(st[:], XofDomain("meridian/pow/hybrid/init/v1", seedIn[:], 64))
	lanes := make([][64]byte, scratchLanes)
	lanes[0] = st
	dagLen := uint64(len(dag))
	for i := 1; i < scratchLanes; i++ {
		di := binary.LittleEndian.Uint64(st[0:8]) % dagLen
		mixState64(&st, &dag[di], uint64(i))
		lanes[i] = st
	}
	for r := 0; r < memRounds; r++ {
		di := binary.LittleEndian.Uint64(st[0:8]) % dagLen
		ri := binary.LittleEndian.Uint64(st[8:16]) % uint64(scratchLanes)
		wi := binary.LittleEndian.Uint64(st[16:24]) % uint64(scratchLanes)
		rl := lanes[ri]
		mixState64(&st, &dag[di], uint64(r))
		mixState64(&st, &rl, uint64(r)^0xA5A55A5A)
		for b := 0; b < 64; b++ {
			lanes[wi][b] ^= st[b]
		}
	}
	var mat [16]uint64
	var vec [4]uint64
	for i := 0; i < 4; i++ {
		vec[i] = binary.LittleEndian.Uint64(st[i*8 : i*8+8])
	}
	for row := 0; row < 4; row++ {
		ln := lanes[vec[row]%uint64(scratchLanes)]
		for col := 0; col < 4; col++ {
			o := col * 8
			a := binary.LittleEndian.Uint64(ln[o : o+8])
			b := binary.LittleEndian.Uint64(ln[o+32 : o+40])
			mat[row*4+col] = a ^ bits.RotateLeft64(b, 13)
		}
	}
	for r := 0; r < compRounds; r++ {
		var nv [4]uint64
		for row := 0; row < 4; row++ {
			hi, lo := bits.Mul64(uint64(r), 0x9E3779B97F4A7C15)
			for col := 0; col < 4; col++ {
				m := mat[row*4+col] | 1
				phi, plo := bits.Mul64(m, vec[col])
				// prod ^ (prod >> 64): low ^= phi, high ^= 0
				xlo := plo ^ phi
				var c uint64
				lo, c = bits.Add64(lo, xlo, 0)
				hi, _ = bits.Add64(hi, phi, c)
			}
			nv[row] = bits.RotateLeft64(lo, (row*13+7)&63) ^ hi
		}
		for i := 0; i < 4; i++ {
			mat[i*4+i] += nv[(i+1)&3]
		}
		vec = nv
	}
	var folded [96]byte
	copy(folded[:64], st[:])
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(folded[64+i*8:64+(i+1)*8], vec[i])
	}
	var nb [8]byte
	binary.LittleEndian.PutUint64(nb[:], nonce)
	return HashDomainParts("meridian/pow/hybrid/final/v1", folded[:], commit[:], nb[:])
}
