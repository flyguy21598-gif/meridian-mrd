package verifier

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type RustVectors struct {
	Hash []struct {
		Domain string `json:"domain"`
		Data   string `json:"data"`
		Hash   string `json:"hash"`
		Parts  string `json:"parts"`
		Xof100 string `json:"xof100"`
	} `json:"hash"`
	Merkle []struct {
		N    int    `json:"n"`
		Root string `json:"root"`
	} `json:"merkle"`
	Targets []struct {
		Bits      uint32 `json:"bits"`
		Target    string `json:"target"`
		Roundtrip uint32 `json:"roundtrip"`
		Work      string `json:"work"`
	} `json:"targets"`
	LWMA []struct {
		ID       string      `json:"id"`
		Hist     [][2]uint64 `json:"hist"`
		Spacing  uint64      `json:"spacing"`
		Window   int         `json:"window"`
		MaxBits  uint32      `json:"max_bits"`
		NextBits uint32      `json:"next_bits"`
	} `json:"lwma"`
	Subsidy []struct {
		Height  uint64 `json:"height"`
		Fees    uint64 `json:"fees"`
		Subsidy uint64 `json:"subsidy"`
	} `json:"subsidy"`
	Pow struct {
		Seed          string `json:"seed"`
		DagKiB        int    `json:"dag_kib"`
		Commit        string `json:"commit"`
		ScratchLanes  int    `json:"scratch_lanes"`
		MemoryRounds  int    `json:"memory_rounds"`
		ComputeRounds int    `json:"compute_rounds"`
		Digests       []struct {
			Nonce  uint64 `json:"nonce"`
			Digest string `json:"digest"`
		} `json:"digests"`
	} `json:"pow"`
}

func TestGoConsensusParityWithRustVectors(t *testing.T) {
	// 1. Official BLAKE3 empty-input vector
	if got := hex.EncodeToString(Blake3XOF(nil, 32)); got != "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" {
		t.Fatalf("BLAKE3 empty vector mismatch: %s", got)
	}

	raw, err := os.ReadFile("../../artifacts/differential/postfix_rust_vectors.json")
	if err != nil {
		t.Fatalf("read rust vectors: %v", err)
	}
	var v RustVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	for _, h := range v.Hash {
		data, _ := hex.DecodeString(h.Data)
		hd := HashDomain(h.Domain, data)
		if hex.EncodeToString(hd[:]) != h.Hash {
			t.Fatalf("hash_domain mismatch for %s", h.Domain)
		}
		hp := HashDomainParts(h.Domain, data, []byte("zz"))
		if hex.EncodeToString(hp[:]) != h.Parts {
			t.Fatalf("hash_domain_parts mismatch for %s", h.Domain)
		}
		if hex.EncodeToString(XofDomain(h.Domain, data, 100)) != h.Xof100 {
			t.Fatalf("xof_domain mismatch for %s", h.Domain)
		}
	}

	for _, m := range v.Merkle {
		items := make([][32]byte, m.N)
		for i := 0; i < m.N; i++ {
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], uint64(i))
			items[i] = HashDomain("test/item", b[:])
		}
		root := ComputeMerkleRoot(items)
		if hex.EncodeToString(root[:]) != m.Root {
			t.Fatalf("merkle mismatch n=%d", m.N)
		}
	}

	for _, tg := range v.Targets {
		if got := BlockWorkExact(tg.Bits).String(); got != tg.Work {
			t.Fatalf("block_work mismatch bits=0x%08x: go=%s rust=%s", tg.Bits, got, tg.Work)
		}
	}

	for _, c := range v.LWMA {
		if got := ComputeNextBitsLWMA(c.Hist, c.Spacing, c.Window, c.MaxBits); got != c.NextBits {
			t.Fatalf("LWMA mismatch %s: go=0x%08x rust=0x%08x", c.ID, got, c.NextBits)
		}
	}

	for _, s := range v.Subsidy {
		if got := ConsensusBlockSubsidy(s.Height, s.Fees); got != s.Subsidy {
			t.Fatalf("subsidy mismatch h=%d fees=%d: go=%d rust=%d", s.Height, s.Fees, got, s.Subsidy)
		}
	}

	var seed, commit [32]byte
	sb, _ := hex.DecodeString(v.Pow.Seed)
	cb, _ := hex.DecodeString(v.Pow.Commit)
	copy(seed[:], sb)
	copy(commit[:], cb)
	dag := GenerateDag(seed, v.Pow.DagKiB)
	for _, d := range v.Pow.Digests {
		got := EvalHybrid(commit, d.Nonce, dag, v.Pow.ScratchLanes, v.Pow.MemoryRounds, v.Pow.ComputeRounds)
		if hex.EncodeToString(got[:]) != d.Digest {
			t.Fatalf("mrd-hybrid mismatch nonce=%d: go=%x rust=%s", d.Nonce, got, d.Digest)
		}
	}
}
