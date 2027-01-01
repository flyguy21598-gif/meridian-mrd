package verifier

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type ReplayIndex struct {
	Cases []struct {
		Case string `json:"case"`
	} `json:"cases"`
}

type ReplayOutcome struct {
	Nodes []struct {
		TipHash                 string `json:"tip_hash"`
		CumWork                 string `json:"cum_work"`
		TotalSupplyArcs         uint64 `json:"total_supply_arcs"`
		UtxoDigest              string `json:"utxo_digest_sha256"`
		ReservoirBalanceArcs    uint64 `json:"reservoir_balance_arcs"`
		CumulativeSubsidiesArcs uint64 `json:"cumulative_subsidies_arcs"`
	} `json:"nodes"`
}

type BlockJSON struct {
	Header       BlockHeaderJSON   `json:"header"`
	Transactions []TransactionJSON `json:"transactions"`
}

type BlockHeaderJSON struct {
	Version     uint32 `json:"version"`
	Height      uint64 `json:"height"`
	PrevHash    string `json:"prev_hash"`
	MerkleRoot  string `json:"merkle_root"`
	WitnessRoot string `json:"witness_root"`
	Timestamp   uint64 `json:"timestamp"`
	Bits        uint32 `json:"bits"`
	Nonce       uint64 `json:"nonce"`
	PowAlgo     uint8  `json:"pow_algo"`
	AuxProofHex string `json:"aux_proof_hex"`
}

type OutPointJSON struct {
	TxID string `json:"txid"`
	Vout uint32 `json:"vout"`
}

type TxInputJSON struct {
	Prevout  OutPointJSON `json:"prevout"`
	Sequence uint32       `json:"sequence"`
}

type TxOutputJSON struct {
	Amount    uint64 `json:"amount"`
	Recipient string `json:"recipient"`
}

type CoinbaseWitnessJSON struct {
	Height     uint64 `json:"height"`
	ExtraNonce uint64 `json:"extra_nonce"`
	Memo       string `json:"memo"`
}

type WitnessEnvelopeJSON struct {
	Coinbase *CoinbaseWitnessJSON `json:"Coinbase,omitempty"`
}

type TransactionJSON struct {
	Version   uint32                `json:"version"`
	ChainID   uint32                `json:"chain_id"`
	Inputs    []TxInputJSON         `json:"inputs"`
	Outputs   []TxOutputJSON        `json:"outputs"`
	LockTime  uint64                `json:"lock_time"`
	Witnesses []WitnessEnvelopeJSON `json:"witnesses"`
}

type utxoKey struct {
	txid string
	vout uint32
}

type utxoEntry struct {
	txid       string
	vout       uint32
	amount     uint64
	recipient  string
	height     uint64
	isCoinbase bool
}

func appendU32LE(b []byte, v uint32) []byte {
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], v)
	return append(b, tmp[:]...)
}

func appendU64LE(b []byte, v uint64) []byte {
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], v)
	return append(b, tmp[:]...)
}

func serializeTxBase(tx *TransactionJSON) ([]byte, error) {
	buf := make([]byte, 0, 128)
	buf = appendU32LE(buf, tx.Version)
	buf = appendU32LE(buf, tx.ChainID)
	buf = appendU32LE(buf, uint32(len(tx.Inputs)))
	for _, inp := range tx.Inputs {
		raw, err := hex.DecodeString(inp.Prevout.TxID)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("invalid prevout txid %q", inp.Prevout.TxID)
		}
		buf = append(buf, raw...)
		buf = appendU32LE(buf, inp.Prevout.Vout)
		buf = appendU32LE(buf, inp.Sequence)
	}
	buf = appendU32LE(buf, uint32(len(tx.Outputs)))
	for _, o := range tx.Outputs {
		buf = appendU64LE(buf, o.Amount)
		buf = appendU32LE(buf, uint32(len(o.Recipient)))
		buf = append(buf, []byte(o.Recipient)...)
	}
	buf = appendU64LE(buf, tx.LockTime)
	if len(tx.Inputs) == 0 && len(tx.Witnesses) > 0 && tx.Witnesses[0].Coinbase != nil {
		cb := tx.Witnesses[0].Coinbase
		buf = appendU64LE(buf, cb.Height)
		buf = appendU64LE(buf, cb.ExtraNonce)
		buf = appendU32LE(buf, uint32(len(cb.Memo)))
		buf = append(buf, []byte(cb.Memo)...)
	}
	return buf, nil
}

func computeTxID(tx *TransactionJSON) ([32]byte, error) {
	base, err := serializeTxBase(tx)
	if err != nil {
		return [32]byte{}, err
	}
	return HashDomain("meridian/tx/v1", base), nil
}

func computeHeaderHash(h *BlockHeaderJSON) (string, error) {
	prev, err := hex.DecodeString(h.PrevHash)
	if err != nil || len(prev) != 32 {
		return "", fmt.Errorf("invalid prev_hash")
	}
	mr, err := hex.DecodeString(h.MerkleRoot)
	if err != nil || len(mr) != 32 {
		return "", fmt.Errorf("invalid merkle_root")
	}
	wr, err := hex.DecodeString(h.WitnessRoot)
	if err != nil || len(wr) != 32 {
		return "", fmt.Errorf("invalid witness_root")
	}
	body := make([]byte, 0, 128)
	body = appendU32LE(body, h.Version)
	body = appendU64LE(body, h.Height)
	body = append(body, prev...)
	body = append(body, mr...)
	body = append(body, wr...)
	body = appendU64LE(body, h.Timestamp)
	body = appendU32LE(body, h.Bits)
	body = append(body, h.PowAlgo)
	commit := HashDomain("meridian/header/pow-commit/v1", body)
	var nonceBytes [8]byte
	binary.LittleEndian.PutUint64(nonceBytes[:], h.Nonce)
	full := HashDomainParts("meridian/header/hash/v1", commit[:], nonceBytes[:], []byte(h.AuxProofHex))
	return hex.EncodeToString(full[:]), nil
}

func addU64(a, b uint64) (uint64, error) {
	if a > ^uint64(0)-b {
		return 0, fmt.Errorf("uint64 overflow: %d + %d", a, b)
	}
	return a + b, nil
}

type MIP0005Config struct {
	Enabled           bool
	ActivationHeight  uint64
	ImmediateShareBps uint64
	DripDivisor       uint64
}

// replayChainStrict validates Merkle roots, coinbase outputs, UTXO existence/maturity,
// per-tx value conservation, overflow safety, and exact per-block coinbase subsidy + fee bounds
// using a sliding trailing fee window (matching Rust's trailing_avg_fees), with MIP-0005 disabled.
func replayChainStrict(chain []BlockJSON, coinbaseMaturity uint64, hrpPrefix string) (utxoDigest string, totalSupply uint64, subsidyBound uint64, err error) {
	dig, sup, bound, resv, err := replayChainStrictWithMIP0005(chain, coinbaseMaturity, hrpPrefix, MIP0005Config{Enabled: false})
	if err == nil && resv != 0 {
		return "", 0, 0, fmt.Errorf("unexpected non-zero reservoir %d with MIP-0005 disabled", resv)
	}
	return dig, sup, bound, err
}

func replayChainStrictWithMIP0005(
	chain []BlockJSON,
	coinbaseMaturity uint64,
	hrpPrefix string,
	mip MIP0005Config,
) (utxoDigest string, totalSupply uint64, subsidyBound uint64, reservoirBalance uint64, err error) {
	const defaultFeeWindow = 30
	utxos := make(map[utxoKey]utxoEntry)
	feeHistory := make([]uint64, 0, defaultFeeWindow)
	resv := new(big.Int)
	for _, b := range chain {
		h := b.Header.Height
		if len(b.Transactions) == 0 {
			return "", 0, 0, 0, fmt.Errorf("block %d has no transactions", h)
		}
		txids := make([][32]byte, len(b.Transactions))
		for i := range b.Transactions {
			id, err := computeTxID(&b.Transactions[i])
			if err != nil {
				return "", 0, 0, 0, err
			}
			txids[i] = id
		}
		mr := ComputeMerkleRoot(txids)
		if hex.EncodeToString(mr[:]) != b.Header.MerkleRoot {
			return "", 0, 0, 0, fmt.Errorf("block %d merkle root mismatch", h)
		}

		var avgFees uint64
		if len(feeHistory) > 0 {
			start := 0
			if len(feeHistory) > defaultFeeWindow {
				start = len(feeHistory) - defaultFeeWindow
			}
			window := feeHistory[start:]
			sum := new(big.Int)
			for _, f := range window {
				sum.Add(sum, new(big.Int).SetUint64(f))
			}
			sum.Div(sum, big.NewInt(int64(len(window))))
			avgFees = sum.Uint64()
		}
		subsidy := ConsensusBlockSubsidy(h, avgFees)
		subsidyBound, err = addU64(subsidyBound, subsidy)
		if err != nil {
			return "", 0, 0, 0, err
		}

		cb := &b.Transactions[0]
		if len(cb.Inputs) != 0 || len(cb.Witnesses) != 1 || cb.Witnesses[0].Coinbase == nil {
			return "", 0, 0, 0, fmt.Errorf("block %d tx 0 is not valid coinbase", h)
		}
		if cb.Witnesses[0].Coinbase.Height != h {
			return "", 0, 0, 0, fmt.Errorf("block %d coinbase height mismatch", h)
		}
		var cbOut uint64
		for _, o := range cb.Outputs {
			if o.Amount == 0 {
				return "", 0, 0, 0, fmt.Errorf("block %d zero-value coinbase output", h)
			}
			if !strings.HasPrefix(o.Recipient, hrpPrefix) {
				return "", 0, 0, 0, fmt.Errorf("block %d wrong-network coinbase recipient %s", h, o.Recipient)
			}
			cbOut, err = addU64(cbOut, o.Amount)
			if err != nil {
				return "", 0, 0, 0, err
			}
		}

		var blockFees uint64
		for ti := range b.Transactions {
			tx := &b.Transactions[ti]
			tidHex := hex.EncodeToString(txids[ti][:])
			if ti > 0 {
				if len(tx.Inputs) == 0 || len(tx.Outputs) == 0 {
					return "", 0, 0, 0, fmt.Errorf("block %d tx %d empty inputs/outputs", h, ti)
				}
				var inSum uint64
				for _, inp := range tx.Inputs {
					k := utxoKey{txid: inp.Prevout.TxID, vout: inp.Prevout.Vout}
					prev, ok := utxos[k]
					if !ok {
						return "", 0, 0, 0, fmt.Errorf("block %d tx %d missing or double-spent input %s:%d", h, ti, k.txid, k.vout)
					}
					if prev.isCoinbase && h < prev.height+coinbaseMaturity {
						return "", 0, 0, 0, fmt.Errorf("block %d tx %d immature coinbase spend (created at %d)", h, ti, prev.height)
					}
					delete(utxos, k)
					inSum, err = addU64(inSum, prev.amount)
					if err != nil {
						return "", 0, 0, 0, err
					}
				}
				var outSum uint64
				for _, o := range tx.Outputs {
					if o.Amount == 0 {
						return "", 0, 0, 0, fmt.Errorf("block %d tx %d zero-value output", h, ti)
					}
					if !strings.HasPrefix(o.Recipient, hrpPrefix) {
						return "", 0, 0, 0, fmt.Errorf("block %d tx %d wrong-network recipient %s", h, ti, o.Recipient)
					}
					outSum, err = addU64(outSum, o.Amount)
					if err != nil {
						return "", 0, 0, 0, err
					}
				}
				if inSum < outSum {
					return "", 0, 0, 0, fmt.Errorf("block %d tx %d inputs %d < outputs %d", h, ti, inSum, outSum)
				}
				blockFees, err = addU64(blockFees, inSum-outSum)
				if err != nil {
					return "", 0, 0, 0, err
				}
			}
			for vo, o := range tx.Outputs {
				k := utxoKey{txid: tidHex, vout: uint32(vo)}
				utxos[k] = utxoEntry{
					txid:       tidHex,
					vout:       uint32(vo),
					amount:     o.Amount,
					recipient:  o.Recipient,
					height:     h,
					isCoinbase: ti == 0,
				}
			}
		}

		var maxAllowed uint64
		if mip.Enabled && h >= mip.ActivationHeight {
			if mip.DripDivisor == 0 || mip.ImmediateShareBps > 10000 {
				return "", 0, 0, 0, fmt.Errorf("invalid MIP-0005 config: bps=%d div=%d", mip.ImmediateShareBps, mip.DripDivisor)
			}
			feesBig := new(big.Int).SetUint64(blockFees)
			immBig := new(big.Int).Mul(feesBig, new(big.Int).SetUint64(mip.ImmediateShareBps))
			immBig.Div(immBig, big.NewInt(10000))
			depBig := new(big.Int).Sub(feesBig, immBig)
			poolBig := new(big.Int).Add(resv, depBig)
			dripBig := new(big.Int).Div(poolBig, new(big.Int).SetUint64(mip.DripDivisor))
			resv = new(big.Int).Sub(poolBig, dripBig)

			if !immBig.IsUint64() || !dripBig.IsUint64() {
				return "", 0, 0, 0, fmt.Errorf("block %d MIP-0005 payout overflow", h)
			}
			var tmp uint64
			tmp, err = addU64(subsidy, immBig.Uint64())
			if err != nil {
				return "", 0, 0, 0, err
			}
			maxAllowed, err = addU64(tmp, dripBig.Uint64())
			if err != nil {
				return "", 0, 0, 0, err
			}
		} else {
			maxAllowed, err = addU64(subsidy, blockFees)
			if err != nil {
				return "", 0, 0, 0, err
			}
		}
		if cbOut > maxAllowed {
			return "", 0, 0, 0, fmt.Errorf("block %d coinbase inflation: %d > %d", h, cbOut, maxAllowed)
		}
		feeHistory = append(feeHistory, blockFees)
	}

	if !resv.IsUint64() {
		return "", 0, 0, 0, fmt.Errorf("reservoir balance overflow uint64: %s", resv.String())
	}
	reservoirBalance = resv.Uint64()

	entries := make([]utxoEntry, 0, len(utxos))
	for _, e := range utxos {
		entries = append(entries, e)
		totalSupply += e.amount
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].txid != entries[j].txid {
			return entries[i].txid < entries[j].txid
		}
		return entries[i].vout < entries[j].vout
	})

	rows := make([][]any, len(entries))
	for i, e := range entries {
		rows[i] = []any{e.txid, e.vout, e.amount, e.recipient, e.height, e.isCoinbase}
	}
	canonicalJSON, err := json.Marshal(rows)
	if err != nil {
		return "", 0, 0, 0, err
	}
	sum := sha256.Sum256(canonicalJSON)
	return hex.EncodeToString(sum[:]), totalSupply, subsidyBound, reservoirBalance, nil
}

type ArchiveMetaJSON struct {
	Scenario                 string  `json:"scenario"`
	Seed                     uint64  `json:"seed"`
	NumNodes                 int     `json:"num_nodes"`
	Preset                   string  `json:"preset"`
	CoinbaseMaturity         uint64  `json:"coinbase_maturity"`
	AddressHrp               string  `json:"address_hrp"`
	GenesisBits              uint32  `json:"genesis_bits"`
	MIP0005ActivationHeight  *uint64 `json:"mip0005_activation_height,omitempty"`
	MIP0005ImmediateShareBps uint64  `json:"mip0005_immediate_share_bps,omitempty"`
	MIP0005DripDivisor       uint64  `json:"mip0005_drip_divisor,omitempty"`
}

func resolveHeaviestChain(t *testing.T, caseName string, blocks []BlockJSON, genesisBits uint32) (bestHash string, bestWork *big.Int, chain []BlockJSON) {
	t.Helper()
	byHash := make(map[string]BlockJSON, len(blocks))
	var genHash string
	for _, b := range blocks {
		bh, err := computeHeaderHash(&b.Header)
		if err != nil {
			t.Fatalf("%s: header hash: %v", caseName, err)
		}
		byHash[bh] = b
		if b.Header.Height == 1 {
			if genHash == "" {
				genHash = b.Header.PrevHash
			} else if genHash != b.Header.PrevHash {
				t.Fatalf("%s: multiple genesis hashes", caseName)
			}
		}
	}

	work := map[string]*big.Int{genHash: BlockWorkExact(genesisBits)}
	for changed := true; changed; {
		changed = false
		for bh, b := range byHash {
			if _, ok := work[bh]; ok {
				continue
			}
			if pw, ok := work[b.Header.PrevHash]; ok {
				work[bh] = new(big.Int).Add(pw, BlockWorkExact(b.Header.Bits))
				changed = true
			}
		}
	}

	bestHash = genHash
	for bh, w := range work {
		if w.Cmp(work[bestHash]) > 0 {
			bestHash = bh
		}
	}

	for cur := bestHash; cur != genHash; cur = byHash[cur].Header.PrevHash {
		chain = append(chain, byHash[cur])
	}
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	return bestHash, work[bestHash], chain
}

func TestGoFullUtxoReplayParityAcrossAll24Archives(t *testing.T) {
	replayDir := filepath.Join("..", "..", "artifacts", "replay")
	idxRaw, err := os.ReadFile(filepath.Join(replayDir, "replay_index.json"))
	if err != nil {
		t.Fatalf("read replay_index.json: %v", err)
	}
	var idx ReplayIndex
	if err := json.Unmarshal(idxRaw, &idx); err != nil {
		t.Fatalf("unmarshal replay_index.json: %v", err)
	}
	if len(idx.Cases) != 24 {
		t.Fatalf("expected 24 replay archives, got %d", len(idx.Cases))
	}

	for _, c := range idx.Cases {
		cdir := filepath.Join(replayDir, c.Case)
		metaRaw, err := os.ReadFile(filepath.Join(cdir, "meta.json"))
		if err != nil {
			t.Fatalf("%s: read meta.json: %v", c.Case, err)
		}
		var meta ArchiveMetaJSON
		if err := json.Unmarshal(metaRaw, &meta); err != nil {
			t.Fatalf("%s: unmarshal meta.json: %v", c.Case, err)
		}
		if meta.CoinbaseMaturity == 0 || meta.AddressHrp == "" || meta.GenesisBits == 0 {
			t.Fatalf("%s: meta.json missing required consensus params (maturity=%d hrp=%q bits=0x%x)",
				c.Case, meta.CoinbaseMaturity, meta.AddressHrp, meta.GenesisBits)
		}
		if meta.MIP0005ActivationHeight != nil {
			t.Fatalf("%s: historical archive must keep MIP-0005 disabled", c.Case)
		}

		blkRaw, err := os.ReadFile(filepath.Join(cdir, "blocks.json"))
		if err != nil {
			t.Fatalf("%s: read blocks.json: %v", c.Case, err)
		}
		outRaw, err := os.ReadFile(filepath.Join(cdir, "outcome.json"))
		if err != nil {
			t.Fatalf("%s: read outcome.json: %v", c.Case, err)
		}
		var blocks []BlockJSON
		if err := json.Unmarshal(blkRaw, &blocks); err != nil {
			t.Fatalf("%s: unmarshal blocks: %v", c.Case, err)
		}
		var outcome ReplayOutcome
		if err := json.Unmarshal(outRaw, &outcome); err != nil {
			t.Fatalf("%s: unmarshal outcome: %v", c.Case, err)
		}

		bestHash, bestWork, chain := resolveHeaviestChain(t, c.Case, blocks, meta.GenesisBits)
		digest, supply, bound, resv, err := replayChainStrictWithMIP0005(
			chain, meta.CoinbaseMaturity, meta.AddressHrp+"1", MIP0005Config{Enabled: false},
		)
		if err != nil {
			t.Fatalf("%s: strict UTXO replay failed: %v", c.Case, err)
		}

		rust := outcome.Nodes[0]
		if bestHash != rust.TipHash {
			t.Fatalf("%s: tip mismatch go=%s rust=%s", c.Case, bestHash, rust.TipHash)
		}
		if bestWork.String() != rust.CumWork {
			t.Fatalf("%s: work mismatch go=%s rust=%s", c.Case, bestWork.String(), rust.CumWork)
		}
		if supply != rust.TotalSupplyArcs || supply > bound {
			t.Fatalf("%s: supply mismatch go=%d rust=%d bound=%d", c.Case, supply, rust.TotalSupplyArcs, bound)
		}
		if resv != 0 {
			t.Fatalf("%s: historical reservoir must be 0, got %d", c.Case, resv)
		}
		if digest != rust.UtxoDigest {
			t.Fatalf("%s: utxo digest mismatch go=%s rust=%s", c.Case, digest, rust.UtxoDigest)
		}
	}
}

func TestGoMIP0005ActivatedReplayParityAndNegativeControls(t *testing.T) {
	replayDir := filepath.Join("..", "..", "artifacts", "replay_mip0005")
	idxRaw, err := os.ReadFile(filepath.Join(replayDir, "replay_index.json"))
	if err != nil {
		t.Fatalf("read replay_mip0005/replay_index.json: %v", err)
	}
	var idx ReplayIndex
	if err := json.Unmarshal(idxRaw, &idx); err != nil {
		t.Fatalf("unmarshal replay_index.json: %v", err)
	}
	if len(idx.Cases) == 0 {
		t.Fatal("expected at least 1 MIP-0005 activated replay archive")
	}

	for _, c := range idx.Cases {
		cdir := filepath.Join(replayDir, c.Case)
		metaRaw, err := os.ReadFile(filepath.Join(cdir, "meta.json"))
		if err != nil {
			t.Fatalf("%s: read meta.json: %v", c.Case, err)
		}
		var meta ArchiveMetaJSON
		if err := json.Unmarshal(metaRaw, &meta); err != nil {
			t.Fatalf("%s: unmarshal meta.json: %v", c.Case, err)
		}
		if meta.MIP0005ActivationHeight == nil {
			t.Fatalf("%s: expected mip0005_activation_height in meta.json", c.Case)
		}

		blkRaw, err := os.ReadFile(filepath.Join(cdir, "blocks.json"))
		if err != nil {
			t.Fatalf("%s: read blocks.json: %v", c.Case, err)
		}
		outRaw, err := os.ReadFile(filepath.Join(cdir, "outcome.json"))
		if err != nil {
			t.Fatalf("%s: read outcome.json: %v", c.Case, err)
		}
		var blocks []BlockJSON
		if err := json.Unmarshal(blkRaw, &blocks); err != nil {
			t.Fatalf("%s: unmarshal blocks: %v", c.Case, err)
		}
		var outcome ReplayOutcome
		if err := json.Unmarshal(outRaw, &outcome); err != nil {
			t.Fatalf("%s: unmarshal outcome: %v", c.Case, err)
		}

		bestHash, bestWork, chain := resolveHeaviestChain(t, c.Case, blocks, meta.GenesisBits)
		mipCfg := MIP0005Config{
			Enabled:           true,
			ActivationHeight:  *meta.MIP0005ActivationHeight,
			ImmediateShareBps: meta.MIP0005ImmediateShareBps,
			DripDivisor:       meta.MIP0005DripDivisor,
		}
		digest, supply, bound, resv, err := replayChainStrictWithMIP0005(
			chain, meta.CoinbaseMaturity, meta.AddressHrp+"1", mipCfg,
		)
		if err != nil {
			t.Fatalf("%s: strict MIP-0005 replay failed: %v", c.Case, err)
		}

		rust := outcome.Nodes[0]
		if bestHash != rust.TipHash {
			t.Fatalf("%s: tip mismatch go=%s rust=%s", c.Case, bestHash, rust.TipHash)
		}
		if bestWork.String() != rust.CumWork {
			t.Fatalf("%s: work mismatch go=%s rust=%s", c.Case, bestWork.String(), rust.CumWork)
		}
		if supply != rust.TotalSupplyArcs {
			t.Fatalf("%s: supply mismatch go=%d rust=%d", c.Case, supply, rust.TotalSupplyArcs)
		}
		if resv == 0 || resv != rust.ReservoirBalanceArcs {
			t.Fatalf("%s: reservoir mismatch go=%d rust=%d", c.Case, resv, rust.ReservoirBalanceArcs)
		}
		if supply+resv != rust.CumulativeSubsidiesArcs || supply+resv > bound {
			t.Fatalf("%s: conservation failed supply=%d resv=%d cum_sub=%d bound=%d",
				c.Case, supply, resv, rust.CumulativeSubsidiesArcs, bound)
		}
		if digest != rust.UtxoDigest {
			t.Fatalf("%s: utxo digest mismatch go=%s rust=%s", c.Case, digest, rust.UtxoDigest)
		}

		// Negative control: mutating the activation block's coinbase by +1 arc MUST be rejected in Go
		badChain := make([]BlockJSON, len(chain))
		copy(badChain, chain)
		actIdx := int(*meta.MIP0005ActivationHeight) - 1
		badBlk := badChain[actIdx]
		badTxs := make([]TransactionJSON, len(badBlk.Transactions))
		copy(badTxs, badBlk.Transactions)
		badOuts := make([]TxOutputJSON, len(badTxs[0].Outputs))
		copy(badOuts, badTxs[0].Outputs)
		badOuts[0].Amount += 1
		badTxs[0].Outputs = badOuts
		txids := make([][32]byte, len(badTxs))
		for i := range badTxs {
			id, err := computeTxID(&badTxs[i])
			if err != nil {
				t.Fatalf("computeTxID: %v", err)
			}
			txids[i] = id
		}
		mr := ComputeMerkleRoot(txids)
		badBlk.Header.MerkleRoot = hex.EncodeToString(mr[:])
		badBlk.Transactions = badTxs
		badChain[actIdx] = badBlk

		if _, _, _, _, err := replayChainStrictWithMIP0005(badChain, meta.CoinbaseMaturity, meta.AddressHrp+"1", mipCfg); err == nil {
			t.Fatalf("%s: expected +1 arc coinbase violation at activation height %d to fail in Go", c.Case, *meta.MIP0005ActivationHeight)
		}
	}
}

func makeSyntheticBlock(t *testing.T, height uint64, txs []TransactionJSON) BlockJSON {
	t.Helper()
	txids := make([][32]byte, len(txs))
	for i := range txs {
		id, err := computeTxID(&txs[i])
		if err != nil {
			t.Fatalf("txid: %v", err)
		}
		txids[i] = id
	}
	mr := ComputeMerkleRoot(txids)
	return BlockJSON{
		Header: BlockHeaderJSON{
			Version:    0x20000000,
			Height:     height,
			PrevHash:   strings.Repeat("00", 32),
			MerkleRoot: hex.EncodeToString(mr[:]),
		},
		Transactions: txs,
	}
}

func TestGoReplayRejectsInvalidCoinbaseAndDoubleSpend(t *testing.T) {
	goodAddr := "tmrd1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5z9r2e"
	wrongNetAddr := "mrd1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9k2a7w"

	cbTx := func(h uint64, outs []TxOutputJSON) TransactionJSON {
		return TransactionJSON{
			Version:   1,
			ChainID:   0x544d5244,
			Outputs:   outs,
			Witnesses: []WitnessEnvelopeJSON{{Coinbase: &CoinbaseWitnessJSON{Height: h, Memo: "test"}}},
		}
	}

	// 1. Zero-value coinbase output must fail
	bZero := makeSyntheticBlock(t, 1, []TransactionJSON{cbTx(1, []TxOutputJSON{{Amount: 0, Recipient: goodAddr}})})
	if _, _, _, err := replayChainStrict([]BlockJSON{bZero}, 2, "tmrd1"); err == nil {
		t.Fatal("expected zero-value coinbase output to fail")
	}

	// 2. Wrong-network coinbase output must fail
	bNet := makeSyntheticBlock(t, 1, []TransactionJSON{cbTx(1, []TxOutputJSON{{Amount: 1000, Recipient: wrongNetAddr}})})
	if _, _, _, err := replayChainStrict([]BlockJSON{bNet}, 2, "tmrd1"); err == nil {
		t.Fatal("expected wrong-network coinbase output to fail")
	}

	// 3. Coinbase inflation must fail
	over := ConsensusBlockSubsidy(1, 0) + 1
	bInf := makeSyntheticBlock(t, 1, []TransactionJSON{cbTx(1, []TxOutputJSON{{Amount: over, Recipient: goodAddr}})})
	if _, _, _, err := replayChainStrict([]BlockJSON{bInf}, 2, "tmrd1"); err == nil {
		t.Fatal("expected coinbase inflation to fail")
	}

	// 4. Immature coinbase spend at height 2 (maturity=2 requires height >= 3) must fail
	cb1 := cbTx(1, []TxOutputJSON{{Amount: 1000, Recipient: goodAddr}})
	cb1ID, _ := computeTxID(&cb1)
	b1 := makeSyntheticBlock(t, 1, []TransactionJSON{cb1})
	spendImmature := TransactionJSON{
		Version: 1,
		ChainID: 0x544d5244,
		Inputs:  []TxInputJSON{{Prevout: OutPointJSON{TxID: hex.EncodeToString(cb1ID[:]), Vout: 0}}},
		Outputs: []TxOutputJSON{{Amount: 900, Recipient: goodAddr}},
	}
	b2Imm := makeSyntheticBlock(t, 2, []TransactionJSON{cbTx(2, []TxOutputJSON{{Amount: 1000, Recipient: goodAddr}}), spendImmature})
	if _, _, _, err := replayChainStrict([]BlockJSON{b1, b2Imm}, 2, "tmrd1"); err == nil {
		t.Fatal("expected immature coinbase spend to fail under maturity=2")
	}

	// 5. Public-testnet maturity=10: spend at height 3 passes under maturity=2 but MUST fail under maturity=10
	b2Valid := makeSyntheticBlock(t, 2, []TransactionJSON{cbTx(2, []TxOutputJSON{{Amount: 1000, Recipient: goodAddr}})})
	b3Spend := makeSyntheticBlock(t, 3, []TransactionJSON{cbTx(3, []TxOutputJSON{{Amount: 1000, Recipient: goodAddr}}), spendImmature})
	if _, _, _, err := replayChainStrict([]BlockJSON{b1, b2Valid, b3Spend}, 2, "tmrd1"); err != nil {
		t.Fatalf("expected height-3 spend to pass under maturity=2: %v", err)
	}
	if _, _, _, err := replayChainStrict([]BlockJSON{b1, b2Valid, b3Spend}, 10, "tmrd1"); err == nil {
		t.Fatal("expected height-3 spend to FAIL under public_testnet maturity=10")
	}

	// 6. Double-spend across blocks must fail
	b4Double := makeSyntheticBlock(t, 4, []TransactionJSON{cbTx(4, []TxOutputJSON{{Amount: 1000, Recipient: goodAddr}}), spendImmature})
	if _, _, _, err := replayChainStrict([]BlockJSON{b1, b2Valid, b3Spend, b4Double}, 2, "tmrd1"); err == nil {
		t.Fatal("expected double-spend to fail")
	}
}
