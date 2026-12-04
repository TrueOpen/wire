package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"math/bits"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/TrueOpen/wire/dispatch"
	"github.com/TrueOpen/wire/tools/internal/eip712"
)

const (
	ceHPKEModeBase = byte(0x00)
	ceHPKEKEMID    = uint16(0x0010)
	ceHPKEKDFID    = uint16(0x0001)
	ceHPKEAEADID   = uint16(0x0002)
	ceSegmentSize  = 65536
)

var (
	ceP256  = elliptic.P256()
	ceP256N = ceP256.Params().N
)

func ceHKDFExtract(salt, ikm []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, 32)
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func ceHKDFExpand(prk, info []byte, length int) []byte {
	var out, prev []byte
	for ctr := byte(1); len(out) < length; ctr++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{ctr})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

func ceKEMSuiteID() []byte {
	return binary.BigEndian.AppendUint16([]byte("KEM"), ceHPKEKEMID)
}

func ceHPKESuiteID() []byte {
	out := []byte("HPKE")
	out = binary.BigEndian.AppendUint16(out, ceHPKEKEMID)
	out = binary.BigEndian.AppendUint16(out, ceHPKEKDFID)
	return binary.BigEndian.AppendUint16(out, ceHPKEAEADID)
}

func ceLabeledExtract(suiteID, salt []byte, label string, ikm []byte) []byte {
	var in []byte
	in = append(in, []byte("HPKE-v1")...)
	in = append(in, suiteID...)
	in = append(in, []byte(label)...)
	in = append(in, ikm...)
	return ceHKDFExtract(salt, in)
}

func ceLabeledExpand(suiteID, prk []byte, label string, info []byte, L uint16) []byte {
	var in []byte
	in = binary.BigEndian.AppendUint16(in, L)
	in = append(in, []byte("HPKE-v1")...)
	in = append(in, suiteID...)
	in = append(in, []byte(label)...)
	in = append(in, info...)
	return ceHKDFExpand(prk, in, int(L))
}

func ceDeriveKeyPair(t *testing.T, ikm []byte) (*ecdh.PrivateKey, []byte, []byte) {
	t.Helper()
	suite := ceKEMSuiteID()
	prk := ceLabeledExtract(suite, nil, "dkp_prk", ikm)
	for ctr := 0; ctr < 256; ctr++ {
		cand := ceLabeledExpand(suite, prk, "candidate", []byte{byte(ctr)}, 32)
		sk := new(big.Int).SetBytes(cand)
		if sk.Sign() > 0 && sk.Cmp(ceP256N) < 0 {
			priv, err := ecdh.P256().NewPrivateKey(cand)
			if err != nil {
				t.Fatal(err)
			}
			return priv, cand, priv.PublicKey().Bytes()
		}
	}
	t.Fatal("DeriveKeyPair exhausted")
	return nil, nil, nil
}

func ceOpenBaseWithDH(dh, enc, pkR, info, ct []byte) ([]byte, error) {
	kem := ceKEMSuiteID()
	kemCtx := append(append([]byte(nil), enc...), pkR...)
	eaePRK := ceLabeledExtract(kem, nil, "eae_prk", dh)
	sharedSecret := ceLabeledExpand(kem, eaePRK, "shared_secret", kemCtx, 32)

	suite := ceHPKESuiteID()
	pskIDHash := ceLabeledExtract(suite, nil, "psk_id_hash", nil)
	infoHash := ceLabeledExtract(suite, nil, "info_hash", info)
	var ksCtx []byte
	ksCtx = append(ksCtx, ceHPKEModeBase)
	ksCtx = append(ksCtx, pskIDHash...)
	ksCtx = append(ksCtx, infoHash...)
	secret := ceLabeledExtract(suite, sharedSecret, "secret", nil)
	key := ceLabeledExpand(suite, secret, "key", ksCtx, 32)
	nonce := ceLabeledExpand(suite, secret, "base_nonce", ksCtx, 12)

	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, nil)
}

func ceSealBaseWithEphemeral(t *testing.T, pkRBytes, info, pt []byte, skE *ecdh.PrivateKey) ([]byte, []byte) {
	t.Helper()
	pkR, err := ecdh.P256().NewPublicKey(pkRBytes)
	if err != nil {
		t.Fatal(err)
	}
	enc := skE.PublicKey().Bytes()
	dh, err := skE.ECDH(pkR)
	if err != nil {
		t.Fatal(err)
	}
	kem := ceKEMSuiteID()
	kemCtx := append(append([]byte(nil), enc...), pkRBytes...)
	eaePRK := ceLabeledExtract(kem, nil, "eae_prk", dh)
	sharedSecret := ceLabeledExpand(kem, eaePRK, "shared_secret", kemCtx, 32)

	suite := ceHPKESuiteID()
	pskIDHash := ceLabeledExtract(suite, nil, "psk_id_hash", nil)
	infoHash := ceLabeledExtract(suite, nil, "info_hash", info)
	var ksCtx []byte
	ksCtx = append(ksCtx, ceHPKEModeBase)
	ksCtx = append(ksCtx, pskIDHash...)
	ksCtx = append(ksCtx, infoHash...)
	secret := ceLabeledExtract(suite, sharedSecret, "secret", nil)
	key := ceLabeledExpand(suite, secret, "key", ksCtx, 32)
	nonce := ceLabeledExpand(suite, secret, "base_nonce", ksCtx, 12)

	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	return enc, gcm.Seal(nil, nonce, pt, nil)
}

func ceDecodePoint(b []byte) (*big.Int, *big.Int, bool) {
	if len(b) != 65 || b[0] != 0x04 {
		return nil, nil, false
	}
	if _, err := ecdh.P256().NewPublicKey(b); err != nil {
		return nil, nil, false
	}
	x := new(big.Int).SetBytes(b[1:33])
	y := new(big.Int).SetBytes(b[33:65])
	return x, y, true
}

func ceVerifyKeyPackagePoP(enc, ct, pkR, ctxDigest, sig []byte) bool {
	if len(sig) != 97 || len(ct) != 48 || len(ctxDigest) != 32 {
		return false
	}
	ex, ey, ok := ceDecodePoint(enc)
	if !ok {
		return false
	}
	rx, ry, ok := ceDecodePoint(sig[:65])
	if !ok {
		return false
	}
	if _, _, ok := ceDecodePoint(pkR); !ok {
		return false
	}
	sBytes := sig[65:]
	if len(sBytes) != 32 {
		return false
	}
	s := new(big.Int).SetBytes(sBytes)
	if s.Sign() <= 0 || s.Cmp(ceP256N) >= 0 {
		return false
	}
	eDigest := dispatch.HashFields("TRUEOPEN_KEY_PACKAGE_POP_V1", enc, sig[:65], ct, pkR, ctxDigest)
	e := new(big.Int).Mod(new(big.Int).SetBytes(eDigest[:]), ceP256N)
	if e.Sign() == 0 {
		return false
	}
	lx, ly := ceP256.ScalarBaseMult(s.Bytes())
	eex, eey := ceP256.ScalarMult(ex, ey, e.Bytes())
	rhx, rhy := ceP256.Add(rx, ry, eex, eey)
	return lx.Cmp(rhx) == 0 && ly.Cmp(rhy) == 0
}

func ceVerifyInputKeyDeliveryAuth(chainID string, sess, tid, ticketHash, kpHash, pkUser, sig []byte) bool {
	if len(sig) != 97 || len(sess) != 32 || len(tid) != 32 || len(ticketHash) != 32 || len(kpHash) != 32 {
		return false
	}
	pkx, pky, ok := ceDecodePoint(pkUser)
	if !ok {
		return false
	}
	rx, ry, ok := ceDecodePoint(sig[:65])
	if !ok {
		return false
	}
	s := new(big.Int).SetBytes(sig[65:])
	if s.Sign() <= 0 || s.Cmp(ceP256N) >= 0 {
		return false
	}
	eDigest := dispatch.HashFields("TRUEOPEN_INPUT_KEY_DELIVERY_AUTH_V1",
		dispatch.Uint32(1), []byte(chainID), sess, tid, ticketHash, kpHash, pkUser, sig[:65])
	e := new(big.Int).Mod(new(big.Int).SetBytes(eDigest[:]), ceP256N)
	if e.Sign() == 0 {
		return false
	}
	lx, ly := ceP256.ScalarBaseMult(s.Bytes())
	epkx, epky := ceP256.ScalarMult(pkx, pky, e.Bytes())
	rhx, rhy := ceP256.Add(rx, ry, epkx, epky)
	return lx.Cmp(rhx) == 0 && ly.Cmp(rhy) == 0
}

func ceDecryptSegmented(t *testing.T, key []byte, artifactIndex uint32, aadFor func(segIdx uint64, isFinal byte) [32]byte, ct []byte) []byte {
	t.Helper()
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	segCTLen := ceSegmentSize + 16
	if len(ct) < 16 {
		t.Fatalf("ciphertext too short: %d", len(ct))
	}
	var recovered []byte
	for segIdx, off := uint64(0), 0; off < len(ct); segIdx++ {
		end := off + segCTLen
		isFinal := byte(0)
		if end >= len(ct) {
			end = len(ct)
			isFinal = 1
		}
		nonce := make([]byte, 12)
		binary.BigEndian.PutUint32(nonce[:4], artifactIndex)
		binary.BigEndian.PutUint64(nonce[4:], segIdx)
		aad := aadFor(segIdx, isFinal)
		pt, err := gcm.Open(nil, nonce, ct[off:end], aad[:])
		if err != nil {
			t.Fatalf("decrypt segment %d failed: %v", segIdx, err)
		}
		recovered = append(recovered, pt...)
		off = end
	}
	return recovered
}

func ceVerifyAuditKeyPoP(chainID string, valoperRaw []byte, keyVersion uint64, pkR, sig []byte) bool {
	if len(sig) != 97 || len(valoperRaw) != 20 {
		return false
	}
	pkx, pky, ok := ceDecodePoint(pkR)
	if !ok {
		return false
	}
	rx, ry, ok := ceDecodePoint(sig[:65])
	if !ok {
		return false
	}
	s := new(big.Int).SetBytes(sig[65:])
	if s.Sign() <= 0 || s.Cmp(ceP256N) >= 0 {
		return false
	}
	eDigest := dispatch.HashFields("TRUEOPEN_AUDIT_RECIPIENT_KEY_POP_V1", []byte(chainID), valoperRaw, dispatch.Uint64(keyVersion), pkR, sig[:65])
	e := new(big.Int).Mod(new(big.Int).SetBytes(eDigest[:]), ceP256N)
	if e.Sign() == 0 {
		return false
	}
	lx, ly := ceP256.ScalarBaseMult(s.Bytes())
	epkx, epky := ceP256.ScalarMult(pkx, pky, e.Bytes())
	rhx, rhy := ceP256.Add(rx, ry, epkx, epky)
	return lx.Cmp(rhx) == 0 && ly.Cmp(rhy) == 0
}

func ceVerifyDLEQ(chainID string, pkR, enc, dhPt, A, B, zBytes, ctxDigest []byte) bool {
	if len(zBytes) != 32 || len(ctxDigest) != 32 {
		return false
	}
	pkx, pky, ok1 := ceDecodePoint(pkR)
	ex, ey, ok2 := ceDecodePoint(enc)
	dx, dy, ok3 := ceDecodePoint(dhPt)
	ax, ay, ok4 := ceDecodePoint(A)
	bx, by, ok5 := ceDecodePoint(B)
	if !(ok1 && ok2 && ok3 && ok4 && ok5) {
		return false
	}
	z := new(big.Int).SetBytes(zBytes)
	if z.Sign() <= 0 || z.Cmp(ceP256N) >= 0 {
		return false
	}
	cDigest := dispatch.HashFields("TRUEOPEN_SHARED_SECRET_DLEQ_V1", []byte(chainID), pkR, enc, dhPt, A, B, ctxDigest)
	c := new(big.Int).Mod(new(big.Int).SetBytes(cDigest[:]), ceP256N)
	if c.Sign() == 0 {
		return false
	}
	l1x, l1y := ceP256.ScalarBaseMult(z.Bytes())
	cpkx, cpky := ceP256.ScalarMult(pkx, pky, c.Bytes())
	r1x, r1y := ceP256.Add(ax, ay, cpkx, cpky)
	if l1x.Cmp(r1x) != 0 || l1y.Cmp(r1y) != 0 {
		return false
	}
	l2x, l2y := ceP256.ScalarMult(ex, ey, z.Bytes())
	cdx, cdy := ceP256.ScalarMult(dx, dy, c.Bytes())
	r2x, r2y := ceP256.Add(bx, by, cdx, cdy)
	return l2x.Cmp(r2x) == 0 && l2y.Cmp(r2y) == 0
}

func cePatternPlaintext(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((7*i + 3) % 256)
	}
	return out
}

func ceEncryptAndDecryptSegmented(t *testing.T, key []byte, artifactIndex uint32, aadFor func(segIdx uint64, isFinal byte) [32]byte, pt []byte) ([]byte, []byte) {
	t.Helper()
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	numSeg := 1
	if len(pt) > 0 {
		numSeg = (len(pt) + ceSegmentSize - 1) / ceSegmentSize
	}
	var ct, lastTag, recovered []byte
	for i := 0; i < numSeg; i++ {
		start := i * ceSegmentSize
		end := start + ceSegmentSize
		if end > len(pt) {
			end = len(pt)
		}
		isFinal := byte(0)
		if i == numSeg-1 {
			isFinal = 1
		}
		nonce := make([]byte, 12)
		binary.BigEndian.PutUint32(nonce[:4], artifactIndex)
		binary.BigEndian.PutUint64(nonce[4:], uint64(i))
		aad := aadFor(uint64(i), isFinal)
		sealed := gcm.Seal(nil, nonce, pt[start:end], aad[:])
		ct = append(ct, sealed...)
		lastTag = sealed[len(sealed)-16:]
		dec, err := gcm.Open(nil, nonce, sealed, aad[:])
		if err != nil {
			t.Fatalf("segment %d open failed: %v", i, err)
		}
		recovered = append(recovered, dec...)
	}
	if !bytes.Equal(recovered, pt) {
		t.Fatal("segmented round-trip plaintext mismatch")
	}
	return ct, lastTag
}

func ceMMRLeaf(domain string, index uint64, data []byte) [32]byte {
	var buf []byte
	buf = append(buf, []byte("TRUEOPEN_MMR_LEAF_V1")...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(domain)))
	buf = append(buf, []byte(domain)...)
	buf = binary.BigEndian.AppendUint64(buf, index)
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(data)))
	buf = append(buf, data...)
	return sha256.Sum256(buf)
}

func ceMMRNode(domain string, left, right [32]byte) [32]byte {
	var buf []byte
	buf = append(buf, []byte("TRUEOPEN_MMR_NODE_V1")...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(domain)))
	buf = append(buf, []byte(domain)...)
	buf = append(buf, left[:]...)
	buf = append(buf, right[:]...)
	return sha256.Sum256(buf)
}

func ceVerifyCiphertextFrameProof(domain string, leafCount, seq uint64, frame []byte, siblings, otherPeaks [][32]byte, wantRoot [32]byte) bool {
	if seq >= leafCount || len(otherPeaks) != bits.OnesCount64(leafCount)-1 {
		return false
	}
	var heights []int
	var starts []uint64
	cursor := uint64(0)
	for h := 63; h >= 0; h-- {
		size := uint64(1) << uint(h)
		if leafCount&size != 0 {
			heights = append(heights, h)
			starts = append(starts, cursor)
			cursor += size
		}
	}
	targetPeak := -1
	for i, h := range heights {
		if seq >= starts[i] && seq < starts[i]+(uint64(1)<<uint(h)) {
			targetPeak = i
			break
		}
	}
	if targetPeak < 0 || len(siblings) != heights[targetPeak] {
		return false
	}
	cur := ceMMRLeaf(domain, seq, frame)
	local := seq - starts[targetPeak]
	for l := 0; l < heights[targetPeak]; l++ {
		if (local>>uint(l))&1 == 0 {
			cur = ceMMRNode(domain, cur, siblings[l])
		} else {
			cur = ceMMRNode(domain, siblings[l], cur)
		}
	}
	fullPeaks := make([][32]byte, len(heights))
	oi := 0
	for i := range heights {
		if i == targetPeak {
			fullPeaks[i] = cur
		} else {
			fullPeaks[i] = otherPeaks[oi]
			oi++
		}
	}
	acc := fullPeaks[len(fullPeaks)-1]
	for i := len(fullPeaks) - 2; i >= 0; i-- {
		acc = ceMMRNode(domain, fullPeaks[i], acc)
	}
	return acc == wantRoot
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustDecodeHash32(t *testing.T, s string) [32]byte {
	t.Helper()
	b := mustDecodeHex(t, s)
	if len(b) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(b))
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

type cePBField struct {
	wireType uint64
	varint   uint64
	bytes    []byte
}

func ceReadMinimalVarint(t *testing.T, raw []byte) (uint64, int) {
	t.Helper()
	v, n := binary.Uvarint(raw)
	if n <= 0 {
		t.Fatal("invalid protobuf varint")
	}
	if len(binary.AppendUvarint(nil, v)) != n {
		t.Fatalf("nonminimal protobuf varint for value %d (len %d)", v, n)
	}
	return v, n
}

func cePBDecode(t *testing.T, raw []byte) map[uint32][]cePBField {
	t.Helper()
	fields := make(map[uint32][]cePBField)
	pos := 0
	for pos < len(raw) {
		tag, n := ceReadMinimalVarint(t, raw[pos:])
		pos += n
		fieldNumRaw := tag >> 3
		if fieldNumRaw == 0 || fieldNumRaw > (1<<29-1) {
			t.Fatalf("protobuf field number %d out of valid range", fieldNumRaw)
		}
		num := uint32(fieldNumRaw)
		wt := tag & 7
		switch wt {
		case 0:
			v, m := ceReadMinimalVarint(t, raw[pos:])
			pos += m
			fields[num] = append(fields[num], cePBField{wireType: 0, varint: v})
		case 2:
			l, m := ceReadMinimalVarint(t, raw[pos:])
			if l > uint64(len(raw)-pos-m) {
				t.Fatalf("invalid protobuf bytes length for field %d", num)
			}
			pos += m
			val := raw[pos : pos+int(l)]
			pos += int(l)
			fields[num] = append(fields[num], cePBField{wireType: 2, bytes: val})
		default:
			t.Fatalf("unsupported protobuf wire type %d on field %d", wt, num)
		}
	}
	return fields
}

func cePBVarintOne(t *testing.T, f map[uint32][]cePBField, num uint32) uint64 {
	t.Helper()
	vals := f[num]
	if len(vals) != 1 || vals[0].wireType != 0 {
		t.Fatalf("field %d: expected single varint, got %d entries", num, len(vals))
	}
	return vals[0].varint
}

func cePBVarintOpt(t *testing.T, f map[uint32][]cePBField, num uint32) uint64 {
	t.Helper()
	vals := f[num]
	if len(vals) == 0 {
		return 0
	}
	if len(vals) != 1 || vals[0].wireType != 0 {
		t.Fatalf("field %d: expected optional varint, got %d entries", num, len(vals))
	}
	return vals[0].varint
}

func cePBBytesOne(t *testing.T, f map[uint32][]cePBField, num uint32) []byte {
	t.Helper()
	vals := f[num]
	if len(vals) != 1 || vals[0].wireType != 2 {
		t.Fatalf("field %d: expected single bytes/string, got %d entries", num, len(vals))
	}
	return vals[0].bytes
}

func cePBAssertAllowed(t *testing.T, f map[uint32][]cePBField, allowed ...uint32) {
	t.Helper()
	set := make(map[uint32]bool, len(allowed))
	for _, a := range allowed {
		set[a] = true
	}
	for k := range f {
		if !set[k] {
			t.Fatalf("unexpected protobuf field number %d", k)
		}
	}
}

func TestContentEncryptionVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "v1", "task", "content_encryption_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	type epochRecipient struct {
		RecipientAddress      string `json:"recipient_address"`
		RecipientAddressRaw20 string `json:"recipient_address_raw20"`
		RecipientPubHex       string `json:"recipient_pubkey_hex"`
		ValidatorRegPoPHex    string `json:"validator_reg_pop_hex"`
		ExpectedContextDigest string `json:"expected_context_digest"`
		ExpectedEphemeralIKM  string `json:"expected_ephemeral_ikm"`
		EncHex                string `json:"enc_hex"`
		CiphertextHex         string `json:"ciphertext_hex"`
		EphemeralPoPHex       string `json:"ephemeral_pop_hex"`
		KeyPackageHash        string `json:"key_package_hash"`
	}
	var doc struct {
		Vectors []struct {
			Name        string `json:"name"`
			MessageName string `json:"message_name"`
			ProtobufHex string `json:"protobuf_hex"`
			DigestHex   string `json:"digest_hex"`
		} `json:"vectors"`
		HPKERoundtrip struct {
			ChainID          string `json:"chain_id"`
			DataKeyHex       string `json:"data_key_hex"`
			RecipientIKMHex  string `json:"recipient_ikm_hex"`
			RecipientPrivHex string `json:"recipient_priv_hex"`
			RecipientPubHex  string `json:"recipient_pub_hex"`
			EphemeralIKMHex  string `json:"ephemeral_ikm_hex"`
			ContextDigestHex string `json:"context_digest_hex"`
			KeyCommitmentHex string `json:"key_commitment_hex"`
			EncHex           string `json:"enc_hex"`
			CiphertextHex    string `json:"ciphertext_hex"`
			EphemeralPoPHex  string `json:"ephemeral_pop_hex"`
			KeyPackageHash   string `json:"key_package_hash"`
			DLEQDHPointHex   string `json:"dleq_dh_point_hex"`
			DLEQCommitGHex   string `json:"dleq_commit_g_hex"`
			DLEQCommitEncHex string `json:"dleq_commit_enc_hex"`
			DLEQResponseHex  string `json:"dleq_response_hex"`
		} `json:"hpke_roundtrip"`
		AuditKeyComplaintUpheld struct {
			ChainID          string `json:"chain_id"`
			EpochKeyCommit   string `json:"epoch_key_commit"`
			WrongKeyHex      string `json:"wrong_key_hex"`
			PanelPubHex      string `json:"panel_pub_hex"`
			ContextDigestHex string `json:"context_digest_hex"`
			EncHex           string `json:"enc_hex"`
			CiphertextHex    string `json:"ciphertext_hex"`
			EphemeralPoPHex  string `json:"ephemeral_pop_hex"`
			DLEQDHPointHex   string `json:"dleq_dh_point_hex"`
			DLEQCommitGHex   string `json:"dleq_commit_g_hex"`
			DLEQCommitEncHex string `json:"dleq_commit_enc_hex"`
			DLEQResponseHex  string `json:"dleq_response_hex"`
		} `json:"audit_key_complaint_upheld"`
		AnchorEpochRecompute struct {
			ChainID               string           `json:"chain_id"`
			WorkerAddressRaw20    string           `json:"worker_address_raw20"`
			EpochKeyHex           string           `json:"epoch_key_hex"`
			EpochKeyCommitHex     string           `json:"epoch_key_commit_hex"`
			EpochManifestHash     string           `json:"epoch_manifest_hash"`
			ValidatorSetHeight    uint64           `json:"validator_set_height"`
			ValidatorRecipients   []epochRecipient `json:"validator_recipients"`
			PanelAssignmentHeight uint64           `json:"panel_assignment_height"`
			PanelRound            uint32           `json:"panel_round"`
			PanelRecipients       []epochRecipient `json:"panel_recipients"`
		} `json:"anchor_epoch_deterministic_recompute"`
		SegmentedBoundaries struct {
			ChainID           string `json:"chain_id"`
			SessionIDHex      string `json:"session_id_hex"`
			TaskIDHex         string `json:"task_id_hex"`
			DataKeyHex        string `json:"data_key_hex"`
			WorkerAddressRaw  string `json:"worker_address_raw20"`
			EpochKeyHex       string `json:"epoch_key_hex"`
			EpochKeyCommitHex string `json:"epoch_key_commit_hex"`
			InputBoundaries   []struct {
				Name                string `json:"name"`
				PlaintextSizeBytes  int    `json:"plaintext_size_bytes"`
				PlaintextSHA256Hex  string `json:"plaintext_sha256_hex"`
				CiphertextSizeBytes int    `json:"ciphertext_size_bytes"`
				CiphertextSHA256Hex string `json:"ciphertext_sha256_hex"`
				CiphertextHex       string `json:"ciphertext_hex"`
				LastTagHex          string `json:"last_tag_hex"`
			} `json:"input_boundaries"`
			MultiArtifact []struct {
				ArtifactIndex uint32 `json:"artifact_index"`
				ArtifactID    string `json:"artifact_id"`
				PlaintextLen  int    `json:"plaintext_len"`
				CiphertextHex string `json:"ciphertext_hex"`
				LastTagHex    string `json:"last_tag_hex"`
			} `json:"multi_artifact_isolation"`
			EpochObjects []struct {
				ArtifactIndex       uint32 `json:"artifact_index"`
				Name                string `json:"name"`
				PlaintextUTF8       string `json:"plaintext_utf8"`
				PlaintextHex        string `json:"plaintext_hex"`
				PlaintextSizeBytes  int    `json:"plaintext_size_bytes"`
				PlaintextSHA256Hex  string `json:"plaintext_sha256_hex"`
				CiphertextSizeBytes int    `json:"ciphertext_size_bytes"`
				CiphertextHex       string `json:"ciphertext_hex"`
				CiphertextSHA256Hex string `json:"ciphertext_sha256_hex"`
				LastTagHex          string `json:"last_tag_hex"`
			} `json:"epoch_shared_objects"`
		} `json:"segmented_aes_gcm_boundaries"`
		SignedEncryptedOrder struct {
			ChainID                string `json:"chain_id"`
			SignatureChainID       uint64 `json:"signature_chain_id"`
			FeeDenom               string `json:"fee_denom"`
			SignerAddressHex       string `json:"signer_address_hex"`
			UserAddress            string `json:"user_address"`
			UserRecipientPubkeyHex string `json:"user_recipient_pubkey_hex"`
			TaskOrderPBHex         string `json:"task_order_protobuf_hex"`
			SignedOrderPBHex       string `json:"signed_order_protobuf_hex"`
			OrderDigestHex         string `json:"order_digest_hex"`
			EIP712DomainSepHex     string `json:"eip712_domain_separator_hex"`
			EIP712SigningDigestHex string `json:"eip712_signing_digest_hex"`
			UserSignatureHex       string `json:"user_signature_hex"`
		} `json:"signed_encrypted_order"`
		SignedEncryptedInputEnvelope struct {
			ChainID                string `json:"chain_id"`
			SignatureChainID       uint64 `json:"signature_chain_id"`
			SignerAddressHex       string `json:"signer_address_hex"`
			SessionIDHex           string `json:"session_id_hex"`
			TaskIDHex              string `json:"task_id_hex"`
			OrderDigestHex         string `json:"order_digest_hex"`
			InputKeyHex            string `json:"input_key_hex"`
			InputKeyCommitmentHex  string `json:"input_key_commitment_hex"`
			CanonicalFullGenParams string `json:"canonical_full_generation_params"`
			GenParamsSaltHex       string `json:"generation_params_salt_hex"`
			SaltedGenParamsDigest  string `json:"salted_generation_params_digest"`
			AttestationDigestHex   string `json:"attestation_digest_hex"`
			EIP712DomainSepHex     string `json:"eip712_domain_separator_hex"`
			EIP712SigningDigestHex string `json:"eip712_signing_digest_hex"`
			UserSignatureHex       string `json:"user_signature_hex"`
			AttestationPBHex       string `json:"attestation_protobuf_hex"`
			UserInputPayloadUTF8   string `json:"user_input_payload_utf8"`
			EnvelopePlaintextPBHex string `json:"envelope_plaintext_protobuf_hex"`
			EnvelopeCiphertextHex  string `json:"envelope_ciphertext_hex"`
			EnvelopeCiphertextSHA  string `json:"envelope_ciphertext_sha256_hex"`
			EnvelopeLastTagHex     string `json:"envelope_last_tag_hex"`
			ForwardingPBHex        string `json:"forwarding_protobuf_hex"`
		} `json:"signed_encrypted_input_envelope"`
		SignedInputKeyDeliveryAuth struct {
			ChainID                string `json:"chain_id"`
			SessionIDHex           string `json:"session_id_hex"`
			TaskIDHex              string `json:"task_id_hex"`
			DispatchTicketHashHex  string `json:"dispatch_ticket_hash_hex"`
			KeyPackageHashHex      string `json:"key_package_hash_hex"`
			UserRecipientPubkeyHex string `json:"user_recipient_pubkey_hex"`
			ChallengeDigestHex     string `json:"challenge_digest_hex"`
			UserPoPSignatureHex    string `json:"user_pop_signature_hex"`
			AuthProtobufHex        string `json:"auth_protobuf_hex"`
		} `json:"signed_input_key_delivery_auth"`
		HonestReason3Mismatch struct {
			ChainID                  string `json:"chain_id"`
			WorkerRecipientPubkeyHex string `json:"worker_recipient_pubkey_hex"`
			OrderInputKeyCommitHex   string `json:"order_input_key_commitment_hex"`
			WrongKeyHex              string `json:"wrong_key_hex"`
			ContextDigestHex         string `json:"context_digest_hex"`
			EncHex                   string `json:"enc_hex"`
			CiphertextHex            string `json:"ciphertext_hex"`
			EphemeralPoPHex          string `json:"ephemeral_pop_hex"`
			KeyPackageHash           string `json:"key_package_hash"`
		} `json:"honest_reason3_input_key_mismatch"`
		MultiMemberAnchorEpoch struct {
			ChainID               string `json:"chain_id"`
			WorkerOperatorAddress string `json:"worker_operator_address"`
			EpochKeyHex           string `json:"epoch_key_hex"`
			EpochKeyCommitHex     string `json:"epoch_key_commit_hex"`
			EpochManifestHashHex  string `json:"epoch_manifest_hash_hex"`
			EpochProofHashHex     string `json:"epoch_proof_hash_hex"`
			ProofPlaintextHashHex string `json:"proof_plaintext_hash_hex"`
			ProofPlaintextSize    int    `json:"proof_plaintext_size_bytes"`
			EpochAuditScopeHex    string `json:"epoch_audit_scope_hash_hex"`
			Members               []struct {
				TaskIDHex             string `json:"task_id_hex"`
				OpeningHashHex        string `json:"opening_hash_hex"`
				MaterialKeyHex        string `json:"material_key_hex"`
				MaterialKeyCommit     string `json:"material_key_commit_hex"`
				WrappedMaterialKeyHex string `json:"wrapped_material_key_hex"`
			} `json:"members"`
		} `json:"multi_member_anchor_epoch"`
		AESGCMOutputFrames struct {
			ChainID            string `json:"chain_id"`
			TaskIDHex          string `json:"task_id_hex"`
			DispatchTicketHash string `json:"dispatch_ticket_hash"`
			StreamInstance     uint32 `json:"stream_instance"`
			DataKeyHex         string `json:"data_key_hex"`
			OutputKeyCommit    string `json:"output_key_commit"`
			Seq0PT             string `json:"seq0_pt_utf8"`
			Seq0CTHex          string `json:"seq0_ct_hex"`
			Seq1PT             string `json:"seq1_pt_utf8"`
			Seq1CTHex          string `json:"seq1_ct_hex"`
			Seq2PT             string `json:"seq2_pt_utf8"`
			Seq2CTHex          string `json:"seq2_ct_hex"`
		} `json:"aes_gcm_output_frames"`
		CiphertextOutputMMR struct {
			Domain               string   `json:"domain"`
			LeafCount            uint64   `json:"leaf_count"`
			PeaksHex             []string `json:"peaks_hex"`
			CiphertextOutputRoot string   `json:"ciphertext_output_root"`
			FrameProofs          []struct {
				Seq                uint64   `json:"seq"`
				CiphertextFrameHex string   `json:"ciphertext_frame_hex"`
				LeafHashHex        string   `json:"leaf_hash_hex"`
				SubtreeSiblingsHex []string `json:"subtree_siblings_hex"`
				OtherPeaksHex      []string `json:"other_peaks_hex"`
			} `json:"frame_proofs"`
		} `json:"ciphertext_output_mmr"`
		PanelQuorumCases []struct {
			Name                string `json:"name"`
			ConfiguredPanelSize uint32 `json:"configured_panel_size"`
			ActualPanelSize     uint32 `json:"actual_panel_size"`
			VerdictQuorum       uint32 `json:"verdict_quorum"`
			SlashQuorum         uint32 `json:"slash_quorum"`
			CloseMode           string `json:"close_mode"`
		} `json:"panel_quorum_cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}

	t.Run("hpke_roundtrip_pop_and_dleq", func(t *testing.T) {
		v := doc.HPKERoundtrip
		_, skRBytes, pkR := ceDeriveKeyPair(t, mustDecodeHex(t, v.RecipientIKMHex))
		if hex.EncodeToString(skRBytes) != v.RecipientPrivHex || hex.EncodeToString(pkR) != v.RecipientPubHex {
			t.Fatal("recipient DeriveKeyPair mismatch")
		}
		skE, _, _ := ceDeriveKeyPair(t, mustDecodeHex(t, v.EphemeralIKMHex))
		dataKey := mustDecodeHex(t, v.DataKeyHex)
		ctx := mustDecodeHex(t, v.ContextDigestHex)
		enc, ct := ceSealBaseWithEphemeral(t, pkR, ctx, dataKey, skE)
		if hex.EncodeToString(enc) != v.EncHex || hex.EncodeToString(ct) != v.CiphertextHex {
			t.Fatal("deterministic HPKE seal mismatch")
		}
		pop := mustDecodeHex(t, v.EphemeralPoPHex)
		if !ceVerifyKeyPackagePoP(enc, ct, pkR, ctx, pop) {
			t.Fatal("key package Schnorr PoP failed")
		}
		// Tampered ciphertext MUST fail PoP
		badCT := append([]byte(nil), ct...)
		badCT[0] ^= 0x01
		if ceVerifyKeyPackagePoP(enc, badCT, pkR, ctx, pop) {
			t.Fatal("tampered ciphertext unexpectedly passed PoP")
		}
		// Off-curve recipient pubkey MUST fail PoP
		offCurve := make([]byte, 65)
		offCurve[0] = 0x04
		offCurve[64] = 0x01
		if ceVerifyKeyPackagePoP(enc, ct, offCurve, ctx, pop) {
			t.Fatal("off-curve pubkey unexpectedly passed PoP")
		}
		kpHash := dispatch.HashFields("TRUEOPEN_KEY_PACKAGE_V1", enc, ct, pkR, ctx, pop)
		if hex.EncodeToString(kpHash[:]) != v.KeyPackageHash {
			t.Fatal("key_package_hash mismatch")
		}
		dhPt := mustDecodeHex(t, v.DLEQDHPointHex)
		A := mustDecodeHex(t, v.DLEQCommitGHex)
		B := mustDecodeHex(t, v.DLEQCommitEncHex)
		z := mustDecodeHex(t, v.DLEQResponseHex)
		if !ceVerifyDLEQ(v.ChainID, pkR, enc, dhPt, A, B, z, ctx) {
			t.Fatal("DLEQ verification failed")
		}
		// Non-32-byte response scalar MUST fail DLEQ
		if ceVerifyDLEQ(v.ChainID, pkR, enc, dhPt, A, B, append([]byte{0x00}, z...), ctx) {
			t.Fatal("33-byte scalar unexpectedly passed DLEQ")
		}
		if ceVerifyDLEQ(v.ChainID, pkR, enc, dhPt, A, B, z[1:], ctx) {
			t.Fatal("31-byte scalar unexpectedly passed DLEQ")
		}
		if ceVerifyDLEQ(v.ChainID, pkR, enc, dhPt, A, B, make([]byte, 32), ctx) {
			t.Fatal("zero scalar unexpectedly passed DLEQ")
		}
		opened, err := ceOpenBaseWithDH(dhPt[1:33], enc, pkR, ctx, ct)
		if err != nil || !bytes.Equal(opened, dataKey) {
			t.Fatalf("on-chain HPKE open via DLEQ failed: %v", err)
		}
		commit := dispatch.HashFields("TRUEOPEN_DATA_KEY_COMMITMENT_V1", []byte(v.ChainID), dispatch.Uint32(1), dispatch.Uint32(0), opened)
		if hex.EncodeToString(commit[:]) != v.KeyCommitmentHex {
			t.Fatal("opened key commitment mismatch")
		}
		badDH := append([]byte(nil), dhPt...)
		badDH[1] ^= 0x01
		if ceVerifyDLEQ(v.ChainID, pkR, enc, badDH, A, B, z, ctx) {
			t.Fatal("tampered DLEQ unexpectedly verified")
		}
	})

	t.Run("audit_key_complaint_upheld", func(t *testing.T) {
		v := doc.AuditKeyComplaintUpheld
		pk := mustDecodeHex(t, v.PanelPubHex)
		enc := mustDecodeHex(t, v.EncHex)
		ct := mustDecodeHex(t, v.CiphertextHex)
		ctx := mustDecodeHex(t, v.ContextDigestHex)
		pop := mustDecodeHex(t, v.EphemeralPoPHex)
		if !ceVerifyKeyPackagePoP(enc, ct, pk, ctx, pop) {
			t.Fatal("wrong-key package PoP must verify before DLEQ disclosure")
		}
		dhPt := mustDecodeHex(t, v.DLEQDHPointHex)
		A := mustDecodeHex(t, v.DLEQCommitGHex)
		B := mustDecodeHex(t, v.DLEQCommitEncHex)
		z := mustDecodeHex(t, v.DLEQResponseHex)
		if !ceVerifyDLEQ(v.ChainID, pk, enc, dhPt, A, B, z, ctx) {
			t.Fatal("complaint DLEQ verification failed")
		}
		opened, err := ceOpenBaseWithDH(dhPt[1:33], enc, pk, ctx, ct)
		if err != nil || hex.EncodeToString(opened) != v.WrongKeyHex {
			t.Fatalf("expected complaint open to recover wrong_key, err=%v", err)
		}
		gotCommit := dispatch.HashFields("TRUEOPEN_DATA_KEY_COMMITMENT_V1", []byte(v.ChainID), dispatch.Uint32(6), dispatch.Uint32(5), opened)
		if hex.EncodeToString(gotCommit[:]) == v.EpochKeyCommit {
			t.Fatal("upheld complaint key unexpectedly matched epoch_key_commit")
		}
	})

	t.Run("anchor_epoch_deterministic_peer_recompute_multi_recipient", func(t *testing.T) {
		v := doc.AnchorEpochRecompute
		workerRaw := mustDecodeHex(t, v.WorkerAddressRaw20)
		epochKey := mustDecodeHex(t, v.EpochKeyHex)
		epochManifest := mustDecodeHex(t, v.EpochManifestHash)
		// Derive epoch_key_commitment directly from epoch_key
		epochCommit := dispatch.HashFields("TRUEOPEN_DATA_KEY_COMMITMENT_V1", []byte(v.ChainID), dispatch.Uint32(6), dispatch.Uint32(5), epochKey)
		if hex.EncodeToString(epochCommit[:]) != v.EpochKeyCommitHex {
			t.Fatal("derived epoch_key_commitment mismatch")
		}
		checkScope := func(scopeKind uint32, setHeight uint64, round uint32, recips []epochRecipient) {
			if len(recips) < 2 {
				t.Fatalf("scope %d must test at least 2 recipients", scopeKind)
			}
			seenEnc := map[string]bool{}
			for i, r := range recips {
				raw20 := mustDecodeHex(t, r.RecipientAddressRaw20)
				pk := mustDecodeHex(t, r.RecipientPubHex)
				if scopeKind == 1 {
					if !ceVerifyAuditKeyPoP(v.ChainID, raw20, 1, pk, mustDecodeHex(t, r.ValidatorRegPoPHex)) {
						t.Fatalf("validator %d audit recipient key registration PoP failed", i)
					}
				}
				// Recompute BOTH context_digest AND ephemeral_ikm from scratch starting only from epoch_key + public metadata!
				ctx := dispatch.HashFields("TRUEOPEN_ANCHOR_EPOCH_KEY_CONTEXT_V1",
					[]byte(v.ChainID), workerRaw, epochCommit[:],
					dispatch.Uint32(scopeKind), dispatch.Uint64(setHeight), epochManifest, dispatch.Uint32(round),
					raw20, pk)
				if hex.EncodeToString(ctx[:]) != r.ExpectedContextDigest {
					t.Fatalf("scope %d recipient %d recomputed context_digest mismatch", scopeKind, i)
				}
				ikm := dispatch.HashFields("TRUEOPEN_ANCHOR_EPOCH_EPHEMERAL_IKM_V1",
					[]byte(v.ChainID), workerRaw, epochManifest,
					dispatch.Uint32(scopeKind), dispatch.Uint64(setHeight), dispatch.Uint32(round),
					raw20, pk, epochKey)
				if hex.EncodeToString(ikm[:]) != r.ExpectedEphemeralIKM {
					t.Fatalf("scope %d recipient %d recomputed ephemeral_ikm mismatch", scopeKind, i)
				}
				skE, _, _ := ceDeriveKeyPair(t, ikm[:])
				enc, ct := ceSealBaseWithEphemeral(t, pk, ctx[:], epochKey, skE)
				if hex.EncodeToString(enc) != r.EncHex || hex.EncodeToString(ct) != r.CiphertextHex {
					t.Fatalf("scope %d recipient %d peer deterministic recompute mismatch", scopeKind, i)
				}
				if seenEnc[r.EncHex] {
					t.Fatalf("scope %d duplicate enc across recipients", scopeKind)
				}
				seenEnc[r.EncHex] = true
				pop := mustDecodeHex(t, r.EphemeralPoPHex)
				if !ceVerifyKeyPackagePoP(enc, ct, pk, ctx[:], pop) {
					t.Fatalf("scope %d recipient %d PoP failed", scopeKind, i)
				}
				kpHash := dispatch.HashFields("TRUEOPEN_KEY_PACKAGE_V1", enc, ct, pk, ctx[:], pop)
				if hex.EncodeToString(kpHash[:]) != r.KeyPackageHash {
					t.Fatalf("scope %d recipient %d key_package_hash mismatch", scopeKind, i)
				}
			}
		}
		checkScope(1, v.ValidatorSetHeight, 0, v.ValidatorRecipients)
		checkScope(2, v.PanelAssignmentHeight, v.PanelRound, v.PanelRecipients)
	})

	t.Run("segmented_aes_gcm_boundaries_and_epoch_aad", func(t *testing.T) {
		v := doc.SegmentedBoundaries
		key := mustDecodeHex(t, v.DataKeyHex)
		sess := mustDecodeHex(t, v.SessionIDHex)
		tid := mustDecodeHex(t, v.TaskIDHex)
		if len(v.InputBoundaries) != 4 {
			t.Fatalf("expected 4 boundary cases (0, 1, 65536, 65537), got %d", len(v.InputBoundaries))
		}
		for _, tc := range v.InputBoundaries {
			pt := cePatternPlaintext(tc.PlaintextSizeBytes)
			ptSum := sha256.Sum256(pt)
			if hex.EncodeToString(ptSum[:]) != tc.PlaintextSHA256Hex {
				t.Fatalf("%s plaintext sha mismatch", tc.Name)
			}
			ct, tag := ceEncryptAndDecryptSegmented(t, key, 0, func(segIdx uint64, isFinal byte) [32]byte {
				return dispatch.HashFields("TRUEOPEN_DATA_SEGMENT_AAD_V1",
					[]byte(v.ChainID), sess, tid, dispatch.Uint32(1), dispatch.Uint32(0), []byte(""), dispatch.Uint64(segIdx), []byte{isFinal})
			}, pt)
			ctSum := sha256.Sum256(ct)
			if len(ct) != tc.CiphertextSizeBytes || hex.EncodeToString(ctSum[:]) != tc.CiphertextSHA256Hex || hex.EncodeToString(tag) != tc.LastTagHex {
				t.Fatalf("%s segmented ciphertext mismatch", tc.Name)
			}
			if tc.CiphertextHex != "" && hex.EncodeToString(ct) != tc.CiphertextHex {
				t.Fatalf("%s full ciphertext hex mismatch", tc.Name)
			}
		}
		for _, ma := range v.MultiArtifact {
			pt := cePatternPlaintext(ma.PlaintextLen)
			ct, tag := ceEncryptAndDecryptSegmented(t, key, ma.ArtifactIndex, func(segIdx uint64, isFinal byte) [32]byte {
				return dispatch.HashFields("TRUEOPEN_DATA_SEGMENT_AAD_V1",
					[]byte(v.ChainID), sess, tid, dispatch.Uint32(3), dispatch.Uint32(1), []byte(ma.ArtifactID), dispatch.Uint64(segIdx), []byte{isFinal})
			}, pt)
			if hex.EncodeToString(ct) != ma.CiphertextHex || hex.EncodeToString(tag) != ma.LastTagHex {
				t.Fatalf("multi-artifact %s ciphertext mismatch", ma.ArtifactID)
			}
		}
		epochKey := mustDecodeHex(t, v.EpochKeyHex)
		workerRaw := mustDecodeHex(t, v.WorkerAddressRaw)
		epochCommit := mustDecodeHex(t, v.EpochKeyCommitHex)
		for _, eo := range v.EpochObjects {
			var pt []byte
			switch {
			case eo.PlaintextHex != "":
				pt = mustDecodeHex(t, eo.PlaintextHex)
			case eo.PlaintextUTF8 != "":
				pt = []byte(eo.PlaintextUTF8)
			default:
				pt = cePatternPlaintext(eo.PlaintextSizeBytes)
			}
			ct, tag := ceEncryptAndDecryptSegmented(t, epochKey, eo.ArtifactIndex, func(segIdx uint64, isFinal byte) [32]byte {
				return dispatch.HashFields("TRUEOPEN_ANCHOR_EPOCH_SEGMENT_AAD_V1",
					[]byte(v.ChainID), workerRaw, epochCommit, dispatch.Uint32(eo.ArtifactIndex), dispatch.Uint64(segIdx), []byte{isFinal})
			}, pt)
			if hex.EncodeToString(tag) != eo.LastTagHex {
				t.Fatalf("epoch object %s tag mismatch", eo.Name)
			}
			if eo.CiphertextHex != "" && hex.EncodeToString(ct) != eo.CiphertextHex {
				t.Fatalf("epoch object %s ciphertext mismatch", eo.Name)
			}
			if eo.CiphertextSHA256Hex != "" {
				sum := sha256.Sum256(ct)
				if len(ct) != eo.CiphertextSizeBytes || hex.EncodeToString(sum[:]) != eo.CiphertextSHA256Hex {
					t.Fatalf("epoch object %s sha mismatch", eo.Name)
				}
			}
		}
	})

	t.Run("aes_gcm_output_frames_and_ciphertext_mmr_proofs", func(t *testing.T) {
		v := doc.AESGCMOutputFrames
		key := mustDecodeHex(t, v.DataKeyHex)
		blk, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		gcm, err := cipher.NewGCM(blk)
		if err != nil {
			t.Fatal(err)
		}
		checkFrame := func(seq uint64, pt, wantCTHex string) {
			nonce := make([]byte, 12)
			binary.BigEndian.PutUint64(nonce[4:], seq)
			aad := dispatch.HashFields("TRUEOPEN_OUTPUT_FRAME_AAD_V1",
				[]byte(v.ChainID), mustDecodeHex(t, v.TaskIDHex), mustDecodeHex(t, v.DispatchTicketHash),
				dispatch.Uint32(v.StreamInstance), dispatch.Uint64(seq))
			got := gcm.Seal(nil, nonce, []byte(pt), aad[:])
			if hex.EncodeToString(got) != wantCTHex {
				t.Fatalf("seq %d output frame ciphertext mismatch", seq)
			}
			dec, err := gcm.Open(nil, nonce, got, aad[:])
			if err != nil || string(dec) != pt {
				t.Fatalf("seq %d output frame open failed: %v", seq, err)
			}
		}
		checkFrame(0, v.Seq0PT, v.Seq0CTHex)
		checkFrame(1, v.Seq1PT, v.Seq1CTHex)
		checkFrame(2, v.Seq2PT, v.Seq2CTHex)

		mmr := doc.CiphertextOutputMMR
		if len(mmr.FrameProofs) != 3 ||
			mmr.FrameProofs[0].CiphertextFrameHex != v.Seq0CTHex ||
			mmr.FrameProofs[1].CiphertextFrameHex != v.Seq1CTHex ||
			mmr.FrameProofs[2].CiphertextFrameHex != v.Seq2CTHex {
			t.Fatal("aes_gcm_output_frames ciphertexts do not match ciphertext_output_mmr leaves byte-for-byte")
		}
		wantRoot := mustDecodeHash32(t, mmr.CiphertextOutputRoot)
		for _, fp := range mmr.FrameProofs {
			frame := mustDecodeHex(t, fp.CiphertextFrameHex)
			leaf := ceMMRLeaf(mmr.Domain, fp.Seq, frame)
			if hex.EncodeToString(leaf[:]) != fp.LeafHashHex {
				t.Fatalf("seq %d MMR leaf hash mismatch", fp.Seq)
			}
			sibs := make([][32]byte, len(fp.SubtreeSiblingsHex))
			for i, h := range fp.SubtreeSiblingsHex {
				sibs[i] = mustDecodeHash32(t, h)
			}
			others := make([][32]byte, len(fp.OtherPeaksHex))
			for i, h := range fp.OtherPeaksHex {
				others[i] = mustDecodeHash32(t, h)
			}
			if !ceVerifyCiphertextFrameProof(mmr.Domain, mmr.LeafCount, fp.Seq, frame, sibs, others, wantRoot) {
				t.Fatalf("seq %d CiphertextFrameProofV1 verification failed", fp.Seq)
			}
			// Negative: tampered frame byte MUST fail inclusion proof
			badFrame := append([]byte(nil), frame...)
			badFrame[0] ^= 0x01
			if ceVerifyCiphertextFrameProof(mmr.Domain, mmr.LeafCount, fp.Seq, badFrame, sibs, others, wantRoot) {
				t.Fatalf("seq %d tampered frame unexpectedly passed MMR proof", fp.Seq)
			}
		}
	})

	t.Run("signed_encrypted_input_envelope_and_key_delivery_auth_eip712", func(t *testing.T) {
		v := doc.SignedEncryptedInputEnvelope
		key := mustDecodeHex(t, v.InputKeyHex)
		sess := mustDecodeHex(t, v.SessionIDHex)
		tid := mustDecodeHex(t, v.TaskIDHex)
		orderDig := mustDecodeHex(t, v.OrderDigestHex)
		salt := mustDecodeHex(t, v.GenParamsSaltHex)
		saltedDig := dispatch.HashFields("TRUEOPEN_SALTED_GENERATION_PARAMS_V1", []byte(v.ChainID), tid, []byte(v.CanonicalFullGenParams), salt)
		if hex.EncodeToString(saltedDig[:]) != v.SaltedGenParamsDigest {
			t.Fatal("salted_generation_params_digest mismatch")
		}
		keyCommit := dispatch.HashFields("TRUEOPEN_DATA_KEY_COMMITMENT_V1", []byte(v.ChainID), dispatch.Uint32(1), dispatch.Uint32(0), key)
		if hex.EncodeToString(keyCommit[:]) != v.InputKeyCommitmentHex {
			t.Fatal("input_key_commitment mismatch")
		}
		attDig := dispatch.HashFields("TRUEOPEN_SALTED_GENERATION_PARAMS_ATTESTATION_V1", dispatch.Uint32(1), []byte(v.ChainID), tid, orderDig, keyCommit[:], saltedDig[:])
		if hex.EncodeToString(attDig[:]) != v.AttestationDigestHex {
			t.Fatal("attestation_digest mismatch")
		}
		dom := eip712.Domain{Name: "TrueOpen Salted Generation Params", Version: "1", ChainID: strconv.FormatUint(v.SignatureChainID, 10)}
		domSep, err := dom.Separator()
		if err != nil || hex.EncodeToString(domSep[:]) != v.EIP712DomainSepHex {
			t.Fatalf("SaltedGenerationParams EIP-712 domain separator mismatch: %v", err)
		}
		primary, types, err := eip712.ParseEncodeType("SaltedGenerationParams(string chainId,bytes32 taskId,bytes32 orderDigest,bytes32 inputKeyCommitment,bytes32 saltedGenerationParamsDigest,bytes32 attestationDigest)")
		if err != nil {
			t.Fatal(err)
		}
		sh, err := types.HashStruct(primary, map[string]any{
			"chainId":                      v.ChainID,
			"taskId":                       v.TaskIDHex,
			"orderDigest":                  v.OrderDigestHex,
			"inputKeyCommitment":           v.InputKeyCommitmentHex,
			"saltedGenerationParamsDigest": v.SaltedGenParamsDigest,
			"attestationDigest":            v.AttestationDigestHex,
		})
		if err != nil {
			t.Fatal(err)
		}
		sd := eip712.SigningDigest(domSep, sh)
		if hex.EncodeToString(sd[:]) != v.EIP712SigningDigestHex {
			t.Fatal("SaltedGenerationParams EIP-712 signing digest mismatch")
		}
		rec, err := eip712.Recover(sd, mustDecodeHex(t, v.UserSignatureHex))
		if err != nil || hex.EncodeToString(rec[:]) != v.SignerAddressHex {
			t.Fatalf("SaltedGenerationParams EIP-712 signature recovery mismatch: err=%v got=%x", err, rec)
		}

		// Strictly protobuf-decode EncryptedInputEnvelopeV1 (fields 1..4 ONLY, no attestation cycle!).
		envPT := mustDecodeHex(t, v.EnvelopePlaintextPBHex)
		envFields := cePBDecode(t, envPT)
		cePBAssertAllowed(t, envFields, 1, 2, 3, 4)
		if cePBVarintOne(t, envFields, 1) != 1 {
			t.Fatal("EncryptedInputEnvelopeV1 schema_version != 1")
		}
		if string(cePBBytesOne(t, envFields, 2)) != v.UserInputPayloadUTF8 {
			t.Fatal("EncryptedInputEnvelopeV1 user_input_payload mismatch")
		}
		if string(cePBBytesOne(t, envFields, 3)) != v.CanonicalFullGenParams {
			t.Fatal("EncryptedInputEnvelopeV1 canonical_full_generation_params_json mismatch")
		}
		if !bytes.Equal(cePBBytesOne(t, envFields, 4), salt) {
			t.Fatal("EncryptedInputEnvelopeV1 generation_params_salt mismatch")
		}

		envCT, envTag := ceEncryptAndDecryptSegmented(t, key, 0, func(segIdx uint64, isFinal byte) [32]byte {
			return dispatch.HashFields("TRUEOPEN_DATA_SEGMENT_AAD_V1",
				[]byte(v.ChainID), sess, tid, dispatch.Uint32(1), dispatch.Uint32(0), []byte(""), dispatch.Uint64(segIdx), []byte{isFinal})
		}, envPT)
		envSum := sha256.Sum256(envCT)
		if hex.EncodeToString(envCT) != v.EnvelopeCiphertextHex || hex.EncodeToString(envTag) != v.EnvelopeLastTagHex || hex.EncodeToString(envSum[:]) != v.EnvelopeCiphertextSHA {
			t.Fatal("EncryptedInputEnvelopeV1 ciphertext mismatch")
		}

		// Strictly protobuf-decode SaltedGenerationParamsAttestationV1 (fields 1..9) and SaltedGenerationParamsForwardingV1 (fields 1..4).
		attPB := mustDecodeHex(t, v.AttestationPBHex)
		attFields := cePBDecode(t, attPB)
		cePBAssertAllowed(t, attFields, 1, 2, 3, 4, 5, 6, 7, 8, 9)
		if cePBVarintOne(t, attFields, 1) != 1 ||
			string(cePBBytesOne(t, attFields, 2)) != v.ChainID ||
			!bytes.Equal(cePBBytesOne(t, attFields, 3), tid) ||
			!bytes.Equal(cePBBytesOne(t, attFields, 4), keyCommit[:]) ||
			!bytes.Equal(cePBBytesOne(t, attFields, 5), saltedDig[:]) ||
			string(cePBBytesOne(t, attFields, 6)) != "eip712" ||
			hex.EncodeToString(cePBBytesOne(t, attFields, 7)) != v.UserSignatureHex ||
			cePBVarintOne(t, attFields, 8) != v.SignatureChainID ||
			!bytes.Equal(cePBBytesOne(t, attFields, 9), orderDig) {
			t.Fatal("SaltedGenerationParamsAttestationV1 protobuf field mismatch")
		}
		fwdFields := cePBDecode(t, mustDecodeHex(t, v.ForwardingPBHex))
		cePBAssertAllowed(t, fwdFields, 1, 2, 3, 4)
		if cePBVarintOne(t, fwdFields, 1) != 1 ||
			string(cePBBytesOne(t, fwdFields, 2)) != v.CanonicalFullGenParams ||
			!bytes.Equal(cePBBytesOne(t, fwdFields, 3), salt) ||
			!bytes.Equal(cePBBytesOne(t, fwdFields, 4), attPB) {
			t.Fatal("SaltedGenerationParamsForwardingV1 protobuf field mismatch")
		}

		// Verify REAL signed_encrypted_order (TaskOrderV3 -> TRUEOPEN_TASK_ORDER_V3 == order_digest_hex
		// + EIP-712 SignedOrderV2 signature recovery + linkage to input_hash, input_key_commitment, user_recipient_pubkey).
		ord := doc.SignedEncryptedOrder
		orderPB := mustDecodeHex(t, ord.TaskOrderPBHex)
		signedOrderPB := mustDecodeHex(t, ord.SignedOrderPBHex)
		if err := dispatch.ValidateMessage("task.v1.TaskOrderV3", orderPB); err != nil {
			t.Fatalf("TaskOrderV3 ValidateMessage failed: %v", err)
		}
		if err := dispatch.ValidateMessage("task.v1.SignedOrderV2", signedOrderPB); err != nil {
			t.Fatalf("SignedOrderV2 ValidateMessage failed: %v", err)
		}
		soFields := cePBDecode(t, signedOrderPB)
		cePBAssertAllowed(t, soFields, 1, 2, 3, 4)
		if !bytes.Equal(cePBBytesOne(t, soFields, 1), orderPB) ||
			string(cePBBytesOne(t, soFields, 2)) != "eip712" ||
			hex.EncodeToString(cePBBytesOne(t, soFields, 3)) != ord.UserSignatureHex ||
			cePBVarintOne(t, soFields, 4) != ord.SignatureChainID {
			t.Fatal("SignedOrderV2 fields mismatch")
		}
		oFields := cePBDecode(t, orderPB)
		if string(cePBBytesOne(t, oFields, 2)) != ord.ChainID ||
			string(cePBBytesOne(t, oFields, 3)) != ord.UserAddress ||
			hex.EncodeToString(cePBBytesOne(t, oFields, 4)) != v.SessionIDHex ||
			hex.EncodeToString(cePBBytesOne(t, oFields, 9)) != v.EnvelopeCiphertextSHA ||
			cePBVarintOne(t, oFields, 10) != uint64(len(mustDecodeHex(t, v.EnvelopeCiphertextHex))) ||
			cePBVarintOne(t, oFields, 26) != 2 ||
			hex.EncodeToString(cePBBytesOne(t, oFields, 27)) != v.InputKeyCommitmentHex ||
			hex.EncodeToString(cePBBytesOne(t, oFields, 28)) != ord.UserRecipientPubkeyHex {
			t.Fatal("TaskOrderV3 fields disagree with encrypted input envelope / key commitment / user_recipient_pubkey")
		}
		userRaw20, err := dispatch.AddressBytes(ord.UserAddress)
		if err != nil {
			t.Fatal(err)
		}
		// Project generation_params, amounts, and deadline_policy directly from decoded TaskOrderV3 protobuf bytes (no hardcoded literals).
		gpFields := cePBDecode(t, cePBBytesOne(t, oFields, 13))
		cePBAssertAllowed(t, gpFields, 1, 2, 3, 4)
		dpFields := cePBDecode(t, cePBBytesOne(t, gpFields, 4))
		cePBAssertAllowed(t, dpFields, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
		if len(dpFields[9]) != 0 || len(dpFields[10]) != 0 {
			t.Fatal("encrypted TaskOrderV3 must redact stop_sequences and stop_token_ids")
		}
		samplingByte := byte(0)
		if cePBVarintOpt(t, dpFields, 1) != 0 {
			samplingByte = 1
		}
		decFrame := dispatch.FieldFrame(
			[]byte{samplingByte},
			dispatch.Uint32(uint32(cePBVarintOpt(t, dpFields, 2))),
			dispatch.Uint32(uint32(cePBVarintOpt(t, dpFields, 3))),
			dispatch.Uint32(uint32(cePBVarintOpt(t, dpFields, 4))),
			dispatch.Uint64(cePBVarintOpt(t, dpFields, 5)),
			dispatch.Uint32(uint32(cePBVarintOpt(t, dpFields, 6))),
			dispatch.Uint32(uint32(cePBVarintOpt(t, dpFields, 7))),
			dispatch.Uint32(uint32(cePBVarintOpt(t, dpFields, 8))),
			dispatch.FieldFrame(dispatch.Uint32(0)),
			dispatch.FieldFrame(dispatch.Uint32(0)),
		)
		genFrame := dispatch.FieldFrame(
			dispatch.Uint32(uint32(cePBVarintOne(t, gpFields, 1))),
			dispatch.Uint64(cePBVarintOne(t, gpFields, 2)),
			dispatch.Uint64(cePBVarintOne(t, gpFields, 3)),
			decFrame,
		)
		decodeAmount := func(fieldNum uint32) []byte {
			af := cePBDecode(t, cePBBytesOne(t, oFields, fieldNum))
			cePBAssertAllowed(t, af, 1)
			return cePBBytesOne(t, af, 1)
		}
		priceBid := decodeAmount(14)
		maxFee := decodeAmount(15)
		assignPrioFee := decodeAmount(16)
		txFeeReserve := decodeAmount(17)
		dlFields := cePBDecode(t, cePBBytesOne(t, oFields, 20))
		cePBAssertAllowed(t, dlFields, 1)
		deadlinePolicyFrame := dispatch.FieldFrame(dispatch.Uint32(uint32(cePBVarintOpt(t, dlFields, 1))))
		recomputedOrderDigest := dispatch.HashFields("TRUEOPEN_TASK_ORDER_V3",
			dispatch.Uint32(uint32(cePBVarintOne(t, oFields, 1))), []byte(ord.ChainID), userRaw20, cePBBytesOne(t, oFields, 4),
			dispatch.Uint64(cePBVarintOne(t, oFields, 5)), cePBBytesOne(t, oFields, 6),
			dispatch.Uint32(uint32(cePBVarintOne(t, oFields, 7))), dispatch.Uint32(uint32(cePBVarintOne(t, oFields, 8))),
			cePBBytesOne(t, oFields, 9), dispatch.Uint64(cePBVarintOne(t, oFields, 10)),
			dispatch.Uint32(uint32(cePBVarintOne(t, oFields, 11))), dispatch.Uint32(uint32(cePBVarintOne(t, oFields, 12))),
			genFrame,
			dispatch.FieldFrame(priceBid), dispatch.FieldFrame(maxFee),
			dispatch.FieldFrame(assignPrioFee), dispatch.FieldFrame(txFeeReserve),
			dispatch.Uint64(cePBVarintOne(t, oFields, 18)), dispatch.Uint64(cePBVarintOne(t, oFields, 19)),
			deadlinePolicyFrame, dispatch.Uint64(cePBVarintOne(t, oFields, 21)),
			dispatch.Uint64(cePBVarintOne(t, oFields, 22)), cePBBytesOne(t, oFields, 24),
			cePBBytesOne(t, oFields, 25), dispatch.Uint32(uint32(cePBVarintOne(t, oFields, 26))), cePBBytesOne(t, oFields, 27),
			cePBBytesOne(t, oFields, 28),
		)
		if hex.EncodeToString(recomputedOrderDigest[:]) != ord.OrderDigestHex || ord.OrderDigestHex != v.OrderDigestHex {
			t.Fatalf("recomputed TRUEOPEN_TASK_ORDER_V3 mismatch: got %x want %s", recomputedOrderDigest, ord.OrderDigestHex)
		}
		ordDom := eip712.Domain{Name: "TrueOpen Task Order", Version: "3", ChainID: strconv.FormatUint(ord.SignatureChainID, 10)}
		ordDomSep, err := ordDom.Separator()
		if err != nil || hex.EncodeToString(ordDomSep[:]) != ord.EIP712DomainSepHex {
			t.Fatalf("TaskOrder EIP-712 domain separator mismatch: %v", err)
		}
		ordPrimary, ordTypes, err := eip712.ParseEncodeType("TaskOrder(string chainId,string user,bytes32 sessionId,uint64 orderSequence,bytes32 modelId,uint32 profileVersion,string maxFee,string feeDenom,uint64 earliestSubmitHeight,uint64 orderExpireHeight,bytes32 taskHash)")
		if err != nil {
			t.Fatal(err)
		}
		ordSH, err := ordTypes.HashStruct(ordPrimary, map[string]any{
			"chainId":              ord.ChainID,
			"user":                 ord.UserAddress,
			"sessionId":            v.SessionIDHex,
			"orderSequence":        strconv.FormatUint(cePBVarintOne(t, oFields, 5), 10),
			"modelId":              hex.EncodeToString(cePBBytesOne(t, oFields, 6)),
			"profileVersion":       strconv.FormatUint(cePBVarintOne(t, oFields, 7), 10),
			"maxFee":               string(maxFee),
			"feeDenom":             ord.FeeDenom,
			"earliestSubmitHeight": strconv.FormatUint(cePBVarintOne(t, oFields, 18), 10),
			"orderExpireHeight":    strconv.FormatUint(cePBVarintOne(t, oFields, 19), 10),
			"taskHash":             ord.OrderDigestHex,
		})
		if err != nil {
			t.Fatal(err)
		}
		ordSD := eip712.SigningDigest(ordDomSep, ordSH)
		if hex.EncodeToString(ordSD[:]) != ord.EIP712SigningDigestHex {
			t.Fatal("TaskOrder EIP-712 signing digest mismatch")
		}
		ordRec, err := eip712.Recover(ordSD, mustDecodeHex(t, ord.UserSignatureHex))
		if err != nil || hex.EncodeToString(ordRec[:]) != ord.SignerAddressHex || ord.SignerAddressHex != v.SignerAddressHex {
			t.Fatalf("TaskOrder EIP-712 signature recovery mismatch: err=%v got=%x", err, ordRec)
		}

		// Verify order-bound P-256 Schnorr InputKeyDeliveryAuthorizationV1 against TaskOrderV3.user_recipient_pubkey
		// AND cross-check against the REAL signed dispatch_offer_notice_v1, dispatch_input_response_v1_encrypted, and input_ready_ack_v1!
		ka := doc.SignedInputKeyDeliveryAuth
		if ka.UserRecipientPubkeyHex != ord.UserRecipientPubkeyHex {
			t.Fatal("InputKeyDeliveryAuthorizationV1 user_recipient_pubkey differs from TaskOrderV3")
		}
		kaSig := mustDecodeHex(t, ka.UserPoPSignatureHex)
		kaPk := mustDecodeHex(t, ka.UserRecipientPubkeyHex)
		kaDig := dispatch.HashFields("TRUEOPEN_INPUT_KEY_DELIVERY_AUTH_V1",
			dispatch.Uint32(1), []byte(ka.ChainID), mustDecodeHex(t, ka.SessionIDHex), mustDecodeHex(t, ka.TaskIDHex),
			mustDecodeHex(t, ka.DispatchTicketHashHex), mustDecodeHex(t, ka.KeyPackageHashHex), kaPk, kaSig[:65])
		if hex.EncodeToString(kaDig[:]) != ka.ChallengeDigestHex {
			t.Fatal("InputKeyDeliveryAuthorizationV1 challenge_digest mismatch")
		}
		if !ceVerifyInputKeyDeliveryAuth(ka.ChainID, mustDecodeHex(t, ka.SessionIDHex), mustDecodeHex(t, ka.TaskIDHex),
			mustDecodeHex(t, ka.DispatchTicketHashHex), mustDecodeHex(t, ka.KeyPackageHashHex), kaPk, kaSig) {
			t.Fatal("InputKeyDeliveryAuthorizationV1 P-256 Schnorr signature verification failed")
		}
		// Tampered key_package_hash MUST fail Schnorr auth
		badKPH := append([]byte(nil), mustDecodeHex(t, ka.KeyPackageHashHex)...)
		badKPH[0] ^= 0x01
		if ceVerifyInputKeyDeliveryAuth(ka.ChainID, mustDecodeHex(t, ka.SessionIDHex), mustDecodeHex(t, ka.TaskIDHex),
			mustDecodeHex(t, ka.DispatchTicketHashHex), badKPH, kaPk, kaSig) {
			t.Fatal("InputKeyDeliveryAuthorizationV1 accepted tampered key_package_hash")
		}
		kaFields := cePBDecode(t, mustDecodeHex(t, ka.AuthProtobufHex))
		cePBAssertAllowed(t, kaFields, 1, 2, 3, 4, 5, 6, 7, 8)
		if cePBVarintOne(t, kaFields, 1) != 1 ||
			string(cePBBytesOne(t, kaFields, 2)) != ka.ChainID ||
			hex.EncodeToString(cePBBytesOne(t, kaFields, 3)) != ka.SessionIDHex ||
			hex.EncodeToString(cePBBytesOne(t, kaFields, 4)) != ka.TaskIDHex ||
			hex.EncodeToString(cePBBytesOne(t, kaFields, 5)) != ka.DispatchTicketHashHex ||
			hex.EncodeToString(cePBBytesOne(t, kaFields, 6)) != ka.KeyPackageHashHex ||
			hex.EncodeToString(cePBBytesOne(t, kaFields, 7)) != ka.UserRecipientPubkeyHex ||
			hex.EncodeToString(cePBBytesOne(t, kaFields, 8)) != ka.UserPoPSignatureHex {
			t.Fatal("InputKeyDeliveryAuthorizationV1 protobuf fields mismatch")
		}

		// Cross-link signed dispatch vectors to input envelope, attestation, key delivery auth, input_ready_ack_v1, and output frames!
		vecByName := map[string]string{}
		for _, sv := range doc.Vectors {
			if sv.ProtobufHex != "" {
				vecByName[sv.Name] = sv.ProtobufHex
			}
		}
		offerRaw := mustDecodeHex(t, vecByName["dispatch_offer_notice_v1"])
		offerFields := cePBDecode(t, offerRaw)
		ticketDig, err := dispatch.SigningDigest("task.v1.DispatchTicketV1", cePBBytesOne(t, offerFields, 3))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(ticketDig[:]) != ka.DispatchTicketHashHex ||
			hex.EncodeToString(ticketDig[:]) != doc.AESGCMOutputFrames.DispatchTicketHash {
			t.Fatal("signed_input_key_delivery_auth / aes_gcm_output_frames ticket hash differs from dispatch_offer_notice_v1")
		}
		inputRespRaw := mustDecodeHex(t, vecByName["dispatch_input_response_v1_encrypted"])
		inputRespFields := cePBDecode(t, inputRespRaw)
		if hex.EncodeToString(cePBBytesOne(t, inputRespFields, 3)) != v.EnvelopeCiphertextSHA ||
			hex.EncodeToString(cePBBytesOne(t, inputRespFields, 5)) != v.EnvelopeCiphertextHex ||
			hex.EncodeToString(cePBBytesOne(t, inputRespFields, 10)) != ka.KeyPackageHashHex ||
			!bytes.Equal(cePBBytesOne(t, inputRespFields, 13), attPB) {
			t.Fatal("dispatch_input_response_v1_encrypted fields disagree with signed_encrypted_input_envelope / signed_input_key_delivery_auth")
		}
		deliveredAttDig := dispatch.HashFields("TRUEOPEN_DELIVERED_SALTED_PARAMS_ATTESTATION_V1",
			dispatch.Uint32(1), []byte(v.ChainID), tid, orderDig, keyCommit[:], saltedDig[:],
			[]byte("eip712"), mustDecodeHex(t, v.UserSignatureHex), dispatch.Uint64(v.SignatureChainID))
		rcptFields := cePBDecode(t, cePBBytesOne(t, inputRespFields, 12))
		if !bytes.Equal(cePBBytesOne(t, rcptFields, 11), deliveredAttDig[:]) {
			t.Fatal("delivery_receipt delivered_attestation_digest disagrees with chunk-0 SaltedGenerationParamsAttestationV1")
		}
		// Flipping 1 bit in user_signature MUST change delivered_attestation_digest (preventing invalid-sig substitution)!
		flippedSig := append([]byte(nil), mustDecodeHex(t, v.UserSignatureHex)...)
		flippedSig[0] ^= 0x01
		altDeliveredAttDig := dispatch.HashFields("TRUEOPEN_DELIVERED_SALTED_PARAMS_ATTESTATION_V1",
			dispatch.Uint32(1), []byte(v.ChainID), tid, orderDig, keyCommit[:], saltedDig[:],
			[]byte("eip712"), flippedSig, dispatch.Uint64(v.SignatureChainID))
		if altDeliveredAttDig == deliveredAttDig {
			t.Fatal("delivered_attestation_digest failed to bind user_signature")
		}
		readyAckFields := cePBDecode(t, mustDecodeHex(t, vecByName["input_ready_ack_v1"]))
		if hex.EncodeToString(cePBBytesOne(t, readyAckFields, 9)) != v.SaltedGenParamsDigest {
			t.Fatal("input_ready_ack_v1 salted_generation_params_digest disagrees with signed_encrypted_input_envelope")
		}
		paramsClaimFields := cePBDecode(t, mustDecodeHex(t, vecByName["input_unavailable_claim_v1_params_mismatch"]))
		if len(paramsClaimFields[10]) != 0 || !bytes.Equal(cePBBytesOne(t, paramsClaimFields, 13), deliveredAttDig[:]) {
			t.Fatal("input_unavailable_claim_v1_params_mismatch must omit shared_secret_proof and match delivered_attestation_digest")
		}
		// Honest Reason 3 fixture MUST name a distinct mismatched key_package_hash AND its embedded
		// SharedSecretProofV1 MUST verify DLEQ and open the referenced package to wrong_key != K_in!
		r3 := doc.HonestReason3Mismatch
		r3Enc := mustDecodeHex(t, r3.EncHex)
		r3CT := mustDecodeHex(t, r3.CiphertextHex)
		r3PK := mustDecodeHex(t, r3.WorkerRecipientPubkeyHex)
		r3Ctx := mustDecodeHex(t, r3.ContextDigestHex)
		r3PoP := mustDecodeHex(t, r3.EphemeralPoPHex)
		if !ceVerifyKeyPackagePoP(r3Enc, r3CT, r3PK, r3Ctx, r3PoP) {
			t.Fatal("honest_reason3_input_key_mismatch KeyPackageV1 PoP failed")
		}
		r3KPHash := dispatch.HashFields("TRUEOPEN_KEY_PACKAGE_V1", r3Enc, r3CT, r3PK, r3Ctx, r3PoP)
		if hex.EncodeToString(r3KPHash[:]) != r3.KeyPackageHash || r3.KeyPackageHash == ka.KeyPackageHashHex {
			t.Fatal("honest_reason3_input_key_mismatch key_package_hash mismatch or collided with chunk-0 package")
		}
		reason3Fields := cePBDecode(t, mustDecodeHex(t, vecByName["input_unavailable_claim_v1"]))
		if hex.EncodeToString(cePBBytesOne(t, reason3Fields, 5)) != r3.KeyPackageHash {
			t.Fatal("input_unavailable_claim_v1 key_package_hash disagrees with honest_reason3_input_key_mismatch")
		}
		r3DLEQ := cePBDecode(t, cePBBytesOne(t, reason3Fields, 10))
		cePBAssertAllowed(t, r3DLEQ, 1, 2, 3, 4)
		r3DH := cePBBytesOne(t, r3DLEQ, 1)
		if !ceVerifyDLEQ(r3.ChainID, r3PK, r3Enc, r3DH, cePBBytesOne(t, r3DLEQ, 2), cePBBytesOne(t, r3DLEQ, 3), cePBBytesOne(t, r3DLEQ, 4), r3Ctx) {
			t.Fatal("input_unavailable_claim_v1 (reason 3) DLEQ proof failed against honest_reason3_input_key_mismatch")
		}
		openedR3, err := ceOpenBaseWithDH(r3DH[1:33], r3Enc, r3PK, r3Ctx, r3CT)
		if err != nil || hex.EncodeToString(openedR3) != r3.WrongKeyHex || hex.EncodeToString(openedR3) == v.InputKeyHex {
			t.Fatalf("input_unavailable_claim_v1 (reason 3) did not open to distinct wrong_key: err=%v", err)
		}
		openedR3Commit := dispatch.HashFields("TRUEOPEN_DATA_KEY_COMMITMENT_V1", []byte(r3.ChainID), dispatch.Uint32(1), dispatch.Uint32(0), openedR3)
		if hex.EncodeToString(openedR3Commit[:]) == r3.OrderInputKeyCommitHex || r3.OrderInputKeyCommitHex != v.InputKeyCommitmentHex {
			t.Fatal("input_unavailable_claim_v1 (reason 3) opened key unexpectedly matched order input_key_commitment")
		}
		// Distinct keys across distinct object roles (M6 key separation)
		if v.InputKeyHex == doc.AESGCMOutputFrames.DataKeyHex ||
			v.InputKeyHex == doc.MultiMemberAnchorEpoch.EpochKeyHex ||
			doc.AESGCMOutputFrames.DataKeyHex == doc.MultiMemberAnchorEpoch.EpochKeyHex {
			t.Fatal("object keys reused across distinct encrypted roles")
		}
	})

	t.Run("multi_member_anchor_epoch_end_to_end_linkage", func(t *testing.T) {
		ep := doc.MultiMemberAnchorEpoch
		if ep.EpochManifestHashHex != doc.AnchorEpochRecompute.EpochManifestHash {
			t.Fatal("multi_member_anchor_epoch manifest hash must match anchor_epoch_deterministic_recompute")
		}
		if len(doc.SegmentedBoundaries.EpochObjects) < 2 {
			t.Fatal("missing epoch_shared_objects")
		}
		manObj := doc.SegmentedBoundaries.EpochObjects[0]
		proofObj := doc.SegmentedBoundaries.EpochObjects[1]
		if manObj.CiphertextSHA256Hex != ep.EpochManifestHashHex {
			t.Fatal("encrypted AnchorEpochManifestV1 ciphertext SHA-256 differs from epoch_manifest_hash")
		}
		if proofObj.CiphertextSHA256Hex != ep.EpochProofHashHex || proofObj.PlaintextSHA256Hex != ep.ProofPlaintextHashHex {
			t.Fatal("encrypted proof_package hashes differ from multi_member_anchor_epoch")
		}
		if len(ep.Members) != 2 {
			t.Fatalf("expected 2 epoch members, got %d", len(ep.Members))
		}

		// Encrypt proof_package, verify ciphertext digest, then DECRYPT proofCT and hash the DECRYPTED plaintext bytes!
		epochKey := mustDecodeHex(t, ep.EpochKeyHex)
		workerRaw := mustDecodeHex(t, doc.SegmentedBoundaries.WorkerAddressRaw)
		epochCommit := mustDecodeHex(t, ep.EpochKeyCommitHex)
		proofAADFor := func(segIdx uint64, isFinal byte) [32]byte {
			return dispatch.HashFields("TRUEOPEN_ANCHOR_EPOCH_SEGMENT_AAD_V1",
				[]byte(ep.ChainID), workerRaw, epochCommit, dispatch.Uint32(proofObj.ArtifactIndex), dispatch.Uint64(segIdx), []byte{isFinal})
		}
		proofCT, _ := ceEncryptAndDecryptSegmented(t, epochKey, proofObj.ArtifactIndex, proofAADFor, cePatternPlaintext(proofObj.PlaintextSizeBytes))
		proofCTSum := sha256.Sum256(proofCT)
		if hex.EncodeToString(proofCTSum[:]) != ep.EpochProofHashHex {
			t.Fatal("recomputed encrypted proof_package SHA-256 mismatch")
		}
		decryptedProofPT := ceDecryptSegmented(t, epochKey, proofObj.ArtifactIndex, proofAADFor, proofCT)
		recomputedProofPlainHash := sha256.Sum256(decryptedProofPT)

		// Decrypt AnchorEpochManifestV1 ciphertext directly under epochKey and strictly protobuf-decode every field!
		manCT := mustDecodeHex(t, manObj.CiphertextHex)
		manPT := ceDecryptSegmented(t, epochKey, 0, func(segIdx uint64, isFinal byte) [32]byte {
			return dispatch.HashFields("TRUEOPEN_ANCHOR_EPOCH_SEGMENT_AAD_V1",
				[]byte(ep.ChainID), workerRaw, epochCommit, dispatch.Uint32(0), dispatch.Uint64(segIdx), []byte{isFinal})
		}, manCT)
		manFields := cePBDecode(t, manPT)
		cePBAssertAllowed(t, manFields, 1, 2, 3, 4, 5, 6)
		if cePBVarintOne(t, manFields, 1) != 1 ||
			string(cePBBytesOne(t, manFields, 2)) != ep.ChainID ||
			string(cePBBytesOne(t, manFields, 3)) != ep.WorkerOperatorAddress ||
			!bytes.Equal(cePBBytesOne(t, manFields, 4), recomputedProofPlainHash[:]) ||
			cePBVarintOne(t, manFields, 5) != uint64(len(decryptedProofPT)) {
			t.Fatal("decoded AnchorEpochManifestV1 header fields mismatch")
		}
		memberTaskIDs := manFields[6]
		if len(memberTaskIDs) != len(ep.Members) {
			t.Fatalf("decoded member_task_ids count %d != %d", len(memberTaskIDs), len(ep.Members))
		}
		wrapBlk, err := aes.NewCipher(epochKey)
		if err != nil {
			t.Fatal(err)
		}
		wrapGCM, err := cipher.NewGCM(wrapBlk)
		if err != nil {
			t.Fatal(err)
		}

		seenKeys := map[string]bool{
			doc.SignedEncryptedInputEnvelope.InputKeyHex: true,
			doc.AESGCMOutputFrames.DataKeyHex:            true,
			ep.EpochKeyHex:                               true,
			doc.HPKERoundtrip.DataKeyHex:                 true,
		}
		var memFrames [][]byte
		memFrames = append(memFrames, dispatch.Uint32(uint32(len(ep.Members))))
		for i, m := range ep.Members {
			tid := mustDecodeHex(t, m.TaskIDHex)
			if i > 0 && bytes.Compare(mustDecodeHex(t, ep.Members[i-1].TaskIDHex), tid) >= 0 {
				t.Fatal("epoch members must be sorted strictly ascending by task_id")
			}
			if !bytes.Equal(memberTaskIDs[i].bytes, tid) {
				t.Fatalf("decoded AnchorEpochManifestV1.member_task_ids[%d] mismatch", i)
			}
			mk := mustDecodeHex(t, m.MaterialKeyHex)
			if seenKeys[m.MaterialKeyHex] {
				t.Fatalf("member %d material_key reuses another key", i)
			}
			seenKeys[m.MaterialKeyHex] = true
			mc := dispatch.HashFields("TRUEOPEN_DATA_KEY_COMMITMENT_V1", []byte(ep.ChainID), dispatch.Uint32(5), dispatch.Uint32(5), mk)
			if hex.EncodeToString(mc[:]) != m.MaterialKeyCommit {
				t.Fatalf("member %d material_key_commitment mismatch", i)
			}
			wrapped := mustDecodeHex(t, m.WrappedMaterialKeyHex)
			if len(wrapped) != 48 {
				t.Fatalf("member %d wrapped_material_key must be 48 bytes, got %d", i, len(wrapped))
			}
			nonce := make([]byte, 12)
			binary.BigEndian.PutUint32(nonce[:4], 2)
			binary.BigEndian.PutUint64(nonce[4:], uint64(i))
			wrapAAD := dispatch.HashFields("TRUEOPEN_ANCHOR_MATERIAL_KEY_WRAP_AAD_V1",
				[]byte(ep.ChainID), workerRaw, epochCommit, tid, mc[:], dispatch.Uint32(uint32(i)))
			unwrapped, err := wrapGCM.Open(nil, nonce, wrapped, wrapAAD[:])
			if err != nil || !bytes.Equal(unwrapped, mk) {
				t.Fatalf("member %d on-chain wrapped_material_key unwrap failed: %v", i, err)
			}
			// Negative: wrong member_index AAD MUST fail unwrap!
			wrongAAD := dispatch.HashFields("TRUEOPEN_ANCHOR_MATERIAL_KEY_WRAP_AAD_V1",
				[]byte(ep.ChainID), workerRaw, epochCommit, tid, mc[:], dispatch.Uint32(uint32(i+1)))
			if _, err := wrapGCM.Open(nil, nonce, wrapped, wrongAAD[:]); err == nil {
				t.Fatalf("member %d wrapped_material_key unexpectedly unwrapped under wrong member_index AAD", i)
			}
			memFrames = append(memFrames, dispatch.FieldFrame(tid, mustDecodeHex(t, m.OpeningHashHex), mc[:]))
		}
		rep := dispatch.FieldFrame(memFrames...)
		scope := dispatch.HashFields("TRUEOPEN_ANCHOR_EPOCH_AUDIT_SCOPE_V1",
			[]byte(ep.ChainID), mustDecodeHex(t, ep.EpochManifestHashHex), mustDecodeHex(t, ep.EpochProofHashHex), rep)
		if hex.EncodeToString(scope[:]) != ep.EpochAuditScopeHex {
			t.Fatal("recomputed epoch_audit_scope_hash mismatch")
		}
	})

	t.Run("panel_quorum_cases", func(t *testing.T) {
		if len(doc.PanelQuorumCases) < 6 {
			t.Fatalf("expected >= 6 panel_quorum_cases, got %d", len(doc.PanelQuorumCases))
		}
		for _, tc := range doc.PanelQuorumCases {
			if tc.ActualPanelSize > tc.ConfiguredPanelSize {
				t.Fatalf("%s: actual %d > configured %d", tc.Name, tc.ActualPanelSize, tc.ConfiguredPanelSize)
			}
			if tc.ActualPanelSize < 2 {
				if tc.CloseMode != "NO_VERDICT" || tc.VerdictQuorum != 0 || tc.SlashQuorum != 0 {
					t.Fatalf("%s: expected NO_VERDICT with zero quorums for k=%d", tc.Name, tc.ActualPanelSize)
				}
				continue
			}
			wantQ := (2*tc.ActualPanelSize + 2) / 3
			if tc.CloseMode != "QUORUM_REQUIRED" || tc.VerdictQuorum != wantQ || tc.SlashQuorum != wantQ {
				t.Fatalf("%s: k=%d got (%s,%d,%d) want (QUORUM_REQUIRED,%d,%d)",
					tc.Name, tc.ActualPanelSize, tc.CloseMode, tc.VerdictQuorum, tc.SlashQuorum, wantQ, wantQ)
			}
		}
	})
}
