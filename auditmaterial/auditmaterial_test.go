package auditmaterial

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/cosmos/btcutil/bech32"

	"github.com/TrueOpen/wire/dispatch"
)

func fixedKey() Key {
	var k Key
	for i := range k.K {
		k.K[i] = byte(i + 1)
	}
	for i := range k.IV {
		k.IV[i] = byte(0xa0 + i)
	}
	return k
}

func fixedTask() [32]byte {
	var t [32]byte
	for i := range t {
		t[i] = byte(0x10 + i)
	}
	return t
}

func testAddress(t *testing.T, fill byte) string {
	t.Helper()
	raw := bytes.Repeat([]byte{fill}, 20)
	conv, err := bech32.ConvertBits(raw, 8, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := bech32.Encode("trueopen", conv)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestEnvelopeRoundTripAcrossChunkBoundaries(t *testing.T) {
	key, task := fixedKey(), fixedTask()
	for _, n := range []int{0, 1, ChunkPlainSize - 1, ChunkPlainSize, ChunkPlainSize + 1, 2*ChunkPlainSize + 7} {
		plain := bytes.Repeat([]byte{0x5a}, n)
		env, err := Seal("trueopen-1", task, key, plain)
		if err != nil {
			t.Fatal(err)
		}
		want, err := CiphertextSize(uint64(n))
		if err != nil || uint64(len(env)) != want {
			t.Fatalf("n=%d: envelope %d bytes, CiphertextSize %d (%v)", n, len(env), want, err)
		}
		chunks, err := ChunkCount(uint64(len(env)))
		if err != nil {
			t.Fatal(err)
		}
		if wantChunks := max(1, (n+ChunkPlainSize-1)/ChunkPlainSize); int(chunks) != wantChunks {
			t.Fatalf("n=%d: %d chunks, want %d", n, chunks, wantChunks)
		}
		got, err := Open("trueopen-1", task, key, env)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("n=%d: round trip failed: %v", n, err)
		}
		first := env[:min(len(env), ChunkCipherSize)]
		if err := OpenFirstChunk("trueopen-1", task, key, first); err != nil {
			t.Fatalf("n=%d: first chunk: %v", n, err)
		}
	}
}

func TestEnvelopeBindsChunkTaskChainAndKey(t *testing.T) {
	key, task := fixedKey(), fixedTask()
	plain := bytes.Repeat([]byte{7}, 2*ChunkPlainSize+3)
	env, err := Seal("trueopen-1", task, key, plain)
	if err != nil {
		t.Fatal(err)
	}
	// A flipped byte in chunk 2 is reported as chunk 2.
	bad := append([]byte(nil), env...)
	bad[2*ChunkCipherSize+1] ^= 1
	var ce *ChunkError
	if _, err := Open("trueopen-1", task, key, bad); !errors.As(err, &ce) || ce.Index != 2 {
		t.Fatalf("tampered chunk 2: got %v", err)
	}
	// Swapping two full chunks fails at chunk 0 (the index is in the nonce and AAD).
	swapped := append(append(append([]byte(nil), env[ChunkCipherSize:2*ChunkCipherSize]...), env[:ChunkCipherSize]...), env[2*ChunkCipherSize:]...)
	if _, err := Open("trueopen-1", task, key, swapped); !errors.As(err, &ce) || ce.Index != 0 {
		t.Fatalf("swapped chunks: got %v", err)
	}
	other := task
	other[0] ^= 1
	if _, err := Open("trueopen-1", other, key, env); err == nil {
		t.Fatal("another task's envelope opened")
	}
	if _, err := Open("trueopen-2", task, key, env); err == nil {
		t.Fatal("another chain's envelope opened")
	}
	wrong := key
	wrong.K[5] ^= 1
	if _, err := Open("trueopen-1", task, wrong, env); err == nil {
		t.Fatal("wrong key opened the envelope")
	}
	if _, err := Open("trueopen-1", task, key, env[:len(env)-5]); err == nil {
		t.Fatal("truncated envelope opened")
	}
	for _, size := range []uint64{0, 15, ChunkCipherSize + 3} {
		if _, err := ChunkCount(size); !errors.Is(err, ErrEnvelopeSize) {
			t.Fatalf("size %d accepted", size)
		}
	}
}

func TestChunkNoncesAreDistinct(t *testing.T) {
	key := fixedKey()
	seen := map[[IVSize]byte]bool{}
	for i := uint32(0); i < 4096; i++ {
		n := ChunkNonce(key.IV, i)
		if seen[n] {
			t.Fatalf("nonce repeats at %d", i)
		}
		seen[n] = true
	}
	if ChunkNonce(key.IV, 0) != key.IV {
		t.Fatal("chunk 0 nonce must be IV_0")
	}
}

// The fingerprint is the plain concatenation the design gives; this vector
// pins it for Nexus and Cortex.
func TestFingerprintVector(t *testing.T) {
	key, task := fixedKey(), fixedTask()
	h := sha256.New()
	h.Write([]byte("TRUEOPEN_C4_AUDIT_KEY_FP_V1trueopen-1"))
	h.Write(task[:])
	h.Write(key.K[:])
	h.Write(key.IV[:])
	fp := Fingerprint("trueopen-1", task, key)
	if !bytes.Equal(fp[:], h.Sum(nil)) {
		t.Fatal("fingerprint differs from the concatenation")
	}
	got := hex.EncodeToString(fp[:])
	t.Logf("fingerprint vector = %s", got)
	if got != FingerprintVectorHex {
		t.Fatalf("fingerprint vector = %s, pinned %s", got, FingerprintVectorHex)
	}
	other := key
	other.IV[0] ^= 1
	if Fingerprint("trueopen-1", task, other) == fp {
		t.Fatal("IV is not bound by the fingerprint")
	}
	k2, err := KeyFromBytes(key.Bytes())
	if err != nil || k2 != key {
		t.Fatal("key bytes round trip")
	}
	k2.Zero()
	if !k2.IsZero() {
		t.Fatal("zero")
	}
}

func testBundle() Bundle {
	return Bundle{Files: []File{
		{Name: OutputName, Data: []byte("the output")},
		{Name: InputName, Data: []byte("the input")},
		{Name: "token_ids_v1.bin", Data: bytes.Repeat([]byte{1, 2, 3}, 100)},
	}}
}

func TestBundlePackUnpack(t *testing.T) {
	packed, err := Pack(testBundle())
	if err != nil {
		t.Fatal(err)
	}
	again, err := Pack(testBundle())
	if err != nil || !bytes.Equal(packed, again) {
		t.Fatal("pack is not deterministic")
	}
	b, err := Unpack(packed, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if in, ok := b.Get(InputName); !ok || string(in) != "the input" {
		t.Fatal("input.bin lost")
	}
	if _, err := Unpack(packed, 100); !errors.Is(err, ErrBundle) {
		t.Fatalf("decompression limit not enforced: %v", err)
	}
	if _, err := Unpack([]byte("not zstd"), 1<<20); !errors.Is(err, ErrBundle) {
		t.Fatal("garbage accepted")
	}
	for _, bad := range []Bundle{
		{},
		{Files: []File{{Name: "../x", Data: nil}}},
		{Files: []File{{Name: "a", Data: nil}, {Name: "a", Data: nil}}},
	} {
		if _, err := Pack(bad); !errors.Is(err, ErrBundle) {
			t.Fatalf("bad bundle packed: %v", bad)
		}
	}
}

func checkFacts(t *testing.T, env []byte) Facts {
	t.Helper()
	b := testBundle()
	in, _ := b.Get(InputName)
	out, _ := b.Get(OutputName)
	return Facts{
		ChainID: "trueopen-1", TaskID: fixedTask(),
		EnvelopeSize: uint64(len(env)), EnvelopeHash: sha256.Sum256(env),
		InputSize: uint64(len(in)), InputHash: sha256.Sum256(in),
		OutputSize: uint64(len(out)), OutputHash: sha256.Sum256(out),
		MaxPlainBytes: 1 << 20,
	}
}

func sealedTestBundle(t *testing.T, b Bundle) []byte {
	t.Helper()
	packed, err := Pack(b)
	if err != nil {
		t.Fatal(err)
	}
	env, err := Seal("trueopen-1", fixedTask(), fixedKey(), packed)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestFiveChecksNameTheFirstFailingItem(t *testing.T) {
	env := sealedTestBundle(t, testBundle())
	facts := checkFacts(t, env)
	if r := CheckEnvelope(env, fixedKey(), facts); !r.Passed() {
		t.Fatalf("good bundle failed item %d: %v", r.Item, r.Err)
	}
	// Item 1: size, hash, tag (wrong key).
	f := facts
	f.EnvelopeSize++
	if r := CheckEnvelope(env, fixedKey(), f); r.Item != ItemOuter {
		t.Fatalf("size: item %d", r.Item)
	}
	f = facts
	f.EnvelopeHash[0] ^= 1
	if r := CheckEnvelope(env, fixedKey(), f); r.Item != ItemOuter {
		t.Fatalf("hash: item %d", r.Item)
	}
	wrong := fixedKey()
	wrong.K[0] ^= 1
	if r := CheckEnvelope(env, wrong, facts); r.Item != ItemOuter {
		t.Fatalf("key: item %d", r.Item)
	}
	// Item 2: wrong input, missing input, malformed container.
	f = facts
	f.InputHash[0] ^= 1
	if r := CheckEnvelope(env, fixedKey(), f); r.Item != ItemInput {
		t.Fatalf("input: item %d", r.Item)
	}
	noInput := sealedTestBundle(t, Bundle{Files: []File{{Name: OutputName, Data: []byte("the output")}}})
	if r := CheckEnvelope(noInput, fixedKey(), checkFacts(t, noInput)); r.Item != ItemInput {
		t.Fatalf("missing input: item %d", r.Item)
	}
	garbage, err := Seal("trueopen-1", fixedTask(), fixedKey(), []byte("not a bundle"))
	if err != nil {
		t.Fatal(err)
	}
	if r := CheckEnvelope(garbage, fixedKey(), checkFacts(t, garbage)); r.Item != ItemInput {
		t.Fatalf("garbage container: item %d", r.Item)
	}
	// Item 3.
	f = facts
	f.OutputSize--
	if r := CheckEnvelope(env, fixedKey(), f); r.Item != ItemOutput {
		t.Fatalf("output: item %d", r.Item)
	}
	refBundle := sealedTestBundle(t, Bundle{Files: []File{{Name: InputName, Data: []byte("the input")}, {Name: OutputRefName, Data: []byte("ref")}}})
	if r := CheckEnvelope(refBundle, fixedKey(), checkFacts(t, refBundle)); r.Item != ItemOutput {
		t.Fatalf("output.ref without a checker: item %d", r.Item)
	}
	f = checkFacts(t, refBundle)
	f.CheckOutputRef = func(ref []byte) error { return nil }
	if r := CheckEnvelope(refBundle, fixedKey(), f); !r.Passed() {
		t.Fatalf("output.ref with a checker: item %d %v", r.Item, r.Err)
	}
	// Items 4 and 5 come from the profile's evidence check.
	for _, item := range []uint32{ItemTextRoot, ItemSteps} {
		f = facts
		f.Evidence = func(Bundle) (uint32, error) { return item, errors.New("root differs") }
		if r := CheckEnvelope(env, fixedKey(), f); r.Item != item {
			t.Fatalf("evidence item %d: got %d", item, r.Item)
		}
	}
}

func encodeReceipt(r Receipt, signature []byte) []byte {
	var b []byte
	b = appendTag(b, 1, 0)
	b = appendVarint(b, uint64(r.SchemaVersion))
	b = appendTag(b, 2, 2)
	b = appendString(b, r.ChainID)
	b = appendTag(b, 3, 2)
	b = appendBytes(b, r.TaskID[:])
	b = appendTag(b, 4, 2)
	b = appendBytes(b, r.MaterialBundleHash[:])
	b = appendTag(b, 5, 0)
	b = appendVarint(b, r.MaterialSizeBytes)
	b = appendTag(b, 6, 2)
	b = appendString(b, r.DCID)
	b = appendTag(b, 7, 0)
	b = appendVarint(b, r.ReceivedHeightHint)
	b = appendTag(b, 8, 0)
	b = appendVarint(b, r.BuilderUnixMs)
	if r.IsReupload {
		b = appendTag(b, 9, 0)
		b = appendVarint(b, 1)
	}
	b = appendTag(b, 10, 2)
	b = appendString(b, r.BuilderOperatorAddress)
	b = appendTag(b, 11, 0)
	b = appendVarint(b, r.ServiceAuthorizationNonce)
	b = appendTag(b, 12, 2)
	b = appendBytes(b, signature)
	b = appendTag(b, 13, 2)
	b = appendString(b, r.LockedVersionID)
	b = appendTag(b, 14, 2)
	b = appendBytes(b, r.AuditKeyFingerprint[:])
	return b
}

// TestReceiptDigestVector pins the receipt digest. The node keeper computes the
// same digest on its own (x/task/types); its test holds the same constant.
func TestReceiptDigestVector(t *testing.T) {
	r := Receipt{
		SchemaVersion: 1, ChainID: "trueopen-1", TaskID: fixedTask(), MaterialSizeBytes: 65559, DCID: "eu-ams-dc1",
		ReceivedHeightHint: 1000, BuilderUnixMs: 1765700000000, IsReupload: true,
		BuilderOperatorAddress: testAddress(t, 0x42), ServiceAuthorizationNonce: 7,
		LockedVersionID: "3a1f", AuditKeyFingerprint: Fingerprint("trueopen-1", fixedTask(), fixedKey()),
	}
	for i := range r.MaterialBundleHash {
		r.MaterialBundleHash[i] = byte(0xc0 + i)
	}
	digest, err := ReceiptSigningDigest(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, signature := range [][]byte{nil, bytes.Repeat([]byte{9}, 64)} {
		projected, err := dispatch.SigningDigest("task.v1.SignedMaterialReceiptV1", encodeReceipt(r, signature))
		if err != nil {
			t.Fatal(err)
		}
		if projected != digest {
			t.Fatal("ReceiptSigningDigest differs from the dispatch projection")
		}
	}
	t.Logf("address = %s", r.BuilderOperatorAddress)
	t.Logf("receipt digest vector = %s", hex.EncodeToString(digest[:]))
	if got := hex.EncodeToString(digest[:]); got != ReceiptDigestVectorHex {
		t.Fatalf("receipt digest vector = %s, pinned %s", got, ReceiptDigestVectorHex)
	}
	// Every signed field moves the digest; the signature does not.
	mutate := []func(*Receipt){
		func(x *Receipt) { x.SchemaVersion++ }, func(x *Receipt) { x.ChainID += "x" },
		func(x *Receipt) { x.TaskID[3] ^= 1 }, func(x *Receipt) { x.MaterialBundleHash[3] ^= 1 },
		func(x *Receipt) { x.MaterialSizeBytes++ }, func(x *Receipt) { x.DCID = "eu-lux-dc2" },
		func(x *Receipt) { x.ReceivedHeightHint++ }, func(x *Receipt) { x.BuilderUnixMs++ },
		func(x *Receipt) { x.IsReupload = !x.IsReupload }, func(x *Receipt) { x.BuilderOperatorAddress = testAddress(t, 0x43) },
		func(x *Receipt) { x.ServiceAuthorizationNonce++ }, func(x *Receipt) { x.LockedVersionID += "0" },
		func(x *Receipt) { x.AuditKeyFingerprint[0] ^= 1 },
	}
	for i, m := range mutate {
		c := r
		m(&c)
		d, err := ReceiptSigningDigest(c)
		if err != nil || d == digest {
			t.Fatalf("field mutation %d does not move the digest (%v)", i, err)
		}
	}
}

func appendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func appendTag(b []byte, field uint64, wireType uint64) []byte {
	return appendVarint(b, field<<3|wireType)
}

func appendBytes(b []byte, v []byte) []byte { return append(appendVarint(b, uint64(len(v))), v...) }

func appendString(b []byte, v string) []byte { return appendBytes(b, []byte(v)) }
