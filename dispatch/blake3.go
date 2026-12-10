package dispatch

import (
	"encoding/binary"
	"math/bits"
)

// Official BLAKE3 constants (https://github.com/BLAKE3-team/BLAKE3-specs).
const (
	blake3BlockLen         = 64
	blake3ChunkLen         = 1024
	blake3FlagChunkStart   = uint32(1 << 0)
	blake3FlagChunkEnd     = uint32(1 << 1)
	blake3FlagParent       = uint32(1 << 2)
	blake3FlagRoot         = uint32(1 << 3)
	blake3FlagKeyedHash    = uint32(1 << 4)
	blake3FlagDeriveKeyCtx = uint32(1 << 5)
	blake3FlagDeriveKeyMat = uint32(1 << 6)
)

var blake3IV = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

var blake3MsgPermutation = [16]int{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}

func blake3G(state *[16]uint32, a, b, c, d int, mx, my uint32) {
	state[a] = state[a] + state[b] + mx
	state[d] = bits.RotateLeft32(state[d]^state[a], -16)
	state[c] = state[c] + state[d]
	state[b] = bits.RotateLeft32(state[b]^state[c], -12)
	state[a] = state[a] + state[b] + my
	state[d] = bits.RotateLeft32(state[d]^state[a], -8)
	state[c] = state[c] + state[d]
	state[b] = bits.RotateLeft32(state[b]^state[c], -7)
}

func blake3Round(state *[16]uint32, m *[16]uint32) {
	// Columns
	blake3G(state, 0, 4, 8, 12, m[0], m[1])
	blake3G(state, 1, 5, 9, 13, m[2], m[3])
	blake3G(state, 2, 6, 10, 14, m[4], m[5])
	blake3G(state, 3, 7, 11, 15, m[6], m[7])
	// Diagonals
	blake3G(state, 0, 5, 10, 15, m[8], m[9])
	blake3G(state, 1, 6, 11, 12, m[10], m[11])
	blake3G(state, 2, 7, 8, 13, m[12], m[13])
	blake3G(state, 3, 4, 9, 14, m[14], m[15])
}

func blake3Permute(m *[16]uint32) {
	var permuted [16]uint32
	for i := 0; i < 16; i++ {
		permuted[i] = m[blake3MsgPermutation[i]]
	}
	*m = permuted
}

func blake3Compress(cv [8]uint32, block [64]byte, blockLen uint32, counter uint64, flags uint32) [16]uint32 {
	var m [16]uint32
	for i := 0; i < 16; i++ {
		m[i] = binary.LittleEndian.Uint32(block[i*4 : (i+1)*4])
	}
	state := [16]uint32{
		cv[0], cv[1], cv[2], cv[3],
		cv[4], cv[5], cv[6], cv[7],
		blake3IV[0], blake3IV[1], blake3IV[2], blake3IV[3],
		uint32(counter), uint32(counter >> 32), blockLen, flags,
	}
	blake3Round(&state, &m) // round 1
	blake3Permute(&m)
	blake3Round(&state, &m) // round 2
	blake3Permute(&m)
	blake3Round(&state, &m) // round 3
	blake3Permute(&m)
	blake3Round(&state, &m) // round 4
	blake3Permute(&m)
	blake3Round(&state, &m) // round 5
	blake3Permute(&m)
	blake3Round(&state, &m) // round 6
	blake3Permute(&m)
	blake3Round(&state, &m) // round 7

	for i := 0; i < 8; i++ {
		state[i] ^= state[i+8]
		state[i+8] ^= cv[i]
	}
	return state
}

type blake3Output struct {
	inputCV  [8]uint32
	block    [64]byte
	blockLen uint32
	counter  uint64
	flags    uint32
}

func (o blake3Output) chainingValue() [8]uint32 {
	out := blake3Compress(o.inputCV, o.block, o.blockLen, o.counter, o.flags)
	var cv [8]uint32
	copy(cv[:], out[:8])
	return cv
}

func (o blake3Output) rootHash32() [32]byte {
	words := blake3Compress(o.inputCV, o.block, o.blockLen, 0, o.flags|blake3FlagRoot)
	var out [32]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(out[i*4:(i+1)*4], words[i])
	}
	return out
}

func blake3ParentOutput(leftCV, rightCV [8]uint32, keyWords [8]uint32, flags uint32) blake3Output {
	var block [64]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(block[i*4:(i+1)*4], leftCV[i])
		binary.LittleEndian.PutUint32(block[32+i*4:32+(i+1)*4], rightCV[i])
	}
	return blake3Output{
		inputCV:  keyWords,
		block:    block,
		blockLen: blake3BlockLen,
		counter:  0,
		flags:    flags | blake3FlagParent,
	}
}

type blake3ChunkState struct {
	cv                [8]uint32
	chunkCounter      uint64
	block             [64]byte
	blockLen          uint8
	blocksCompressed  uint8
	flags             uint32
}

func newBlake3ChunkState(keyWords [8]uint32, chunkCounter uint64, flags uint32) blake3ChunkState {
	return blake3ChunkState{
		cv:           keyWords,
		chunkCounter: chunkCounter,
		flags:        flags,
	}
}

func (c *blake3ChunkState) len() int {
	return int(c.blocksCompressed)*blake3BlockLen + int(c.blockLen)
}

func (c *blake3ChunkState) startFlag() uint32 {
	if c.blocksCompressed == 0 {
		return blake3FlagChunkStart
	}
	return 0
}

func (c *blake3ChunkState) update(input []byte) {
	for len(input) > 0 {
		if c.blockLen == blake3BlockLen {
			words := blake3Compress(c.cv, c.block, blake3BlockLen, c.chunkCounter, c.flags|c.startFlag())
			copy(c.cv[:], words[:8])
			c.blocksCompressed++
			c.block = [64]byte{}
			c.blockLen = 0
		}
		want := blake3BlockLen - int(c.blockLen)
		if len(input) < want {
			want = len(input)
		}
		copy(c.block[c.blockLen:], input[:want])
		c.blockLen += uint8(want)
		input = input[want:]
	}
}

func (c *blake3ChunkState) output() blake3Output {
	return blake3Output{
		inputCV:  c.cv,
		block:    c.block,
		blockLen: uint32(c.blockLen),
		counter:  c.chunkCounter,
		flags:    c.flags | c.startFlag() | blake3FlagChunkEnd,
	}
}

func blake3HashInternal(keyWords [8]uint32, flags uint32, input []byte) [32]byte {
	chunk := newBlake3ChunkState(keyWords, 0, flags)
	var cvStack [54][8]uint32
	stackLen := 0

	pushCV := func(newCV [8]uint32, totalChunks uint64) {
		for totalChunks&1 == 0 {
			stackLen--
			newCV = blake3ParentOutput(cvStack[stackLen], newCV, keyWords, flags).chainingValue()
			totalChunks >>= 1
		}
		cvStack[stackLen] = newCV
		stackLen++
	}

	for len(input) > 0 {
		if chunk.len() == blake3ChunkLen {
			chunkCV := chunk.output().chainingValue()
			totalChunks := chunk.chunkCounter + 1
			pushCV(chunkCV, totalChunks)
			chunk = newBlake3ChunkState(keyWords, totalChunks, flags)
		}
		want := blake3ChunkLen - chunk.len()
		if len(input) < want {
			want = len(input)
		}
		chunk.update(input[:want])
		input = input[want:]
	}

	out := chunk.output()
	for stackLen > 0 {
		stackLen--
		out = blake3ParentOutput(cvStack[stackLen], out.chainingValue(), keyWords, flags)
	}
	return out.rootHash32()
}

// BLAKE3Sum256 computes the canonical 32-byte unkeyed BLAKE3 digest.
func BLAKE3Sum256(data []byte) [32]byte {
	return blake3HashInternal(blake3IV, 0, data)
}

// BLAKE3Keyed computes the canonical 32-byte keyed BLAKE3 MAC/PRF digest,
// bit-identical to Rust blake3::keyed_hash(&key, data) and Python blake3(data, key=key).
func BLAKE3Keyed(key [32]byte, data []byte) [32]byte {
	var keyWords [8]uint32
	for i := 0; i < 8; i++ {
		keyWords[i] = binary.LittleEndian.Uint32(key[i*4 : (i+1)*4])
	}
	return blake3HashInternal(keyWords, blake3FlagKeyedHash, data)
}
