package auditmaterial

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
)

// The five bundle checks of C4 §1.4, by item number. A Result names the first
// item that failed; zero means all five passed.
const (
	ItemPassed   uint32 = 0
	ItemOuter    uint32 = 1 // size, SHA-256 and every GCM tag of the envelope
	ItemInput    uint32 = 2 // container readable, input.bin present and equal to the order input
	ItemOutput   uint32 = 3 // output.bin (or output.ref) equal to the receipt output
	ItemTextRoot uint32 = 4 // text / ASR evidence roots
	ItemSteps    uint32 = 5 // diffusion / MM7 step samples
)

// Facts are the on-chain and receipt facts a bundle is checked against.
type Facts struct {
	ChainID string
	TaskID  [32]byte
	// EnvelopeSize and EnvelopeHash are the ticket's bundle_size_bytes and
	// cipher SHA-256 at confirmation, or the locked size and hash at a recheck.
	EnvelopeSize uint64
	EnvelopeHash [32]byte
	// The order input (TaskCoreState accepted input).
	InputSize uint64
	InputHash [32]byte
	// The receipt output (InferReceipt output_hash / output_size_bytes).
	OutputSize uint64
	OutputHash [32]byte
	// CheckOutputRef verifies output.ref when the output is kept in the output
	// bucket. Nil means a bundle must carry output.bin.
	CheckOutputRef func(ref []byte) error
	// Evidence runs item 4 or 5 for the task's profile and returns the item it
	// checked with its error (nil error when it passed). Nil means the profile
	// has no evidence check implemented here; see the package notes.
	Evidence func(b Bundle) (uint32, error)
	// MaxPlainBytes bounds the decompressed bundle.
	MaxPlainBytes uint64
}

// Result is the outcome of the five checks.
type Result struct {
	Item   uint32
	Err    error
	Bundle Bundle
}

// Passed reports whether every check passed.
func (r Result) Passed() bool { return r.Item == ItemPassed }

func fail(item uint32, format string, args ...any) Result {
	return Result{Item: item, Err: fmt.Errorf(format, args...)}
}

// CheckEnvelope runs the five checks in order and stops at the first failure.
// On success the decoded bundle is returned; the caller zeroes it when done.
func CheckEnvelope(envelope []byte, key Key, facts Facts) Result {
	if uint64(len(envelope)) != facts.EnvelopeSize {
		return fail(ItemOuter, "envelope is %d bytes, expected %d", len(envelope), facts.EnvelopeSize)
	}
	if sha256.Sum256(envelope) != facts.EnvelopeHash {
		return fail(ItemOuter, "envelope SHA-256 differs")
	}
	plain, err := Open(facts.ChainID, facts.TaskID, key, envelope)
	if err != nil {
		return Result{Item: ItemOuter, Err: err}
	}
	maxPlain := facts.MaxPlainBytes
	if maxPlain == 0 {
		maxPlain = MaxEnvelopeBytes
	}
	bundle, err := Unpack(plain, maxPlain)
	zeroBytes(plain)
	if err != nil {
		return Result{Item: ItemInput, Err: err}
	}
	result := checkContents(bundle, facts)
	if !result.Passed() {
		bundle.Zero()
		return result
	}
	result.Bundle = bundle
	return result
}

func checkContents(bundle Bundle, facts Facts) Result {
	input, ok := bundle.Get(InputName)
	if !ok {
		return fail(ItemInput, "bundle has no %s", InputName)
	}
	if uint64(len(input)) != facts.InputSize || sha256.Sum256(input) != facts.InputHash {
		return fail(ItemInput, "%s differs from the order input", InputName)
	}
	output, hasOutput := bundle.Get(OutputName)
	ref, hasRef := bundle.Get(OutputRefName)
	switch {
	case hasOutput && hasRef:
		return fail(ItemOutput, "bundle carries both %s and %s", OutputName, OutputRefName)
	case hasOutput:
		if uint64(len(output)) != facts.OutputSize || sha256.Sum256(output) != facts.OutputHash {
			return fail(ItemOutput, "%s differs from the receipt output", OutputName)
		}
	case hasRef:
		if facts.CheckOutputRef == nil {
			return fail(ItemOutput, "%s is not accepted for this task", OutputRefName)
		}
		if err := facts.CheckOutputRef(ref); err != nil {
			return Result{Item: ItemOutput, Err: err}
		}
	default:
		return fail(ItemOutput, "bundle has no %s", OutputName)
	}
	if facts.Evidence != nil {
		item, err := facts.Evidence(bundle)
		if err != nil {
			if item != ItemTextRoot && item != ItemSteps {
				return Result{Item: ItemTextRoot, Err: errors.Join(err, fmt.Errorf("evidence check named item %d", item))}
			}
			return Result{Item: item, Err: err}
		}
	}
	return Result{}
}

// EqualHash compares a 32-byte hash with a byte slice.
func EqualHash(h [32]byte, b []byte) bool { return len(b) == 32 && bytes.Equal(h[:], b) }
