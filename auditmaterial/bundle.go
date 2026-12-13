package auditmaterial

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"

	"github.com/klauspost/compress/zstd"
)

const (
	// InputName is the original order input inside the bundle.
	InputName = "input.bin"
	// OutputName is the delivered output inside the bundle. A bundle of a
	// large output that lives in the output bucket carries OutputRefName
	// instead.
	OutputName = "output.bin"
	// OutputRefName carries the reference of an output kept in the output
	// bucket (C4 §1.4 第 3 项).
	OutputRefName = "output.ref"
	// MaxBundleFiles bounds the entries of a bundle.
	MaxBundleFiles = 64
)

var fileNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// ErrBundle means the container is malformed. Under the five checks it fails
// item 2 (the bundle must hold input.bin); see CheckBundle.
var ErrBundle = errors.New("auditmaterial: bundle container is malformed")

// File is one named entry of a bundle.
type File struct {
	Name string
	Data []byte
}

// Bundle is the plaintext of an envelope: a zstd-compressed tar stream with
// input.bin, output.bin (or output.ref) and the evidence files of the
// profile (TokenIDsV1, PositionValuesV1, step samples, ...).
type Bundle struct {
	Files []File
}

// Get returns the named entry.
func (b Bundle) Get(name string) ([]byte, bool) {
	for _, f := range b.Files {
		if f.Name == name {
			return f.Data, true
		}
	}
	return nil, false
}

// Zero overwrites every entry in place.
func (b Bundle) Zero() {
	for _, f := range b.Files {
		zeroBytes(f.Data)
	}
}

func validateNames(files []File) error {
	if len(files) == 0 || len(files) > MaxBundleFiles {
		return fmt.Errorf("%w: %d entries", ErrBundle, len(files))
	}
	seen := make(map[string]bool, len(files))
	for _, f := range files {
		if !fileNamePattern.MatchString(f.Name) {
			return fmt.Errorf("%w: entry name %q", ErrBundle, f.Name)
		}
		if seen[f.Name] {
			return fmt.Errorf("%w: duplicate entry %q", ErrBundle, f.Name)
		}
		seen[f.Name] = true
	}
	return nil
}

// Pack encodes a bundle. Entries are written in name order with fixed headers
// so that the same files give the same tar stream.
func Pack(b Bundle) ([]byte, error) {
	files := append([]File(nil), b.Files...)
	if err := validateNames(files); err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, f := range files {
		header := &tar.Header{
			Typeflag: tar.TypeReg, Name: f.Name, Mode: 0o600, Size: int64(len(f.Data)),
			Format: tar.FormatPAX,
		}
		if err := tw.WriteHeader(header); err != nil {
			return nil, err
		}
		if _, err := tw.Write(f.Data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	out := enc.EncodeAll(raw.Bytes(), nil)
	zeroBytes(raw.Bytes())
	return out, nil
}

// Unpack decodes a bundle. maxPlain bounds the decompressed size so that a
// small envelope cannot expand without limit.
func Unpack(data []byte, maxPlain uint64) (Bundle, error) {
	dec, err := zstd.NewReader(bytes.NewReader(data), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxPlain+1))
	if err != nil {
		return Bundle{}, fmt.Errorf("%w: %v", ErrBundle, err)
	}
	defer dec.Close()
	limited := &io.LimitedReader{R: dec, N: int64(maxPlain) + 1}
	tr := tar.NewReader(limited)
	var files []File
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Bundle{}, fmt.Errorf("%w: %v", ErrBundle, err)
		}
		if header.Typeflag != tar.TypeReg || header.Size < 0 || uint64(header.Size) > maxPlain {
			return Bundle{}, fmt.Errorf("%w: entry %q", ErrBundle, header.Name)
		}
		if len(files) >= MaxBundleFiles {
			return Bundle{}, fmt.Errorf("%w: too many entries", ErrBundle)
		}
		body := make([]byte, header.Size)
		if _, err := io.ReadFull(tr, body); err != nil {
			return Bundle{}, fmt.Errorf("%w: %v", ErrBundle, err)
		}
		files = append(files, File{Name: header.Name, Data: body})
	}
	if limited.N <= 0 {
		return Bundle{}, fmt.Errorf("%w: plaintext exceeds %d bytes", ErrBundle, maxPlain)
	}
	if err := validateNames(files); err != nil {
		return Bundle{}, err
	}
	return Bundle{Files: files}, nil
}
