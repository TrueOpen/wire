package dispatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// Audio duration scan and billing check constants (dev/C6/DESIGN.md §2.3, §3.2, N-12).
// Note: All audio billing duration values (DurationMS, MinerReportedMS, AttestedBillingUnits,
// and audio receipt generated_token_count) are expressed strictly in milliseconds (ms).
const (
	// MinAudioDurationToleranceBps (10 bps = 0.1%) is the minimum allowed governance/config tolerance (VerificationParamsV1:126).
	MinAudioDurationToleranceBps uint64 = 10
	// RecommendedAudioDurationToleranceBps (200 bps = 2.0%) is the default relative tolerance
	// between miner-reported audio duration and Nexus's zero-DSP container/frame scan.
	RecommendedAudioDurationToleranceBps uint64 = 200
	// MaxAudioDurationToleranceBps (2000 bps = 20.0%) is the maximum allowed governance/config tolerance (VerificationParamsV1:126).
	MaxAudioDurationToleranceBps uint64 = 2000
	// MinAudioDurationToleranceMS (500 ms) is the absolute tolerance floor for short clips.
	MinAudioDurationToleranceMS uint64 = 500
	// AudioHeadTailRangeBytes (64 KiB) is the HTTP Range window size used for head/tail
	// container metadata probing on large audio files (> 8 MiB ASR input / > 2 MiB TTS output).
	AudioHeadTailRangeBytes = 64 << 10
)

// ClampAudioDurationToleranceBps normalizes an audio duration tolerance basis-point setting
// to C6's valid range [10, 2000] bps, substituting RecommendedAudioDurationToleranceBps (200)
// when bps == 0.
func ClampAudioDurationToleranceBps(bps uint64) uint64 {
	if bps == 0 {
		return RecommendedAudioDurationToleranceBps
	}
	if bps < MinAudioDurationToleranceBps {
		return MinAudioDurationToleranceBps
	}
	if bps > MaxAudioDurationToleranceBps {
		return MaxAudioDurationToleranceBps
	}
	return bps
}

var (
	// ErrAudioDurationCapExceeded is returned by ScanAudioDurationWithCap as soon as cumulative
	// audio duration exceeds the order's paid duration budget.
	ErrAudioDurationCapExceeded = errors.New("dispatch: audio duration exceeds paid budget cap")
	// ErrAudioHeaderSpoofed marks an audio container whose header duration contradicts its
	// actual payload/frame structure.
	ErrAudioHeaderSpoofed = errors.New("dispatch: audio container header contradicts payload bytes")
)

// AudioContainerFormat identifies a recognized audio container or frame stream.
type AudioContainerFormat string

const (
	AudioFormatUnknown AudioContainerFormat = ""
	AudioFormatWAV     AudioContainerFormat = "wav"
	AudioFormatFLAC    AudioContainerFormat = "flac"
	AudioFormatOgg     AudioContainerFormat = "ogg"
	AudioFormatMP4     AudioContainerFormat = "mp4"
	AudioFormatMP3     AudioContainerFormat = "mp3"
	AudioFormatADTS    AudioContainerFormat = "adts"
	AudioFormatWebM    AudioContainerFormat = "webm"
)

// AudioScanResult holds the zero-decode container/frame duration scan outcome.
type AudioScanResult struct {
	Recognized  bool
	Format      AudioContainerFormat
	DurationMS  uint64
	SampleRate  uint32
	Channels    uint16
	FrameCount  uint64
	HeaderSpoof bool
	Reason      string
}

// ScanAudioDurationBytes performs a zero-decode container/frame-header duration scan over
// complete in-memory audio bytes.
func ScanAudioDurationBytes(data []byte) AudioScanResult {
	res, _ := ScanAudioDurationWithCap(data, 0)
	return res
}

// ScanAudioDurationWithCap performs a zero-decode container/frame-header duration scan and,
// when maxDurationMS > 0, aborts immediately with ErrAudioDurationCapExceeded as soon as the
// verified duration exceeds maxDurationMS.
func ScanAudioDurationWithCap(data []byte, maxDurationMS uint64) (AudioScanResult, error) {
	if len(data) < 4 {
		return AudioScanResult{Recognized: false, Reason: "input_too_short"}, nil
	}

	var res AudioScanResult
	var capErr error

	switch {
	case len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WAVE")):
		res, capErr = scanWAVBytes(data, maxDurationMS)
	case len(data) >= 4 && bytes.Equal(data[:4], []byte("fLaC")):
		res, capErr = scanFLACBytes(data, maxDurationMS)
	case len(data) >= 4 && bytes.Equal(data[:4], []byte("OggS")):
		res, capErr = scanOggHeadTail(data, data, int64(len(data)), maxDurationMS)
	case looksLikeISOBMFF(data):
		res, capErr = scanMP4HeadTail(data, data, int64(len(data)), maxDurationMS)
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{0x1A, 0x45, 0xDF, 0xA3}):
		res, capErr = scanWebMBytes(data, int64(len(data)), maxDurationMS)
	case looksLikeADTS(data):
		res, capErr = scanADTSStream(bytes.NewReader(data), int64(len(data)), maxDurationMS)
	case looksLikeMP3(data):
		res, capErr = scanMP3Stream(bytes.NewReader(data), int64(len(data)), maxDurationMS)
	default:
		return AudioScanResult{Recognized: false, Reason: "unrecognized_audio_container"}, nil
	}
	return res, capErr
}

// ScanAudioStreamWithCap scans an io.Reader of known totalSize (or totalSize <= 0 if unknown)
// without decoding audio samples, enforcing maxDurationMS (when > 0) in O(1) memory for
// frame-streamed formats (MP3, ADTS, WAV) and bounded memory for container formats.
func ScanAudioStreamWithCap(r io.Reader, totalSize int64, maxDurationMS uint64) (AudioScanResult, error) {
	head := make([]byte, AudioHeadTailRangeBytes)
	n, err := io.ReadFull(r, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return AudioScanResult{}, err
	}
	head = head[:n]
	if n < 4 {
		return AudioScanResult{Recognized: false, Reason: "input_too_short"}, nil
	}

	combined := io.MultiReader(bytes.NewReader(head), r)
	switch {
	case n >= 12 && bytes.Equal(head[:4], []byte("RIFF")) && bytes.Equal(head[8:12], []byte("WAVE")):
		return scanWAVStream(combined, totalSize, maxDurationMS)
	case looksLikeADTS(head):
		return scanADTSStream(combined, totalSize, maxDurationMS)
	case looksLikeMP3(head):
		return scanMP3Stream(combined, totalSize, maxDurationMS)
	default:
		// For FLAC / Ogg / MP4 / WebM, read remaining stream if bounded or inspect head+tail window.
		const maxBufferedContainer = 64 << 20
		var tailBuf []byte
		if n < AudioHeadTailRangeBytes {
			return ScanAudioDurationWithCap(head, maxDurationMS)
		}
		rest, rErr := io.ReadAll(io.LimitReader(r, maxBufferedContainer))
		if rErr != nil {
			return AudioScanResult{}, rErr
		}
		full := append(head, rest...)
		if totalSize <= 0 {
			totalSize = int64(len(full))
		}
		if int64(len(full)) == totalSize {
			return ScanAudioDurationWithCap(full, maxDurationMS)
		}
		if len(full) >= AudioHeadTailRangeBytes {
			tailBuf = full[len(full)-AudioHeadTailRangeBytes:]
		} else {
			tailBuf = full
		}
		return ScanAudioHeadTail(head, tailBuf, totalSize, maxDurationMS)
	}
}

// ScanAudioHeadTail scans duration using only the first and last 64 KiB Range windows
// plus totalSize (dev/C6/DESIGN.md §3.2 N-12). For frame-only VBR streams without index
// headers (e.g., raw VBR MP3 or ADTS without Xing/VBRI), NeedsFullFrameWalk reports via
// Reason == "requires_stream_frame_walk" when a linear frame-header scan should follow.
func ScanAudioHeadTail(head, tail []byte, totalSize int64, maxDurationMS uint64) (AudioScanResult, error) {
	if len(head) < 4 {
		return AudioScanResult{Recognized: false, Reason: "input_too_short"}, nil
	}
	if totalSize > 0 && int64(len(head)) >= totalSize {
		return ScanAudioDurationWithCap(head[:totalSize], maxDurationMS)
	}
	switch {
	case len(head) >= 12 && bytes.Equal(head[:4], []byte("RIFF")) && bytes.Equal(head[8:12], []byte("WAVE")):
		return scanWAVHead(head, totalSize, maxDurationMS)
	case len(head) >= 4 && bytes.Equal(head[:4], []byte("fLaC")):
		return scanFLACHead(head, totalSize, maxDurationMS)
	case len(head) >= 4 && bytes.Equal(head[:4], []byte("OggS")):
		return scanOggHeadTail(head, tail, totalSize, maxDurationMS)
	case looksLikeISOBMFF(head):
		return scanMP4HeadTail(head, tail, totalSize, maxDurationMS)
	case len(head) >= 4 && bytes.Equal(head[:4], []byte{0x1A, 0x45, 0xDF, 0xA3}):
		return scanWebMBytes(head, totalSize, maxDurationMS)
	case looksLikeMP3(head):
		return scanMP3HeadOnly(head, totalSize, maxDurationMS)
	case looksLikeADTS(head):
		return AudioScanResult{
			Recognized: true,
			Format:     AudioFormatADTS,
			Reason:     "requires_stream_frame_walk",
		}, nil
	default:
		return AudioScanResult{Recognized: false, Reason: "unrecognized_audio_container"}, nil
	}
}

// --- WAV ---

func scanWAVBytes(data []byte, maxDurationMS uint64) (AudioScanResult, error) {
	return scanWAVHead(data, int64(len(data)), maxDurationMS)
}

func scanWAVStream(r io.Reader, totalSize int64, maxDurationMS uint64) (AudioScanResult, error) {
	head := make([]byte, AudioHeadTailRangeBytes)
	n, err := io.ReadFull(r, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return AudioScanResult{}, err
	}
	head = head[:n]
	if totalSize <= 0 {
		drained, dErr := io.Copy(io.Discard, r)
		if dErr != nil {
			return AudioScanResult{}, dErr
		}
		totalSize = int64(n) + drained
	}
	return scanWAVHead(head, totalSize, maxDurationMS)
}

func scanWAVHead(head []byte, totalSize int64, maxDurationMS uint64) (AudioScanResult, error) {
	if len(head) < 44 {
		return AudioScanResult{Recognized: true, Format: AudioFormatWAV, HeaderSpoof: true, Reason: "wav_header_truncated"}, nil
	}
	var (
		gotFmt        bool
		channels      uint16
		sampleRate    uint32
		byteRate      uint32
		blockAlign    uint16
		bitsPerSample uint16
		gotData       bool
		dataSize      int64
		dataOffset    int64
		headerSpoof   bool
	)

	offset := 12
	for offset+8 <= len(head) {
		chunkID := string(head[offset : offset+4])
		chunkLen := int64(binary.LittleEndian.Uint32(head[offset+4 : offset+8]))
		payloadStart := offset + 8
		switch chunkID {
		case "fmt ":
			if chunkLen < 16 || payloadStart+16 > len(head) {
				return AudioScanResult{Recognized: true, Format: AudioFormatWAV, HeaderSpoof: true, Reason: "wav_fmt_invalid"}, nil
			}
			channels = binary.LittleEndian.Uint16(head[payloadStart+2 : payloadStart+4])
			sampleRate = binary.LittleEndian.Uint32(head[payloadStart+4 : payloadStart+8])
			byteRate = binary.LittleEndian.Uint32(head[payloadStart+8 : payloadStart+12])
			blockAlign = binary.LittleEndian.Uint16(head[payloadStart+12 : payloadStart+14])
			bitsPerSample = binary.LittleEndian.Uint16(head[payloadStart+14 : payloadStart+16])
			gotFmt = true
		case "data":
			gotData = true
			dataSize = chunkLen
			dataOffset = int64(payloadStart)
		}
		if gotFmt && gotData {
			break
		}
		step := int(chunkLen)
		if step < 0 {
			break
		}
		if step%2 == 1 {
			step++
		}
		next := payloadStart + step
		if next <= offset || next > len(head) {
			break
		}
		offset = next
	}

	if !gotFmt || !gotData || sampleRate == 0 || channels == 0 {
		return AudioScanResult{Recognized: true, Format: AudioFormatWAV, HeaderSpoof: true, Reason: "wav_missing_fmt_or_data"}, nil
	}
	computedByteRate := uint64(sampleRate) * uint64(blockAlign)
	effectiveByteRate := uint64(byteRate)
	if computedByteRate > 0 && bitsPerSample > 0 && uint64(blockAlign) == uint64(channels)*uint64(bitsPerSample)/8 {
		if effectiveByteRate != computedByteRate {
			// Spoofed byteRate in WAV fmt header!
			headerSpoof = true
			effectiveByteRate = computedByteRate
		}
	}
	if effectiveByteRate == 0 {
		return AudioScanResult{Recognized: true, Format: AudioFormatWAV, HeaderSpoof: true, Reason: "wav_zero_byterate"}, nil
	}

	actualPayloadAvail := dataSize
	if totalSize > 0 {
		avail := totalSize - dataOffset
		if avail < 0 {
			avail = 0
		}
		if dataSize > avail {
			// Header claims more PCM bytes than exist in the file.
			headerSpoof = true
			actualPayloadAvail = avail
		}
	}
	durationMS := (uint64(actualPayloadAvail) * 1000) / effectiveByteRate
	res := AudioScanResult{
		Recognized:  true,
		Format:      AudioFormatWAV,
		DurationMS:  durationMS,
		SampleRate:  sampleRate,
		Channels:    channels,
		HeaderSpoof: headerSpoof,
	}
	if headerSpoof {
		res.Reason = "wav_header_payload_mismatch"
	}
	if maxDurationMS > 0 && durationMS > maxDurationMS {
		return res, fmt.Errorf("%w: wav duration %dms > cap %dms", ErrAudioDurationCapExceeded, durationMS, maxDurationMS)
	}
	return res, nil
}

// --- FLAC ---

func scanFLACHead(head []byte, totalSize int64, maxDurationMS uint64) (AudioScanResult, error) {
	sr, ch, totalSamples, audioOffset, ok := parseFLACStreamInfo(head)
	if !ok || sr == 0 {
		return AudioScanResult{Recognized: true, Format: AudioFormatFLAC, HeaderSpoof: true, Reason: "flac_invalid_streaminfo"}, nil
	}
	durationMS := (totalSamples * 1000) / uint64(sr)
	headerSpoof := false
	if totalSize > 0 && totalSamples > 0 {
		audioBytes := totalSize - int64(audioOffset)
		// Minimum theoretical FLAC frame size (~14 bytes per 4096-sample frame -> < 1 byte / 512 samples is impossible).
		minPossibleBytes := int64(totalSamples / 4096 * 8)
		if audioBytes <= 0 || audioBytes < minPossibleBytes {
			headerSpoof = true
		}
	}
	res := AudioScanResult{
		Recognized:  true,
		Format:      AudioFormatFLAC,
		DurationMS:  durationMS,
		SampleRate:  sr,
		Channels:    ch,
		HeaderSpoof: headerSpoof,
	}
	if headerSpoof {
		res.Reason = "flac_streaminfo_exceeds_file_bytes"
	}
	if maxDurationMS > 0 && durationMS > maxDurationMS {
		return res, fmt.Errorf("%w: flac duration %dms > cap %dms", ErrAudioDurationCapExceeded, durationMS, maxDurationMS)
	}
	return res, nil
}

func scanFLACBytes(data []byte, maxDurationMS uint64) (AudioScanResult, error) {
	sr, ch, totalSamples, audioOffset, ok := parseFLACStreamInfo(data)
	if !ok || sr == 0 {
		return AudioScanResult{Recognized: true, Format: AudioFormatFLAC, HeaderSpoof: true, Reason: "flac_invalid_streaminfo"}, nil
	}
	// Walk FLAC frame headers with CRC-8 verification to cross-check STREAMINFO.totalSamples!
	walkSamples, frameCount := countFLACFrameSamples(data[audioOffset:], sr)
	effectiveSamples := totalSamples
	headerSpoof := false
	if frameCount > 0 {
		if totalSamples == 0 {
			effectiveSamples = walkSamples
		} else {
			var diff uint64
			if totalSamples > walkSamples {
				diff = totalSamples - walkSamples
			} else {
				diff = walkSamples - totalSamples
			}
			// If STREAMINFO differs from CRC-8-verified frames by more than 1 frame (8192 samples),
			// STREAMINFO was spoofed!
			if diff > 8192 {
				headerSpoof = true
				effectiveSamples = walkSamples
			}
		}
	} else if totalSamples > 0 && len(data)-audioOffset < 12 {
		headerSpoof = true
		effectiveSamples = 0
	}

	durationMS := (effectiveSamples * 1000) / uint64(sr)
	res := AudioScanResult{
		Recognized:  true,
		Format:      AudioFormatFLAC,
		DurationMS:  durationMS,
		SampleRate:  sr,
		Channels:    ch,
		FrameCount:  frameCount,
		HeaderSpoof: headerSpoof,
	}
	if headerSpoof {
		res.Reason = "flac_streaminfo_frame_mismatch"
	}
	if maxDurationMS > 0 && durationMS > maxDurationMS {
		return res, fmt.Errorf("%w: flac duration %dms > cap %dms", ErrAudioDurationCapExceeded, durationMS, maxDurationMS)
	}
	return res, nil
}

func parseFLACStreamInfo(data []byte) (sampleRate uint32, channels uint16, totalSamples uint64, audioOffset int, ok bool) {
	if len(data) < 42 || !bytes.Equal(data[:4], []byte("fLaC")) {
		return 0, 0, 0, 0, false
	}
	pos := 4
	gotInfo := false
	for pos+4 <= len(data) {
		hdr := data[pos]
		isLast := (hdr & 0x80) != 0
		blockType := hdr & 0x7F
		blockLen := int(data[pos+1])<<16 | int(data[pos+2])<<8 | int(data[pos+3])
		pos += 4
		if blockType == 0 {
			if blockLen < 34 || pos+34 > len(data) {
				return 0, 0, 0, 0, false
			}
			info := data[pos : pos+34]
			// Bytes 10..17 (64 bits): 20 bits sample rate | 3 bits (channels-1) | 5 bits (bps-1) | 36 bits total samples.
			packed := binary.BigEndian.Uint64(info[10:18])
			sampleRate = uint32(packed >> 44)
			channels = uint16((packed>>41)&0x07) + 1
			totalSamples = packed & 0x0FFFFFFFFF
			gotInfo = true
		}
		if pos+blockLen > len(data) {
			return sampleRate, channels, totalSamples, len(data), gotInfo
		}
		pos += blockLen
		if isLast {
			break
		}
	}
	return sampleRate, channels, totalSamples, pos, gotInfo
}

func countFLACFrameSamples(audio []byte, streamSampleRate uint32) (totalSamples uint64, frames uint64) {
	for i := 0; i+6 < len(audio); i++ {
		if audio[i] != 0xFF || (audio[i+1]&0xFC) != 0xF8 {
			continue
		}
		blockSize, hdrLen, ok := parseFLACFrameHeader(audio[i:], streamSampleRate)
		if !ok || hdrLen <= 0 {
			continue
		}
		totalSamples += uint64(blockSize)
		frames++
		i += hdrLen - 1
	}
	return totalSamples, frames
}

func parseFLACFrameHeader(buf []byte, streamSampleRate uint32) (blockSize int, headerLen int, ok bool) {
	if len(buf) < 6 {
		return 0, 0, false
	}
	if (buf[1] & 0x02) != 0 { // reserved bit must be 0
		return 0, 0, false
	}
	bsCode := (buf[2] >> 4) & 0x0F
	srCode := buf[2] & 0x0F
	if bsCode == 0 || srCode == 0x0F {
		return 0, 0, false
	}
	if (buf[3] & 0x01) != 0 { // reserved bit must be 0
		return 0, 0, false
	}
	pos := 4
	// UTF-8 coded frame/sample number (1..7 bytes).
	first := buf[pos]
	utfLen := 1
	if first >= 0x80 {
		switch {
		case first&0xE0 == 0xC0:
			utfLen = 2
		case first&0xF0 == 0xE0:
			utfLen = 3
		case first&0xF8 == 0xF0:
			utfLen = 4
		case first&0xFC == 0xF8:
			utfLen = 5
		case first&0xFE == 0xFC:
			utfLen = 6
		case first == 0xFE:
			utfLen = 7
		default:
			return 0, 0, false
		}
	}
	if pos+utfLen > len(buf) {
		return 0, 0, false
	}
	for k := 1; k < utfLen; k++ {
		if (buf[pos+k] & 0xC0) != 0x80 {
			return 0, 0, false
		}
	}
	pos += utfLen

	switch bsCode {
	case 1:
		blockSize = 192
	case 2, 3, 4, 5:
		blockSize = 576 << (bsCode - 2)
	case 6:
		if pos+1 > len(buf) {
			return 0, 0, false
		}
		blockSize = int(buf[pos]) + 1
		pos++
	case 7:
		if pos+2 > len(buf) {
			return 0, 0, false
		}
		blockSize = int(binary.BigEndian.Uint16(buf[pos:pos+2])) + 1
		pos += 2
	default:
		blockSize = 256 << (bsCode - 8)
	}

	switch srCode {
	case 12:
		pos++
	case 13, 14:
		pos += 2
	}
	if pos+1 > len(buf) {
		return 0, 0, false
	}
	if flacCRC8(buf[:pos]) != buf[pos] {
		return 0, 0, false
	}
	_ = streamSampleRate
	return blockSize, pos + 1, true
}

func flacCRC8(data []byte) byte {
	var crc byte
	for _, b := range data {
		crc ^= b
		for bit := 0; bit < 8; bit++ {
			if (crc & 0x80) != 0 {
				crc = (crc << 1) ^ 0x07
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// --- Ogg (Opus / Vorbis) ---

type oggPage struct {
	headerType byte
	granulePos int64
	serial     uint32
	payload    []byte
}

func scanOggHeadTail(head, tail []byte, totalSize int64, maxDurationMS uint64) (AudioScanResult, error) {
	headPages := parseOggPages(head)
	if len(headPages) == 0 {
		return AudioScanResult{Recognized: true, Format: AudioFormatOgg, HeaderSpoof: true, Reason: "ogg_no_valid_bos_page"}, nil
	}
	var (
		sampleRate uint32
		channels   uint16
		preSkip    uint64
		serial     uint32
		foundBOS   bool
	)
	for _, p := range headPages {
		if (p.headerType & 0x02) == 0 {
			continue
		}
		if len(p.payload) >= 19 && bytes.Equal(p.payload[:8], []byte("OpusHead")) {
			channels = uint16(p.payload[9])
			preSkip = uint64(binary.LittleEndian.Uint16(p.payload[10:12]))
			sampleRate = 48000 // Ogg Opus granule rate is always 48 kHz per RFC 7845.
			serial = p.serial
			foundBOS = true
			break
		}
		if len(p.payload) >= 16 && bytes.Equal(p.payload[:7], []byte("\x01vorbis")) {
			channels = uint16(p.payload[11])
			sampleRate = binary.LittleEndian.Uint32(p.payload[12:16])
			serial = p.serial
			foundBOS = true
			break
		}
	}
	if !foundBOS || sampleRate == 0 {
		return AudioScanResult{Recognized: false, Reason: "ogg_unsupported_codec"}, nil
	}

	tailPages := headPages
	if len(tail) > 0 && !bytes.Equal(head, tail) {
		if tp := parseOggPages(tail); len(tp) > 0 {
			tailPages = tp
		}
	}
	var maxGranule int64 = -1
	for _, p := range tailPages {
		if p.serial == serial && p.granulePos >= 0 && p.granulePos > maxGranule {
			maxGranule = p.granulePos
		}
	}
	if maxGranule < 0 {
		return AudioScanResult{Recognized: true, Format: AudioFormatOgg, HeaderSpoof: true, Reason: "ogg_missing_granulepos"}, nil
	}
	samples := uint64(maxGranule)
	if samples > preSkip {
		samples -= preSkip
	} else {
		samples = 0
	}
	durationMS := (samples * 1000) / uint64(sampleRate)
	headerSpoof := false
	if totalSize > 0 && durationMS > 10_000 {
		// Sanity check against physically impossible compression (< 32 bytes/sec = 256 bps) for non-silent Ogg container.
		minBytes := int64(durationMS/1000) * 16
		if totalSize < minBytes {
			headerSpoof = true
		}
	}
	res := AudioScanResult{
		Recognized:  true,
		Format:      AudioFormatOgg,
		DurationMS:  durationMS,
		SampleRate:  sampleRate,
		Channels:    channels,
		HeaderSpoof: headerSpoof,
	}
	if headerSpoof {
		res.Reason = "ogg_granulepos_exceeds_file_density"
	}
	if maxDurationMS > 0 && durationMS > maxDurationMS {
		return res, fmt.Errorf("%w: ogg duration %dms > cap %dms", ErrAudioDurationCapExceeded, durationMS, maxDurationMS)
	}
	return res, nil
}

func parseOggPages(buf []byte) []oggPage {
	var pages []oggPage
	for i := 0; i+27 <= len(buf); i++ {
		if !bytes.Equal(buf[i:i+4], []byte("OggS")) || buf[i+4] != 0 {
			continue
		}
		numSegs := int(buf[i+26])
		hdrLen := 27 + numSegs
		if i+hdrLen > len(buf) {
			break
		}
		bodyLen := 0
		for _, seg := range buf[i+27 : i+hdrLen] {
			bodyLen += int(seg)
		}
		pageLen := hdrLen + bodyLen
		if i+pageLen > len(buf) {
			continue
		}
		rawPage := buf[i : i+pageLen]
		expectedCRC := binary.LittleEndian.Uint32(rawPage[22:26])
		if oggCRC32(rawPage) != expectedCRC {
			continue
		}
		gp := int64(binary.LittleEndian.Uint64(rawPage[6:14]))
		serial := binary.LittleEndian.Uint32(rawPage[14:18])
		pages = append(pages, oggPage{
			headerType: rawPage[5],
			granulePos: gp,
			serial:     serial,
			payload:    rawPage[hdrLen:],
		})
		i += pageLen - 1
	}
	return pages
}

func oggCRC32(page []byte) uint32 {
	var crc uint32
	for idx, b := range page {
		if idx >= 22 && idx < 26 {
			b = 0
		}
		crc ^= uint32(b) << 24
		for bit := 0; bit < 8; bit++ {
			if (crc & 0x80000000) != 0 {
				crc = (crc << 1) ^ 0x04C11DB7
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// --- MP4 / M4A (ISO-BMFF) ---

func looksLikeISOBMFF(data []byte) bool {
	if len(data) < 8 {
		return false
	}
	typ := string(data[4:8])
	return typ == "ftyp" || typ == "moov" || typ == "mdat" || typ == "free" || typ == "styp"
}

func scanMP4HeadTail(head, tail []byte, totalSize int64, maxDurationMS uint64) (AudioScanResult, error) {
	timescale, durationUnits, ok := findMP4Duration(head)
	if !ok && len(tail) > 0 && !bytes.Equal(head, tail) {
		timescale, durationUnits, ok = findMP4Duration(tail)
	}
	if !ok || timescale == 0 {
		return AudioScanResult{Recognized: true, Format: AudioFormatMP4, Reason: "mp4_moov_not_in_window"}, nil
	}
	durationMS := (durationUnits * 1000) / uint64(timescale)
	headerSpoof := false
	if totalSize > 0 && durationMS > 5_000 {
		// Detect empty/tiny mdat with spoofed multi-minute mvhd duration (< 32 bytes/sec).
		minBytes := int64(durationMS/1000) * 32
		if totalSize < minBytes {
			headerSpoof = true
		}
	}
	res := AudioScanResult{
		Recognized:  true,
		Format:      AudioFormatMP4,
		DurationMS:  durationMS,
		SampleRate:  timescale,
		HeaderSpoof: headerSpoof,
	}
	if headerSpoof {
		res.Reason = "mp4_mvhd_duration_exceeds_file_size"
	}
	if maxDurationMS > 0 && durationMS > maxDurationMS {
		return res, fmt.Errorf("%w: mp4 duration %dms > cap %dms", ErrAudioDurationCapExceeded, durationMS, maxDurationMS)
	}
	return res, nil
}

func findMP4Duration(buf []byte) (timescale uint32, duration uint64, ok bool) {
	// Search top-level boxes first; if buf starts mid-file (tail Range), scan for 'mvhd' or 'mdhd' box signature.
	if ts, dur, found := walkMP4Boxes(buf, 0); found {
		return ts, dur, true
	}
	for _, tag := range [][]byte{[]byte("mdhd"), []byte("mvhd")} {
		idx := 0
		for {
			pos := bytes.Index(buf[idx:], tag)
			if pos < 0 {
				break
			}
			boxStart := idx + pos - 4
			if boxStart >= 0 && boxStart+8 <= len(buf) {
				boxSize := int(binary.BigEndian.Uint32(buf[boxStart : boxStart+4]))
				if boxSize >= 24 && boxStart+boxSize <= len(buf) {
					if ts, dur, valid := parseMvhdOrMdhd(buf[boxStart+8 : boxStart+boxSize]); valid {
						return ts, dur, true
					}
				}
			}
			idx += pos + 4
		}
	}
	return 0, 0, false
}

func walkMP4Boxes(buf []byte, depth int) (uint32, uint64, bool) {
	if depth > 6 {
		return 0, 0, false
	}
	var mvhdTS uint32
	var mvhdDur uint64
	var gotMvhd bool
	pos := 0
	for pos+8 <= len(buf) {
		sz := uint64(binary.BigEndian.Uint32(buf[pos : pos+4]))
		typ := string(buf[pos+4 : pos+8])
		hdr := 8
		if sz == 1 {
			if pos+16 > len(buf) {
				break
			}
			sz = binary.BigEndian.Uint64(buf[pos+8 : pos+16])
			hdr = 16
		} else if sz == 0 {
			sz = uint64(len(buf) - pos)
		}
		if sz < uint64(hdr) || uint64(pos)+sz > uint64(len(buf)) {
			break
		}
		body := buf[pos+hdr : pos+int(sz)]
		switch typ {
		case "moov", "trak", "mdia":
			if ts, dur, ok := walkMP4Boxes(body, depth+1); ok {
				return ts, dur, true
			}
		case "mdhd":
			if ts, dur, ok := parseMvhdOrMdhd(body); ok {
				return ts, dur, true
			}
		case "mvhd":
			if ts, dur, ok := parseMvhdOrMdhd(body); ok {
				mvhdTS, mvhdDur, gotMvhd = ts, dur, true
			}
		}
		pos += int(sz)
	}
	return mvhdTS, mvhdDur, gotMvhd
}

func parseMvhdOrMdhd(body []byte) (uint32, uint64, bool) {
	if len(body) < 20 {
		return 0, 0, false
	}
	version := body[0]
	switch version {
	case 0:
		if len(body) < 20 {
			return 0, 0, false
		}
		ts := binary.BigEndian.Uint32(body[12:16])
		dur := uint64(binary.BigEndian.Uint32(body[16:20]))
		if ts == 0 || dur == 0xFFFFFFFF {
			return 0, 0, false
		}
		return ts, dur, true
	case 1:
		if len(body) < 32 {
			return 0, 0, false
		}
		ts := binary.BigEndian.Uint32(body[20:24])
		dur := binary.BigEndian.Uint64(body[24:32])
		if ts == 0 || dur == ^uint64(0) {
			return 0, 0, false
		}
		return ts, dur, true
	default:
		return 0, 0, false
	}
}

// --- WebM / Matroska (EBML) ---

func scanWebMBytes(buf []byte, totalSize int64, maxDurationMS uint64) (AudioScanResult, error) {
	// Parse EBML Segment Info: TimestampScale (0x2AD7B1, default 1,000,000 ns) and Duration (0x4489 float32/float64).
	tsScale := uint64(1_000_000)
	if v, ok := findEBMLUint(buf, []byte{0x2A, 0xD7, 0xB1}); ok && v > 0 {
		tsScale = v
	}
	durFloat, ok := findEBMLFloat(buf, []byte{0x44, 0x89})
	if !ok || durFloat <= 0 || math.IsNaN(durFloat) || math.IsInf(durFloat, 0) {
		return AudioScanResult{Recognized: true, Format: AudioFormatWebM, Reason: "webm_duration_element_absent"}, nil
	}
	durationNS := durFloat * float64(tsScale)
	durationMS := uint64(durationNS / 1e6)
	headerSpoof := false
	if totalSize > 0 && durationMS > 5_000 {
		minBytes := int64(durationMS/1000) * 16
		if totalSize < minBytes {
			headerSpoof = true
		}
	}
	res := AudioScanResult{
		Recognized:  true,
		Format:      AudioFormatWebM,
		DurationMS:  durationMS,
		HeaderSpoof: headerSpoof,
	}
	if headerSpoof {
		res.Reason = "webm_duration_exceeds_file_density"
	}
	if maxDurationMS > 0 && durationMS > maxDurationMS {
		return res, fmt.Errorf("%w: webm duration %dms > cap %dms", ErrAudioDurationCapExceeded, durationMS, maxDurationMS)
	}
	return res, nil
}

func readEBMLVint(buf []byte) (val uint64, length int, ok bool) {
	if len(buf) == 0 || buf[0] == 0 {
		return 0, 0, false
	}
	b0 := buf[0]
	mask := byte(0x80)
	length = 1
	for (b0 & mask) == 0 {
		mask >>= 1
		length++
		if length > 8 {
			return 0, 0, false
		}
	}
	if len(buf) < length {
		return 0, 0, false
	}
	val = uint64(b0 & (^mask))
	for i := 1; i < length; i++ {
		val = (val << 8) | uint64(buf[i])
	}
	return val, length, true
}

func findEBMLUint(buf, id []byte) (uint64, bool) {
	idx := 0
	for {
		pos := bytes.Index(buf[idx:], id)
		if pos < 0 {
			return 0, false
		}
		p := idx + pos + len(id)
		sz, vlen, ok := readEBMLVint(buf[p:])
		if ok && sz >= 1 && sz <= 8 && p+vlen+int(sz) <= len(buf) {
			var v uint64
			for i := 0; i < int(sz); i++ {
				v = (v << 8) | uint64(buf[p+vlen+i])
			}
			return v, true
		}
		idx += pos + 1
	}
}

func findEBMLFloat(buf, id []byte) (float64, bool) {
	idx := 0
	for {
		pos := bytes.Index(buf[idx:], id)
		if pos < 0 {
			return 0, false
		}
		p := idx + pos + len(id)
		sz, vlen, ok := readEBMLVint(buf[p:])
		if ok && (sz == 4 || sz == 8) && p+vlen+int(sz) <= len(buf) {
			raw := buf[p+vlen : p+vlen+int(sz)]
			if sz == 4 {
				return float64(math.Float32frombits(binary.BigEndian.Uint32(raw))), true
			}
			return math.Float64frombits(binary.BigEndian.Uint64(raw)), true
		}
		idx += pos + 1
	}
}

// --- MP3 (ID3v2 + Xing/Info/VBRI + Full MPEG Frame Sync Walk) ---

var mp3SampleRates = [4][4]uint32{
	{11025, 12000, 8000, 0},  // MPEG 2.5
	{0, 0, 0, 0},             // reserved
	{22050, 24000, 16000, 0}, // MPEG 2
	{44100, 48000, 32000, 0}, // MPEG 1
}

var mp3BitratesV1L3 = [16]uint32{0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0}
var mp3BitratesV2L3 = [16]uint32{0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0}

type mp3FrameInfo struct {
	versionBits     byte
	sampleRate      uint32
	channels        uint16
	bitrateKbps     uint32
	samplesPerFrame uint32
	frameLen        int
}

func parseMP3FrameHeader(hdr []byte) (mp3FrameInfo, bool) {
	if len(hdr) < 4 || hdr[0] != 0xFF || (hdr[1]&0xE0) != 0xE0 {
		return mp3FrameInfo{}, false
	}
	versionBits := (hdr[1] >> 3) & 0x03
	layerBits := (hdr[1] >> 1) & 0x03
	if versionBits == 1 || layerBits != 1 { // require Layer III (01)
		return mp3FrameInfo{}, false
	}
	brIdx := (hdr[2] >> 4) & 0x0F
	srIdx := (hdr[2] >> 2) & 0x03
	padding := int((hdr[2] >> 1) & 0x01)
	chanMode := (hdr[3] >> 6) & 0x03
	if brIdx == 0 || brIdx == 15 || srIdx == 3 {
		return mp3FrameInfo{}, false
	}
	sr := mp3SampleRates[versionBits][srIdx]
	if sr == 0 {
		return mp3FrameInfo{}, false
	}
	var br uint32
	var spf uint32
	var coeff uint32
	if versionBits == 3 { // MPEG 1
		br = mp3BitratesV1L3[brIdx]
		spf = 1152
		coeff = 144
	} else { // MPEG 2 / 2.5
		br = mp3BitratesV2L3[brIdx]
		spf = 576
		coeff = 72
	}
	frameLen := int((coeff*br*1000)/sr) + padding
	if frameLen < 24 {
		return mp3FrameInfo{}, false
	}
	ch := uint16(2)
	if chanMode == 3 {
		ch = 1
	}
	return mp3FrameInfo{
		versionBits:     versionBits,
		sampleRate:      sr,
		channels:        ch,
		bitrateKbps:     br,
		samplesPerFrame: spf,
		frameLen:        frameLen,
	}, true
}

func skipID3v2(buf []byte) int {
	if len(buf) >= 10 && bytes.Equal(buf[:3], []byte("ID3")) {
		sz := (int(buf[6]&0x7F) << 21) | (int(buf[7]&0x7F) << 14) | (int(buf[8]&0x7F) << 7) | int(buf[9]&0x7F)
		total := 10 + sz
		if (buf[5] & 0x10) != 0 {
			total += 10
		}
		return total
	}
	return 0
}

func looksLikeMP3(buf []byte) bool {
	off := skipID3v2(buf)
	if off >= len(buf) {
		return bytes.HasPrefix(buf, []byte("ID3"))
	}
	for i := off; i+4 <= len(buf) && i < off+4096; i++ {
		fi, ok := parseMP3FrameHeader(buf[i : i+4])
		if !ok {
			continue
		}
		if i+fi.frameLen+4 <= len(buf) {
			if _, ok2 := parseMP3FrameHeader(buf[i+fi.frameLen : i+fi.frameLen+4]); ok2 {
				return true
			}
		} else if i == off {
			return true
		}
	}
	return false
}

func parseXingOrVBRIFrames(firstFrame []byte, fi mp3FrameInfo) (totalFrames uint32, ok bool) {
	sideInfo := 32
	if fi.versionBits != 3 {
		if fi.channels == 1 {
			sideInfo = 9
		} else {
			sideInfo = 17
		}
	} else if fi.channels == 1 {
		sideInfo = 17
	}
	xingOff := 4 + sideInfo
	if xingOff+12 <= len(firstFrame) {
		tag := string(firstFrame[xingOff : xingOff+4])
		if tag == "Xing" || tag == "Info" {
			flags := binary.BigEndian.Uint32(firstFrame[xingOff+4 : xingOff+8])
			if (flags & 0x01) != 0 {
				return binary.BigEndian.Uint32(firstFrame[xingOff+8 : xingOff+12]), true
			}
		}
	}
	vbriOff := 4 + 32
	if vbriOff+18 <= len(firstFrame) && string(firstFrame[vbriOff:vbriOff+4]) == "VBRI" {
		return binary.BigEndian.Uint32(firstFrame[vbriOff+14 : vbriOff+18]), true
	}
	return 0, false
}

func scanMP3HeadOnly(head []byte, totalSize int64, maxDurationMS uint64) (AudioScanResult, error) {
	off := skipID3v2(head)
	if off+4 > len(head) {
		return AudioScanResult{Recognized: true, Format: AudioFormatMP3, Reason: "requires_stream_frame_walk"}, nil
	}
	for i := off; i+4 <= len(head) && i < off+4096; i++ {
		fi, ok := parseMP3FrameHeader(head[i : i+4])
		if !ok {
			continue
		}
		if i+fi.frameLen <= len(head) {
			if totalFrames, hasIdx := parseXingOrVBRIFrames(head[i:i+fi.frameLen], fi); hasIdx && totalFrames > 0 {
				durMS := (uint64(totalFrames) * uint64(fi.samplesPerFrame) * 1000) / uint64(fi.sampleRate)
				res := AudioScanResult{
					Recognized: true,
					Format:     AudioFormatMP3,
					DurationMS: durMS,
					SampleRate: fi.sampleRate,
					Channels:   fi.channels,
					FrameCount: uint64(totalFrames),
					Reason:     "requires_stream_frame_walk",
				}
				if maxDurationMS > 0 && durMS > maxDurationMS {
					return res, fmt.Errorf("%w: mp3 header duration %dms > cap %dms", ErrAudioDurationCapExceeded, durMS, maxDurationMS)
				}
				return res, nil
			}
		}
		break
	}
	return AudioScanResult{Recognized: true, Format: AudioFormatMP3, Reason: "requires_stream_frame_walk"}, nil
}

func scanMP3Stream(r io.Reader, _ int64, maxDurationMS uint64) (AudioScanResult, error) {
	const bufCap = 64 << 10
	buf := make([]byte, 0, bufCap)
	tmp := make([]byte, 16<<10)
	eof := false

	fill := func(minBytes int) error {
		for len(buf) < minBytes && !eof {
			if cap(buf)-len(buf) < len(tmp) {
				nb := make([]byte, len(buf), len(buf)+bufCap)
				copy(nb, buf)
				buf = nb
			}
			n, err := r.Read(tmp)
			if n > 0 {
				buf = append(buf, tmp[:n]...)
			}
			if errors.Is(err, io.EOF) {
				eof = true
				break
			}
			if err != nil {
				return err
			}
		}
		return nil
	}

	if err := fill(16); err != nil {
		return AudioScanResult{}, err
	}
	if len(buf) >= 10 && bytes.Equal(buf[:3], []byte("ID3")) {
		skip := skipID3v2(buf)
		for skip > len(buf) && !eof {
			drop := len(buf)
			skip -= drop
			buf = buf[:0]
			if err := fill(16 << 10); err != nil {
				return AudioScanResult{}, err
			}
		}
		if skip <= len(buf) {
			buf = buf[skip:]
		} else {
			buf = buf[:0]
		}
	}

	var (
		totalSamples    uint64
		frameCount      uint64
		sampleRate      uint32
		channels        uint16
		xingClaimFrames uint32
		hasXingClaim    bool
		checkedFirst    bool
	)

	for {
		if err := fill(4096); err != nil {
			return AudioScanResult{}, err
		}
		if len(buf) < 4 {
			break
		}
		if len(buf) >= 3 && bytes.Equal(buf[:3], []byte("TAG")) && len(buf) <= 128 {
			break
		}
		fi, ok := parseMP3FrameHeader(buf[:4])
		if !ok {
			buf = buf[1:]
			continue
		}
		if err := fill(fi.frameLen + 4); err != nil {
			return AudioScanResult{}, err
		}
		if len(buf) < fi.frameLen {
			break
		}
		if !checkedFirst {
			checkedFirst = true
			sampleRate = fi.sampleRate
			channels = fi.channels
			if claimed, hasIdx := parseXingOrVBRIFrames(buf[:fi.frameLen], fi); hasIdx {
				xingClaimFrames = claimed
				hasXingClaim = true
				// Xing/Info frame itself holds no audio PCM samples.
				buf = buf[fi.frameLen:]
				continue
			}
		}
		totalSamples += uint64(fi.samplesPerFrame)
		frameCount++
		buf = buf[fi.frameLen:]

		if sampleRate > 0 && maxDurationMS > 0 {
			curMS := (totalSamples * 1000) / uint64(sampleRate)
			if curMS > maxDurationMS {
				return AudioScanResult{
					Recognized: true,
					Format:     AudioFormatMP3,
					DurationMS: curMS,
					SampleRate: sampleRate,
					Channels:   channels,
					FrameCount: frameCount,
				}, fmt.Errorf("%w: mp3 stream duration %dms > cap %dms", ErrAudioDurationCapExceeded, curMS, maxDurationMS)
			}
		}
	}

	if frameCount == 0 || sampleRate == 0 {
		return AudioScanResult{Recognized: false, Reason: "mp3_no_valid_frames"}, nil
	}
	durationMS := (totalSamples * 1000) / uint64(sampleRate)
	headerSpoof := false
	if hasXingClaim && xingClaimFrames > 0 {
		var diff uint64
		if uint64(xingClaimFrames) > frameCount {
			diff = uint64(xingClaimFrames) - frameCount
		} else {
			diff = frameCount - uint64(xingClaimFrames)
		}
		if diff > 4 && diff*50 > frameCount { // > 2% mismatch between Xing header and actual frames
			headerSpoof = true
		}
	}
	res := AudioScanResult{
		Recognized:  true,
		Format:      AudioFormatMP3,
		DurationMS:  durationMS,
		SampleRate:  sampleRate,
		Channels:    channels,
		FrameCount:  frameCount,
		HeaderSpoof: headerSpoof,
	}
	if headerSpoof {
		res.Reason = "mp3_xing_header_frame_count_mismatch"
	}
	return res, nil
}

// --- ADTS AAC ---

var adtsSampleRates = [16]uint32{
	96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050,
	16000, 12000, 11025, 8000, 7350, 0, 0, 0,
}

func parseADTSFrameHeader(hdr []byte) (sampleRate uint32, channels uint16, frameLen int, samples uint32, ok bool) {
	if len(hdr) < 7 {
		return 0, 0, 0, 0, false
	}
	if hdr[0] != 0xFF || (hdr[1]&0xF6) != 0xF0 { // syncword 0xFFF + layer == 00
		return 0, 0, 0, 0, false
	}
	sfIdx := (hdr[2] >> 2) & 0x0F
	sr := adtsSampleRates[sfIdx]
	if sr == 0 {
		return 0, 0, 0, 0, false
	}
	ch := uint16(((hdr[2] & 0x01) << 2) | ((hdr[3] >> 6) & 0x03))
	frameLen = (int(hdr[3]&0x03) << 11) | (int(hdr[4]) << 3) | int((hdr[5]>>5)&0x07)
	if frameLen < 7 {
		return 0, 0, 0, 0, false
	}
	blocks := uint32(hdr[6]&0x03) + 1
	return sr, ch, frameLen, blocks * 1024, true
}

func looksLikeADTS(buf []byte) bool {
	if len(buf) < 7 {
		return false
	}
	_, _, fl, _, ok := parseADTSFrameHeader(buf[:7])
	if !ok {
		return false
	}
	if fl+7 <= len(buf) {
		_, _, _, _, ok2 := parseADTSFrameHeader(buf[fl : fl+7])
		return ok2
	}
	return true
}

func scanADTSStream(r io.Reader, _ int64, maxDurationMS uint64) (AudioScanResult, error) {
	const bufCap = 64 << 10
	buf := make([]byte, 0, bufCap)
	tmp := make([]byte, 16<<10)
	eof := false

	fill := func(minBytes int) error {
		for len(buf) < minBytes && !eof {
			if cap(buf)-len(buf) < len(tmp) {
				nb := make([]byte, len(buf), len(buf)+bufCap)
				copy(nb, buf)
				buf = nb
			}
			n, err := r.Read(tmp)
			if n > 0 {
				buf = append(buf, tmp[:n]...)
			}
			if errors.Is(err, io.EOF) {
				eof = true
				break
			}
			if err != nil {
				return err
			}
		}
		return nil
	}

	var (
		totalSamples uint64
		frameCount   uint64
		sampleRate   uint32
		channels     uint16
	)
	for {
		if err := fill(8192); err != nil {
			return AudioScanResult{}, err
		}
		if len(buf) < 7 {
			break
		}
		sr, ch, fl, spf, ok := parseADTSFrameHeader(buf[:7])
		if !ok {
			break
		}
		if err := fill(fl); err != nil {
			return AudioScanResult{}, err
		}
		if len(buf) < fl {
			break
		}
		if sampleRate == 0 {
			sampleRate = sr
			channels = ch
		}
		totalSamples += uint64(spf)
		frameCount++
		buf = buf[fl:]

		if sampleRate > 0 && maxDurationMS > 0 {
			curMS := (totalSamples * 1000) / uint64(sampleRate)
			if curMS > maxDurationMS {
				return AudioScanResult{
					Recognized: true,
					Format:     AudioFormatADTS,
					DurationMS: curMS,
					SampleRate: sampleRate,
					Channels:   channels,
					FrameCount: frameCount,
				}, fmt.Errorf("%w: adts duration %dms > cap %dms", ErrAudioDurationCapExceeded, curMS, maxDurationMS)
			}
		}
	}
	if frameCount == 0 || sampleRate == 0 {
		return AudioScanResult{Recognized: false, Reason: "adts_no_valid_frames"}, nil
	}
	return AudioScanResult{
		Recognized: true,
		Format:     AudioFormatADTS,
		DurationMS: (totalSamples * 1000) / uint64(sampleRate),
		SampleRate: sampleRate,
		Channels:   channels,
		FrameCount: frameCount,
	}, nil
}

// --- Audio Billing Duration Check (C6 §2.1, §2.3, §3.2) ---

// AudioBillingVerifyInput captures the miner's claimed audio duration, the zero-DSP scan
// result, and the canonical SHA-256 of the raw audio file for TRUEOPEN_BILLING_ATTEST_V2.
type AudioBillingVerifyInput struct {
	ChainID               string
	TaskID                [32]byte
	MinerReportedMS       uint64
	Scan                  AudioScanResult
	AudioContentSHA256    [32]byte
	ToleranceBps          uint64
	RuleVersion           uint32
}

// AudioBillingVerifyResult reports the C6 §3.2 audio duration check classification.
type AudioBillingVerifyResult struct {
	Status                uint32
	AnomalyClass          uint32
	ScannedDurationMS     uint64
	AllowedDeltaMS        uint64
	AttestedBillingUnits  uint64
	AttestedBillingDigest [32]byte
	RuleVersion           uint32
	Reason                string
}

// CheckAudioDurationBilling compares miner-reported audio duration (in ms) against
// Nexus's zero-decode scan under max(500ms, toleranceBps * scannedMS / 10000).
// Unrecognized containers return PENDING + RULE_UNCOVERED (2); spoofed headers or
// out-of-tolerance duration claims return PENDING + SUSPECTED_MISMATCH (1).
func CheckAudioDurationBilling(in AudioBillingVerifyInput) (AudioBillingVerifyResult, error) {
	ruleVersion := in.RuleVersion
	if ruleVersion == 0 {
		ruleVersion = DefaultBillingRuleVersion
	}
	tolBps := ClampAudioDurationToleranceBps(in.ToleranceBps)

	// A Worker that reported no duration (an older Cortex, or its cap switch off) cannot be
	// compared with anything: rule uncovered, never a mismatch against the whole file length.
	if in.MinerReportedMS == 0 {
		return AudioBillingVerifyResult{
			Status:            BillingCheckStatusPending,
			AnomalyClass:      BillingAnomalyRuleUncovered,
			ScannedDurationMS: in.Scan.DurationMS,
			RuleVersion:       ruleVersion,
			Reason:            "miner_audio_duration_not_reported",
		}, nil
	}

	if !in.Scan.Recognized || in.Scan.Reason == "mp4_moov_not_in_window" || in.Scan.Reason == "webm_duration_element_absent" {
		return AudioBillingVerifyResult{
			Status:               BillingCheckStatusPending,
			AnomalyClass:         BillingAnomalyRuleUncovered,
			AttestedBillingUnits: in.MinerReportedMS,
			RuleVersion:          ruleVersion,
			Reason:               in.Scan.Reason,
		}, nil
	}

	allowedDelta := (in.Scan.DurationMS * tolBps) / 10_000
	if allowedDelta < MinAudioDurationToleranceMS {
		allowedDelta = MinAudioDurationToleranceMS
	}

	// Only over-reporting is a mismatch (D5 round 3, second revision): a Worker reporting less than
	// the scan only bills itself less, and an honest under-measurement (an ASR duration taken from
	// the transcript's last segment when the staged WAV was unreadable) must not be accused.
	var diff uint64
	if in.MinerReportedMS > in.Scan.DurationMS {
		diff = in.MinerReportedMS - in.Scan.DurationMS
	}

	if in.Scan.HeaderSpoof || diff > allowedDelta {
		reason := "audio_duration_mismatch"
		if in.Scan.HeaderSpoof && in.Scan.Reason != "" {
			reason = in.Scan.Reason
		}
		digest, err := AttestedBillingDigest(
			BillingCheckStatusPending,
			BillingAnomalySuspectedMismatch,
			in.ChainID,
			in.TaskID,
			BillingUnitAudioDurationUnits,
			in.Scan.DurationMS,
			in.AudioContentSHA256,
			ruleVersion,
		)
		if err != nil {
			return AudioBillingVerifyResult{}, err
		}
		return AudioBillingVerifyResult{
			Status:                BillingCheckStatusPending,
			AnomalyClass:          BillingAnomalySuspectedMismatch,
			ScannedDurationMS:     in.Scan.DurationMS,
			AllowedDeltaMS:        allowedDelta,
			AttestedBillingUnits:  in.Scan.DurationMS,
			AttestedBillingDigest: digest,
			RuleVersion:           ruleVersion,
			Reason:                reason,
		}, nil
	}

	return AudioBillingVerifyResult{
		Status:               BillingCheckStatusVerified,
		AnomalyClass:         BillingAnomalyUnspecified,
		ScannedDurationMS:    in.Scan.DurationMS,
		AllowedDeltaMS:       allowedDelta,
		AttestedBillingUnits: in.MinerReportedMS,
		RuleVersion:          ruleVersion,
	}, nil
}

// HashAudioBytes returns sha256.Sum256(raw) for canonical audio content digest computation.
func HashAudioBytes(raw []byte) [32]byte {
	return sha256.Sum256(raw)
}
