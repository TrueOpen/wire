package dispatch

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"testing"
)

func buildTestWAV(sampleRate uint32, channels, bitsPerSample uint16, durationMS uint64, spoofDataBytes uint32) []byte {
	blockAlign := channels * (bitsPerSample / 8)
	byteRate := sampleRate * uint32(blockAlign)
	actualDataBytes := uint32((uint64(byteRate) * durationMS) / 1000)
	headerDataBytes := actualDataBytes
	if spoofDataBytes > 0 {
		headerDataBytes = spoofDataBytes
	}
	buf := make([]byte, 44+actualDataBytes)
	copy(buf[0:4], "RIFF")
	binary.LittleEndian.PutUint32(buf[4:8], 36+headerDataBytes)
	copy(buf[8:12], "WAVE")
	copy(buf[12:16], "fmt ")
	binary.LittleEndian.PutUint32(buf[16:20], 16)
	binary.LittleEndian.PutUint16(buf[20:22], 1) // PCM
	binary.LittleEndian.PutUint16(buf[22:24], channels)
	binary.LittleEndian.PutUint32(buf[24:28], sampleRate)
	binary.LittleEndian.PutUint32(buf[28:32], byteRate)
	binary.LittleEndian.PutUint16(buf[32:34], blockAlign)
	binary.LittleEndian.PutUint16(buf[34:36], bitsPerSample)
	copy(buf[36:40], "data")
	binary.LittleEndian.PutUint32(buf[40:44], headerDataBytes)
	return buf
}

func buildTestFLAC(sampleRate uint32, streamInfoSamples uint64, numFrames int) []byte {
	var out bytes.Buffer
	out.WriteString("fLaC")
	// Last metadata block (0x80 | 0 = STREAMINFO), length 34.
	out.Write([]byte{0x80, 0x00, 0x00, 34})
	info := make([]byte, 34)
	packed := (uint64(sampleRate) << 44) | (uint64(0) << 41) | (uint64(15) << 36) | (streamInfoSamples & 0x0FFFFFFFFF)
	binary.BigEndian.PutUint64(info[10:18], packed)
	out.Write(info)

	// Append valid FLAC frames, each bsCode=12 (4096 samples), srCode=4 (16kHz) or 9 (44.1kHz).
	for f := 0; f < numFrames; f++ {
		hdr := []byte{0xFF, 0xF8, 0xC4, 0x00, byte(f & 0x7F)}
		crc := flacCRC8(hdr)
		out.Write(hdr)
		out.WriteByte(crc)
		out.Write(make([]byte, 16)) // dummy compressed subframe payload
	}
	return out.Bytes()
}

func buildOggPage(headerType byte, granulePos int64, serial, seq uint32, payload []byte) []byte {
	segs := (len(payload) + 254) / 255
	if len(payload) == 0 {
		segs = 1
	}
	page := make([]byte, 27+segs+len(payload))
	copy(page[0:4], "OggS")
	page[4] = 0
	page[5] = headerType
	binary.LittleEndian.PutUint64(page[6:14], uint64(granulePos))
	binary.LittleEndian.PutUint32(page[14:18], serial)
	binary.LittleEndian.PutUint32(page[18:22], seq)
	page[26] = byte(segs)
	rem := len(payload)
	for i := 0; i < segs; i++ {
		if rem >= 255 {
			page[27+i] = 255
			rem -= 255
		} else {
			page[27+i] = byte(rem)
			rem = 0
		}
	}
	copy(page[27+segs:], payload)
	crc := oggCRC32(page)
	binary.LittleEndian.PutUint32(page[22:26], crc)
	return page
}

func buildTestOggOpus(durationMS uint64) []byte {
	var out bytes.Buffer
	opusHead := make([]byte, 19)
	copy(opusHead[0:8], "OpusHead")
	opusHead[8] = 1 // version
	opusHead[9] = 1 // channels
	binary.LittleEndian.PutUint16(opusHead[10:12], 312) // preSkip
	binary.LittleEndian.PutUint32(opusHead[12:16], 48000)

	out.Write(buildOggPage(0x02, 0, 0xCAFEBABE, 0, opusHead))
	granules := int64((durationMS*48000)/1000) + 312
	out.Write(buildOggPage(0x04, granules, 0xCAFEBABE, 1, make([]byte, 256)))
	return out.Bytes()
}

func buildTestMP4TailMoov(timescale uint32, durationMS uint64, mdatBytes int) []byte {
	var out bytes.Buffer
	// ftyp box (16 bytes)
	ftyp := make([]byte, 16)
	binary.BigEndian.PutUint32(ftyp[0:4], 16)
	copy(ftyp[4:8], "ftyp")
	copy(ftyp[8:12], "M4A ")
	out.Write(ftyp)

	// mdat box
	mdat := make([]byte, 8+mdatBytes)
	binary.BigEndian.PutUint32(mdat[0:4], uint32(8+mdatBytes))
	copy(mdat[4:8], "mdat")
	out.Write(mdat)

	// moov -> mvhd (v0) at the tail of the file
	mvhd := make([]byte, 8+24)
	binary.BigEndian.PutUint32(mvhd[0:4], 32)
	copy(mvhd[4:8], "mvhd")
	mvhd[8] = 0 // version 0
	binary.BigEndian.PutUint32(mvhd[8+12:8+16], timescale)
	durUnits := uint32((uint64(timescale) * durationMS) / 1000)
	binary.BigEndian.PutUint32(mvhd[8+16:8+20], durUnits)

	moov := make([]byte, 8+len(mvhd))
	binary.BigEndian.PutUint32(moov[0:4], uint32(8+len(mvhd)))
	copy(moov[4:8], "moov")
	copy(moov[8:], mvhd)
	out.Write(moov)
	return out.Bytes()
}

func buildTestMP3(numFrames int, spoofXingFrames uint32) []byte {
	var out bytes.Buffer
	// MPEG-1 Layer III, 128 kbps (brIdx=9), 44100 Hz (srIdx=0), stereo -> frameLen = 144*128000/44100 = 417 bytes.
	hdr := [4]byte{0xFF, 0xFB, 0x90, 0x00}
	frameLen := 417
	if spoofXingFrames > 0 {
		xingFrame := make([]byte, frameLen)
		copy(xingFrame[:4], hdr[:])
		copy(xingFrame[36:40], "Xing")
		binary.BigEndian.PutUint32(xingFrame[40:44], 0x01) // frames flag
		binary.BigEndian.PutUint32(xingFrame[44:48], spoofXingFrames)
		out.Write(xingFrame)
	}
	for i := 0; i < numFrames; i++ {
		frame := make([]byte, frameLen)
		copy(frame[:4], hdr[:])
		out.Write(frame)
	}
	return out.Bytes()
}

func buildTestADTS(numFrames int) []byte {
	var out bytes.Buffer
	// ADTS sync 0xFFF1, profile LC, sfIdx=4 (44100 Hz), ch=2, frameLen=128 bytes.
	frameLen := 128
	for i := 0; i < numFrames; i++ {
		f := make([]byte, frameLen)
		f[0] = 0xFF
		f[1] = 0xF1
		f[2] = (1 << 6) | (4 << 2) | 0 // LC, 44100 Hz
		f[3] = (2 << 6) | byte((frameLen>>11)&0x03)
		f[4] = byte((frameLen >> 3) & 0xFF)
		f[5] = byte((frameLen&0x07)<<5) | 0x1F
		f[6] = 0xFC // 1 AAC block (1024 samples)
		out.Write(f)
	}
	return out.Bytes()
}

func buildTestWebM(durationMS float64) []byte {
	var out bytes.Buffer
	out.Write([]byte{0x1A, 0x45, 0xDF, 0xA3}) // EBML magic
	// TimestampScale (0x2A 0xD7 0xB1), size 3 (0x83), value 1,000,000 (0x0F4240)
	out.Write([]byte{0x2A, 0xD7, 0xB1, 0x83, 0x0F, 0x42, 0x40})
	// Duration (0x44 0x89), size 8 (0x88), float64
	out.Write([]byte{0x44, 0x89, 0x88})
	var durBytes [8]byte
	binary.BigEndian.PutUint64(durBytes[:], math.Float64bits(durationMS))
	out.Write(durBytes[:])
	out.Write(make([]byte, 512))
	return out.Bytes()
}

func TestAudioHeaderScannersAndSpoofDetection(t *testing.T) {
	t.Run("WAV_Honest_And_SpoofedDataSize", func(t *testing.T) {
		wav := buildTestWAV(16000, 1, 16, 4000, 0)
		res := ScanAudioDurationBytes(wav)
		if !res.Recognized || res.Format != AudioFormatWAV || res.HeaderSpoof || res.DurationMS != 4000 {
			t.Fatalf("unexpected honest WAV scan: %+v", res)
		}

		// Spoof header claiming 300 seconds on a 2-second file.
		spoofWav := buildTestWAV(16000, 1, 16, 2000, 16000*2*300)
		spoofRes := ScanAudioDurationBytes(spoofWav)
		if !spoofRes.HeaderSpoof || spoofRes.DurationMS != 2000 {
			t.Fatalf("expected WAV header spoof detected with clamped 2000ms, got %+v", spoofRes)
		}
	})

	t.Run("FLAC_CRC8FrameWalk_CatchesSpoofedStreamInfo", func(t *testing.T) {
		// 10 frames * 4096 samples @ 16000 Hz = 40960 samples = 2560 ms.
		flacOK := buildTestFLAC(16000, 40960, 10)
		resOK := ScanAudioDurationBytes(flacOK)
		if !resOK.Recognized || resOK.HeaderSpoof || resOK.DurationMS != 2560 {
			t.Fatalf("unexpected honest FLAC scan: %+v", resOK)
		}

		// STREAMINFO lies about 1,600,000 samples (100s) while file only contains 10 CRC-8 frames (2.56s).
		flacSpoof := buildTestFLAC(16000, 1_600_000, 10)
		resSpoof := ScanAudioDurationBytes(flacSpoof)
		if !resSpoof.HeaderSpoof || resSpoof.DurationMS != 2560 {
			t.Fatalf("expected FLAC STREAMINFO spoof detected via CRC-8 frame walk, got %+v", resSpoof)
		}
	})

	t.Run("OggOpus_GranulePos_And_CRC32", func(t *testing.T) {
		ogg := buildTestOggOpus(7500)
		res := ScanAudioDurationBytes(ogg)
		if !res.Recognized || res.Format != AudioFormatOgg || res.HeaderSpoof || res.DurationMS != 7500 {
			t.Fatalf("unexpected Ogg Opus scan: %+v", res)
		}
	})

	t.Run("MP4_TailMoov_HeadTail64KiBRange", func(t *testing.T) {
		// Build a >200 KiB MP4 with moov placed at the very end so head 64 KiB does NOT contain moov.
		mp4 := buildTestMP4TailMoov(48000, 12000, 200<<10)
		head := mp4[:AudioHeadTailRangeBytes]
		tail := mp4[len(mp4)-AudioHeadTailRangeBytes:]
		res, err := ScanAudioHeadTail(head, tail, int64(len(mp4)), 0)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Recognized || res.Format != AudioFormatMP4 || res.HeaderSpoof || res.DurationMS != 12000 {
			t.Fatalf("expected 12000ms from tail-moov MP4 Range scan, got %+v", res)
		}
	})

	t.Run("MP3_FrameWalk_SpoofXing_And_PaidDurationCap", func(t *testing.T) {
		// 200 frames * 1152 / 44100 = 5224 ms.
		mp3 := buildTestMP3(200, 0)
		res := ScanAudioDurationBytes(mp3)
		if !res.Recognized || res.Format != AudioFormatMP3 || res.FrameCount != 200 || res.DurationMS != 5224 {
			t.Fatalf("unexpected MP3 scan: %+v", res)
		}

		// Spoofed Xing claiming 5000 frames on a 100-frame file.
		mp3Spoof := buildTestMP3(100, 5000)
		resSpoof := ScanAudioDurationBytes(mp3Spoof)
		if !resSpoof.HeaderSpoof || resSpoof.FrameCount != 100 {
			t.Fatalf("expected spoofed Xing header caught by MP3 frame walk, got %+v", resSpoof)
		}

		// Paid budget cap = 3000 ms on a 5224 ms stream must abort immediately with ErrAudioDurationCapExceeded.
		_, capErr := ScanAudioStreamWithCap(bytes.NewReader(mp3), int64(len(mp3)), 3000)
		if !errors.Is(capErr, ErrAudioDurationCapExceeded) {
			t.Fatalf("expected ErrAudioDurationCapExceeded, got %v", capErr)
		}
	})

	t.Run("ADTS_And_WebM_And_UnknownContainer", func(t *testing.T) {
		adts := buildTestADTS(100) // 100 * 1024 / 44100 = 2321 ms
		resADTS := ScanAudioDurationBytes(adts)
		if !resADTS.Recognized || resADTS.Format != AudioFormatADTS || resADTS.DurationMS != 2321 {
			t.Fatalf("unexpected ADTS scan: %+v", resADTS)
		}

		webm := buildTestWebM(9250)
		resWebM := ScanAudioDurationBytes(webm)
		if !resWebM.Recognized || resWebM.Format != AudioFormatWebM || resWebM.DurationMS != 9250 {
			t.Fatalf("unexpected WebM scan: %+v", resWebM)
		}

		unknown := []byte("PROPRIETARY_AUDIO_V9_PAYLOAD_BYTES")
		resUnk := ScanAudioDurationBytes(unknown)
		if resUnk.Recognized {
			t.Fatalf("expected unknown container to be unrecognized, got %+v", resUnk)
		}
		var taskID [32]byte
		taskID[0] = 0x42
		chk, err := CheckAudioDurationBilling(AudioBillingVerifyInput{
			ChainID:            "trueopen-1",
			TaskID:             taskID,
			MinerReportedMS:    15000,
			Scan:               resUnk,
			AudioContentSHA256: HashAudioBytes(unknown),
		})
		if err != nil {
			t.Fatal(err)
		}
		if chk.Status != BillingCheckStatusPending || chk.AnomalyClass != BillingAnomalyRuleUncovered {
			t.Fatalf("expected RULE_UNCOVERED for unknown container, got %+v", chk)
		}
	})
}

func TestCheckAudioDurationBillingTolerance(t *testing.T) {
	wav := buildTestWAV(16000, 1, 16, 30_000, 0) // 30,000 ms -> 2% tolerance = 600 ms
	scan := ScanAudioDurationBytes(wav)
	var taskID [32]byte
	taskID[0] = 0x77

	okChk, err := CheckAudioDurationBilling(AudioBillingVerifyInput{
		ChainID:            "trueopen-1",
		TaskID:             taskID,
		MinerReportedMS:    30_500, // +500 ms <= 600 ms
		Scan:               scan,
		AudioContentSHA256: HashAudioBytes(wav),
	})
	if err != nil {
		t.Fatal(err)
	}
	if okChk.Status != BillingCheckStatusVerified || okChk.AnomalyClass != BillingAnomalyUnspecified {
		t.Fatalf("expected within-tolerance audio to VERIFY, got %+v", okChk)
	}

	badChk, err := CheckAudioDurationBilling(AudioBillingVerifyInput{
		ChainID:            "trueopen-1",
		TaskID:             taskID,
		MinerReportedMS:    45_000, // +15,000 ms > 600 ms
		Scan:               scan,
		AudioContentSHA256: HashAudioBytes(wav),
	})
	if err != nil {
		t.Fatal(err)
	}
	if badChk.Status != BillingCheckStatusPending ||
		badChk.AnomalyClass != BillingAnomalySuspectedMismatch ||
		badChk.AttestedBillingUnits != 30_000 ||
		badChk.AttestedBillingDigest == ([32]byte{}) {
		t.Fatalf("expected inflated duration to trigger SUSPECTED_MISMATCH, got %+v", badChk)
	}
}
