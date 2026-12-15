package dispatch

// Fixed Cross-Repo Golden Vectors for C6/D5 off-chain & on-chain billing verification.
//
// All expected hex digests below are independently computed protocol constants pinned
// across wire, node, nexus, and cortex tests (dev/D5/round-01/FINDINGS.md Issue 4,
// dev/C6/code-round-01/FINDINGS.md Ruling 1 & Cross-Repo Golden Vectors).
const (
	// GoldenVectorChainID is the chain_id used by Golden Vectors 1..3.
	GoldenVectorChainID = "trueopen-devnet-1"

	// GoldenVector0GeneratedTokenIDsHashHex is H_FIELDS_V1("TRUEOPEN_GENERATED_TOKEN_IDS_V1", EncodeTokenIDs([]uint32{2, 257, 65535})).
	GoldenVector0GeneratedTokenIDsHashHex = "057a76f605b3ba2fa26a92e379b5f0f802d97e379d4efc3a34e287f8e9e05efd"

	// GoldenVector1CanonicalContentSHA256Hex is CanonicalTextContentSHA256 for Vector 1 (thinking_and_tool_calls).
	GoldenVector1CanonicalContentSHA256Hex = "b4f2819337818fba64d7a9862829186d7114525a9670042565e14cba6e832367"
	// GoldenVector1AttestedBillingDigestHex is TRUEOPEN_BILLING_ATTEST_V2 for Vector 1 (thinking_and_tool_calls).
	GoldenVector1AttestedBillingDigestHex = "f53c4e714dacb5759634fd152f2a1c01b79d2daf0b79cfa97f2561d57414a37a"

	// GoldenVector2CanonicalContentSHA256Hex is CanonicalTextContentSHA256 for Vector 2 (thinking_only).
	GoldenVector2CanonicalContentSHA256Hex = "5dd65911c9c5a7edcdd5ea90b43b2a3546df647a46c74bdc65bda8236a5411ae"
	// GoldenVector2AttestedBillingDigestHex is TRUEOPEN_BILLING_ATTEST_V2 for Vector 2 (thinking_only).
	GoldenVector2AttestedBillingDigestHex = "9d6851e3a4afce040797504da018d2d5956d2dc03c7af4f527432f16ca5652e8"

	// GoldenVector3CanonicalContentSHA256Hex is CanonicalTextContentSHA256 for Vector 3 (truncation_dangling_utf8_and_ufffd).
	GoldenVector3CanonicalContentSHA256Hex = "077fc51d4f42a171c1eb602bee88c86c3d29d318c3313e0801672aabca3e63d7"
	// GoldenVector3AttestedBillingDigestHex is TRUEOPEN_BILLING_ATTEST_V2 for Vector 3 (truncation_dangling_utf8_and_ufffd).
	GoldenVector3AttestedBillingDigestHex = "add0a173a2fc5bdb7aa249090710a3ceca75f871cc831ee0007ee45e80176a1c"
)

// BillingAttestGoldenVector describes one fixed cross-repo test vector for
// CanonicalTextContentSHA256 and AttestedBillingDigest (TRUEOPEN_BILLING_ATTEST_V2).
type BillingAttestGoldenVector struct {
	Name                      string
	ChainID                   string
	TaskID                    [32]byte
	UnitKind                  uint32
	AttestedUnits             uint64
	RuleVersion               uint32
	VisibleVariants           [][]byte
	Reasoning                 []byte
	ToolCalls                 []CanonicalToolCall
	CanonicalContentSHA256Hex string
	AttestedBillingDigestHex  string
}

// GoldenVector0TokenIDs returns the fixed token ID slice [2, 257, 65535] for Vector 0.
func GoldenVector0TokenIDs() []uint32 {
	return []uint32{2, 257, 65535}
}

// GoldenVectorTaskID11 returns the 32-byte task_id filled with 0x11 used by Vectors 1..3.
func GoldenVectorTaskID11() [32]byte {
	var id [32]byte
	for i := range id {
		id[i] = 0x11
	}
	return id
}

// CrossRepoBillingGoldenVectors returns Vectors 1..3 with fixed inputs and independently-computed hex digests.
func CrossRepoBillingGoldenVectors() []BillingAttestGoldenVector {
	taskID := GoldenVectorTaskID11()
	nihao := []byte("你好")
	nihaoDangling := append(append([]byte(nil), nihao...), 0xe4, 0xb8)
	nihaoUFFFD := append(append([]byte(nil), nihao...), 0xef, 0xbf, 0xbd)

	return []BillingAttestGoldenVector{
		{
			Name:            "thinking_and_tool_calls",
			ChainID:         GoldenVectorChainID,
			TaskID:          taskID,
			UnitKind:        BillingUnitTextOutputTokens,
			AttestedUnits:   42,
			RuleVersion:     1,
			VisibleVariants: [][]byte{[]byte("Here is the weather query.")},
			Reasoning:       []byte("User asked for Tokyo weather; call get_weather first."),
			ToolCalls: []CanonicalToolCall{
				{
					Index:     0,
					Name:      "get_weather",
					Arguments: []byte(`{"city":"Tokyo","unit":"celsius"}`),
				},
				{
					Index:     1,
					Name:      "get_time",
					Arguments: []byte(`{"tz":"Asia/Tokyo"}`),
				},
			},
			CanonicalContentSHA256Hex: GoldenVector1CanonicalContentSHA256Hex,
			AttestedBillingDigestHex:  GoldenVector1AttestedBillingDigestHex,
		},
		{
			Name:                      "thinking_only",
			ChainID:                   GoldenVectorChainID,
			TaskID:                    taskID,
			UnitKind:                  BillingUnitTextOutputTokens,
			AttestedUnits:             9,
			RuleVersion:               1,
			VisibleVariants:           [][]byte{[]byte("42")},
			Reasoning:                 []byte("6 * 7 = 42"),
			ToolCalls:                 nil,
			CanonicalContentSHA256Hex: GoldenVector2CanonicalContentSHA256Hex,
			AttestedBillingDigestHex:  GoldenVector2AttestedBillingDigestHex,
		},
		{
			Name:            "truncation_dangling_utf8_and_ufffd",
			ChainID:         GoldenVectorChainID,
			TaskID:          taskID,
			UnitKind:        BillingUnitTextOutputTokens,
			AttestedUnits:   3,
			RuleVersion:     1,
			VisibleVariants: [][]byte{nihao, nihaoDangling, nihaoUFFFD},
			Reasoning:       []byte(""),
			ToolCalls:       nil,

			CanonicalContentSHA256Hex: GoldenVector3CanonicalContentSHA256Hex,
			AttestedBillingDigestHex:  GoldenVector3AttestedBillingDigestHex,
		},
	}
}
