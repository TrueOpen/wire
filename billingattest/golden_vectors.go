package billingattest

import "bytes"

// GoldenTokenIDsVectorV1 holds the fixed cross-repository golden vector for
// TRUEOPEN_GENERATED_TOKEN_IDS_V1 (H_FIELDS_V1).
type GoldenTokenIDsVectorV1 struct {
	Name      string
	TokenIDs  []uint32
	DigestHex string
}

// GoldenBillingVectorV2 holds one fixed cross-repository golden vector for
// TRUEOPEN_BILLING_ATTEST_V2 shared by Wire, Node, Nexus (C6, D5) and Cortex (D5).
type GoldenBillingVectorV2 struct {
	Name                      string
	ChainID                   string
	TaskID                    [32]byte
	UnitKind                  BillingUnitKind
	AttestedBillingUnits      uint64
	BillingRuleVersion        uint32
	VisibleVariants           [][]byte
	ReasoningUTF8             []byte
	ToolCalls                 []ToolCallContent
	CanonicalContentSHA256Hex string
	AttestedBillingDigestHex  string
}

// GoldenGeneratedTokenIDsVectorV1 returns Vector 0 of the fixed cross-repo
// golden suite (TRUEOPEN_GENERATED_TOKEN_IDS_V1 over [2, 257, 65535]).
func GoldenGeneratedTokenIDsVectorV1() GoldenTokenIDsVectorV1 {
	return GoldenTokenIDsVectorV1{
		Name:      "generated_token_ids_v1_public_vector",
		TokenIDs:  []uint32{2, 257, 65535},
		DigestHex: "057a76f605b3ba2fa26a92e379b5f0f802d97e379d4efc3a34e287f8e9e05efd",
	}
}

// GoldenBillingVectorsV2 returns Vectors 1..3 of the fixed cross-repo
// TRUEOPEN_BILLING_ATTEST_V2 golden suite (tool calls without id, thinking
// block, and mid-rune truncation with dangling UTF-8 bytes or U+FFFD).
func GoldenBillingVectorsV2() []GoldenBillingVectorV2 {
	var taskID [32]byte
	copy(taskID[:], bytes.Repeat([]byte{0x11}, 32))

	baseVisible3 := []byte("你好")
	danglingVisible3 := append(append([]byte(nil), baseVisible3...), 0xe4, 0xb8)
	ufffdVisible3 := append(append([]byte(nil), baseVisible3...), 0xef, 0xbf, 0xbd)

	return []GoldenBillingVectorV2{
		{
			Name:                 "thinking_and_tool_calls",
			ChainID:              "trueopen-devnet-1",
			TaskID:               taskID,
			UnitKind:             UnitKindTextOutputTokens,
			AttestedBillingUnits: 42,
			BillingRuleVersion:   1,
			VisibleVariants:      [][]byte{[]byte("Here is the weather query.")},
			ReasoningUTF8:        []byte("User asked for Tokyo weather; call get_weather first."),
			ToolCalls: []ToolCallContent{
				{
					Name:             []byte("get_weather"),
					RawArgumentsUTF8: []byte(`{"city":"Tokyo","unit":"celsius"}`),
				},
				{
					Name:             []byte("get_time"),
					RawArgumentsUTF8: []byte(`{"tz":"Asia/Tokyo"}`),
				},
			},
			CanonicalContentSHA256Hex: "b4f2819337818fba64d7a9862829186d7114525a9670042565e14cba6e832367",
			AttestedBillingDigestHex:  "f53c4e714dacb5759634fd152f2a1c01b79d2daf0b79cfa97f2561d57414a37a",
		},
		{
			Name:                      "thinking_only",
			ChainID:                   "trueopen-devnet-1",
			TaskID:                    taskID,
			UnitKind:                  UnitKindTextOutputTokens,
			AttestedBillingUnits:      9,
			BillingRuleVersion:        1,
			VisibleVariants:           [][]byte{[]byte("42")},
			ReasoningUTF8:             []byte("6 * 7 = 42"),
			ToolCalls:                 nil,
			CanonicalContentSHA256Hex: "5dd65911c9c5a7edcdd5ea90b43b2a3546df647a46c74bdc65bda8236a5411ae",
			AttestedBillingDigestHex:  "9d6851e3a4afce040797504da018d2d5956d2dc03c7af4f527432f16ca5652e8",
		},
		{
			Name:                 "truncation_dangling_utf8_and_ufffd",
			ChainID:              "trueopen-devnet-1",
			TaskID:               taskID,
			UnitKind:             UnitKindTextOutputTokens,
			AttestedBillingUnits: 3,
			BillingRuleVersion:   1,
			VisibleVariants: [][]byte{
				baseVisible3,
				danglingVisible3,
				ufffdVisible3,
			},
			ReasoningUTF8:             nil,
			ToolCalls:                 nil,
			CanonicalContentSHA256Hex: "077fc51d4f42a171c1eb602bee88c86c3d29d318c3313e0801672aabca3e63d7",
			AttestedBillingDigestHex:  "add0a173a2fc5bdb7aa249090710a3ceca75f871cc831ee0007ee45e80176a1c",
		},
	}
}
