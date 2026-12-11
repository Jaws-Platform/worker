package release

import (
	"strings"
	"testing"
)

func TestDecodeSSMSmokeRequiresTheCompleteExactOfflineGate(t *testing.T) {
	const attempt = "attempt"
	const image = "111111111111.dkr.ecr.us-east-1.amazonaws.com/fixture@sha256:abc"
	const revision = "revision"
	const command = "cccccccc-1111-2222-3333-cccccccccccc"
	raw := `{"state":"ready","outcome":"pass","attempt":"attempt","image":"` + image + `",
	"revision":"revision","network_mode":"none","details":{
	"uciok":true,"readyok":true,"config_valid":true,"secret_resolved":true,"engine_version":"v0.1.0",
	"self_game":{"result":"1-0","moves":7,"pgn_sha256":"sha256:` + strings.Repeat("e", 64) + `"}}}`
	got, err := decodeSmoke(raw, command, attempt, image, revision)
	if err != nil || got.CommandID != command || !strings.HasPrefix(got.EvidenceDigest, "sha256:") {
		t.Fatalf("valid offline receipt rejected: %+v, %v", got, err)
	}
	for _, change := range [][2]string{
		{`"revision":"revision"`, `"revision":"different"`},
		{`"attempt":"attempt"`, `"attempt":"different"`},
		{`"network_mode":"none"`, `"network_mode":"default"`},
		{`"secret_resolved":true`, `"secret_resolved":false`},
		{`"result":"1-0"`, `"result":"*"`},
		{`"moves":7`, `"moves":1`},
	} {
		if _, err := decodeSmoke(strings.Replace(raw, change[0], change[1], 1), command, attempt, image, revision); err == nil {
			t.Fatalf("accepted changed receipt: %s", change[1])
		}
	}
}
