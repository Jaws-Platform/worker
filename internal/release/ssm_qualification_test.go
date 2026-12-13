package release

import (
	"strings"
	"testing"
)

func TestDecodeSSMSmokeChecksOnlyWhatTheHostReportsAboutItself(t *testing.T) {
	const attempt = "attempt"
	const image = "111111111111.dkr.ecr.us-east-1.amazonaws.com/fixture@sha256:abc"
	const revision = "revision"
	const command = "cccccccc-1111-2222-3333-cccccccccccc"
	facts := `{"state":"ready","outcome":"pass","attempt":"attempt","image":"` + image + `",
	"revision":"revision","network_mode":"none"`
	check := `,"check":{"schema":"jaws.check-result/1","context":"stage","label":"io.github.jaws-platform.check.v1",
	"command_source":"label","argv_sha256":"sha256:` + strings.Repeat("a", 64) + `","outcome":"passed","reason":null,
	"exit_code":0,"duration_ms":640,"details_sha256":"sha256:` + strings.Repeat("d", 64) + `"}}`
	// The first report is what the adapter printed before images named their check.
	reports := map[string]string{
		"a report without a check member": facts + `,"details":{"uciok":true,"readyok":true,"config_valid":true,
		"secret_resolved":true,"self_game":{"result":"1-0","moves":7,"pgn_sha256":"sha256:` + strings.Repeat("e", 64) + `"}}}`,
		"details of another workload":  facts + `,"details":{"migrations":12,"queue":{"depth":0},"ok":[true,null,1e999]}` + check,
		"details that claim a failure": facts + `,"details":{"uciok":false,"outcome":"fail","state":"failed"}` + check,
		"no details":                   facts + `,"details":null` + check,
		"the largest report":           facts + `,"details":{"note":"` + strings.Repeat("x", 7000) + `"}` + check,
	}
	for name, raw := range reports {
		got, err := decodeSmoke(raw, command, attempt, image, revision)
		if err != nil || got.CommandID != command || got.EvidenceDigest != smokeDigest(raw) || got.Failure != "" {
			t.Fatalf("%s was rejected: %+v, %v", name, got, err)
		}
	}
	if len(reports["the largest report"]) > 8192 {
		t.Fatal("the largest report is past the limit it should fit")
	}

	raw := reports["details of another workload"]
	for _, change := range [][2]string{
		{`"state":"ready"`, `"state":"uncertain"`},
		{`"outcome":"pass"`, `"outcome":"fail"`},
		{`"outcome":"pass"`, `"outcome":"passed"`},
		{`"attempt":"attempt"`, `"attempt":"different"`},
		{`@sha256:abc"`, `@sha256:abd"`},
		{`"revision":"revision"`, `"revision":"different"`},
		{`"network_mode":"none"`, `"network_mode":"default"`},
		{`"network_mode":"none"`, `"network":"none"`},
		{`"depth":0}`, `"depth":0}}`},
		{`"migrations":12`, `"note":"` + strings.Repeat("x", 8192) + `"`},
	} {
		changed := strings.Replace(raw, change[0], change[1], 1)
		if changed == raw {
			t.Fatalf("the report does not contain %s", change[0])
		}
		if _, err := decodeSmoke(changed, command, attempt, image, revision); err == nil {
			t.Fatalf("accepted changed report: %s", change[1])
		}
	}
	if _, err := decodeSmoke("", command, attempt, image, revision); err == nil {
		t.Fatal("accepted an empty report")
	}
}
