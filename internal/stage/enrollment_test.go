package stage

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Jaws-Platform/contract/pipeline"
)

var ownerKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))

func hash(char string) string { return strings.Repeat(char, 64) }

func document(name string) string {
	return fmt.Sprintf(`{"name":%q,"version":"3","sha256":%q}`, name, hash("a"))
}

func stageJSON(name, account, instance, more string) string {
	return fmt.Sprintf(`{"name":%q,"account":%q,"role":"role/weather-release","instance":%q,"repository":"%s.dkr.ecr.us-east-1.amazonaws.com/weather","observe":%s,"apply":%s%s}`,
		name, account, instance, account, document("weather-observe"), document("weather-apply"), more)
}

func enrollmentJSON(stages ...string) string {
	return `{"schema":"jaws.enrollment/1","project":"weather","deployment":"release","region":"us-east-1","stages":[` + strings.Join(stages, ",") + `]}`
}

func devJSON() string {
	return stageJSON("dev", "222222222222", "i-22222222222222222", `,"check":`+document("weather-check"))
}

func prodJSON() string {
	return stageJSON("prod", "333333333333", "i-33333333333333333", fmt.Sprintf(`,"approver":{"name":"platform-owner","public_key":%q}`, pipeline.FormatPublicKey(ownerKey.Public().(ed25519.PublicKey))))
}

func enrolled(t *testing.T) Enrollment {
	t.Helper()
	e, err := Parse([]byte(enrollmentJSON(devJSON(), prodJSON())))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestParseEnrollment(t *testing.T) {
	raw := enrollmentJSON(devJSON(), prodJSON())
	e := enrolled(t)
	if e.Project != "weather" || len(e.Stages) != 2 || e.Stages[0].Check == nil || e.Stages[1].Check != nil || e.Stages[1].Approver.Name != "platform-owner" {
		t.Fatalf("%+v", e)
	}
	if want := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(raw))); e.Digest != want {
		t.Fatalf("digest %s, want %s", e.Digest, want)
	}
	if spaced, err := Parse([]byte(raw + " ")); err != nil || spaced.Digest == e.Digest {
		t.Fatalf("other bytes have the same digest: %v", err)
	}
	if target := e.Stages[1].DocumentARN(e.Region, e.Stages[1].Observe); target != "arn:aws:ssm:us-east-1:333333333333:document/weather-observe" {
		t.Fatal(target)
	}
}

func TestTheExampleIsAnEnrollment(t *testing.T) {
	raw, err := os.ReadFile("../../examples/enrollment.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); err != nil {
		t.Fatal(err)
	}
}

// Lambda gives a function 4 KB for its whole environment.
func TestThreeStagesFitInTheEnvironment(t *testing.T) {
	long := func(name, account string, more string) string {
		one := stageJSON(name, account, "i-"+strings.Repeat(account[:1], 17), more)
		for _, kind := range []string{"observe", "apply", "check"} {
			one = strings.ReplaceAll(one, `"weather-`+kind+`"`, `"braveheart-governed-v3-`+kind+`"`)
		}
		return strings.ReplaceAll(one, "weather-release", "braveheart-lichess-bot-deployment")
	}
	approver := fmt.Sprintf(`,"approver":{"name":"platform-owner","public_key":%q}`, pipeline.FormatPublicKey(ownerKey.Public().(ed25519.PublicKey)))
	raw := enrollmentJSON(long("dev", "222222222222", `,"check":`+document("weather-check")), long("stage", "444444444444", approver), long("prod", "333333333333", approver))
	if _, err := Parse([]byte(raw)); err != nil || len(raw) > 3000 {
		t.Fatalf("%d bytes: %v", len(raw), err)
	}
}

func TestParseRefuses(t *testing.T) {
	good := enrollmentJSON(devJSON(), prodJSON())
	for name, tc := range map[string]struct{ from, to, want string }{
		"another schema":           {"enrollment/1", "enrollment/2", "schema"},
		"unknown member":           {`"region"`, `"more":1,"region"`, "more"},
		"repeated member":          {`"region":"us-east-1"`, `"region":"us-east-1","region":"us-east-1"`, "region"},
		"repeated in another case": {`,"approver":`, `,"Approver":null,"approver":`, "pprover"},
		"another case":             {`"approver":`, `"Approver":`, "Approver"},
		"no stages":                {devJSON() + "," + prodJSON(), "", "stage"},
		"repeated stage":           {`"name":"prod"`, `"name":"dev"`, "dev"},
		"one instance twice":       {"i-33333333333333333", "i-22222222222222222", "prod"},
		"another account":          {"333333333333.dkr", "444444444444.dkr", "prod"},
		"another region":           {"333333333333.dkr.ecr.us-east-1", "333333333333.dkr.ecr.eu-west-1", "prod"},
		"late check":               {`,"approver"`, `,"check":` + document("weather-check") + `,"approver"`, "prod"},
		"one document twice":       {`"weather-apply"`, `"weather-observe"`, "dev"},
		"malformed account":        {`"account":"222222222222"`, `"account":"2"`, "dev"},
		"malformed region":         {`"region":"us-east-1"`, `"region":"nowhere"`, "region"},
		"malformed role":           {`"role":"role/weather-release"`, `"role":"weather-release"`, "dev"},
		"malformed instance":       {"i-22222222222222222", "i-2", "dev"},
		"malformed version":        {`"version":"3"`, `"version":"$LATEST"`, "dev"},
		"malformed hash":           {hash("a"), "a", "dev"},
		"malformed deployment":     {`"deployment":"release"`, `"deployment":"a b"`, "deployment"},
		"malformed key":            {"ed25519:", "rsa:", "prod"},
		"weak key":                 {pipeline.FormatPublicKey(ownerKey.Public().(ed25519.PublicKey)), "ed25519:" + strings.Repeat("A", 43) + "=", "prod"},
		"nameless approver":        {`"platform-owner"`, `""`, "prod"},
	} {
		changed := strings.Replace(good, tc.from, tc.to, 1)
		if changed == good {
			t.Fatalf("%s: nothing changed", name)
		}
		if _, err := Parse([]byte(changed)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, raw := range []string{"", "null", "[]", good + "{}"} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%.20q was accepted", raw)
		}
	}
}
