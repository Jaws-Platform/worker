package gpuaws

import (
	"crypto/ed25519"
	"testing"

	api "github.com/Jaws-Platform/contract/gpu"
)

func TestPinnedPolicyCannotBeSubstituted(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key := func() []byte {
		v, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	i := Installation{Project: "rook", Region: "us-west-2", Account: "222222222222", ToolingAccount: "111111111111", Root: pub,
		WorkloadRole: "worker", Verifier: "arn:aws:lambda:us-west-2:111111111111:function:verify:1",
		Bucket: "outputs", DatasetAccount: "222222222222", DatasetBucket: "outputs", DatasetPrefix: "data",
		PermitBucket: "send", JournalBucket: "journal", Enrollment: "/mnt/jaws/enrollment",
		Queues: map[string]Placement{"fit": {Repository: "rook", PullRole: "pull", GuardChannel: isolatedHost, Pools: map[string]Template{"ec2": {}}}}}
	e := api.Enrollment{Policy: api.Policy{SpendKey: key(), ProofKey: key(),
		Binding: api.Binding{Project: i.Project, Region: i.Region, AccountID: i.Account, Bucket: i.Bucket},
		Dataset: api.Snapshot{Dataset: i.DatasetPrefix}}}
	e.Signature = ed25519.Sign(priv, api.Signed("enrollment", e.Policy))
	raw, policy := api.Bytes(i), api.Bytes(e)
	h := host{base: i, id: hostIdentity{Boot: "00000000-0000-4000-8000-000000000001", Instance: "i-0123456789abcdef0"},
		pins: hostPins{ConfigSHA: api.Sum(raw), EnrollmentSHA: api.Sum(policy),
			GuardSHA: api.Hash("guard"), Controls: api.Hash("controls"), Observer: key()}}
	if err := h.validate(raw, policy); err != nil {
		t.Fatal("validation reopened the enrollment instead of checking the pinned bytes", err)
	}

	e.Policy.ProofKey = key()
	e.Signature = ed25519.Sign(priv, api.Signed("enrollment", e.Policy))
	if h.validate(raw, api.Bytes(e)) == nil {
		t.Fatal("accepted different signed enrollment")
	}
	e.Signature[0] ^= 1
	h.pins.EnrollmentSHA = api.Hash(e)
	if h.validate(raw, api.Bytes(e)) == nil {
		t.Fatal("accepted pinned invalid signature")
	}
}
