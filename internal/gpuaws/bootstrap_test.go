package gpuaws

import (
	"crypto/ed25519"
	"testing"

	api "github.com/Jaws-Platform/contract/gpu"
)

func TestHostAssignment(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := Placement{GuardChannel: isolatedHost}
	h := host{base: Installation{Project: "rook", Account: "222222222222", Region: "us-west-2", Queues: map[string]Placement{"fit": p}},
		pins: hostPins{Observer: pub,
			Controls: api.Hash("controls")},
		id: hostIdentity{Instance: "i-000000000000000a2"}}
	base := Measurements{Project: "rook", Account: h.base.Account, Region: h.base.Region,
		Queue: "fit", Hardware: "g5.xlarge", Market: "spot", DiskGiB: 100, Runtime: "test",
		Controls: h.pins.Controls, Placement: api.Hash(p), At: 90, StartedMS: 90000,
		Job: "00000000-0000-4000-8000-000000000001", Correlation: api.Hash("grant"),
		Host: h.id.Instance, Task: "task", Cluster: "cluster", ContainerInstance: "ecs", ExclusiveHost: true}
	h.profiles = []api.Profile{{Queue: base.Queue, Instance: base.Hardware, Market: base.Market, Runtime: base.Runtime, DiskGiB: base.DiskGiB}}
	base.Workspace = api.Hash([]string{base.Host, base.Job, base.Correlation})
	signed := func(m Measurements) []byte {
		m.Signature = ed25519.Sign(key, api.Signed("measurement", m))
		return api.Bytes(m)
	}
	if _, err := h.assignment(signed(base), 114); err != nil {
		t.Fatal(err)
	}
	for _, now := range []int64{89, 115} {
		if _, err := h.assignment(signed(base), now); err == nil {
			t.Fatal("accepted time", now)
		}
	}
	for name, change := range map[string]func(*Measurements){
		"hardware": func(m *Measurements) { m.Hardware = "unknown" },
		"project":  func(m *Measurements) { m.Project = "fern" },
		"region":   func(m *Measurements) { m.Region = "us-east-1" },
		"account":  func(m *Measurements) { m.Account = "111111111111" },
		"host": func(m *Measurements) {
			m.Host = "i-000000000000000a1"
			m.Workspace = api.Hash([]string{m.Host, m.Job, m.Correlation})
		},
		"queue":        func(m *Measurements) { m.Queue = "other" },
		"controls":     func(m *Measurements) { m.Controls = api.Hash("new") },
		"placement":    func(m *Measurements) { m.Placement = api.Hash("new") },
		"dirty":        func(m *Measurements) { m.InitialFiles = 1 },
		"exclusive":    func(m *Measurements) { m.ExclusiveHost = false },
		"lost":         func(m *Measurements) { m.LossMS = 1 },
		"stopped":      func(m *Measurements) { m.StoppedMS = 96000 },
		"conflict":     func(m *Measurements) { m.Conflict = true },
		"missing task": func(m *Measurements) { m.Task = "" },
		"no task":      func(m *Measurements) { m.NoTask = true },
		"workspace":    func(m *Measurements) { m.Workspace = api.Hash("old") },
	} {
		m := base
		change(&m)
		if _, err := h.assignment(signed(m), 100); err == nil {
			t.Error("accepted", name)
		}
	}
	if _, err := h.assignment(api.Bytes(base), 100); err == nil {
		t.Fatal("unsigned")
	}
	_, key, err = ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.assignment(signed(base), 100); err == nil {
		t.Fatal("wrong observer")
	}
}
