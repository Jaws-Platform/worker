package gpuaws

import (
	"os"
	"testing"
)

func TestHostClaimOnce(t *testing.T) {
	dir := t.TempDir()
	done := make(chan error, 16)
	for range cap(done) {
		go func() { done <- recordOnce(dir, "claimed", []byte("reserved")) }()
	}
	winners := 0
	for range cap(done) {
		if <-done == nil {
			winners++
		}
	}
	if winners != 1 {
		t.Fatal(winners)
	}
	raw, err := hostFile(dir+"/claimed", uint32(os.Geteuid()))
	if err != nil || string(raw) != "reserved" {
		t.Fatal(err)
	}
	if err = os.Link(dir+"/claimed", dir+"/other"); err != nil {
		t.Fatal(err)
	}
	if _, err = hostFile(dir+"/claimed", uint32(os.Geteuid())); err == nil {
		t.Fatal("hardlink accepted")
	}
	if err = os.Symlink(dir+"/claimed", dir+"/link"); err != nil {
		t.Fatal(err)
	}
	if _, err = hostFile(dir+"/link", uint32(os.Geteuid())); err == nil {
		t.Fatal("symlink accepted")
	}
}
