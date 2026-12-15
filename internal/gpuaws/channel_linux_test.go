package gpuaws

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
)

// Only the disposable, network-disabled container test provisions this
// directory. Normal unit tests must never operate on the host channel.
func TestIsolatedHostSocket(t *testing.T) {
	if os.Getenv("JAWS_TEST_DISPOSABLE_GUARD") != "yes" {
		t.Skip("requires dedicated temporary Linux volume")
	}
	if os.Geteuid() != 65531 || !channelDirectory(channelRoot) {
		t.Fatal("unsafe supervisor workspace")
	}
	stage := filepath.Join(channelRoot, "staged")
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	payload := []byte("synthetic only")
	if _, err := materialize(stage, "data-000000", "fixture", bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stage, 0750); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(channelRoot, "commit.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: sock})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err = os.Chmod(sock, 0660); err != nil {
		t.Fatal(err)
	}
	if err = releaseInputs(filepath.Join(channelRoot, "inputs.json"), api.Inputs{Project: "rook", Recovery: "synthetic/fixture/1/"}, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if channelDirectory(channelRoot) {
		t.Fatal("accepted reused workspace")
	}
	if err = listener.SetDeadline(time.Now().Add(45 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	var size uint32
	if binary.Read(reader, binary.BigEndian, &size) != nil || size == 0 || size > 4096 {
		t.Fatal("header size")
	}
	header := make([]byte, size)
	var u Update
	if _, err = io.ReadFull(reader, header); err != nil || api.Decode(header, &u) != nil || u.Kind != "checkpoint" || u.Step != 8 || len(u.Parts) != 1 || u.Parts[0] != (Part{Role: "fixture", Bytes: int64(len(payload)), SHA256: api.Sum(payload)}) {
		t.Fatal("header mismatch")
	}
	raw := make([]byte, len(payload))
	if _, err = io.ReadFull(reader, raw); err != nil || !bytes.Equal(payload, raw) {
		t.Fatal("payload mismatch")
	}
	// Framing receipt only. This transport test has no permit, storage or credentials.
	if _, err = conn.Write(api.Bytes(Notice{Job: "fixture", Correlation: api.Hash("local"), Kind: u.Kind, Step: u.Step, Reference: u.Reference, Object: api.Object{Role: "checkpoint", Key: "synthetic/fixture/1/8/manifest.json", Version: "fixture", SHA256: api.Sum(payload), Bytes: int64(len(payload))}})); err != nil {
		t.Fatal(err)
	}
}

func TestPinnedProgramSurvivesReplacement(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "checker")
	original := []byte("#!/bin/sh\nprintf verified\n")
	if err := os.WriteFile(name, original, 0500); err != nil {
		t.Fatal(err)
	}
	i := Inspector{Program: name, Digest: api.Sum(original)}
	f, err := i.openProgram()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = os.WriteFile(name+".other", []byte("#!/bin/sh\nprintf wrong\n"), 0500); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(name+".other", name); err != nil {
		t.Fatal(err)
	}
	out, err := checkerCommand(t.Context(), f).Output()
	if err != nil || string(out) != "verified" || i.verifyProgram() == nil {
		t.Fatalf("checker replacement: %q %v", out, err)
	}
}
