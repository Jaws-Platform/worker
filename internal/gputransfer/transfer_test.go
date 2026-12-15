package gputransfer

import (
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

func TestTransferAcknowledgement(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "transfer-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	part := filepath.Join(dir, "part")
	data := []byte("synthetic bytes")
	if err = os.WriteFile(part, data, 0600); err != nil {
		t.Fatal(err)
	}
	inputs := api.Inputs{Recovery: "snapshots/op/1/", Output: "models/op/1/"}
	if err = os.WriteFile(filepath.Join(dir, "inputs.json"), api.Bytes(inputs), 0400); err != nil {
		t.Fatal(err)
	}
	u := Update{Kind: "checkpoint", Step: 8, Reference: api.Hash("ref"), Parts: []Part{{Role: "state"}}}
	note := Notice{Job: "example", Correlation: api.Hash("synthetic"), Kind: u.Kind, Step: u.Step, Reference: u.Reference, Object: api.Object{Role: "checkpoint", Key: "snapshots/op/1/8/manifest.json", Version: "v7", SHA256: api.Hash("manifest"), Bytes: 9}}
	for _, pair := range [][2]string{{"", note.Correlation}, {note.Job, ""}, {note.Job, "invalid"}} {
		if err := TransferForJob(t.Context(), dir, nil, nil, io.Discard, pair[0], pair[1]); err != ErrInvalid {
			t.Fatal("accepted invalid task identity")
		}
	}
	for _, mode := range []string{"valid", "unversioned", "empty", "foreign-key", "wrong-role", "wrong-job", "wrong-attempt", "wrong-step", "truncated", "oversized", "unknown-field"} {
		t.Run(mode, func(t *testing.T) {
			listener, err := net.Listen("unix", filepath.Join(dir, "commit.sock"))
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			var out bytes.Buffer
			done := make(chan error, 1)
			go func() {
				done <- TransferForJob(t.Context(), filepath.Join(dir, "inputs.json"), []string{part}, bytes.NewReader(api.Bytes(u)), &out, note.Job, note.Correlation)
			}()
			deadline := time.Now().Add(5 * time.Second)
			if err := listener.(*net.UnixListener).SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			conn, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			var n uint32
			if err := binary.Read(conn, binary.BigEndian, &n); err != nil || n > 1<<20 {
				t.Fatal("invalid header size")
			}
			header := make([]byte, n)
			var frame Update
			if _, err := io.ReadFull(conn, header); err != nil || api.Decode(header, &frame) != nil || len(frame.Parts) != 1 || frame.Parts[0] != (Part{"state", api.Sum(data), int64(len(data))}) {
				t.Fatal("part was not pinned")
			}
			payload := make([]byte, len(data))
			if _, err := io.ReadFull(conn, payload); err != nil || !bytes.Equal(payload, data) {
				t.Fatal("unexpected payload")
			}
			reply := api.Bytes(note)
			switch mode {
			case "unversioned", "empty", "foreign-key", "wrong-role":
				wrong := note
				switch mode {
				case "unversioned":
					wrong.Object.Version = "null"
				case "empty":
					wrong.Object = api.Object{}
				case "foreign-key":
					wrong.Object.Key = "snapshots/op/2/8/manifest.json"
				case "wrong-role":
					wrong.Object.Role = "model-manifest"
				}
				reply = api.Bytes(wrong)
			case "wrong-job":
				wrong := note
				wrong.Job = "other"
				reply = api.Bytes(wrong)
			case "wrong-attempt":
				wrong := note
				wrong.Correlation = api.Hash("different")
				reply = api.Bytes(wrong)
			case "wrong-step":
				wrong := note
				wrong.Step++
				reply = api.Bytes(wrong)
			case "truncated":
				reply = reply[:len(reply)-1]
			case "oversized":
				reply = append(reply, bytes.Repeat([]byte(" "), 64<<10)...)
			case "unknown-field":
				reply = append(reply[:len(reply)-1], []byte(`,"Unexpected":true}`)...)
			}
			if _, err := conn.Write(reply); err != nil {
				t.Fatal(err)
			}
			conn.Close()
			err = <-done
			if mode == "valid" {
				if err != nil || !bytes.Equal(out.Bytes(), reply) {
					t.Fatal("missing valid acknowledgement", err)
				}
			} else if err == nil || out.Len() != 0 {
				t.Fatal("invalid acknowledgement released")
			}
		})
	}
}

func TestAttemptNotices(t *testing.T) {
	ref := api.Hash("state")
	cp := api.Object{Role: "checkpoint", Key: "saved/1/8/manifest.json", Version: "v1", Bytes: 10, SHA256: api.Hash("prior")}
	x := api.Inputs{Recovery: "saved/2/", Output: "models/2/", Restore: &api.Checkpoint{Step: 8, Manifest: cp}}
	model := Notice{Kind: "model", Object: api.Object{Role: "model-manifest", Key: x.Output + "manifest.json", Version: "v3", Bytes: 20, SHA256: api.Hash("model")}}
	restore := Notice{Kind: "restore", Step: 9, Reference: ref, Restored: cp.SHA256}
	if !model.matches(x) || !restore.matches(x) {
		t.Fatal("valid notice denied")
	}
	if model.matches(api.Inputs{}) || restore.matches(api.Inputs{}) {
		t.Fatal("unbound notice")
	}
	model.Object.Version = ""
	restore.Object = cp
	if model.matches(x) || restore.matches(x) {
		t.Fatal("invalid manifest")
	}
	restore.Object = api.Object{}
	restore.Step++
	if restore.matches(x) {
		t.Fatal("wrong restore step")
	}
}
