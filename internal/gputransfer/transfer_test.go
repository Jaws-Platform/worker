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
	u := Update{Kind: "checkpoint", Step: 8, Parts: []Part{{Role: "state"}}}
	note := Notice{Job: "example", Correlation: api.Hash("synthetic"), Kind: u.Kind, Step: u.Step}
	for _, pair := range [][2]string{{"", note.Correlation}, {note.Job, ""}, {note.Job, "invalid"}} {
		if err := TransferForJob(t.Context(), dir, nil, nil, io.Discard, pair[0], pair[1]); err != ErrInvalid {
			t.Fatal("accepted invalid task identity")
		}
	}
	for _, mode := range []string{"valid", "wrong-job", "wrong-attempt", "wrong-step", "truncated", "oversized", "unknown-field"} {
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
