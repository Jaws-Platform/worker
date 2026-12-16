package gpuaws

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/Jaws-Platform/worker/internal/gpu"
)

// The only trainer-facing interface is a local socket. Never interpret a
// submitted path, command, environment or AWS parameter.
func (s *Session) serve(ctx context.Context, listener *net.UnixListener) error {
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	for {
		c, err := listener.AcceptUnix()
		if err != nil {
			return err
		}
		interrupt := context.AfterFunc(ctx, func() { c.Close() })
		err = s.exchange(ctx, c)
		interrupt()
		c.Close()
		if err != nil {
			return err
		}
	}
}

func (s *Session) exchange(ctx context.Context, c net.Conn) error {
	if err := c.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
		return err
	}
	var n uint32
	if binary.Read(c, binary.BigEndian, &n) != nil || n == 0 || n > 1<<20 {
		return badWork
	}
	header := make([]byte, n)
	var update Update
	if _, err := io.ReadFull(c, header); err != nil || api.Decode(header, &update) != nil {
		return badWork
	}
	note, err := s.Commit(ctx, update, c)
	if err != nil {
		return err
	}
	_, err = c.Write(append(api.Bytes(note), '\n'))
	return err
}

func (l Launcher) Run(ctx context.Context, id, key, dest string) error {
	window := guardStartupWindow
	if m := l.Provider.assignment; m != nil {
		// Waiting for the verifier must not restart the window on late delivery.
		window = m.startupRemaining(l.Guard.Now())
	}
	startup, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	parent := filepath.Dir(dest)
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		return badWork
	}
	// Only terminate a job after independently authenticating its identity.
	x, t, err := l.Start(startup, id, key)
	// Wait for initial telemetry only before the one-use startup record.
	for errors.Is(err, gpu.ErrVerifierUnavailable) && startup.Err() == nil {
		select {
		case <-startup.Done():
		case <-time.After(min(time.Second, window)):
			if startup.Err() != nil {
				continue
			}
			x, t, err = l.Start(startup, id, key)
		}
	}
	if err != nil {
		shutdown, done := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
		defer done()
		// Confirm ownership again. A malformed hint must never stop a foreign job.
		j, readErr := l.Provider.Describe(shutdown, id)
		if readErr == nil && j.State == "running" && j.Request.Correlation == key && l.localHost(j) {
			return errors.Join(err, l.Provider.Stop(shutdown, id, true))
		}
		return err
	}
	run, stop := context.WithCancel(ctx)
	defer stop()
	watched := make(chan error, 1)
	go func() { watched <- l.Watch(run, t); stop() }()
	var closed chan error
	session := &Session{Input: x, Timer: t, launcher: l}
	session.permit, err = l.Provider.permit(key)
	if err == nil && session.permit.Receipt.Launch(session.permit.Attempt).Inputs != api.Hash(x) {
		err = badWork
	}
	setup := run
	mounted := err == nil && l.Provider.Queues[session.permit.Receipt.Plan.Profile.Queue].GuardChannel == isolatedHost
	if mounted {
		// Bound staging by the remaining startup interval. Do not grant a
		// second window when the guard first saw a delayed RUNNING event.
		remaining := time.Unix(t.Started, 0).Add(guardStartupWindow).Sub(l.Guard.Now())
		var finish context.CancelFunc
		setup, finish = context.WithTimeout(run, remaining)
		defer finish()
		if dest != channelRoot+"/inputs.json" || !channelDirectory(parent) {
			err = badWork
		} else {
			// Revoke access to the directory even while the provider stop
			// is outstanding. Already-open files still require host retirement.
			closed = make(chan error, 1)
			context.AfterFunc(run, func() { closed <- os.Chmod(parent, 0700) })
			go l.monitorHost(run, t, key, stop)
		}
	}
	if err == nil {
		err = session.stage(setup, filepath.Join(parent, "staged"))
	}
	socket := filepath.Join(parent, "commit.sock")
	var listener *net.UnixListener
	if err == nil {
		listener, err = net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	}
	if err == nil {
		defer listener.Close()
		err = os.Chmod(socket, 0660)
	}
	if err == nil {
		err = releaseInputs(dest, x, func() bool {
			return session.releaseAllowed(setup)
		})
	}
	if err == nil && mounted {
		err = session.acknowledgeChannel(setup)
	}
	if err == nil {
		cancel()
		err = session.serve(run, listener)
		if run.Err() != nil {
			err = nil
		}
	}
	stop()
	if closed != nil {
		err = errors.Join(err, <-closed)
	}
	return errors.Join(err, <-watched)
}
