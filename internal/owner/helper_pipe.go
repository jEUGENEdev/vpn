//go:build darwin || (linux && !android)

package owner

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"time"
)

type ownerQuery struct {
	Network             string
	Source, Destination netip.AddrPort
}
type ownerReply struct {
	Process process
	Error   string
}
type helper struct {
	mu            sync.Mutex
	input, output *os.File
	reader        *bufio.Reader
	once          sync.Once
	done          chan struct{}
}

func startHelper(cmd *exec.Cmd) (processLookup, io.Closer, error) {
	// Both channels are inherited anonymous pipes. No public socket is opened.
	childIn, input, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	output, childOut, err := os.Pipe()
	if err != nil {
		input.Close()
		childIn.Close()
		return nil, nil, err
	}

	cmd.Stdin = childIn
	cmd.Stdout = childOut
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		input.Close()
		childIn.Close()
		output.Close()
		childOut.Close()
		return nil, nil, err
	}
	childIn.Close()
	childOut.Close()
	h := &helper{input: input, output: output, reader: bufio.NewReaderSize(output, 8192), done: make(chan struct{})}
	// Observe an idle child too. Wait must not hold up an unprivileged worker
	// trying to leave, even when the child is stuck in a system call.
	go func() {
		_ = cmd.Wait()
		h.Close()
	}()
	return h.lookup, h, nil
}

func (h *helper) lookup(ctx context.Context, network string, source, dest netip.AddrPort) (process, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return process{}, err // Nothing written. The next request can still use the pipe.
	}
	select {
	case <-h.done:
		return process{}, errors.New("owner helper stopped")
	default:
	}
	deadline := time.Now().Add(2 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if h.input.SetWriteDeadline(deadline) != nil || h.output.SetReadDeadline(deadline) != nil {
		h.Close()
		return process{}, errors.New("owner helper deadline unavailable")
	}
	// A partial request or a late reply can no longer be paired safely.
	if err := json.NewEncoder(h.input).Encode(ownerQuery{network, source, dest}); err != nil {
		h.Close()
		return process{}, err
	}
	raw, err := h.reader.ReadSlice('\n')
	if err != nil {
		h.Close()
		return process{}, err
	}
	var reply ownerReply
	if json.Unmarshal(raw, &reply) != nil || (reply.Error == "" && !reply.Process.valid()) {
		h.Close()
		return process{}, errors.New("invalid owner helper reply")
	}
	if reply.Error != "" {
		return process{}, errors.New("connection owner unavailable")
	}
	return reply.Process, nil
}

func (h *helper) Done() <-chan struct{} { return h.done }

func (h *helper) Close() error {
	h.once.Do(func() {
		close(h.done)
		// EOF asks the helper to exit without needing to signal a root process.
		h.input.Close()
		h.output.Close()
	})
	return nil
}
