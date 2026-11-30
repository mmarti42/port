package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"strings"
	"sync"
)

var errPanic = errors.New("Go PDP panic; worker restart required")

// Each GP background worker owns its own address space and one bridge. Exported
// calls stay on the caller's OS thread and serialize access to its policy state.
type bridge struct {
	mu       sync.Mutex
	server   *Server
	poisoned bool
}

func (b *bridge) call(operation func() error, fail func(error)) (status int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	completed := false
	defer func() {
		if !completed {
			recover()
			b.server = nil
			b.poisoned = true
			fail(errPanic)
			status = -2
		}
	}()
	if b.poisoned {
		fail(errPanic)
		status = -2
	} else if err := operation(); err != nil {
		fail(err)
		status = -1
	}
	completed = true
	return status
}

// decodeRequest checks the private IPC envelope and binds statement/policy
// generation state to the kernel-authenticated backend PID.
func decodeRequest(data []byte, peerPID int32) (Request, error) {
	var request Request
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&request); err != nil {
		return Request{}, err
	}
	if d.Decode(new(json.RawMessage)) != io.EOF {
		return Request{}, errors.New("expected exactly one request")
	}
	if !request.Ping && (peerPID <= 0 || request.BackendPID != int(peerPID)) {
		return Request{}, errors.New("request backend PID differs from peer PID")
	}
	return request, nil
}

func (s *Server) evaluateJSON(data []byte, peerPID int32) (Response, error) {
	if len(data) == 0 || len(data) > maxRequest {
		return Response{}, errors.New("invalid request size")
	}
	request, err := decodeRequest(data, peerPID)
	if err != nil {
		return Response{}, err
	}
	response := s.Evaluate(request)
	if len(response.Text) > maxText || strings.IndexByte(response.Text, 0) >= 0 {
		return Response{}, errors.New("PDP response text cannot be represented by the native interface")
	}
	return response, nil
}
