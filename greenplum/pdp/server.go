package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/snapshot"
)

const (
	protocol           = 1
	decisionError      = 0
	decisionAllow      = 1
	decisionDeny       = 2
	decisionReady      = 4
	decisionObligation = 5
	decisionStale      = 6
	maxRequest         = 65536
)

type Config struct {
	Socket, Service, Policies, Roles, Tags, UserStore string
	Poll                                              time.Duration
}
type Check struct {
	model.AccessRequest
	Columns []string `json:"columns"`
}

// Do not promote AccessRequest.UnmarshalJSON through embedding: it handles
// only Ranger fields and would silently discard this bridge's columns field.
func (check *Check) UnmarshalJSON(data []byte) error {
	type requestWire model.AccessRequest
	var decoded struct {
		requestWire
		Columns []string `json:"columns"`
		Address *string  `json:"clientIPAddress"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	check.AccessRequest = model.AccessRequest(decoded.requestWire)
	check.Columns = decoded.Columns
	if decoded.Address != nil {
		check.ClientIPAddress = *decoded.Address
		check.ClientIPSpecified = true
	}
	return nil
}

type Request struct {
	Version      int     `json:"version"`
	BackendPID   int     `json:"backendPid"`
	StatementID  int64   `json:"statementId"`
	Ping         bool    `json:"ping"`
	Mode         string  `json:"mode"`
	PlanID       uint32  `json:"planId"`
	RewroteRows  bool    `json:"rewroteRows"`
	RewroteMasks bool    `json:"rewroteMasks"`
	Checks       []Check `json:"checks"`
}
type Response struct {
	Decision      uint32
	PolicyID      int64
	PolicyVersion int64
	PID           uint32
	Expression    string
}
type installed struct {
	view       policystore.View
	column     string
	generation [32]byte
}
type pinned struct {
	statement int64
	installed *installed
	at        time.Time
}
type Server struct {
	config  Config
	store   *policystore.Store
	mu      sync.Mutex
	current *installed
	health  error
	digest  [32]byte
	pins    map[int]pinned
	plans   map[planKey]compiledPlan
	pending map[planKey]map[string]string
}
type planKey struct {
	backend int
	id      uint32
}
type compiledPlan struct {
	generation  [32]byte
	rows, masks bool
	directives  map[string]string
}

func New(config Config) (*Server, error) {
	store, err := policystore.New(config.Service)
	if err != nil {
		return nil, err
	}
	s := &Server{config: config, store: store, pins: make(map[int]pinned), plans: make(map[planKey]compiledPlan), pending: make(map[planKey]map[string]string)}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

// Reload atomically publishes all configured local documents. A bad or missing
// update makes new statements fail closed until a valid update is installed;
// an existing statement retains its already pinned immutable generation.
func (s *Server) Reload() error {
	paths := []string{s.config.Policies, s.config.Roles, s.config.Tags, s.config.UserStore}
	data := make([][]byte, len(paths))
	digest := sha256.New()
	for i, path := range paths {
		if path != "" {
			raw, err := os.ReadFile(path)
			if err != nil {
				return s.unhealthy(err)
			}
			data[i] = raw
			digest.Write([]byte{byte(i)})
			digest.Write(raw)
		}
	}
	var sum [32]byte
	copy(sum[:], digest.Sum(nil))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupPinsLocked()
	if s.current != nil && sum == s.digest {
		s.health = nil
		return nil
	}
	doc, err := snapshot.Parse(data[0])
	if err != nil {
		s.health = err
		return err
	}
	var column string
	for _, resource := range doc.ServiceDef.Resources {
		switch resource.Name {
		case "database", "schema", "table":
		case "column":
			column = "column"
		default:
			err = fmt.Errorf("GP bridge has no mapping for resource %q", resource.Name)
		}
		if resource.Name == "column" && resource.Parent != "table" {
			err = fmt.Errorf("column resource must be a child of table")
		}
	}
	if err != nil {
		s.health = err
		return err
	}
	if err := s.store.InstallDocuments(policystore.Documents{Policies: data[0], Roles: data[1], Tags: data[2], UserStore: data[3]}); err != nil {
		s.health = err
		return err
	}
	s.current = &installed{view: s.store.View(), column: column, generation: sum}
	s.digest = sum
	s.health = nil
	return nil
}

func (s *Server) cleanupPinsLocked() {
	for pid := range s.pins {
		if syscall.Kill(pid, 0) == syscall.ESRCH {
			delete(s.pins, pid)
			for key := range s.plans {
				if key.backend == pid {
					delete(s.plans, key)
				}
			}
			for key := range s.pending {
				if key.backend == pid {
					delete(s.pending, key)
				}
			}
		}
	}
}

func (s *Server) unhealthy(err error) error { s.mu.Lock(); s.health = err; s.mu.Unlock(); return err }
func (s *Server) pin(r Request) (pinned, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.pins[r.BackendPID]; ok && old.statement == r.StatementID {
		return old, nil
	}
	if s.health != nil {
		return pinned{}, s.health
	}
	if s.current == nil {
		return pinned{}, policystore.ErrNotReady
	}
	if len(s.pins) > 10000 {
		return pinned{}, fmt.Errorf("too many pinned backends")
	}
	query := pinned{statement: r.StatementID, installed: s.current, at: time.Now()}
	s.pins[r.BackendPID] = query
	return query, nil
}

func (s *Server) Evaluate(r Request) Response {
	out := Response{PolicyID: -1, PolicyVersion: -1, PID: uint32(os.Getpid())}
	if r.Version != protocol {
		return out
	}
	if r.Ping {
		s.mu.Lock()
		healthy := s.health == nil && s.current != nil
		s.mu.Unlock()
		if healthy {
			out.Decision = decisionReady
		}
		return out
	}
	if r.BackendPID <= 0 || r.StatementID == 0 || (len(r.Checks) == 0 && r.Mode != "plan") {
		return out
	}
	query, err := s.pin(r)
	if err != nil {
		return out
	}
	state := query.installed
	if r.Mode == "plan" {
		if r.PlanID == 0 {
			return out
		}
		s.mu.Lock()
		for key := range s.plans {
			if key.backend == r.BackendPID && uint64(key.id)+1024 < uint64(r.PlanID) {
				delete(s.plans, key)
			}
		}
		key := planKey{r.BackendPID, r.PlanID}
		s.plans[key] = compiledPlan{generation: state.generation, rows: r.RewroteRows, masks: r.RewroteMasks, directives: s.pending[key]}
		delete(s.pending, key)
		s.mu.Unlock()
		out.Decision = decisionAllow
		return out
	}
	if r.Mode == "rowfilter" {
		if len(r.Checks) != 1 {
			return out
		}
		request := r.Checks[0].AccessRequest
		request.AccessTime = &model.AccessTime{Time: query.at}
		request.ResourceMatchingScope = "SELF_OR_DESCENDANTS"
		result, err := state.view.EvaluateTransform(request, model.RowFilter)
		if err != nil {
			return out
		}
		if r.PlanID != 0 {
			s.recordDirective(planKey{r.BackendPID, r.PlanID}, request, model.RowFilter, result)
		}
		if result.IsAllowed {
			if result.FilterExpr == nil || *result.FilterExpr == "" {
				return out
			}
			out.Expression = *result.FilterExpr
			out.PolicyID = result.PolicyID
		}
		out.Decision = decisionAllow
		return out
	}
	if r.Mode != "" {
		return out
	}
	s.mu.Lock()
	plan, knownPlan := s.plans[planKey{r.BackendPID, r.PlanID}]
	s.mu.Unlock()
	for _, check := range r.Checks {
		if check.User == "" || check.AccessType == "" || len(check.UserRoles) != 0 {
			return out
		}
		check.AccessTime = &model.AccessTime{Time: query.at}
		requests := []model.AccessRequest{check.AccessRequest}
		if state.column != "" && len(check.Columns) > 0 {
			requests = nil
			for _, column := range check.Columns {
				request := check.AccessRequest
				request.Resource.Elements = cloneElements(request.Resource.Elements)
				request.Resource.Elements[state.column] = column
				requests = append(requests, request)
			}
		}
		for _, request := range requests {
			result, err := state.view.Evaluate(request)
			if err != nil {
				return out
			}
			out.PolicyID = result.PolicyID
			if result.PolicyVersion != nil {
				out.PolicyVersion = *result.PolicyVersion
			} else {
				out.PolicyVersion = -1
			}
			if !result.IsAccessDetermined || !result.IsAllowed {
				out.Decision = decisionDeny
				return out
			}
			if r.PlanID != 0 && (!knownPlan || plan.generation != state.generation) {
				out.Decision = decisionStale
				return out
			}
			if check.AccessType == "select" {
				request.ResourceMatchingScope = "SELF_OR_DESCENDANTS"
				for _, kind := range []int{model.DataMask, model.RowFilter} {
					if kind == model.DataMask && state.column != "" && len(check.Columns) == 0 {
						continue
					}
					transformRequest := request
					if kind == model.RowFilter && state.column != "" {
						transformRequest.Resource.Elements = cloneElements(request.Resource.Elements)
						delete(transformRequest.Resource.Elements, state.column)
					}
					obligation, err := state.view.EvaluateTransform(transformRequest, kind)
					if err != nil {
						return out
					}
					if knownPlan && ((kind == model.RowFilter && plan.rows) || (kind == model.DataMask && plan.masks)) {
						expected, ok := plan.directives[directiveKey(transformRequest, kind)]
						if !ok || expected != directiveValue(obligation) {
							out.Decision = decisionStale
							return out
						}
					}
					if obligation.IsAllowed {
						if knownPlan && ((kind == model.RowFilter && plan.rows) || (kind == model.DataMask && plan.masks)) {
							continue
						}
						out.Decision = decisionObligation
						out.PolicyID = obligation.PolicyID
						return out
					}
				}
			}
		}
	}
	out.Decision = decisionAllow
	return out
}

func directiveKey(request model.AccessRequest, kind int) string {
	encoded, _ := json.Marshal(struct {
		Kind     int
		Access   string
		Elements map[string]string
	}{kind, request.AccessType, request.Resource.Elements})
	return string(encoded)
}

func directiveValue(result model.TransformResult) string {
	encoded, _ := json.Marshal(struct {
		Active                         bool
		Policy                         int64
		Version                        *int64
		Mask, Condition, Value, Filter *string
	}{result.IsAllowed, result.PolicyID, result.PolicyVersion, result.MaskType, result.MaskCondition, result.MaskValue, result.FilterExpr})
	return string(encoded)
}

func (s *Server) recordDirective(key planKey, request model.AccessRequest, kind int, result model.TransformResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for old := range s.pending {
		if old.backend == key.backend && uint64(old.id)+1024 < uint64(key.id) {
			delete(s.pending, old)
		}
	}
	if s.pending[key] == nil {
		s.pending[key] = make(map[string]string)
	}
	s.pending[key][directiveKey(request, kind)] = directiveValue(result)
}

func cloneElements(input map[string]string) map[string]string {
	out := make(map[string]string, len(input)+1)
	for key, value := range input {
		out[key] = value
	}
	return out
}

func (s *Server) Serve(ctx context.Context, listener *net.UnixListener) error {
	active := make(chan struct{}, 32)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case active <- struct{}{}:
			wg.Add(1)
			go func() { defer wg.Done(); defer func() { <-active }(); defer conn.Close(); s.serveConnection(conn) }()
		default:
			conn.Close()
		}
	}
}

func (s *Server) serveConnection(conn *net.UnixConn) {
	if !sameUID(conn) {
		return
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	var length uint32
	if binary.Read(conn, binary.BigEndian, &length) != nil || length == 0 || length > maxRequest {
		return
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(conn, data); err != nil {
		return
	}
	var request Request
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	response := Response{PolicyID: -1, PolicyVersion: -1, PID: uint32(os.Getpid())}
	if err := decoder.Decode(&request); err == nil {
		var extra any
		if decoder.Decode(&extra) == io.EOF {
			response = s.Evaluate(request)
		}
	}
	var encoded [32]byte
	binary.BigEndian.PutUint32(encoded[0:4], protocol)
	binary.BigEndian.PutUint32(encoded[4:8], response.Decision)
	binary.BigEndian.PutUint64(encoded[8:16], uint64(response.PolicyID))
	binary.BigEndian.PutUint64(encoded[16:24], uint64(response.PolicyVersion))
	binary.BigEndian.PutUint32(encoded[24:28], response.PID)
	binary.BigEndian.PutUint32(encoded[28:32], uint32(len(response.Expression)))
	_, _ = conn.Write(encoded[:])
	if response.Expression != "" {
		_, _ = io.WriteString(conn, response.Expression)
	}
}

func sameUID(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	same := false
	err = raw.Control(func(fd uintptr) {
		credentials, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		same = e == nil && credentials.Uid == uint32(os.Geteuid())
	})
	return err == nil && same
}
