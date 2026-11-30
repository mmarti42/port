package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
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
	maxText            = 16384
	maxRequest         = 65536
)

type Config struct {
	Service, Policies, Roles, Tags, UserStore string
}
type Check struct {
	model.AccessRequest
	Columns []string `json:"columns"`
}

// Preserve the bridge's columns when a native request is serialized with the
// Ranger model's custom identity and resource encoding.
func (check Check) MarshalJSON() ([]byte, error) {
	raw, err := json.Marshal(check.AccessRequest)
	if err != nil || len(check.Columns) == 0 {
		return raw, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	fields["columns"], err = json.Marshal(check.Columns)
	if err != nil {
		return nil, err
	}
	return json.Marshal(fields)
}

// Decode Ranger fields through its native model, which distinguishes missing
// identity/context fields from explicit empty values. The SQL bridge additionally
// supplies the set of accessed columns recovered from GP6's permissions hook.
func (check *Check) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	var columns []string
	if raw, present := fields["columns"]; present {
		if err := json.Unmarshal(raw, &columns); err != nil {
			return err
		}
		delete(fields, "columns")
	}
	rangerJSON, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	if err := check.AccessRequest.DecodeStrict(rangerJSON); err != nil {
		return err
	}
	check.Columns = columns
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
	Text          string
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
	s.cleanupPins()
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
		if resource.Name == "column" {
			if resource.Parent != "table" {
				return s.unhealthy(fmt.Errorf("column resource must be a child of table"))
			}
			column = "column"
		}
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

func (s *Server) cleanupPins() {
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

func (s *Server) unhealthy(err error) error {
	s.health = err
	return err
}

func (s *Server) pin(r Request) (pinned, error) {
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

func (r Response) deny(result model.AccessResult) Response {
	r.Decision = decisionDeny
	r.Text = result.Reason
	r.PolicyID = result.PolicyID
	r.PolicyVersion = -1
	if result.PolicyVersion != nil {
		r.PolicyVersion = *result.PolicyVersion
	}
	return r
}

func (s *Server) Evaluate(r Request) Response {
	out := Response{PolicyID: -1, PolicyVersion: -1}
	if r.Version != protocol {
		return out
	}
	if r.Ping {
		if s.health == nil && s.current != nil {
			out.Decision = decisionReady
		}
		return out
	}
	if r.BackendPID <= 0 || r.StatementID == 0 || (len(r.Checks) == 0 && r.Mode != "plan") {
		return out
	}
	for _, check := range r.Checks {
		if check.User == "" || check.AccessType == "" || len(check.Resource.Elements) == 0 || len(check.UserRoles) != 0 {
			return out
		}
		for name, value := range check.Resource.Elements {
			if name == "" || value == "" {
				return out
			}
		}
		for _, name := range check.Columns {
			if name == "" {
				return out
			}
		}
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
		for key := range s.plans {
			if key.backend == r.BackendPID && uint64(key.id)+1024 < uint64(r.PlanID) {
				delete(s.plans, key)
			}
		}
		key := planKey{r.BackendPID, r.PlanID}
		s.plans[key] = compiledPlan{generation: state.generation, rows: r.RewroteRows, masks: r.RewroteMasks, directives: s.pending[key]}
		delete(s.pending, key)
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
		if !result.IsAllowed && result.Reason != "" {
			return out.deny(result.AccessResult)
		}
		if r.PlanID != 0 {
			s.recordDirective(planKey{r.BackendPID, r.PlanID}, request, model.RowFilter, result)
		}
		if result.IsAllowed {
			if result.FilterExpr == nil || *result.FilterExpr == "" {
				return out
			}
			out.Text = *result.FilterExpr
			out.PolicyID = result.PolicyID
		}
		out.Decision = decisionAllow
		return out
	}
	if r.Mode != "" {
		return out
	}
	plan, knownPlan := s.plans[planKey{r.BackendPID, r.PlanID}]
	for _, check := range r.Checks {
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
				return out.deny(result)
			}
			if r.PlanID != 0 && (!knownPlan || plan.generation != state.generation) {
				out.Decision = decisionStale
				return out
			}
			if check.AccessType == "select" {
				request.ResourceMatchingScope = "SELF_OR_DESCENDANTS"
				for _, kind := range []int{model.DataMask, model.RowFilter} {
					if kind == model.DataMask && state.column != "" && request.Resource.Elements[state.column] == "" {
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
					if !obligation.IsAllowed && obligation.Reason != "" {
						return out.deny(obligation.AccessResult)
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
