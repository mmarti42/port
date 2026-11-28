// Package audit builds RangerDefaultAuditHandler events and buffers them with
// the request-level rules of RangerAuthzAuditHandler.
package audit

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mmarti42/port/internal/model"
)

// Event uses AuthzAuditEvent's wire names and nullable fields. MiscUtil's
// serializer includes null fields and writes dates to millisecond precision.
type Event struct {
	RepoType       int32    `json:"repoType"`
	Repo           string   `json:"repo"`
	User           string   `json:"reqUser"`
	Time           string   `json:"evtTime"`
	Access         *string  `json:"access"`
	Resource       *string  `json:"resource"`
	ResourceType   *string  `json:"resType"`
	Action         *string  `json:"action"`
	Result         int      `json:"result"`
	Agent          string   `json:"agent"`
	Policy         int64    `json:"policy"`
	Reason         *string  `json:"reason"`
	Enforcer       string   `json:"enforcer"`
	Session        *string  `json:"sess"`
	ClientType     *string  `json:"cliType"`
	ClientIP       *string  `json:"cliIP"`
	RequestData    *string  `json:"reqData"`
	AgentHost      string   `json:"agentHost"`
	LogType        string   `json:"logType"`
	ID             string   `json:"id"`
	Sequence       int64    `json:"seq_num"`
	Count          int      `json:"event_count"`
	Duration       int64    `json:"event_dur_ms"`
	Tags           []string `json:"tags"`
	Datasets       []string `json:"datasets"`
	Projects       []string `json:"projects"`
	AdditionalInfo *string  `json:"additional_info"`
	Cluster        *string  `json:"cluster_name"`
	Zone           *string  `json:"zone_name"`
	PolicyVersion  *int64   `json:"policy_version"`
}

var agentHostname, _ = os.Hostname()

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func Create(service string, serviceType *int64, fields []model.ResourceDef, r model.AccessRequest, result model.AccessResult, zone, app string) Event {
	parts := make([]string, 0, len(r.Resource.Elements))
	var leaf string
	for _, field := range fields {
		if value, ok := r.Resource.Elements[field.Name]; ok {
			parts = append(parts, value)
			leaf = field.Name
		}
	}
	at := time.Now()
	if r.AccessTime != nil {
		at = r.AccessTime.Time
	}
	e := Event{
		RepoType: -1, Repo: service, User: r.User,
		Time:   at.In(time.Local).Format("2006-01-02 15:04:05.000"),
		Access: optional(r.Action), Action: optional(r.AccessType),
		Resource: optional(strings.Join(parts, "/")), ResourceType: optional(leaf),
		Policy: result.PolicyID, Reason: optional(result.Reason), Agent: app, AgentHost: agentHostname,
		Enforcer: "ranger-acl", LogType: "RangerAudit", Count: 1, Zone: optional(zone),
		Session: optional(r.SessionID), ClientIP: optional(r.ClientIPAddress),
		RequestData: optional(r.RequestData), ClientType: optional(r.ClientType),
	}
	if r.ClusterNameSpecified || r.ClusterName != "" {
		e.Cluster = &r.ClusterName
	}
	if r.ActionSpecified {
		e.Access = &r.Action
	}
	if r.ClientTypeSpecified {
		e.ClientType = &r.ClientType
	}
	if r.RequestDataSpecified {
		e.RequestData = &r.RequestData
	}
	if serviceType != nil {
		e.RepoType = int32(*serviceType)
	}
	if result.IsAllowed {
		e.Result = 1
	}
	if result.PolicyVersion != nil {
		v := *result.PolicyVersion
		e.PolicyVersion = &v
	}
	if s, ok := r.Context["_ACL_ENFORCER"].(string); ok && s != "" {
		e.Enforcer = s
	}
	tagSet := map[string]bool{}
	for _, tag := range r.Tags {
		if blob, err := json.Marshal(tag); err == nil {
			tagSet[string(blob)] = true
		}
	}
	e.Tags = slices.Sorted(maps.Keys(tagSet))
	if e.Tags == nil {
		e.Tags = []string{}
	}
	if strings.TrimSpace(r.RemoteIPAddress) != "" || len(r.ForwardedIPAddresses) > 0 {
		info := map[string]any{"forwarded-ip-addresses": "[" + strings.Join(r.ForwardedIPAddresses, ", ") + "]", "remote-ip-address": optional(r.RemoteIPAddress)}
		raw, _ := json.Marshal(info)
		e.AdditionalInfo = optional(string(raw))
	}
	return e
}
