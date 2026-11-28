package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf16"

	"github.com/mmarti42/port/internal/jtext"
)

type eventPlain Event

// The public Event retains its existing Go field types and JSON schema.
// These private wire fields only preserve Java UTF-16 at the JSON boundary.
type eventWire struct {
	eventPlain
	Repo           jtext.String  `json:"repo"`
	User           jtext.String  `json:"reqUser"`
	Time           jtext.String  `json:"evtTime"`
	Access         *jtext.String `json:"access"`
	Resource       *jtext.String `json:"resource"`
	ResourceType   *jtext.String `json:"resType"`
	Action         *jtext.String `json:"action"`
	Agent          jtext.String  `json:"agent"`
	Reason         *jtext.String `json:"reason"`
	Enforcer       jtext.String  `json:"enforcer"`
	Session        *jtext.String `json:"sess"`
	ClientType     *jtext.String `json:"cliType"`
	ClientIP       *jtext.String `json:"cliIP"`
	RequestData    *jtext.String `json:"reqData"`
	AgentHost      jtext.String  `json:"agentHost"`
	LogType        jtext.String  `json:"logType"`
	ID             jtext.String  `json:"id"`
	Tags           jtext.Names   `json:"tags"`
	Datasets       jtext.Names   `json:"datasets"`
	Projects       jtext.Names   `json:"projects"`
	AdditionalInfo *jtext.String `json:"additional_info"`
	Cluster        *jtext.String `json:"cluster_name"`
	Zone           *jtext.String `json:"zone_name"`
}

// MarshalJSON retains the Java String value before a destination encodes it.
// Like MiscUtil.stringify, this stage must distinguish a surrogate from U+FFFD.
func (e Event) MarshalJSON() ([]byte, error) {
	pointer := func(v *string) *jtext.String {
		if v == nil {
			return nil
		}
		value := jtext.String(*v)
		return &value
	}
	wire := eventWire{
		eventPlain: eventPlain(e),
		Repo:       jtext.String(e.Repo), User: jtext.String(e.User), Time: jtext.String(e.Time),
		Access: pointer(e.Access), Resource: pointer(e.Resource), ResourceType: pointer(e.ResourceType), Action: pointer(e.Action),
		Agent: jtext.String(e.Agent), Reason: pointer(e.Reason), Enforcer: jtext.String(e.Enforcer), Session: pointer(e.Session),
		ClientType: pointer(e.ClientType), ClientIP: pointer(e.ClientIP), RequestData: pointer(e.RequestData),
		AgentHost: jtext.String(e.AgentHost), LogType: jtext.String(e.LogType), ID: jtext.String(e.ID),
		Tags: jtext.Names(e.Tags), Datasets: jtext.Names(e.Datasets), Projects: jtext.Names(e.Projects),
		AdditionalInfo: pointer(e.AdditionalInfo), Cluster: pointer(e.Cluster), Zone: pointer(e.Zone),
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	err := encoder.Encode(wire)
	return bytes.TrimSuffix(out.Bytes(), []byte{'\n'}), err
}

func (e *Event) UnmarshalJSON(raw []byte) error {
	var wire eventWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return err
	}
	*e = Event(wire.eventPlain)
	pointer := func(v *jtext.String) *string {
		if v == nil {
			return nil
		}
		s := string(*v)
		return &s
	}
	e.Repo, e.User, e.Time = string(wire.Repo), string(wire.User), string(wire.Time)
	e.Access, e.Resource, e.ResourceType, e.Action = pointer(wire.Access), pointer(wire.Resource), pointer(wire.ResourceType), pointer(wire.Action)
	e.Agent, e.Reason, e.Enforcer, e.Session = string(wire.Agent), pointer(wire.Reason), string(wire.Enforcer), pointer(wire.Session)
	e.ClientType, e.ClientIP, e.RequestData = pointer(wire.ClientType), pointer(wire.ClientIP), pointer(wire.RequestData)
	e.AgentHost, e.LogType, e.ID = string(wire.AgentHost), string(wire.LogType), string(wire.ID)
	e.Tags, e.Datasets, e.Projects = []string(wire.Tags), []string(wire.Datasets), []string(wire.Projects)
	e.AdditionalInfo, e.Cluster, e.Zone = pointer(wire.AdditionalInfo), pointer(wire.Cluster), pointer(wire.Zone)
	return nil
}

// javaUTF8 substitutes '?' for each unpaired UTF-16 unit, as JDK17's UTF-8
// FileWriter and PrintStream do. This happens at delivery, never in Event.
func javaUTF8(s string) string {
	if !jtext.HasUnpaired(s) {
		return s
	}
	var out strings.Builder
	for len(s) > 0 {
		cp, n := jtext.CodePoint(s)
		if utf16.IsSurrogate(cp) {
			out.WriteByte('?')
		} else {
			out.WriteString(s[:n])
		}
		s = s[n:]
	}
	return out.String()
}

func javaUTF8Event(e Event) Event {
	for _, field := range []*string{&e.Repo, &e.User, &e.Time, &e.Agent, &e.Enforcer, &e.AgentHost, &e.LogType, &e.ID} {
		*field = javaUTF8(*field)
	}
	for _, field := range []**string{&e.Access, &e.Resource, &e.ResourceType, &e.Action, &e.Reason, &e.Session, &e.ClientType, &e.ClientIP, &e.RequestData, &e.AdditionalInfo, &e.Cluster, &e.Zone} {
		if *field != nil {
			value := javaUTF8(**field)
			*field = &value
		}
	}
	for _, field := range []*[]string{&e.Tags, &e.Datasets, &e.Projects} {
		if *field != nil {
			values := make([]string, len(*field))
			for i, v := range *field {
				values[i] = javaUTF8(v)
			}
			*field = values
		}
	}
	return e
}
