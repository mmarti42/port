package audit

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"strconv"
	"sync"
)

// Sink is the application-provided destination for completed audit events.
type Sink interface{ WriteAudit(Event) error }

type jsonSink struct {
	mu       sync.Mutex
	encoder  *json.Encoder
	fileUTF8 bool
}

// NewJSONSink writes one Ranger event per line. Concurrent requests share the sink.
func NewJSONSink(w io.Writer) Sink {
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	return &jsonSink{encoder: e}
}

// NewFileSink delivers the JSON text through JDK17 UTF-8 writer semantics.
// A surrogate becomes '?' at this boundary, matching FileAuditDestination.
// Use NewJSONSink to retain exact UTF-16 in a programmatic JSON destination.
func NewFileSink(w io.Writer) Sink {
	sink := NewJSONSink(w).(*jsonSink)
	sink.fileUTF8 = true
	return sink
}
func (s *jsonSink) WriteAudit(e Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fileUTF8 {
		e = javaUTF8Event(e)
	}
	return s.encoder.Encode(e)
}

// Group belongs to one authorize or authorizeMulti invocation. A determined,
// audited denial replaces all earlier candidates and suppresses subsequent ones.
type Group struct {
	mu             sync.Mutex
	sink           Sink
	uuid           string
	seq            int64
	events         []Event
	denied, closed bool
}

func NewGroup(sink Sink) *Group {
	var id [16]byte
	rand.Read(id[:])
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	return &Group{sink: sink, uuid: fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])}
}
func (g *Group) Accepting() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.denied && !g.closed
}
func (g *Group) Process(e Event, determined bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.denied || g.closed {
		return
	}
	e.ID = g.uuid + "-" + strconv.FormatInt(g.seq, 10)
	e.Sequence = g.seq
	g.seq++
	if determined && e.Result == 0 {
		g.denied = true
		g.events = nil
	}
	g.events = append(g.events, e)
}
func (g *Group) Close() {
	if g == nil {
		return
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	events, seq := g.events, g.seq
	g.events = nil
	g.mu.Unlock()
	for _, e := range events {
		// RangerDefaultAuditHandler.populateDefaults runs once at creation
		// and again before delivery, incrementing the per-handler sequence.
		e.Sequence = seq
		seq++
		if err := g.sink.WriteAudit(e); err != nil {
			log.Printf("Ranger audit delivery failed for %s: %v", e.ID, err)
		}
	}
}
