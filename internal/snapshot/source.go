package snapshot

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Presence distinguishes omitted fields from JSON null and present values.
type Presence uint8

const (
	Missing Presence = iota
	Null
	Present
)

// Source retains original fields, including nested fields outside the current
// engine model. It describes the input, rather than later edits to typed fields.
type Source struct {
	data   json.RawMessage
	fields map[string]json.RawMessage
}

func (s Source) Presence(name string) Presence {
	value, exists := s.fields[name]
	if !exists {
		return Missing
	}
	if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
		return Null
	}
	return Present
}

// Field returns a copy of an original JSON field. A missing field returns nil,
// while an explicit null returns the bytes "null".
func (s Source) Field(name string) json.RawMessage {
	return bytes.Clone(s.fields[name])
}

// OriginalJSON returns a complete copy of the original JSON object. Fields not
// represented by the current engine model, including nested metadata, survive.
func (s Source) OriginalJSON() json.RawMessage {
	return bytes.Clone(s.data)
}

func decodeObject(data []byte, destination any) (Source, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return Source{}, err
	}
	if fields == nil {
		return Source{}, errors.New("expected a JSON object, got null")
	}
	if err := json.Unmarshal(data, destination); err != nil {
		return Source{}, err
	}
	return Source{data: bytes.Clone(data), fields: fields}, nil
}

// Date accepts epoch milliseconds used by Ranger Admin and the date strings
// emitted by Ranger's Gson policy-cache serializer. Source retains its encoding.
type Date struct {
	time.Time
}

func (d *Date) UnmarshalJSON(data []byte) error {
	var text string
	if len(data) > 0 && data[0] == '"' {
		if err := json.Unmarshal(data, &text); err != nil {
			return err
		}
		for _, layout := range []string{
			"20060102-15:04:05.000--0700", // yyyyMMdd-HH:mm:ss.SSS-Z
			time.RFC3339Nano,
			"2006-01-02T15:04:05.000-0700",
		} {
			parsed, err := time.Parse(layout, text)
			if err == nil {
				d.Time = parsed
				return nil
			}
		}
		return fmt.Errorf("invalid Ranger date %q", text)
	}
	milliseconds, err := strconv.ParseInt(string(data), 10, 64)
	if err != nil {
		return fmt.Errorf("Ranger date must be epoch milliseconds or a timestamp string: %w", err)
	}
	d.Time = time.UnixMilli(milliseconds).UTC()
	return nil
}
