package userstoreretriever

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mmarti42/port/internal/jtext"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/mmarti42/port/internal/model"
)

const formContentType = "application/x-www-form-urlencoded"

type field struct {
	name, value string
	isNull      bool
}

func (r *Retriever) fromURL(ctx context.Context, endpoint, confPath string, order *model.RetrievedReferences) (attributes, error) {
	cfg, err := os.ReadFile(confPath)
	if err != nil {
		return nil, fmt.Errorf("read token config: %w", err)
	}
	// Java's basic Base64 decoder accepts omitted padding and rejects whitespace.
	if strings.ContainsAny(string(cfg), "\r\n") {
		return nil, errors.New("invalid token config encoding")
	}
	raw, err := base64.StdEncoding.DecodeString(string(cfg))
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(string(cfg))
	}
	if err != nil {
		return nil, errors.New("invalid token config encoding")
	}
	var conf map[string]json.RawMessage
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&conf); err != nil {
		return nil, fmt.Errorf("invalid token config: %w", err)
	}
	var tokenURL *string
	if err := json.Unmarshal(conf["tokenUrl"], &tokenURL); err != nil || tokenURL == nil {
		return nil, errors.New("missing tokenUrl")
	}
	headers, err := formFields(conf["headers"])
	if err != nil {
		return nil, fmt.Errorf("token headers: %w", err)
	}
	params, err := formFields(conf["params"])
	if err != nil {
		return nil, fmt.Errorf("token params: %w", err)
	}
	form := make([]string, 0, len(params))
	for _, p := range params {
		part := escapeForm(p.name)
		if !p.isNull {
			part += "=" + escapeForm(p.value)
		}
		form = append(form, part)
	}
	post, err := http.NewRequestWithContext(ctx, http.MethodPost, *tokenURL, strings.NewReader(strings.Join(form, "&")))
	if err != nil {
		return nil, err
	}
	post.Header.Set("Content-Type", formContentType+"; charset=UTF-8")
	for _, h := range headers {
		if h.name == "Content-Type" && !strings.EqualFold(h.value, formContentType) {
			return nil, errors.New("invalid Content-Type in token config")
		}
		post.Header.Set(h.name, h.value)
	}
	tokenData, err := r.do(post)
	if err != nil {
		return nil, fmt.Errorf("token request: %w", err)
	}
	token, err := model.JavaValueMap(tokenData, false)
	if err != nil {
		return nil, fmt.Errorf("invalid token response: %w", err)
	}
	if token["access_token"] == nil {
		return nil, errors.New("token response missing access_token")
	}
	get, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	get.Header.Set("Authorization", "Bearer "+model.JavaValueString(token["access_token"]))
	get.Header.Set("Content-Type", "text/plain")
	data, err := r.do(get)
	if err != nil {
		return nil, fmt.Errorf("user-attribute request: %w", err)
	}
	// Jackson reads a single value and leaves following tokens unread. Its
	// Map lookup for "body" is case sensitive. A Go struct silently folds case.
	var doc map[string]json.RawMessage
	if err = json.NewDecoder(bytes.NewReader(data)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("invalid attribute response: %w", err)
	}
	var body map[string]map[string][]*string
	if value := doc["body"]; len(value) == 0 || bytes.Equal(value, []byte("null")) {
		return nil, errors.New("attribute response missing body")
	} else if safe, err := jtext.ShieldJSON(value); err != nil {
		return nil, err
	} else if err := json.Unmarshal(safe, &body); err != nil {
		return nil, fmt.Errorf("invalid attribute body: %w", err)
	} else if order != nil {
		order.ObserveURLFields(safe)
	}
	rows := make(attributes, len(body))
	for key, attrs := range body {
		user := jtext.Unshield(key)
		if attrs == nil {
			return nil, fmt.Errorf("null attributes for user %q", user)
		}
		rows[user] = make(map[string]string, len(attrs))
		for name, values := range attrs {
			if values == nil {
				return nil, fmt.Errorf("null values for attribute %q", name)
			}
			parts := make([]string, len(values))
			for i, v := range values {
				parts[i] = "null"
				if v != nil {
					parts[i] = jtext.Unshield(*v)
				}
			}
			rows[user][jtext.Unshield(name)] = strings.Join(parts, ",")
		}
	}
	return rows, nil
}

func (r *Retriever) do(req *http.Request) ([]byte, error) {
	resp, err := r.env.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func escapeForm(value string) string {
	return strings.NewReplacer("%2A", "*", "~", "%7E").Replace(url.QueryEscape(value))
}

// Apache takes arrays of maps so a parameter can appear more than once. Preserve
// list and object order in the encoded form, including duplicate names.
func formFields(raw json.RawMessage) ([]field, error) {
	var rows []json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	if rows == nil {
		return nil, errors.New("expected array")
	}
	var result []field
	for _, row := range rows {
		d := json.NewDecoder(bytes.NewReader(row))
		d.UseNumber()
		start, err := d.Token()
		if err != nil || start != json.Delim('{') {
			return nil, errors.New("expected object")
		}
		for d.More() {
			name, err := d.Token()
			if err != nil {
				return nil, err
			}
			var value any
			if err := d.Decode(&value); err != nil {
				return nil, err
			}
			switch v := value.(type) {
			case nil:
				result = append(result, field{name: name.(string), isNull: true})
			case string:
				result = append(result, field{name: name.(string), value: v})
			case bool, json.Number:
				result = append(result, field{name: name.(string), value: fmt.Sprint(v)})
			default:
				return nil, errors.New("expected a scalar form value")
			}
		}
	}
	return result, nil
}
