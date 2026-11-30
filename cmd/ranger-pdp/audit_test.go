package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/jtext"
)

func startAuditPDP(t *testing.T, policies, destination string, options ...string) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	args := []string{"-service", "gpdb_dev", "-policies", policies, "-listen", address, "-delegates", "delegate"}
	args = append(args, options...)
	if destination != "" {
		args = append(args, "-audit-file", destination)
	}
	go func() { done <- run(ctx, args) }()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("PDP stop: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("PDP stop timeout")
		}
	})
	t.Cleanup(stop)
	client := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		res, err := client.Get("http://" + address + "/health/ready")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				return "http://" + address, stop
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("PDP did not become ready")
	return "", stop
}

func postAuditPDP(t *testing.T, base string, data []byte) json.RawMessage {
	t.Helper()
	r, err := http.NewRequest("POST", base+"/authz/v1/authorize", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Remote-User", "delegate")
	client := &http.Client{Timeout: 2 * time.Second}
	res, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 {
		t.Fatalf("HTTP%d %s", res.StatusCode, body)
	}
	return body
}

func auditedSnapshot(t *testing.T, source string) string {
	t.Helper()
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot map[string]json.RawMessage
	if err := json.Unmarshal(data, &snapshot); err != nil {
		t.Fatal(err)
	}
	snapshot["auditMode"] = json.RawMessage(`"audit-all"`)
	data, err = json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policies.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAuditFileAndStdoutUseJavaUTF8Delivery(t *testing.T) {
	var rows []struct {
		Request         json.RawMessage
		Result          json.RawMessage
		FileUserUnits   []uint16
		StdoutUserUnits []uint16
	}
	data, err := os.ReadFile("../../testdata/greenplum/audit/utf16-events.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &rows); err != nil || len(rows) != 9 {
		t.Fatalf("fixture %v", err)
	}
	policies := auditedSnapshot(t, "../../testdata/greenplum/requestprocessor/utf16_principals/policies.json")
	for _, kind := range []string{"file", "stdout"} {
		t.Run(kind, func(t *testing.T) {
			destination := filepath.Join(t.TempDir(), "audit.jsonl")
			var output []byte
			var writer *os.File
			var oldStdout *os.File
			var copied chan []byte
			if kind == "stdout" {
				reader, w, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				writer = w
				oldStdout = os.Stdout
				os.Stdout = writer
				copied = make(chan []byte, 1)
				go func() { v, _ := io.ReadAll(reader); reader.Close(); copied <- v }()
				destination = "-"
				defer func() { os.Stdout = oldStdout; writer.Close() }()
			}
			base, stop := startAuditPDP(t, policies, destination)
			for i, row := range rows {
				body := postAuditPDP(t, base, row.Request)
				var result, expected any
				if err = json.Unmarshal(row.Result, &expected); err != nil {
					t.Fatal(err)
				}
				if err = json.Unmarshal(body, &result); err != nil || !reflect.DeepEqual(result, expected) {
					t.Fatalf("case%d result%s", i, body)
				}
			}
			stop()
			if kind == "stdout" {
				os.Stdout = oldStdout
				writer.Close()
				output = <-copied
			} else {
				output, err = os.ReadFile(destination)
				if err != nil {
					t.Fatal(err)
				}
			}
			lines := bytes.Split(bytes.TrimSpace(output), []byte{'\n'})
			if len(lines) != len(rows) {
				t.Fatalf("audit lines%d want%d: %s", len(lines), len(rows), output)
			}
			for i, line := range lines {
				var e struct {
					User jtext.String `json:"reqUser"`
				}
				if err = json.Unmarshal(line, &e); err != nil {
					t.Fatal(err)
				}
				want := rows[i].FileUserUnits
				if kind == "stdout" {
					want = rows[i].StdoutUserUnits
				}
				if got := jtext.Units(string(e.User)); !reflect.DeepEqual(got, want) {
					t.Fatalf("case%d user%v want%v", i, got, want)
				}
			}
		})
	}
}

func TestAuditFilePreservesDecisionReason(t *testing.T) {
	policies := auditedSnapshot(t, "../../testdata/greenplum/embedded/eval-policy.json")
	path := filepath.Join(t.TempDir(), "events.jsonl")
	base, stop := startAuditPDP(t, policies, path)
	cases := []struct {
		resource, permission, decision, reason string
		policy, result                         int
	}{
		{"eval_true", "select", "DENY", "JavaScript execution is disabled", 4100, 0},
		{"safe", "select", "DENY", "JavaScript execution is disabled", 4105, 0},
		{"overlap", "insert", "ALLOW", "", 4108, 1},
	}
	for _, sample := range cases {
		request := fmt.Sprintf(`{"user":{"name":"reader"},"access":{"resource":{"name":"database:%s"},"permissions":[%q]},"context":{"serviceName":"gpdb_dev","accessTime":1738368000000}}`, sample.resource, sample.permission)
		var response struct {
			Decision, Reason string
			Permissions      map[string]struct {
				Access struct{ Decision, Reason string }
			}
		}
		body := postAuditPDP(t, base, []byte(request))
		if err := json.Unmarshal(body, &response); err != nil {
			t.Fatal(err)
		}
		access := response.Permissions[sample.permission].Access
		if response.Decision != sample.decision || response.Reason != sample.reason || access.Decision != sample.decision || access.Reason != sample.reason {
			t.Fatalf("%s response: %s", sample.resource, body)
		}
	}
	stop()
	output, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(output), []byte{'\n'})
	if len(lines) != len(cases) {
		t.Fatalf("expected %d audit events, got %d", len(cases), len(lines))
	}
	for i, line := range lines {
		sample := cases[i]
		var event struct {
			Policy, Result int
			Version        int     `json:"policy_version"`
			Cluster        *string `json:"cluster_name"`
			Reason         json.RawMessage
		}
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		wantReason := "null"
		if sample.reason != "" {
			wantReason = fmt.Sprintf("%q", sample.reason)
		}
		if event.Result != sample.result || event.Policy != sample.policy || event.Version != 7 || string(event.Reason) != wantReason || event.Cluster == nil || *event.Cluster != "" {
			t.Fatalf("%s audit event: %s", sample.resource, line)
		}
	}
}

func TestAuditDeliveryErrorDoesNotChangeHTTPDecision(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("Docker Linux /dev/full probe")
	}
	policies := "../../testdata/greenplum/greenplum_access.json"
	var baseline []any
	for _, dest := range []string{"", "/dev/full"} {
		base, stop := startAuditPDP(t, policies, dest)
		var results []any
		for _, permissions := range []string{`["select"]`, `["insert"]`, `["select","insert"]`} {
			body := postAuditPDP(t, base, []byte(fmt.Sprintf(`{"user":{"name":"alice"},"access":{"resource":{"name":"table:analytics/public/orders"},"action":"sql-operation","permissions":%s},"context":{"serviceName":"gpdb_dev","accessTime":1738368000000}}`, permissions)))
			var result any
			if err := json.Unmarshal(body, &result); err != nil {
				t.Fatal(err)
			}
			results = append(results, result)
		}
		stop()
		if dest == "" {
			baseline = results
		} else if !reflect.DeepEqual(results, baseline) {
			t.Fatalf("audit delivery changed decisions: %+v / %+v", baseline, results)
		}
	}
}
