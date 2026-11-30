// Command ranger-tests-check validates the method-level review against the frozen inventory.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

type entry struct {
	Class, SourcePath, SourceSha256, NextCandidatePriority string
	DeclaredMethods                                        []string
}

type group struct {
	Status, Evidence, Basis string
	Classes                 []string
	Methods                 json.RawMessage
}

func main() {
	sourceRoot := flag.String("upstream", "", "optionally check each source SHA256 against a local checkout of the pinned Apache revision")
	list := flag.Bool("list", false, "print tab-separated class, method, status and evidence")
	flag.Parse()
	if err := check(*sourceRoot, *list); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func check(sourceRoot string, list bool) error {
	var inventory struct {
		ApacheCommit string
		Entries      []entry
	}
	var review struct {
		ApacheCommit string
		Groups       []group
	}
	read := func(path string, value any) error {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return json.Unmarshal(b, value)
	}
	if err := read("docs/agents/ranger-tests.json", &inventory); err != nil {
		return err
	}
	if err := read("docs/agents/ranger-tests-review.json", &review); err != nil {
		return err
	}
	if inventory.ApacheCommit != review.ApacheCommit || review.ApacheCommit == "" {
		return fmt.Errorf("release commit mismatch")
	}
	classes := map[string]entry{}
	for _, e := range inventory.Entries {
		name := e.Class[strings.LastIndex(e.Class, ".")+1:]
		if _, exists := classes[name]; exists {
			return fmt.Errorf("ambiguous class %s", name)
		}
		classes[name] = e
		if sourceRoot != "" {
			source, err := os.ReadFile(filepath.Join(sourceRoot, e.SourcePath))
			if err != nil {
				return err
			}
			if fmt.Sprintf("%x", sha256.Sum256(source)) != e.SourceSha256 {
				return fmt.Errorf("source SHA mismatch: %s", e.Class)
			}
		}
	}
	seen := map[string]bool{}
	counts, oldReview := map[string]int{}, map[string]int{}
	var rows []string
	for _, g := range review.Groups {
		evidence, err := os.ReadFile(g.Evidence)
		if err != nil {
			return err
		}
		if g.Basis == "" {
			return fmt.Errorf("missing basis: %v", g.Classes)
		}
		for _, name := range g.Classes {
			e, ok := classes[name]
			if !ok {
				return fmt.Errorf("unknown class %s", name)
			}
			methods := e.DeclaredMethods
			if string(g.Methods) != `"*"` {
				methods = nil
				if err := json.Unmarshal(g.Methods, &methods); err != nil {
					return err
				}
			}
			if len(methods) == 0 {
				if g.Status != "helper" || len(e.DeclaredMethods) != 0 {
					return fmt.Errorf("unexpected empty group %s", name)
				}
				methods = []string{"-"}
			}
			for _, method := range methods {
				key := name + "#" + method
				if seen[key] {
					return fmt.Errorf("duplicate %s", key)
				}
				if method != "-" && !slices.Contains(e.DeclaredMethods, method) {
					return fmt.Errorf("unknown %s", key)
				}
				seen[key] = true
				if g.Status == "java-registered" && !registered(e, method, g.Evidence, string(evidence)) {
					return fmt.Errorf("missing registration: %s in %s", key, g.Evidence)
				}
				if g.Status == "java-known-disagreement" && !strings.Contains(string(evidence), "JUnitCore.runClasses("+name+".class)") {
					return fmt.Errorf("missing original resolver run: %s", key)
				}
				counts[g.Status]++
				if e.NextCandidatePriority == "review-by-method" {
					oldReview[g.Status]++
				}
				rows = append(rows, strings.Join([]string{e.Class, method, g.Status, g.Evidence}, "\t"))
			}
		}
	}
	for name, e := range classes {
		methods := e.DeclaredMethods
		if len(methods) == 0 {
			methods = []string{"-"}
		}
		for _, method := range methods {
			if !seen[name+"#"+method] {
				return fmt.Errorf("unclassified %s#%s", name, method)
			}
		}
	}
	if list {
		fmt.Println("class\tmethod\tstatus\tevidence")
		sort.Strings(rows)
		for _, row := range rows {
			fmt.Println(row)
		}
		return nil
	}
	var statuses []string
	for status := range counts {
		statuses = append(statuses, status)
	}
	sort.Strings(statuses)
	fmt.Println("status\tall\thistorical review-by-method")
	for _, status := range statuses {
		fmt.Printf("%s\t%d\t%d\n", status, counts[status], oldReview[status])
	}
	fmt.Printf("classes=%d methods=%d helpers=%d\n", len(classes), len(rows)-counts["helper"], counts["helper"])
	return nil
}

func registered(e entry, method, path, script string) bool {
	name := e.Class[strings.LastIndex(e.Class, ".")+1:]
	switch path {
	case "oracle/Oracle.java":
		literal := `"` + method + `"`
		for _, classRef := range []string{name, e.Class} {
			if strings.Contains(script, "runSuite("+classRef+".class, "+literal+")") {
				return true
			}
		}
		// Each loop gets its own list: a name in an unrelated suite is insufficient.
		loops := regexp.MustCompile(`(?s)for \(String method : List\.of\(([^)]*)\)\)\s*\{([^}]*)\}`)
		for _, loop := range loops.FindAllStringSubmatch(script, -1) {
			if strings.Contains(loop[1], literal) && strings.Contains(loop[2], "runSuite("+name+".class, method)") {
				return true
			}
		}
		return false
	case "oracle/AuthorizationOracle.java":
		return strings.Contains(script, "release."+method+"();")
	case "oracle/request-scripts/verify":
		return strings.Contains(script, `--select-method "$test_class#`+method+`"`)
	default:
		for _, line := range strings.Split(script, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, token := range strings.Fields(line) {
				if token == e.Class || token == e.Class+"#"+method {
					return true
				}
			}
		}
		return false
	}
}
