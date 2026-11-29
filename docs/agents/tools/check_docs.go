// Command check_docs checks the documentation bundle's local links and anchors.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

var links = regexp.MustCompile(`\[[^\]\n]*\]\(([^\)\n]*)\)`)
var inlineCode = regexp.MustCompile("`+[^`\\n]*`+")

func main() {
	rootFlag := flag.String("root", ".", "repository root")
	remote := flag.Bool("http", false, "also check external HTTP links")
	report := flag.String("report", "", "optional JSON report path")
	flag.Parse()
	root, err := filepath.Abs(*rootFlag)
	if err != nil {
		panic(err)
	}
	files := []string{"README.md", "AGENTS.md", "TODO.md", "docs/README.md", "docs/status.md", "docs/acceptance.md"}
	for _, directory := range []string{"docs/users", "docs/agents"} {
		err := filepath.WalkDir(filepath.Join(root, directory), func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() && strings.HasSuffix(path, ".md") {
				relative, _ := filepath.Rel(root, path)
				files = append(files, relative)
			}
			return nil
		})
		if err != nil {
			panic(err)
		}
	}
	slices.Sort(files)
	var failures []string
	web := map[string]int{}
	checked := 0
	for _, file := range files {
		data, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			failures = append(failures, file+": "+err.Error())
			continue
		}
		text := inlineCode.ReplaceAllString(withoutFences(string(data)), "")
		for _, match := range links.FindAllStringSubmatch(text, -1) {
			target := strings.TrimSpace(match[1])
			target = strings.Trim(target, "<>")
			parsed, err := url.Parse(target)
			if err != nil {
				failures = append(failures, file+": "+target+": "+err.Error())
				continue
			}
			checked++
			if parsed.Scheme == "https" || parsed.Scheme == "http" {
				parsed.Fragment = ""
				if _, exists := web[parsed.String()]; !exists {
					web[parsed.String()] = 0
				}
				continue
			}
			if parsed.Scheme != "" {
				failures = append(failures, file+": unexpected link scheme "+target)
				continue
			}
			path := filepath.Join(root, filepath.Dir(file), filepath.FromSlash(parsed.Path))
			if parsed.Path == "" {
				path = filepath.Join(root, file)
			}
			relative, _ := filepath.Rel(root, path)
			if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				failures = append(failures, file+": link leaves repository "+target)
				continue
			}
			info, err := os.Stat(path)
			if err != nil {
				failures = append(failures, file+": missing "+target)
				continue
			}
			if parsed.Fragment != "" && !info.IsDir() {
				content, err := os.ReadFile(path)
				if err != nil {
					failures = append(failures, file+": "+err.Error())
					continue
				}
				if !anchors(string(content))[parsed.Fragment] {
					failures = append(failures, file+": missing anchor "+target)
				}
			}
		}
	}
	if *remote {
		client := &http.Client{Timeout: 30 * time.Second}
		addresses := make([]string, 0, len(web))
		for address := range web {
			addresses = append(addresses, address)
		}
		slices.Sort(addresses)
		for _, address := range addresses {
			response, err := client.Get(address)
			if err != nil {
				failures = append(failures, address+": "+err.Error())
				continue
			}
			response.Body.Close()
			web[address] = response.StatusCode
			if response.StatusCode < 200 || response.StatusCode >= 400 {
				failures = append(failures, fmt.Sprintf("HTTP %d %s", response.StatusCode, address))
			}
		}
	}
	result := struct {
		Files, Links int
		External     map[string]int
		Failures     []string
	}{len(files), checked, web, failures}
	if *report != "" {
		data, _ := json.MarshalIndent(result, "", "  ")
		if err := os.WriteFile(*report, append(data, '\n'), 0644); err != nil {
			panic(err)
		}
	}
	for _, failure := range failures {
		fmt.Fprintln(os.Stderr, failure)
	}
	fmt.Printf("DOC_LINKS files=%d links=%d external=%d failures=%d\n", len(files), checked, len(web), len(failures))
	if len(failures) > 0 {
		os.Exit(1)
	}
}

func withoutFences(text string) string {
	var result strings.Builder
	inside := false
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			inside = !inside
			continue
		}
		if !inside {
			result.WriteString(line)
			result.WriteByte('\n')
		}
	}
	return result.String()
}

func anchors(text string) map[string]bool {
	result := map[string]bool{}
	counts := map[string]int{}
	for _, line := range strings.Split(withoutFences(text), "\n") {
		if !strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimLeft(line, "#"))
		var slug strings.Builder
		for _, char := range strings.ToLower(line) {
			if unicode.IsLetter(char) || unicode.IsDigit(char) || char == '-' || char == '_' {
				slug.WriteRune(char)
			} else if unicode.IsSpace(char) {
				slug.WriteByte('-')
			}
		}
		value := slug.String()
		index := counts[value]
		counts[value]++
		if index > 0 {
			value = fmt.Sprintf("%s-%d", value, index)
		}
		result[value] = true
	}
	return result
}
