// Command check-access evaluates one request against a local Ranger snapshot.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

func run(args []string, input io.Reader, output, diagnostics io.Writer) error {
	flags := flag.NewFlagSet("check-access", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	service := flags.String("service", "", "expected Ranger service name")
	policies := flags.String("policies", "", "full ServicePolicies JSON file")
	roles := flags.String("roles", "", "optional RangerRoles JSON file")
	tags := flags.String("tags", "", "full ServiceTags JSON file for tag-based policies")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *service == "" || *policies == "" || flags.NArg() != 0 {
		return errors.New("usage: check-access -service NAME -policies FILE [-roles FILE] [-tags FILE] < request.json")
	}
	store, err := policystore.New(*service)
	if err != nil {
		return err
	}
	policyData, err := os.ReadFile(*policies)
	if err != nil {
		return err
	}
	var roleData []byte
	if *roles != "" {
		roleData, err = os.ReadFile(*roles)
		if err != nil {
			return err
		}
	}
	var tagData []byte
	if *tags != "" {
		tagData, err = os.ReadFile(*tags)
		if err != nil {
			return err
		}
	}
	if err := store.InstallDocuments(policystore.Documents{Policies: policyData, Roles: roleData, Tags: tagData}); err != nil {
		return fmt.Errorf("install snapshot: %w", err)
	}
	decoder := json.NewDecoder(input)
	decoder.DisallowUnknownFields()
	var request model.AccessRequest
	if err := decoder.Decode(&request); err != nil {
		return fmt.Errorf("decode request: %w", err)
	}
	if request.User == "" {
		return errors.New("request must identify a user")
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("stdin must contain exactly one JSON request")
	}
	result, err := store.Evaluate(request)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(result)
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
