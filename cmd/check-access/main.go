// Command check-access evaluates one request against a local Ranger snapshot.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/refresher"
	"github.com/mmarti42/port/internal/rhino"
)

func run(args []string, input io.Reader, output, diagnostics io.Writer) error {
	flags := flag.NewFlagSet("check-access", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	service := flags.String("service", "", "expected Ranger service name")
	policies := flags.String("policies", "", "full ServicePolicies JSON file")
	localDir := flags.String("local-policy-dir", "", "directory of Ranger LocalFolderPolicySource snapshots")
	embeddedDir := flags.String("embedded-policy-dir", "", "directory of Ranger EmbeddedResourcePolicySource snapshots")
	appType := flags.String("app-type", "", "fallback filename prefix for a named policy directory")
	roles := flags.String("roles", "", "optional RangerRoles JSON file")
	disableRoleResolution := flags.Bool("disable-role-resolution", true, "keep role names in resource permissions (false expands users and groups)")
	tags := flags.String("tags", "", "full ServiceTags JSON file for tag-based policies")
	tagResources := flags.String("tag-resource-dir", "", "mounted classpath resources for RangerFileBasedTagRetriever")
	users := flags.String("userstore", "", "optional RangerUserStore JSON file")
	userResources := flags.String("userstore-resource-dir", "", "mounted classpath resources for Ranger multi-source user attributes")
	emailNames := flags.Bool("convert-email-to-user", false, "map email through Ranger user store, falling back to its local part")
	normalizeNames := flags.Bool("name-transformation", false, "apply built-in name case and RegEx mappings from serviceConfig")
	nameLocale := flags.String("name-case-locale", "root", "language for user and group case conversion (root, en, tr, az, lt)")
	implicitUsers := flags.Bool("enable-implicit-userstore-enricher", false, "add RangerUserStoreEnricher when a policy references user or group attributes")
	rangerGroups := flags.Bool("use-ranger-groups", false, "add the user's Ranger groups to the request")
	dedupStrings := flags.Bool("dedup-strings", true, "apply Ranger's dedup.strings setting to users and tags")
	disableCustomConditions := flags.Bool("disable-custom-conditions", false, "disable Ranger custom policy and item condition evaluators")
	rhinoLocale := flags.String("rhino-locale", rhino.DefaultLocale, "legacy Rhino locale accepted for compatibility (policy JavaScript is disabled)")
	disableTagPolicies := flags.Bool("disable-tag-policy-evaluation", false, "disable the Ranger tag policy repository on full policy loads")
	disableContext := flags.Bool("disable-context-enrichers", false, "disable Ranger request context enrichment")
	disableTagRetriever := flags.Bool("disable-tag-retriever", false, "disable automatic tag retrieval and accept explicit tag assignments")
	disableUserRetriever := flags.Bool("disable-userstore-retriever", false, "disable automatic user-store retrieval and accept explicit user attributes")
	onlyGroups := flags.Bool("use-only-ranger-groups", false, "with -use-ranger-groups, replace the request groups")
	kind := flags.String("type", "access", "Ranger evaluation: access, datamask, rowfilter, acl or authorize (embedded DTO)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *localDir != "" && *embeddedDir != "" {
		return errors.New("select one named policy directory")
	}
	directory := *localDir
	if *embeddedDir != "" {
		directory = *embeddedDir
	}
	if *service == "" || (directory == "" && *policies == "") || flags.NArg() != 0 {
		return errors.New("usage: check-access -service NAME (-policies FILE | -local-policy-dir DIR | -embedded-policy-dir DIR) < request.json")
	}
	store, err := policystore.NewWithOptions(*service, policystore.Options{
		RhinoLocale:            *rhinoLocale,
		ConvertEmailToUsername: *emailNames, NameTransformation: *normalizeNames, NameCaseLocale: *nameLocale,
		EnableImplicitUserStoreEnricher: *implicitUsers, UseRangerGroups: *rangerGroups, UseOnlyRangerGroups: *onlyGroups, TagResourceDir: *tagResources,
		DisableUserStoreStringDedup: !*dedupStrings, DisableCustomConditions: *disableCustomConditions,
		DisableTagPolicyEvaluation: *disableTagPolicies,
		DisableContextEnrichers:    *disableContext,
		DisableTagRetriever:        *disableTagRetriever,
		DisableUserStoreRetriever:  *disableUserRetriever,
		ResolveACLRoles:            !*disableRoleResolution,
	})
	if err != nil {
		return err
	}
	var diagnostic error
	if directory != "" {
		local := refresher.NewNamedFiles(store, *userResources, refresher.NamedFileConfig{
			Directory: directory, Service: *service, AppType: *appType, Embedded: *embeddedDir != "",
			Policies: *policies, Roles: *roles, Tags: *tags, Users: *users,
		})
		err = local.Refresh(context.Background())
		if store.Ready() {
			diagnostic, err = err, nil
		}
	} else {
		local := refresher.NewLocal(store, *userResources)
		diagnostic, err = local.LoadFiles(context.Background(), *policies, *roles, *tags, *users)
	}
	if diagnostic != nil {
		fmt.Fprintln(diagnostics, diagnostic)
	}
	if err != nil {
		return fmt.Errorf("install snapshot: %w", err)
	}
	if *kind == "authorize" {
		raw, err := io.ReadAll(input)
		if err != nil {
			return err
		}
		request, err := authz.DecodeNativeRequest(raw)
		if err != nil {
			return err
		}
		result, err := request.Authorize(store.View(), *service)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(result)
	}
	decoder := json.NewDecoder(input)
	var request model.AccessRequest
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		return fmt.Errorf("decode request: %w", err)
	}
	if err := request.DecodeStrict(raw); err != nil {
		return fmt.Errorf("decode request: %w", err)
	}
	if *kind != "acl" && request.User == "" {
		return errors.New("request must identify a user")
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("stdin must contain exactly one JSON request")
	}
	var result any
	switch *kind {
	case "acl":
		result, err = store.View().GetResourceACLs(request)
	case "access":
		result, err = store.Evaluate(request)
	case "datamask":
		result, err = store.EvaluateTransform(request, model.DataMask)
	case "rowfilter":
		result, err = store.EvaluateTransform(request, model.RowFilter)
	default:
		return fmt.Errorf("unknown policy type %q", *kind)
	}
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
