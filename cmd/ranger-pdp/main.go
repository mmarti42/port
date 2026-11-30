// Command ranger-pdp serves the Greenplum authorization API and refreshes
// policy snapshots from Ranger Admin while the server is running.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/audit"
	"github.com/mmarti42/port/internal/kerberos"
	"github.com/mmarti42/port/internal/pdprest"
	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/refresher"
	"github.com/mmarti42/port/internal/rhino"
)

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("ranger-pdp", flag.ContinueOnError)
	service := flags.String("service", "", "Greenplum Ranger service name")
	defaultService := flags.Bool("default-service-for-type", false, "use the configured service when a request supplies only the greenplum service type")
	listen := flags.String("listen", "127.0.0.1:8080", "HTTP listen address")
	cert := flags.String("tls-cert", "", "PDP HTTPS certificate chain")
	key := flags.String("tls-key", "", "PDP HTTPS private key")
	header := flags.String("user-header", "X-Remote-User", "identity header set by trusted proxy")
	peers := flags.String("trusted-proxy", "127.0.0.1/32,::1/128", "comma-separated trusted proxy IP prefixes")
	inPrincipal := flags.String("http-principal", "", "HTTP service principal for inbound Kerberos (replaces header authentication)")
	inKeytab := flags.String("http-keytab", "", "HTTP service keytab for inbound Kerberos")
	inNameRules := flags.String("http-name-rules", "DEFAULT", "Hadoop auth_to_local rules for the authenticated HTTP Kerberos principal")
	methodList := flags.String("authn", "", "ordered authentication methods: header,jwt,kerberos (default: configured credentials or header)")
	jwks := flags.String("jwt-jwks", "", "trusted JWT signing key set URL")
	jwtKey := flags.String("jwt-public-key", "", "RSA verification key PEM file")
	audiences := flags.String("jwt-audiences", "", "accepted JWT audiences, comma-separated")
	delegates := flags.String("delegates", "", "comma-separated users allowed to delegate for this service")
	defaultDelegates := flags.String("default-delegates", "", "comma-separated wildcard delegates allowed for all services")
	policies := flags.String("policies", "", "local ServicePolicies file")
	localDir := flags.String("local-policy-dir", "", "look up named snapshot files and poll the directory for updates")
	embeddedDir := flags.String("embedded-policy-dir", "", "look up named snapshot resources and retain each loaded document until restart")
	appType := flags.String("app-type", "", "Ranger application type used for the snapshot filename fallback and audit")
	roles := flags.String("roles", "", "local RangerRoles file")
	disableRoleResolution := flags.Bool("disable-role-resolution", true, "keep role names in resource permissions (false expands users and groups)")
	tags := flags.String("tags", "", "local ServiceTags file")
	tagResources := flags.String("tag-resource-dir", "", "mounted classpath resources for RangerFileBasedTagRetriever")
	users := flags.String("userstore", "", "local RangerUserStore file")
	userSource := flags.String("userstore-source-file", "", "read the authoritative merged RangerUserStore file on each Admin refresh")
	userResources := flags.String("userstore-resource-dir", "", "mounted classpath resources for Ranger multi-source user attributes")
	cache := flags.String("cache", "", "file for the last complete accepted snapshot")
	implicitUsers := flags.Bool("enable-implicit-userstore-enricher", false, "add RangerUserStoreEnricher when a policy references user or group attributes")
	rangerGroups := flags.Bool("use-ranger-groups", false, "add Ranger group memberships")
	dedupStrings := flags.Bool("dedup-strings", true, "apply Ranger's dedup.strings setting to users and tags")
	disableCustomConditions := flags.Bool("disable-custom-conditions", false, "disable Ranger custom policy and item condition evaluators")
	rhinoLocale := flags.String("rhino-locale", rhino.DefaultLocale, "legacy Rhino locale accepted for compatibility (policy JavaScript is disabled)")
	disableTagPolicies := flags.Bool("disable-tag-policy-evaluation", false, "disable the Ranger tag policy repository on full policy loads")
	disableContext := flags.Bool("disable-context-enrichers", false, "disable Ranger request context enrichment")
	disableTagRetriever := flags.Bool("disable-tag-retriever", false, "disable automatic tag retrieval and accept explicit tag assignments")
	disableUserRetriever := flags.Bool("disable-userstore-retriever", false, "disable automatic user-store retrieval and accept explicit user attributes")
	onlyGroups := flags.Bool("use-only-ranger-groups", false, "when using Ranger groups, replace request groups")
	normalizeNames := flags.Bool("name-transformation", false, "apply built-in name case and RegEx mappings from serviceConfig")
	nameLocale := flags.String("name-case-locale", "root", "language for user and group case conversion (root, en, tr, az, lt)")
	emailNames := flags.Bool("convert-email-to-user", false, "map email through Ranger user store, falling back to its local part")
	forwarded := flags.Bool("use-forwarded-ip", false, "extract client IP from forwardedAddresses when clientIPAddress is absent")
	forwardPeers := flags.String("forwarded-trusted-proxies", "", "comma-separated exact remote IP strings trusted for Ranger forwardedAddresses (empty trusts all)")
	clusterName := flags.String("cluster-name", "", "default access-request cluster name")
	clusterType := flags.String("cluster-type", "", "default access-request cluster type")
	admin := flags.String("admin-url", "", "comma-separated Ranger Admin HTTP(S) base URLs, in failover order")
	adminRetries := flags.Int("admin-max-retry-attempts", 3, "additional passes over Admin URLs after transport or HTTP 5xx errors")
	adminConnectTimeout := flags.Duration("admin-connect-timeout", adminclient.DefaultConnectTimeout, "timeout to establish a TCP connection to an Admin")
	adminReadTimeout := flags.Duration("admin-read-timeout", adminclient.DefaultReadTimeout, "maximum idle time waiting for data from an Admin")
	adminTimeout := flags.Duration("admin-request-timeout", 0, "optional total timeout of a single Admin download attempt")
	adminRetryInterval := flags.Duration("admin-retry-interval", time.Second, "delay between passes over all Admin URLs")
	legacy := flags.Bool("admin-legacy-endpoints", false, "use non-secure download paths")
	ca := flags.String("admin-ca", "", "additional PEM CA certificates for Ranger Admin")
	username := flags.String("admin-user", "", "HTTP Basic user (password from RANGER_ADMIN_PASSWORD)")
	kt := flags.String("admin-keytab", "", "Kerberos keytab to download snapshots")
	principal := flags.String("admin-principal", "", "Kerberos client principal including realm")
	spn := flags.String("admin-spn", "", "Ranger Admin service principal (default HTTP/hostname)")
	krb5 := flags.String("krb5-config", "/etc/krb5.conf", "Kerberos configuration file")
	interval := flags.Duration("refresh", 30*time.Second, "time between Admin refreshes")
	policyDeltas := flags.Bool("policy-deltas", false, "negotiate incremental Admin policies after the initial full download")
	tagDeltas := flags.Bool("tag-deltas", false, "negotiate incremental tag assignments after the initial full download")
	auditFile := flags.String("audit-file", "", "append Ranger audit events as JSON lines (- for stdout)")
	exUsers := flags.String("audit-exclude-users", "", "comma-separated audit exclusion users")
	exGroups := flags.String("audit-exclude-groups", "", "comma-separated audit exclusion groups")
	exRoles := flags.String("audit-exclude-roles", "", "comma-separated audit exclusion roles")
	su := flags.String("super-users", "", "comma-separated Ranger plugin superusers")
	sg := flags.String("super-groups", "", "comma-separated Ranger plugin supergroups")
	fallback := flags.Bool("fallback-supported", false, "return NOT_DETERMINED for unmatched access in a nonempty policy repository")
	if err := flags.Parse(args); err != nil {
		return err
	}
	namedSource := *localDir != "" || *embeddedDir != ""
	if flags.NArg() != 0 || *service == "" || (*policies == "" && *admin == "" && *cache == "" && !namedSource) {
		return errors.New("provide -service and a snapshot file, snapshot directory, Admin URL or cache")
	}
	if *localDir != "" && *embeddedDir != "" || namedSource && *admin != "" {
		return errors.New("select one policy source among -local-policy-dir, -embedded-policy-dir and -admin-url")
	}
	if (*cert == "") != (*key == "") || *interval <= 0 {
		return errors.New("TLS requires both certificate and key, and refresh must be positive")
	}
	if *userSource != "" && (*admin == "" || *users != "") {
		return errors.New("-userstore-source-file requires -admin-url and is mutually exclusive with the bootstrap -userstore")
	}
	var acceptor *kerberos.Acceptor
	var err error
	var available []string
	methods := map[string]pdprest.Method{}
	if *jwks != "" || *jwtKey != "" {
		v, err := pdprest.NewJWTVerifier(*jwks, *jwtKey, names(*audiences))
		if err != nil {
			return err
		}
		methods["jwt"] = pdprest.JWTMethod(v)
		available = append(available, "jwt")
	}
	if *inPrincipal != "" || *inKeytab != "" {
		acceptor, err = kerberos.NewAcceptor(*inPrincipal, *inKeytab)
		if err != nil {
			return err
		}
		defer acceptor.Close()
		nameRules, err := kerberos.NewNameRules(*inNameRules, kerberos.DefaultRealm())
		if err != nil {
			return err
		}
		methods["kerberos"] = pdprest.KerberosMethodWithRules(acceptor.Accept, nameRules)
		available = append(available, "kerberos")
	}
	order := names(*methodList)
	if len(order) == 0 {
		order = available
		if len(order) == 0 {
			order = []string{"header"}
		}
	}
	var enabled []pdprest.Method
	for _, name := range order {
		if name == "header" {
			var networks []netip.Prefix
			for _, item := range strings.Split(*peers, ",") {
				p, err := netip.ParsePrefix(strings.TrimSpace(item))
				if err != nil {
					return fmt.Errorf("trusted proxy: %w", err)
				}
				networks = append(networks, p)
			}
			resolve, err := pdprest.HeaderCaller(*header, networks)
			if err != nil {
				return err
			}
			methods["header"] = pdprest.HeaderMethod(resolve)
		}
		m, ok := methods[name]
		if !ok {
			return fmt.Errorf("authentication method %q is unknown or lacks credentials", name)
		}
		enabled = append(enabled, m)
	}
	options := policystore.Options{EnableImplicitUserStoreEnricher: *implicitUsers, UseRangerGroups: *rangerGroups, UseOnlyRangerGroups: *onlyGroups, CacheFile: *cache, AuditExcludeUsers: names(*exUsers), AuditExcludeGroups: names(*exGroups), AuditExcludeRoles: names(*exRoles)}
	options.DisableUserStoreStringDedup = !*dedupStrings
	options.DisableCustomConditions = *disableCustomConditions
	options.RhinoLocale = *rhinoLocale
	options.DisableTagPolicyEvaluation = *disableTagPolicies
	options.DisableContextEnrichers = *disableContext
	options.DisableTagRetriever = *disableTagRetriever
	options.DisableUserStoreRetriever = *disableUserRetriever
	options.SuperUsers, options.SuperGroups = names(*su), names(*sg)
	options.DefaultServiceForType = *defaultService
	options.ResolveACLRoles = !*disableRoleResolution
	options.NameTransformation, options.ConvertEmailToUsername = *normalizeNames, *emailNames
	options.NameCaseLocale = *nameLocale
	options.UseForwardedIPAddress, options.TrustedProxyAddresses = *forwarded, names(*forwardPeers)
	options.ClusterName, options.ClusterType = *clusterName, *clusterType
	options.FallbackSupported = *fallback
	options.UserStoreFromAdmin = *admin != "" && *userSource == ""
	options.TagResourceDir = *tagResources
	options.AuditAppType = *appType
	if *auditFile != "" {
		f := os.Stdout
		if *auditFile != "-" {
			f, err = os.OpenFile(*auditFile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
			if err != nil {
				return err
			}
			defer f.Close()
		}
		options.Audit = audit.NewFileSink(f)
	}
	store, err := policystore.NewWithOptions(*service, options)
	if err != nil {
		return err
	}
	if err := store.RestoreCache(); err != nil {
		if *policies == "" && *admin == "" && !namedSource {
			return err
		}
		log.Printf("cannot restore policy cache: %v", err)
	}
	initialUsers := *users
	loader := refresher.NewLocal(store, *userResources)
	if *userSource != "" && (store.Ready() || *policies != "") {
		initialUsers = *userSource
	}
	if namedSource {
		directory := *localDir
		if *embeddedDir != "" {
			directory = *embeddedDir
		}
		loader = refresher.NewNamedFiles(store, *userResources, refresher.NamedFileConfig{
			Directory: directory, Service: *service, AppType: *appType, Embedded: *embeddedDir != "",
			Policies: *policies, Roles: *roles, Tags: *tags, Users: *users,
		})
		if err := loader.Refresh(ctx); err != nil {
			if !store.Ready() {
				return err
			}
			log.Printf("snapshot refresh: %v", err)
		}
	} else if *policies != "" || *roles != "" || *tags != "" || initialUsers != "" {
		diagnostic, err := loader.LoadFiles(ctx, *policies, *roles, *tags, initialUsers)
		if diagnostic != nil {
			log.Printf("snapshot user store: %v", diagnostic)
		}
		if err != nil {
			return err
		}
	}
	if *admin == "" && !store.Ready() {
		return policystore.ErrNotReady
	}
	delegationUsers := map[string][]string{"*": strings.Split(*defaultDelegates, ",")}
	delegationUsers[*service] = append(delegationUsers[*service], strings.Split(*delegates, ",")...)
	handler, err := pdprest.New(store, *service, pdprest.AuthenticatedCaller, delegationUsers)
	if err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	server := &http.Server{Addr: *listen, Handler: handler.ServerHandler(runCtx, enabled...), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second}
	if *admin != "" {
		password := ""
		if *username != "" {
			password = os.Getenv("RANGER_ADMIN_PASSWORD")
		}
		urls := strings.Split(*admin, ",")
		for i := range urls {
			urls[i] = strings.TrimSpace(urls[i])
		}
		client, err := adminclient.New(adminclient.Config{
			BaseURL: urls[0], FailoverURLs: urls[1:], ServiceName: *service, LegacyEndpoints: *legacy,
			MaxRetryAttempts: *adminRetries, RetryInterval: *adminRetryInterval, Timeout: *adminTimeout,
			TransportOptions: &adminclient.TransportOptions{CAFile: *ca, Username: *username,
				Timeouts: &adminclient.NetworkTimeouts{Connect: *adminConnectTimeout, Read: *adminReadTimeout},
				Password: password, Keytab: *kt, Principal: *principal, HTTPPrincipal: *spn, Krb5Config: *krb5},
		})
		if err != nil {
			return err
		}
		defer client.Close()
		loader = refresher.NewWithConfig(client, store, refresher.Config{
			Deltas: refresher.DeltaOptions{Policies: *policyDeltas, Tags: *tagDeltas}, UserStoreFile: *userSource,
			UserStoreResourceDir: *userResources,
		})
	}
	// Explicit local -userstore stays a materialized snapshot. Otherwise
	// multi-source attributes are polled even when policies come from disk.
	if namedSource || *admin != "" || *users == "" {
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = loader.Run(runCtx, *interval, func(err error) { log.Printf("snapshot refresh: %v", err) })
		}()
		defer func() { cancel(); <-done }()
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-runCtx.Done()
		shutdown, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if err := server.Shutdown(shutdown); err != nil {
			log.Printf("HTTP shutdown: %v", err)
		}
	}()
	log.Printf("serving Ranger authorization for %s on %s", *service, *listen)
	if *cert != "" {
		err = server.ListenAndServeTLS(*cert, *key)
	} else {
		err = server.ListenAndServe()
	}
	cancel()
	<-stopped
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func names(csv string) []string {
	var result []string
	for _, s := range strings.Split(csv, ",") {
		if s = strings.TrimSpace(s); s != "" {
			result = append(result, s)
		}
	}
	return result
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}
