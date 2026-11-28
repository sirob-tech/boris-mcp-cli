package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type configFile struct {
	URL        string
	AWSProfile string
	Region     string
	Service    string
	// AutoUpdate is the raw `auto_update` value rather than a bool because the
	// default is on: absent has to stay distinguishable from an explicit
	// "false", or writeConfig would stamp today's default into every config it
	// rewrites and silently pin the user to it. Parsed at use by
	// parseStrictBool, which keeps configFile comparable for the round-trip test.
	AutoUpdate string
	// Backend and SSOFlow are raw for the same reason AutoUpdate is: absent
	// must stay absent through a rewrite, so the compiled-in default applies.
	Backend        string
	SSOFlow        string
	SyncTTL        time.Duration
	ConnectTimeout time.Duration
	SyncTimeout    time.Duration
	CallTimeout    time.Duration

	// UserInstructions is raw for the same reason: "false" keeps this home's
	// catalog out of the user-scope instruction files other homes rely on.
	UserInstructions string

	// Auth is "oauth" or "sigv4", written by `bmcp init` from what the gateway
	// answered. Absent means SigV4, which is what every config predating it used.
	Auth string
}

const (
	authSigV4 = "sigv4"
	authOAuth = "oauth"
)

func parseAuthMode(v string) (string, error) {
	switch v {
	case authSigV4, authOAuth:
		return v, nil
	}
	return "", fmt.Errorf("invalid auth mode %q\nSupported values: oauth, sigv4", v)
}

// profileSource is where effectiveConfig.Profile came from. It matters to
// credential resolution and nowhere else — see sharedProfileFor — and the
// values double as the label an auth failure names the profile's origin by.
type profileSource string

const (
	profileSourceNone    profileSource = ""
	profileSourceFlag    profileSource = "--profile"
	profileSourceBMCPEnv profileSource = "BMCP_PROFILE"
	// A profile typed at the `bmcp init` prompt. Named for this invocation just
	// as the flag is, but it did not come from the flag, and a diagnostic that
	// says "--profile" sends the operator to inspect an argument they never
	// passed.
	profileSourcePrompt profileSource = "the bmcp init prompt"
	profileSourceAWSEnv profileSource = "AWS_PROFILE"
	// Separate from profileSourceAWSEnv only so a message names the variable the
	// operator actually set. The two behave identically in every decision.
	profileSourceAWSDefaultEnv profileSource = "AWS_DEFAULT_PROFILE"
	profileSourceFile          profileSource = "aws_profile in config.toml"
)

// namedForThisInvocation reports whether the caller asked for this profile now,
// rather than the machine carrying a persisted or exported default. It is the
// one question credential resolution asks of the provenance, and the concept
// the rest of the change is written around: only a profile named now outranks
// the credentials the environment carries. See sharedProfileFor.
func (source profileSource) namedForThisInvocation() bool {
	return source == profileSourceFlag || source == profileSourceBMCPEnv || source == profileSourcePrompt
}

type effectiveConfig struct {
	Home       string
	ConfigPath string
	ToolsPath  string
	URL        string
	Profile    string
	// ProfileSource carries Profile's provenance because the AWS SDK's
	// credential hierarchy depends on it: a profile the caller named for this
	// invocation is an instruction, while one this machine happens to have
	// persisted is only a default, and awsCredentials must not treat the second
	// as the first. See sharedProfileFor.
	ProfileSource  profileSource
	Region         string
	Service        string
	SyncTTL        time.Duration
	ConnectTimeout time.Duration
	SyncTimeout    time.Duration
	CallTimeout    time.Duration
	NonInteractive bool
	AutoUpdate     bool
	// UserInstructions decides whether syncs refresh user-scope instruction files.
	UserInstructions bool
	// PinnedVersion is BMCP_VERSION. It names the version `bmcp update` should
	// converge to, downgrading if needed, so a machine carrying a bad release
	// can be healed rather than frozen on it. Auto-update never acts on it:
	// silently downgrading a binary nobody asked to downgrade is worse than
	// reporting the gap and letting an explicit `bmcp update` close it.
	PinnedVersion string
	// BackendRaw is the unvalidated credential store setting and BackendSource
	// where it came from; see effectiveConfig.backend.
	BackendRaw    string
	BackendSource backendSource
	// SSODeviceCodeEnv and SSOFlowFile feed effectiveConfig.ssoFlow.
	SSODeviceCodeEnv string
	SSOFlowFile      string
	// Auth is the resolved mode, --auth over `auth` in config.toml over SigV4,
	// and AuthSource says which answered, for doctor and for remedies.
	Auth       string
	AuthSource string
	// URLFromFlag means --url chose the gateway, so a remedy has to name it too.
	URLFromFlag bool
}

func (c effectiveConfig) oauth() bool { return c.Auth == authOAuth }

func defaultEffective(flags globalFlags) effectiveConfig {
	home := os.Getenv("BMCP_HOME")
	if home == "" {
		if userHome, err := os.UserHomeDir(); err == nil {
			home = filepath.Join(userHome, ".bmcp")
		}
	}
	profileSrc := profileSourceNone
	if flags.profile != "" {
		profileSrc = profileSourceFlag
	}
	return effectiveConfig{
		Home: home, ConfigPath: filepath.Join(home, "config.toml"), ToolsPath: filepath.Join(home, "tools.json"),
		URL: flags.url, Profile: flags.profile, ProfileSource: profileSrc, Region: flags.region, Service: flags.service,
		SyncTTL: defaultTTL, ConnectTimeout: defaultConnect, SyncTimeout: defaultSync, CallTimeout: defaultCall,
		NonInteractive: flags.nonInteractive || truthy(os.Getenv("BMCP_NON_INTERACTIVE")),
		AutoUpdate:     true,
		Auth:           firstNonEmpty(flags.auth, authSigV4),
		AuthSource:     authSourceFor(flags.auth, ""),
		URLFromFlag:    flags.url != "",
		PinnedVersion:  strings.TrimSpace(os.Getenv("BMCP_VERSION")),

		UserInstructions: true,
	}
}

// resolveAutoUpdate applies flag > env > file > default(on).
//
// A value that parses as neither true nor false is reported and ignored rather
// than treated as false: a typo in `auto_update` must not be the thing that
// quietly stops a fleet from receiving updates.
func (a *app) resolveAutoUpdate(flags globalFlags, fileValue string) bool {
	enabled := true
	consider := func(raw, source string) {
		if strings.TrimSpace(raw) == "" {
			return
		}
		v, ok := parseStrictBool(raw)
		if !ok {
			// Once per process: loadEffective runs several times per command
			// (auto-update, then the command itself), and repeating a config
			// warning three times reads as three distinct problems.
			if !a.warnedAutoUpdate {
				a.warnedAutoUpdate = true
				fmt.Fprintf(a.prose(), "Ignoring %s: %q is not a boolean (use true or false)\n", source, raw)
			}
			return
		}
		enabled = v
	}
	consider(fileValue, "auto_update in config")
	consider(os.Getenv("BMCP_AUTO_UPDATE"), "BMCP_AUTO_UPDATE")
	if flags.noAutoUpdate {
		enabled = false
	}
	return enabled
}

func (a *app) loadEffective(flags globalFlags, require bool) (effectiveConfig, bool, error) {
	cfg := defaultEffective(flags)
	fileCfg, err := readConfig(cfg.ConfigPath)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return cfg, false, err
	}
	if require && !exists {
		return cfg, false, errors.New("BORIS MCP is not configured.\nRun interactively: bmcp init\nOr non-interactively: bmcp init --url <url>")
	}
	if !exists {
		applyDefaults(&fileCfg)
	}
	if flags.url == "" {
		cfg.URL = firstNonEmpty(os.Getenv("BMCP_URL"), fileCfg.URL)
	}
	if flags.profile == "" {
		cfg.Profile, cfg.ProfileSource = resolveProfile(fileCfg.AWSProfile)
	}
	if flags.region == "" {
		cfg.Region = firstNonEmpty(os.Getenv("BMCP_REGION"), fileCfg.Region)
	}
	if flags.service == "" {
		cfg.Service = firstNonEmpty(os.Getenv("BMCP_SERVICE"), fileCfg.Service)
	}
	cfg.AutoUpdate = a.resolveAutoUpdate(flags, fileCfg.AutoUpdate)
	if v, ok := parseStrictBool(fileCfg.UserInstructions); ok {
		cfg.UserInstructions = v
	}
	cfg.BackendRaw, cfg.BackendSource = chooseBackendSetting(flags.backend, os.Getenv("BMCP_BACKEND"), fileCfg.Backend)
	cfg.SSODeviceCodeEnv = os.Getenv("BMCP_SSO_DEVICE_CODE")
	cfg.SSOFlowFile = fileCfg.SSOFlow
	if flags.auth == "" && fileCfg.Auth != "" {
		mode, err := parseAuthMode(fileCfg.Auth)
		if err != nil {
			return cfg, exists, fmt.Errorf("auth in config.toml: %w", err)
		}
		cfg.Auth, cfg.AuthSource = mode, authSourceFor("", mode)
	}
	cfg.SyncTTL = durationFromEnv("BMCP_SYNC_TTL", fileCfg.SyncTTL)
	cfg.ConnectTimeout = durationFromEnv("BMCP_CONNECT_TIMEOUT", fileCfg.ConnectTimeout)
	cfg.SyncTimeout = durationFromEnv("BMCP_SYNC_TIMEOUT", fileCfg.SyncTimeout)
	cfg.CallTimeout = durationFromEnv("BMCP_CALL_TIMEOUT", fileCfg.CallTimeout)
	if cfg.Service == "" {
		cfg.Service = "bedrock-agentcore"
	}
	if cfg.Region == "" {
		cfg.Region = inferRegion(cfg.URL)
	}
	return cfg, exists, nil
}

func (a *app) requireConfig(flags globalFlags) (effectiveConfig, bool, error) {
	cfg, exists, err := a.loadEffective(flags, false)
	if err != nil {
		return cfg, exists, err
	}
	if !exists {
		// A machine format is never interactive, for the reason cmdInit gives — but
		// the consequence here is sharper. cmdInit reports its own failures, so on an
		// unconfigured machine this path emitted cmdInit's error document and then
		// the caller's, and a machine invocation answers with exactly one.
		if a.isInteractive() && !cfg.NonInteractive && !flags.machine() {
			if code := a.cmdInit(flags, nil); code != 0 {
				return cfg, false, errors.New("first-run setup failed")
			}
			cfg, exists, err = a.loadEffective(flags, false)
			if err != nil {
				return cfg, exists, err
			}
		} else {
			return cfg, false, errors.New("BORIS MCP is not configured.\nRun interactively: bmcp init\nOr non-interactively: bmcp init --url <url>")
		}
	}
	if cfg.URL == "" {
		return cfg, exists, errors.New("BORIS MCP is not configured.\nRun interactively: bmcp init\nOr non-interactively: bmcp init --url <url>")
	}
	if err := validateURL(cfg.URL, flags.allowHTTP); err != nil {
		return cfg, exists, err
	}
	return cfg, exists, nil
}

func readConfig(path string) (configFile, error) {
	var cfg configFile
	var syncTTLSet, connectTimeoutSet, syncTimeoutSet, callTimeoutSet bool
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.Trim(strings.TrimSpace(parts[1]), `"`)
		switch key {
		case "url":
			cfg.URL = val
		case "aws_profile":
			cfg.AWSProfile = val
		case "region":
			cfg.Region = val
		case "service":
			cfg.Service = val
		case "auto_update":
			cfg.AutoUpdate = val
		case "backend":
			cfg.Backend = val
		case "sso_flow":
			cfg.SSOFlow = val
		case "user_instructions":
			cfg.UserInstructions = val
		case "auth":
			cfg.Auth = val
		case "sync_ttl":
			if d, err := time.ParseDuration(val); err == nil {
				cfg.SyncTTL = d
				syncTTLSet = true
			}
		case "connect_timeout":
			if d, err := time.ParseDuration(val); err == nil {
				cfg.ConnectTimeout = d
				connectTimeoutSet = true
			}
		case "sync_timeout":
			if d, err := time.ParseDuration(val); err == nil {
				cfg.SyncTimeout = d
				syncTimeoutSet = true
			}
		case "call_timeout":
			if d, err := time.ParseDuration(val); err == nil {
				cfg.CallTimeout = d
				callTimeoutSet = true
			}
		}
	}
	applyDefaultsWithPresence(&cfg, syncTTLSet, connectTimeoutSet, syncTimeoutSet, callTimeoutSet)
	return cfg, nil
}

func writeConfig(path string, cfg configFile) error {
	var b strings.Builder
	writeKV := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "%s = %q\n", k, v)
		}
	}
	writeKV("url", cfg.URL)
	writeKV("auth", cfg.Auth)
	writeKV("aws_profile", cfg.AWSProfile)
	writeKV("region", cfg.Region)
	writeKV("service", cfg.Service)
	// Deliberately only written when already present: an unset auto_update must
	// stay unset so the compiled-in default keeps applying.
	writeKV("auto_update", cfg.AutoUpdate)
	writeKV("backend", cfg.Backend)
	writeKV("sso_flow", cfg.SSOFlow)
	writeKV("user_instructions", cfg.UserInstructions)
	fmt.Fprintf(&b, "sync_ttl = %q\n", cfg.SyncTTL.String())
	fmt.Fprintf(&b, "connect_timeout = %q\n", cfg.ConnectTimeout.String())
	fmt.Fprintf(&b, "sync_timeout = %q\n", cfg.SyncTimeout.String())
	fmt.Fprintf(&b, "call_timeout = %q\n", cfg.CallTimeout.String())
	return writeFileAtomic(path, []byte(b.String()), 0o600)
}

// authSourceFor labels where the auth mode came from.
func authSourceFor(flagValue, fileValue string) string {
	switch {
	case flagValue != "":
		return "--auth"
	case fileValue != "":
		return "auth in config.toml"
	}
	return "default"
}

func applyDefaults(cfg *configFile) {
	applyDefaultsWithPresence(cfg, false, false, false, false)
}

func applyDefaultsWithPresence(cfg *configFile, syncTTLSet, connectTimeoutSet, syncTimeoutSet, callTimeoutSet bool) {
	if !syncTTLSet && cfg.SyncTTL == 0 {
		cfg.SyncTTL = defaultTTL
	}
	if !connectTimeoutSet && cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = defaultConnect
	}
	if !syncTimeoutSet && cfg.SyncTimeout == 0 {
		cfg.SyncTimeout = defaultSync
	}
	if !callTimeoutSet && cfg.CallTimeout == 0 {
		cfg.CallTimeout = defaultCall
	}
}

func validateURL(raw string, allowHTTP bool) error {
	if raw == "" {
		return errors.New("BORIS MCP URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid URL: %s", raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || allowHTTP) {
		return nil
	}
	return errors.New("https:// is required, except http://localhost and http://127.0.0.1")
}

func sanitizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func inferRegion(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	parts := strings.Split(u.Hostname(), ".")
	for i, part := range parts {
		if part == "amazonaws" && i > 0 {
			return parts[i-1]
		}
	}
	for _, part := range parts {
		if strings.HasPrefix(part, "us-") || strings.HasPrefix(part, "eu-") || strings.HasPrefix(part, "ap-") || strings.HasPrefix(part, "sa-") || strings.HasPrefix(part, "ca-") || strings.HasPrefix(part, "af-") || strings.HasPrefix(part, "me-") {
			return part
		}
	}
	return ""
}

// resolveProfile keeps the profile's provenance alongside its value, because
// firstNonEmpty threw away which source answered and that is the one thing
// credential resolution needs to know.
//
// AWS_DEFAULT_PROFILE is read here where the old chain ignored it. The SDK
// treats it as an alias of AWS_PROFILE (profileEnvKeys in env_config.go), so
// leaving it out meant a config-file profile was applied programmatically over
// a profile the operator had exported — the same inversion #58 is about, one
// variable along.
func resolveProfile(fileProfile string) (string, profileSource) {
	if v := os.Getenv("BMCP_PROFILE"); v != "" {
		return v, profileSourceBMCPEnv
	}
	if v := os.Getenv("AWS_PROFILE"); v != "" {
		return v, profileSourceAWSEnv
	}
	if v := os.Getenv("AWS_DEFAULT_PROFILE"); v != "" {
		return v, profileSourceAWSDefaultEnv
	}
	if fileProfile != "" {
		return fileProfile, profileSourceFile
	}
	return "", profileSourceNone
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func durationFromEnv(name string, fallback time.Duration) time.Duration {
	if v := os.Getenv(name); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return fallback
}

// parseStrictBool reports both the value and whether it was recognised, so a
// caller can tell "explicitly false" from "not a boolean at all".
func parseStrictBool(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}

func truthy(v string) bool {
	value, ok := parseStrictBool(v)
	return ok && value
}
