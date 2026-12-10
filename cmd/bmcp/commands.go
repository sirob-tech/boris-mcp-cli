package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

type command struct {
	names   []string
	rawArgs bool
	// autoUpdate marks the commands that may check for and apply an update.
	// Tool calls are deliberately excluded: they must never pay for a network
	// round trip, let alone a binary swap.
	autoUpdate bool
	// scope admits the flags belonging to this command alone — --check/--to/
	// --rollback for update, --deep for doctor. The zero value is
	// scopePostCommand, which is what every other command wants.
	scope flagScope
	run   func(*app, globalFlags, []string) int
}

// The auto-update hook hangs off this table rather than off the command
// functions themselves, which is what makes "tool calls never update" true.
// cmdInit is also reachable from requireConfig, so a first-run `bmcp list`
// would otherwise trigger an update through the first-run setup path; and
// cmdInit calls cmdSyncWithRefresh, so hooking that shared function would fire
// twice for every init. Dispatch is the only place that sees the difference.
var commands = []command{
	// The `-h`/`--help` aliases cover exactly one position that globalFlags.help
	// cannot: after `--`, where parseFlags stops interpreting flags and hands the
	// token on as a command name. Without them `bmcp -- --help` falls through to
	// cmdDynamic and is treated as an unknown *tool*, which costs a credential
	// load and a sync round trip before failing. Every other position is served
	// by the flag, because parseGlobalFlags rejects unknown `-`-prefixed tokens
	// before dispatch and so would never see these names.
	{names: []string{"help", "-h", "--help"}, rawArgs: true, run: (*app).cmdHelp},
	// The `--version`/`-V` aliases cover the same one position the help aliases
	// do: after `--`, where parseFlags stops interpreting flags and hands the token
	// on as a command name. Without them `bmcp -- --version` reaches cmdDynamic and
	// is answered with a suggestion to run `bmcp version` — which is what it
	// already said.
	{names: []string{"version", "--version", "-V"}, rawArgs: true, run: (*app).cmdVersion},
	{names: []string{"init"}, autoUpdate: true, run: (*app).cmdInit},
	{names: []string{"sync"}, autoUpdate: true, run: (*app).cmdSync},
	{names: []string{"doctor"}, autoUpdate: true, scope: scopeDoctor, run: (*app).cmdDoctor},
	// No `auth` alias. `tools` below earned its place through a transcript audit
	// that measured it as the commonest wrong first token; `auth` has no such
	// evidence, and an alias added on a hunch is one more name the catalog can
	// never use. The same trade as `tools`: this shadows the bare form of a remote
	// tool literally named `login` — resolveTool matches on the un-prefixed
	// display name, so it is the `bmcp login` spelling that is taken, while
	// `bmcp tools___login`, `bmcp call login` and `bmcp describe login` all still
	// reach it. No BORIS tool is plausibly named that.
	//
	// No autoUpdate either: see cmdLogin.
	{names: []string{"login"}, scope: scopeLogin, run: (*app).cmdLogin},
	// Shadows a remote tool named `clear` exactly as `login` does, and has no
	// autoUpdate for the same reason: it is part of recovering a login.
	{names: []string{"clear"}, scope: scopeClear, run: (*app).cmdClear},
	{names: []string{"update"}, scope: scopeUpdate, run: (*app).cmdUpdate},
	// `tools` is here because it is what agents typed. It was the single most
	// common wrong first token in the transcript audit, ahead of every
	// near-miss spelling a suggestion could have caught, and a suggestion still
	// costs the round trip an alias does not. It shadows a remote tool literally
	// named `tools`, which the namespace prefix (`tools___<name>`) makes an
	// implausible name for a tool inside it.
	{names: []string{"list", "ls", "tools"}, scope: scopeList, run: (*app).cmdList},
	{names: []string{"describe", "d"}, run: (*app).cmdDescribe},
	{names: []string{"call"}, run: (*app).cmdCall},
	// No autoUpdate: the process is long-lived, and a binary swap would land
	// underneath a live IDE connection.
	{names: []string{"serve"}, run: (*app).cmdServe},
	{names: []string{"install"}, rawArgs: true, run: (*app).cmdInstall},
}

func lookupCommand(name string) (command, bool) {
	for _, c := range commands {
		for _, n := range c.names {
			if n == name {
				return c, true
			}
		}
	}
	return command{}, false
}

// commandNames lists one spelling per command — names[0] — which is what keeps
// the flag-shaped aliases (`-h`, `--help`) and the single-letter ones (`d`) out
// of suggestions. Suggesting `bmcp -h` to someone who mistyped a command name
// would answer a question they did not ask.
func commandNames() []string {
	out := make([]string, 0, len(commands))
	for _, c := range commands {
		out = append(out, c.names[0])
	}
	return out
}

// nearestCommand answers with a command name only where the guess is a good one.
// Plain edit distance is not good enough here, and it fails in both directions.
//
// Command names are short, so `sync`, `init`, `call`, `list` and `login` become
// attractors that swallow any three-to-five character token: at a flat threshold
// of 3, `info` meant `init` and `cost` meant `list`. Both of those point at
// commands with side effects — `init` rewrites config, `sync` rewrites installed
// instruction files, and `login` opens a browser — so a confidently wrong
// suggestion can talk a caller into one.
//
// In the other direction, truncation costs one edit per dropped character, so the
// most natural abbreviations lost to unrelated short names: `desc` was answered
// with `help` while being an unambiguous prefix of `describe`, which already has
// `d` as an alias.
func nearestCommand(name string) string {
	// Prefix affinity first. A token that prefixes exactly one command is not a
	// guess at all, however many edits away it is. Aliases count and map back to
	// the canonical name, so `tool` resolves through `tools` to `list`.
	if prefixed := commandsWithPrefix(name); len(prefixed) == 1 {
		return prefixed[0]
	}
	// Then distance, scaled to the length of what it is matching against. One edit
	// on a five-letter command is already a fifth of it.
	//
	// The band was four until `login` joined the table. `logs` is two edits from
	// it — and `get_eks_logs` is a real tool in the catalog, so at the old band a
	// caller typing `logs` would have been answered with a command that opens a
	// browser. Widening to five costs the other five-letter command, `serve`, the
	// suggestions for `srv` and `sever`; `serv`, `server` and `sevre` still
	// resolve.
	//
	// Not a strict improvement, and the exception is worth knowing. Dropping
	// `serve` out of the eligible set lets a farther candidate win where it used
	// to: `stale` is distance 3 from both `serve` and `install`, so it answered
	// `serve` before and answers `install` now. Every token in that class is three
	// edits from two different commands and none of them is a plausible thing to
	// type at bmcp. Accepted on those grounds rather than on "adds nothing wrong",
	// which is not true.
	//
	// Adding `login` to the table also costs `l` its suggestion — it is now a
	// prefix of both `list` and `login`, so prefix affinity declines to guess. That
	// is the table entry's doing, not the band's.
	best, bestDist := "", 0
	for _, candidate := range commandNames() {
		limit := 3
		if len(candidate) <= 5 {
			limit = 1
		}
		d := editDistance(name, candidate)
		if d <= limit && (best == "" || d < bestDist) {
			best, bestDist = candidate, d
		}
	}
	return best
}

// commandsWithPrefix returns the canonical name of every command that name is a
// prefix of, by any of its spellings. An empty name prefixes everything and so
// identifies nothing.
func commandsWithPrefix(name string) []string {
	if name == "" {
		return nil
	}
	var out []string
	for _, c := range commands {
		for _, n := range c.names {
			if strings.HasPrefix(n, name) {
				out = append(out, c.names[0])
				break
			}
		}
	}
	return out
}

func (a *app) run(args []string) int {
	// Pinned here rather than in main() so that every path which actually runs
	// bmcp gets it, including the tests that build an app of their own — main()
	// is one unexecuted line, and a pin it forgot would be an untested hole that
	// only shows up as a silenced subprocess. Nil-checked so a caller that
	// deliberately pinned something else keeps it. See app.realStderr.
	if a.realStderr == nil {
		a.realStderr = os.Stderr
	}
	// And fd 0, for the same reason and with one more consequence: a missing pin
	// here leaves isInteractive() reading a /dev/null that answers yes. See
	// app.realStdin.
	if a.realStdin == nil {
		a.realStdin = os.Stdin
	}
	flags, rest, err := parseGlobalFlags(args)
	// Before the error check and before validation: parsing stops at the first
	// unknown flag, so a --format later on the line was never seen, and the
	// failure would otherwise be rendered in whichever format the mistake's
	// position happened to leave selected. See formatForReport.
	if !flags.formatSet {
		if f := formatForReport(args); f != "" {
			flags.format, flags.formatSet = f, true
		}
	}
	// Named before the global flags are validated, so that a failure raised there —
	// a bad --output, a bad --max-bytes, both of which the documented ordering puts
	// ahead of the command — still says which command it happened in. An
	// unrecognised name is a tool call, which is what dispatch will decide below.
	if len(rest) > 0 {
		if c, known := lookupCommand(rest[0]); known {
			flags.command = c.names[0]
		} else {
			flags.command = "call"
		}
	}
	if err != nil {
		return a.fail(flags, exitGeneric, "invalid_flags", err.Error())
	}
	// Validated here rather than in parseFlags: run() collapses every parse
	// error to exitGeneric, and an unsupported --output is a usage error. Checked
	// before the bare-usage path too, so a bad value never exits 0. rawArgs
	// commands still receive their own arguments unparsed, by design.
	if code, ok := a.validateOutputFlags(&flags); !ok {
		return code
	}
	// Checked after --output on purpose, so `bmcp --output bogus --help` still
	// reports the bad value rather than exiting 0 on the usage path.
	if flags.help {
		return a.cmdHelp(flags, nil)
	}
	// After help, so `bmcp --help --version` answers the broader question, and
	// before the bare-usage path, so `bmcp -V` is not answered with usage.
	if flags.version {
		// Only as the whole request. `bmcp --version <tool> --arg x` would otherwise
		// report the version and silently never call the tool, which is the same
		// trap that made the update flag `--to` rather than `--version`.
		if len(rest) > 0 {
			return a.fail(flags, exitValidation, "usage", fmt.Sprintf(
				"--version reports the installed version and takes no arguments; got %q.\nTo update to a specific version: bmcp update --to <version>", rest[0]))
		}
		return a.cmdVersion(flags, nil)
	}
	if len(rest) == 0 {
		// A machine format gets a failure document rather than usage prose. `--help`
		// is an explicit request for the human text and keeps it in every format, but
		// an empty command line is not a request — it is an invocation that did not
		// finish being built, and `bmcp --format json $ARGS | jq` with an empty $ARGS
		// otherwise exits 0 having written 2.8KB of English to the parser.
		if flags.machine() {
			return a.fail(flags, exitValidation, "usage", "bmcp needs a command.\nRun `bmcp --help` for the list, or `bmcp list` for the tool catalog.")
		}
		usage(a.stdout)
		return 0
	}
	name, cmdArgs := rest[0], rest[1:]
	c, known := lookupCommand(name)
	if known && !c.rawArgs {
		flags, cmdArgs, err = parsePostCommandFlags(flags, cmdArgs, c.scope)
		if err != nil {
			return a.fail(flags, exitGeneric, "invalid_flags", err.Error())
		}
		if code, ok := a.validateOutputFlags(&flags); !ok {
			return code
		}
		// Before maybeAutoUpdate below: asking a command for help must not cost a
		// network round trip, let alone a binary swap. There is no version check
		// here on purpose — parseFlags accepts --version in the global scope only,
		// so after a command name it is a flag error.
		if flags.help {
			return a.cmdHelp(flags, nil)
		}
	}
	if known {
		a.selectFormat(&flags)
		if c.autoUpdate {
			a.maybeAutoUpdate(flags)
		}
		return c.run(a, flags, cmdArgs)
	}
	// An unrecognised name is a tool call, so it answers in the format a tool call
	// answers in — and it is the one dispatch path with no table entry to read a
	// default from.
	flags.command = "call"
	a.selectFormat(&flags)
	return a.cmdDynamic(flags, name, cmdArgs)
}

// validateOutputFlags checks the two value-taking flags that describe the output
// rather than the work. Both are validated in run() rather than in parseFlags,
// which maps every error it raises to exitGeneric — a bad value for either is a
// usage error and exits 5.
func (a *app) validateOutputFlags(flags *globalFlags) (int, bool) {
	var err error
	// --format first: it is the one that decides how this very report is rendered,
	// so a bad --output alongside a good --format still answers in the contract.
	if flags.formatSet {
		if flags.format, err = normalizeContractFormat(flags.format); err != nil {
			return a.fail(*flags, exitValidation, "invalid_format", err.Error()), false
		}
	}
	if flags.outputSet {
		if flags.output, err = normalizeOutputFormat(flags.output); err != nil {
			return a.fail(*flags, exitValidation, "invalid_output", err.Error()), false
		}
	}
	if flags.maxBytesSet {
		if flags.maxBytes, err = parseMaxBytes(flags.maxBytesRaw); err != nil {
			return a.fail(*flags, exitValidation, "invalid_max_bytes", err.Error()), false
		}
	}
	return 0, true
}

// selectOutput resolves the format for the dispatched command and silences
// progress prose whenever that format is a machine one.
//
// Suppressing rather than redirecting is the point: stderr was already the prose
// channel, and agents merged it into stdout anyway to keep hold of errors. One
// line of prose in a merged NDJSON stream is an unparseable record, which is
// what the audit measured. --verbose puts the prose back for a human debugging a
// machine-mode invocation.
// There is no per-command default to resolve: --format always names a value, and
// validateOutputFlags has already rejected any spelling that does not.
func (a *app) selectFormat(flags *globalFlags) {
	// No --format means no contract: every command keeps its legacy output, and
	// nothing here is silenced. That is the whole compatibility story — a fleet of
	// self-updating binaries sees no change until a caller opts in by spelling
	// --format.
	if !flags.formatSet {
		return
	}
	a.machine = machineFormat(flags.format)
	a.quiet = a.machine && !flags.verbose
}

func (a *app) cmdInit(flags globalFlags, args []string) int {
	if len(args) != 0 {
		return a.fail(flags, exitValidation, "usage", "usage: bmcp init [--url <url>] [--auth oauth|sigv4] [--profile <profile>] [--backend <name>]")
	}
	cfg, exists, err := a.loadEffective(flags, false)
	if err != nil {
		return a.fail(flags, exitConfig, "config_invalid", err.Error())
	}
	if !exists {
		cfg = defaultEffective(flags)
	}

	// A machine format is never interactive. Asking a question through a channel
	// this invocation has promised to keep free of prose would block on an answer
	// to a prompt the caller cannot see.
	interactive := a.isInteractive() && !cfg.NonInteractive && !flags.machine()
	var reader *bufio.Reader
	fileCfg, _ := readConfig(cfg.ConfigPath)
	if interactive {
		reader = bufio.NewReader(a.stdin)
		fmt.Fprintf(a.stderr, "BORIS MCP URL")
		if cfg.URL != "" {
			fmt.Fprintf(a.stderr, " [%s]", sanitizeURL(cfg.URL))
		}
		fmt.Fprint(a.stderr, ": ")
		if line, err := reader.ReadString('\n'); err == nil {
			if v := strings.TrimSpace(line); v != "" {
				flags.url = v
				cfg.URL = v
			}
		}
	} else if !exists && flags.url == "" {
		return a.fail(flags, exitConfig, "not_configured", "BORIS MCP is not configured.\nRun interactively: bmcp init\nOr non-interactively: bmcp init --url <url>")
	}
	authMode := a.initAuthMode(flags, fileCfg)
	if interactive && authMode != authOAuth {
		fmt.Fprintf(a.stderr, "AWS profile (optional, blank uses AWS defaults)")
		if cfg.Profile != "" {
			fmt.Fprintf(a.stderr, " [%s]", cfg.Profile)
		}
		fmt.Fprint(a.stderr, ": ")
		if line, err := reader.ReadString('\n'); err == nil {
			if v := strings.TrimSpace(line); v != "" {
				flags.profile = v
				cfg.Profile, cfg.ProfileSource = v, profileSourcePrompt
			}
		}
	}
	fileCfg.Auth = authMode

	if flags.url != "" {
		fileCfg.URL = flags.url
	}
	if flags.profile != "" {
		fileCfg.AWSProfile = flags.profile
	}
	if flags.region != "" {
		fileCfg.Region = flags.region
	}
	if flags.service != "" {
		fileCfg.Service = flags.service
	}
	if flags.backend != "" {
		if _, err := parseBackendName(flags.backend); err != nil {
			return a.fail(flags, exitValidation, "invalid_backend", "--backend: "+err.Error())
		}
		fileCfg.Backend = flags.backend
	}
	if !exists {
		applyDefaults(&fileCfg)
	}
	if err := validateURL(fileCfg.URL, flags.allowHTTP); err != nil {
		return a.fail(flags, exitConfig, "url_invalid", err.Error())
	}
	if err := os.MkdirAll(cfg.Home, 0o700); err != nil {
		return a.fail(flags, exitConfig, "config_write_failed", err.Error())
	}
	oldURL := ""
	if exists {
		old, _ := readConfig(cfg.ConfigPath)
		oldURL = old.URL
	}
	if err := writeConfig(cfg.ConfigPath, fileCfg); err != nil {
		return a.fail(flags, exitConfig, "config_write_failed", err.Error())
	}
	fmt.Fprintf(a.prose(), "Saved config: %s\nRun `bmcp init` again to change it.\n", cfg.ConfigPath)
	if oldURL != "" && oldURL != fileCfg.URL {
		_ = os.Remove(cfg.ToolsPath)
	}
	// An OAuth gateway answers nothing until someone signs in, so an operator
	// at the wizard does that now; an unattended init's sync names `bmcp login`.
	if fileCfg.Auth == authOAuth && interactive {
		signIn, _, err := a.loadEffective(flags, false)
		if err != nil {
			return a.fail(flags, exitConfig, "config_invalid", err.Error())
		}
		ctx, cancel := context.WithTimeout(context.Background(), ssoLoginTimeout)
		_, err = a.oauthLogin(ctx, signIn)
		cancel()
		if err != nil {
			return a.fail(flags, exitAuth, "oauth_login_failed", fmt.Sprintf("the OAuth sign-in for %s failed: %v", sanitizeURL(fileCfg.URL), err))
		}
	}
	refreshInstructions := !interactive
	if code := a.cmdSyncWithRefresh(flags, refreshInstructions, false); code != 0 {
		return code
	}
	if interactive && reader != nil {
		a.promptInstallDetectedHarnesses(reader, flags)
	}
	if flags.machine() {
		if err := encodeMachineDoc(a.stdout, flags.contract(), initDoc{
			OK: true, Command: "init", ConfigPath: cfg.ConfigPath, URL: sanitizeURL(fileCfg.URL), Warnings: a.warnings,
		}); err != nil {
			return a.fail(flags, exitGeneric, "output_failed", err.Error())
		}
	}
	return 0
}

// initAuthMode is --auth when given; otherwise what an unsigned request to the
// gateway shows, probed when the URL is new or no mode is saved yet. An
// answer showing neither mode is saved as unset, which means SigV4.
func (a *app) initAuthMode(flags globalFlags, saved configFile) string {
	if flags.auth != "" {
		return flags.auth
	}
	target := firstNonEmpty(flags.url, saved.URL)
	if target == "" || validateURL(target, flags.allowHTTP) != nil {
		return saved.Auth
	}
	if saved.Auth != "" && target == saved.URL {
		return saved.Auth
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	probe, err := a.probeGateway(ctx, target)
	detail := ""
	if err != nil {
		detail = err.Error()
	} else if mode := probe.classify(); mode != "" {
		fmt.Fprintf(a.prose(), "The gateway takes %s.\n", authLabel(mode))
		return mode
	} else {
		detail = probe.describe()
	}
	a.warn("bmcp could not tell whether %s takes OAuth or AWS SigV4 (%s), so no auth mode was saved and calls use SigV4; pass --auth oauth or --auth sigv4 to bmcp init to choose", sanitizeURL(target), detail)
	return ""
}

func authLabel(mode string) string {
	if mode == authOAuth {
		return "OAuth sign-in"
	}
	return "AWS SigV4"
}

func (a *app) cmdHelp(flags globalFlags, args []string) int {
	usage(a.stdout)
	return 0
}

// hasHelpArg spots --help/-h in the argument list of a rawArgs command, which
// parseFlags never gets to inspect.
func hasHelpArg(args []string) bool {
	for _, arg := range args {
		if arg == "--help" || arg == "-h" {
			return true
		}
	}
	return false
}

func (a *app) cmdVersion(flags globalFlags, args []string) int {
	// version is rawArgs, so parseFlags never sees its arguments and cannot set
	// flags.help for it — same reason install handles these two tokens itself.
	if hasHelpArg(args) {
		usage(a.stdout)
		return 0
	}
	// Rejected rather than ignored. run() guards the flag form, but the command
	// aliases reach here with their arguments intact, so `bmcp -- --version doctor`
	// and `bmcp version garbage` would otherwise report the version and exit 0
	// having silently dropped what was actually asked for.
	if len(args) > 0 {
		return a.fail(flags, exitValidation, "usage", fmt.Sprintf(
			"bmcp version takes no arguments; got %q.\nTo update to a specific version: bmcp update --to <version>", args[0]))
	}
	// Without the update trail, "bmcp broke" reports after a self-update arrive
	// with no way to tell which version replaced which, or when.
	var updated *updatedFrom
	if path, err := a.resolveExecutable(); err == nil {
		if receipt, err := readInstallReceipt(path); err == nil && len(receipt.Updates) > 0 {
			last := receipt.Updates[len(receipt.Updates)-1]
			updated = &updatedFrom{From: last.From, To: last.To, At: last.At}
		}
	}
	if flags.machine() {
		if err := encodeMachineDoc(a.stdout, flags.contract(), versionDoc{
			OK: true, Command: "version", Version: version, Commit: buildCommit, Built: buildDate, Updated: updated,
		}); err != nil {
			return a.fail(flags, exitGeneric, "output_failed", err.Error())
		}
		return 0
	}
	fmt.Fprintf(a.stdout, "bmcp %s\ncommit: %s\nbuilt: %s\n", version, buildCommit, buildDate)
	if updated != nil {
		fmt.Fprintf(a.stdout, "updated: %s -> %s at %s\n", updated.From, updated.To, updated.At)
	}
	return 0
}

func (a *app) cmdSync(flags globalFlags, args []string) int {
	if len(args) != 0 {
		return a.fail(flags, exitValidation, "usage", "usage: bmcp sync")
	}
	return a.cmdSyncWithRefresh(flags, true, true)
}

// cmdLogin refreshes the AWS SSO session bmcp's own calls resolve through. It
// has its own budget (ssoLoginTimeout) because the implicit login cannot run
// under sync's or doctor's sixty seconds; see ssoCredentials.
//
// Not on the autoUpdate list: a binary swap underneath a recovery would put a
// download between the operator and the browser they are waiting for.
func (a *app) cmdLogin(flags globalFlags, args []string) int {
	if len(args) != 0 {
		return a.fail(flags, exitValidation, "usage", "usage: bmcp login [--device-code]")
	}
	invocation := loginInvocation(flags)
	// Ahead of anything that reads config or disk: this refusal is about the
	// invocation's own output contract, and it must not depend on whether the
	// machine it runs on happens to be configured.
	//
	// interactive_login_required, never auth_failure, and the difference is a
	// loop. The generated instructions tell an agent to run this command when a
	// bmcp message names it; a refusal wearing the name agents react to would have
	// them run it again, in the same format, indefinitely. It still exits 3, so
	// the loop guard is the name alone.
	//
	// --format human is not gated, which is why the message names the two machine
	// formats rather than the flag. The legacy --json is gated alongside them: it
	// is not the contract, but its callers parse what bmcp writes just the same,
	// and a login would block and then write English into it.
	if flags.machine() || flags.legacyJSON() {
		return a.fail(flags, exitAuth, "interactive_login_required", fmt.Sprintf(
			"bmcp login opens a browser and blocks until the login is approved, so it is not available under --format json, --format ndjson or --json. Run it in a human format: %s", invocation))
	}
	cfg, _, err := a.loadEffective(flags, false)
	if err != nil {
		return a.fail(flags, exitConfig, "config_invalid", err.Error())
	}
	// Its own message, naming its own escape, and never repeating the command
	// above. --non-interactive and BMCP_NON_INTERACTIVE are OR'd together and
	// there is no --interactive to clear either, so "run bmcp login" would be
	// advice this very invocation has just proved cannot work.
	if cfg.NonInteractive {
		return a.fail(flags, exitAuth, "interactive_login_required",
			"bmcp login opens a browser and blocks until the login is approved, and this invocation disabled prompts and SSO login: --non-interactive, or BMCP_NON_INTERACTIVE in the environment. No flag clears it — drop --non-interactive, or unset BMCP_NON_INTERACTIVE, and log in from a session where a browser can open.")
	}
	// And no a.isInteractive() gate, which is the one refusal this command
	// deliberately does not make. The implicit branch in awsCredentials has one
	// because it is deciding whether to *interrupt* somebody's tool call with a
	// browser; here the browser is the entire request. bmcp opens it
	// through the desktop's own handler and needs no controlling terminal, so a
	// tty test would refuse the primary case this command exists for — an agent
	// spawning `bmcp login` with stdin from /dev/null while its operator approves
	// in a window that is already open. cfg.NonInteractive is how a caller says
	// nobody is there to approve, and it is honoured above.

	// An OAuth gateway signs in through its own authorization server.
	if cfg.oauth() {
		return a.cmdLoginOAuth(flags, cfg)
	}
	// The budget bmcp's own login gets, rather than whatever a caller's command
	// happened to leave. See ssoLoginTimeout.
	ctx, cancel := context.WithTimeout(context.Background(), ssoLoginTimeout)
	defer cancel()
	// The profile a call would resolve through natively, so --profile and
	// BMCP_PROFILE win, an ambient profile yields to environment credentials,
	// and an SSO "default" counts when nothing is named.
	profile := a.ssoProfileFor(ctx, cfg)
	// The shared config is read before the SSO predicate, so that a profile which
	// cannot be parsed is reported as what it is. profileUsesSSO answers false for
	// an unreadable profile on purpose — everywhere it is used, the SDK failure
	// that made it unreadable is already the error being reported. This command
	// has no such preceding failure, so without this the SDK's precise account
	// ("failed to find SSO session section, corp") would be replaced by advice to
	// name an SSO profile, which is what the caller just did.
	if profile != "" {
		if _, err := sharedConfigProfile(ctx, profile); err != nil {
			return a.fail(flags, exitConfig, "profile_invalid", fmt.Sprintf(
				"AWS profile %s could not be read, so bmcp cannot tell whether it uses SSO: %v", profile, err))
		}
	}
	if profile == "" || !profileUsesSSO(ctx, profile) {
		return a.fail(flags, exitAuth, "not_sso_profile", fmt.Sprintf(
			"bmcp login refreshes an AWS SSO session, and this invocation resolves credentials from %s, which is not one.\nName an SSO profile for the login: %s", a.describeCredentialSource(cfg), ssoLoginCommand(cfg, "<name>", resolvedBackend{})))
	}
	// Idempotent: a valid stored token, or one a refresh renews, opens nothing,
	// so an agent told to run bmcp login does not get a browser on every failure
	// that reached it, including the ones a login cannot fix.
	res, err := a.ssoLogin(ctx, cfg, profile, flags.loginDeviceCode)
	if err != nil {
		// sso_login_failed rather than auth_failure, for the reason the refusals
		// above give: this command's own failures must never wear the name that
		// sends an agent back to this command.
		name := "sso_login_failed"
		var locked *storeLockedError
		if errors.As(err, &locked) {
			name = errNameStoreLocked
		}
		return a.fail(flags, exitAuth, name, fmt.Sprintf(
			"the AWS SSO login for profile %s failed: %v", profile, err))
	}
	switch {
	case res.AlreadyValid && res.RefreshErr != nil:
		fmt.Fprintf(a.stdout, "The AWS SSO session for %s is still valid, until %s, so no browser login was started, but refreshing it failed: %v\n", profile, formatExpiry(res.ExpiresAt), res.RefreshErr)
	case res.AlreadyValid:
		fmt.Fprintf(a.stdout, "The AWS SSO session for %s is already valid, until %s. Nothing to do.\n", profile, formatExpiry(res.ExpiresAt))
	case res.Refreshed:
		fmt.Fprintf(a.stdout, "Refreshed the AWS SSO session for profile %s. The session is valid until %s.\n", profile, formatExpiry(res.ExpiresAt))
	default:
		fmt.Fprintf(a.stdout, "Logged in to AWS SSO for profile %s. The session is valid until %s.\n", profile, formatExpiry(res.ExpiresAt))
	}
	refresh := "yes"
	if !res.Refreshable {
		refresh = "no, so a browser login is needed again when it expires"
	}
	fmt.Fprintf(a.stdout, "Stored in the %s credential store; refreshable: %s.\n", backendLabel(res.Backend.Name), refresh)
	return 0
}

// cmdLoginOAuth is `bmcp login` when the gateway takes OAuth: idempotent like
// the SSO login, and its failures never named auth_failure for the same reason.
func (a *app) cmdLoginOAuth(flags globalFlags, cfg effectiveConfig) int {
	if flags.loginDeviceCode {
		return a.fail(flags, exitValidation, "usage", "--device-code is for AWS SSO logins; the OAuth sign-in always returns to this machine's browser")
	}
	if cfg.URL == "" {
		return a.fail(flags, exitConfig, "not_configured", "BORIS MCP is not configured.\nRun interactively: bmcp init\nOr non-interactively: bmcp init --url <url>")
	}
	if err := validateURL(cfg.URL, flags.allowHTTP); err != nil {
		return a.fail(flags, exitConfig, "url_invalid", err.Error())
	}
	ctx, cancel := context.WithTimeout(context.Background(), ssoLoginTimeout)
	defer cancel()
	res, err := a.oauthLogin(ctx, cfg)
	if err != nil {
		name := "oauth_login_failed"
		var locked *storeLockedError
		if errors.As(err, &locked) {
			name = errNameStoreLocked
		}
		return a.fail(flags, exitAuth, name, fmt.Sprintf("the OAuth sign-in for %s failed: %v", sanitizeURL(cfg.URL), err))
	}
	target := sanitizeURL(cfg.URL)
	switch {
	case res.AlreadyValid:
		fmt.Fprintf(a.stdout, "The OAuth sign-in for %s is already valid, until %s. Nothing to do.\n", target, formatExpiry(res.ExpiresAt))
	case res.Refreshed:
		fmt.Fprintf(a.stdout, "Refreshed the OAuth sign-in for %s. The access token is valid until %s.\n", target, formatExpiry(res.ExpiresAt))
	default:
		fmt.Fprintf(a.stdout, "Signed in to %s through %s. The access token is valid until %s.\n", target, res.Issuer, formatExpiry(res.ExpiresAt))
	}
	refresh := "yes"
	if !res.Refreshable {
		refresh = "no, so a browser sign-in is needed again when it expires"
	}
	fmt.Fprintf(a.stdout, "Stored in the %s credential store; refreshable: %s.\n", backendLabel(res.Backend.Name), refresh)
	return 0
}

// backendLabel names a store, flagging the one that keeps tokens in plaintext.
func backendLabel(name backendName) string {
	if name == backendAWSCLICache {
		return string(name) + " (plaintext)"
	}
	return string(name)
}

// cmdClear deletes stored SSO sessions locally; nothing is revoked
// server-side. It never waits for a browser login: one in flight is marked so
// its result is discarded rather than saved.
func (a *app) cmdClear(flags globalFlags, args []string) int {
	if len(args) != 0 {
		return a.fail(flags, exitValidation, "usage", "usage: bmcp clear [--all]")
	}
	cfg, _, err := a.loadEffective(flags, false)
	if err != nil {
		return a.fail(flags, exitConfig, "config_invalid", err.Error())
	}
	// The implicit-login gate: only a human-format interactive run may show a
	// store prompt.
	allowUI := !flags.machine() && !flags.legacyJSON() && !cfg.NonInteractive && a.isInteractive()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var out ssoClearOutcome
	profile := ""
	oauthMode := !flags.clearAll && cfg.oauth()
	if flags.clearAll {
		out, err = a.ssoClearAll(ctx, cfg, allowUI)
	} else if oauthMode {
		if cfg.URL == "" {
			return a.fail(flags, exitConfig, "not_configured", "BORIS MCP is not configured, so there is no OAuth sign-in to clear; bmcp clear --all clears every stored item")
		}
		out, err = a.oauthClear(ctx, cfg, allowUI)
	} else {
		profile = a.ssoProfileFor(ctx, cfg)
		if profile != "" {
			if _, perr := sharedConfigProfile(ctx, profile); perr != nil {
				return a.fail(flags, exitConfig, "profile_invalid", fmt.Sprintf(
					"AWS profile %s could not be read, so bmcp cannot tell which SSO session to clear: %v", profile, perr))
			}
		}
		if profile == "" || !profileUsesSSO(ctx, profile) {
			return a.fail(flags, exitValidation, "not_sso_profile", fmt.Sprintf(
				"bmcp clear removes a stored AWS SSO session, and this invocation resolves credentials from %s, which is not one.\nName an SSO profile: bmcp %s--profile <name> clear, or clear every session: bmcp clear --all", a.describeCredentialSource(cfg), authFlag(cfg)))
		}
		out, err = a.ssoClear(ctx, cfg, profile, allowUI)
	}
	if err != nil {
		var locked *storeLockedError
		if errors.As(err, &locked) {
			login := ssoLoginCommand(cfg, profile, out.Backend)
			if oauthMode {
				login = oauthLoginCommand(cfg, out.Backend)
			}
			return a.fail(flags, exitAuth, errNameStoreLocked, fmt.Sprintf("bmcp clear could not open the credential store. %s (%s store: %s)",
				locked.Remedy(login), locked.Backend, locked.Reason))
		}
		return a.fail(flags, exitGeneric, "clear_failed", fmt.Sprintf("bmcp clear failed on the %s credential store: %v", out.Backend.Name, err))
	}
	loggedOutCLI := out.SharedWithAWSCLI && len(out.Sessions) > 0
	if flags.machine() {
		// Under --all only aws-cli-cache deletes per session; other stores
		// drop every bmcp item whatever the AWS config names.
		sessions := out.Sessions
		if sessions == nil || (flags.clearAll && !out.SharedWithAWSCLI) {
			sessions = []string{}
		}
		if err := encodeMachineDoc(a.stdout, flags.contract(), clearDoc{
			OK: true, Command: "clear", All: flags.clearAll, Backend: string(out.Backend.Name),
			Sessions: sessions, LoggedOutAWSCLI: loggedOutCLI,
		}); err != nil {
			return a.fail(flags, exitGeneric, "output_failed", err.Error())
		}
		return 0
	}
	store := backendLabel(out.Backend.Name)
	switch {
	case oauthMode:
		fmt.Fprintf(a.stdout, "Cleared the OAuth sign-in for %s from the %s credential store.\n", strings.Join(out.Sessions, ", "), store)
	case !flags.clearAll:
		fmt.Fprintf(a.stdout, "Cleared AWS SSO session %s (profile %s) from the %s credential store: its token, client registration and cached role credentials.\n",
			strings.Join(out.Sessions, ", "), profile, store)
	case out.SharedWithAWSCLI:
		fmt.Fprintf(a.stdout, "Cleared bmcp's cached role credentials, and the %s token files of every SSO session in your AWS config", store)
		if len(out.Sessions) > 0 {
			fmt.Fprintf(a.stdout, ": %s", strings.Join(out.Sessions, ", "))
		}
		fmt.Fprintln(a.stdout, ".")
	default:
		fmt.Fprintf(a.stdout, "Cleared every bmcp item from the %s credential store, including OAuth sign-ins, and bmcp's cached role credentials.\n", store)
	}
	if loggedOutCLI {
		fmt.Fprintln(a.stdout, "The AWS CLI reads the same aws-cli-cache token files, so this also logs the AWS CLI out of those sessions.")
	}
	return 0
}

// loginInvocation renders the command that would run this login, carrying
// --url, --auth and --profile when they were named for the invocation: the
// first two decide whether login refreshes an OAuth sign-in or an SSO session.
//
// A bare `bmcp login` in a refusal aimed at a caller who passed --profile prod
// would send them to log into whatever config.toml names instead — the same
// defect the remedy text in awsauth.go spells the profile out to avoid.
//
// BMCP_PROFILE counts too, and is read from the environment directly rather than
// from an effectiveConfig: this is used by the refusal that deliberately runs
// ahead of any config load, and the variable is the other half of
// "named for this invocation" (see profileSource.namedForThisInvocation). A
// caller who exported it and then reads a bare `bmcp login` back would be sent
// to a different profile the moment they ran it from a shell that did not carry
// the variable. The flag wins, as it does everywhere else.
func loginInvocation(flags globalFlags) string {
	profile := flags.profile
	if profile == "" {
		profile = strings.TrimSpace(os.Getenv("BMCP_PROFILE"))
	}
	cmd := "bmcp"
	if flags.url != "" {
		cmd += " --url " + flags.url
	}
	if flags.auth != "" {
		cmd += " --auth " + flags.auth
	}
	if profile != "" {
		cmd += " --profile " + profile
	}
	return cmd + " login"
}

// authFlag is the --auth a remedy repeats, with its trailing space, when the
// flag chose the mode; otherwise the remedy resolves the mode the same way.
func authFlag(cfg effectiveConfig) string {
	if cfg.AuthSource != "--auth" {
		return ""
	}
	return "--auth " + cfg.Auth + " "
}

// report is false when init calls this, because the contract allows a machine
// invocation exactly one document on stdout and init emits its own. It is not a
// synonym for refreshInstructions: init refreshes in its non-interactive form
// and still reports as init.
func (a *app) cmdSyncWithRefresh(flags globalFlags, refreshInstructions, report bool) int {
	cfg, _, err := a.requireConfig(flags)
	if err != nil {
		return a.fail(flags, exitConfig, "not_configured", err.Error())
	}
	cache, err := a.syncTools(context.Background(), cfg)
	if err != nil {
		code := exitSync
		if isCredentialFailure(err) {
			code = exitAuth
		}
		return a.fail(flags, code, errorName(err), err.Error())
	}
	fmt.Fprintf(a.prose(), "Synced %d tools to %s\n", len(cache.Tools), cfg.ToolsPath)
	var instructions *refreshSummary
	if refreshInstructions {
		// True: a human typed `bmcp sync` in a directory they chose.
		summary := a.refreshInstructions(cache, cfg.UserInstructions, true)
		instructions = &summary
	}
	if report && flags.machine() {
		if err := encodeMachineDoc(a.stdout, flags.contract(), syncDoc{
			OK: true, Command: "sync", Count: len(cache.Tools), ToolsPath: cfg.ToolsPath, Instructions: instructions, Warnings: a.warnings,
		}); err != nil {
			return a.fail(flags, exitGeneric, "output_failed", err.Error())
		}
	}
	return 0
}

// refreshSummary is what a refresh did, in the form doctor --json reports. The
// exit code deliberately ignores a failed refresh, so without this a fleet
// watching `ok` would never learn that its agents are reading a months-stale
// tool list — which is issue #25 again, one layer up.
type refreshSummary struct {
	Refreshed int `json:"refreshed"`
	Failed    int `json:"failed"`
}

// refreshInstructions rewrites installed instruction files so the tool catalog
// they embed matches the one this run just fetched. Every caller has already
// synced, so the cache is the newest catalog available.
//
// Output goes through a.prose() and nothing here reaches an exit code. This runs inside
// doctor, and BORIS.md tells agents to read a failing doctor as "BORIS is
// broken" and stop using it — an unwritable ~/.claude is not that.
func (a *app) refreshInstructions(cache *toolCache, includeUser, includeProject bool) refreshSummary {
	var summary refreshSummary
	// Unresolved on purpose: the stable path the user invokes survives a package
	// manager moving the real file, which a symlink-resolved one does not.
	executable := ""
	fn := a.executable
	if fn == nil {
		fn = os.Executable
	}
	if path, err := fn(); err == nil {
		executable = path
	}
	for _, result := range refreshExistingInstructions(cache, includeUser, includeProject, executable) {
		for _, file := range result.Files {
			switch {
			case file.Path == "":
				summary.Failed++
			case file.Changed:
				summary.Refreshed++
			}
		}
		printRefreshResult(a.prose(), result)
	}
	return summary
}

// cmdList writes machine-readable records to stdout and everything else to
// stderr, which makes stdout a line-oriented stream: every line is one
// complete, parseable record on its own.
//
// ndjson stays a stream of bare records rather than becoming an enveloped
// document because that is what keeps it line-oriented: `grep` matches whole
// records, `while read -r line` handles them one at a time, and a consumer can
// parse incrementally instead of buffering the catalog. --format json is the
// enveloped form, and it is the one to reach for when completeness matters: it
// carries `count`, which a bare stream cannot report about itself.
func (a *app) cmdList(flags globalFlags, args []string) int {
	if len(args) != 0 {
		return a.fail(flags, exitValidation, "usage", "usage: bmcp list [--schemas] [--format human|json|ndjson]")
	}
	cfg, _, err := a.requireConfig(flags)
	if err != nil {
		return a.fail(flags, exitConfig, "not_configured", err.Error())
	}
	cache, err := a.cacheForCatalog(flags, cfg, true)
	if err != nil {
		return a.fail(flags, catalogFailure(err), errorName(err), err.Error())
	}
	stamp := ""
	if !cache.LastSync.IsZero() {
		stamp = cache.LastSync.UTC().Format(time.RFC3339)
	}
	if stamp == "" {
		fmt.Fprintf(a.prose(), "%d tools\n", len(cache.Tools))
	} else {
		fmt.Fprintf(a.prose(), "%d tools synced %s\n", len(cache.Tools), stamp)
	}
	// The legacy --output when no --format was given, and the contract when one
	// was. `list` is the only command that ever read --output, so it is the only
	// one carrying both — and `json` still means `ndjson` on that side, because
	// changing it there is exactly the silent break --format exists to avoid.
	format := flags.contract()
	if format == "" {
		// normalizeOutputFormat already collapsed `json` to `ndjson`, so this is
		// only ever ndjson or human.
		format = flags.output
	}
	switch format {
	case outputHuman:
		// --schemas in the human view is `describe` for every tool, which is what
		// the flag means in the machine view too. Rejecting the combination would
		// be a usage papercut for the one caller — a person — least able to guess
		// which half of it was wrong.
		if flags.listSchemas {
			err = renderToolListWithSchemas(a.stdout, cache.Tools)
		} else {
			err = renderToolList(a.stdout, cache.Tools)
		}
	case outputJSON:
		// Tools is never nil, so an empty catalog is `"tools":[]` rather than
		// `"tools":null` — a consumer ranging over it should not have to special-case
		// the empty case that this command exits 0 on.
		records := make([]toolRecord, 0, len(cache.Tools))
		for _, t := range cache.Tools {
			records = append(records, newToolRecord(t, stamp, flags.listSchemas))
		}
		err = encodeMachineDoc(a.stdout, format, listDoc{
			OK: true, Command: "list", Count: len(records), LastSync: stamp, Tools: records, Warnings: a.warnings,
		})
	default:
		err = writeToolRecords(a.stdout, cache.Tools, cache.LastSync, flags.listSchemas)
	}
	if err != nil {
		return a.fail(flags, exitGeneric, "output_failed", err.Error())
	}
	return 0
}

func (a *app) cmdDescribe(flags globalFlags, args []string) int {
	if len(args) != 1 {
		return a.fail(flags, exitValidation, "usage", "usage: bmcp describe <tool>")
	}
	cfg, _, err := a.requireConfig(flags)
	if err != nil {
		return a.fail(flags, exitConfig, "not_configured", err.Error())
	}
	cache, err := a.cacheForCatalog(flags, cfg, true)
	if err != nil {
		return a.fail(flags, catalogFailure(err), errorName(err), err.Error())
	}
	t, err := resolveTool(cache, args[0])
	if err != nil {
		return a.fail(flags, exitValidation, "tool_not_found", err.Error())
	}
	return a.describeTool(flags, t, cache)
}

// describeTool answers "what are this tool's inputs" in the selected format.
//
// Shared with cmdDynamic, which answers `bmcp <tool> --help` with the same
// document. That path used to print the human rendering whatever the format,
// so a machine caller asking a documented question got prose on stdout and no
// document at all.
func (a *app) describeTool(flags globalFlags, t tool, cache *toolCache) int {
	if !flags.machine() {
		t.Describe(a.stdout)
		return 0
	}
	stamp := ""
	if cache != nil && !cache.LastSync.IsZero() {
		stamp = cache.LastSync.UTC().Format(time.RFC3339)
	}
	// Schema always included. `describe` is the command asked when the caller is
	// about to write a payload, so the machine form withholding the schema would
	// leave it answering a question nobody asks it.
	if err := encodeMachineDoc(a.stdout, flags.contract(), describeDoc{
		OK: true, Command: "describe", Tool: newToolRecord(t, stamp, true), Warnings: a.warnings,
	}); err != nil {
		return a.fail(flags, exitGeneric, "output_failed", err.Error())
	}
	return 0
}

func (a *app) cmdCall(flags globalFlags, args []string) int {
	if len(args) < 1 || len(args) > 2 {
		return a.fail(flags, exitValidation, "usage", "usage: bmcp call <tool> ['{\"arg\":\"value\"}']")
	}
	payload := ""
	if len(args) == 2 {
		payload = args[1]
	}
	return a.runCall(flags, args[0], payload, true)
}

func (a *app) runCall(flags globalFlags, name string, payload string, readStdin bool) int {
	// First, before anything at all: this has to precede every line below that
	// can resolve credentials, because resolving them is what spawns a
	// credential_process helper, and the helper inherits fd 0 and would consume
	// the payload before bmcp ever reached the read. That ordering is #65 —
	// whether it happened depended only on whether the catalog was stale, which
	// is what made it intermittent.
	//
	// cacheForCatalog below is the obvious such line, but requireConfig is one
	// too: on an unconfigured interactive machine it runs the first-run wizard,
	// which syncs. That path is unreachable with a payload on the pipe — the
	// wizard needs a character device on fd 0 and shouldReadPayloadFromStdin
	// needs the absence of one — but the safety of this declaration should not
	// rest on two mode tests in different files happening to be complements, so
	// it goes above the call rather than after it.
	//
	// It depends on nothing the lines below produce: both operands are
	// parameters, and a.stdin is pinned in main().
	fromStdin := payload == "" && readStdin && shouldReadPayloadFromStdin(a.stdin)
	// Monotonic on principle rather than for a live caller: runCall is reached at
	// most once per process, and no path sets this before it. What the invariant
	// in retrieveCredentials actually needs is that the value is fixed before the
	// first retrieval, which the placement above is what guarantees.
	a.ownsStdin = a.ownsStdin || fromStdin
	cfg, _, err := a.requireConfig(flags)
	if err != nil {
		return a.fail(flags, exitConfig, "not_configured", err.Error())
	}
	oldCache, _ := readCache(cfg.ToolsPath)
	cache, err := a.cacheForCatalog(flags, cfg, false)
	if err != nil {
		code := exitSync
		if isAuthErr(err) {
			code = exitAuth
		}
		return a.fail(flags, code, errorName(err), err.Error())
	}
	t, err := resolveTool(cache, name)
	if err != nil {
		return a.fail(flags, exitSync, "tool_not_found", fmt.Sprintf("%s\nThe tool was not called.", err.Error()))
	}
	if oldCache != nil && cache.LastSync.After(oldCache.LastSync) {
		if oldTool, err := resolveTool(oldCache, name); err == nil {
			if newTool, ok := findTool(cache, oldTool.Name); ok && oldTool.SchemaHash != newTool.SchemaHash {
				return a.failSchemaChanged(flags, oldTool, newTool)
			}
		}
	}
	// The condition decided at the top of the function, not re-tested. Re-testing
	// would in fact give the same answer — a.stdin holds the *value* os.Stdin had
	// at startup and the sink reassigns the variable, not the field — but the
	// declaration above and this read must be the same decision by construction,
	// not by two evaluations that agree.
	if fromStdin {
		data, err := io.ReadAll(a.stdin)
		if err != nil {
			return a.fail(flags, exitValidation, "stdin_read_failed", err.Error())
		}
		payload = strings.TrimSpace(string(data))
	}
	if payload == "" {
		payload = "{}"
	}
	var input map[string]any
	if err := json.Unmarshal([]byte(payload), &input); err != nil {
		return a.fail(flags, exitValidation, "invalid_json", fmt.Sprintf("Invalid JSON payload: %v", err))
	}
	if err := t.Validate(input); err != nil {
		return a.fail(flags, exitValidation, "tool_validation_failed", err.Error())
	}
	// Asked for after Validate, which runs against the advertised schema and
	// does not declare the marker. Never under --raw: that flag exists to show
	// exactly what the server sent.
	askPicture := !flags.raw && wantsPicture(t.Name)
	if askPicture {
		input = withPictureRequest(input)
	}
	fmt.Fprintf(a.prose(), "Calling %s...\n", displayToolName(t.Name))
	result, err := a.callTool(context.Background(), cfg, t.Name, input)
	if err == nil && !flags.raw {
		result, err = toolPayload(result)
	}
	if err != nil {
		code := exitSync
		if isCredentialFailure(err) {
			code = exitAuth
		}
		if errors.Is(err, errUpstream) {
			code = exitUpstream
		}
		return a.fail(flags, code, errorName(err), err.Error())
	}
	if askPicture {
		result = takePicture(cfg.Home, result)
	}
	if flags.machine() {
		// --pretty is not consulted here. The json document is already indented and
		// the ndjson one must stay on one line, so honouring it could only corrupt
		// the format the caller explicitly selected.
		if err := encodeMachineDoc(a.stdout, flags.contract(), newCallDoc(t.Name, result, flags.maxBytes, a.warnings)); err != nil {
			return a.fail(flags, exitGeneric, "output_failed", err.Error())
		}
		return 0
	}
	if flags.pretty {
		var pretty bytes.Buffer
		if json.Indent(&pretty, result, "", "  ") == nil {
			result = pretty.Bytes()
		}
	}
	// Truncation after --pretty, so --max-bytes caps what is actually written
	// rather than what would have been written before reformatting.
	full := len(result)
	result = truncateBytes(result, flags.maxBytes)
	// Checked, like every machine path checks encodeMachineDoc: a payload cut
	// short by a full disk must not exit 0, which is the rule cmdList already
	// follows for the catalog.
	if _, err := a.stdout.Write(result); err != nil {
		return a.fail(flags, exitGeneric, "output_failed", err.Error())
	}
	if len(result) == 0 || result[len(result)-1] != '\n' {
		fmt.Fprintln(a.stdout)
	}
	if len(result) != full {
		// The only signal a human format has for it. A clipped JSON payload does not
		// parse, and this line is the difference between that and a server that
		// returned something malformed.
		fmt.Fprintf(a.prose(), "Truncated to %d of %d bytes by --max-bytes; the payload above is incomplete.\n", len(result), full)
	}
	return 0
}

func (a *app) cmdDynamic(flags globalFlags, name string, args []string) int {
	// A mistyped command is answered from local state alone. Everything below can
	// load credentials, sync the catalog, and — through requireConfig on an
	// unconfigured interactive machine — run the whole first-run setup, none of
	// which a typo should cost, and the last of which turns a typo into a prompt.
	//
	// The bar for answering locally is that the answer cannot differ from the one
	// the normal path would give: either the catalog on disk is already the catalog
	// a tool call would use, or there is no config, so no sync could produce a
	// better one. Without that bar a stale cache made real tools unreachable — the
	// server grows tools, and any new one whose name reads like a typo would be
	// refused locally and never synced for.
	if near := nearestCommand(name); near != "" {
		cfg, configured, cfgErr := a.loadEffective(flags, false)
		disk, diskErr := readCache(cfg.ToolsPath)
		if cfgErr != nil || !configured || a.catalogIsFresh(cfg, disk, diskErr) {
			if _, err := resolveTool(disk, name); err != nil {
				var unknown *unknownToolError
				if errors.As(err, &unknown) {
					err = unknown.withCommand(near)
				}
				return a.fail(flags, exitValidation, "unknown_command", err.Error())
			}
		}
	}
	cfg, _, err := a.requireConfig(flags)
	if err != nil {
		return a.fail(flags, exitConfig, "not_configured", err.Error())
	}
	cache, err := a.cacheForCatalog(flags, cfg, true)
	if err != nil {
		return a.fail(flags, catalogFailure(err), errorName(err), err.Error())
	}
	t, err := resolveTool(cache, name)
	if err != nil {
		// Reached whenever the check above declined to answer locally: a stale or
		// absent catalog, or a name nowhere near a command. resolveTool speaks only
		// for the catalog, so the command table's answer is added here.
		var unknown *unknownToolError
		if errors.As(err, &unknown) {
			if near := nearestCommand(name); near != "" {
				err = unknown.withCommand(near)
			}
		}
		return a.fail(flags, exitValidation, "unknown_command", err.Error())
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		return a.describeTool(flags, t, cache)
	}
	input, err := t.ParseFlags(args)
	if err != nil {
		return a.fail(flags, exitValidation, "tool_validation_failed", err.Error())
	}
	body, _ := json.Marshal(input)
	return a.runCall(flags, t.Name, string(body), false)
}

// cmdDoctor answers "can this machine call BORIS right now".
//
// The generated instructions require it before the first BORIS call of every
// agent session, which makes it the latency and authentication gate on all BMCP
// usage. It used to load AWS credentials and sync the catalog every time: a
// 3.55s median and an 11s maximum in the audited sessions, and three outright
// failures where an expired SSO session met a sandbox that could not reach
// device authorization — a diagnostic command failing closed on work the first
// real tool call would have done anyway.
//
// So the routine answer now comes from local state alone, and the network half
// runs only when local state cannot give it: no cache, an unreadable one, one
// belonging to another server, or one past its TTL. `--deep` asks for it
// unconditionally, which is what to reach for when a call has already failed on
// auth or connectivity and the question is who is at fault.
//
// What this deliberately does not fix is #17. failSchemaChanged fires when a
// tool call observes LastSync advance, and the escalation above syncs on exactly
// the condition that would otherwise have made the tool call sync — a stale
// cache — so doctor still consumes the signal first and the guard still cannot
// fire in a session that ran doctor. Restoring it needs a baseline of what the
// agent last read, not of when the cache was last written.
func (a *app) cmdDoctor(flags globalFlags, args []string) int {
	if len(args) != 0 {
		return a.fail(flags, exitValidation, "usage", "usage: bmcp doctor [--deep]")
	}
	cfg, exists, err := a.loadEffective(flags, false)
	// Doctor never prompts, on any path: this closes the SSO browser login and
	// every store prompt, both of which are gated on isInteractive.
	a.interactive = func() bool { return false }
	checks := []map[string]any{}
	// nil when no refresh was attempted — no config, or no readable catalog to
	// render from — which is a different state from "attempted and wrote nothing".
	var instructions *refreshSummary
	deep := false
	add := func(name string, ok bool, msg string) {
		checks = append(checks, map[string]any{"name": name, "ok": ok, "message": msg})
		// Both the contract and the legacy --json answer with a document, so neither
		// prints the human rows.
		if flags.machine() || flags.legacyJSON() {
			return
		}
		state := "ok"
		if !ok {
			state = "fail"
		}
		fmt.Fprintf(a.stdout, "%-18s %s  %s\n", name, state, msg)
	}
	if err != nil {
		add("config", false, err.Error())
	} else if !exists {
		add("config", false, "missing")
	} else {
		add("config", true, cfg.ConfigPath)
		add("url", validateURL(cfg.URL, flags.allowHTTP) == nil, sanitizeURL(cfg.URL))
		// Which credentials a call would use, on every path including the routine
		// one. #58 was undiagnosable from the outside partly because nothing bmcp
		// printed said whether the configured profile or something ambient in the
		// environment was in play, so a machine quietly discarding its environment
		// credentials reported exactly what a healthy one did.
		//
		// Always ok, because it is a statement rather than a check:
		// describeCredentialSource reads the environment and the resolved config
		// and authenticates nothing, so it has nothing to fail at. That is also
		// what lets it run while the catalog is fresh, where the promise
		// BORIS.md makes is that doctor reaches neither AWS nor the server.
		//
		// The suffix is the whole of #66's second symptom. A row reading
		// `credentials  ok  AWS profile x` was read as a verdict on that profile by
		// every operator and every agent who met it, and it is not one — nothing
		// was contacted. Saying so at the row rather than inside
		// describeCredentialSource is the rule: that function answers *which*
		// credentials, so a fact about the credentials themselves goes inside it,
		// and a fact about what a particular row tested goes here. Unified "for
		// consistency" it would produce `(using AWS profile x — found, not
		// verified)` on every auth failure, which is nonsense on an error path.
		// Not "auth ...": the `auth` row is the deep path's verdict, and a row
		// sharing its first word would read as that verdict on the local path.
		add("gateway auth", true, fmt.Sprintf("%s (from %s)", cfg.Auth, cfg.AuthSource))
		var source string
		if cfg.oauth() {
			// The OAuth counterpart of the credentials and SSO store rows: local,
			// prompt-free, and a statement rather than a verdict.
			source = "an OAuth sign-in"
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			msg, ok := a.describeOAuthToken(ctx, cfg)
			cancel()
			add("oauth token", ok, msg)
		} else {
			source = a.describeCredentialSource(cfg)
			add("credentials", true, source+" — found, not verified")
			a.addSSOStoreRows(cfg, add)
		}
		disk, diskErr := readCache(cfg.ToolsPath)
		deep = flags.doctorDeep || !a.catalogIsFresh(cfg, disk, diskErr)
		if deep {
			// One attempt, classified — not a credential load followed by a sync.
			//
			// #66's filed symptom was `auth ok` sitting above a `remote` row that had
			// failed on HTTP 401, which is the most misleading pair doctor can print:
			// the operator is told their credentials are fine and the server is down,
			// when the server is up and rejecting them. It was structural rather than
			// a wording slip. `auth` came from loadCredentials, which answers
			// "credentials were retrieved" and can answer nothing else — no local
			// check knows whether a gateway will accept an identity — while `remote`
			// came from a later request that did know. Two sources, so they could
			// disagree.
			//
			// Deriving both rows from one syncTools makes the contradiction
			// unconstructible rather than merely unlikely, and it removes a second
			// defect on the way: doctor used to resolve credentials twice per deep
			// run, once here and once inside syncTools, because loadCredentials
			// caches nothing — so a credential_process profile ran its helper twice.
			synced, syncErr := a.syncTools(context.Background(), cfg)
			switch {
			case isAuthErr(syncErr):
				// Credentials never produced a signed request: resolution failed, or
				// SigV4 signing did. Not "never produced credentials" — signing runs
				// after retrieval succeeds, and both are bmcp's own failures, decided
				// before anything left the machine.
				msg := messageOrOK(syncErr)
				// Named, because a locked store is not an expired session and its
				// remedy differs; both still exit 1 here, never 3.
				if name := errorName(syncErr); name == errNameStoreLocked || name == errNameLoginInProgress {
					msg = name + ": " + msg
				}
				add("auth", false, msg)
			case isGatewayAuthRejection(syncErr):
				// The gateway saw a signed request and refused the identity in it. Both
				// rows fail, together, from the same fact — which is the pairing #66
				// asked for.
				add("auth", false, "credentials from "+source+", and the BORIS gateway rejected them")
				add("remote", false, messageOrOK(syncErr))
			default:
				// Everything else: success, a connection that never arrived, a 5xx, an
				// empty catalog refusal. `auth` claims only what it can support —
				// credentials were retrieved — and hands the verdict to the row that
				// earned it.
				//
				// Deliberately not "and signed something". This arm is also where a
				// failure that never reached the signer lands: newMCPClient returns a
				// plain error when no region can be inferred, and writeCache returns a
				// local disk error, both of which are reported here as a failing
				// `remote` row over a passing `auth` one. That is narrower than #66's
				// complaint — the row no longer claims the credentials are valid — but
				// it is the same shape, and it is the residue this design accepts
				// rather than a property it establishes.
				//
				// "the remote row", not "the row below". Nothing pins the order of
				// `checks`, so prose must not be the thing that depends on it.
				add("auth", true, "credentials retrieved from "+source+"; the remote row is what tests them")
				add("remote", syncErr == nil, messageOrOK(syncErr))
			}
			if syncErr == nil {
				add("tools", true, fmt.Sprintf("%d tools synced", len(synced.Tools)))
				// Both halves are load-bearing. Without the reassignment the `cache` row
				// below reports the state this run started in, a machine that just
				// rebuilt a missing catalog exits 1 having fixed its own complaint, and
				// refreshInstructions rewrites every agent instruction file from the
				// stale catalog.
				disk, diskErr = synced, nil
			}
		}
		// Reported last, and from the state this run ends in rather than the one it
		// started in. Emitting it before the escalation meant a machine whose cache
		// was missing was told "cache fail" and exited 1 having just successfully
		// rebuilt it — and BORIS.md tells agents to read a failing doctor as "BORIS
		// is broken" and stop using it.
		if diskErr != nil {
			add("cache", false, "missing or unreadable")
		} else {
			add("cache", true, a.cacheStatus(cfg, disk))
			// Refreshed from whatever catalog this run ended with, synced or not.
			//
			// The catalog in tools.json is not the catalog agents read. They read the
			// tool list embedded in the instruction files, and only `bmcp sync`
			// rewrote those — while BORIS.md tells agents to run `bmcp doctor`. So a
			// tool added, renamed or removed stayed invisible to every agent
			// indefinitely, and the names they did see could point at tools the
			// server no longer serves.
			//
			// Doing it on the local path too is what keeps that per-session cadence
			// after this command stopped syncing. It cannot carry a change the server
			// made — nothing local can — but it does carry every change that has
			// already reached this machine: a catalog some earlier tool call synced,
			// a template the last self-update changed, and a file whose previous
			// refresh failed. Those are most of what went stale, and they cost
			// nothing to fix. Server drift is bounded by sync_ttl instead of by the
			// session, which is the price of not authenticating every session.
			//
			// It is free to repeat because renderInstructionToolList is a pure
			// function of the catalog: an unchanged one renders byte-identical and
			// writeFileWithBackup declines to write it at all.
			//
			// User scope only. doctor runs unattended from whatever directory an
			// agent is working in, and a project-scope file is claimed by filename
			// alone — see refreshExistingInstructions.
			summary := a.refreshInstructions(disk, cfg.UserInstructions, false)
			instructions = &summary
		}
	}
	// The update state is reported outside `checks` on purpose. add() feeds
	// allChecksOK, which drives the exit code, so routing it through there
	// would let a GitHub outage make doctor exit 1 — and BORIS.md tells agents
	// to read a failing doctor as "BORIS is broken" and stop.
	st := a.update
	// The one update failure that must reach the exit code. A GitHub outage is
	// not a BORIS outage, but "the swap left no working binary at this path" is
	// not something to report as an informational row and exit 0 on.
	if st != nil && errors.Is(st.Err, errUpdateCorrupted) {
		add("update", false, st.Err.Error())
	}
	if flags.machine() || flags.legacyJSON() {
		// mode says which question was answered, because the two produce different
		// check sets and a consumer that finds no `auth` row should be able to tell
		// "not checked" from "checked and gone".
		payload := map[string]any{"ok": allChecksOK(checks), "checks": checks, "mode": doctorMode(deep)}
		if flags.machine() {
			// command and exit_code only under the contract. The legacy --json report
			// keeps the exact key set it has always had, because every consumer of it
			// takes the next release automatically.
			//
			// exit_code is here for the reason the failure document carries it: a
			// pipeline that replaced bmcp's status with its own leaves this the only
			// place the real one survives. Doctor is the command most often piped into
			// jq, and the one whose report is a success document even when ok is false.
			code := 0
			if !allChecksOK(checks) {
				code = exitGeneric
			}
			payload["command"], payload["exit_code"] = "doctor", code
		}
		if st != nil {
			payload["update"] = st.updateJSON()
		}
		if instructions != nil {
			payload["instructions"] = instructions
		}
		// stdout, like every other success document. This one used to share stderr
		// with syncTools' "Syncing tools...", so the stream was not a parseable JSON
		// document and every consumer had to scan for the first `{`; under the
		// contract prose is suppressed outright, so neither stream needs scanning.
		//
		if format := flags.contract(); format != "" {
			if err := encodeMachineDoc(a.stdout, format, payload); err != nil {
				return a.fail(flags, exitGeneric, "output_failed", err.Error())
			}
		} else {
			// json.MarshalIndent, not encodeMachineDoc: the legacy report has always
			// been HTML-escaped, and encodeMachineDoc turns that off. A config path
			// containing & would otherwise come back with different bytes than the
			// release before it, which is exactly what freezing this path forbids.
			out, _ := json.MarshalIndent(payload, "", "  ")
			fmt.Fprintln(a.stdout, string(out))
		}
	} else if st != nil {
		fmt.Fprintf(a.stdout, "%-18s %s  %s\n", "version", "ok", a.updateSummary(st))
	}
	if !allChecksOK(checks) {
		return exitGeneric
	}
	return 0
}

// addSSOStoreRows reports the SSO credential store without UI and without the
// network. Statements, like the credentials row: only a backend no SSO call
// could open fails.
func (a *app) addSSOStoreRows(cfg effectiveConfig, add func(string, bool, string)) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st := a.ssoStoreStatus(ctx, cfg)
	if st.Profile == "" {
		return
	}
	if st.OpenFailed {
		add("backend", false, fmt.Sprintf("credential store: %v", st.Err))
		return
	}
	add("backend", true, describeBackend(st.Backend))
	add("sso token", true, a.describeSSOToken(st))
	if st.LeftoverCLITokenPath != "" {
		add("aws cli token", true, fmt.Sprintf(
			"a plaintext AWS CLI token for session %s is at %s; bmcp does not read it with the %s backend, so delete it unless the AWS CLI still uses it",
			st.Session, st.LeftoverCLITokenPath, st.Backend.Name))
	}
}

func describeBackend(b resolvedBackend) string {
	var notes []string
	if b.Name == backendAWSCLICache {
		notes = append(notes, "plaintext")
	}
	if b.Auto {
		notes = append(notes, "auto")
	}
	if b.Source != backendSourceDefault {
		notes = append(notes, "from "+string(b.Source))
	}
	if len(notes) == 0 {
		return string(b.Name)
	}
	return fmt.Sprintf("%s (%s)", b.Name, strings.Join(notes, ", "))
}

func (a *app) describeSSOToken(st ssoStoreStatus) string {
	name := st.Backend.Name
	switch {
	case st.Locked != nil && st.Locked.Backend == backendFile:
		return "not inspected (file store needs BMCP_FILE_PASSPHRASE)"
	case st.Locked != nil:
		return fmt.Sprintf("not inspected (%s needs approval)", st.Locked.Backend)
	case st.Err != nil:
		return fmt.Sprintf("%s, unreadable: %v", name, st.Err)
	case !st.HasToken:
		return fmt.Sprintf("%s, readable, no token for session %s", name, st.Session)
	}
	refresh := "no"
	if st.Refreshable {
		refresh = "yes"
	}
	when := "expires"
	if !st.ExpiresAt.After(a.now()) {
		when = "expired"
	}
	return fmt.Sprintf("%s, readable, %s %s, refreshable: %s", name, when, formatExpiry(st.ExpiresAt), refresh)
}

func doctorMode(deep bool) string {
	if deep {
		return "deep"
	}
	return "local"
}

// cacheStatus describes the catalog on disk, and when it is not the one a tool
// call would use, why not. "age 200h" is not an answer on its own: whether that
// is stale depends on sync_ttl, and a cache can also be unusable at any age
// because it belongs to another server. Each branch mirrors one conjunct of
// catalogIsFresh, so a reader is never told to look at something that is fine.
func (a *app) cacheStatus(cfg effectiveConfig, cache *toolCache) string {
	msg := fmt.Sprintf("%d %s, age %s", len(cache.Tools), pluralize(len(cache.Tools), "tool"),
		a.now().Sub(cache.LastSync).Round(time.Second))
	switch {
	case cache.URL != cfg.URL:
		return msg + ", synced from a different URL"
	case cfg.SyncTTL == 0:
		return msg + ", sync_ttl is 0 so it is never reused"
	case a.now().Sub(cache.LastSync) > cfg.SyncTTL:
		return fmt.Sprintf("%s, older than sync_ttl %s", msg, cfg.SyncTTL)
	}
	return msg
}

func (a *app) updateSummary(st *updateState) string {
	switch {
	case st.Kind == installSource:
		return fmt.Sprintf("%s (built from source)", st.Current)
	case st.Applied:
		return fmt.Sprintf("updated %s -> %s, active next run", st.Current, st.Target)
	case st.Err != nil && st.Stage == updateStageApply:
		return fmt.Sprintf("%s (update failed: %v)", st.Current, st.Err)
	case st.Err != nil:
		return fmt.Sprintf("%s (update check failed: %v)", st.Current, st.Err)
	case !st.Checked:
		return st.Current
	case st.Available:
		return fmt.Sprintf("%s, %s available (run: %s)", st.Current, st.Target, st.Action)
	default:
		return fmt.Sprintf("%s (latest)", st.Current)
	}
}

func (a *app) cmdInstall(flags globalFlags, args []string) int {
	// Same reason as cmdVersion: install is rawArgs, so flags.help is never set
	// for it. Checked before the argument loop so that --help wins over any other
	// usage error in the same command line.
	if hasHelpArg(args) {
		usage(a.stdout)
		return 0
	}
	scope := "user"
	var harnesses []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--scope":
			if i+1 >= len(args) {
				return a.fail(flags, exitValidation, "usage", "--scope requires a value: user or project")
			}
			i++
			scope = args[i]
		case strings.HasPrefix(arg, "--scope="):
			scope = strings.TrimPrefix(arg, "--scope=")
		case strings.HasPrefix(arg, "-"):
			return a.fail(flags, exitValidation, "usage", "unknown install flag: "+arg)
		default:
			harnesses = append(harnesses, arg)
		}
	}
	if scope != "user" && scope != "project" {
		return a.fail(flags, exitValidation, "usage", "--scope must be user or project")
	}
	if len(harnesses) == 0 {
		return a.fail(flags, exitValidation, "usage", "usage: bmcp install <claude-code|codex|opencode|cursor|kiro|all> [--scope user|project]")
	}
	if len(harnesses) == 1 && harnesses[0] == "all" {
		harnesses = []string{"claude-code", "codex", "opencode", "cursor", "kiro"}
	}
	doc := installDoc{OK: true, Command: "install", Scope: scope, Harnesses: []harnessDoc{}, Files: []installedDoc{}}
	for _, harness := range harnesses {
		result, err := a.installHarnessWithCatalog(flags, harness, scope)
		if err != nil {
			return a.fail(flags, exitValidation, "install_failed", err.Error())
		}
		printInstallResult(a.prose(), result)
		doc.Harnesses = append(doc.Harnesses, harnessDoc{Harness: result.Harness, Scope: result.Scope})
		for _, file := range result.Files {
			// An empty path is how installHarness reports a file it could not write.
			// printInstallResult says so in prose and the exit code ignores it, so the
			// machine form has to carry it or a partial install reads as a whole one.
			doc.Files = append(doc.Files, installedDoc{
				Harness: result.Harness, Path: file.Path, Backup: file.Backup,
				Changed: file.Changed, Failed: file.Path == "",
			})
		}
	}
	if flags.machine() {
		doc.Warnings = a.warnings
		if err := encodeMachineDoc(a.stdout, flags.contract(), doc); err != nil {
			return a.fail(flags, exitGeneric, "output_failed", err.Error())
		}
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  bmcp init [--url <url>] [--auth oauth|sigv4] [--profile <profile>] [--backend <name>]
  bmcp install <claude-code|codex|opencode|cursor|kiro|all> [--scope user|project]
  bmcp sync
  bmcp doctor [--deep]
  bmcp login [--device-code]
  bmcp clear [--all]
  bmcp list|ls|tools [--schemas] [--format human|json|ndjson]
  bmcp describe|d <tool>
  bmcp call <tool> ['{"arg":"value"}']
  bmcp serve
  bmcp [--format json] [--max-bytes <n>] <exact_tool_name> --arg value
  bmcp update [--check] [--to <version>] [--rollback]
  bmcp version

Flags for bmcp login:
  (none)                       Refresh the AWS SSO session bmcp resolves through,
                               for the profile this invocation would use. Opens a
                               browser and blocks until the login is approved.
                               Exits 0 without opening anything when the stored
                               session is still valid or refreshes. Not available
                               under --format json, --format ndjson, --json or
                               --non-interactive
  --device-code                Approve with a code in a browser on any machine,
                               instead of a redirect to this one. The default
                               over SSH; also BMCP_SSO_DEVICE_CODE=1, or
                               sso_flow = "device-code" in config.toml
  With auth = "oauth", signs in to the gateway's authorization server instead:
  the browser returns to http://127.0.0.1:8789/callback

Flags for bmcp clear:
  (none)                       Delete the stored AWS SSO session for the profile
                               this invocation would use: token, client
                               registration and cached role credentials. Local
                               only; nothing is revoked
  --all                        Delete every bmcp item in the credential store and
                               all cached role credentials
  With auth = "oauth", (none) deletes the OAuth sign-in for the configured URL

Flags for bmcp serve:
  (none)                       Speak MCP over stdin and stdout, re-exporting the
                               remote catalog, until the client closes the pipe.
                               For an IDE's MCP server list, not for a terminal

Flags for bmcp list:
  --schemas                    Include each tool's input schema, so the catalog
                               and every schema arrive in one invocation

Flags for bmcp doctor:
  --deep                       Also check credentials, the server and the live
                               catalog. Without it doctor answers from local
                               state when the cached catalog is fresh

Flags for bmcp update:
  --check                      Report whether an update is available, apply nothing
  --to <version>               Update to this exact version, downgrading if needed
  --rollback                   Restore the binary the last update replaced

Global flags:
  --help, -h                   Show this help. As the only argument after a tool
                               name, shows that tool's schema instead
  --version, -V                Show the installed version, same as bmcp version.
                               Takes no arguments and no command
  --no-auto-update             Do not update automatically during this command
  --url, -u <url>              Override BORIS MCP URL
  --auth <oauth|sigv4>         How to authenticate to the gateway, overriding
                               auth in config.toml. bmcp init sets that key by
                               probing the URL; without it, SigV4
  --profile, -p <profile>      Use this AWS profile, ahead of any credentials
                               the environment carries
  --backend <name>             Credential store for SSO tokens and role
                               credentials: auto, keychain, secret-service,
                               file or aws-cli-cache (plaintext). Also
                               BMCP_BACKEND, or backend in config.toml
  --region <region>            Override SigV4 region
  --service <service>          Override SigV4 service
  --format <human|json|ndjson> Answer under the machine-output contract. json is
                               one document per invocation; ndjson is one object
                               per line (one tool record per line for list);
                               human is prose. stdout then carries that and
                               nothing else, progress prose is suppressed so
                               merging the streams stays safe, and no prompt is
                               ever shown. Without it every command keeps the
                               output it had before this flag existed
  --max-bytes <n>              Cap a tool result at n bytes. Under --format the
                               document reports the full size and marks itself
                               truncated, so reach for this rather than cutting
                               bmcp output to a fixed number of lines
  --pretty                     Pretty-print successful tool JSON. Not consulted
                               under --format, whose json is already indented
  --raw                        Emit raw MCP tool envelopes
  --non-interactive            Disable prompts and SSO login
  --verbose                    Emit diagnostics to stderr

Deprecated, superseded by --format wherever both are given:
  --output <ndjson|json|human> Format for bmcp list only (json means ndjson)
  --json                       Structured errors, and doctor's JSON report
`)
}

// fail is the one failure path. Every command routes through it, so the machine
// error shape is the same whatever went wrong and wherever it went wrong.
//
// stderr in every format, unlike the success documents. A shell expects errors
// there, and nothing is gained by moving them: prose is suppressed in a machine
// format, so a caller that merges the streams sees exactly one JSON document
// either way and reads `ok` to tell which it got.
func (a *app) fail(flags globalFlags, code int, name, msg string) int {
	return a.failDoc(flags, code, errorDoc{Command: flags.command, Error: name, Message: msg, ExitCode: code}, msg, nil)
}

// failDoc reports a failure carrying more than a message. prose is what the
// human format prints; doc is what the machine formats emit.
//
// Three renderings, because there are three callers to keep faith with. Under
// the contract it is the full document; under the legacy --json it is the shape
// that flag has always produced, unchanged to the byte; otherwise it is prose.
func (a *app) failDoc(flags globalFlags, code int, doc errorDoc, prose string, legacy map[string]any) int {
	switch {
	case flags.machine():
		// One line, whichever machine format was selected — the only place the
		// contract does not follow --format. A failure document is a thing to log
		// and grep, so `tail -1`, `read -r line` and `grep '^{'` all have to keep
		// working on it.
		if err := encodeMachineDoc(a.stderr, outputNDJSON, doc); err != nil {
			// Nothing left to report it with — the error channel is the thing that
			// failed. The exit code still carries the original failure.
			fmt.Fprintln(a.stderr, prose)
		}
	case flags.legacyJSON():
		// The legacy shape, deliberately not the new one: no command, no exit_code.
		// Anything added here would reach every existing --json caller on their next
		// automatic update, which is the whole reason the contract got a flag of its
		// own. legacy carries the one failure that always had a shape of its own.
		if legacy == nil {
			legacy = map[string]any{"ok": false, "error": doc.Error, "message": doc.Message}
		}
		out, _ := json.Marshal(legacy)
		fmt.Fprintln(a.stderr, string(out))
	default:
		fmt.Fprintln(a.stderr, prose)
	}
	return code
}

func (a *app) failSchemaChanged(flags globalFlags, oldTool, newTool tool) int {
	changes := oldTool.Diff(newTool)
	var prose strings.Builder
	fmt.Fprintf(&prose, "Tool schema changed: %s\n", newTool.Name)
	for _, c := range changes {
		fmt.Fprintf(&prose, "- %s\n", c["message"])
	}
	prose.WriteString("\nThe tool was not called. Retry with the updated arguments.")
	return a.failDoc(flags, exitSync, errorDoc{
		Command: flags.command,
		Error:   "tool_schema_changed",
		Message: prose.String(),
		// exitSync rather than the code the caller would infer: the refusal is a
		// catalog-state failure, and a caller that lost the exit status through a
		// pipeline reads it from here.
		ExitCode: exitSync,
		Tool:     newTool.Name,
		Changes:  changes,
	}, prose.String(), map[string]any{
		// Byte-for-byte what --json produced before the contract existed.
		"ok": false, "error": "tool_schema_changed", "tool": newTool.Name, "changes": changes,
	})
}

// shouldReadPayloadFromStdin reports whether a payload should be read from fd 0:
// something was redirected there, so it is not a terminal.
//
// Not the negation of isInteractive, although it looks like it and the two do
// answer opposite questions about the same mode bit. Both return false when Stat
// fails, which is deliberate on each side — no wizard and no stdin payload from a
// descriptor neither can describe — and rewriting either as `!` the other would
// turn a Stat failure on a `bmcp call` into an attempt to read it.
func shouldReadPayloadFromStdin(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return true
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice == 0
}

// catalogFailure is the exit code for a catalog that could not be obtained.
//
// `list` and `describe` used to report every such failure as exitSync /
// sync_failed, including a gateway rejection — so an agent whose credentials
// had been refused was told the sync had failed, and the three other commands
// that can meet the same 401 said auth_failure. The name now comes from the
// error like everywhere else; only the code needs deciding here, because a
// catalog failure that is not about credentials is still a sync failure.
func catalogFailure(err error) int {
	if isCredentialFailure(err) {
		return exitAuth
	}
	return exitSync
}

func messageOrOK(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

func allChecksOK(checks []map[string]any) bool {
	for _, c := range checks {
		if ok, _ := c["ok"].(bool); !ok {
			return false
		}
	}
	return len(checks) > 0
}
