package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/processcreds"
	"github.com/aws/smithy-go/logging"
)

func (a *app) loadCredentials(ctx context.Context, cfg effectiveConfig) (aws.Credentials, string, error) {
	if a.credentials != nil {
		return a.credentials(ctx, cfg)
	}
	return a.awsCredentials(ctx, cfg)
}

// sharedProfileFor decides whether cfg.Profile may be handed to the SDK as a
// programmatic shared-config profile, and names what outranked it when it may
// not be.
//
// The distinction is not cosmetic. aws-sdk-go-v2's resolveCredentialChain asks
// whether a profile was set *programmatically* — WithSharedConfigProfile and
// nothing else — and if one was, it resolves credentials from that profile and
// never reaches the branches that read the environment's own credentials at
// all. The SDK says as much above that switch: "When checking if a profile was
// specified programmatically we should only consider the 'other' configuration
// sources that have been provided. This ensures we correctly honor the expected
// credential hierarchy." A bare AWS_PROFILE deliberately does not trip that
// check, so environment credentials still outrank it — and bmcp passing every
// profile it resolved, from wherever it resolved it, is what inverted that (#58).
//
// So: a profile named for this invocation still wins, because naming one now is
// an instruction rather than a default, and because BMCP_PROFILE is a variable
// the SDK will never read on its own — yielding it would drop the request
// silently rather than fall through to anything. An ambient profile
// (AWS_PROFILE, or aws_profile in config.toml) yields to ambient credentials.
// When it does not yield, passing it programmatically resolves exactly as the
// SDK's own AWS_PROFILE handling would, because that is the branch the SDK
// takes once the environment carries no credentials of its own.
//
// One exception to the yielding, and it is the whole of #66's third symptom:
// environment credentials that have provably expired are treated as absent —
// unless the environment also carries a web identity token, see below — so the
// ambient profile wins after all. Without it those credentials are
// inescapable — the SDK never reads AWS_CREDENTIAL_EXPIRATION, so it sees
// static keys with CanExpire false, hands them to the signer, and the gateway
// rejects every request. No profile in config.toml can help, because the dead
// keys outrank it, and bmcp would report a healthy credential source while
// every call 401s.
//
// The bypass is not total, and is not meant to be. resolveCredsFromProfile
// still falls through to AWS_CONTAINER_CREDENTIALS_* and IMDS beneath the
// profile, and a profile carrying credential_source = Environment reads the
// very keys just demoted. Those are the profile's own fallbacks, which this
// function has never had an opinion about.
//
// demotedAt is the instant those credentials expired, and the zero time when no
// demotion happened. It exists because the demoted case and the no-credentials
// case both return (cfg.Profile, ""), so without it nothing downstream can tell
// "the profile won because the environment was empty" from "the profile won
// because the environment was dead" — and the second is the one the operator
// has to be told about, since it is bmcp departing from the documented order.
func (a *app) sharedProfileFor(cfg effectiveConfig) (profile, outrankedBy string, demotedAt time.Time) {
	if cfg.Profile == "" {
		return "", "", time.Time{}
	}
	if cfg.ProfileSource.namedForThisInvocation() {
		return cfg.Profile, "", time.Time{}
	}
	if source := envCredentialSource(); source != "" {
		// The demotion is withheld when the environment also carries a web identity
		// token, and that exception is the difference between a recovery and a
		// wrong identity. WithSharedConfigProfile does not remove the expired keys
		// from the chain, it steps over the SDK's *entire* environment tier — the
		// web identity arm included — so on an IRSA pod that also happens to carry
		// stale static keys, demoting would authenticate as whatever profile
		// config.toml names instead of as the pod's own role. That is a different
		// account, silently, on a path whose whole purpose is to be less
		// surprising.
		//
		// Withholding it leaves that population exactly where it is today: the SDK
		// resolves the dead static keys, the request is rejected, and the operator
		// gets the same 401 as before — no worse, and no new identity. Healing it
		// properly would mean unsetting the keys out of the process environment,
		// which is a far larger claim than this change is making.
		if expired := a.envCredentialsExpiredAt(); !expired.IsZero() && !envCarriesWebIdentity() {
			return cfg.Profile, "", expired
		}
		return "", source, time.Time{}
	}
	return cfg.Profile, "", time.Time{}
}

// ssoProfileFor is the profile whose SSO chain bmcp resolves natively: the one
// sharedProfileFor hands the SDK or, when none is named and the environment has
// no credentials, the SDK's own "default", if that one is SSO (decision 3).
func (a *app) ssoProfileFor(ctx context.Context, cfg effectiveConfig) string {
	profile, outrankedBy, _ := a.sharedProfileFor(cfg)
	if profile == "" && outrankedBy == "" && envCredentialSource() == "" && profileUsesSSO(ctx, "default") {
		return "default"
	}
	return profile
}

// envCarriesWebIdentity reports whether the environment names a web identity
// token file — the one other credential source resolveCredentialChain places
// above every profile, and therefore the one a demotion would step over.
//
// The token file alone, matching the SDK's own arm and envCredentialSource's
// reasoning above it: a half-injected IRSA setup missing AWS_ROLE_ARN must fail
// closed rather than quietly resolve as an ambient profile.
func envCarriesWebIdentity() bool {
	env, err := awsconfig.NewEnvConfig()
	return err == nil && env.WebIdentityTokenFilePath != ""
}

// envCredentialsExpiredAt reports when the environment's static credentials
// expired, or the zero time when it carries none, when they name no expiry, or
// when that expiry has not been reached.
//
// AWS_CREDENTIAL_EXPIRATION is what aws-vault and most credential wrappers
// stamp alongside the keys they inject, and it is the only local evidence that
// exists: aws-sdk-go-v2/config does not read the variable, so the credentials
// it builds report CanExpire false and Expired() is permanently false for them.
// Reading it here is therefore not duplicating an SDK check, it is supplying
// one the SDK does not make.
//
// Static keys only, tested through the SDK's own parser rather than by reading
// AWS_ACCESS_KEY_ID directly, so which variables count cannot drift from the
// fields the SDK tests. A web identity token file carries its own expiry inside
// the token and is refreshed by the provider that reads it, so there is nothing
// here to demote and nothing this variable would be describing.
//
// Three deliberate non-answers, all of which return the zero time:
//
//   - An unparseable value. It is evidence of a wrapper bmcp does not
//     understand, not evidence that credentials are dead, and treating it as an
//     expiry would demote working credentials on the strength of a typo.
//   - A future instant. Credentials that have not expired are simply
//     credentials.
//   - Bare static keys with no expiration at all. A long-lived IAM user key is
//     the ordinary case and must keep outranking a profile exactly as before.
//
// a.now rather than time.Now, because the demotion is a comparison against the
// clock and a test has to be able to sit on both sides of it.
func (a *app) envCredentialsExpiredAt() time.Time {
	env, err := awsconfig.NewEnvConfig()
	if err != nil || !env.Credentials.HasKeys() {
		return time.Time{}
	}
	raw := os.Getenv("AWS_CREDENTIAL_EXPIRATION")
	if raw == "" {
		return time.Time{}
	}
	at, err := time.Parse(time.RFC3339, raw)
	if err != nil || !at.Before(a.now()) {
		return time.Time{}
	}
	return at
}

// envCredentialSource names the credentials the environment carries that
// outrank a shared-config profile, or "" when it carries none.
//
// "Outrank a profile" is the whole content of this function, and it is a
// narrower question than "does the environment have credentials somewhere".
// Only two sources sit in resolveCredentialChain's *outer* switch, above the
// profile branch: static keys, and a web identity token. Those two bypass every
// profile. Everything else the environment can carry — AWS_CONTAINER_CREDENTIALS_*
// at resolve_credentials.go:182-188, and IMDS below them — lives *inside*
// resolveCredsFromProfile, beneath that profile's own static keys,
// credential_source, web identity, SSO and credential_process arms. Those are a
// profile's fallback, never its superior.
//
// Naming one of the inner sources here would be wrong twice over. The claim
// itself would be false, and acting on it would not even reach the source
// named: declining the profile hands resolution to the `default` profile, which
// the SDK reads whenever no profile is set — so bmcp would announce container
// credentials and then sign as an unrelated identity, or block on the
// link-local endpoint on a machine whose profile had been resolving instantly.
//
// The environment is read through the SDK's own parser rather than a hand-kept
// list of variable names, so which variables count cannot drift from the fields
// the SDK tests.
func envCredentialSource() string {
	env, err := awsconfig.NewEnvConfig()
	if err != nil {
		// LoadDefaultConfig builds the same EnvConfig and fails with the same
		// error, so the run reports the real cause either way.
		return ""
	}
	switch {
	case env.Credentials.HasKeys():
		// HasKeys wants both halves, so a stray AWS_ACCESS_KEY_ID on its own does
		// not cost the operator their profile.
		return "environment credentials (AWS_ACCESS_KEY_ID)"
	case env.WebIdentityTokenFilePath != "":
		// The token file alone, exactly as the SDK's arm tests it, and deliberately
		// not "the token file and AWS_ROLE_ARN". Requiring the pair looks safer —
		// it keeps a working profile where a half-injected IRSA setup would
		// otherwise fail — but it fails open: an IRSA deployment whose role ARN
		// went missing would silently authenticate as the ambient profile, which
		// may be an unrelated and more privileged identity, and the operator would
		// never learn that IRSA was broken. The SDK fails closed here with "role
		// ARN is not set", every other AWS tool on that machine does the same, and
		// a credential path is the wrong place to be more forgiving than that.
		return "web identity credentials (AWS_WEB_IDENTITY_TOKEN_FILE)"
	}
	return ""
}

// ambientProfileRegion is the region a declined profile would have supplied, or
// "" when something better already supplies one.
//
// Declining a profile for credential purposes must not also drop the region it
// carried for SigV4 purposes. The SDK does not have this problem with
// AWS_PROFILE — it goes on reading that variable for non-credential config
// whatever the credential chain does — but a config.toml profile is invisible
// to it, so withholding the profile withheld its region too. With no region
// left, bmcp either signed with the `default` profile's region or refused the
// call outright with "AWS region could not be inferred", on a machine that had
// been working.
//
// The ordering mirrors what the SDK does for a bare AWS_PROFILE: an explicit
// region and the environment's own both win, and this fills in beneath them and
// ahead of the `default` profile. Errors are ignored because a profile that
// cannot be read has no region to offer, and reporting that is the credential
// path's job rather than this one's.
func ambientProfileRegion(ctx context.Context, cfg effectiveConfig) string {
	if cfg.Region != "" {
		return ""
	}
	env, err := awsconfig.NewEnvConfig()
	if err != nil || env.Region != "" {
		return ""
	}
	shared, err := sharedConfigProfile(ctx, cfg.Profile)
	if err != nil {
		return ""
	}
	return shared.Region
}

// sharedConfigProfile parses the shared config and credentials files for one
// profile, and nothing more.
//
// A second LoadDefaultConfig would have been shorter, and would have read the
// file locations itself, but it is not free: a profile carrying
// `defaults_mode = auto` makes the SDK probe IMDS for the runtime region
// (resolveDefaultsModeOptions in resolve.go), and a container full URI with a
// hostname makes it resolve that host synchronously
// (resolveLocalHTTPCredProvider in resolve_credentials.go). Either can block on
// the caller's context and spend the budget the real credential load is about
// to need. So the file locations are passed in instead, from the same
// EnvConfig the SDK would have consulted.
func sharedConfigProfile(ctx context.Context, profile string) (awsconfig.SharedConfig, error) {
	env, err := awsconfig.NewEnvConfig()
	if err != nil {
		return awsconfig.SharedConfig{}, err
	}
	files, credFiles := awsconfig.DefaultSharedConfigFiles, awsconfig.DefaultSharedCredentialsFiles
	if env.SharedConfigFile != "" {
		files = []string{env.SharedConfigFile}
	}
	if env.SharedCredentialsFile != "" {
		credFiles = []string{env.SharedCredentialsFile}
	}
	return awsconfig.LoadSharedConfigProfile(ctx, profile, func(o *awsconfig.LoadSharedConfigOptions) {
		o.ConfigFiles, o.CredentialsFiles = files, credFiles
	})
}

// describeCredentialSource says which credentials an invocation with this
// config will use. Local and free: it reads the environment and the resolved
// config, and authenticates nothing.
//
// It exists because #58's failure was as much about diagnosis as resolution.
// Nothing bmcp printed said which of the several possible credential sources
// was in play, so an operator whose environment credentials were being
// discarded had no way to see that from the outside.
func (a *app) describeCredentialSource(cfg effectiveConfig) string {
	profile, outrankedBy, demotedAt := a.sharedProfileFor(cfg)
	switch {
	case profile != "":
		// The expiry clause belongs here and not at the call site, so that every
		// message built from this function carries it: doctor's `credentials` row,
		// authFailure's "(using %s)", and the credential_process refusal. An
		// operator meeting a demotion for the first time meets it in whichever of
		// those they happen to hit.
		//
		// demotedAt is zero unless sharedProfileFor departed from the documented
		// order, which is exactly when this needs saying — and in particular it is
		// zero for a profile named with --profile or BMCP_PROFILE, where the
		// environment's expiry had no bearing on what resolved. Announcing it there
		// would be a fresh instance of the dishonesty this change exists to remove.
		return "AWS profile " + profile + profileOrigin(cfg.ProfileSource) + demotionClause(demotedAt)
	case outrankedBy != "":
		return outrankedBy + ", which outrank AWS profile " + cfg.Profile + profileOrigin(cfg.ProfileSource)
	}
	// No profile to report. Naming what the SDK's default chain will actually
	// pick still beats naming the chain.
	if source := envCredentialSource(); source != "" {
		// Expired here too, but with nothing to demote to: sharedProfileFor returned
		// at its first line, so these dead credentials are what the SDK will sign
		// with. Saying so is the only help available — the remedy is a fresh
		// `aws-vault exec`, or an aws_profile in config.toml for bmcp to fall back
		// on.
		if expired := a.envCredentialsExpiredAt(); !expired.IsZero() {
			return source + ", which expired at " + formatExpiry(expired)
		}
		return source
	}
	return "the default AWS credential chain"
}

// demotionClause names the expired environment credentials a profile was
// preferred over, or nothing when none were.
func demotionClause(demotedAt time.Time) string {
	if demotedAt.IsZero() {
		return ""
	}
	return ", after the credentials in the environment were passed over as expired at " + formatExpiry(demotedAt)
}

// formatExpiry renders an expiry the way every other instant bmcp prints is
// rendered: RFC 3339 in UTC, so a message read in a CI log and one read on a
// laptop name the same moment.
func formatExpiry(at time.Time) string {
	return at.UTC().Format(time.RFC3339)
}

// profileOrigin renders " from <source>", or nothing when the source is
// unknown. Nothing should reach it with a profile and no source, but a message
// trailing off after "from" would be a worse way to discover that than one
// which simply omits the clause.
func profileOrigin(source profileSource) string {
	if source == profileSourceNone {
		return ""
	}
	return " from " + string(source)
}

// ssoLoginBudget is the time an interactive login needs to be worth starting:
// not how long one takes, but the line below which starting one means
// arranging for it to be cut off half-finished, which is worse than declining
// and printing the command the operator can run themselves. It also decides
// whether a process may wait for another one's browser login.
const ssoLoginBudget = 3 * time.Minute

// deviceFlowFits reports whether the context leaves room for an interactive
// login — PKCE or device code — to complete.
//
// time.Until, deliberately, rather than the injectable a.now: the clock that
// cancels the login is the runtime's. An unbounded context fits by definition,
// though no production path supplies one.
func deviceFlowFits(ctx context.Context) bool {
	deadline, bounded := ctx.Deadline()
	return !bounded || time.Until(deadline) >= ssoLoginBudget
}

// ssoLoginTimeout bounds a login bmcp was *asked* for — `bmcp login` — as
// opposed to one it slips into the budget of some other command. It outlasts
// the ten minutes the browser wait itself allows (pkceSignInTimeout, the AWS
// CLI's figure), so the approval window is never cut short by the command
// that exists to finish it.
const ssoLoginTimeout = 11 * time.Minute

// sdkLogger is the SDK's logger on bmcp's prose channel rather than raw fd 2.
//
// The SDK builds its default logger from os.Stderr when the config loads and
// keeps that writer (config's resolveDefaultAWSConfig, smithy logging). Two
// problems with letting it: after retrieveCredentials latches a sink, a later
// load captures /dev/null and every SDK diagnostic for the rest of the run
// disappears — and on the other side, a raw fd 2 writer would put SDK prose on
// the stream a machine format promises carries one document and nothing else.
// a.prose() answers both: bmcp's own channel, and io.Discard under --format json.
func (a *app) sdkLogger() logging.Logger {
	return logging.NewStandardLogger(a.prose())
}

func (a *app) awsCredentials(ctx context.Context, cfg effectiveConfig) (aws.Credentials, string, error) {
	opts := []func(*awsconfig.LoadOptions) error{awsconfig.WithLogger(a.sdkLogger())}
	if cfg.Region != "" {
		opts = append(opts, awsconfig.WithRegion(cfg.Region))
	}
	// profile, not cfg.Profile, from here down. Every branch below that used to
	// read cfg.Profile was really asking "did this attempt resolve credentials
	// through a profile", and once an ambient profile can be outranked those two
	// questions have different answers.
	profile, outrankedBy, _ := a.sharedProfileFor(cfg)
	switch {
	case profile != "":
		opts = append(opts, awsconfig.WithSharedConfigProfile(profile))
	case outrankedBy != "":
		if region := ambientProfileRegion(ctx, cfg); region != "" {
			opts = append(opts, awsconfig.WithRegion(region))
		}
	}
	// A chain ending at an SSO leaf is bmcp's to resolve (decision 5): the SDK
	// only reads tokens from the AWS CLI's plaintext cache. The MFA refusal comes
	// first because LoadDefaultConfig would fail on mfa_serial with its own,
	// less useful, error.
	var chain *ssoChain
	var chainErr error
	if ssoProfile := a.ssoProfileFor(ctx, cfg); ssoProfile != "" {
		profile = ssoProfile
		chain, chainErr = resolveSSOChain(ctx, profile)
		if chain != nil {
			if err := chain.mfaRefusal(); err != nil {
				return aws.Credentials{}, "", authError{err}
			}
		}
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return aws.Credentials{}, "", authError{a.authFailure(cfg, err)}
	}
	if chainErr != nil {
		return aws.Credentials{}, "", authError{a.authFailure(cfg, chainErr)}
	}
	if chain != nil {
		return a.ssoCredentials(ctx, cfg, profile, *chain, awsCfg)
	}
	// Every other leaf — static keys, credential_process, web identity,
	// container, IMDS — resolves through the SDK exactly as before.
	creds, err := a.retrieveCredentials(ctx, cfg, awsCfg.Credentials)
	if err != nil {
		return aws.Credentials{}, "", authError{a.authFailure(cfg, err)}
	}
	return creds, awsCfg.Region, nil
}

// ssoCredentials resolves an SSO chain natively.
//
// The browser-login gate is the one the AWS CLI login had, now applying to any
// browser login and to store prompts alike (decision 12). a.machine: a machine
// format is never interactive, and must not block on a browser or put login
// prose on its stream. cfg.NonInteractive: the caller said nobody is there.
// a.isInteractive(): nobody typing at fd 0 means nobody to approve. And
// deviceFlowFits: a login started under a budget it cannot finish in is
// arranged to be destroyed part-way — the operator approves and the token is
// never saved. A tool call's ten-minute budget fits; sync's and doctor's sixty
// seconds do not, so those read the store without UI and name `bmcp login`.
func (a *app) ssoCredentials(ctx context.Context, cfg effectiveConfig, profile string, chain ssoChain, awsCfg aws.Config) (aws.Credentials, string, error) {
	gate := deviceFlowFits(ctx) && !cfg.NonInteractive && !a.machine && a.isInteractive()
	src, err := a.newSSOSource(ctx, cfg, chain, awsCfg, gate)
	if err != nil {
		var locked *storeLockedError
		if errors.As(err, &locked) {
			return aws.Credentials{}, "", a.ssoFailure(cfg, profile, src.backend, err)
		}
		// A backend that cannot be used here at all, e.g. keychain on Linux: a
		// configuration problem no login repairs.
		return aws.Credentials{}, "", authError{fmt.Errorf("credential store: %w", err)}
	}
	if gate {
		if src.deviceCode, _, err = ssoFlowChoice(cfg, false); err != nil {
			return aws.Credentials{}, "", authError{err}
		}
		src.allowLogin = true
		src.announce = fmt.Sprintf("AWS SSO credentials for profile %s are expired or missing. Logging in.\n", profile)
	}
	creds, issued, err := src.credentials(ctx)
	if err != nil {
		return aws.Credentials{}, "", a.ssoFailure(cfg, profile, src.backend, err)
	}
	recordSSOIssued(ctx, issued)
	return creds, awsCfg.Region, nil
}

// ssoFailure classifies in decision 12's order: a store that could not be read
// is store_locked, whatever the token might have said; a login in flight
// elsewhere is its own error; everything else carries its cause and the login
// remedy.
//
// Cause and remedy together, because the native path fails for reasons a login
// cannot fix too — DNS, an AccessDenied on a chained role — and replacing the
// cause with the remedy would hide those. --profile is always spelled out: a
// call made with --profile prod must not send its reader to log into whatever
// config.toml names. And `bmcp login`, never `aws sso login`: the remedy is
// what the generated instructions key on, so it has to be bmcp's own command.
func (a *app) ssoFailure(cfg effectiveConfig, profile string, backend resolvedBackend, err error) error {
	var (
		locked *storeLockedError
		busy   *ssoLoginInProgressError
		failed *ssoLoginError
	)
	switch {
	case errors.As(err, &locked):
		return authError{&remediedError{msg: fmt.Sprintf("%s (%s store: %s)", locked.Remedy(ssoLoginCommand(cfg, profile, backend)), locked.Backend, locked.Reason), err: err}}
	case errors.As(err, &busy):
		return authError{err}
	case errors.As(err, &failed):
		// What ran, not what to run: this branch is reached only interactively,
		// by an operator who just watched the login fail.
		return authError{fmt.Errorf("%w (using %s)", err, a.describeCredentialSource(cfg))}
	}
	return authError{fmt.Errorf("%w. If the AWS SSO session for %s has expired, run: %s", a.authFailure(cfg, err), profile, ssoLoginCommand(cfg, profile, backend))}
}

// retrieveCredentials resolves credentials with a credential_process helper's
// stderr and stdin each pointed wherever this invocation can afford to have it —
// two streams under two different policies, decided below.
//
// #61 and #65. processcreds hands the helper the process-global os.Stderr *and*
// os.Stdin — DefaultNewCommandBuilder.NewCommand, "display stderr on console for
// MFA" and "enable stdin for MFA" — and reads both variables when Retrieve
// builds the command. Each is a defect, in opposite directions.
//
// Outward (#61): the helper writes to fd 2 directly, outside everything bmcp
// renders and outside everything #60 withholds. A helper with tracing on echoes
// the credential JSON it just printed, on *success*, into whatever is capturing
// that descriptor. That is a CI log or an agent transcript, and under a machine
// format it is also the stream bmcp promised would carry nothing but one
// parseable document.
//
// Inward (#65): the helper *reads* fd 0, which for `echo '{...}' | bmcp call
// <tool>` is the payload runCall has not read yet — credentials resolve first,
// through cacheForCatalog. A helper that reads stdin at all, which is what a
// wrapper prompting with `read -r code` does by accident, consumes it. bmcp then
// finds stdin empty, falls back to payload "{}", and calls the tool with no
// arguments at all — reporting ok:true and exit 0. A wrong answer wearing the
// shape of a right one, and the only defect in this file that is silent on the
// success path.
//
// The config API cannot reach the assignment — Provider.commandBuilder is
// unexported and processcreds.Options carries only Timeout and
// CredentialSources, so WithProcessCredentialOptions is no help. Swapping the
// package variable around Retrieve is what is left. Building the provider
// ourselves with a custom NewCommandBuilder was the alternative and was
// rejected: it would mean reimplementing source_profile and assume-role
// chaining inside the credential path, which is where subtle breakage lives.
//
// Two things make the swap containable rather than merely brief. a.stderr and
// a.realStderr hold os.Stderr's *value* from startup, so bmcp's own output and
// every subprocess bmcp spawns itself keep reaching the original descriptor
// whatever this does to the variable. And the only reader that races it is the
// SDK's — bmcp starts no goroutines of its own — which is the whole subject of
// the restore rule below: that reader outlives a cancelled call, so the variable
// is not always safe to put back.
//
// Only the SDK path comes through here: the native SSO path spawns no helper,
// and its login prompt writes to the startup stderr, which the operator needs
// to see whatever this did to the variable.
func (a *app) retrieveCredentials(ctx context.Context, cfg effectiveConfig, provider aws.CredentialsProvider) (aws.Credentials, error) {
	// An earlier retrieval was abandoned with a sink still installed, and the
	// goroutine that outlived it may still read that variable to build its
	// command. Recording the discard is all there is to do here; what keeps the
	// variable from being touched again is the `a.stderrSunk ||` and
	// `a.stdinSunk ||` disjunct in each policy below, which answers "keep" for a
	// latched stream and so opens no second sink and registers no restore.
	//
	// That also declines to re-run the policy for that stream. For stderr it costs
	// an operator at a terminal the MFA prompt for the rest of a run in which a
	// retrieval was already abandoned — the conservative direction, and the same
	// one the sink itself takes.
	if a.stderrSunk {
		a.helperStderrDiscarded = true
	}
	if a.stdinSunk {
		a.helperStdinDiscarded = true
	}
	// Two streams, two policies, decided separately — which is the correction #65
	// turns on. Its own issue text proposed putting stdin behind the stderr gate;
	// that gate is an early return leaving both descriptors alone, and it fires
	// for precisely the shape that loses the payload. `echo '{...}' | bmcp call
	// <tool>` at a terminal has fd 2 on the tty and fd 0 on the pipe, so a shared
	// gate answers "keep" and hands the helper the payload. The questions are
	// different because the streams are: one asks who can *see* fd 2, the other
	// asks who is *reading* fd 0.
	//
	// One consequence of splitting them is worth naming, because it used to be
	// structural and is now an invariant held up from outside. Before, a single
	// `if a.stderrSunk { return }` meant one abandonment froze both globals for
	// the rest of the run. Now a latch on one stream does not stop a write to the
	// other, so "no global is written while an abandoned goroutine may read it"
	// holds only because neither policy can change between retrievals.
	//
	// Each input is fixed before the first one: a.machine and a.ownsStdin are set
	// before anything resolves credentials (selectOutput before dispatch, and
	// cmdServe and runCall each ahead of their own first resolution),
	// cfg.NonInteractive comes from a flag or the environment, and
	// stderrIsTerminal reads a descriptor pinned in run(). Note that "fixed before
	// the first retrieval" is the property, not "only ever goes false to true" —
	// a monotonic flag that flipped after an abandonment would write os.Stdin
	// under the goroutine that abandonment left behind. If any of these becomes
	// per-command, this needs a real guard rather than an argument.
	//
	// The MFA prompt the SDK's comment protects is worth keeping only where all
	// three of these hold: someone is watching fd 2, bmcp has not promised to keep
	// that stream free of prose, and this invocation has not declared that nothing
	// will answer a prompt. Anything else discards it.
	//
	// cfg.NonInteractive is in the conjunction because a prompt nobody will answer
	// buys nothing, so keeping it is pure exposure. That matters because of the
	// residual case below.
	//
	// The residual case, measured rather than assumed: a *pty* is a character
	// device, so `script -q log bmcp <tool>`, `docker run -t`, `ssh -t` and a
	// logging tmux pane all look exactly like an operator's own terminal here and
	// their transcripts do capture what the helper writes. No terminal test can
	// separate those — x/term.IsTerminal answers the same — so what is left is to
	// narrow the branch by something other than the descriptor, which is what
	// a.machine and cfg.NonInteractive do, and to say plainly that a human-format
	// interactive run under a recorder is still exposed.
	keepStderr := a.stderrSunk || (!a.machine && !cfg.NonInteractive && a.stderrIsTerminal())
	// Stdin asks something else entirely, and deliberately not a terminal test.
	// Whether a *person* is typing at fd 0 is not the question; whether *bmcp* is
	// reading it is. a.ownsStdin says so, and it is set by `bmcp call` when its
	// payload is arriving on stdin and by `bmcp serve` for the whole session.
	//
	// A third reader declines to set it: the `bmcp init` wizard, which prompts,
	// syncs, and then prompts again — so a helper spawned by that sync does
	// inherit the descriptor its later answers arrive on. Left that way on
	// purpose. The wizard runs only when fd 0 is a character device, which means
	// an operator is there, and first-run setup is the resolution most likely to
	// need an MFA prompt of its own; taking fd 0 away from the helper there would
	// trade a real prompt for a typed-ahead answer nobody has reported losing.
	//
	// A terminal test was the obvious gate and is wrong. It also fires for
	// `printf %s "$MFA_CODE" | bmcp call <tool> '{"query":"x"}'`, where the
	// payload came from argv and the pipe was put there *for the helper* — so
	// bmcp would answer a working setup with end-of-file to protect a payload
	// that was never on that descriptor. saml2aws hands os.Stdin to its prompter,
	// gimme-aws-creds reads it with input(), and a `vault login token=-` shim
	// needs it; none of them are bmcp's to break. The same applies to every
	// command that never reads stdin at all — sync, doctor, list, describe — which
	// a terminal test would have sunk for no benefit.
	//
	// Where bmcp does own the descriptor there is no prompt to preserve, because
	// the bytes on it are bmcp's. A helper that blocks waiting for input then
	// reads end-of-file rather than eating the call's arguments or the client's
	// protocol frames, which is the more honest failure.
	//
	// This is also the conjunct the stderr policy above notes it does not
	// establish, and it still does not: a run with stdin redirected and
	// --non-interactive unset keeps the helper's *stderr* visible even though
	// nothing can type at it. Deliberately left, because helpers that read
	// /dev/tty or a hardware token prompt without fd 0, and taking their prompt
	// away is a separate decision from protecting the payload.
	keepStdin := a.stdinSunk || !a.ownsStdin
	if keepStderr && keepStdin {
		return provider.Retrieve(ctx)
	}
	// Both sinks are opened before either is installed, so a failure on the second
	// cannot leave the first swapped in with no restore arranged. They are two
	// opens rather than one descriptor used twice because the modes differ: the
	// helper writes to fd 2 and reads fd 0, and /dev/null opened write-only is not
	// a readable stdin.
	var errSink, inSink *os.File
	if !keepStderr {
		f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		if err != nil {
			return a.retrieveWithoutSinks(ctx, provider, err)
		}
		errSink = f
	}
	if !keepStdin {
		f, err := os.OpenFile(os.DevNull, os.O_RDONLY, 0)
		if err != nil {
			if errSink != nil {
				errSink.Close()
			}
			return a.retrieveWithoutSinks(ctx, provider, err)
		}
		inSink = f
	}
	if inSink != nil {
		a.helperStdinDiscarded = true
		// The pinned startup descriptor rather than the global, for the reason the
		// stderr restore below gives. Reaching this line needs !a.stdinSunk, and
		// only the abandonment path leaves a sink installed, so the two agree
		// here today — the pin is the source that cannot go wrong rather than a
		// repair for a state this line can reach.
		restoreStdin := a.subprocessStdin()
		os.Stdin = inSink
		// The same restore rule as stderr's below, for the same abandoned
		// goroutine: it reads os.Stdin when it reaches NewCommand, which is after
		// a cancelled Retrieve has already returned. Putting fd 0 back on that path
		// hands the helper the payload this function exists to protect — the very
		// collision, merely later. So the sink stays and stdinSunk records it.
		defer func() {
			if ctx.Err() != nil {
				a.stdinSunk = true
				return
			}
			os.Stdin = restoreStdin
			inSink.Close()
		}()
	}
	if errSink != nil {
		a.helperStderrDiscarded = true
		// The pinned startup descriptor, not os.Stderr. Reading the global here
		// meant that a second call after an abandoned one saved the *first* call's
		// sink as the thing to restore, installed /dev/null permanently, and closed
		// the descriptor the live retrieval was using rather than the stale one.
		restore := a.subprocessStderr()
		os.Stderr = errSink
		// Put back only when the retrieval actually finished — and left in place,
		// still open, when it did not.
		//
		// The claim above that nothing races this is true of bmcp and false of the
		// SDK, in the one call it has to hold for. LoadDefaultConfig always wraps
		// the provider in an aws.CredentialsCache (config's
		// wrapWithCredentialsCache), whose Retrieve runs the real provider on a
		// singleflight goroutine and then selects on the caller's ctx.Done(). On a
		// cancelled or expired context it abandons that goroutine and returns — and
		// the goroutine is handed a suppressedContext, whose Done() is nil and
		// Deadline() reports none, so nothing ever stops it. It reaches NewCommand
		// afterwards, reads os.Stderr *then*, and runs the helper with whatever the
		// variable now holds.
		//
		// Restoring on that path therefore hands the helper the captured descriptor
		// after bmcp has already reported failure, which is exactly the disclosure
		// this function exists to prevent. Reproduced 3/3 before this check
		// existed. Closing the sink instead is no better: exec starts the child
		// anyway, with fd 2 closed, so the first file the helper opens becomes its
		// stderr.
		//
		// So the sink stays, the fd is leaked on purpose, and stderrSunk records
		// it. The latch is what the first version of this rule lacked: the run does
		// not necessarily end here — a failed sync is downgraded to a warning and
		// the run continues (see cacheForCatalog), resolving credentials again on a
		// fresh context — and without the latch that second call reassigned
		// os.Stderr underneath a goroutine still reading it, which could hand a
		// helper a closed descriptor and made the write a data race besides.
		//
		// ctx.Err() == nil is the conservative side of the test: it can only be nil
		// if Retrieve returned through the channel, which happens after the
		// goroutine's work is done. A context that expires just after a successful
		// retrieval merely keeps the sink for the rest of the run, which costs
		// nothing. This is a fact about aws-sdk-go-v2's cache, so it is worth
		// re-checking on an SDK bump.
		defer func() {
			if ctx.Err() != nil {
				a.stderrSunk = true
				return
			}
			os.Stderr = restore
			errSink.Close()
		}()
	}
	return provider.Retrieve(ctx)
}

// retrieveWithoutSinks is what retrieveCredentials does when /dev/null cannot be
// opened: fail closed where there is something to contain, and otherwise get on
// with the retrieval.
//
// Refusing unconditionally would fail static keys, SSO, web identity and IMDS —
// none of which spawn a subprocess — and would explain the refusal in terms of a
// credential_process helper the profile may not even have.
func (a *app) retrieveWithoutSinks(ctx context.Context, provider aws.CredentialsProvider, err error) (aws.Credentials, error) {
	if chainRunsACredentialProcess(provider) {
		return aws.Credentials{}, fmt.Errorf("cannot open %s to contain a credential_process helper's streams: %w", os.DevNull, err)
	}
	return provider.Retrieve(ctx)
}

// chainRunsACredentialProcess reports whether the resolved provider chain can
// execute a credential_process helper, so the refusal above is scoped to the
// chains that have something to disclose.
//
// aws.CredentialsCache forwards ProviderSources to the provider it wraps, and
// the assume-role provider forwards its source's — so a source_profile chain
// whose leaf is a helper reports the process source through every hop above it.
// Measured across the shapes that matter, and pinned by
// TestChainRunsACredentialProcessSeesEveryProcessShape: a plain
// credential_process profile reports it, an assume-role chain over one reports
// it, and static keys, an sso_session profile and a legacy SSO profile do not.
//
// A provider that does not implement the interface answers yes — but that arm
// describes an unwrapped provider, which is not what the call site hands in.
// LoadDefaultConfig always returns an *aws.CredentialsCache, which does
// implement the interface and returns an empty slice when the provider *it*
// wraps does not (aws/credential_cache.go). So an undescribed chain under the
// cache reaches the loop with nothing to match and answers no. Fail-open, not
// fail-closed, for the one shape the comment was written about. Left as it is
// rather than quietly changed: every provider this SDK ships reports its
// sources, so no measured chain answers differently, and making len == 0 mean
// yes would start refusing on a future provider that legitimately reports none.
//
// Both process constants are tested although no measured shape reports one
// without the other — dropping either arm changes no answer today. Cheap
// insurance rather than a pinned behaviour, and the test above prints the
// sources it saw so a future divergence says which arm carried it.
func chainRunsACredentialProcess(provider aws.CredentialsProvider) bool {
	source, ok := provider.(aws.CredentialProviderSource)
	if !ok {
		return true
	}
	for _, s := range source.ProviderSources() {
		if s == aws.CredentialSourceProcess || s == aws.CredentialSourceProfileProcess {
			return true
		}
	}
	return false
}

// authFailure names the credential source alongside the SDK's error, so the
// operator is not left guessing which of profile, environment and default chain
// produced it — and in particular is not sent to repair a profile this attempt
// never consulted.
func (a *app) authFailure(cfg effectiveConfig, err error) error {
	if withheld := a.credentialProcessFailure(cfg, err); withheld != nil {
		return withheld
	}
	return fmt.Errorf("%w (using %s)", err, a.describeCredentialSource(cfg))
}

// credentialProcessFailure replaces the SDK's own text when the failure came
// from a credential_process helper, and returns nil when it did not.
//
// processcreds embeds the helper's complete, uncapped stdout in its parse error
// ("parse failed of process output: %s", provider.go), and output json.Unmarshal
// rejects routinely still contains the credentials — the usual cause is
// something prepended to otherwise valid JSON: a wrapper's warning line, a
// helper banner, a progress line, a shell profile writing to stdout. bmcp's
// machine output exists to be parsed and logged, and BORIS.md tells agents to
// call bmcp and summarise what it says, so forwarding that error puts live keys
// into agent transcripts and CI logs. That is #60, and it is one stray `echo`
// away for every aws-vault, saml2aws or in-house shell wrapper.
//
// Withheld rather than scrubbed. Redaction over an arbitrary helper's output
// means guessing at formats it may not use, and a partial redaction reads as
// safe when it is not. The operator loses nothing they cannot recover: the
// helper is a command they can run themselves, which is what the message says.
//
// Every processcreds error is withheld, not only the parse error that leaks
// today. Which of them carries a payload is the SDK's decision, revisited on
// every dependency bump, and a credential path is the wrong place to track
// that. What went wrong is still reported — from the error's own type, never
// its text, so nothing the helper wrote can reach the message by another route.
func (a *app) credentialProcessFailure(cfg effectiveConfig, err error) error {
	var provErr *processcreds.ProviderError
	if !errors.As(err, &provErr) {
		return nil
	}
	var (
		syntaxErr *json.SyntaxError
		typeErr   *json.UnmarshalTypeError
		exitErr   *exec.ExitError
	)
	cause := "did not return usable credentials"
	switch {
	case errors.As(err, &syntaxErr), errors.As(err, &typeErr):
		cause = "printed output that is not valid credential JSON"
	case errors.As(err, &exitErr) && exitErr.ExitCode() >= 0:
		// An exit status is an integer, so it cannot carry a payload, and it is the
		// one detail worth keeping: processcreds runs the helper through `sh -c`,
		// so 127 and 126 name one that is missing or not executable, which is most
		// of what goes wrong here.
		cause = fmt.Sprintf("exited with status %d", exitErr.ExitCode())
	case errors.As(err, &exitErr):
		// A negative ExitCode means a signal rather than an exit, and the signal
		// this path sees is processcreds killing a helper that overran its own
		// timeout (DefaultTimeout, one minute). Reporting that as "status -1" would
		// name something that is not a status and lose the fact that it was killed.
		cause = "was killed before it returned credentials, which is what happens when it overruns its timeout"
	}
	// Naming the discards, when there were any. Withholding the SDK's error text
	// leaves the helper's own diagnostics as the operator's next step, and #61
	// took those away too — so a message that only said "run it yourself" would
	// let an empty CI log read as "the helper printed nothing" when bmcp is what
	// threw it away.
	//
	// The stdin line is the same courtesy for a failure bmcp *caused*: #65 gives a
	// helper /dev/null to read wherever nobody is typing, so one that prompts sees
	// end-of-file and whatever it does next — exit non-zero, return nothing —
	// arrives here as the helper's own fault with nothing to say bmcp closed the
	// input. It also tells the operator why running the helper themselves, at a
	// terminal, may succeed where bmcp did not.
	discarded := ""
	if a.helperStderrDiscarded {
		discarded = ", and anything it wrote to stderr was discarded rather than shown here, for the same reason"
	}
	if a.helperStdinDiscarded {
		discarded += ". Its stdin was /dev/null, so a helper that prompts for input read end-of-file — bmcp does that when it is reading fd 0 itself, to keep the helper from consuming the payload of the call or the frames of a serve session"
	}
	return fmt.Errorf("credential_process helper %s (using %s). Run the helper yourself to see what it printed — its output is withheld here because it can contain live credentials%s", cause, a.describeCredentialSource(cfg), discarded)
}

// profileUsesSSO reports whether profile resolves through AWS SSO, following
// source_profile links so a role assumed from an SSO profile counts too.
//
// It decides SSO remediation from configuration, replacing looksLikeSSO, which
// lowercased the error text and matched "sso", "token" or "expired". Those are
// ordinary words in unrelated AWS errors — and one of them appears in the
// credentials themselves. A credential_process helper whose leaked payload
// carried a SessionToken matched on "token", so #60's two defects masked each
// other: whether a secret escaped or the advice was wrong depended on whether
// the helper happened to emit that substring. When it did, an operator with no
// SSO configuration anywhere was told to run `aws sso login`, the real cause
// was never mentioned, and interactively the branch above would have run it.
//
// A profile that cannot be read is not an SSO profile. Saying so here is not
// hiding the failure: whatever made it unreadable is the error being reported.
func profileUsesSSO(ctx context.Context, profile string) bool {
	leaf, ok := ssoLeafConfig(ctx, profile)
	return ok && leafUsesSSO(leaf)
}

func leafUsesSSO(leaf awsconfig.SharedConfig) bool {
	// Static keys, credential_source and web_identity_token_file are all ranked
	// above SSO in that same switch, and nothing validates them as mutually
	// exclusive with SSO keys — validateCredentialType does not mention SSO at
	// all. So a profile carrying `credential_source = Ec2InstanceMetadata`
	// alongside a stale `sso_session` resolves through IMDS, and calling it SSO
	// would send an operator whose IMDS is unreachable to a login that has
	// nothing to do with the failure. credential_process is deliberately not in
	// this list: the SDK ranks it *below* SSO, so a profile with both does
	// resolve through SSO.
	switch {
	case leaf.Credentials.HasKeys(), leaf.CredentialSource != "", leaf.WebIdentityTokenFile != "":
		return false
	}
	// The SDK's own hasSSOConfiguration predicate, key for key: sso_session for
	// the current form, and any one of the legacy keys, which it accepts
	// individually. Mirroring it rather than picking the two obvious keys is
	// what keeps this from drifting away from the branch it is predicting.
	return leaf.SSOSessionName != "" || leaf.SSOStartURL != "" ||
		leaf.SSORegion != "" || leaf.SSOAccountID != "" || leaf.SSORoleName != ""
}

// ssoLeafConfig resolves profile and follows source_profile to the leaf, which
// is the only node whose credential type the SDK ever dispatches:
// resolveCredsFromProfile tests Source != nil first and recurses, so a node
// carrying source_profile never has its own SSO fields consulted. Asking every
// node instead would call a profile SSO on the strength of a stale sso_session
// line sitting above a chain that resolves from static keys — and
// clearCredentialOptions is what makes that reachable, since it wipes the legacy
// SSO keys off a chained profile but leaves SSOSessionName behind
// (shared_config.go).
//
// ok is false when the profile cannot be read at all. Every caller treats that
// as "not SSO", which is not hiding the failure: whatever made it unreadable is
// the error being reported.
func ssoLeafConfig(ctx context.Context, profile string) (awsconfig.SharedConfig, bool) {
	shared, err := sharedConfigProfile(ctx, profile)
	if err != nil {
		return awsconfig.SharedConfig{}, false
	}
	leaf := &shared
	for leaf.Source != nil {
		leaf = leaf.Source
	}
	return *leaf, true
}

// ssoChain is a profile whose source_profile chain ends at an SSO leaf: the
// leaf's session, then every role_arn hop above it, leaf first.
type ssoChain struct {
	// Profile is the profile the chain was resolved for, the one messages name.
	Profile string
	Leaf    ssoSession
	Hops    []assumeRoleHop
}

type assumeRoleHop struct {
	Profile         string
	RoleARN         string
	ExternalID      string
	RoleSessionName string
	MFASerial       string
	Duration        time.Duration
}

// cacheKey names the credentials the chain yields after its first hops hops:
// 0 is the leaf's sso:GetRoleCredentials result.
func (c ssoChain) cacheKey(hops int) string {
	in := roleCacheKeyInput{
		SSOSession: c.Leaf.Name, StartURL: c.Leaf.StartURL, SSORegion: c.Leaf.Region,
		AccountID: c.Leaf.AccountID, RoleName: c.Leaf.RoleName,
	}
	for _, h := range c.Hops[:hops] {
		in.Hops = append(in.Hops, roleCacheHop{RoleARN: h.RoleARN, ExternalID: h.ExternalID,
			RoleSessionName: h.RoleSessionName, DurationSeconds: int(h.Duration / time.Second)})
	}
	return roleCacheKey(in)
}

// mfaRefusal is decision 6: bmcp has no way to ask for an MFA code an agent
// could answer, so a chain naming one fails before anything calls STS.
func (c ssoChain) mfaRefusal() error {
	for _, h := range c.Hops {
		if h.MFASerial != "" {
			return fmt.Errorf("profile %s requires an MFA code (mfa_serial), which bmcp does not support; use a profile without mfa_serial", h.Profile)
		}
	}
	return nil
}

// resolveSSOChain walks profile's source_profile chain the way the SDK's
// resolveCredsFromProfile does — recurse to the leaf, then assume each node's
// role_arn on the way back up — and returns it when the leaf resolves through
// SSO. nil, nil means the SDK keeps the profile; nil and an error means an SSO
// leaf whose settings are incomplete.
func resolveSSOChain(ctx context.Context, profile string) (*ssoChain, error) {
	shared, err := sharedConfigProfile(ctx, profile)
	if err != nil {
		return nil, nil
	}
	var nodes []*awsconfig.SharedConfig
	for n := &shared; n != nil; n = n.Source {
		nodes = append(nodes, n)
	}
	leaf := nodes[len(nodes)-1]
	if !leafUsesSSO(*leaf) {
		return nil, nil
	}
	sess, err := ssoSessionFor(*leaf)
	if err != nil {
		return nil, err
	}
	chain := &ssoChain{Profile: profile, Leaf: sess}
	for i := len(nodes) - 1; i >= 0; i-- {
		n := nodes[i]
		if n.RoleARN == "" {
			continue
		}
		hop := assumeRoleHop{Profile: n.Profile, RoleARN: n.RoleARN, ExternalID: n.ExternalID,
			RoleSessionName: n.RoleSessionName, MFASerial: n.MFASerial}
		if n.RoleDurationSeconds != nil {
			hop.Duration = *n.RoleDurationSeconds
		}
		chain.Hops = append(chain.Hops, hop)
	}
	return chain, nil
}

// ssoSessionFor reads the session a leaf logs in to, from its sso_session
// section or from the legacy keys on the profile itself.
func ssoSessionFor(leaf awsconfig.SharedConfig) (ssoSession, error) {
	sess := ssoSession{Profile: leaf.Profile, StartURL: leaf.SSOStartURL, Region: leaf.SSORegion,
		AccountID: leaf.SSOAccountID, RoleName: leaf.SSORoleName}
	if leaf.SSOSession != nil {
		sess.Name, sess.StartURL, sess.Region = leaf.SSOSession.Name, leaf.SSOSession.SSOStartURL, leaf.SSOSession.SSORegion
		sess.Scopes = ssoRegistrationScopes(sess.Name)
	}
	var missing []string
	for _, f := range []struct{ key, val string }{
		{"sso_start_url", sess.StartURL}, {"sso_region", sess.Region},
		{"sso_account_id", sess.AccountID}, {"sso_role_name", sess.RoleName},
	} {
		if f.val == "" {
			missing = append(missing, f.key)
		}
	}
	if len(missing) > 0 {
		return sess, fmt.Errorf("profile %s is an SSO profile but is missing %s", leaf.Profile, strings.Join(missing, ", "))
	}
	return sess, nil
}
