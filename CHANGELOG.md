# Changelog

## [0.16.1](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.16.0...v0.16.1) (2026-12-10)


### Bug Fixes

* keep --auth in the login hint so SigV4 calls refresh their SSO session ([#110](https://github.com/sirob-tech/boris-mcp-cli/issues/110)) ([78a79db](https://github.com/sirob-tech/boris-mcp-cli/commit/78a79db0d78688e9f3c45f15210b08f04d046992)), closes [#109](https://github.com/sirob-tech/boris-mcp-cli/issues/109)

## [0.16.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.15.0...v0.16.0) (2026-12-03)


### ⚠ BREAKING CHANGES

* under --format json, a tool call's result is the payload itself, so .result.result.X becomes .result.X. A tool that returns an error document now exits 6 with upstream_tool_failure on stderr instead of exiting 0 with ok:true.

### Bug Fixes

* unwrap the server's result key so documented paths resolve ([#106](https://github.com/sirob-tech/boris-mcp-cli/issues/106)) ([7bddd2a](https://github.com/sirob-tech/boris-mcp-cli/commit/7bddd2ad30ea0364c4634ee6350b62fe0387cc22))

## [0.15.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.14.0...v0.15.0) (2026-11-29)


### Features

* OAuth sign-in for OAuth gateways, and an STS proof on SigV4 calls ([#104](https://github.com/sirob-tech/boris-mcp-cli/issues/104)) ([e0c425c](https://github.com/sirob-tech/boris-mcp-cli/commit/e0c425ce12c0ab3da2ce9b7315d0b8d1c10fbfcc))


### Bug Fixes

* **deps:** build with Go 1.27.4 for GO-2026-6859 (net/http) ([#102](https://github.com/sirob-tech/boris-mcp-cli/issues/102)) ([d03a048](https://github.com/sirob-tech/boris-mcp-cli/commit/d03a0481961c532730b6ca12874d153743ae6d3c))

## [0.14.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.13.0...v0.14.0) (2026-11-02)


### Features

* serve forwards the gateway's MCP instructions ([#100](https://github.com/sirob-tech/boris-mcp-cli/issues/100)) ([43a357b](https://github.com/sirob-tech/boris-mcp-cli/commit/43a357b3c945e95c02ab783064b5cc43d98bbf9c))

## [0.13.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.12.1...v0.13.0) (2026-10-30)


### Features

* user_instructions option to keep a home out of user-scope instruction files ([#98](https://github.com/sirob-tech/boris-mcp-cli/issues/98)) ([746922f](https://github.com/sirob-tech/boris-mcp-cli/commit/746922f612ada54a802e5afb4e2be45ac59f8b28))

## [0.12.1](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.12.0...v0.12.1) (2026-10-29)


### Bug Fixes

* **deps:** build with Go 1.27.3 for stdlib security fixes ([#95](https://github.com/sirob-tech/boris-mcp-cli/issues/95)) ([f2dcac3](https://github.com/sirob-tech/boris-mcp-cli/commit/f2dcac3f477017af33773da7659029d96884db7e))

## [0.12.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.11.2...v0.12.0) (2026-10-03)


### Features

* native AWS SSO login with OS credential stores ([#92](https://github.com/sirob-tech/boris-mcp-cli/issues/92)) ([ff51ed1](https://github.com/sirob-tech/boris-mcp-cli/commit/ff51ed1ca9441ba094483571caa53667413ef6fb))


### Bug Fixes

* centre the graph picture in the widget ([#90](https://github.com/sirob-tech/boris-mcp-cli/issues/90)) ([688204d](https://github.com/sirob-tech/boris-mcp-cli/commit/688204d0fdf4d695dfe6777888bb842d5686a3bf))

## [0.11.2](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.11.1...v0.11.2) (2026-09-16)


### Bug Fixes

* give an agent a way back from an expired SSO session ([#85](https://github.com/sirob-tech/boris-mcp-cli/issues/85)) ([ef6dcfb](https://github.com/sirob-tech/boris-mcp-cli/commit/ef6dcfb5eaba8d8db6edd629331c929cb191ca02))

## [0.11.1](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.11.0...v0.11.1) (2026-09-14)


### Bug Fixes

* draw the graph as an image, so Copy Image is on the menu ([#82](https://github.com/sirob-tech/boris-mcp-cli/issues/82)) ([23cfb93](https://github.com/sirob-tech/boris-mcp-cli/commit/23cfb93a13eb195ba948eb7373529547f3c9b6b5))

## [0.11.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.10.0...v0.11.0) (2026-09-13)


### Bug Fixes

* let the widget ask for its own call's picture ([#81](https://github.com/sirob-tech/boris-mcp-cli/issues/81)) ([dd71856](https://github.com/sirob-tech/boris-mcp-cli/commit/dd7185643317ee15153b2a87a91240174959c8ac))
* point agents at the MCP tools, where the picture is ([#80](https://github.com/sirob-tech/boris-mcp-cli/issues/80)) ([d276532](https://github.com/sirob-tech/boris-mcp-cli/commit/d27653215b0c11f1e524748d5e3b4e0158e595b4))
* stop a credential_process helper eating the payload of a tool call ([#78](https://github.com/sirob-tech/boris-mcp-cli/issues/78)) ([596ba1a](https://github.com/sirob-tech/boris-mcp-cli/commit/596ba1a254e3668c1c0d6606ba8cd92c53a00525)), closes [#65](https://github.com/sirob-tech/boris-mcp-cli/issues/65)

## [0.10.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.9.1...v0.10.0) (2026-09-11)


### ⚠ BREAKING CHANGES

* values on the machine-output contract changed, and no version number can carry that signal while bump-minor-pre-major holds. A gateway 401 now reports "error":"auth_failure" with exit 3 where it reported "failure" with exit 4; `bmcp list` and `bmcp describe` report auth_failure/3 for a credential rejection and failure/4 for other catalog failures, where both were sync_failed/4. In `bmcp doctor`, the `auth` row's message is no longer the literal `ok`, and the `credentials` row's message gains a `— found, not verified` suffix. Every checks[].ok boolean is unchanged, so a consumer reading the booleans rather than the prose needs no change.

### Bug Fixes

* keep a credential_process helper's stderr off a captured fd 2 ([#64](https://github.com/sirob-tech/boris-mcp-cli/issues/64)) ([0a16db8](https://github.com/sirob-tech/boris-mcp-cli/commit/0a16db886f5b4f7e486d5baf79da53244db41b6d))
* stop doctor reporting healthy credentials the gateway is refusing ([#77](https://github.com/sirob-tech/boris-mcp-cli/issues/77)) ([acfb70d](https://github.com/sirob-tech/boris-mcp-cli/commit/acfb70d50ae1f417d0a777d181eaf9cf54a9f33f))

## [0.9.1](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.9.0...v0.9.1) (2026-09-11)


### Bug Fixes

* draw the picture for the call that asked, not the one before it ([#74](https://github.com/sirob-tech/boris-mcp-cli/issues/74)) ([743e778](https://github.com/sirob-tech/boris-mcp-cli/commit/743e778a52ce44d75f8899547fdb5a98171f3548))
* let BMCP_RENDER be turned off the way every other switch is ([#73](https://github.com/sirob-tech/boris-mcp-cli/issues/73)) ([c48f721](https://github.com/sirob-tech/boris-mcp-cli/commit/c48f7212284b5ea96df6e613c44157154c1a0fa5))
* size the graph picture to the panel without resizing what is in it ([#72](https://github.com/sirob-tech/boris-mcp-cli/issues/72)) ([4352789](https://github.com/sirob-tech/boris-mcp-cli/commit/43527893549bfc1415af49c998991895ea0696f2))

## [0.9.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.8.1...v0.9.0) (2026-09-10)


### Features

* register bmcp as an MCP server for the clients that can render the graph ([#71](https://github.com/sirob-tech/boris-mcp-cli/issues/71)) ([de432cf](https://github.com/sirob-tech/boris-mcp-cli/commit/de432cf61b521b5a8863d1012f9ab3d7ec9bedea))
* serve BORIS over stdio, so a client can call it directly and show the graph inline ([#68](https://github.com/sirob-tech/boris-mcp-cli/issues/68)) ([2f34aa7](https://github.com/sirob-tech/boris-mcp-cli/commit/2f34aa771c5397818df951b85514b24aa094dd70))
* draw the resource finders' answers as a graph picture ([#67](https://github.com/sirob-tech/boris-mcp-cli/issues/67)) ([a5e2621](https://github.com/sirob-tech/boris-mcp-cli/commit/a5e2621424f9ccbcd9696419bd4f2a6044bd4e13))


### Bug Fixes

* keep graph markup out of context when the picture cannot be written ([#70](https://github.com/sirob-tech/boris-mcp-cli/issues/70)) ([cd26035](https://github.com/sirob-tech/boris-mcp-cli/commit/cd260357331170b71911c7cae111bec8770ab0ff))
* offer the graph widget only to clients that negotiated MCP Apps ([#69](https://github.com/sirob-tech/boris-mcp-cli/issues/69)) ([8e30213](https://github.com/sirob-tech/boris-mcp-cli/commit/8e30213ce72d9b297be1aeca7263d41e65e89462))
* stop credential_process output reaching bmcp's own error messages ([#62](https://github.com/sirob-tech/boris-mcp-cli/issues/62)) ([1a223e7](https://github.com/sirob-tech/boris-mcp-cli/commit/1a223e7191426e5aa8285105b341c69fe224409e)), closes [#60](https://github.com/sirob-tech/boris-mcp-cli/issues/60)

## [0.8.1](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.8.0...v0.8.1) (2026-09-07)


### Bug Fixes

* cursor project-scope path, and the backup a failed write left behind ([#56](https://github.com/sirob-tech/boris-mcp-cli/issues/56)) ([9be5a9b](https://github.com/sirob-tech/boris-mcp-cli/commit/9be5a9bc3fd6d7b1e146c8b0471da82a61c699ce)), closes [#52](https://github.com/sirob-tech/boris-mcp-cli/issues/52) [#53](https://github.com/sirob-tech/boris-mcp-cli/issues/53)
* let environment credentials outrank a config-file AWS profile ([#59](https://github.com/sirob-tech/boris-mcp-cli/issues/59)) ([7325eba](https://github.com/sirob-tech/boris-mcp-cli/commit/7325eba51a781d2c45ce1850d36c21f9c075e45d)), closes [#58](https://github.com/sirob-tech/boris-mcp-cli/issues/58)

### Upgrade notes

#59 changes which AWS credentials `bmcp` uses. Installed binaries self-update,
so this reaches a machine on its next `bmcp doctor`, `bmcp sync` or `bmcp init`
without anyone opting in. Nothing here needs a config change to take effect.

A profile named for the invocation — `--profile`, `BMCP_PROFILE`, or the
`bmcp init` prompt — still wins over everything. What changed is that an
*ambient* profile (`AWS_PROFILE`, `AWS_DEFAULT_PROFILE`, or `aws_profile` in
`~/.bmcp/config.toml`) now yields to credentials the environment carries. That
is the fix: `aws-vault exec <profile> -- bmcp ...` and CI runners with injected
credentials work for the first time. It also means:

* **A machine with `aws_profile` in `config.toml` and stale AWS keys in its
  environment will switch to those keys and may start failing** where the
  profile used to work. Leftover `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`
  from direnv, a sourced `.env`, or an old `aws-vault` shell are the usual
  source. Clear them, or pass `--profile <name>` to override for one call.
* `AWS_DEFAULT_PROFILE` is now read as an alias of `AWS_PROFILE`, so it takes
  precedence over `aws_profile` in `config.toml` where it was previously
  ignored.
* On ECS or EKS Pod Identity, leave `aws_profile` out of `config.toml`.
  `AWS_CONTAINER_CREDENTIALS_*` does not displace a profile — in the AWS SDK it
  is a *profile's* fallback, tried after that profile's own SSO, static keys and
  `credential_process`.
* A pod injecting `AWS_WEB_IDENTITY_TOKEN_FILE` **without** `AWS_ROLE_ARN` now
  fails closed with the SDK's `role ARN is not set`, rather than quietly
  authenticating as an ambient profile. Half-configured IRSA is reported, not
  worked around.
* Exporting `BMCP_PROFILE` from a shell rc counts as naming a profile every
  time, and will defeat `aws-vault exec` for every later call. Use
  `aws_profile` in `config.toml` for a standing default.

To see which credentials a machine will use, run `bmcp doctor`: it now reports a
`credentials` row naming the source, and authentication failures name the source
they tried. Both are local and authenticate nothing.

## [0.8.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.7.1...v0.8.0) (2026-09-04)


### Features

* add --format, one machine-output contract across every command ([#51](https://github.com/sirob-tech/boris-mcp-cli/issues/51)) ([0f9acad](https://github.com/sirob-tech/boris-mcp-cli/commit/0f9acade36bb2a0a97c0bf43d445114d095802a0))
* add bmcp list --schemas so one call answers what and how ([#50](https://github.com/sirob-tech/boris-mcp-cli/issues/50)) ([a08d5ee](https://github.com/sirob-tech/boris-mcp-cli/commit/a08d5eeec11da6b937dd06f5bd1d619b5749f1a0))
* answer bmcp doctor from local state and rate limit update checks ([#49](https://github.com/sirob-tech/boris-mcp-cli/issues/49)) ([beb8fca](https://github.com/sirob-tech/boris-mcp-cli/commit/beb8fca850597e0c8ef972c0162e50fbfc654a4e))
* render nested tool schemas and accept conventional CLI discovery forms ([#45](https://github.com/sirob-tech/boris-mcp-cli/issues/45)) ([3817d63](https://github.com/sirob-tech/boris-mcp-cli/commit/3817d63e91c78b2bf664e88193c210a4fd26b218))
* tell agents not to cut bmcp output to a fixed size ([#55](https://github.com/sirob-tech/boris-mcp-cli/issues/55)) ([21affbb](https://github.com/sirob-tech/boris-mcp-cli/commit/21affbbca34f8294a424769b158641f463f26175))

## [0.7.1](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.7.0...v0.7.1) (2026-08-14)


### Bug Fixes

* close the silent paths that corrupt the tool catalog and its backups ([#42](https://github.com/sirob-tech/boris-mcp-cli/issues/42)) ([fed247d](https://github.com/sirob-tech/boris-mcp-cli/commit/fed247dc1c26217dbb5fbce1171b590a2b1172f6)), closes [#28](https://github.com/sirob-tech/boris-mcp-cli/issues/28) [#30](https://github.com/sirob-tech/boris-mcp-cli/issues/30) [#31](https://github.com/sirob-tech/boris-mcp-cli/issues/31)
* refresh the instruction tool list on doctor, not only on sync ([#44](https://github.com/sirob-tech/boris-mcp-cli/issues/44)) ([228ff9c](https://github.com/sirob-tech/boris-mcp-cli/commit/228ff9cd3eb5b0292fc689f82b0018e4c9d701f6)), closes [#25](https://github.com/sirob-tech/boris-mcp-cli/issues/25)

## [0.7.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.6.0...v0.7.0) (2026-08-14)


### ⚠ BREAKING CHANGES

* `bmcp doctor --json` writes its JSON document to stdout instead of stderr. Anything reading it off stderr must now read stdout. Prose such as "Syncing tools..." stays on stderr. Human-readable `bmcp doctor` output is unchanged, as is the exit code in both modes.

### Bug Fixes

* answer `--help` and `-h` instead of exiting 1 ([#26](https://github.com/sirob-tech/boris-mcp-cli/issues/26)) ([d4a34d8](https://github.com/sirob-tech/boris-mcp-cli/commit/d4a34d88093cf3c62498265f4533fccfc4b33699))
* move the `doctor --json` document to stdout ([#29](https://github.com/sirob-tech/boris-mcp-cli/issues/29)) ([0e7ea26](https://github.com/sirob-tech/boris-mcp-cli/commit/0e7ea2685727647452d14bb22343f3f2d9e4d2b2))
* refuse to overwrite a good tool cache with an empty catalog ([#27](https://github.com/sirob-tech/boris-mcp-cli/issues/27)) ([01ce332](https://github.com/sirob-tech/boris-mcp-cli/commit/01ce332f278d07be061fd5079c49b608db022a45))

## [0.6.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.5.0...v0.6.0) (2026-08-14)


### Features

* refuse macOS updates that fail signature verification ([#23](https://github.com/sirob-tech/boris-mcp-cli/issues/23)) ([a2f611d](https://github.com/sirob-tech/boris-mcp-cli/commit/a2f611d6b5d47d73ebdf2e4ccb552ab1fd61869e))

## [0.5.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.4.0...v0.5.0) (2026-08-14)


### Features

* self-update with auto-update on doctor, sync and init ([#20](https://github.com/sirob-tech/boris-mcp-cli/issues/20)) ([86a8b85](https://github.com/sirob-tech/boris-mcp-cli/commit/86a8b8536966ca588d439bc5139c83681fba801d))

## [0.4.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.3.0...v0.4.0) (2026-08-13)


### ⚠ BREAKING CHANGES

* `bmcp list` writes NDJSON to stdout instead of two-column text, and the tool-count header moves from stdout to stderr. Pass `--output human` for text output.

### Features

* emit `bmcp list` as NDJSON ([#15](https://github.com/sirob-tech/boris-mcp-cli/issues/15)) ([88cb42c](https://github.com/sirob-tech/boris-mcp-cli/commit/88cb42c02521d037e59854c304cd31c169d90a04)), closes [#11](https://github.com/sirob-tech/boris-mcp-cli/issues/11)


### Bug Fixes

* render every tool in `bmcp list` with the same layout ([#9](https://github.com/sirob-tech/boris-mcp-cli/issues/9)) ([af63d72](https://github.com/sirob-tech/boris-mcp-cli/commit/af63d72737048a681a9d1ff3cba9dd8c7efd579a))

## [0.3.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.2.0...v0.3.0) (2026-07-03)


### Features

* add OpenCode harness support ([#8](https://github.com/sirob-tech/boris-mcp-cli/issues/8)) ([5a6e86f](https://github.com/sirob-tech/boris-mcp-cli/commit/5a6e86f3042d5857419cf9decf86d27767eaf3c1))


### Bug Fixes

* detect shadowed bmcp installations ([#5](https://github.com/sirob-tech/boris-mcp-cli/issues/5)) ([6bb7979](https://github.com/sirob-tech/boris-mcp-cli/commit/6bb7979b08586ccffe3b7e083cc5ee01583a469a))

## [0.2.0](https://github.com/sirob-tech/boris-mcp-cli/compare/v0.1.2...v0.2.0) (2026-06-18)


### Features

* add Kiro install target ([#1](https://github.com/sirob-tech/boris-mcp-cli/issues/1)) ([f777aa4](https://github.com/sirob-tech/boris-mcp-cli/commit/f777aa42ec0215077d91bd55c9826f65d021273f))


### Bug Fixes

* inline BORIS instructions for Codex ([b4c6afc](https://github.com/sirob-tech/boris-mcp-cli/commit/b4c6afc03ce2a05573b4921cde58b833328a128c))
