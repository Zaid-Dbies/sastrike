<div align="center">

<img src="docs/logo.svg" width="96" alt="Sastrike logo" />

# Sastrike

**Next Generation of Static analysis that checks its own findings.**

A source-code security scanner that runs on your own computer. Open-source engines map the code,
AI agents review what they find, and each finding is checked against the real source before you see it.

[Quick start](#quick-start) · [Screenshots](#screenshots) · [How it works](#how-it-works) · [Features](#features) · [Installation](#installation) · [Configuration](#configuration) · [Security](#security)

</div>

---

Sastrike is a local SAST workbench. Parsers and open-source engines build a searchable index of
your project: routes, functions and data flows. AI agents then review the code one feature at a
time, a second agent audits their findings, and you approve or reject what is left. You see the
estimated cost before any code is sent to a model, and nothing is sent until you agree.

- **Engines first, AI second.** Opengrep, Psalm, PHPStan, Bandit and a dependency checker run
  before any model call, and their results give the agents something concrete to reason about.
- **Findings are checked.** A finding that names a file or line that does not exist, or quotes
  code that is not there, is dropped before it reaches you.
- **Cost shown first.** Every scan starts with an estimate and a spending limit. The scan pauses
  when it reaches the limit.
- **Secrets stay home.** Keys, passwords and tokens are redacted from the source before anything
  is sent, and every outgoing message is redacted a second time.
- **Your choice of AI.** Use a key from OpenAI, Claude, Gemini, OpenRouter, Groq, DeepSeek, Mistral
  or xAI, or a model on your own machine, and name the model you want.
- **You decide.** Findings wait for your approval. Your decisions are remembered, so a finding you
  rejected does not come back while the code is unchanged.
- **Runs locally.** The web UI listens on your machine only, behind an account you create on
  first use.

---

## Quick start

With Docker, nothing else needs to be installed:

```sh
git clone https://github.com/Zaid-Dbies/sastrike.git
cd sastrike
./start.sh
```

Open the link it prints. The first visit asks you to create an account, then to choose your AI
provider and paste its API key. After that:

1. **New scan.** Upload a `.zip` of the project.
2. **Estimate.** Read what would be scanned, what it would cost and what would be sent.
3. **Start scan.** This is the first step that costs money.
4. **Review.** Approve or reject each finding.
5. **Results.** Read the findings and download the report.

You need Docker and an API key from one AI provider: OpenAI, Claude (Anthropic), Gemini (Google),
OpenRouter, Groq, DeepSeek, Mistral or xAI. See [AI providers](#ai-providers). To run Sastrike
without Docker, see [From source](#from-source).

---

## Screenshots

| Dashboard | New scan |
| --- | --- |
| ![The dashboard with totals and one card per scan](docs/screenshots/dashboard.png) | ![Choosing the code, a spending limit and the scan options](docs/screenshots/new-scan.png) |

| Estimate and consent | Live scan |
| --- | --- |
| ![The estimate screen showing cost per step, files and what will be sent](docs/screenshots/estimate.png) | ![The live scan with its step tracker, spend and findings so far](docs/screenshots/live-scan.png) |

| Review | Results |
| --- | --- |
| ![Approving and rejecting findings, with progress and tabs](docs/screenshots/review.png) | ![The results screen with severity totals, the share box and tabs](docs/screenshots/results.png) |

| Shareable report | Setup |
| --- | --- |
| ![The single-page report that can be sent to someone else](docs/screenshots/share-report.png) | ![The setup screen with engines grouped by language](docs/screenshots/setup.png) |

| Create account |
| --- |
| ![The first-run screen where you create the local account](docs/screenshots/create-account.png) |

---

## How it works

A scan runs through these steps in order. Each step is saved, so a scan that stops can continue
from where it left off.

```
analysis set → estimate → consent → redaction → engines → validation → AI review → audit → approval → report
```

1. **Analysis set.** Sastrike detects the languages and decides which files to analyse. Vendor
   code, build output, generated files, tests and secret files are left out, each with a reason.
2. **Estimate.** It counts what the AI steps would cost with the configured models.
3. **Consent.** It shows what would be sent and to which provider. Nothing is sent before you agree.
4. **Redaction.** Secrets are replaced with placeholders in a copy of the source. The secrets it
   finds become findings of their own.
5. **Engines.** The static-analysis engines run and their results are merged into one code index.
6. **AI review.** An agent reviews the code one feature at a time, using the index to follow data
   from where it enters to where it is used.
7. **Audit.** A second agent re-checks each candidate and removes false positives.
8. **Approval.** The scan pauses. You approve or reject.
9. **Report.** A Markdown report and a SARIF file are written.

### Language support

Support is deepest for PHP with Laravel. Python and JavaScript/TypeScript are covered, with fewer
engines and rules behind them.

| Language | Frameworks detected | Engines | Custom rules |
| --- | --- | --- | --- |
| PHP | Laravel, plain PHP | Psalm, PHPStan, a Laravel-aware code reader, Blade template scanning | 15 |
| Python | Django, Flask, plain Python | Bandit, a Python AST reader | 4 |
| JavaScript/TypeScript | React, Node (Express), plain JS | a TypeScript code reader | 4 |

The secret scan, the dependency check and the upstream Opengrep rule set run on all three. Other
languages, such as Java, C#, Go and Ruby, are not supported: a project in one of them gets the
secret scan and little else.

---

## Features

### Findings you can check

- **Validation against the source.** Every AI finding must point at a real file and line, and its
  quoted code must match what is there.
- **A second opinion.** The Auditor agent reviews each candidate with the code in front of it and
  marks it true positive, false positive or unverified.
- **Corroboration.** A finding reported by more than one engine says so.
- **Coverage report.** The results list which files were analysed, skipped or failed to parse, so
  a short findings list is not mistaken for a clean bill of health.
- **Standard output.** Reports are written as Markdown and as SARIF 2.1.0.

### Control over cost and data

- **Estimate before every scan**, broken down by agent and model.
- **Spending limit per scan.** The scan pauses at the limit, and you can raise it and resume.
- **Egress preview.** `sastrike egress-preview <run_id>` writes out the exact requests a scan
  would send, without sending them.
- **Incremental scans.** After the first full scan of a project, later scans cover only the files
  that changed.
- **One scan, one process.** A scan cannot be run twice at the same time, so it cannot be billed twice.

### Memory

- **Your decisions are kept** per project. A finding you rejected stays hidden while its code is
  unchanged, and comes back, labelled, if the code changes.
- **Research.** `sastrike research` looks up new vulnerabilities for your stack and suggests rules.
  It runs only when you ask.

### Web UI

- **Account on first use**, created with a one-time code printed in the terminal.
- **Setup checklist** for the AI provider, model and key, the engines and Docker.
- **Upload** a zip of up to 1 GB, unpacked into its own folder and never executed.
- **Live view** of phases, findings and spend, with Stop and Resume.
- **Dashboard** with totals across every scan and one card per scan.
- **Review and results** screens, with tabs for code findings, dependencies, secrets and coverage.
- **Shareable report:** one self-contained page with the summary and findings, with no paths from
  your computer, ready to send.

---

## Installation

### With Docker

```sh
./start.sh                                    # starts Sastrike in the background and prints the link to open
docker compose exec sastrike sastrike ui link # prints the link again, whenever you need it
docker compose down                           # stops it
```

`./start.sh` runs `docker compose up -d`, waits until the web UI answers, and prints its address. On
the first start that is the one-time link for creating your account, with the setup code, so you do
not have to look for it in the container's log.

This starts three containers. The first holds the web UI, the Python and JavaScript engines,
Opengrep with its rules, and the dependency checker. The other two are for PHP projects and are
described below. The first build downloads everything and takes several minutes.

- **Your data** is kept in a Docker volume named `sastrike-data`: the account, the API key,
  uploads, scans and your decisions. It survives updates. `docker compose down -v` deletes it.
- **Another port:** `SASTRIKE_PORT=9000 ./start.sh`.
- **Update:** `git pull`, then `./start.sh --build`.
- **Forgot the password:** `docker compose exec sastrike sastrike ui reset-account`.
- **Scan a folder without zipping it:** put it in the `projects` folder next to `docker-compose.yml`,
  or start Sastrike with the folder that already holds your projects:
  `SASTRIKE_PROJECTS=~/code ./start.sh`. On the New scan screen, choose "Use a folder on this
  computer" and pick the project from the list, or type its path as it is on your computer.
  Sastrike can read that one folder and cannot write to it. It sees nothing else on your computer,
  so a path outside that folder is refused.

The port is published on `127.0.0.1` only, so the page is reachable from your computer and
nowhere else. Leave it that way: Sastrike is built for one person on one machine.

#### PHP projects

PHP code is analysed by Psalm, PHPStan and a Laravel-aware code reader. PHPStan and Psalm load
parts of the project they analyse, so they run away from Sastrike itself, in two containers that
`docker compose up` starts for you:

- **`php-tools`** runs the analysis. It has no network, a read-only system, and none of Sastrike's
  data (no API key, no account). Each job gets a copy of the code and runs as a separate
  low-privilege user. After every job the container kills what is left running and empties its
  scratch space.
- **`php-composer`** downloads the packages a project names in `composer.json`, with composer
  plugins and scripts switched off. It has a network, and it is given the composer files only,
  never the code.

Sastrike passes work to them through a shared folder each. It does not start containers itself,
so it is not given the Docker socket.

The Docker setup was tested on macOS with Apple silicon. An earlier version of `docker compose up`
also ran on Linux (Kali, ARM64); the PHP containers have not yet been tested on Linux, and nothing
has been tested on an Intel machine.

### From source

For development, or to run without Docker. This needs macOS and Python 3.12.

```sh
brew install uv                    # once
uv sync --all-groups               # creates .venv with Python 3.12
uv run sastrike engines install    # the scanner engines; each step asks first
uv run sastrike ui
```

To check the setup from the command line:

```sh
uv run sastrike engines status
uv run sastrike models ping        # one small paid call, a fraction of a cent
```

PHP projects are analysed inside a Docker container, so Docker has to be running before you scan
one. Python and JavaScript projects do not need it.

---

## Configuration

| File | What it holds |
| --- | --- |
| `.env` | The API key and machine-local settings. Copy `.env.example`. Never committed. |
| `config/sastrike.yaml` | Which files are scanned, budgets, the UI port, limits for live checks. |
| `config/models.yaml` | The model used by each agent, and the price table used for estimates. |
| `config/engines.yaml` | Which static-analysis engines run. |
| `config/targets.yaml` | Per-project overrides, such as a larger budget. |

Only the `.env` file in the Sastrike folder is read. A `.env` in the project you scan is ignored.

Model names and prices change. Check them against your account with `sastrike models list` before
you trust an estimate.

### AI providers

Choose the provider on the Setup page, next to the key. The same choice can be made in `.env`.

| Provider | `SASTRIKE_PROVIDER` | Key | Models when none is named |
| --- | --- | --- | --- |
| OpenAI | `openai` (default) | `OPENAI_API_KEY` | the ones under `agents:` in `config/models.yaml` |
| Claude (Anthropic) | `anthropic` | `ANTHROPIC_API_KEY` | `claude-opus-5-5`, `claude-sonnet-5-5`, `claude-haiku-5-5` |
| Gemini (Google) | `gemini` | `GEMINI_API_KEY` | `gemini-4-carbon`, `gemini-4-neon`, `gemini-4-hydrogen`, `gemini-3.5-flash-lite` |
| OpenRouter | `openrouter` | `OPENROUTER_API_KEY` | none: name the model |
| Groq | `groq` | `GROQ_API_KEY` | none: name the model |
| DeepSeek | `deepseek` | `DEEPSEEK_API_KEY` | none: name the model |
| Mistral | `mistral` | `MISTRAL_API_KEY` | none: name the model |
| xAI (Grok) | `xai` | `XAI_API_KEY` | none: name the model |
| Any other OpenAI-compatible service, or a local model | `custom` | `OPENAI_API_KEY` | none: name the model |

**Choosing the model.** Leave the model box empty and each step uses the provider's model for its
size: the strongest for finding and checking bugs, smaller ones for the report and the planning.
Type a model name, such as `claude-opus-5-5`, and every step uses that model. In `.env` this is
`SASTRIKE_MODEL`.

**The Auditor's own model.** The Auditor is the second AI step. It re-checks every finding and
removes false positives. Under "Your own prices, and another model for the Auditor" on the Setup
page you can name a different model for it, from the same provider. In `.env` this is
`SASTRIKE_AUDITOR_MODEL`. Leave it empty and the Auditor uses the same model as the other steps.

**Prices.** Every amount Sastrike shows comes from a real price. It is never a stand-in. A model's
price is taken from the first of these that has one:

1. the price you typed on the Setup page;
2. the price the service publishes. OpenRouter publishes one for every model, and Sastrike reads
   that public list again for every estimate, so the estimate uses the price of that moment. The
   request carries nothing about you or your code. If OpenRouter cannot be reached, the last list
   that was read is used, and the estimate shows when it was read;
3. the price table in `config/models.yaml`, which covers the OpenAI, Claude and Gemini models
   listed above.

The Setup page shows the price counted for each model in use and where it comes from. A model with
no price from any of the three has none: Setup says so, and a scan is not estimated or started
until you type the price.

**What a scan really cost.** OpenRouter states in every answer what the call cost. Sastrike records
that amount as the spend, so the total matches your OpenRouter bill. For other services the spend is
the tokens the service counted, at the price above.

**Your own prices.** For a model from Groq, DeepSeek or any other service, type what the service
charges on the Setup page: the input price, the output price and, if you know it, the cached input
price, in US dollars per million tokens. The estimate and the spending limit then use your numbers.
Your price also wins over the table when the same model costs something else where you buy it. In
`.env` these are `SASTRIKE_PRICE_INPUT`, `SASTRIKE_PRICE_OUTPUT` and `SASTRIKE_PRICE_CACHED_INPUT`
for `SASTRIKE_MODEL`, and `SASTRIKE_AUDITOR_PRICE_INPUT`, `SASTRIKE_AUDITOR_PRICE_OUTPUT` and
`SASTRIKE_AUDITOR_PRICE_CACHED_INPUT` for the Auditor's model. A price needs the model it belongs
to: with the model box empty, the recommended models and their table prices are used.

**What the estimate is.** The estimate is the size of your project in tokens, multiplied by what a
measured reference scan used per token of code, at the price above. Nothing is added on top, and a
step the scan does not run is not counted. The estimate screen lists what the figure rests on: each
model's price, where the price is from, and whether finished scans on this computer have corrected
it yet. The spending limit is what stops a scan that costs more than estimated.

**How the estimate is corrected.** After a scan finishes, Sastrike compares what each step cost with
what it estimated and corrects the next estimate by the typical difference of the last ten scans. A
scan in which part of the AI review failed, for example because the service refused requests, is
left out, and the correction is kept between a quarter and four times the calculated cost, so one
unusual scan cannot make the next estimate useless.

**`custom`** is set in `.env` only, with `OPENAI_BASE_URL` pointing at the service (for Ollama,
`http://localhost:11434/v1`). The web UI does not offer it, because an address typed into a web form
could send your code anywhere. The model must support tool calling. Give its price in `.env` too;
for a model that runs on your own computer, set `SASTRIKE_PRICE_INPUT=0` and
`SASTRIKE_PRICE_OUTPUT=0`.

**Where `.env` is.** From source it is the `.env` file in the Sastrike folder. With Docker the
container does not read that file: it keeps its own in the data volume, and the Setup page writes
it. Use the Setup page there for the provider, the key, the model and the prices.

**What is tested.** OpenAI has been used for real scans. The Claude, Gemini and other connectors are
covered by automated tests that fake the provider's replies. No scan has been run against those
services yet, so treat them as new and check the key on the Setup page first.

### Where things are stored

- `runs/<run_id>/`: everything about one scan, including findings, the report and the event log.
- `kb/`: your approve and reject decisions.
- `targets/`: uploaded projects.
- `prices/`: the last price list read from OpenRouter.
- `~/.sastrike/`: the web UI account, and the downloaded Opengrep binary and rules.

The first four are ignored by git.

With Docker, all of these live together in the data volume. Outside Docker, setting
`SASTRIKE_DATA_DIR` to a folder does the same.

---

## Command line

Everything the web UI does is also available from the terminal, along with features the UI does
not have yet.

```sh
uv run sastrike analysis-set <folder>        # which files would be scanned, and why others are skipped
uv run sastrike scan <folder> --dry-run      # cost estimate only; no model call
uv run sastrike scan <folder>                # full scan; asks for consent first
uv run sastrike scan <folder> --smoke        # same, with a 1 USD limit
uv run sastrike resume <run_id>              # continue a paused or interrupted scan
uv run sastrike approve <run_id>             # approve or reject findings
uv run sastrike ui reset-account             # forgot the web UI password
```

| Command | Purpose |
| --- | --- |
| `sastrike index` | Build the code index only. No AI. |
| `sastrike coverage` | Show which files were analysed, skipped or failed to parse. |
| `sastrike query` | Look up routes, flows and files in a scan's index. |
| `sastrike runs list`, `runs show` | Inspect past scans. |
| `sastrike kb` | Review the decisions you made on findings, and the lessons kept from them. |
| `sastrike research` | Look up new vulnerabilities for your stack and suggest rules. |
| `sastrike live` | Confirm a finding against a running copy of an application you own. |
| `sastrike eval` | Score a scan against an answer key. See `targets/README.md`. |

Run `uv run sastrike <command> --help` for the options of any command.

---

## Development

```sh
uv run pytest -q
uv run ruff check src tests
```

The tests make no network calls and need no API key. Tests that need Docker are skipped when
Docker is not running. The tests check secret detection with fake, secret-shaped values that are
built while the tests run (see `tests/fake_secrets.py`); none of them is a real credential.

## Architecture

```
src/sastrike/contracts/     shared data shapes: findings, events, agent messages
src/sastrike/target/        project loading, stack detection, file selection
src/sastrike/engine/        static-analysis engines and SARIF import/export
src/sastrike/index/         the code index: routes, flows, feature slices
src/sastrike/redaction/     secret redaction and the consent prompt
src/sastrike/router/        model routing per agent, one backend per kind of AI provider
src/sastrike/governor/      cost estimates and spending limits
src/sastrike/agents/        the SAST and Auditor agents
src/sastrike/validation/    checks each finding against the real source
src/sastrike/orchestrator/  scan folders, checkpoints, resume, approvals, the scan lock
src/sastrike/kb/            memory of your decisions, rule adoption
src/sastrike/research/      vulnerability research
src/sastrike/live/          live checks
src/sastrike/report/        Markdown and SARIF reports
src/sastrike/dashboard/     the web UI: server, account, uploads, scan manager, pages
rules/sastrike/             Opengrep rules written for Sastrike
sidecars/                   PHP and TypeScript code readers
```

The web UI is plain HTML, CSS and JavaScript modules served by the same Python process. It has no
build step and loads nothing from the internet.

---

## Security

Sastrike reads code it does not trust and holds an API key that costs money, so the UI is built
with both in mind.

- **Local only.** The server binds to `127.0.0.1` and refuses any other host. In Docker it
  listens inside the container and the compose file publishes the port on `127.0.0.1` only.
- **Requests from other sites are refused.** Every API call needs a token that only the Sastrike
  page can read, and every change needs the page's own origin. A request without them is refused
  before its body is read.
- **One account.** The password is stored as a scrypt hash. Sign-in is limited to five wrong
  attempts a minute. The account protects the page; it does not encrypt your files.
- **Uploads are treated as hostile.** Paths that leave the upload folder, links, oversized archives
  and colliding names are rejected, and nothing from an upload is executed by Sastrike. The PHP
  tools, which do load project code, run in their own container without a network.
- **Scanned text stays text.** Finding titles, snippets and file names are never inserted into the
  page as markup, and a content security policy blocks inline scripts.
- **The key is never shown.** It is saved in a file only you can read and is not returned by any
  request or written to a log.

`sastrike live` sends real requests to a running application to confirm a finding. Use it only on
applications you own or are authorised to test. It refuses targets that are not registered, keeps
to the registered origin, limits its request rate, and logs every request it makes.

---

## Limits and disclaimer

- Sastrike finds candidate vulnerabilities. It does not prove that a project is free of them.
- AI findings can be wrong. Treat a report as input to a review.
- Scans cost money. Check the estimate before you agree.
- Scan only code you have the right to analyse, and run live checks only against systems you are
  authorised to test. You are responsible for how you use this tool.

---

## License

MIT. See [LICENSE](LICENSE).
