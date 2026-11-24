# Contributing to Refactor

Thank you for your help. Please read these rules before you open a pull request.

## Ways to help

- Report a fault or a wrong answer: open an issue at
  <https://github.com/NithinMahesh1/Refactor/issues>. Give the command, the output and your
  system, without private data.
- Run the Ghidra part with a real Ghidra and report the result. It has never run on a real
  Ghidra: [docs/status.md](docs/status.md) lists what to check.
- Make the documents clearer, or add tests for behaviour that no test holds yet.
- Before a large change or a new dependency, open an issue and agree on the plan first.

## Development setup

1. Get the repository with git.
2. Install Node.js 22 or later.
3. Run `npm test` in the top folder.

You do not need to run `npm install`: the project has no dependencies. The tests need no
Ghidra and no Java: a stand-in program takes the place of Ghidra.

## Project layout

| Path | What it holds |
|---|---|
| `skills/rea/SKILL.md` | The skill text that the agent reads. |
| `skills/rea/references/` | The reference files that the agent reads when a step needs them. |
| `skills/rea/scripts/` | The three scripts `file-identity.mjs`, `ghidra-query.mjs` and `safety-scan.mjs`. |
| `skills/rea/scripts/lib/` | The modules that the scripts share. |
| `skills/rea/scripts/ghidra/` | The Ghidra script `RefactorQuery.java`. |
| `tests/` | The tests (`*.test.mjs`). |
| `tests/support/` | The stand-in program for Ghidra and other help for the tests. |
| `tools/check-leaks.mjs` | The check for private data. |
| `docs/` | The documents: status, output format, troubleshooting, decisions, change notes. |
| `CHANGELOG.md` | The changes of each version that a user sees. |
| `.github/workflows/test.yml` | The test workflow. |

## Commit messages

- One line: a type word, a colon and a space, then one sentence. The sentence starts with a
  lower-case letter and has no full stop at the end. For example:
  `fix: release a child that did not stop`. No scope: write `fix: ...`, not `fix(run): ...`.
- The type words come from Conventional Commits, a common format for commit messages:
  - `feat`: a new feature;
  - `fix`: a fault is corrected;
  - `docs`: documents only;
  - `test`: tests only;
  - `refactor`: the code changes, the behaviour stays;
  - `perf`: the code becomes faster;
  - `build`: the package settings change;
  - `ci`: the test workflow changes;
  - `chore`: other work, for example an update of a pinned action;
  - `style`: only the layout of the code changes;
  - `revert`: an earlier commit is undone.
- No body and no second line. When a change needs a longer explanation, add a change note
  `docs/changes/<YYYY-MM-DD>-<short-name>.md` in the same commit. The rules and an example:
  [docs/changes/README.md](docs/changes/README.md). The decision:
  [docs/decisions/0010-commit-messages.md](docs/decisions/0010-commit-messages.md).

## No private data

The repository is public. Before each commit, run the leak check in the repository:

```
node tools/check-leaks.mjs
```

- It checks one git repository, always from its top folder: with no `--root`, the repository
  of the current folder; with `--root <folder>`, the repository that holds that folder.
- The first line of the output names the repository by the name of its top folder, never by
  its full path (`repository: <name>`; with `--json`, the key `repository`). A name that holds
  one of your private terms is hidden.
- It checks every file that git tracks or would track. `--staged` checks the staged content
  of the staged files instead: the content that `git add` put into the index (the list of
  changes for the next commit). `--history` also checks the names, the email addresses and
  the messages of all commits.
- Outside a repository, it stops with a usage error (exit code 2).
- It finds:
  - email addresses, except at `example.com`, `example.org` and `example.net`;
  - home-folder paths with a user name;
  - private network addresses and hardware addresses;
  - host names that end in `.local`;
  - secrets: private keys, and passwords, tokens and keys in assignments or in well-known
    forms;
  - the terms of your own private-terms file.
- Private terms: give a file with one term on each line, with `--private-terms <file>` or in
  the variable `LEAK_CHECK_PRIVATE_TERMS`. Keep that file outside the repository. The output
  never shows a term, only its number (`private term #3`).
- It skips binary files and files larger than 2 MB, and says so. It reports content that it
  cannot read as `unchecked`; the last line then ends with the number of unchecked files.
- A line that holds the marker `leak-check: allow` is not checked. Use it only for test data.
- Exit codes: 0 no finding, 1 findings or unchecked content, 2 a usage error. `--json` prints
  the result as JSON.
- In a git hook (a script that git starts, for example before each commit), start the tool in
  the top folder of the repository and without `--root`: then git gives it the index of the
  commit. The variable `GIT_INDEX_FILE` (git sets it for a hook) must name an index file in
  the git folder of the checked repository. Else the tool stops with a usage error.
- In the author and committer email fields of `--history`, a GitHub no-reply address (an
  address at `users.noreply.github.com`) is allowed. In the committer email field, the
  address that GitHub writes for a commit made on its web site is allowed too. Anywhere else,
  such an address is found.
- Not found: a password in the YAML form `password: value` without quotes.

## Tests

- Run `npm test`. It runs `node --test tests/*.test.mjs` and needs Node.js 22 or later, no
  package and no Ghidra.
- Every change of behaviour comes with a test. A pull request must keep all tests passing.
- Tests use `node:test` and `node:assert/strict`. A test that needs files makes a new
  temporary folder with `fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'))` and
  removes it at the end.
- Some tests need Windows (for example `cmd.exe` and `taskkill`). They are skipped on other
  systems. The test workflow runs the tests on Linux, macOS and Windows with Node.js 22.
- The Ghidra tests never start a real Ghidra. They use the stand-in program
  `tests/support/fake-analyze-headless.mjs`, through the variable `REFACTOR_ENGINE_COMMAND`
  (a JSON array: a program and its first arguments). This variable is for tests only. It
  replaces the Ghidra launcher with another program, so the skill text never names it.

## Code rules

- Plain JavaScript modules (`.mjs`) for Node.js 22 or later.
- 2 spaces for each indent level, single quotes, semicolons, lines of 100 characters or
  fewer, braces around the body of each `if`, `else`, `for` and `while`.
- The prefix `node:` on each built-in module. A JSDoc comment (a comment that describes the
  inputs and the output) on each exported function.
- Return new objects. Never change an argument.
- Each process start goes through `runProcess` in `skills/rea/scripts/lib/run.mjs`. A test
  checks that no other file imports the child process module.
- Errors with a code come from `codedError` in `skills/rea/scripts/lib/evidence.mjs`.
- No network: no script and no tool imports a network module or calls `fetch`. A test checks
  it.
- No script runs, changes or deletes the file that it examines.

## Dependencies

- The project has no runtime dependency and no development dependency. Please open an issue
  and discuss it before you add one.
- `package.json` has one script, `test`, so npm starts no other script by itself (no install
  script, no script before or after the tests). It stays private (`"private": true`). Tests
  check both.

## The test workflow

- `.github/workflows/test.yml` runs `npm test` on each push to `main` and on each pull request
  for `main`.
- It has `permissions: {}`: its token has no permissions. The checkout works only because the
  repository is public. If the repository is ever made private, the checkout step fails. Then
  give the job the permission `contents: read`.

## Documentation

- Write in plain English: short sentences, and explain each technical term the first time it
  appears.
- Change the documents in the same commit as the behaviour: `README.md`, `docs/`,
  `skills/rea/SKILL.md`, `skills/rea/references/` and the `--help` texts of the scripts.
- Add one line to `CHANGELOG.md` for each change that a user sees.

## Pull requests

- One focused change for each pull request.
- Commit messages follow the rule at the top of this file.
- `npm test` passes, and the tests cover the change.
- `node tools/check-leaks.mjs` gives 0 findings.
- The documents are changed with the behaviour.
- No new dependency without an agreed issue.
- AI-assisted work is welcome when the author has read the whole diff.

## Updates of the workflow actions

- `.github/dependabot.yml` lets Dependabot update the pinned GitHub Actions of the test
  workflow, once a month, and nothing else. Dependabot is a GitHub service that opens pull
  requests for new versions.
- Each Dependabot pull request gets a read-only review and the maintainer's yes before a merge.

## Security problems

Do not open a public issue for a security problem. See [SECURITY.md](SECURITY.md).
