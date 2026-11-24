# Change notes

[Back to the README](../../README.md)

Each commit message is one line: a type word, a colon and a space, then one sentence (the
rule: [decision 10](../decisions/0010-commit-messages.md)). There is no body. When a change
needs a longer explanation, add a change note to this folder in the same commit.

[CHANGELOG.md](../../CHANGELOG.md) lists the changes that a user sees, for each version. A
change note explains one change in more detail.

## Rules

- File name: `<YYYY-MM-DD>-<short-name>.md`. The date is the day of the commit. The short name
  is a few lower-case words joined with `-`.
- Line 1 is the title (`# ...`). Line 3 is `[Back to the README](../../README.md)`. A test
  checks it.
- One note for each change. Do not edit an old note; write a new one.
- Content, in this order: what changed, why, how it was checked, what it does not cover.
- Short sentences and plain words. Explain each technical term the first time it appears.
- No private data: run `node tools/check-leaks.mjs` before the commit.

## Example (invented)

The commit message:

```
feat: add the page number to the coverage of functions and strings records
```

The note `docs/changes/2026-12-01-page-number.md`:

```markdown
# The coverage of a page names its page number

[Back to the README](../../README.md)

- What changed: the `coverage` of a `functions` or `strings` record has a new field `page`,
  the number of the page (1 for the first page). So each such record has a new `id`.
- Why: an agent that reads many pages can name the page in its answer.
- How it was checked: two new tests in `tests/ghidra-query.test.mjs` (the first page and the
  third page); the full test suite passes on Linux, macOS and Windows.
- Not covered: a `decompile` record has no pages, so it has no `page` field.
```

This example is invented: the repository has no such change.
