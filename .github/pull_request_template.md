## Summary

<!-- What does this pull request change? One or two sentences. -->

## Why

<!-- Why is the change needed? If there is an issue for it, give its number. -->

## How I tested it

<!-- The commands that you ran, and what they printed. -->

## Checklist

- [ ] Each commit message is one line: a type word, a colon and a space, then one sentence, for
      example `fix: release a child that did not stop` (see `CONTRIBUTING.md`).
- [ ] `npm test` passes.
- [ ] Tests cover the change.
- [ ] The docs changed in the same commit as the behaviour (`README.md`, `docs/`, the skill
      text in `skills/rea/`, the `--help` texts).
- [ ] `node tools/check-leaks.mjs` gives 0 findings, and the change holds no keys, passwords,
      real paths, user names, host names, network addresses or other private data.
- [ ] No new dependency.
- [ ] I read and understood the whole diff, also the AI-assisted parts. (AI-assisted work is
      welcome when its author has read all of it.)
