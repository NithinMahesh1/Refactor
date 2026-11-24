# 10. Commit messages: one line with a type word

[Back to the README](../../README.md)

- Context: the first commits of this repository have messages of one sentence. The other
  open-source repository of the maintainer uses Conventional Commits, a common format for
  commit messages.
- Decision: a commit message is one line: a type word of Conventional Commits, a colon and a
  space, then one sentence. The sentence starts with a lower-case letter and has no full stop
  at the end. For example: `fix: release a child that did not stop`. There is no scope (no
  text in brackets after the type word), no body and no second line.
- The type words: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`,
  `style` and `revert`. [CONTRIBUTING.md](../../CONTRIBUTING.md) says what each one is for.
- Why: the same style as the other repository of the maintainer. The type word shows at once
  what kind of change a commit is. One line keeps the history short; a longer explanation
  goes into a change note in [docs/changes/](../changes/README.md).
- What it means for you: write your commit messages in this form. Commits that are already
  public are never rewritten, so older commits have messages without a type word.
