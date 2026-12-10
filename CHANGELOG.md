# Changelog

This file lists the changes that a user sees, for each version. A change note in
[docs/changes/](docs/changes/README.md) explains a single change in more detail.

## 0.1.0 (unreleased)

### Features

- The skill `rea`: an AI coding agent examines one program file without running it. In its
  answer, each claim names the Evidence record that supports it.
- `file-identity.mjs` gives the type, the size and the SHA-256 digest of a file, from one read
  of the file. The type comes from the first 4096 bytes: ELF, PE and Mach-O programs, and
  other common types such as ZIP, PDF and scripts.
- `safety-scan.mjs` looks for warning signs in one file, with fixed rules, and prints the
  verdict `no-signs` or `warnings` with its findings: a type that does not fit the name
  ending, programs and scripts, packed or encrypted parts, risky strings, hidden characters,
  and unsafe names or very high compression ratios in a ZIP archive. It only reads the file,
  and it never says that a file is safe. The skill now asks the user whether to run this scan
  before the work on a file, and stops and asks again after a warning.
- `ghidra-query.mjs` asks Ghidra, without a window, for the functions, the strings or the
  decompiled code of one function. It gives small pages, filters and a time limit, and it
  keeps a Ghidra project for each file in a cache folder. It refuses a wrong option value,
  such as a `--cursor` over 1000000000, before Ghidra starts. On Windows, when a path cannot be
  passed to the Ghidra launcher, the message says which path it is, for example
  `the skill folder`, and never shows the path itself. The `--help` text says that a query that
  waits for another query for the same file can take about twice `--timeout-sec`. It has not
  yet run on a real Ghidra.
- Each run of a script prints one JSON document. An Evidence record has an `id` that is
  computed from its content.
- Privacy and safety: no script opens a network connection, runs the file or changes it.
  Network and device paths are refused for the program file, the Ghidra folder and the cache
  folder. The output shows only the base name of the file, unless you ask for the full path.
  Only the end of the Ghidra output in an error record can hold other folder names.
- `tools/check-leaks.mjs`, for contributors: it checks the repository for private data before
  a commit.
