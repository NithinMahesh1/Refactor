# 4. One JSON document for each run

[Back to the README](../../README.md)

- Decision: each run of a script prints exactly one JSON document on stdout (the standard
  output). It is one of these:
  - an Evidence record on success;
  - an error record on failure;
  - for `ghidra-query.mjs check`, a check report.

  Only `--help` prints a help text instead.
- Why: an agent or another program can read the output without guessing. Each claim of an
  answer can name the `id` of its record.
- What it means for you: read stdout as JSON, and use the exit code:
  - 0: success;
  - 2: an error in the command or the file;
  - 3: an error of Ghidra;
  - 1: the script could not write its output, and there is no document.

  The format is in [evidence-format.md](../evidence-format.md).
