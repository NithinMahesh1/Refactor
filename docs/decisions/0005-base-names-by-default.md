# 5. Base names only, unless you ask for paths

[Back to the README](../../README.md)

- Decision: the output shows the base name of the file (for example `hello`), never its
  folder, unless you add `--show-path`.
- Exception: the end of the Ghidra output in an `engine_failed` record. In it, only your home
  folder, your user name and the machine name are hidden.
- Why: a folder path can hold your user name or the name of a project. The output goes into
  the context of an agent, and from there it can go into a report or a message.
- What it means for you: add `--show-path` only when you want full paths in the output. It
  also changes the `id` of the record.
