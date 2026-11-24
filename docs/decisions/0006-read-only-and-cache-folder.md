# 6. Read only, and a cache folder of its own

[Back to the README](../../README.md)

- Decision: no script runs, changes or deletes the file that it examines. The Ghidra projects
  go to the cache folder of your user (or to the folder in `REFACTOR_CACHE_DIR`), never beside
  the file.
- Why: the file can be harmful, so it must never run. A change would also make the digest in
  the records wrong. A project beside the file would change the folder of the file.
- What it means for you: the cache folder holds a copy of each program that Ghidra examined.
  Remove the folder when you do not need it, or use `--no-cache`. The places of the cache
  folder are in [the README](../../README.md).
