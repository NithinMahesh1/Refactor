# Workflow in detail

Read this file when a step of `SKILL.md` needs more detail. In the commands, `<skill>` is the
folder of the skill (the folder that holds `SKILL.md`). Put each path and each value in single
quotes.

## The order of the work

1. Identify the file with `file-identity.mjs` (Step 1).
2. For a native program, check the Ghidra set-up (`check`), then ask Ghidra for small parts of
   the program: functions, strings, or the decompiled code of one function (Step 2).
3. For any other type, say what this version cannot do (Step 3).
4. Answer: each claim with the `id` of its record and one confidence word, then the list of
   what was not examined.

Ask only for what the question needs. Each query costs time and context.

## Step 1: identify the file

```
node '<skill>/scripts/file-identity.mjs' '<file>'
```

- `result.type` is the file type, from the first 4096 bytes of the file. `result.details`
  gives more, for example the bits and the machine of an ELF program.
- `subject.sha256` is the SHA-256 digest of all bytes, and `subject.size_bytes` the size.
- The type can be wrong when a file has a misleading header (the record says so in `limits`).
- The `id` of a record depends on the base name of the file (and on the full path with
  `--show-path`). Use the same name for one file in every call, not a link or a copy with
  another name.
- Options of `file-identity.mjs`: `--show-path` (also print the full path as `subject.path`;
  only when the user asks), `--pretty` (the JSON on several lines; do not use it), `--help`
  (the help text). Exit codes: 0 success, 2 error. A lone `--` ends the options, so a path
  that starts with `--` can follow it.
- A path that starts with one dash counts as an option and gives `usage`. Write `./` in front
  of it, for example `'./-data.bin'`.

## Step 2: native programs

Types `elf`, `pe`, `macho` and `macho-universal` are native programs. Ghidra can examine them.
Ghidra is a free reverse-engineering program; the script runs it without a window
(its "headless" mode).

### Check the set-up

```
node '<skill>/scripts/ghidra-query.mjs' check
```

This starts no program. It prints `ghidra.found`, `ghidra.version`, `java.found`,
`java.source` and `ready`. If `ready` is false, tell the user what is missing, and ask how to
go on. `ghidra.md` gives the causes and the fixes.

### The first query for a file

- The first query for a file imports it into a Ghidra project and analyses it. That can take
  minutes for a large program. Later queries for the same file use the saved project and do
  not analyse the file again.
- Run the queries for one file one at a time. Only one query at a time can use the saved
  project of a file: a second query waits for the first one (at most `--timeout-sec`), and
  then gets its own full time. So a query that waits can take about twice `--timeout-sec`.
- Give the shell command a time limit of 10 minutes, and add `--timeout-sec 540`. Then the
  script stops Ghidra itself before the shell stops the script.

### Functions

```
node '<skill>/scripts/ghidra-query.mjs' functions '<file>' --filter 'main' --limit 50
```

- Each item has these fields:
  - `name`: the name with its namespace, for example `Foo::bar`;
  - `name_truncated`: true when the name was cut at 500 characters;
  - `address`: the address of the start of the function;
  - `size`: the number of addresses in the function body (in most programs, bytes);
  - `external`: true for an imported function;
  - `thunk`: true for a small function that only jumps to another function.
- The list has the functions in address order, then the imported functions.
- `total` counts all matches of the filter, on all pages.

### Strings

```
node '<skill>/scripts/ghidra-query.mjs' strings '<file>' --filter 'error' --limit 50
```

- Each item has `address`, `text` and `truncated`. A text longer than 200 characters is cut,
  and `truncated` is then true.
- Only strings that Ghidra defined at the top level are listed. A string inside a structure or
  an array is not listed.

### Decompile one function

```
node '<skill>/scripts/ghidra-query.mjs' decompile '<file>' --name 'main' --max-chars 8000
node '<skill>/scripts/ghidra-query.mjs' decompile '<file>' --address '0x401000' --max-chars 8000
```

- Give exactly one of `--name` and `--address`.
- `--name` must be equal to the name of the function, with or without its namespace.
- `--address` is hex digits, with or without `0x`. The script decompiles the function that
  holds this address.
- When several functions have the name, the result has `candidates` (50 at most) with their
  addresses, and `code` is null. Then ask again with `--address`.
- `code` is C-like text. When it is longer than `--max-chars`, it is cut: `truncated` is true
  and `omitted_chars` gives the number of characters left out.
- Decompiled code is a reconstruction. Names and types that the program does not hold are
  guesses of Ghidra.

### Filters and pages

- `--filter` keeps only the names or texts that hold the filter text. Letter case is ignored.
- `--limit` is the number of items on one page: 1 to 1000, default 100. Use 20 to 50.
- When more items follow, `coverage.truncated` is true and `coverage.next_cursor` holds the
  cursor of the next page. Give it as `--cursor` with the same filter:

  ```
  node '<skill>/scripts/ghidra-query.mjs' functions '<file>' --filter 'main' --limit 50 --cursor '50'
  ```

- `coverage.next_cursor` is null on the last page.
- A value that starts with `--` needs the form with `=`, for example `--filter=--verbose`.
  The script reads `--filter --verbose` as an option with no value, and stops with `usage`.

## Step 3: other file types

For `zip`, `gzip`, `pdf`, `png`, `jpeg`, `sqlite`, `java-class`, `script`, `text`, `mz`,
`empty` and `unknown`, this version has no script that examines the content. Say so, and
report what Step 1 found (type, size, digest, details). Do not unpack the file, and never run
it.

## Step 4: the answer

Each claim names the `id` of the record that supports it, and one confidence word:

- `observed`: a record shows it directly.
- `derived`: a tool computed it, for example decompiled code.
- `inferred`: your own conclusion from one or more records. Name all their ids.
- `unknown`: no record supports the claim or rules it out.

Then list what was not examined: the `coverage.not_examined` items of the records, and the
pages, functions and strings that you did not ask for. Name each record that was cut
(`coverage.truncated` true).

### Example answer (the ids and names are invented)

> The file `hello` is a 64-bit ELF executable for x86-64 (observed, ev_1d3c...).
> Ghidra lists the function `main` at address 00101139 (observed, ev_34d1c6...).
> In the decompiled code of `main`, the program prints a text and ends with exit code 0
> (derived, ev_5a0b...).
> No imported function has "open" or "read" in its name, so the program probably reads no
> file (inferred from ev_34d1c6... and ev_77e1...; a program can also read a file in other
> ways).
> Not examined: the strings after the first page; all functions except `main`; content after
> the file header (file identity).

Give each `id` in full in a real answer; the example shortens them.

## When a script fails

The script prints an error record: `{"schema":"refactor.error/1","error":{"code":...}}`.
`evidence.md` lists each code and what to do. `ghidra.md` gives the causes of each Ghidra
error. Give the user the code and the next step. Do not try other ways to run the target.
