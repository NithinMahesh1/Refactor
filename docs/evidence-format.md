# The output format: Evidence records, error records and the check report

[Back to the README](../README.md)

Each run of a script prints one JSON document on stdout, and nothing else. The document is on
one line; with `--pretty` it is on several lines. (`--help` prints a help text instead.) There
are three kinds:

| Kind | `schema` | When | Exit code |
|---|---|---|---|
| Evidence record | `refactor.evidence/1` | A script answered. | 0 |
| Error record | `refactor.error/1` | A script could not answer. | 2 or 3 |
| Check report | `refactor.check/1` | `ghidra-query.mjs check` | 0 |

Exit code 1 with no document means that the script could not write its output (for example a
full disk). A reader that closes the output early (for example `head`) does not change the
exit code.

## Evidence record

Example: `node skills/rea/scripts/file-identity.mjs hello.sh --pretty` for a file `hello.sh`
of 21 bytes that holds the two lines `#!/bin/sh` and `echo hello`:

```json
{
  "schema": "refactor.evidence/1",
  "id": "ev_0ecabc013a978dbf75d6d2252cfb92d4",
  "subject": {
    "name": "hello.sh",
    "sha256": "bfdeaeb08cffb6a36438bcd12dda25417e3cdd36f1e7e482a2849d539225288b",
    "size_bytes": 21
  },
  "tool": {
    "name": "file-identity",
    "version": "0.1.0",
    "engine": null
  },
  "operation": "identify",
  "parameters": {},
  "confidence": "observed",
  "result": {
    "type": "script",
    "details": {
      "interpreter": "/bin/sh"
    },
    "size_bytes": 21
  },
  "coverage": {
    "examined": "first 4096 bytes for the type; all bytes for the digest",
    "not_examined": [
      "content after the header was not interpreted"
    ],
    "truncated": false,
    "next_cursor": null
  },
  "limits": [
    "The type comes from the first bytes only. A file can carry a misleading header."
  ]
}
```

The fields always come in this order: `schema`, `id`, `subject`, `tool`, `operation`,
`parameters`, `confidence`, `result`, `coverage`, `limits`.

| Field | Type and rule | Meaning |
|---|---|---|
| `schema` | text, always `refactor.evidence/1` | The kind and version of the format. |
| `id` | `ev_` and 32 lower-case hex characters | A name for this record, computed from its content (see "The id"). |
| `subject.name` | text, not empty | The base name of the file, without its folder, spelt as in the path that was given. |
| `subject.sha256` | 64 lower-case hex characters | The SHA-256 digest of all bytes of the file. |
| `subject.size_bytes` | whole number, 0 or more | The size of the file in bytes. |
| `subject.path` | text, only with `--show-path` | The full path of the file. |
| `tool.name` | text, not empty | `file-identity` or `ghidra-query`. |
| `tool.version` | text, not empty | The version of the scripts, `0.1.0`. |
| `tool.engine` | `null`, or `{ "name", "version" }` | The program that did the analysis: `null` for `file-identity`; `{ "name": "ghidra", "version": ... }` for `ghidra-query`, with the version from the Ghidra result, or `unknown`. |
| `operation` | text, not empty | `identify`, `functions`, `strings` or `decompile`. |
| `parameters` | object of JSON data | The values of the query (see "Results"). `{}` for `identify`. |
| `confidence` | `observed`, `derived` or `inferred` | How direct the result is (see "Confidence"). |
| `result` | object of JSON data | The answer (see "Results"). |
| `coverage.examined` | text, not empty | What the tool looked at, in words. |
| `coverage.not_examined` | list of texts | What the tool did not look at, in words. |
| `coverage.truncated` | true or false | True when the answer is not complete. |
| `coverage.next_cursor` | text of digits, or `null` | The `--cursor` value for the next page, or `null` on the last page. |
| `limits` | list of texts | Known limits of this kind of answer. |

"JSON data" is `null`, true or false, a finite number, a text, a list, or an object of such
values. Lists and objects are nested at most 100 levels deep (`parameters` and `result` are
level 1). A record is frozen: no code can change it after it is made.

## The id

`id` is `ev_` and the first 32 hex characters of the SHA-256 digest of the record without its
`id` field, written as canonical JSON:

- the keys of each object sorted in the order of their UTF-16 code units (the default sort
  order of JavaScript), at every level;
- the items of each list in their own order;
- no white space between the parts.

So the same content always gives the same `id`, and a change in any field gives a different
`id`. This also holds for fields that do not describe the file:

- `subject.name` is the base name of the path as it was typed. The folder part does not count:
  `./hello` and `hello` give one `id`. On Windows, `SAMPLE.TXT` and `sample.txt` name one
  file, but give two names and so two ids. A symbolic link gives the name of the link.
- `--show-path` adds `subject.path`, so the `id` changes.
- Each page, filter and limit of a query is in `parameters`, so each has its own `id`.

The `id` is a name for a record, not a signature. It does not prove which program made the
record, or that the content is true.

## Confidence

| Value | Meaning | Set by |
|---|---|---|
| `observed` | Read from the bytes of the file, or listed by Ghidra from its analysis. | `identify`, `functions`, `strings` |
| `derived` | Computed from the file by a tool; it can be wrong in details. | `decompile` |
| `inferred` | A conclusion that rests on other records. | No script sets it in version 0.1.0. |

## Results

### `identify` (file-identity.mjs)

- `parameters`: `{}`. `confidence`: `observed`. `tool.engine`: `null`.
- `result`: `{ "type", "details", "size_bytes" }`.
- `coverage.examined`: `first 4096 bytes for the type; all bytes for the digest`.
- `coverage.not_examined`: `content after the header was not interpreted`.
- `limits`: `The type comes from the first bytes only. A file can carry a misleading header.`
- The script reads the file once: the digest, the size and the first bytes come from the same
  read. When the size changes during the read, the answer is the error `unreadable`.

The type comes from the first 4096 bytes. The first rule that matches, in this order, gives
the type:

| `type` | Rule | `details` |
|---|---|---|
| `empty` | The file has 0 bytes. | none |
| `elf` | Bytes `7f 45 4c 46`. A file of only 3 bytes `7f 45 4c` also gives `elf`, with `incomplete`. | `bits`: 32 or 64 (byte 4). `endian`: `little` or `big` (byte 5). `kind` from `e_type`: 1 `relocatable`, 2 `executable`, 3 `shared-object`, 4 `core`, other `type-<n>`. `machine` from `e_machine`: 3 `x86`, 62 `x86-64`, 40 `arm`, 183 `arm64`, 243 `riscv`, other `machine-<n>`. Without a known byte order, `kind` and `machine` are left out. |
| `pe` | `MZ` at offset 0, and `PE` and two zero bytes at the offset that is stored at 0x3C. | `machine`: 0x14c `x86`, 0x8664 `x86-64`, 0x1c0 `arm`, 0xaa64 `arm64`, other `machine-<hex>`. `format`: `PE32` for the optional-header magic 0x10b, `PE32+` for 0x20b, other `magic-<hex>`. `dll`: true when bit 0x2000 of the characteristics is set. |
| `mz` | `MZ` at offset 0, but no PE header was found. | none. `pe_header: "outside the bytes read"` when the stored offset is inside the file but after the first 4096 bytes. |
| `macho` | The first 4 bytes are `fe ed fa ce`, `ce fa ed fe`, `fe ed fa cf` or `cf fa ed fe`. | `bits` and `endian` (from the 4 bytes). `cpu`: 7 `x86`, 0x01000007 `x86-64`, 12 `arm`, 0x0100000c `arm64`, other `cpu-<n>`. `kind` from `filetype`: 1 `object`, 2 `executable`, 6 `dylib`, 8 `bundle`, other `filetype-<n>`. |
| `java-class` | Bytes `ca fe ba be`, and the big-endian 32-bit number at offset 4 is 45 or more. | `major_version`: the 16-bit number at offset 6. |
| `macho-universal` | Bytes `ca fe ba be` or `ca fe ba bf`, and the big-endian 32-bit number at offset 4 is from 1 to 30. | `architectures`: the `cpu` of each entry inside the first 4096 bytes. The entries start at offset 8; each has 20 bytes (`be`) or 32 bytes (`bf`). |
| `zip` | `50 4b 03 04` or `50 4b 05 06`. | none |
| `gzip` | `1f 8b`. | none |
| `pdf` | `%PDF-`. | none |
| `png` | `89 50 4e 47 0d 0a 1a 0a`. | none |
| `jpeg` | `ff d8 ff`. | none |
| `sqlite` | `SQLite format 3` and a zero byte. | none |
| `script` | `#!`. | `interpreter`: the first line after `#!`, made safe to show in five steps (see below the table). |
| `text` | No zero byte in the bytes read, and they are valid UTF-8 (a character that is cut at the end of the 4096 bytes is allowed). | none |
| `unknown` | None of the rules above. Also `ca fe ba be` or `ca fe ba bf` with another number at offset 4. | none |

- A header that is cut short never gives an error: the type is the one that the bytes prove,
  and `details.incomplete` is `true`. Examples: an ELF file of fewer than 20 bytes; an `MZ`
  file of fewer than 64 bytes (`mz`); `ca fe ba be` with fewer than 8 bytes (`unknown`).
- The five steps for `interpreter`, in this order:
  1. The bytes after `#!` up to the first line end are read as UTF-8. A byte order mark (the
     bytes `ef bb bf`) right after `#!` is left out.
  2. White space at both ends is removed (white space as JavaScript defines it, so also
     U+FEFF, U+2028 and U+2029 at the ends).
  3. Each tab shows as one space.
  4. Each control character (U+0000 to U+001F and U+007F to U+009F) shows as U+FFFD, the
     replacement character (often shown as a question mark in a box). So does each character
     with the Unicode property Default_Ignorable_Code_Point. These characters have no width,
     or they change the direction of text: for example U+00AD, U+061C, U+200B to U+200F,
     U+202A to U+202E, U+2060 to U+206F and U+FEFF. Such characters can hide or reorder text
     for a person who reads the output.
  5. The text is cut at 100 code points. A code point is one Unicode character; one code
     point can take two UTF-16 code units, so the text can have up to 200 code units.
- U+00A0, U+2028 and U+2029 inside the line stay as they are.

### `functions` (ghidra-query.mjs)

- `parameters`: `{ "limit", "cursor", "filter" }` (`filter` is `null` when not given).
- `confidence`: `observed`.
- `result`: `{ "program", "items", "total", "next_cursor" }`.
  - `program`: `{ "name", "language", "compiler" }` as Ghidra names them, or `null`.
  - Each item: `{ "name", "name_truncated", "address", "size", "external", "thunk" }`. `name`
    holds the namespace: the class, the library or the other name group that holds the
    function, for example `Foo::bar`. It is cut at 500 characters (`name_truncated` is then
    true). `size`
    is the number of addresses in the body of the function, 0 for an imported function.
    `external` is true for an imported function. `thunk` is true for a function that only
    jumps to another function.
  - The functions of the program come in address order, then the imported functions. An
    import that Ghidra holds only as an external location, not as a function, is not in the
    list.
  - `total`: the number of all matches of the filter.
- `coverage.examined`: `functions that Ghidra found in its analysis, in address order`.
- `coverage.not_examined` always starts with `imports that Ghidra holds only as external
  locations are not listed`.
- `limits`: `Ghidra finds functions by its own analysis. It can miss a function or split one
  in two.`

Example (an invented program; the `id` fits the content):

```json
{
  "schema": "refactor.evidence/1",
  "id": "ev_34d1c69eab8c5fb26d584c301e71a073",
  "subject": {
    "name": "hello",
    "sha256": "efd41fcf1e9c75e77237fd27378ccca09e064199c2da0f2e4d2e333259268354",
    "size_bytes": 16384
  },
  "tool": {
    "name": "ghidra-query",
    "version": "0.1.0",
    "engine": {
      "name": "ghidra",
      "version": "11.4"
    }
  },
  "operation": "functions",
  "parameters": {
    "limit": 2,
    "cursor": "0",
    "filter": "main"
  },
  "confidence": "observed",
  "result": {
    "program": {
      "name": "hello",
      "language": "x86:LE:64:default",
      "compiler": "gcc"
    },
    "items": [
      {
        "name": "main",
        "name_truncated": false,
        "address": "00101139",
        "size": 35,
        "external": false,
        "thunk": false
      },
      {
        "name": "parse_main_args",
        "name_truncated": false,
        "address": "00101160",
        "size": 88,
        "external": false,
        "thunk": false
      }
    ],
    "total": 3,
    "next_cursor": "2"
  },
  "coverage": {
    "examined": "functions that Ghidra found in its analysis, in address order",
    "not_examined": [
      "imports that Ghidra holds only as external locations are not listed",
      "items after this page"
    ],
    "truncated": true,
    "next_cursor": "2"
  },
  "limits": [
    "Ghidra finds functions by its own analysis. It can miss a function or split one in two."
  ]
}
```

### `strings` (ghidra-query.mjs)

- `parameters`: `{ "limit", "cursor", "filter" }`. `confidence`: `observed`.
- `result`: `{ "program", "items", "total", "next_cursor" }`. Each item:
  `{ "address", "text", "truncated" }`. A text is cut at 200 UTF-16 code units, and never
  between the two units of one character; `truncated` is then true.
- Only top-level data items that Ghidra defined, with a text value, are listed.
- `coverage.examined`: `strings that Ghidra defined, in address order`.
- `coverage.not_examined` always holds `strings inside structures and arrays are not listed`.
- `limits`: `Only strings that Ghidra defined are listed. A text longer than 200 characters is
  cut and flagged.`

### Paging (`functions` and `strings`)

- A page has at most `limit` items (1 to 1000; default 100). `cursor` is the number of
  matches before the page, as a text of digits (default `0`).
- When more items follow: `coverage.truncated` is true, `coverage.next_cursor` and
  `result.next_cursor` hold the cursor of the next page, and `coverage.not_examined` holds
  `items after this page`.
- On the last page: `coverage.truncated` is false and both `next_cursor` fields are `null`.

### `decompile` (ghidra-query.mjs)

- `parameters`: `{ "name", "address", "max_chars" }` (one of `name` and `address` is `null`).
- `confidence`: `derived`.
- A `name` is looked for only among the functions of the program, not among the imported
  functions: the name of an import gives `function_not_found`. An imported function has no
  code in the program.
- One function: `result` is `{ "program", "function", "code", "truncated", "omitted_chars" }`.
  `function` is `{ "name", "name_truncated", "address" }`. `code` is C-like text, cut at
  `max_chars` UTF-16 code units. `truncated` is then true, and `omitted_chars` is the number of
  code units left out.
  - `coverage.examined`: `one function, decompiled by Ghidra`.
  - `coverage.not_examined`: `all other functions`.
  - `coverage.truncated`: the same value as `result.truncated`.
- Several functions with the name: `result` is `{ "program", "candidates", "candidates_total",
  "code", "truncated" }`, with `code` `null` and `truncated` false. Each candidate is
  `{ "name", "name_truncated", "address", "thunk" }`; at most 50 are listed.
  - `coverage.examined`: `function names only: several functions have the given name`.
  - `coverage.not_examined`: `the code of every candidate: no function was decompiled`.
  - `coverage.truncated`: true when `candidates_total` is larger than the number of candidates.
- `limits`: `Decompiler output is a reconstruction. It is not the original source code.` and
  `Names and types that the program does not hold are guessed by Ghidra.`

### When the analysis timed out

When the output of Ghidra holds the text `Analysis timed out`, the last item of
`coverage.not_examined` is `the analysis timed out, so the program is only partly analysed`.
The analysis gets three quarters of `--timeout-sec`. After such a run the script keeps no
marker of the import, so the next query imports the file again.

## Error record

```json
{"schema":"refactor.error/1","error":{"code":"not_found","message":"no file at the given path"}}
```

- `error.code`: a fixed code (table below). `error.message`: a short text for a person.
- `error.details`: only for some codes.
  - `engine_failed` after an exit code of Ghidra that is not 0: `{ "exit_code", "output" }`.
    `output` is the last 2000 characters of the output of Ghidra. In it, the home folder is
    written as `~`, the user name as `<user>` and the machine name as `<host>`.
  - An error that the Ghidra script reported: `{ "engine_error": { "code", "message" } }`,
    with the code and the fixed message of the Ghidra script (500 characters at most).

| Code | Exit code | Script | Meaning |
|---|---|---|---|
| `usage` | 2 | both | The command is wrong, or the Ghidra script refused the query (`bad_query`). For `ghidra-query.mjs` also: the cache folder cannot be written. |
| `not_found` | 2 | both | No file at the path. |
| `is_directory` | 2 | both | The path names a folder. |
| `unreadable` | 2 | both | The file cannot be read, is not a regular file, or changed while it was read. |
| `unsafe_path` | 2 | both | A network or device path; for `ghidra-query.mjs` also a path that Ghidra or its Windows launcher cannot take. |
| `function_not_found` | 2 | `ghidra-query.mjs` | No function with that name, or no function that holds that address. |
| `bad_address` | 2 | `ghidra-query.mjs` | Ghidra cannot read the address. |
| `engine_not_found` | 3 | `ghidra-query.mjs` | Ghidra was not found, or it could not start. |
| `engine_failed` | 3 | `ghidra-query.mjs` | Ghidra ended with an exit code that is not 0, or the Ghidra script stopped with an exception (`script_error`). |
| `engine_timeout` | 3 | `ghidra-query.mjs` | Ghidra did not finish within `--timeout-sec` seconds, or another query for the same file held its lock for that time. |
| `bad_engine_output` | 3 | `ghidra-query.mjs` | Ghidra wrote no result file, or one that is not valid. |
| `decompile_failed` | 3 | `ghidra-query.mjs` | The decompiler could not open the program, or it did not finish. |
| `internal_error` | 3 | `ghidra-query.mjs` | An unexpected error. The message is fixed text. |

## Check report

`node skills/rea/scripts/ghidra-query.mjs check` starts no program. It prints:

```json
{"schema":"refactor.check/1","ghidra":{"found":true,"version":"11.4"},"java":{"found":true,"source":"PATH"},"ready":true}
```

- `ghidra.found`: the Ghidra folder (`--ghidra`, else `GHIDRA_INSTALL_DIR`) holds the
  launcher `support/analyzeHeadless` (`analyzeHeadless.bat` on Windows).
- `ghidra.version`: the value of `application.version` in `Ghidra/application.properties`,
  or `null`.
- `java.found` and `java.source`: a `java` program in `JAVA_HOME/bin` (`"JAVA_HOME"`) or in a
  folder of `PATH` (`"PATH"`); `source` is `null` when none is found.
- `ready`: `ghidra.found` and `java.found` are both true. When Ghidra knows its Java kit only
  from its own settings, `ready` is false, but a query can still work.
- With `--show-path`, `ghidra.path` (when a folder was given) and `java.path` (when Java was
  found) are added as the last key of their objects.
