# Status of version 0.1.0: what is proven and what is not

[Back to the README](../README.md)

"Proven by tests" means: a test in `tests/` checks it, and `npm test` runs that test. The test
workflow runs `npm test` on Linux, macOS and Windows with Node.js 22, and the results of each
run are on the Actions page of the repository. Tests that need Windows are skipped on the
other two systems.

## Proven by tests, and not yet proven

| Part | Proven by tests | Not yet proven |
|---|---|---|
| Evidence records (`lib/evidence.mjs`) | Canonical JSON, the `id`, the check of each field, frozen records, error records. | Nothing known. |
| Paging and text limits (`lib/limits.mjs`) | Page size, cursor, the last page, cuts that never split a character. | Nothing known. |
| Option parser and Windows command line (`lib/args.mjs`) | The option rules. The quotes and the refused characters of the command line for the `.bat` launcher. On Windows, a stand-in `.bat` launcher that runs through `cmd.exe`. | The real launcher `analyzeHeadless.bat` of Ghidra. |
| Process start (`lib/run.mjs`) | Exit codes, the time limit and the output limit. The stop of the whole process tree: at the time limit, when the script ends, and when the script gets a stop signal (SIGINT from Ctrl+C, or SIGTERM, a normal stop request). On each of the three systems; on Windows the tests send the signal from inside the script. | A real Ctrl+C on Windows. The cases in "Not covered" below. |
| File type (`lib/magic.mjs`) | Each type of the table in [evidence-format.md](evidence-format.md), from bytes that the tests make, also headers that are cut short. | Real program files: the tests use made-up bytes only. |
| Target checks (`lib/target.mjs`, `lib/local-path.mjs`) | Empty path, network and device paths (two slashes or backslashes in any mix, also when only the absolute form starts that way; the message never repeats the path), missing file, folder, digest. | A real network share (the tests open no network connection). |
| `file-identity.mjs` | Digest, size and type of real temporary files, no folder path without `--show-path`, the error codes, a file of 5 MB. | Nothing known. |
| `safety-scan.mjs` (`lib/scan-*.mjs`) | The record and the verdict (`no-signs` or `warnings`, never safe), the error codes, no folder path without `--show-path`, and each rule (type, program, entropy, risky strings, hidden characters, ZIP entries) with a finding and an allowed case, from files that the tests make. | Real malware and real archives: the tests use made-up bytes only. |
| `ghidra-query.mjs` | With a stand-in program in place of Ghidra: `check`; the arguments of the first and of later runs; the cache marker; `--no-cache`; the query file; the error codes; the time limit; network and device paths for the Ghidra folder (also for `check`) and for the cache folder, refused before any file is looked at. The home folder, the user name and the machine name are hidden in the Ghidra output. | Every run with a real Ghidra. |
| `scripts/ghidra/RefactorQuery.java` | Text checks of the file: the keys and error codes that the stand-in uses, `serializeNulls()`, no call that writes to the program, no process start, no network class. | It has not been compiled, and it has never run on a real Ghidra. |
| `tools/check-leaks.mjs` | Each rule with a finding and an allowed case, the marker, private terms, binary and large files, staged content, history, exit codes, the check of `GIT_INDEX_FILE` (it must name an index file in the git folder of the checked repository), and `--staged` with `--root` in a hook. | Nothing known. |
| Repository guards | No network module; no dependency; no script that npm starts by itself; one module for process starts; the same version in `package.json` and in the scripts. | Nothing known. |
| Skill text (`skills/rea/SKILL.md` and its reference files) | 100 lines or fewer; the header fields; the safety rules and the answer rules; the safety scan step; the names of the scripts and reference files; the commands; the order of the sections; each option, its range and its default in a reference file; links. | What an agent does with the text. |
| Public documents (`README.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/`) | Links inside the repository; the README links each page; the link back to the README on each page of `docs/`; a part of `CHANGELOG.md` for the version; the `id` of each example record in [evidence-format.md](evidence-format.md), and the `hello.sh` example against a real run; the two privacy sentences of the README. | Whether a reader understands them as intended. |

## Not yet proven: the Ghidra part

The Ghidra script `skills/rea/scripts/ghidra/RefactorQuery.java` has not been compiled and has
not yet run on a real Ghidra. The wrapper `ghidra-query.mjs` was tested only with the stand-in
program `tests/support/fake-analyze-headless.mjs`. The first run with a real Ghidra and its
Java kit must check the points below.

### What the Java script assumes about Ghidra

The line numbers are those of `RefactorQuery.java` in version 0.1.0.

| Lines | What the code assumes |
|---|---|
| whole file | The file compiles in the script compiler of Ghidra. |
| 1-6, 105, 510 | The Gson classes (with `serializeNulls()`) are on the class path of a Ghidra script. |
| 9, 354-356 | `ghidra.app.decompiler.DecompiledFunction` is the type that `getDecompiledFunction()` returns. |
| 93 | `getScriptArgs()` gives exactly one text, the path of the query file, also when it holds spaces. |
| 99-104, 512 | `Path.of`, `Files.size`, `Files.readString`, and `Files.write` with `CREATE_NEW` work as in Java 11 and later. |
| 105 | Gson reads the query file. An empty file gives `null` (then no result file is written). |
| 163-166 | `getName()`, `getLanguageID().getIdAsString()` and the text of the compiler spec id. |
| 172 | `Application.getApplicationVersion()` gives the version text. |
| 205-214 | `getFunctions(true)` is in address order; `getExternalFunctions()` gives the imports; `Address.compareTo` sorts them. |
| 230, 302, 381 | `Function.getName(true)` gives the name with its namespace. |
| 236-239 | `Address.toString()` is hex text (`EXTERNAL:...` for imports); `getBody().getNumAddresses()`; `isThunk()`. |
| 259-266 | `getDefinedData(true)` gives the top-level data items; `getValue()` is a `String` or `null`. |
| 335 | `toAddr(String)` gives `null` for text that is not an address (newer versions may read a symbol name). |
| 339 | `getFunctionContaining(Address)` gives the function, or `null`. |
| 349-357 | `DecompInterface` gives C text without `setOptions`; `decompileCompleted()`; `getC()`. |
| 353 | `monitor` is not cancelled in a headless script that runs after the analysis. |
| 190-193 | `println` writes to the output that the wrapper reads (the stack trace lines of `script_error`). |
| whole file | The program and the project are unchanged after a run with `-process` and `-noanalysis`. |
| whole file | One import gives one program; with two programs, the second run finds the result file there already. |

### Cases for the first real run

- `functions` on the last page: the result file holds `"next_cursor":null`.
- A string of 199 letters and then one emoji (a character of two UTF-16 code units): the item
  has 199 code units and `truncated: true`.
- A global `char buf[64]` without a start value: `strings` has no item at its address.
- An imported function: `functions` lists it with `external: true`.
- Query files with `limit` 0, `limit` 1001, `limit` 1.5, `max_chars` 0 and `cursor` "-1": each
  gives `bad_query`. `cursor` "1000000000" gives no items and `next_cursor` null.
- An `out` file that is there already stays unchanged. An `out` in another folder: no file is
  made there.
- A decompile that fails gives only the fixed message.

### Other points for that run

- The arguments of Ghidra: `-process` together with `-readOnly`, and the program name after an
  import.
- A file that holds several programs.
- The exit codes of Ghidra, and `application.version` against the version in the result file.
- When Ghidra writes no result file, the wrapper looks in the Ghidra output for a compile
  error or an exception of the script. These two patterns were never tested against real
  Ghidra output. A pattern that does not match gives the neutral message, which is still true.
- The wrapper gives the analysis three quarters of its own time limit
  (`-analysisTimeoutPerFile`). The text `Analysis timed out` in the output of a real Ghidra,
  and a partly analysed program after it, are not yet proven.

## Not covered (known limits)

- A stop of the script from outside that the script cannot handle: Ghidra and its child
  processes keep running. On Linux and macOS, such a stop is the signal SIGKILL. On Windows,
  it is `TerminateProcess`, for example from the Task Manager.
- A closed terminal window: Ghidra keeps running. The script has no listener for the signals
  of a closed terminal (SIGHUP on Linux and macOS, SIGBREAK on Windows).
- On Windows, at the end of the script: when `taskkill` cannot start, only the first process
  of the tree stops, and its child processes keep running. When `taskkill` hangs, the end of
  the script waits up to 5 seconds.
- A temporary query folder can stay in the temporary folder of the system. This happens when
  a process that Ghidra left behind still uses the folder at the end of the script. The
  folder holds the filter, the name and the address of the query, and the result: names,
  strings or code of the program.
- Network paths: a drive letter that is mapped to a network share is not detected. A link or
  a junction (a Windows link to a folder) that points to one is not detected either.
- Not checked for network or device paths: the temporary folder of the system (each query
  writes its query file there, and `--no-cache` also keeps the project there), `JAVA_HOME`
  and the folders of `PATH`.
- Queries for one file run one at a time (a lock file; not with `--no-cache`). A query that
  waits for another one can take about twice `--timeout-sec`. A lock from another sandbox or
  another system blocks the file until its time has passed (`--timeout-sec` plus 60 seconds
  after its start).
- On Linux and macOS, the cache folders get the normal access rights of new folders. So other
  users of the computer can often read these folders, and a project holds a copy of the
  program.
- The leak check does not find a password in the YAML form `password: value` without quotes.
