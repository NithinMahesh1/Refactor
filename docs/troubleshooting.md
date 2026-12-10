# Troubleshooting

[Back to the README](../README.md)

This document lists the error codes and the messages of the three scripts and of the leak check,
each with its cause and its fix. A script prints an error record, for example:

```json
{"schema":"refactor.error/1","error":{"code":"not_found","message":"no file at the given path"}}
```

Find its `error.code` below. `<n>` and `<name>` stand for a number and a name in a message.

## Error codes of the three scripts

### `usage` (exit code 2)

- `give exactly one file path` (`file-identity.mjs` and `safety-scan.mjs`),
  `give the path of the program file`, `give only one program file`,
  `give one of: check, functions, strings, decompile`, `too many arguments for check`
  (`ghidra-query.mjs`)
  - Cause: a command or a path is missing, or there is one too many.
  - Fix: run the script with `--help`, and give the command and one path.
- `the cache folder cannot be written: set REFACTOR_CACHE_DIR to a folder that you can write`
  (`ghidra-query.mjs`)
  - Cause: the script cannot make or write the cache folder, or the cache root is a file.
  - Fix: set `REFACTOR_CACHE_DIR` to a folder that you can write, or use `--no-cache`.
- `the file path is empty`
  - Cause: the path is an empty text.
  - Fix: give the path of the file.
- `unknown option --<name>`, or `argument <n> is not a known option; to give a path that starts
  with -, write ./ in front of it`
  - Cause: an option that the script does not know, or a path that starts with a dash.
  - Fix: check the option with `--help`. Write `./` in front of a path that starts with a dash.
- `option --<name> needs a value`, `option --<name> takes no value`, `option --<name> given
  twice`
  - Cause: a value is missing or not allowed, or an option is there two times.
  - Fix: give each option once. A value that starts with `--` needs the form
    `--<name>=<value>`.
- `limit must be a whole number from 1 to 1000`, `cursor must be a text of digits`,
  `cursor must be a whole number from 0 to 1000000000`,
  `max-chars must be a whole number from 1 to 200000`, `timeout-sec must be a whole number
  from 1 to 86400`, `address must be hex digits, for example 0x401000`,
  `--filter, --name and --address hold at most 500 characters`
  - Cause: a value outside its range or its form.
  - Fix: give a value in the range that the message names.
- `decompile needs exactly one of --name and --address`, `--name and --address are only for
  decompile`
  - Cause: `decompile` got both or neither of them, or `functions` or `strings` got one.
  - Fix: give `--name` or `--address` with `decompile` only, and never both.
- `the Ghidra script reported an error`, with `error.details.engine_error.code` `bad_query`
  - Cause: the Ghidra script refused a value of the query file.
  - Fix: correct the value that `error.details.engine_error.message` names.
- `REFACTOR_ENGINE_COMMAND must be a JSON array of texts that starts with an absolute program
  path`
  - Cause: the variable `REFACTOR_ENGINE_COMMAND` is set, and its value is not a JSON array
    whose first item is an absolute program path. The variable is for the tests only.
  - Fix: remove it from the environment.

### `not_found` (exit code 2)

- `no file at the given path`
  - Cause: no file or folder has that path.
  - Fix: check the path. A relative path starts at the current folder.

### `is_directory` (exit code 2)

- `the path is a folder, not a file`
  - Cause: the path names a folder.
  - Fix: give the path of a file in that folder.

### `unreadable` (exit code 2)

- `the file cannot be read`, `the path is not a regular file`
  - Cause: no read access, or a special file such as a device.
  - Fix: check the access rights, or copy the file to a normal file.
- `the file changed while it was read`
  - Cause: another program wrote to the file during the read.
  - Fix: wait until the file stays the same, or examine a copy.

### `unsafe_path` (exit code 2)

- `network and device paths are not allowed; copy the file to a local folder`
  - Cause: the path starts with two slashes or backslashes (also when the current folder is a
    network folder). On Windows, such a path connects to another computer.
  - Fix: copy the file to a local folder yourself, then give the local path.
- `the file name starts with "-", so Ghidra would read it as an option: copy the file to a
  name that does not start with "-"`
  - Cause: Ghidra reads a name that starts with a dash as one of its options.
  - Fix: copy the file to a name that does not start with a dash.
- `the skill folder path holds ";", which Ghidra reads as a separator: move the skill to a
  folder without ";"`
  - Cause: Ghidra reads `;` as a separator between folders.
  - Fix: install the skill in a folder whose path has no `;`.
- `network and device paths are not allowed; install Ghidra on a local drive`
  - Cause: the Ghidra folder (`--ghidra` or `GHIDRA_INSTALL_DIR`) is on a network or device
    path. This holds on every system and for every command, also `check`.
  - Fix: install Ghidra on a local drive, and give that folder.
- `network and device paths are not allowed; set REFACTOR_CACHE_DIR to a local folder`
  - Cause: the cache folder (`REFACTOR_CACHE_DIR`, else the default cache folder) is on a
    network or device path. `functions`, `strings` and `decompile` check it, unless you use
    `--no-cache`.
  - Fix: set `REFACTOR_CACHE_DIR` to a folder on a local drive, or use `--no-cache`.
- Windows: `<part> cannot be passed to the Windows launcher: ...`, where `<part>` is one of
  `the batch file path`, `the path of the file`, `the name of the file`, `the skill folder`,
  `the query file (in TEMP)`,
  `the project folder (in the cache folder, or in TEMP with --no-cache)` or `argument <n>`
  - Cause: a path for the Ghidra launcher has one of these faults:
    - it is not a full path;
    - it holds a character outside printable ASCII;
    - it holds one of `"`, `%`, `^`, `&`, `|`, `<`, `>` and `!`;
    - it ends with `\`.

    These paths are the Ghidra folder, the file, the cache folder, the temporary folder and
    the skill folder.
  - Fix: do what the message says: for example copy the file to a folder with a simple path,
    and set `REFACTOR_CACHE_DIR` and `TEMP` to such folders.

### `function_not_found` (exit code 2)

- `the Ghidra script reported an error`, with `error.details.engine_error.message`
  `no function with that name` or `no function contains that address`
  - Cause: no function has that name or holds that address. An imported function has no code
    in the program, so `decompile` cannot find it by its name.
  - Fix: list the functions with `functions --filter <text>`, then use a name or an address
    from that list.

### `bad_address` (exit code 2)

- `the Ghidra script reported an error`, with `error.details.engine_error.message`
  `the address cannot be read`
  - Cause: the address is not an address of the program.
  - Fix: use an address from the output of `functions`.

### `engine_not_found` (exit code 3)

- `Ghidra was not found: pass --ghidra <folder> or set GHIDRA_INSTALL_DIR`
  - Cause: no Ghidra folder is given, or the folder has no `support/analyzeHeadless`
    (`support\analyzeHeadless.bat` on Windows), or its path cannot be checked (for example a
    name that is too long).
  - Fix: give the top folder of the Ghidra install, then run `ghidra-query.mjs check`.
- `Ghidra could not be started`
  - Cause: the system did not start the launcher program.
  - Fix: check that the launcher file in `support/` is a program that you may run.

### `engine_failed` (exit code 3)

- `Ghidra ended with exit code <n>`
  - Cause: Ghidra stopped with an error. `error.details.output` holds the end of its output,
    with your home folder as `~`, your user name as `<user>` and the machine name as `<host>`.
  - Fix: read that output. Check that Ghidra finds its Java kit, and run `check`.
- `the Ghidra script reported an error`, with `error.details.engine_error.code`
  `script_error`
  - Cause: the Ghidra script stopped with an exception; the message gives its class name.
  - Fix: try once more with `--no-cache`. If it stays, open an issue with the command and the
    class name.

### `engine_timeout` (exit code 3)

- `Ghidra did not finish within <n> seconds`
  - Cause: the import and the analysis of a large program take longer than `--timeout-sec`.
  - Fix: run the query again with a larger `--timeout-sec` (at most 86400).
- `another query for the same file did not end within <n> seconds`
  - Cause: only one query at a time can use the saved project of one file, and another query
    held it for `--timeout-sec` seconds.
  - Fix: wait until the other query ends, then run the query again. A lock of a query that no
    longer runs is removed by the next query. A lock from another sandbox or another system
    stays until its time has passed: `--timeout-sec` plus 60 seconds after its start.
    Run the queries for one file one at a time. A query that waits for the lock and then runs
    Ghidra can take about twice `--timeout-sec`, and that can be longer than the time limit of
    the shell command.

### `bad_engine_output` (exit code 3)

- `Ghidra did not write a result file: the Ghidra script did not compile`
  - Cause: the script compiler of Ghidra refused the script. The script has never been
    compiled on a real Ghidra, so a fault in the script is possible.
  - Fix: use the Java kit that your Ghidra version needs. Open an issue with the versions of
    Ghidra and Java.
- `Ghidra did not write a result file: the Ghidra script stopped with an exception`
  - Cause: an error stopped the Ghidra script before it wrote its result.
  - Fix: run the query once more with `--no-cache`. If it stays, open an issue.
- `Ghidra did not write a valid result file`
  - Cause: no result file, a result file larger than 5 MB, or a result that is not valid.
  - Fix: run the query once more. After this error in a later run, the script removes the
    marker of the import, so the next query imports the file again.

### `decompile_failed` (exit code 3)

- `the Ghidra script reported an error`, with `error.details.engine_error.message`
  `the decompiler could not open the program` or `the decompiler did not finish`
  - Cause: the decompiler failed, or it needed more than 60 seconds for the function.
  - Fix: try another function, or report the case.

### `internal_error` (exit code 3)

- `an unexpected error stopped the script`
  - Cause: an error that the script does not expect.
  - Fix: run the query once more. If it stays, open an issue with the command.

### Exit code 1, and no output

- Cause: the script could not write its output, for example to a full disk.
- Fix: write the output to another place.

### `ready: false` in the check report

- `ghidra.found` is false: no Ghidra folder is given, or the folder has no launcher in
  `support/`. Give the top folder of the Ghidra install.
- `java.found` is false: no `java` program in `JAVA_HOME/bin` or on the program search path.
  Ghidra can also know its Java kit from its own settings; then a query can still work.

## Messages of the leak check

- `usage: not a git repository, or git refused it: start the tool in a folder of a
  repository, or name one with --root`
  - Cause: the current folder (or the folder of `--root`) is not in a git repository, or git
    refuses to use that repository.
  - Fix: start the tool inside the repository, or give `--root <folder>`.
- `usage: the git variables of the environment do not name the repository of the current
  folder: start the tool in its top folder, or name it with --root`
  - Cause: variables such as `GIT_DIR` (git sets them for a hook) name another repository or
    work tree than the current folder.
  - Fix: start the tool in the top folder of the repository, or give `--root`.
- `usage: GIT_INDEX_FILE names an index file that is not in the git folder of the checked
  repository: in a git hook, start the tool in the top folder of the repository`
  - Cause: the variable `GIT_INDEX_FILE` (git sets it for a hook) names the index of another
    repository, a copy of the index in another folder, or a file that does not exist. The tool
    would then check content that is not the content of the commit, and could give a clean
    result for it. A relative value is taken from the top folder of the repository. The tool
    follows links and `..` in the value as the system does: a link to a file in another folder
    also gives this error.
  - Fix: in a git hook, start the tool in the top folder of the repository, without `--root`.
    Outside a hook, remove `GIT_INDEX_FILE` from the environment.
- `usage: cannot read the private-terms file`, `usage: the private-terms file must be UTF-8
  text`, `usage: the private-terms file holds no term`
  - Cause: the file of `--private-terms` or `LEAK_CHECK_PRIVATE_TERMS` cannot be used.
  - Fix: give a UTF-8 text file with one term on each line.
- `usage: --<option> given twice`, `usage: --root needs a value`, `usage: --private-terms needs
  a value`, `usage: unknown argument`
  - Cause: an option is there two times, a value is missing, or an argument is not an option
    of the tool.
  - Fix: run `node tools/check-leaks.mjs --help`, and correct the command.
- `usage: git was not found`
  - Cause: the tool cannot start the program `git`.
  - Fix: install git, or put it on the program search path.
- `usage: could not list the files of the repository`, `usage: could not read the commit
  history`
  - Cause: git failed, for example because of a damaged index.
  - Fix: run `git status` in the repository, and correct what git reports.
- `usage: unexpected error (<code>)`
  - Cause: an error that the tool does not expect; `<code>` is its error code.
  - Fix: run it again. If it stays, open an issue with the code.
- `unchecked <file>: <reason>` (exit code 1)
  - Cause: the tool could not read the content of the file.
  - Fix: read the reason, then check the file by hand or make it readable.
- `skipped <file>: <reason>` (exit code 0)
  - Cause: a binary file, a file larger than 2 MB, or a submodule. The tool does not check
    them.
  - Fix: no fix is needed. Check such a file by hand when it can hold private data.

## When nothing here helps

Open an issue on the GitHub page of this project; [CONTRIBUTING.md](../CONTRIBUTING.md) has
the link. Give the command, the error record and your system. Remove paths with your user name
and other private data first. For a security problem, use the private report form in
[SECURITY.md](../SECURITY.md).
