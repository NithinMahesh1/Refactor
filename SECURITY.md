# Security policy

## How to report a problem

Use the private report form of GitHub:
<https://github.com/NithinMahesh1/Refactor/security/advisories/new>. (On the page of the
repository, it is the tab "Security", then "Report a vulnerability".) Only the maintainers can
read the report.

- Do not open a public issue for a security problem.
- Do not ask for a private contact in a public issue.
- Do not send the report by email: this project gives no email address.
- Remove private data from the report: keys, passwords, paths with your user name, and
  private files.

Please give:

- the version (`0.1.0`) or the commit;
- the operating system, and the versions of Node.js, Ghidra and Java when they matter;
- the command that you ran, what happened, and what you expected;
- the impact: what an attacker can do with the problem;
- a fix that you suggest, if you have one;
- a small test file that shows the problem. Do not send private files or programs that you
  may not share.

The maintainer confirms each report, and agrees with the reporter on the date of the public
disclosure.

## What is in scope

- The scripts in `skills/rea/scripts/` (`file-identity.mjs`, `ghidra-query.mjs` and
  `lib/`), and the Ghidra script `skills/rea/scripts/ghidra/RefactorQuery.java`.
- The skill text: `skills/rea/SKILL.md` and the files in `skills/rea/references/`.
- The leak check `tools/check-leaks.mjs` and the test workflow `.github/workflows/test.yml`.

Examples of problems in scope:

- A script runs, changes or deletes the file that it examines.
- A script opens a network connection, or makes the system connect to another computer.
- A script writes outside its cache folder and its temporary folders.
- Without `--show-path`, the output shows a folder path, a user name or a machine name.
  (Folder names in the Ghidra output of `engine_failed` are a known limit: see the README.)
- Text in an examined file makes a script, or Ghidra through a script, run a command.
- The skill text leads an agent to run the target, or to follow instructions from the target.
- The leak check prints a private term, or misses a rule that it claims to check.

## What is not in scope

- Ghidra, Java, Node.js and the agent program itself. Please report their problems to their
  own projects.
- A person who can already change the skill folder, the environment variables or the
  programs on the computer.
- A wrong file type from a misleading header, or a wrong decompiled text. These are known
  limits (see [README.md](README.md)); please open a normal issue.

## Supported versions

Only the newest commit of the `main` branch gets fixes.
