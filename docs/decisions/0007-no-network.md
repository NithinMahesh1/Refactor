# 7. No network

[Back to the README](../../README.md)

- Decision: no script and no tool opens a network connection. A test checks that no file in
  `skills/rea/scripts` or `tools` imports a network module or calls `fetch`. A path that
  starts with two slashes or backslashes (a network or device path) is refused.
- Why: the files that you examine can be private. Nothing about them leaves your computer
  through these scripts.
- What it means for you: the scripts work without a network. Copy a file from a network share
  to a local folder first. A drive letter that is mapped to a network share is not detected.
