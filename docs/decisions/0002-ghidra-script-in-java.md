# 2. The Ghidra script is written in Java

[Back to the README](../../README.md)

- Decision: the script that runs inside Ghidra, `skills/rea/scripts/ghidra/RefactorQuery.java`,
  is Java. It runs in the headless mode of Ghidra (Ghidra without a window). It uses Gson, a
  JSON library that Ghidra already holds.
- Why: Ghidra needs a Java kit in any case, so a Java script needs nothing more.
- What it means for you: for native programs, install Ghidra with the Java kit (JDK) that
  your Ghidra release needs. Ghidra compiles the script itself; you do not build anything.
