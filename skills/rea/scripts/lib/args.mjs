// Command-line parsing for the helper scripts, and the one place where a command line is
// built from text (for Windows .bat launchers).

import path from 'node:path';
import { codedError } from './evidence.mjs';
import { refuseNetworkPath } from './local-path.mjs';

// An option name that a usage message may repeat: letters, digits, '_' and '-'. Any other text
// (for example a path with a folder name) is never repeated.
const OPTION_NAME = /^[A-Za-z0-9_][A-Za-z0-9_-]*$/;

/**
 * Parses argv (without node and script) against a fixed option table.
 * - `spec.flags`: names of options without a value, for example ['show-path', 'pretty'].
 * - `spec.values`: names of options that take the next argument as value, for example ['limit'].
 * - `--name=value` is also accepted for value options.
 * - An argument that does not start with `-` is a positional argument. A lone `--` ends the
 *   options; all later arguments are positional.
 * - An argument that starts with one dash (`-h`, `-`) is an unknown option, unless it is the
 *   value of a value option (`--limit -1`) or comes after a lone `--`.
 * - An unknown option, a value option without a value, or a repeated option throws
 *   codedError('usage', message). A value option followed by an argument that starts with
 *   `--` has no value (`--limit --pretty` throws); `--name=--text` passes such a value.
 * - A message repeats the name of an unknown option only when the name has letters, digits,
 *   '_' and '-' only (`unknown option --bogus`, `unknown option -h`). Else it names the
 *   position of the argument (1 for the first) and does not repeat its text. A message never
 *   repeats a value.
 * Option names keep their dashes: result.options['show-path'] === true.
 * @param {string[]} argv
 * @param {{flags?: string[], values?: string[]}} spec
 * @returns {{positionals: string[], options: Record<string, string | boolean>}}
 */
export function parseArgs(argv, spec) {
  const flags = spec.flags ?? [];
  const values = spec.values ?? [];
  const options = {};
  const positionals = [];
  let stopParsingOptions = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];

    if (stopParsingOptions) {
      positionals.push(arg);
      continue;
    }

    if (arg === '--') {
      stopParsingOptions = true;
      continue;
    }

    if (arg.startsWith('--')) {
      const rest = arg.slice(2);
      let name, value;
      let valueProvidedByEqual = false;

      if (rest.includes('=')) {
        const index = rest.indexOf('=');
        name = rest.slice(0, index);
        value = rest.slice(index + 1);
        valueProvidedByEqual = true;
      } else {
        name = rest;
      }

      if (Object.hasOwn(options, name)) {
        throw codedError('usage', `option --${name} given twice`);
      }

      if (flags.includes(name)) {
        if (valueProvidedByEqual) {
          throw codedError('usage', `option --${name} takes no value`);
        }
        options[name] = true;
      } else if (values.includes(name)) {
        if (valueProvidedByEqual) {
          options[name] = value;
        } else {
          i++;
          if (i >= argv.length || argv[i].startsWith('--')) {
            throw codedError('usage', `option --${name} needs a value`);
          }
          options[name] = argv[i];
        }
      } else {
        throw unknownOptionError('--', name, i);
      }
    } else if (arg.startsWith('-')) {
      throw unknownOptionError('-', arg.slice(1), i);
    } else {
      positionals.push(arg);
    }
  }

  return { positionals, options };
}

/**
 * The usage error for an unknown option at position `index` of argv. It repeats the option
 * only when its name matches OPTION_NAME; else it names the position (1 for the first
 * argument) and does not repeat the text.
 * @param {string} dashes  '--' or '-'
 * @param {string} name  the text after the dashes (before '=' in the form --name=value)
 * @param {number} index  the position in argv, from 0
 * @returns {Error}
 */
function unknownOptionError(dashes, name, index) {
  if (OPTION_NAME.test(name)) {
    return codedError('usage', `unknown option ${dashes}${name}`);
  }
  return codedError('usage', `argument ${index + 1} is not a known option; to give a path `
    + 'that starts with -, write ./ in front of it');
}

// Characters that cmd.exe reads in a special way.
const CMD_SPECIAL_CHARS = /["%^&|<>!]/;

// Any character outside printable ASCII (U+0020 to U+007E); control characters are outside.
const NOT_PRINTABLE_ASCII = /[^\u0020-\u007e]/;

// The examples in the advice for an argument (not for the batch file path).
const ARGUMENT_EXAMPLES = '(for example: set REFACTOR_CACHE_DIR and TEMP, or copy the file)';

/**
 * Builds the argument list for `cmd.exe` that runs a .bat file without a shell parse of user
 * text. Node.js refuses to start a .bat file directly when `shell` is false.
 * Returns ['/d', '/s', '/c', '"' + ['"' + batPath + '"', ...args.map(a => '"' + a + '"')]
 * .join(' ') + '"'].
 * Throws TypeError when batPath is not a string, args or labels is not an array, or an
 * argument is not a string (a mistake of the caller, not of the user).
 * Refuses, with codedError('unsafe_path', message):
 * 0. a network or device batPath (refuseNetworkPath in local-path.mjs, with the advice
 *    'install Ghidra on a local drive'; the message names no path). This rule comes right
 *    after the check that batPath is a string, before any other check;
 * 1. a batPath that is not absolute (path.win32.isAbsolute), so that cmd.exe never searches
 *    the current folder or PATH for it;
 * 2. a batPath or an argument that holds a character outside printable ASCII (U+0020 to
 *    U+007E): a program that reads its command line in an old Windows code page gets some of
 *    those characters as a quote or a backslash, and that list is different for each code page;
 * 3. a batPath or an argument that holds `"`, `%`, `^`, `&`, `|`, `<`, `>` or `!`, which cmd.exe
 *    reads in a special way;
 * 4. a batPath or an argument that ends with a backslash: the started program would read `\"`
 *    as a quote character and merge the next arguments into it (so a drive root such as `D:\`
 *    is refused too).
 * The message names the position (`the batch file path`; for args[N - 1] the text
 * labels[N - 1] when it is a non-empty string, else `argument N`), the cause and the advice
 * for that cause. It never repeats the text.
 * The caller runs cmd.exe by its full path, never by its bare name:
 * runProcess(windowsSystemProgram('cmd.exe'), result, { windowsVerbatimArguments: true })
 * (both from run.mjs).
 * @param {string} batPath
 * @param {string[]} args
 * @param {(string | null)[]} [labels]  names of the arguments for a message, never values
 * @returns {string[]}
 */
export function buildWindowsBatCommand(batPath, args, labels = []) {
  if (typeof batPath !== 'string') {
    throw new TypeError('batPath must be a string');
  }
  refuseNetworkPath(batPath, 'install Ghidra on a local drive');
  if (!Array.isArray(args)) {
    throw new TypeError('args must be an array');
  }
  if (!Array.isArray(labels)) {
    throw new TypeError('labels must be an array');
  }
  if (!path.win32.isAbsolute(batPath)) {
    throw unsafeBatError(0, 'it is not an absolute path, so cmd.exe would search for it',
      'Give the full path.');
  }
  checkBatText(batPath, 0);
  for (let i = 0; i < args.length; i++) {
    if (typeof args[i] !== 'string') {
      throw new TypeError(`argument ${i + 1} must be a string`);
    }
    checkBatText(args[i], i + 1, labels[i]);
  }

  const joined = ['"' + batPath + '"', ...args.map((a) => '"' + a + '"')].join(' ');
  return ['/d', '/s', '/c', '"' + joined + '"'];
}

/**
 * Throws the unsafe_path error when rule 2, 3 or 4 of buildWindowsBatCommand refuses `text`.
 * @param {string} text
 * @param {number} index  0 for the batch file path, N for args[N - 1]
 * @param {string | null} [label]  the name of args[N - 1] for the message
 */
function checkBatText(text, index, label) {
  const subject = index === 0 ? 'Use a batch file path' : 'Use paths';
  const examples = index === 0 ? '.' : ' ' + ARGUMENT_EXAMPLES + '.';
  if (NOT_PRINTABLE_ASCII.test(text)) {
    throw unsafeBatError(index, 'it holds a character outside printable ASCII',
      `${subject} with printable ASCII characters only${examples}`, label);
  }
  if (CMD_SPECIAL_CHARS.test(text)) {
    throw unsafeBatError(index, 'it holds one of the characters " % ^ & | < > !, which '
      + 'cmd.exe reads in a special way', `${subject} without them${examples}`, label);
  }
  if (text.endsWith('\\')) {
    throw unsafeBatError(index, 'it ends with a backslash, so the started program would '
      + 'merge it with the next argument', 'End the path with a name, not with a backslash.',
      label);
  }
}

/**
 * The unsafe_path error for the value at position `index`. It never repeats the value.
 * @param {number} index  0 for the batch file path, N for args[N - 1]
 * @param {string} cause
 * @param {string} advice
 * @param {string | null} [label]  names args[N - 1] in place of `argument N` when it is a
 *   non-empty string
 * @returns {Error}
 */
function unsafeBatError(index, cause, advice, label) {
  const named = typeof label === 'string' && label !== '' ? label : `argument ${index}`;
  const where = index === 0 ? 'the batch file path' : named;
  return codedError('unsafe_path',
    `${where} cannot be passed to the Windows launcher: ${cause}. ${advice}`);
}
