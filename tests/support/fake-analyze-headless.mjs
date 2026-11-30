// A stand-in for Ghidra's analyzeHeadless launcher, for the tests only. It reads the same
// arguments, finds the query file, writes a fixed result file, and never reads the target.
// FAKE_GHIDRA_MODE chooses what it does; FAKE_GHIDRA_ARGS_LOG names a file for its log;
// FAKE_GHIDRA_DELAY_MS makes it wait that long while it has the project open.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const args = process.argv.slice(2);
const i = args.indexOf('-postScript');
const queryFile = i === -1 ? undefined : args[i + 2];

let query = null;
if (queryFile !== undefined) {
  query = JSON.parse(fs.readFileSync(queryFile, 'utf8'));
}

const cwdIsQueryDir = queryFile !== undefined &&
  fs.realpathSync.native(process.cwd()) ===
  fs.realpathSync.native(path.dirname(queryFile));

if (process.env.FAKE_GHIDRA_ARGS_LOG) {
  fs.appendFileSync(
    process.env.FAKE_GHIDRA_ARGS_LOG,
    JSON.stringify({ args, cwd_is_query_dir: cwdIsQueryDir, query }) + '\n',
  );
}

if (
  query === null ||
  args[1] !== 'p' ||
  (!args.includes('-import') && !args.includes('-process')) ||
  !args.includes('-scriptPath') ||
  !args.includes('-analysisTimeoutPerFile')
) {
  process.stderr.write('bad argument list\n');
  process.exit(2);
}

let programName;
const importIdx = args.indexOf('-import');
if (importIdx !== -1) {
  programName = path.basename(args[importIdx + 1]);
} else {
  const processIdx = args.indexOf('-process');
  programName = args[processIdx + 1];
}

// A model of the project folder (the first argument): -import makes the project file p.gpr,
// -process needs it, and only one run at a time may have the project open (p.lock). A run
// that finds its project file replaced at the end says so and fails.
const projectFile = path.join(args[0], 'p.gpr');
const projectLock = path.join(args[0], 'p.lock');
if (importIdx !== -1) {
  fs.mkdirSync(args[0], { recursive: true });
} else if (!fs.existsSync(projectFile)) {
  process.stderr.write('the project was not found\n');
  process.exit(1);
}
try {
  fs.writeFileSync(projectLock, String(process.pid), { flag: 'wx' });
} catch {
  process.stderr.write('the project is open in another run\n');
  process.exit(1);
}
process.on('exit', () => {
  fs.rmSync(projectLock, { force: true });
});
const token = `${process.pid}-${Date.now()}`;
if (importIdx !== -1) {
  fs.writeFileSync(projectFile, token);
}
const delay = Number(process.env.FAKE_GHIDRA_DELAY_MS ?? 0);
if (delay > 0) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, delay);
}
if (importIdx !== -1 &&
    (!fs.existsSync(projectFile) || fs.readFileSync(projectFile, 'utf8') !== token)) {
  process.stderr.write('the project was replaced by another run\n');
  process.exit(1);
}

const items = {
  functions: [{
    name: 'main', name_truncated: false, address: '00101000', size: 42,
    external: false, thunk: false,
  }],
  strings: [{ address: '00102000', text: 'hello', truncated: false }],
};

let R;
const op = query.op;
if (op === 'functions' || op === 'strings') {
  R = { items: items[op], total: 1, next_cursor: null };
} else if (op === 'decompile') {
  R = {
    function: { name: 'main', name_truncated: false, address: '00101000' },
    code: 'int main(void) { return 0; }',
    truncated: false,
    omitted_chars: 0,
  };
} else {
  process.stderr.write('unknown op\n');
  process.exit(2);
}

const okResult = {
  ok: true,
  op: query.op,
  program: { name: programName, language: 'x86:LE:64:default', compiler: 'gcc' },
  ghidra_version: '11.0-test',
  result: R,
};

const failResult = (code, message) => ({
  ok: false,
  error: { code, message },
});

const mode = process.env.FAKE_GHIDRA_MODE ?? 'ok';

// The Ghidra script refuses a cursor that is not a text of at most 10 digits or that is
// above 1000000000, with this fixed message. ghidra-query.mjs refuses such a cursor before
// the engine starts, so only a query file written by hand reaches this branch.
if (typeof query.cursor === 'string' &&
    (!/^[0-9]{1,10}$/.test(query.cursor) || Number(query.cursor) > 1000000000)) {
  fs.writeFileSync(query.out, JSON.stringify(failResult('bad_query',
    'cursor must be text of digits for a number from 0 to 1000000000')));
  process.exit(0);
}

if (mode === 'ok') {
  fs.writeFileSync(query.out, JSON.stringify(okResult));
  process.exit(0);
} else if (mode === 'fail') {
  process.stderr.write(
    'analysis failed near ' + path.join(os.homedir(), 'project') + '\n',
  );
  process.exit(1);
} else if (mode === 'sleep') {
  setTimeout(() => {}, 60000);
} else if (mode === 'badjson') {
  fs.writeFileSync(query.out, 'not json');
  process.exit(0);
} else if (mode === 'noresult') {
  process.exit(0);
} else if (mode === 'big') {
  fs.writeFileSync(query.out, JSON.stringify(okResult) + ' '.repeat(5 * 1024 * 1024));
  process.exit(0);
} else if (mode === 'page') {
  const res = { ...okResult, result: { ...R, total: 2, next_cursor: '1' } };
  fs.writeFileSync(query.out, JSON.stringify(res));
  process.exit(0);
} else if (mode === 'scripterror') {
  const res = JSON.stringify(failResult('script_error', 'IllegalStateException'));
  fs.writeFileSync(query.out, res);
  process.exit(0);
} else if (mode === 'badquery') {
  const res = JSON.stringify(failResult('bad_query', 'the query is not valid'));
  fs.writeFileSync(query.out, res);
  process.exit(0);
} else if (mode === 'nofunction') {
  const res = JSON.stringify(
    failResult('function_not_found', 'no function matches the name or the address'),
  );
  fs.writeFileSync(query.out, res);
  process.exit(0);
} else if (mode === 'badaddress') {
  const res = JSON.stringify(failResult('bad_address', 'the address cannot be read'));
  fs.writeFileSync(query.out, res);
  process.exit(0);
} else if (mode === 'decompilefailed') {
  const res = JSON.stringify(failResult('decompile_failed', 'the decompiler did not finish'));
  fs.writeFileSync(query.out, res);
  process.exit(0);
} else if (mode === 'nonextcursor' || mode === 'nocode') {
  // A result file without the key next_cursor or code: the wrapper reads a missing key as null.
  const rest = { ...R };
  delete rest[mode === 'nonextcursor' ? 'next_cursor' : 'code'];
  fs.writeFileSync(query.out, JSON.stringify({ ...okResult, result: rest }));
  process.exit(0);
} else if (mode === 'scripterrorhome') {
  // The Ghidra script never puts a path into a message; this mode checks that the wrapper
  // would hide the home folder all the same.
  const message = 'IllegalStateException near ' + path.join(os.homedir(), 'q.json');
  fs.writeFileSync(query.out, JSON.stringify(failResult('script_error', message)));
  process.exit(0);
} else if (mode === 'manycandidates') {
  // The Ghidra script returns at most 50 candidates and counts all of them.
  const candidates = Array.from({ length: 50 }, (_, n) => ({
    name: `ns${n}::run`, name_truncated: false,
    address: (0x101000 + n * 16).toString(16).padStart(8, '0'), thunk: false,
  }));
  const result = { candidates, candidates_total: 60, code: null, truncated: false };
  fs.writeFileSync(query.out, JSON.stringify({ ...okResult, result }));
  process.exit(0);
} else if (mode === 'candidates') {
  const res = JSON.stringify({
    ...okResult,
    result: {
      candidates: [
        { name: 'one::run', name_truncated: false, address: '00101000', thunk: false },
        { name: 'two::run', name_truncated: false, address: '00102000', thunk: false },
      ],
      candidates_total: 2,
      code: null,
      truncated: false,
    },
  });
  fs.writeFileSync(query.out, res);
  process.exit(0);
} else if (mode === 'analysistimeout') {
  process.stdout.write('Analysis timed out at 600 seconds\n');
  fs.writeFileSync(query.out, JSON.stringify(okResult));
  process.exit(0);
} else if (mode === 'compileerror') {
  process.stderr.write('RefactorQuery.java:12: error: cannot find symbol\n');
  process.exit(0);
} else if (mode === 'exception') {
  process.stderr.write(
    'java.lang.IllegalStateException near ' + path.join(os.homedir(), 'q.json') + '\n'
      + '\tat RefactorQuery.run(RefactorQuery.java:104)\n',
  );
  process.exit(0);
} else if (mode === 'noresultlog') {
  process.stdout.write('INFO  Using Language/Compiler: x86:LE:64:default:gcc (AutoImporter)\n'
    + '    Decompiler Switch Analysis                 0.201 secs\n'
    + '    GCC Exception Handlers                     0.022 secs\n');
  process.exit(0);
} else if (mode === 'failcwd') {
  process.stderr.write('could not read ' + path.join(process.cwd(), 'query.json') + '\n');
  process.exit(1);
} else {
  process.stderr.write('unknown mode\n');
  process.exit(2);
}
