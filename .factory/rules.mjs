// The gate's pure rules (HANS Factory): no file, process or network access in this module, so the generator and the
// tests use exactly what the gate uses. PROTOCOL.md ("The gate", "Findings") says the same rules in words.

export const POLICY_FORMAT = 'hans-factory-policy/1';
// Where the policy lives (contract §4.6): one file on its own branch of the competition repository, never on main.
// The gate and the server read it there; a pull request cannot change it, since it only ever targets main.
export const POLICY_BRANCH = 'policy';
export const POLICY_FILE = 'policy.json';
export const POLICY_MAX_BYTES = 512 * 1024;

/** Paths no pull request may change. The two package files open only to a task whose brief lists packages. */
export const PROTECTED = Object.freeze([
  '.github/**', '.factory/**', 'tests/public/**', 'tasks/**',
  'README.md', 'SPEC.md', 'TERMS.md', 'NOTICE',
  '.gitignore', '.gitattributes', '.gitmodules',
  '.npmrc', '.yarnrc', '.yarnrc.yml', '.pnpmfile.cjs', '.pnpmfile.mjs',
  'package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml',
]);
export const PACKAGE_FILES = Object.freeze(['package.json', 'package-lock.json']);
/** The attack tests and finding reports: only attack and verify tasks add there, and nothing ever changes them. */
export const TESTER_ONLY = Object.freeze(['tests/attack/**', 'findings/**']);

/** Hosts every competition may name: ours, GitHub, the npm registry, and the names reserved for examples (RFC 2606). */
export const DEFAULT_HOSTS = Object.freeze([
  'app.joinhans.io', 'joinhans.io', 'www.joinhans.io', 'github.com', 'registry.npmjs.org', 'nodejs.org',
]);
const RESERVED_HOSTS = ['localhost', '127.0.0.1', '0.0.0.0', '::1', 'example.com', 'example.org', 'example.net'];
const RESERVED_SUFFIXES = ['.localhost', '.example', '.test', '.invalid', '.example.com', '.example.org', '.example.net'];

/** Host names that are never public, whatever a competition allows (the generator refuses them). */
const INTERNAL_SUFFIXES = [
  '.internal', '.local', '.localdomain', '.lan', '.corp', '.home.arpa', '.intranet',
  '.railway.app', '.railway.internal', '.vercel.app', '.supabase.co', '.neon.tech', '.amazonaws.com',
  '.ts.net', '.ngrok.io', '.ngrok.app', '.ngrok-free.app',
];

/**
 * Every number the gate uses that the spec does not fix. A competition may set its own in `competition.json`
 * (`limits`); the generator writes the result into the policy (`policy.json` on the branch `policy`).
 */
export const DEFAULT_LIMITS = Object.freeze({
  maxFileBytes: 100_000,        // a larger file is refused (oversized)
  maxLockfileBytes: 2_000_000,  // the same for the root package-lock.json, in a task whose brief lists packages
  maxChangedFiles: 100,         // a pull request that changes more is refused
  maxCodeLineLength: 500,       // a longer line of code counts as minified
  maxBlobChars: 200,            // an unbroken encoded run this long is a blob
  testTimeoutMs: 60_000,        // one test file, or one syntax or build step
  outputBytes: 1_000_000,       // what one child process may print
  coverageLines: 80,            // percent of lines of the task's own files the tests must run
  minEdgeTests: 3,              // new edge-case tests an attack or verify task must add
});

/** House style checked on code files (the gate's build step). */
export const DEFAULT_STYLE = Object.freeze({ finalNewline: true, trailingSpace: false, tabs: false, maxLineLength: 120 });

export const CODE_EXT = /\.(?:m?js|cjs|jsx|ts|tsx|mts|cts)$/;
export const TEST_FILE = /\.test\.(?:m?js|cjs)$/;
/** One pattern for a task key everywhere (the store, the gate, the texts, the page): up to 10, a dash, up to 8. */
export const TASK_KEY = /^[A-Z][A-Z0-9]{0,9}-[A-Z0-9]{1,8}$/;
export const FINDING_KINDS = Object.freeze(['bug', 'security', 'injection', 'leak', 'malicious', 'quality']);
export const SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low']);
const PACKAGE_SPEC = /^((?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*)@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/;
const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare', 'prepublish', 'prepack', 'postpack', 'dependencies'];

/** A repository path we accept: plain ASCII, relative, no `..`, no `.git`. Patterns may also use `*`, `?` and a trailing `/`. */
export function isSafeRepoPath(p, { pattern = false } = {}) {
  if (typeof p !== 'string' || p.length < 1 || p.length > 240) return false;
  const chars = pattern ? /^[A-Za-z0-9._@+\-/*?]+$/ : /^[A-Za-z0-9._@+\-/]+$/;
  if (!chars.test(p) || p.startsWith('/')) return false;
  const parts = (pattern && p.endsWith('/') ? p.slice(0, -1) : p).split('/');
  return parts.every((s) => s && s !== '.' && s !== '..' && s.toLowerCase() !== '.git');
}

/**
 * A build step as the policy gives it: { name, argv: ['node', <script>, ...args] }, where the script is a plain path of
 * the repository that does not start with "-". The gate runs it as `node <sandbox flags> -- <script> <args>`, so no
 * word of a step can be an option for node (such as --allow-child-process, which would undo the sandbox).
 */
export const isStep = (s) => Boolean(s) && typeof s.name === 'string' && Array.isArray(s.argv) && s.argv[0] === 'node'
  && s.argv.every((a) => typeof a === 'string') && isSafeRepoPath(s.argv[1]) && !s.argv[1].startsWith('-');

/** `**` any number of folders, `*` and `?` inside one name, a trailing `/` the whole folder. */
export function globToRegExp(pattern) {
  const p = pattern.endsWith('/') ? `${pattern}**` : pattern;
  let re = '';
  for (let i = 0; i < p.length; i += 1) {
    const c = p[i];
    if (c === '*' && p[i + 1] === '*') {
      if (p[i + 2] === '/') { re += '(?:[^/]+/)*'; i += 2; } else { re += '.+'; i += 1; }
    } else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`);
}

export const matchesAny = (path, patterns) => patterns.some((p) => globToRegExp(p).test(path));

const literalPrefix = (p) => p.split(/[*?]/)[0];
const hasWildcard = (p) => /[*?]/.test(p) || p.endsWith('/');

/** Whether two allowlist entries could name the same file. Conservative: two folder globs on one branch overlap. */
export function patternsOverlap(a, b) {
  if (!hasWildcard(a) && !hasWildcard(b)) return a === b;
  if (!hasWildcard(a)) return globToRegExp(b).test(a);
  if (!hasWildcard(b)) return globToRegExp(a).test(b);
  const pa = literalPrefix(a.endsWith('/') ? `${a}**` : a), pb = literalPrefix(b.endsWith('/') ? `${b}**` : b);
  return pa.startsWith(pb) || pb.startsWith(pa);
}

/** Protected for this task. Compared without case, so a case-insensitive disk cannot slip one past. */
export function isProtected(path, task, policy = {}) {
  const lower = path.toLowerCase();
  if ((task?.packages?.length ?? 0) > 0 && PACKAGE_FILES.includes(lower)) return false;
  return matchesAny(lower, [...PROTECTED, ...(policy.protected ?? [])].map((p) => p.toLowerCase()));
}

/** The folder an attack or verify task writes its tests into. A verify task has no single target: its own key. */
export const attackFolder = (key, task) => `tests/attack/${task.kind === 'attack' ? task.target : key}/`;
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
export const findingReport = (key) => new RegExp(`^findings/${escapeRe(key)}-([1-9][0-9]{0,2})\\.md$`);
export const findingTest = (key, folder) => new RegExp(`^${escapeRe(folder)}${escapeRe(key)}-([1-9][0-9]{0,2})\\.test\\.(?:m?js|cjs)$`);

/**
 * The paths rule for one task. `changes`: [{ status: 'A'|'M'|'D'|'T', path }] relative to the base (renames come as a delete and
 * an add). Returns problems [{ rule, file, message }]; none means every changed path is the task's to change.
 */
export function checkPaths(changes, key, task, policy = {}) {
  const limits = { ...DEFAULT_LIMITS, ...policy.limits };
  const problems = [];
  if (!changes.length) problems.push({ rule: 'no-changes', message: 'the branch changes nothing against the base' });
  if (changes.length > limits.maxChangedFiles) {
    problems.push({ rule: 'too-many-files', message: `${changes.length} changed files; the limit is ${limits.maxChangedFiles}` });
  }
  const tester = task.kind === 'attack' || task.kind === 'verify';
  const folder = tester ? attackFolder(key, task) : null;
  for (const c of changes) {
    if (!isSafeRepoPath(c.path)) {
      problems.push({ rule: 'path-unsafe', file: JSON.stringify(c.path), message: 'only plain ASCII paths (letters, digits, . _ - + @ /)' });
    } else if (c.path.toLowerCase().split('/').includes('node_modules')) {
      // a package copied in would get past the package list: packages come only from the lockfile
      problems.push({ rule: 'path-vendored', file: c.path, message: 'no node_modules folder: packages come only from the policy\'s list' });
    } else if (isProtected(c.path, task, policy)) {
      problems.push({ rule: 'path-protected', file: c.path, message: 'a protected path: no pull request may change it' });
    } else if (!tester && matchesAny(c.path.toLowerCase(), TESTER_ONLY)) {
      // whatever paths the task was given: a fix must not edit the attack test it has to pass (contract §4.6)
      problems.push({ rule: 'path-protected', file: c.path, message: 'only attack and verify tasks add files here, and none may change one' });
    } else if (tester) {
      const ours = (c.path.startsWith(folder) && c.path.length > folder.length) || findingReport(key).test(c.path);
      if (!ours) problems.push({ rule: 'path-outside-task', file: c.path, message: `outside ${folder} and findings/${key}-<n>.md` });
      else if (c.status !== 'A') problems.push({ rule: 'path-not-added', file: c.path, message: 'attack and verify tasks only add files' });
    } else if (!matchesAny(c.path, task.paths ?? [])
      && !((task.packages?.length ?? 0) > 0 && PACKAGE_FILES.includes(c.path))) {
      problems.push({ rule: 'path-outside-task', file: c.path, message: 'not in the task\'s allowed paths' });
    }
  }
  return problems;
}

export function parsePackageSpec(spec) {
  const m = PACKAGE_SPEC.exec(spec);
  return m ? { name: m[1], version: m[2] } : null;
}

const depFields = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
const depsOf = (pkg) => {
  const out = new Map();
  for (const f of depFields) for (const [n, v] of Object.entries(pkg?.[f] ?? {})) out.set(n, v);
  return out;
};

/**
 * The package policy (the gate's packages step): exactly the policy's list at exact versions, new ones only from the task's own list,
 * a lockfile that matches, nothing fetched from outside the npm registry, no install scripts.
 * `head` and `base`: { pkg, lock } parsed (null when the file is absent), or { error } when a file does not parse.
 */
export function checkPackages({ base = {}, head = {} }, task, policy = {}) {
  const problems = [];
  if (head.error) return [{ rule: 'package-json', file: head.errorFile, message: head.error }];
  const allowed = new Map((policy.packages ?? []).map(parsePackageSpec).filter(Boolean).map((p) => [p.name, p.version]));
  const mine = new Set((task.packages ?? []).map((s) => parsePackageSpec(s)?.name).filter(Boolean));
  const deps = depsOf(head.pkg), before = depsOf(base.pkg);
  for (const [name, version] of deps) {
    if (!allowed.has(name)) problems.push({ rule: 'package-not-listed', file: 'package.json', message: `${name} is not in the policy's package list` });
    else if (allowed.get(name) !== version) problems.push({ rule: 'package-version', file: 'package.json', message: `${name} must be exactly ${allowed.get(name)}, not "${version}"` });
    if (!before.has(name) && !mine.has(name)) problems.push({ rule: 'package-not-in-task', file: 'package.json', message: `${name} is not a package this task's brief lists` });
  }
  if (head.pkg && (head.pkg.bundledDependencies || head.pkg.bundleDependencies)) {
    problems.push({ rule: 'package-bundled', file: 'package.json', message: 'bundled dependencies are not allowed' });
  }
  for (const hook of INSTALL_HOOKS) {
    if (head.pkg?.scripts && Object.hasOwn(head.pkg.scripts, hook)) problems.push({ rule: 'install-script', file: 'package.json', message: `the "${hook}" script is not allowed` });
  }
  const lock = head.lock;
  const entries = Object.entries(lock?.packages ?? {}).filter(([k]) => k !== '');
  if (deps.size && !lock) problems.push({ rule: 'lockfile-missing', file: 'package-lock.json', message: 'packages need a package-lock.json' });
  if (lock) {
    if (!(lock.lockfileVersion >= 2) || typeof lock.packages !== 'object') {
      problems.push({ rule: 'lockfile-format', file: 'package-lock.json', message: 'lockfileVersion 2 or 3 with a "packages" map' });
    }
    const rootDeps = depsOf(lock.packages?.['']);
    for (const [n, v] of deps) if (rootDeps.get(n) !== v) problems.push({ rule: 'lockfile-mismatch', file: 'package-lock.json', message: `${n} differs between package.json and the lockfile` });
    for (const n of rootDeps.keys()) if (!deps.has(n)) problems.push({ rule: 'lockfile-mismatch', file: 'package-lock.json', message: `${n} is in the lockfile but not in package.json` });
    for (const [where, e] of entries) {
      const name = where.split('node_modules/').pop();
      if (!where.startsWith('node_modules/') || e.link) {
        problems.push({ rule: 'lockfile-source', file: 'package-lock.json', message: `${where}: only packages from the registry` });
      } else if (allowed.get(name) !== e.version) {
        problems.push({ rule: 'lockfile-not-listed', file: 'package-lock.json', message: `${name}@${e.version} is not in the policy's package list` });
      }
      // The registry's own address for this name and version, nothing else: another package's file on the same
      // registry, with its own integrity, would otherwise be installed under a listed name.
      const tarball = `https://registry.npmjs.org/${name}/-/${name.split('/').pop()}-${e.version}.tgz`;
      if (e.resolved !== tarball) {
        problems.push({ rule: 'lockfile-source', file: 'package-lock.json', message: `${where}: resolved must be ${tarball}` });
      }
      if (typeof e.integrity !== 'string' || !e.integrity.startsWith('sha512-')) {
        problems.push({ rule: 'lockfile-integrity', file: 'package-lock.json', message: `${where}: needs a sha512 integrity` });
      }
      if (e.hasInstallScript) problems.push({ rule: 'install-script', file: 'package-lock.json', message: `${where} has an install script` });
    }
  }
  return problems;
}

/** The summary of a TAP stream from node:test. The last value of each line wins: the runner prints its summary last. */
export function parseTap(text) {
  const out = { plan: null, tests: null, pass: null, fail: null, cancelled: null, skipped: null, todo: null, failing: [] };
  for (const line of String(text).split('\n')) {
    let m;
    if ((m = /^1\.\.(\d+)$/.exec(line))) out.plan = Number(m[1]);
    else if ((m = /^# (tests|pass|fail|cancelled|skipped|todo) (\d+)$/.exec(line))) out[m[1]] = Number(m[2]);
    else if ((m = /^( *)not ok \d+ - (.*)$/.exec(line)) && out.failing.length < 10) out.failing.push(m[2].slice(0, 160));
  }
  out.complete = ['plan', 'tests', 'pass', 'fail', 'cancelled', 'skipped', 'todo'].every((k) => out[k] !== null);
  return out;
}

/**
 * The parent's verdict on one test file. A file passes only when its process exited 0, printed a full summary, ran
 * the expected number of top-level tests (when the policy knows it) and none failed, was cancelled, skipped or todo.
 * So a file that exits early, or a submission that stops tests from running, fails.
 */
export function testVerdict(run, { expected = null, minimum = 1 } = {}) {
  const t = run.tap;
  if (run.timedOut) return [{ rule: 'test-timeout', message: 'ran past the time limit and was stopped' }];
  if (run.overflow) return [{ rule: 'test-output', message: 'printed more than the output limit and was stopped' }];
  if (!t.complete) return [{ rule: 'test-no-summary', message: 'ended without a full test summary (exited early or crashed)' }];
  const problems = [];
  if (expected !== null && t.plan !== expected) problems.push({ rule: 'test-count', message: `ran ${t.plan} top-level tests; the policy expects ${expected}` });
  if (expected === null && t.plan < minimum) problems.push({ rule: 'test-count', message: `ran ${t.plan} tests` });
  if (t.fail) problems.push({ rule: 'test-failed', message: `${t.fail} failed: ${t.failing.join('; ')}` });
  for (const k of ['cancelled', 'skipped', 'todo']) if (t[k]) problems.push({ rule: `test-${k}`, message: `${t[k]} ${k}` });
  if (!problems.length && run.status !== 0) problems.push({ rule: 'test-exit', message: `exited with ${run.signal ?? run.status}` });
  return problems;
}

/** Line coverage per file from an lcov report: Map(path → { lf, lh }). */
export function parseLcov(text) {
  const out = new Map();
  let file = null;
  for (const line of String(text).split('\n')) {
    if (line.startsWith('SF:')) { file = line.slice(3); out.set(file, { lf: 0, lh: 0 }); }
    else if (file && line.startsWith('LF:')) out.get(file).lf = Number(line.slice(3));
    else if (file && line.startsWith('LH:')) out.get(file).lh = Number(line.slice(3));
    else if (line === 'end_of_record') file = null;
  }
  return out;
}

/** A finding report (PROTOCOL.md, "Findings"): `Kind:`, `Severity:`, `Rule:`, and `Test:` or a `## Steps` section. */
export function parseFinding(text, { key, n, folder }) {
  const field = (name) => new RegExp(`^${name}:[ \\t]*(.+?)[ \\t]*$`, 'm').exec(text)?.[1] ?? null;
  const out = { kind: field('Kind'), severity: field('Severity'), rule: field('Rule'), test: field('Test'), steps: /^## Steps[ \t]*$/m.test(text) };
  const problems = [];
  if (!FINDING_KINDS.includes(out.kind)) problems.push(`Kind: must be one of ${FINDING_KINDS.join(', ')}`);
  if (!SEVERITIES.includes(out.severity)) problems.push(`Severity: must be one of ${SEVERITIES.join(', ')}`);
  if (!out.rule) problems.push('Rule: must name the clause of the spec or the brief it breaks');
  if (out.test) {
    const m = findingTest(key, folder).exec(out.test);
    if (!m || Number(m[1]) !== n) problems.push(`Test: must be ${folder}${key}-${n}.test.mjs`);
  } else if (!out.steps) problems.push('needs a Test: line or a "## Steps" section');
  return { ...out, problems };
}

/** House style on one code file (the build step's format check). */
export function checkStyle(text, style = DEFAULT_STYLE) {
  const s = { ...DEFAULT_STYLE, ...style };
  const problems = [];
  const lines = text.split('\n');
  if (s.finalNewline && text.length && !text.endsWith('\n')) problems.push({ line: lines.length, message: 'no newline at the end of the file' });
  lines.forEach((l, i) => {
    if (problems.length >= 20) return;
    const line = i + 1;
    if (l.endsWith('\r')) problems.push({ line, message: 'CRLF line ending' });
    if (!s.trailingSpace && /[ \t]+\r?$/.test(l)) problems.push({ line, message: 'trailing whitespace' });
    if (!s.tabs && /^ *\t/.test(l)) problems.push({ line, message: 'tab indentation' });
    if (s.maxLineLength && l.length > s.maxLineLength) problems.push({ line, message: `line longer than ${s.maxLineLength}` });
  });
  return problems;
}

/** Host-name classes for the scanner and the generator. */
export function hostAllowed(host, hosts = DEFAULT_HOSTS) {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (RESERVED_HOSTS.includes(h) || RESERVED_SUFFIXES.some((s) => h.endsWith(s))) return true;
  return hosts.some((a) => (a.startsWith('*.') ? h.endsWith(a.slice(1)) : h === a.toLowerCase()));
}

export function isInternalHost(host) {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (INTERNAL_SUFFIXES.some((s) => h.endsWith(s) || h === s.slice(1))) return true;
  const ip = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!ip) return false;
  const [a, b] = [Number(ip[1]), Number(ip[2])];
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
}
