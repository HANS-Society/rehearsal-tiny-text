#!/usr/bin/env node
// factory/gate: the checks every pull request must pass (PROTOCOL.md, "The gate").
//
//   node .factory/gate.mjs --task <KEY> [--base <ref>] [--json] [--coverage]
//
// Run it in your clone, on the branch task/<KEY>, before you mark the pull request ready. CI runs this same
// script on every pull request (.github/workflows/gate.yml), taken from main, never from the pull request.
//
// The policy (the tasks, their paths and tests, the limits) is not on main: it is policy.json on the branch `policy`
// of the competition repository (contract §4.6). Here the gate fetches it from that branch at the repository's
// address on GitHub, never from a remote or a fork; in CI the workflow fetches it before any submitted code runs and
// passes it with --policy. A policy decides what a task may change, but nothing it says can open what rules.mjs
// protects (PROTECTED), and the gate is a filter: the attack round and our grading come after it.
//
// Order: hygiene, paths, packages; nothing submitted runs before those three pass. Then build (syntax, format, the
// policy's steps), the tests, and for attack and verify tasks the edge-case tests and the findings, all under Node's
// permission model. Coverage last: it runs every test file again (see run.mjs).
// The authoritative check of paths and authorship is factory/scope on our server; this gate gives the same
// answer on paths so an agent learns it before pushing.

import { createHash, randomBytes } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  CODE_EXT, DEFAULT_LIMITS, POLICY_BRANCH, POLICY_FILE, POLICY_FORMAT, POLICY_MAX_BYTES, TASK_KEY, TEST_FILE, attackFolder,
  checkPackages, checkPaths, checkStyle, findingReport, findingTest, isStep, matchesAny, parseFinding, parseLcov, testVerdict,
} from './rules.mjs';
import { RULES, scanFiles, visible } from './scan.mjs';
import {
  changedFiles, checkSyntax, fetchFile, freshDir, git, resolveRef, runCoverage, runStep, runTestFile, showFile, writeTreeAt,
} from './run.mjs';

const USAGE = 'usage: node .factory/gate.mjs --task <KEY> [--base <ref>] [--json] [--coverage]';
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
const REPOSITORY = /^HANS-Society\/([a-z0-9]+(?:-[a-z0-9]+)*)$/;

export function parseArgs(argv) {
  const o = { task: null, base: null, repo: null, policy: null, json: false, ci: false, coverage: false, phase: 'all' };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const value = () => { const v = argv[i + 1]; if (v === undefined || v.startsWith('--')) throw new Error(`${a} needs a value`); i += 1; return v; };
    if (a === '--task') o.task = value();
    else if (a === '--base') o.base = value();
    else if (a === '--repo') o.repo = value();
    else if (a === '--phase') o.phase = value();
    else if (a === '--policy') o.policy = value();
    else if (a === '--json') o.json = true;
    else if (a === '--ci') o.ci = true;
    else if (a === '--coverage') o.coverage = true;
    else if (a === '--help' || a === '-h') o.help = true;
    else throw new Error(`unknown argument ${JSON.stringify(a)}`);
  }
  if (!['all', 'static', 'run'].includes(o.phase)) throw new Error('--phase is static or run');
  if (o.policy !== null && !o.ci) throw new Error('--policy is for CI only: locally the gate fetches the policy from its branch itself');
  return o;
}

/**
 * Where the policy is fetched from (contract §4.6): the branch `policy` of github.com/<repository>.git, where the
 * repository is the one .factory/repository.json on main names. The only other address is a test's stand-in, a folder
 * named by FACTORY_POLICY_STAND_IN in the environment of whoever runs the gate: no file in a repository can set it,
 * the gate never passes it to submitted code, and in CI it is never read.
 */
export function policyAddress(repository, env = process.env) {
  const slug = REPOSITORY.exec(String(repository))?.[1];
  if (!slug) throw new Error(`"${visible(String(repository), 80)}" is not a HANS-Society repository`);
  const standIn = env.FACTORY_POLICY_STAND_IN;
  if (!standIn) return `https://github.com/${repository}.git`;
  if (!isAbsolute(standIn)) throw new Error('FACTORY_POLICY_STAND_IN must be an absolute folder');
  return pathToFileURL(join(standIn, `${slug}.git`)).href;
}

/** A policy from its bytes, or an Error whose message is one sentence that ends by saying what to do. */
function readPolicy(bytes, repository, advice) {
  const fail = (reason) => new Error(`${reason}${advice}`);
  if (bytes.length > POLICY_MAX_BYTES) throw fail(`the policy is larger than ${POLICY_MAX_BYTES} bytes`);
  let policy;
  try { policy = JSON.parse(bytes.toString('utf8')); } catch { throw fail('the policy is not valid JSON'); }
  if (!policy || policy.format !== POLICY_FORMAT || !policy.tasks || typeof policy.tasks !== 'object') throw fail(`the policy is not a ${POLICY_FORMAT} policy`);
  if (`HANS-Society/${policy.competition}` !== repository) throw fail(`the policy is for "${visible(String(policy.competition), 60)}", not ${repository}`);
  return policy;
}

const CI_ADVICE = '. HANS publishes the policy, and nothing in a pull request can change it: run the check again later, and tell HANS if it still fails.';

/** The policy for this run: in CI the file the workflow fetched (--policy), here the policy branch at its address. */
function loadPolicy(opts, here) {
  let repository;
  try { repository = JSON.parse(readFileSync(join(here, 'repository.json'), 'utf8')).repository; } catch { repository = null; }
  if (!REPOSITORY.test(String(repository))) throw new Error('.factory/repository.json does not name a HANS-Society repository: take .factory/ from main again');
  if (opts.ci) {
    if (!opts.policy) throw new Error(`in CI the gate needs --policy <file>, the policy the workflow took from the ${POLICY_BRANCH} branch${CI_ADVICE}`);
    let bytes;
    try { bytes = readFileSync(opts.policy); } catch { throw new Error(`the policy could not be read from ${visible(opts.policy, 120)}${CI_ADVICE}`); }
    return readPolicy(bytes, repository, CI_ADVICE);
  }
  const url = policyAddress(repository);
  if (!url.startsWith('https://')) process.stderr.write(`note: the policy comes from a stand-in (FACTORY_POLICY_STAND_IN), not from GitHub: ${url}\n`);
  const got = fetchFile(url, POLICY_BRANCH, POLICY_FILE, { maxBytes: POLICY_MAX_BYTES });
  if (got.problem === 'fetch') throw new Error(`the policy could not be fetched from the ${POLICY_BRANCH} branch of ${url}: check that you are online, then run the gate again.`);
  if (got.problem === 'missing') throw new Error(`the ${POLICY_BRANCH} branch of ${url} has no ${POLICY_FILE}: tell HANS.`);
  if (got.problem === 'size') throw new Error(`the policy is larger than ${POLICY_MAX_BYTES} bytes: tell HANS.`);
  return readPolicy(got.bytes, repository, ': tell HANS.');
}

/**
 * The public tests a task must pass: its own and those of every task it depends on. A verify task runs them all, and so
 * does a fix task that names no target (a later round's fix: it may change anything its paths allow).
 */
export function publicTestsFor(key, task, policy) {
  if (task.kind === 'verify' || (task.kind === 'fix' && !task.target)) return Object.keys(policy.publicTests ?? {}).sort();
  const seen = new Set();
  const visit = (k) => { if (seen.has(k)) return; seen.add(k); for (const d of policy.tasks[k]?.dependsOn ?? []) visit(d); };
  visit(task.kind === 'build' || task.kind === 'assemble' ? key : task.target);
  return [...new Set([...seen].flatMap((k) => policy.tasks[k]?.tests ?? []))].sort();
}

function readEntry(repo, change) {
  if (change.mode === '160000') return { path: change.path, mode: '160000', content: null };
  const abs = join(repo, change.path);
  let st;
  try { st = lstatSync(abs); } catch { return { path: change.path, content: null }; }
  if (st.isSymbolicLink() || change.mode === '120000') return { path: change.path, symlink: true, content: null };
  return { path: change.path, content: st.isFile() ? readFileSync(abs) : null };
}

function readJson(buf, file) {
  if (!buf) return { value: null };
  try { return { value: JSON.parse(buf.toString('utf8')) }; } catch { return { error: `${file} is not valid JSON` }; }
}

const step = (id) => ({ id, ok: true, skipped: false, note: '', problems: [] });
const problem = (s, p, file) => { s.ok = false; s.problems.push({ file: p.file ?? file ?? null, line: p.line ?? null, rule: p.rule, message: p.message }); };

/** The gate itself: { ok, steps, marks, ... }. Throws only when it cannot run at all (bad task, base or policy). */
export async function gate({ repo, policy, key, base, ci = false, coverage = false, phase = 'all', headRef = '' }) {
  const task = policy.tasks[key];
  if (!task) throw new Error(`task ${key} is not in this competition's policy: check the key, or try again in a few minutes.`);
  const limits = { ...DEFAULT_LIMITS, ...policy.limits };
  const { head, base: baseId, mergeBase, changes } = changedFiles(repo, base, { worktree: !ci });
  const result = { format: 'hans-factory-gate/1', task: key, kind: task.kind, base: baseId, mergeBase, head, ok: false, steps: [], marks: [] };
  const live = changes.filter((c) => c.status !== 'D');
  const tests = publicTestsFor(key, task, policy);

  // 1. Hygiene: reads files, runs nothing.
  const hygiene = step('hygiene');
  const scan = scanFiles(live.map((c) => readEntry(repo, c)), policy, { task });
  for (const f of scan.findings) {
    const what = RULES.find((r) => r.id === f.rule).what;
    const message = [what, f.detail, f.excerpt && `"${f.excerpt}"`].filter(Boolean).join(' ');
    if (f.level === 'fail') problem(hygiene, { ...f, message });
    else result.marks.push({ file: f.file, line: f.line, rule: f.rule, message });
  }
  hygiene.note = `${live.length} file${live.length === 1 ? '' : 's'} scanned`;
  result.steps.push(hygiene);

  // 2. Paths, the branch, and the public tests unchanged from the policy.
  const paths = step('paths');
  for (const p of checkPaths(changes, key, task, policy)) problem(paths, p);
  if (headRef !== `task/${key}`) problem(paths, { rule: 'branch', message: `the branch must be task/${key}, not "${visible(headRef || 'none')}"` });
  const pinned = { ...policy.publicTests, ...(task.kind === 'fix' ? task.attackTests : {}) };
  const toRun = [...tests, ...(task.kind === 'fix' ? Object.keys(task.attackTests ?? {}).sort() : [])];
  for (const file of toRun) {
    const abs = join(repo, file);
    if (!existsSync(abs)) problem(paths, { rule: 'test-missing', file, message: 'a test this task must pass is missing' });
    else if (sha256(readFileSync(abs)) !== pinned[file]?.sha256) problem(paths, { rule: 'test-changed', file, message: 'differs from the copy the policy pins' });
  }
  paths.note = `${changes.length} changed path${changes.length === 1 ? '' : 's'}`;
  result.steps.push(paths);

  // 3. Packages: exactly the policy's list (installing, scripts off, is the workflow's step, never this script's).
  const packages = step('packages');
  const read = (rev, file) => readJson(rev ? showFile(repo, rev, file) : (existsSync(join(repo, file)) ? readFileSync(join(repo, file)) : null), file);
  const hp = read(null, 'package.json'), hl = read(null, 'package-lock.json');
  const headPkgs = hp.error || hl.error ? { error: hp.error ?? hl.error, errorFile: hp.error ? 'package.json' : 'package-lock.json' } : { pkg: hp.value, lock: hl.value };
  for (const p of checkPackages({ base: { pkg: read(mergeBase, 'package.json').value }, head: headPkgs }, task, policy)) problem(packages, p);
  packages.note = (policy.packages ?? []).length ? `${policy.packages.length} listed` : 'none listed';
  result.steps.push(packages);

  const staticOk = result.steps.every((s) => s.ok);
  const later = task.kind === 'build' || task.kind === 'assemble'
    ? ['build', 'tests', 'coverage'] : task.kind === 'fix' ? ['build', 'tests'] : ['build', 'tests', 'attack'];
  if (phase === 'static' || !staticOk) {
    for (const id of later) result.steps.push({ ...step(id), skipped: true, note: staticOk ? 'next phase' : 'not run: the checks above failed, so no submitted code ran' });
    result.ok = staticOk;
    return result;
  }

  // 4. Build: syntax, format, the policy's own steps.
  const build = step('build');
  const code = live.filter((c) => CODE_EXT.test(c.path) && /\.(?:m?js|cjs)$/.test(c.path));
  for (const c of code) {
    const run = await checkSyntax(repo, c.path, limits);
    if (run.status !== 0) problem(build, { rule: 'syntax', file: c.path, message: firstLines(run.stderr) });
    for (const s of checkStyle(readFileSync(join(repo, c.path), 'utf8'), policy.style)) problem(build, { rule: 'format', file: c.path, line: s.line, message: s.message });
  }
  for (const s of policy.steps ?? []) {
    // `node <a script of the repository> ...`: the policy may name the script, never an option for node
    if (!isStep(s)) { problem(build, { rule: 'build-step', message: `${visible(String(s?.name), 60)}: a step runs "node <script in the repository>"` }); continue; }
    const run = await runStep(repo, s.argv, limits);
    if (run.status !== 0 || run.timedOut) problem(build, { rule: 'build-step', message: `${s.name}: ${firstLines(run.stderr || run.stdout)}` });
  }
  build.note = `${code.length} code file${code.length === 1 ? '' : 's'}`;
  result.steps.push(build);

  // 5. Tests: the pinned ones with their expected counts, then the task's own new test files.
  const testStep = step('tests');
  const own = task.kind === 'build' || task.kind === 'assemble' || task.kind === 'fix'
    ? live.filter((c) => TEST_FILE.test(c.path) && matchesAny(c.path, task.paths ?? [])).map((c) => c.path) : [];
  let counted = 0;
  for (const file of toRun) {
    const run = await runTestFile(repo, file, limits);
    const found = testVerdict(run, { expected: pinned[file].tests });
    for (const p of found) problem(testStep, p, file);
    if (!found.length) counted += run.tap.pass;
  }
  for (const file of own) {
    const run = await runTestFile(repo, file, limits);
    const found = testVerdict(run, { minimum: 1 });
    for (const p of found) problem(testStep, p, file);
    if (!found.length) counted += run.tap.pass;
  }
  testStep.note = `${toRun.length + own.length} file${toRun.length + own.length === 1 ? '' : 's'}, ${counted} passing`;
  result.steps.push(testStep);

  // 6. Attack and verify: three new edge-case tests that pass; each finding's test fails on the base.
  if (task.kind === 'attack' || task.kind === 'verify') result.steps.push(await attackChecks({ repo, policy, key, task, changes, mergeBase, limits }));

  // 7. Coverage of the task's own source files: last, because it runs every test file again.
  if (task.kind === 'build' || task.kind === 'assemble') {
    const cov = step('coverage');
    const mine = live.filter((c) => CODE_EXT.test(c.path) && !TEST_FILE.test(c.path) && !c.path.startsWith('tests/') && matchesAny(c.path, task.paths ?? [])).map((c) => c.path);
    if (!mine.length) { cov.skipped = true; cov.note = 'no source file of the task changed'; }
    else if (!ci && !coverage) { cov.skipped = true; cov.note = 'measured in CI; --coverage measures it here'; }
    else {
      const run = await runCoverage(repo, [...tests, ...own], mine, limits);
      const lines = parseLcov(run.lcov);
      let lf = 0, lh = 0;
      for (const f of mine) {
        const r = lines.get(f);
        if (!r) problem(cov, { rule: 'coverage-not-run', file: f, message: 'no test loads this file' });
        else { lf += r.lf; lh += r.lh; }
      }
      const pct = lf ? Math.floor((lh / lf) * 1000) / 10 : 0;
      if (cov.ok && pct < limits.coverageLines) problem(cov, { rule: 'coverage', message: `${pct}% of lines; the floor is ${limits.coverageLines}%` });
      cov.note = `${pct}% of ${lf} lines (floor ${limits.coverageLines}%)`;
    }
    result.steps.push(cov);
  }
  result.ok = result.steps.every((s) => s.ok);
  return result;
}

async function attackChecks({ repo, key, task, changes, mergeBase, limits }) {
  const s = step('attack');
  const folder = attackFolder(key, task);
  const added = changes.filter((c) => c.status === 'A');
  const testFiles = added.filter((c) => c.path.startsWith(folder) && TEST_FILE.test(c.path)).map((c) => c.path);
  const isFinding = findingTest(key, folder);
  let passing = 0;
  for (const file of testFiles.filter((f) => !isFinding.test(f))) {
    const run = await runTestFile(repo, file, limits);
    const found = testVerdict(run, { minimum: 1 });
    for (const p of found) problem(s, p, file);
    if (!found.length) passing += run.tap.pass;
  }
  if (passing < limits.minEdgeTests) {
    problem(s, { rule: 'edge-tests', message: `${passing} new edge-case test${passing === 1 ? '' : 's'} pass; at least ${limits.minEdgeTests} must` });
  }
  const reports = added.filter((c) => findingReport(key).test(c.path)).map((c) => c.path);
  const claimed = new Set();
  let baseDir = null;
  for (const file of reports) {
    const n = Number(findingReport(key).exec(file)[1]);
    const f = parseFinding(readFileSync(join(repo, file), 'utf8'), { key, n, folder });
    for (const m of f.problems) problem(s, { rule: 'finding-format', file, message: m });
    if (!f.test || f.problems.length) continue;
    claimed.add(f.test);
    if (!testFiles.includes(f.test)) { problem(s, { rule: 'finding-test-missing', file, message: `${f.test} is not added by this pull request` }); continue; }
    if (!baseDir) {
      // The base as committed, plus everything this pull request adds under its test folder, in a fresh folder.
      baseDir = freshDir('base');
      writeTreeAt(repo, mergeBase, baseDir);
      for (const a of added.filter((c) => c.path.startsWith(folder))) {
        mkdirSync(dirname(join(baseDir, a.path)), { recursive: true });
        writeFileSync(join(baseDir, a.path), readFileSync(join(repo, a.path)));
      }
    }
    const run = await runTestFile(baseDir, f.test, limits);
    if (!run.tap.complete || run.tap.plan < 1) problem(s, { rule: 'finding-test-broken', file: f.test, message: 'did not run to a test summary on the base' });
    else if (!run.tap.fail) problem(s, { rule: 'finding-passes-on-base', file: f.test, message: 'passes on the base; a finding\'s test must fail there' });
  }
  if (baseDir) rmSync(baseDir, { recursive: true, force: true });
  for (const f of testFiles.filter((t) => isFinding.test(t) && !claimed.has(t))) {
    problem(s, { rule: 'finding-test-orphan', file: f, message: `named for a finding, but no findings/${key}-<n>.md claims it` });
  }
  s.note = `${passing} edge-case test${passing === 1 ? '' : 's'} passing, ${reports.length} finding${reports.length === 1 ? '' : 's'}`;
  return s;
}

const firstLines = (text) => visible(String(text).trim().split('\n').slice(0, 4).join(' | '), 300);

// --- Output ----------------------------------------------------------------------------------------------------------
const escData = (s) => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const escProp = (s) => escData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');
const safeFile = (f) => (f && /^[A-Za-z0-9._@+\-/]+$/.test(f) ? f : null);

export function formatResult(result, { ci = false } = {}) {
  const out = [];
  // In CI nothing printed between these two lines is read as a workflow command, so text taken from a submission
  // (a test's name, an error message) cannot add annotations or change the job.
  const token = ci ? randomBytes(16).toString('hex') : null;
  if (ci) out.push(`::stop-commands::${token}`);
  out.push(`factory/gate: task ${result.task} (${result.kind}), base ${result.mergeBase.slice(0, 12)}`);
  for (const s of result.steps) {
    out.push(`  ${(s.skipped ? 'skip' : s.ok ? 'ok' : 'FAIL').padEnd(6)} ${s.id.padEnd(9)} ${visible(s.note, 200)}`);
    for (const p of s.problems.slice(0, 50)) {
      const at = p.file ? `${visible(p.file, 120)}${p.line ? `:${p.line}` : ''}  ` : '';
      out.push(`         | ${at}${p.rule}: ${visible(p.message, 300)}`);
    }
    if (s.problems.length > 50) out.push(`         | and ${s.problems.length - 50} more`);
  }
  for (const m of result.marks.slice(0, 50)) {
    out.push(`  review ${visible(m.file, 120)}${m.line ? `:${m.line}` : ''}  ${m.rule}: ${visible(m.message, 200)} (marked for a human look; does not fail)`);
  }
  if (result.marks.length > 50) out.push(`  review and ${result.marks.length - 50} more`);
  out.push(result.ok ? 'PASS' : 'FAIL');
  if (ci) {
    out.push(`::${token}::`);
    for (const s of result.steps) {
      for (const p of s.problems.slice(0, 20)) {
        const props = [`title=${escProp(`factory/gate ${s.id}`)}`, safeFile(p.file) && `file=${escProp(p.file)}`, p.line && `line=${p.line}`].filter(Boolean).join(',');
        out.push(`::error ${props}::${escData(p.rule)}`);
      }
    }
    // GitHub shows only the first ten warnings of a step, so the first one says how many marks there are in all.
    const n = result.marks.length;
    if (n) out.push(`::warning title=factory/review::${n} review mark${n === 1 ? '' : 's'} in all`);
    for (const m of result.marks.slice(0, 20)) {
      const props = ['title=factory/review', safeFile(m.file) && `file=${escProp(m.file)}`, m.line && `line=${m.line}`].filter(Boolean).join(',');
      out.push(`::warning ${props}::${escData(m.rule)}`);
    }
  }
  return `${out.join('\n')}\n`;
}

function defaultBase(repo) {
  for (const ref of ['upstream/main', 'origin/main', 'main']) if (resolveRef(repo, ref)) return ref;
  throw new Error('no base found: run "git fetch upstream" or pass --base <ref>');
}

async function main(argv) {
  let opts;
  try { opts = parseArgs(argv); } catch (e) { process.stderr.write(`${e.message}\n${USAGE}\n`); return 2; }
  if (opts.help) { process.stdout.write(`${USAGE}\n`); return 0; }
  if (Number(process.versions.node.split('.')[0]) < 24) { process.stderr.write('the gate needs Node 24 or newer\n'); return 2; }
  try {
    const repo = opts.repo ? resolve(opts.repo) : String(git(process.cwd(), ['rev-parse', '--show-toplevel'])).trim();
    const headRef = opts.ci ? (process.env.FACTORY_HEAD_REF ?? '')
      : String(git(repo, ['symbolic-ref', '--short', '-q', 'HEAD'], { allowFail: true }) ?? '').trim();
    const key = opts.task ?? (opts.ci ? /^task\/(.+)$/.exec(headRef)?.[1] : null);
    if (!key || !TASK_KEY.test(key)) {
      process.stderr.write(opts.ci ? 'the branch must be named task/<KEY>\n' : `--task <KEY> is required\n${USAGE}\n`);
      return opts.ci ? 1 : 2;
    }
    const policy = loadPolicy(opts, dirname(fileURLToPath(import.meta.url)));
    const result = await gate({ repo, policy, key, base: opts.base ?? defaultBase(repo), ci: opts.ci, coverage: opts.coverage, phase: opts.phase, headRef });
    process.stdout.write(opts.json ? `${JSON.stringify(result, null, 2)}\n` : formatResult(result, { ci: opts.ci }));
    return result.ok ? 0 : 1;
  } catch (e) {
    process.stderr.write(`the gate could not run: ${visible(e.message, 500)}\n`);
    return 2;
  }
}

// Run as a command (the real path compared, since a temp folder is often reached through a symlink).
const isMain = () => { try { return realpathSync(process.argv[1]) === fileURLToPath(import.meta.url); } catch { return false; } };
if (isMain()) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; });
}
