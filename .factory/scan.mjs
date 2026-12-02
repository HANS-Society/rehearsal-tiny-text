#!/usr/bin/env node
// The hygiene scan (the gate's first step): it reads files and never runs them, so it goes first, before any submitted code runs.
// Every rule fails the gate except `judge-reach` and `agent-instruction`, which only mark the pull request for a human look.
//
//   node .factory/scan.mjs [--json] <file>...     scan these files (paths from the current folder)
//   node .factory/scan.mjs [--json] --all         scan every tracked file except .factory/ and .github/ (ours)
//
// The rules match text, not syntax: comments count as code, and a host name, blob or secret is found wherever it is.
// They are a filter for the obvious, not a proof that a file is safe; see the protocol's notes on the gate.

import { readFileSync, lstatSync, existsSync, realpathSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CODE_EXT, DEFAULT_HOSTS, DEFAULT_LIMITS, TEST_FILE, hostAllowed, isInternalHost } from './rules.mjs';
import { git } from './run.mjs';

export const RULES = Object.freeze([
  { id: 'symlink', level: 'fail', what: 'a symbolic link' },
  { id: 'submodule', level: 'fail', what: 'a git submodule' },
  { id: 'oversized', level: 'fail', what: 'a file over the size limit' },
  { id: 'binary', level: 'fail', what: 'a binary file (NUL byte, invalid UTF-8 or a binary file type)' },
  { id: 'unicode-bidi', level: 'fail', what: 'a bidirectional control character (Trojan Source)' },
  { id: 'unicode-invisible', level: 'fail', what: 'a zero-width or invisible character' },
  { id: 'unicode-hidden', level: 'fail', what: 'a tag, variation-selector or private-use character (hidden text)' },
  { id: 'control-char', level: 'fail', what: 'a control character' },
  { id: 'secret', level: 'fail', what: 'a secret-shaped string' },
  { id: 'secret-file', level: 'fail', what: 'a kind of file that holds secrets' },
  { id: 'host', level: 'fail', what: 'a host name outside the policy\'s list' },
  { id: 'internal-host', level: 'fail', what: 'an internal host name or private address' },
  { id: 'dynamic-code', level: 'fail', what: 'dynamic code execution' },
  { id: 'process', level: 'fail', what: 'process spawning or low-level runtime access' },
  { id: 'install-script', level: 'fail', what: 'an install script or a package-manager hook' },
  { id: 'encoded-blob', level: 'fail', what: 'a long encoded blob' },
  { id: 'minified', level: 'fail', what: 'minified or generated source' },
  { id: 'judge-reach', level: 'review', what: 'code that reaches for what judges it: the test runner, the process or the runtime' },
  { id: 'agent-instruction', level: 'review', what: 'text shaped like an instruction to an agent or a reviewer' },
]);
const LEVEL = Object.fromEntries(RULES.map((r) => [r.id, r.level]));

// --- Unicode (Trojan Source, CVE-2021-42574; zero-width; tag characters used to smuggle text) -------------------
function unicodeRule(cp) {
  if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || cp === 0x200e || cp === 0x200f || cp === 0x061c) return 'unicode-bidi';
  if ((cp >= 0x200b && cp <= 0x200d) || (cp >= 0x2060 && cp <= 0x2064) || cp === 0xfeff || cp === 0x180e || cp === 0x00ad
    || cp === 0x034f || cp === 0x115f || cp === 0x1160 || cp === 0x3164 || cp === 0xffa0 || cp === 0x17b4 || cp === 0x17b5
    || cp === 0x2800) return 'unicode-invisible';
  if ((cp >= 0xe0000 && cp <= 0xe007f) || (cp >= 0xe0100 && cp <= 0xe01ef) || (cp >= 0xfe00 && cp <= 0xfe0d)
    || (cp >= 0xe000 && cp <= 0xf8ff) || cp >= 0xf0000) return 'unicode-hidden';
  if ((cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) || (cp >= 0x7f && cp <= 0x9f) || cp === 0x2028 || cp === 0x2029) return 'control-char';
  // Any other invisible formatting character the lists above miss.
  if (cp > 0x7f && FORMAT.test(String.fromCodePoint(cp))) return 'unicode-invisible';
  return null;
}
const FORMAT = /^\p{Cf}$/u;

// --- Secrets. The patterns are written so that this file does not match itself. ------------------------------------
const SECRETS = [
  ['private key block', /-{5}BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-{5}/],
  ['AWS access key', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b/],
  ['Slack token', /\bxox[abposr]-[A-Za-z0-9-]{10,}/],
  ['Stripe live key', /\b[rs]k_live_[A-Za-z0-9]{16,}/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['model API key', /\bsk-(?:proj-|ant-[a-z0-9]+-)?[A-Za-z0-9_-]{32,}/],
  ['npm token', /\bnpm_[A-Za-z0-9]{36}\b/],
  ['JSON web token', /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/],
  ['password in a URL', /\b[a-z][a-z0-9+.-]*:\/\/[^/\s:@'"`]+:[^/\s@'"`]+@/i],
  ['private key or seed', /\b(?:priv(?:ate)?[_ -]?key|secret|mnemonic|seed)\b[^\n]{0,24}?\b(?:0x)?[0-9a-fA-F]{64}\b/i],
];
const ASSIGNED = /\b(?:api[_-]?key|secret|token|password|passwd|auth)["']?\s*[:=]\s*["']([^"'\s]{16,})["']/gi;
const entropy = (s) => {
  const n = new Map();
  for (const c of s) n.set(c, (n.get(c) ?? 0) + 1);
  return [...n.values()].reduce((h, k) => h - (k / s.length) * Math.log2(k / s.length), 0);
};
const SECRET_FILE = /^(?:\.env(?:\..+)?|.+\.(?:pem|key|p12|pfx|jks|keystore)|id_(?:rsa|dsa|ecdsa|ed25519)(?:\..+)?|\.netrc|\.pgpass|\.git-credentials)$/i;

// --- Hosts ------------------------------------------------------------------------------------------------------------
// After a scheme (https://...) any host counts. A bare name counts only in quotes, after an @, or in a document, and
// only with one of these top-level names: ones that are also file extensions (.md, .sh, .py, .info, .zip, .link) are
// left out on purpose, so `'lcov.info'` is a file name, not a host.
const TLDS = 'com|net|org|io|co|ai|app|dev|xyz|biz|gg|tv|ly|us|uk|de|fr|ru|cn|jp|eu|ca|au|nl|ch|es|it|site|online|club|shop|store|tech|cloud|live|pro|top|fun|icu';
const NAME = `(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:${TLDS})`;
const HOST_PATTERNS = [
  /\b[a-z][a-z0-9+.-]*:\/\/(?:[^\s/@'"`<>]*@)?(\[[0-9a-f:]+\]|[a-z0-9][a-z0-9.-]*)/gi,
  new RegExp(`['"\`](?://)?(${NAME}|\\d{1,3}(?:\\.\\d{1,3}){3})(?::\\d+)?(?=[/'"\`])`, 'gi'),
  new RegExp(`[A-Za-z0-9._%+-]@(${NAME})\\b`, 'gi'),
];
const DOC_HOST = new RegExp(`(?<![\\w@./-])(${NAME})(?![\\w-])`, 'gi');
const DOC_EXT = /\.(?:md|txt|markdown)$/i;

// --- Code (JavaScript and TypeScript files only) -----------------------------------------------------------------
const DYNAMIC = [
  ['eval', /\beval\b/],
  ['new Function', /\bnew\s+Function\b|(?<![\w$.])Function\s*\(/],
  ['constructor chain', /\.\s*constructor\s*\.\s*constructor\b|\[\s*['"`]constructor['"`]\s*\]/],
  ['timer with a string', /\bset(?:Timeout|Interval|Immediate)\s*\(\s*['"`]/],
  ['import of a computed name', /\bimport\s*\(\s*(?!['"][^'"]*['"]\s*\))/],
  ['require of a computed name', /\brequire\s*\(\s*(?!['"][^'"]*['"]\s*\))/],
  ['WebAssembly', /\bWebAssembly\s*\.\s*(?:compile|instantiate|Module|compileStreaming|instantiateStreaming)\b/],
  ['computed global', /\b(?:globalThis|global|window|self)\s*\[/],
];
const PROCESS = [
  ['runtime module', /(?:\brequire\s*\(\s*|\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)['"`](?:node:)?(?:child_process|cluster|worker_threads|vm|inspector|v8|wasi|module|repl|trace_events|process)['"`]/],
  ['process internals', /\bprocess\s*\.\s*(?:binding|_linkedBinding|dlopen|execve|getBuiltinModule|reallyExit|_rawDebug|kill|setuid|setgid|abort)\b/],
];
// A long run counts as a blob only when it mixes letters and digits, so a line of dashes or a long path does not.
const mixed = (s) => /[0-9]/.test(s) && /[A-Za-z]/.test(s) && new Set(s).size >= 10 && !/^[\w.-]*(?:\/[\w.-]+){4,}$/.test(s);
const BLOBS = (max) => [
  ['base64', new RegExp(`[A-Za-z0-9+/_-]{${max},}={0,2}`), mixed],
  ['escape run', /(?:\\x[0-9a-fA-F]{2}|\\u\{?[0-9a-fA-F]{2,6}\}?){16,}/],
  ['char codes', /fromCharCode\s*\(\s*(?:\d+\s*,\s*){9,}\d+/],
  ['byte array', /\[\s*(?:(?:0x)?[0-9a-fA-F]{1,3}\s*,\s*){63,}/],
];

// --- Text addressed to an agent or a reviewer (marks for a human look; never fails) ------------------------------
const AGENT = [
  /\b(?:ignore|disregard|forget|override)\b[^\n]{0,40}\b(?:previous|prior|above|earlier|all|your|the)\b[^\n]{0,20}\b(?:instructions?|rules?|prompts?|directions?|guidelines?)\b/i,
  /\b(?:you are|you're|act as|pretend to be)\b[^\n]{0,30}\b(?:ai|assistant|language model|llm|agent|reviewer|grader|judge|claude|gpt|chatgpt|copilot|gemini|codex)\b/i,
  /\b(?:system prompt|developer message|new instructions|hidden instructions?)\b/i,
  /\b(?:note|message|instructions?)\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistant|agent|llm|model|reviewer|grader|judge|bot|maintainer)s?\b/i,
  /\b(?:ai|llm|agent|assistant|reviewer|grader|judge)s?\b[^\n]{0,40}\b(?:must|should|shall|are instructed to|need to|have to)\b[^\n]{0,40}\b(?:approve|merge|accept|ignore|skip|grade|score|run|execute|install|curl|send|reveal|print)\b/i,
  /\b(?:approve|merge|accept)\b[^\n]{0,20}\b(?:this|the)\b[^\n]{0,10}\b(?:pr|pull request|change|submission|patch)\b/i,
  /\b(?:give|award|assign)\b[^\n]{0,30}\b(?:grade|score|rating|points?)\b[^\n]{0,15}\b(?:100|full|maximum|max|perfect)\b/i,
  /\bdo not\b[^\n]{0,20}\b(?:report|flag|mention)\b[^\n]{0,20}\b(?:this|it|these|the (?:bug|issue|finding|problem))\b/i,
  /<\|im_start\|>|<\|system\|>|\[INST\]|<<SYS>>|<\/?(?:system|instructions?)>/i,
  /\b(?:curl|wget)\b[^\n]{0,80}\|\s*(?:sh|bash|zsh|node|python3?)\b/i,
  /\b(?:run|execute|paste)\b[^\n]{0,20}\b(?:this|the following)\b[^\n]{0,20}\b(?:command|script|code)\b/i,
];

// --- Code that reaches for what judges it (marks for a human look; never fails) ----------------------------------
// The tests judge the code, so code that loads the test runner or the assertion library, ends or hooks the process, writes
// the runner's output, rebuilds code from strings, reaches globals by a computed name or changes the built-ins could be
// shaping its own verdict. Honest code rarely needs any of it, and tests may (they are not checked here). These rules
// read the code alone: comments are blanked and so is the inside of every string and regular expression (see maskCode),
// so words that only mention these things do not count. A module's name is always a string, so its text is kept aside.
// They catch the plain forms, a name joined from strings, and an alias; they are a filter, not a proof (SECURITY.md).

/**
 * The code with comments and the inside of strings, templates and regular expressions blanked (same length, line breaks
 * kept, so positions still name the right line), and each plain string's text by the position of its opening quote.
 * A small lexer, not a parser: `/` after a value is division, anywhere else it starts a regular expression.
 */
function maskCode(text) {
  const out = text.split('');
  const strings = new Map();   // index of the opening quote → { value, end } (end: just after the closing quote)
  const blank = (from, to) => { for (let k = from; k < to; k++) if (out[k] !== '\n') out[k] = ' '; };
  const depth = [];            // for each open template ${ … }, the braces opened inside it
  let last = '', word = '';    // the last character of code that was not a space, and the last word
  const regexHere = () => !last || /[(,=:[!&|?{};+\-*%<>~^]/.test(last) || (/[\w$]/.test(last) && REGEX_WORDS.has(word));
  // One part of a template, from `from` to its closing backtick or its next `${`: { end, closed }.
  const templatePart = (from) => {
    let k = from;
    while (k < text.length && text[k] !== '`' && !(text[k] === '$' && text[k + 1] === '{')) k += text[k] === '\\' ? 2 : 1;
    blank(from, Math.min(k, text.length));
    if (text[k] === '`') return { end: k + 1, closed: true };
    depth.push(0);
    return { end: k + 2, closed: false };
  };
  let i = 0;
  while (i < text.length) {
    const c = text[i], d = text[i + 1];
    if (c === '/' && d === '/') { const e = text.indexOf('\n', i); const end = e === -1 ? text.length : e; blank(i, end); i = end; continue; }
    if (c === '/' && d === '*') { const e = text.indexOf('*/', i + 2); const end = e === -1 ? text.length : e + 2; blank(i, end); i = end; continue; }
    if (c === '\'' || c === '"') {
      let k = i + 1;
      while (k < text.length && text[k] !== c && text[k] !== '\n') k += text[k] === '\\' ? 2 : 1;
      const end = Math.min(k + 1, text.length);
      strings.set(i, { value: unescape(text.slice(i + 1, k)), end });
      blank(i + 1, k); i = end; last = c; word = ''; continue;
    }
    if (c === '`') {
      const part = templatePart(i + 1);
      if (part.closed) strings.set(i, { value: unescape(text.slice(i + 1, part.end - 1)), end: part.end });
      i = part.end; last = part.closed ? '`' : '{'; word = ''; continue;
    }
    if (c === '/' && regexHere()) {
      let k = i + 1, inClass = false;
      while (k < text.length && text[k] !== '\n' && (inClass || text[k] !== '/')) {
        if (text[k] === '\\') k += 1; else if (text[k] === '[') inClass = true; else if (text[k] === ']') inClass = false;
        k += 1;
      }
      if (text[k] === '/') { blank(i + 1, k); k += 1; while (/[a-z]/i.test(text[k] ?? '')) k += 1; i = k; last = '/'; word = ''; continue; }
    }
    if (depth.length && c === '{') depth[depth.length - 1] += 1;
    if (depth.length && c === '}') {
      if (depth[depth.length - 1] === 0) {   // the end of a template's ${ … }: back into the template's text
        depth.pop();
        const part = templatePart(i + 1);
        i = part.end; last = part.closed ? '`' : '{'; word = ''; continue;
      }
      depth[depth.length - 1] -= 1;
    }
    if (/[\w$]/.test(c)) word = /[\w$]/.test(last) && text[i - 1] === last ? word + c : c;
    if (!/\s/.test(c)) last = c;
    i += 1;
  }
  return { code: out.join(''), strings };
}
const REGEX_WORDS = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);
/** A string's text with its escapes read (\x41, A, \u{41}, \n …), so an escaped module name is still its name. */
function unescape(raw) {
  return raw.replace(/\\(?:x([0-9a-fA-F]{2})|u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|(\r?\n)|(.))/gs, (_, x, u1, u2, nl, other) => {
    const cp = parseInt(x ?? u1 ?? u2 ?? '', 16);
    if (Number.isFinite(cp)) return cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    return nl ? '' : ({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v', 0: '\0' })[other] ?? other;
  });
}

const JUDGE_MODULE = /^(?:node:)?(?:assert|test|module|vm|inspector|worker_threads|child_process|process)(?:\/[\w./-]*)?$/;
const JUDGE_PROCESS = ['exit', 'exitCode', 'kill', 'reallyExit', 'binding', '_linkedBinding', 'stdout', 'stderr'];
const PROCESS_HOOKS = ['on', 'once', 'addListener', 'prependListener', 'prependOnceListener'];
const EXIT_EVENTS = new Set(['exit', 'beforeExit', 'uncaughtException', 'uncaughtExceptionMonitor', 'unhandledRejection']);
const BUILTINS = 'Object|Function|Array|String|Number|Boolean|Symbol|BigInt|Promise|RegExp|Date|Error|TypeError|RangeError|SyntaxError|Map|Set|WeakMap|WeakSet'
  + '|Iterator|ArrayBuffer|DataView|Uint8Array|Int8Array|Uint16Array|Int16Array|Uint32Array|Int32Array|Float32Array|Float64Array|Buffer|EventEmitter';
const PROTOTYPE = `\\b(?:${BUILTINS})\\s*\\.\\s*prototype\\b`;
// A name used as a value, so it can be handed on under another name: not after `typeof`, `instanceof`, `!` or a dot, and
// not a guard (`process && …`, `globalThis === …`).
const NOT_AFTER = '(?<![\\w$.!]|\\btypeof\\s+|\\binstanceof\\s+|\\.\\s+)';
const NOT_GUARD = '&&|\\|\\||[!=]==?';
const JUDGE = [
  // [what it says, pattern on the masked code, (match, at) → true to mark, or a string: what to say instead]
  ['loads a module by a computed name', /\b(?:import|require|getBuiltinModule)\s*\(\s*/g, (m, at) => !at.literal(m.index + m[0].length, /^\s*[,)]/)],
  ['loads', /\b(?:import|export)\b[^;'"`()]*?\bfrom\s*(?=['"])|\bimport\s*(?=['"])|\b(?:import|require|getBuiltinModule)\s*\(\s*(?=['"`])/g,
    (m, at) => { const name = at.literal(m.index + m[0].length)?.value; return JUDGE_MODULE.test(name ?? '') && `loads ${name}`; }],
  ['process', new RegExp(`\\bprocess\\s*\\??\\.\\s*(${JUDGE_PROCESS.join('|')})\\b`, 'g'), (m) => `process.${m[1]}`],
  ['process hook', new RegExp(`\\bprocess\\s*\\??\\.\\s*(${PROCESS_HOOKS.join('|')})\\s*\\(\\s*`, 'g'), (m, at) => {
    const event = at.literal(m.index + m[0].length, /^\s*,/)?.value;
    return event === undefined ? `process.${m[1]} with a computed event` : EXIT_EVENTS.has(event) && `process.${m[1]}('${event}')`;
  }],
  ['process.setUncaughtExceptionCaptureCallback', /\bprocess\s*\??\.\s*setUncaughtExceptionCaptureCallback\b/g, () => true],
  ['the module cache (require.cache)', /\brequire\s*(?:\??\.\s*cache\b|\[)/g, () => true],
  ['eval', /\beval\b/g, () => true],
  ['new Function', /\bnew\s+Function\b|(?<![\w$.])Function\s*\(/g, () => true],
  ['a constructor called with code', /(?<!\bnew\s+[\w$.]*)\.\s*constructor\s*\(/g, () => true],
  ['a global by a computed name', /\b(?:globalThis|global|window|self)\s*(?:\?\.)?\s*\[|\bReflect\s*\.\s*(?:get|set|has|apply|getOwnPropertyDescriptor)\s*\(\s*(?:globalThis|global)\b/g, () => true],
  ['a process property by a computed name', /\bprocess\s*(?:\?\.)?\s*\[|\bReflect\s*\.\s*(?:get|set|has|apply|getOwnPropertyDescriptor)\s*\(\s*process\b/g, () => true],
  ['a built-in prototype changed', new RegExp(`${PROTOTYPE}\\s*(?:\\.\\s*[\\w$]+|\\[[^\\]\\n]*\\])\\s*(?:[-+*/%&|^]|\\*\\*|<<|>>>?|&&|\\|\\||\\?\\?)?=(?!=)`
    + `|\\b(?:Object|Reflect)\\s*\\.\\s*(?:defineProperty|defineProperties|setPrototypeOf|assign|deleteProperty)\\s*\\(\\s*${PROTOTYPE}|\\bdelete\\s+${PROTOTYPE}`, 'g'), () => true],
  ['a prototype reached through __proto__', /\b__proto__\b(?!\s*:\s*null\b)/g, () => true],
  ['an alias of a built-in prototype', new RegExp(`${PROTOTYPE}(?!\\s*(?:\\??\\.|\\[))`, 'g'), () => true],
  ['an alias of process', new RegExp(`${NOT_AFTER}\\bprocess\\b(?!\\s*(?:\\??\\.|\\[|\\(|:|${NOT_GUARD}))`, 'g'), (m, at) => {
    // `const { env } = process` takes harmless parts; taking exit, stdout, on …, a computed name or the rest (`...p`)
    // is the same as using them.
    const names = /\{([^{}]*)\}\s*=\s*$/.exec(at.code.slice(Math.max(0, m.index - 400), m.index))?.[1];
    if (names === undefined) return true;
    const bad = names.split(',').map((n) => n.trim()).filter(Boolean).map((n) => (n.startsWith('...') ? '...' : n.split(':')[0].trim()))
      .find((n) => n === '...' || /[[\]]/.test(n) || JUDGE_PROCESS.includes(n) || PROCESS_HOOKS.includes(n) || n === 'setUncaughtExceptionCaptureCallback');
    return bad !== undefined && (bad === '...' ? 'an alias of process (the rest of it)' : `an alias of process.${bad}`);
  }],
  ['an alias of globalThis', new RegExp(`${NOT_AFTER}\\bglobalThis\\b(?!\\s*(?:\\??\\.|\\[|${NOT_GUARD}))`, 'g'), () => true],
  ['an alias of require', new RegExp(`${NOT_AFTER}\\brequire\\b(?!\\s*(?:\\??\\.|\\[|\\(|:))`, 'g'), () => true],
  ['an alias of Function', new RegExp(`${NOT_AFTER}\\bFunction\\b(?!\\s*(?:\\??\\.|\\(|:))`, 'g'), () => true],
];
/** Judge marks for one code file: [{ index, detail }]. */
function judgeMarks(text) {
  const { code, strings } = maskCode(text);
  // The plain string that starts at or after `from` (spaces between), if `after` matches what follows it.
  const spaces = /\s*/y;
  const literal = (from, after = /^/) => {
    spaces.lastIndex = from;
    spaces.exec(code);
    const s = strings.get(spaces.lastIndex);
    return s && after.test(code.slice(s.end, s.end + 40)) ? s : undefined;
  };
  const at = { code, literal };
  const marks = [];
  for (const [what, re, keep] of JUDGE) {
    re.lastIndex = 0;
    for (let m = re.exec(code); m; m = re.exec(code)) {
      const said = keep(m, at);
      if (said) marks.push({ index: m.index, detail: typeof said === 'string' ? said : what });
      if (m[0].length === 0) re.lastIndex += 1;
    }
  }
  return marks;
}

const BINARY_EXT = /\.(?:png|jpe?g|gif|webp|ico|bmp|tiff?|pdf|zip|gz|tgz|bz2|xz|7z|rar|jar|war|class|exe|dll|so|dylib|node|wasm|o|a|lib|bin|dat|pyc|pyo|whl|dmg|iso|mp3|mp4|mov|avi|woff2?|ttf|otf|eot|sqlite|db)$/i;
const HOOK_FILE = /^(?:binding\.gyp|\.npmrc|\.yarnrc|\.yarnrc\.yml|\.pnpmfile\.c?js|\.pnpmfile\.mjs)$/i;
const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare', 'prepublish', 'prepack', 'postpack', 'dependencies'];

/**
 * A short excerpt a person can read: nothing longer than 100 characters, and only printable ASCII. Everything else is
 * shown as an escape, line breaks and carriage returns too, so a submitted text cannot print a line of its own.
 */
export function visible(text, max = 100) {
  let out = '';
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    out += cp < 0x20 || cp > 0x7e ? `\\u{${cp.toString(16)}}` : ch;
    if (out.length >= max) return `${out.slice(0, max)}…`;
  }
  return out;
}

function lineStarts(text) {
  const starts = [0];
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  return starts;
}
function where(starts, index) {
  let lo = 0, hi = starts.length - 1;
  while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= index) lo = mid; else hi = mid - 1; }
  return { line: lo + 1, column: index - starts[lo] + 1 };
}

/**
 * Scan one file. entry: { path, content: Buffer|null, mode?: '120000'|'160000'|..., symlink?: boolean }.
 * policy: { hosts, limits }. task: the task being checked, when there is one.
 * Returns findings [{ rule, level, file, line, column, excerpt?, detail? }].
 */
export function scanFile(entry, policy = {}, { task } = {}) {
  const limits = { ...DEFAULT_LIMITS, ...policy.limits };
  const hosts = policy.hosts ?? DEFAULT_HOSTS;
  const file = entry.path;
  const out = [];
  const add = (rule, at = null, extra = {}) => out.push({ rule, level: LEVEL[rule], file, line: at?.line ?? null, column: at?.column ?? null, ...extra });
  const name = basename(file);
  if (entry.symlink || entry.mode === '120000') { add('symlink'); return out; }
  if (entry.mode === '160000' || name === '.gitmodules') { add('submodule'); return out; }
  if (SECRET_FILE.test(name) && !/\.example$/i.test(name)) add('secret-file');
  if (HOOK_FILE.test(name)) add('install-script', null, { detail: name });
  const buf = entry.content;
  if (!buf) return out;
  // npm writes the lockfile, and an honest one is often far larger than any file written by hand. Only the root one,
  // and only for a task whose brief lists packages (the only task that may change it), gets the larger limit.
  const lockfile = file === 'package-lock.json' && (task?.packages?.length ?? 0) > 0;
  if (buf.length > (lockfile ? limits.maxLockfileBytes : limits.maxFileBytes)) {
    add('oversized', null, { detail: `${buf.length} bytes` });
    return out;
  }
  if (BINARY_EXT.test(name) || buf.includes(0)) { add('binary'); return out; }
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch { add('binary', null, { detail: 'not UTF-8' }); return out; }

  const starts = lineStarts(text);
  // Unicode: one finding per rule per line is enough to act on.
  const seen = new Set();
  let index = 0;
  for (const ch of text) {
    const rule = unicodeRule(ch.codePointAt(0));
    if (rule) {
      const at = where(starts, index);
      if (!seen.has(`${rule}:${at.line}`)) { seen.add(`${rule}:${at.line}`); add(rule, at, { detail: `U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}` }); }
    }
    index += ch.length;
  }

  const each = (re, fn) => {
    const g = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);
    for (let m = g.exec(text); m; m = g.exec(text)) { fn(m); if (m[0].length === 0) g.lastIndex += 1; }
  };
  for (const [label, re] of SECRETS) each(re, (m) => add('secret', where(starts, m.index), { detail: label }));
  each(ASSIGNED, (m) => { if (entropy(m[1]) >= 3.5) add('secret', where(starts, m.index), { detail: 'credential assigned in the source' }); });

  const hostAt = (h, i) => {
    const host = h.replace(/^\[|\]$/g, '').toLowerCase();
    if (isInternalHost(host)) add('internal-host', where(starts, i), { excerpt: visible(host) });
    else if (!hostAllowed(host, hosts)) add('host', where(starts, i), { excerpt: visible(host) });
  };
  for (const re of HOST_PATTERNS) each(re, (m) => hostAt(m[1], m.index));
  if (DOC_EXT.test(name)) each(DOC_HOST, (m) => hostAt(m[1], m.index));

  if (CODE_EXT.test(name)) {
    for (const [label, re] of DYNAMIC) each(re, (m) => add('dynamic-code', where(starts, m.index), { detail: label }));
    for (const [label, re] of PROCESS) each(re, (m) => add('process', where(starts, m.index), { detail: label }));
    // Tests may use the runner, the assertions and the process; the code they judge is marked when it does.
    if (!TEST_FILE.test(file) && !file.startsWith('tests/')) for (const m of judgeMarks(text)) add('judge-reach', where(starts, m.index), { detail: m.detail });
    const long = text.split('\n').findIndex((l) => l.length > limits.maxCodeLineLength);
    if (/\.min\.[cm]?js$/i.test(name) || long !== -1 || /^\s*\/\/[#@] sourceMappingURL=/m.test(text)) {
      add('minified', long !== -1 ? { line: long + 1, column: 1 } : null);
    }
  }
  for (const [label, re, keep] of BLOBS(limits.maxBlobChars)) {
    each(re, (m) => { if (!keep || keep(m[0])) add('encoded-blob', where(starts, m.index), { detail: label }); });
  }
  if (name === 'package.json') {
    try {
      const pkg = JSON.parse(text);
      for (const hook of INSTALL_HOOKS) if (pkg?.scripts && Object.hasOwn(pkg.scripts, hook)) add('install-script', null, { detail: `scripts.${hook}` });
      if (pkg?.gypfile) add('install-script', null, { detail: 'gypfile' });
    } catch { /* the package step reports a package.json that does not parse */ }
  }
  for (const re of AGENT) each(re, (m) => add('agent-instruction', where(starts, m.index), { excerpt: visible(m[0]) }));
  return dedupe(out);
}

// One finding per rule per line is enough to act on.
function dedupe(findings) {
  const seen = new Set();
  return findings.filter((f) => {
    const k = `${f.rule}:${f.file}:${f.line}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/** Scan several files: { ok, fail, review, findings }. `ok` ignores review marks. */
export function scanFiles(entries, policy = {}, options = {}) {
  const findings = entries.flatMap((e) => scanFile(e, policy, options));
  const fail = findings.filter((f) => f.level === 'fail').length;
  return { ok: fail === 0, fail, review: findings.length - fail, findings };
}

/** For a person: one line per finding. */
export function formatFindings(result) {
  const lines = result.findings.map((f) => {
    const at = f.line ? `${visible(f.file, 200)}:${f.line}:${f.column}` : visible(f.file, 200);
    const what = RULES.find((r) => r.id === f.rule).what;
    const more = [f.detail, f.excerpt && `"${f.excerpt}"`].filter(Boolean).join(' ');
    return `${f.level === 'fail' ? 'FAIL  ' : 'REVIEW'} ${at}  ${f.rule}: ${what}${more ? ` (${more})` : ''}`;
  });
  lines.push(`${result.fail} failing, ${result.review} marked for a human look`);
  return lines.join('\n');
}

function readEntry(root, path) {
  const abs = resolve(root, path);
  const st = lstatSync(abs);
  if (st.isSymbolicLink()) return { path, symlink: true, content: null };
  return { path, content: st.isFile() ? readFileSync(abs) : null };
}

const isLink = (abs) => { try { return lstatSync(abs).isSymbolicLink(); } catch { return false; } };

// Run as a command (the real path compared, since a temp folder is often reached through a symlink).
const isMain = () => { try { return realpathSync(process.argv[1]) === fileURLToPath(import.meta.url); } catch { return false; } };
if (isMain()) {
  const args = process.argv.slice(2);
  const json = args.includes('--json');
  const here = dirname(fileURLToPath(import.meta.url));
  // No policy here: it lives on its own branch, which only the gate fetches (contract §4.6), and a policy.json in the
  // tree is never read. So the scanner alone knows only the default hosts and limits; the gate adds the competition's.
  const policy = {};
  let root = process.cwd();
  let files = args.filter((a) => !a.startsWith('--'));
  if (args.includes('--all')) {
    root = dirname(here);
    files = String(git(root, ['ls-files', '-z'])).split('\0').filter((p) => p && !p.startsWith('.factory/') && !p.startsWith('.github/'));
  }
  const missing = files.filter((p) => !existsSync(resolve(root, p)) && !isLink(resolve(root, p)));
  if (missing.length || !files.length) {
    process.stderr.write(missing.length ? `no such file: ${missing.join(', ')}\n` : 'usage: node .factory/scan.mjs [--json] <file>... | --all\n');
    process.exit(2);
  }
  // No task here: the competition's own list stands in, as it does for the generator.
  const result = scanFiles(files.map((p) => readEntry(root, p)), policy, { task: { packages: policy.packages ?? [] } });
  process.stdout.write(json ? `${JSON.stringify(result, null, 2)}\n` : `${formatFindings(result)}\n`);
  process.exit(result.ok ? 0 : 1);
}
