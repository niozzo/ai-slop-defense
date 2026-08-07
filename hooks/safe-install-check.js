#!/usr/bin/env node
/*
 * safe-install-check.js
 * The brain of the safe-install guard. Called by safe-install-guard.sh with the full
 * shell command string; prints a verdict for the hook to act on.
 *
 * WHY THIS IS A PARSER AND NOT A PILE OF REGEXES
 * ---------------------------------------------
 * An earlier version matched install patterns ANYWHERE in the command string. That is
 * wrong in both directions, and adversarial review proved both:
 *   - too weak:   `(cd api && npm ci)` and `bash -c "npm ci"` slipped past, because
 *                 the trailing boundary did not include `)` or a quote.
 *   - too strong: `npm test -- -t "npm install guard"`, `rg "npm install" docs/`,
 *                 `git commit -m "...npm install..."` and `which yarn` all blocked,
 *                 because the words appeared SOMEWHERE.
 * Both have the same root cause: position was never considered. So this file lexes the
 * command the way a shell would, splits it into pipelines and stages, unwraps the
 * things that run other commands (bash -c, ssh, eval, subshells, substitutions), and
 * only then asks "is the program running HERE a package manager doing an install?".
 *
 * A second adversarial round against the parser found — and this version fixes — line
 * continuations (`cmd && \` newline `npm ci`), one-line shell compounds (`if …; then
 * npm ci; fi`), redirections eaten as arguments (`curl … | bash > log` disabled the
 * RCE check), `$'…'` quoting, `case` statements, `eval "npm install x"`, wrapper words
 * (timeout/xargs/corepack/su/find -exec), per-manager flag arity (`pnpm -r add X`,
 * `pnpm add -w X`), `-v` meaning verbose rather than version, yarn workspace/global
 * forms, and fetchers beyond curl/wget.
 *
 * Verdict lines on stdout (the shell hook blocks on the first BLOCK):
 *   BLOCK\t<reason>          hard block; reason is shown to the agent
 *   NOTE\t<info>             logged only, never blocks
 * No output = allow.
 *
 * Exit codes: 0 = processed. 1 = the run did not complete (bad arguments, or an internal
 * error). Non-zero still fails OPEN — this must never wedge unrelated Bash calls, and the
 * static deny-list in settings.json is the backstop — but it is no longer SILENT: any
 * verdict already determined is flushed to stdout before exiting, a NOTE records that the
 * run was cut short, and the guard logs the non-zero exit. See the run block at the foot
 * of this file for why. [SD-17]
 *
 * Privacy: prints package names, versions and advisory IDs only. Never registry
 * payloads, tokens, env values, or file contents.
 */
'use strict';

const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

// `--emit-vocabulary` prints every token the checker can block on, one per line. The
// shell guard's fast-path pre-filter is GENERATED from this, and a test asserts every
// token survives that filter. This exists because the class has failed twice: `gh` was
// missing in round 3, then csh/tcsh/ash/at/batch/make in round 4. Both times the parser
// was already correct and the pre-filter silently starved it, which is the worst shape
// a bug can take — a security control that looks green while never running.
const EMIT_VOCAB = process.argv[2] === '--emit-vocabulary';

// How long this process may spend verifying packages before it gives up and says so.
// Exposed via `--emit-budget` so the harness can assert it stays strictly UNDER the
// hook's registered timeout: if the budget were the larger of the two, the hook would be
// killed before the checker could decide, and Claude Code treats a timed-out hook as
// absent — which is precisely the silent fail-open round 5 found. [RT5]
const EMIT_BUDGET = process.argv[2] === '--emit-budget';
const BUDGET_MS = Number(process.env.SAFE_INSTALL_BUDGET_MS || 14000);
if (EMIT_BUDGET) { process.stdout.write(`${BUDGET_MS}\n`); process.exit(0); }

const minAgeDays = Number(process.argv[2] || '7');
const rawCmd = process.argv[3] || '';
const MIN_AGE_MS = minAgeDays * 24 * 60 * 60 * 1000;
if (!EMIT_VOCAB && (!rawCmd || !Number.isFinite(minAgeDays))) process.exit(1);

// Human-only break-glass: read from THIS process's environment (inherited from the
// hook, i.e. the environment `claude` itself was launched with). Never parsed from the
// command string, so an agent cannot self-grant by prefixing an env assignment.
const TYPO_BYPASS = process.env.SAFE_INSTALL_ALLOW_TYPOSQUAT === '1';

// `sfw` in head position is treated as proof the install routed through Socket Firewall.
// That is a LEXICAL token, not evidence the real binary ran: `alias sfw=`, `sfw(){ "$@"; }`
// and `sfw=` all satisfy it while Socket Firewall never executes. An agent that has just
// been told "re-run prefixed with sfw" is being actively steered toward writing that
// token, so this is the most reachable forgery in the file. If any shadowing form appears
// anywhere in the command, the token stops counting as routing.
const SFW_SHADOWED = /(^|[;&|(]|\s)(alias\s+sfw\s*=|(function\s+)?sfw\s*\(\s*\)|function\s+sfw\b|sfw\s*=)/.test(rawCmd);

const out = [];
const seenMsg = new Set();
// Soft mode: findings inside a heredoc body whose consumer does not obviously execute
// stdin are LOGGED, never blocked. Before heredoc bodies were skipped, every body line
// was parsed as a statement, so this checker "covered" `make -f - <<EOF` and friends by
// accident. Skipping bodies is right (it kills 14 false positives) but must not silently
// drop that signal, and the set of programs that exec stdin cannot be enumerated closed.
let softDepth = 0;
const block = (m) => {
  if (softDepth > 0) { note(`heredoc body destined for a command that may execute stdin: ${m}`); return; }
  if (!seenMsg.has('B' + m)) { seenMsg.add('B' + m); out.push(`BLOCK\t${m}`); }
};
const note = (m) => { if (!seenMsg.has('N' + m)) { seenMsg.add('N' + m); out.push(`NOTE\t${m}`); } };

// ===========================================================================
// 1. LEXER
// ===========================================================================
// Substitutions are replaced in-token by a sentinel so we know WHERE they sat
// (`python3 <(curl…)` executes the substitution; `node app.js "$(curl…)"` does not).
const SUB_OPEN = '\u0000S';
const SUB_CLOSE = '\u0000';
const subRegistry = [];
const subToken = (inner) => { subRegistry.push(inner); return SUB_OPEN + (subRegistry.length - 1) + SUB_CLOSE; };
const subsIn = (tok) => {
  const ids = [];
  const re = /\u0000S(\d+)\u0000/g;
  let m;
  while ((m = re.exec(String(tok)))) ids.push(Number(m[1]));
  return ids;
};
const isPureSub = (tok) => /^\u0000S\d+\u0000$/.test(String(tok));
const cleanTok = (tok) => String(tok).replace(/\u0000S\d+\u0000/g, '');

const REDIR_OPS = /^(\d*)(>>|>&|>\||<>|<<<|<<|>|<)$/;

// Scan a bracketed region, honouring quotes. Module scope because both the lexer and
// the here-document body scanner need it.
function readBalancedAt(src, i, open, close) {
  let depth = 1, j = i, inner = '';
  while (j < src.length && depth > 0) {
    const c = src[j];
    if (c === '\\') { inner += c + (src[j + 1] || ''); j += 2; continue; }
    if (c === "'" || c === '"') {
      const q = c; inner += c; j++;
      while (j < src.length && src[j] !== q) {
        if (src[j] === '\\' && q === '"') { inner += src[j] + (src[j + 1] || ''); j += 2; continue; }
        inner += src[j]; j++;
      }
      inner += src[j] || ''; j++; continue;
    }
    if (c === open && open !== ' ') { depth++; inner += c; j++; continue; }
    if (c === close) { depth--; if (depth === 0) { j++; break; } inner += c; j++; continue; }
    inner += c; j++;
  }
  return [inner, j];
}

// ---- here-documents -------------------------------------------------------
// A heredoc BODY is data the shell hands to a command on stdin, not a list of
// commands. The lexer must therefore skip from the introducer's line-end to the
// closing delimiter line, or every body line gets split at \n like a statement and a
// body line that merely OPENS with a manager name blocks a command that installs
// nothing (`cat <<'EOF' > notes.md` / `npm install x` / `EOF`).
//
// Parse an introducer at `i`, where src[i] === '<' && src[i+1] === '<'. Returns
// {delim, quoted, strip, next} or null when no delimiter word follows.
function readHeredocOp(src, i) {
  let j = i + 2;
  let strip = 'none';
  if (src[j] === '-') { strip = 'tabs'; j++; }        // <<-  strips leading TABS only
  else if (src[j] === '~') { strip = 'ws'; j++; }     // <<~  strips leading whitespace
  while (src[j] === ' ' || src[j] === '\t') j++;      // `<< EOF` is legal
  let delim = '', quoted = false, saw = false;
  while (j < src.length && !/[\s;&|<>()]/.test(src[j])) {
    const ch = src[j];
    // ANY quoting or escaping anywhere in the word makes the delimiter "quoted",
    // which is what turns expansion OFF inside the body.
    if (ch === "'") { quoted = true; saw = true; j++; while (j < src.length && src[j] !== "'") { delim += src[j]; j++; } j++; continue; }
    if (ch === '"') {
      quoted = true; saw = true; j++;
      while (j < src.length && src[j] !== '"') { if (src[j] === '\\') { delim += src[j + 1] || ''; j += 2; continue; } delim += src[j]; j++; }
      j++; continue;
    }
    if (ch === '\\') { quoted = true; saw = true; delim += src[j + 1] || ''; j += 2; continue; }
    delim += ch; saw = true; j++;
  }
  return saw ? { delim, quoted, strip, next: j } : null;
}

// Expansions inside an UNQUOTED heredoc body are live: a body line `$(npm install x)`
// really runs the install even though the surrounding text is inert. A quoted
// delimiter (<<'EOF') disables expansion, so those bodies yield nothing.
function heredocSubs(body) {
  const found = [];
  let i = 0;
  while (i < body.length) {
    const c = body[i];
    if (c === '\\') { i += 2; continue; }                     // \$ and \` stay literal
    if (c === '$' && body[i + 1] === '(' && body[i + 2] !== '(') {
      const [inner, j] = readBalancedAt(body, i + 2, '(', ')'); found.push(inner); i = j; continue;
    }
    if (c === '`') { const [inner, j] = readBalancedAt(body, i + 1, ' ', '`'); found.push(inner); i = j; continue; }
    i++;
  }
  return found;
}

// Lex one command string into stages separated by | (pipeline) — statement splitting
// happens in splitStatements() before this is called.
function lexStage(src) {
  const tokens = [];
  const subshells = [];
  const redirectSubs = [];       // substitutions that feed stdin via `< <(...)`
  const heredocs = [];           // here-STRINGS found here; here-DOCs are added by
                                 // splitStatements, which owns the multi-line scan
  let readsStdinRedirect = false;
  let cur = '';
  let has = false;

  const push = () => { if (has) { tokens.push(cur); cur = ''; has = false; } };

  const readBalanced = (i, open, close) => readBalancedAt(src, i, open, close);

  let i = 0;
  while (i < src.length) {
    const c = src[i];

    // Line continuation: the shell splices `\`+newline out entirely. It must NOT
    // become a token, or the continued command is hidden from every check below.
    if (c === '\\' && src[i + 1] === '\n') { i += 2; continue; }
    if (c === '\\' && src[i + 1] === '\r' && src[i + 2] === '\n') { i += 3; continue; }
    if (c === '\\') { cur += src[i + 1] || ''; has = true; i += 2; continue; }

    // $'...' ANSI-C quoting: contents are literal (after escape processing).
    if (c === '$' && src[i + 1] === "'") {
      // Collect raw, then run the FULL escape set. Decoding only \n and \t left
      // `npm $'\x69nstall' evil` holding a literal "x69", so the subcommand never
      // matched anything — while the shell really does expand it to `install`.
      i += 2;
      let raw = '';
      while (i < src.length && src[i] !== "'") {
        if (src[i] === '\\') { raw += src[i] + (src[i + 1] || ''); i += 2; continue; }
        raw += src[i]; i++;
      }
      i++; cur += decodeAnsiC(raw); has = true; continue;
    }

    if (c === "'") {                                   // single quotes: literal
      i++;
      while (i < src.length && src[i] !== "'") { cur += src[i]; i++; }
      i++; has = true; continue;
    }

    if (c === '"') {                                   // double quotes: substitutions live
      i++;
      while (i < src.length && src[i] !== '"') {
        if (src[i] === '\\' && src[i + 1] === '\n') { i += 2; continue; }   // continuation
        if (src[i] === '\\') { cur += src[i + 1] || ''; i += 2; continue; }
        if (src[i] === '$' && src[i + 1] === '(') { const [inner, j] = readBalanced(i + 2, '(', ')'); cur += subToken(inner); i = j; continue; }
        if (src[i] === '`') { const [inner, j] = readBalanced(i + 1, ' ', '`'); cur += subToken(inner); i = j; continue; }
        cur += src[i]; i++;
      }
      i++; has = true; continue;
    }

    if (c === '$' && src[i + 1] === '(') { const [inner, j] = readBalanced(i + 2, '(', ')'); cur += subToken(inner); i = j; has = true; continue; }
    if (c === '`') { const [inner, j] = readBalanced(i + 1, ' ', '`'); cur += subToken(inner); i = j; has = true; continue; }
    if ((c === '<' || c === '>') && src[i + 1] === '(') {
      const [inner, j] = readBalanced(i + 2, '(', ')');
      cur += subToken(inner); i = j; has = true; continue;
    }

    if (c === '(') { push(); const [inner, j] = readBalanced(i + 1, '(', ')'); subshells.push(inner); i = j; continue; }
    if (c === ')' || c === '}' ) { push(); i++; continue; }
    if (c === '{' && (i === 0 || /\s/.test(src[i - 1])) && /\s/.test(src[i + 1] || ' ')) { push(); i++; continue; }

    // Redirections: an operator plus its target are NOT command arguments. Dropping
    // them here is what keeps `curl … | bash > log` from looking like `bash <script>`.
    if (c === '>' || c === '<' || (/\d/.test(c) && /^\d+[<>]/.test(src.slice(i)))) {
      push();
      let op = '';
      while (i < src.length && /[\d<>&|]/.test(src[i])) { op += src[i]; i++; }
      if (REDIR_OPS.test(op) || /^\d*[<>]&?\d*$/.test(op)) {
        while (i < src.length && (src[i] === ' ' || src[i] === '\t')) i++;
        // Capture the target (may be quoted, or a process substitution). Quote-aware
        // because a here-string's operand is usually quoted and usually contains
        // spaces: without this, `bash <<< "npm install evil"` leaked `install` and
        // `evil"` back out as ARGUMENTS of bash, which made bash look like it was
        // running a script file and silenced every stdin-as-code check.
        let tgt = '', tHas = false;
        while (i < src.length && !/[\s|;&]/.test(src[i])) {
          if (src[i] === "'") { i++; while (i < src.length && src[i] !== "'") { tgt += src[i]; i++; } i++; tHas = true; continue; }
          if (src[i] === '"') {
            i++;
            while (i < src.length && src[i] !== '"') {
              if (src[i] === '\\') { tgt += src[i + 1] || ''; i += 2; continue; }
              if (src[i] === '$' && src[i + 1] === '(') { const [inner, j] = readBalanced(i + 2, '(', ')'); tgt += subToken(inner); i = j; continue; }
              if (src[i] === '`') { const [inner, j] = readBalanced(i + 1, ' ', '`'); tgt += subToken(inner); i = j; continue; }
              tgt += src[i]; i++;
            }
            i++; tHas = true; continue;
          }
          if (src[i] === '<' && src[i + 1] === '(') { const [inner, j] = readBalanced(i + 2, '(', ')'); tgt += subToken(inner); i = j; tHas = true; continue; }
          if (src[i] === '$' && src[i + 1] === '(') { const [inner, j] = readBalanced(i + 2, '(', ')'); tgt += subToken(inner); i = j; tHas = true; continue; }
          tgt += src[i]; i++; tHas = true;
        }
        if (op.includes('<')) {
          readsStdinRedirect = true;
          if (tHas) redirectSubs.push(...subsIn(tgt));
          if (/\/dev\/stdin/.test(cleanTok(tgt))) readsStdinRedirect = true;
          // `<<<` is a here-STRING, not a heredoc: its operand is one word on THIS
          // line and there is no body to skip. The operand is DATA for the consuming
          // command — unless that command reads stdin as code (`bash <<< "npm
          // install x"`), which analyzeStage decides with the same readsStdin test it
          // already applies to `curl … | bash`. Substitutions inside it are handled
          // by redirectSubs, so `subs` stays empty here.
          if (op.endsWith('<<<') && tHas) heredocs.push({ body: cleanTok(tgt), subs: [], hereString: true });
        }
        continue;
      }
      cur += op; has = true; continue;
    }

    if (c === ' ' || c === '\t' || c === '\n' || c === '\r') { push(); i++; continue; }

    cur += c; has = true; i++;
  }
  push();
  return { tokens, subshells, redirectSubs, readsStdinRedirect, heredocs };
}

// Split a command string into statements, each a list of pipeline stages.
function splitStatements(cmd) {
  const statements = [];
  let stages = [];
  let depth = 0, arith = 0, i = 0, last = 0;

  // Here-documents introduced on the line currently being scanned. Their bodies all
  // begin after that line's newline, in the order the introducers appeared, so this
  // is a FIFO: `cmd <<A <<B` reads A's body first, then B's.
  let pending = [];
  let lineHeredocs = [];          // bodies collected for the line that just ended
  let lineStart = 0;              // index into `statements` where that line began
  let inComment = false;          // a `#` word disarms heredoc detection to end of line

  const flushPiece = (end, sep) => {
    const piece = cmd.slice(last, end);
    if (piece.trim()) stages.push(lexStage(piece));
    if (sep !== '|' && sep !== '|&') {
      if (stages.length) {
        // A here-string belongs to one stage but is the whole pipeline's stdin
        // source: in `cat <<< "npm install x" | bash` the string reaches bash. Share
        // it across the pipeline and let each stage decide if it is code.
        if (stages.length > 1) {
          const all = stages.reduce((acc, s) => acc.concat(s.heredocs), []);
          if (all.length) for (const s of stages) s.heredocs = all;
        }
        statements.push(stages);
      }
      stages = [];
    }
  };

  // Consume the bodies of every heredoc introduced on the line that just ended, and
  // return the offset just past the last terminator line.
  const consumeBodies = (pos, collect) => {
    while (pending.length) {
      const h = pending.shift();
      let body = '';
      while (pos < cmd.length) {
        const nl = cmd.indexOf('\n', pos);
        const lineEnd = nl === -1 ? cmd.length : nl;
        const line = cmd.slice(pos, lineEnd);
        pos = nl === -1 ? cmd.length : nl + 1;
        let cand = line.replace(/\r$/, '');
        if (h.strip === 'tabs') cand = cand.replace(/^\t+/, '');
        else if (h.strip === 'ws') cand = cand.replace(/^[ \t]+/, '');
        if (cand === h.delim) { h.terminated = true; break; }
        body += line + '\n';
      }
      // An UNTERMINATED heredoc swallows the rest of the input: bash warns and runs
      // the command with whatever it got, so consuming to EOF matches what executes.
      h.body = body;
      h.subs = h.quoted ? [] : heredocSubs(body);
      if (collect) lineHeredocs.push(h);
    }
    return pos;
  };

  while (i < cmd.length) {
    const c = cmd[i];
    if (c === '\\') { i += 2; continue; }
    if (c === "'") { i++; while (i < cmd.length && cmd[i] !== "'") i++; i++; continue; }
    if (c === '"') { i++; while (i < cmd.length && cmd[i] !== '"') { if (cmd[i] === '\\') i++; i++; } i++; continue; }
    if (c === '$' && cmd[i + 1] === "'") { i += 2; while (i < cmd.length && cmd[i] !== "'") { if (cmd[i] === '\\') i++; i++; } i++; continue; }
    if (c === '`') { i++; while (i < cmd.length && cmd[i] !== '`') { if (cmd[i] === '\\') i++; i++; } i++; continue; }

    // `$(( … ))` is arithmetic: a `<<` inside it is a left SHIFT, not a heredoc
    // introducer. Track it so `echo $((1 << 2))` does not start swallowing lines.
    if (c === '$' && cmd[i + 1] === '(' && cmd[i + 2] === '(') { arith++; depth += 2; i += 3; continue; }
    if (arith > 0 && c === ')' && cmd[i + 1] === ')') { arith--; depth -= 2; i += 2; continue; }

    if ((c === '$' || c === '<' || c === '>') && cmd[i + 1] === '(') { depth++; i += 2; continue; }

    // `#` at a word boundary starts a comment, and bash reads no heredoc out of a
    // commented line. Without this, `# cat <<EOF` would arm a delimiter that never
    // closes and silently swallow every real command after it — the one way this
    // whole mechanism could turn a BLOCK into an ALLOW. Scoped to heredoc detection
    // only: statement splitting inside comments is left exactly as it was.
    if (c === '#' && !inComment && (i === 0 || /[\s;&|(]/.test(cmd[i - 1]))) inComment = true;

    // Here-document introducer. Placed AFTER the quote arms above, so a `<<EOF`
    // inside a quoted string is never mistaken for one. `<<<` is excluded: it is a
    // here-STRING whose operand sits on the same line, handled in lexStage.
    if (arith === 0 && !inComment && c === '<' && cmd[i + 1] === '<' && cmd[i + 2] !== '<') {
      const h = readHeredocOp(cmd, i);
      if (h) { pending.push(h); i = h.next; continue; }
    }

    if (c === '(') { depth++; i++; continue; }
    if (c === ')') {
      // An unmatched `)` at depth 0 is a `case` pattern terminator, not a group
      // close: `case $M in ci) npm ci ;; esac`. Treat it as a statement separator so
      // the arm body lands in command position. (A real subshell's `)` arrives with
      // depth > 0 and just closes the group.) Clamping also stops depth going
      // negative, which would make every later `;` invisible.
      if (depth === 0) { flushPiece(i, ';'); i++; last = i; continue; }
      depth--; i++; continue;
    }

    // Newline. This is where any heredoc bodies for the line just ended begin, so it
    // has to be handled before the generic separator scan below and at EVERY depth:
    // if a body were skipped only at depth 0, a heredoc inside `( … )` would leave a
    // stale delimiter pending and the NEXT line's newline would start swallowing real
    // commands — turning `npm ci` after the group into an ALLOW.
    if (c === '\n') {
      inComment = false;
      // A line ending in a bare `|` continues the pipeline onto the next line — no
      // backslash required. Closing the statement here severed the stages, so
      // `curl … |` + newline + `bash` lost its upstream fetcher and stopped being
      // recognised as curl-pipe-to-shell at all. The backslash form was covered; the
      // bare form was not. Keeping the pipeline open also lets a heredoc body reach
      // the downstream interpreter that actually executes it.
      const pipelineOpen = stages.length > 0 && cmd.slice(last, i).trim() === '';
      if (depth === 0 && !pipelineOpen) flushPiece(i, '\n');
      i++;
      // At depth > 0 the body text stays inside the piece and is re-parsed by the
      // recursive splitStatements on the extracted subshell/substitution, which runs
      // this same logic. Skipping the characters here only stops a `)` or `;` in the
      // body from corrupting the depth counter.
      if (pending.length) i = consumeBodies(i, depth === 0);
      if (depth === 0) {
        last = i;
        if (lineHeredocs.length) {
          // Attach to every stage of every statement on the owning line. Which simple
          // command a heredoc binds to is not worth reconstructing: each stage
          // decides for itself whether it reads stdin as CODE, and a stage that does
          // not (cat, tee, git commit -F -) ignores the body entirely. `stages` is
          // included so a still-open pipeline gets the body too.
          for (const stg of stages) stg.heredocs = stg.heredocs.concat(lineHeredocs);
          for (let s = lineStart; s < statements.length; s++) {
            for (const stg of statements[s]) stg.heredocs = stg.heredocs.concat(lineHeredocs);
          }
          lineHeredocs = [];
        }
        if (!pipelineOpen) lineStart = statements.length;
      }
      continue;
    }

    if (depth === 0) {
      let op = null;
      for (const o of ['&&', '||', ';;', ';', '|&', '|', '&']) { if (cmd.startsWith(o, i)) { op = o; break; } }
      if (op) {
        // `2>&1` / `>&2`: the `&` belongs to the redirection, not a separator.
        const prevCh = cmd[i - 1];
        if (op === '&' && (prevCh === '>' || prevCh === '<')) { i += 1; continue; }
        if (op === '&' && /[<>]\s*$/.test(cmd.slice(Math.max(0, i - 3), i))) { i += 1; continue; }
        flushPiece(i, op === ';;' ? ';' : op);
        i += op.length; last = i; continue;
      }
    }
    i++;
  }
  flushPiece(cmd.length, ';');
  if (stages.length) statements.push(stages);
  return statements;
}

// ===========================================================================
// 2. VOCABULARY
// ===========================================================================
const base = (t) => {
  const clean = cleanTok(String(t));
  const b = clean.split('/').filter(Boolean).pop() || clean;
  return b.toLowerCase();
};

const PREFIX_WORDS = new Set(['sudo', 'doas', 'command', 'builtin', 'exec', 'nohup', 'time', 'nice', 'ionice', 'stdbuf', 'setsid', 'caffeinate', 'corepack', 'xargs', 'watch', 'chronic', 'proxychains', 'proxychains4']);
const PREFIX_VALUE_FLAGS = new Set(['-u', '-n', '-g', '-U', '--user', '--group', '-I', '-P', '-L', '--max-procs', '--replace']);
// Wrapper words that take a leading positional argument before the real command.
const PREFIX_ONE_ARG = new Set(['timeout']);

// Shell keywords / grouping tokens. When a compound statement is written on ONE line
// (`if …; then npm ci; fi`), splitStatements cuts at `;` and the keyword lands in
// command position, hiding the manager behind it.
const SHELL_KEYWORDS = new Set(['if', 'then', 'elif', 'else', 'fi', 'for', 'while', 'until', 'do', 'done', 'case', 'esac', 'select', 'function', 'in', '{', '}', '!', 'coproc']);

// Programs that are not shells but still EXECUTE what arrives on stdin, so a heredoc
// or here-string body handed to them is code. Deliberately short and deliberately not
// claimed to be complete — the soft-mode fallback above covers whatever is missing.
const STDIN_CODE = {
  make: (a) => a.some((t, k) => (/^(-f|--file|--makefile)$/.test(t) && (a[k + 1] === '-' || a[k + 1] === '/dev/stdin'))
    || /^--(file|makefile)=(-|\/dev\/stdin)$/.test(t)),
  at: () => true,
  batch: () => true,
  ssh: () => true,                 // the remote login shell reads the body as a script
};
STDIN_CODE.gmake = STDIN_CODE.make;

// Consumers that plainly treat stdin as bytes. Used ONLY to suppress the soft-mode
// note — being wrong here costs a missing log line, never a missing block.
const DATA_SINKS = new Set([
  'cat', 'tee', 'git', 'psql', 'mysql', 'sqlite3', 'jq', 'yq', 'sort', 'uniq', 'grep',
  'egrep', 'fgrep', 'rg', 'ag', 'wc', 'head', 'tail', 'less', 'more', 'column', 'tr',
  'cut', 'paste', 'patch', 'diff', 'cmp', 'base64', 'gzip', 'gunzip', 'tar', 'sponge',
  'pbcopy', 'mail', 'mailx', 'sendmail', 'sed', 'awk', 'tail', 'dd', 'split', 'fold',
]);

// Interpreter flags whose argument is a PROGRAM, not a file. `CODE_INTERPRETERS`
// membership alone bought nothing: analyzeStage only ever inspected `-m pip`, so every
// inline payload ran unexamined — including on perl and php, which were already in the
// interpreter set. Note these must be handled inside this checker rather than left to
// the sibling bash-anti-pattern-guard.sh, which is user-level only and can be disabled
// wholesale by `disableAllHooks` in any project's settings.
const INLINE_CODE_FLAGS = {
  python: ['-c'], python2: ['-c'], python3: ['-c'],
  node: ['-e', '--eval', '-p', '--print'], nodejs: ['-e', '--eval', '-p', '--print'],
  ruby: ['-e'], perl: ['-e', '-E'], php: ['-r'], osascript: ['-e'],
  deno: ['eval'], bun: ['-e', '--eval'],
};
// A fetch primitive AND an exec primitive in one inline program is fetch-and-run in any
// language, even when no shell words ever appear.
const FETCH_PRIM = /(urlopen|urlretrieve|requests\.(get|post)|http\.client|Net::HTTP|open-uri|file_get_contents|https?\.get|require\(['"]https?['"]\)|axios|node-fetch|\bfetch\s*\(|LWP|HTTParty|curl|wget)/i;
const EXEC_PRIM = /(\bexec\b|\beval\b|\bsystem\b|subprocess|popen|spawnSync|\bspawn\b|execSync|execFile|child_process|Function\s*\(|do shell script|IO\.popen|Deno\.Command|Bun\.spawn)/i;

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'csh', 'tcsh', 'ash']);
const CODE_INTERPRETERS = new Set(['python', 'python2', 'python3', 'node', 'nodejs', 'ruby', 'perl', 'php', 'osascript']);
const INTERPRETERS = new Set([...SHELLS, ...CODE_INTERPRETERS]);
const SOURCERS = new Set(['eval', 'source', '.']);
const FETCHERS = new Set(['curl', 'wget', 'httpie', 'http', 'https', 'aria2c', 'fetch', 'gh', 'axel']);

const NPM_LIKE = new Set(['npm', 'pnpm']);
const NPM_INSTALL_SUBS = new Set([
  'install', 'i', 'in', 'ins', 'inst', 'insta', 'instal', 'isntall', 'add',
  'ci', 'clean-install', 'install-clean', 'ic', 'it', 'install-test',
  'install-ci-test', 'cit', 'sit', 'update', 'up', 'upgrade', 'udpate', 'dedupe', 'ddp',
]);
const NPM_CREATE_SUBS = new Set(['create', 'init']);
const YARN_INSTALL_SUBS = new Set(['add', 'install', 'upgrade', 'up', 'dedupe', 'import']);
const BUN_SUBS = new Set(['install', 'i', 'add', 'update', 'upgrade', 'x', 'create']);

// Flag arity is per-manager: pnpm's -w/-r are booleans, npm's -w takes a value.
const VALUE_FLAGS_COMMON = ['--prefix', '-C', '--dir', '--cwd', '--loglevel', '--registry', '--tag', '--scope', '--userconfig', '--globalconfig', '--cache', '--config', '--directory', '--project'];
const VALUE_FLAGS = {
  npm: new Set([...VALUE_FLAGS_COMMON, '-w', '--workspace']),
  pnpm: new Set([...VALUE_FLAGS_COMMON, '--filter', '-F', '--workspace-root']),
  yarn: new Set([...VALUE_FLAGS_COMMON]),
  uv: new Set([...VALUE_FLAGS_COMMON, '--with-requirements', '--python', '-p']),
  default: new Set(VALUE_FLAGS_COMMON),
};
const valueFlagsFor = (mgr) => VALUE_FLAGS[mgr] || VALUE_FLAGS.default;

// ---------------------------------------------------------------------------
// The complete set of tokens that can lead to a block. The shell guard's fast-path
// pre-filter is generated from this (see tests/check-fastpath-vocabulary.sh), so the
// filter can never again be narrower than the checker.
// ---------------------------------------------------------------------------
function emitVocabulary() {
  const v = new Set([
    // package managers and their entrypoints
    'npm', 'pnpm', 'yarn', 'npx', 'pnpx', 'bun', 'bunx', 'pip', 'pip3', 'uv', 'uvx',
    'cargo', 'poetry', 'pipx', 'pipenv', 'gem', 'go', 'conda', 'mamba', 'micromamba',
    'deno', 'corepack', 'nvm', 'brew', 'docker', 'podman', 'colima',
    // fetchers (remote-code check)
    ...FETCHERS,
    // interpreters and sourcers (inline payloads, pipe-into-shell)
    ...INTERPRETERS, ...SOURCERS,
    // enumerated command-runner binaries
    'script', 'parallel', 'expect', 'systemd-run', 'flock', 'unbuffer', 'chrt',
    'taskset', 'tmux', 'screen', 'ssh', 'find', 'su', 'runuser', 'sfw',
    // stdin-as-code consumers
    ...Object.keys(STDIN_CODE),
    // prefix words that can hide a manager behind them
    ...PREFIX_WORDS, ...PREFIX_ONE_ARG,
    // shell-native carriers
    'alias', 'trap', 'function', 'eval',
  ]);
  for (const t of [...v].filter(Boolean).sort()) process.stdout.write(`${t}\n`);
}
if (EMIT_VOCAB) { emitVocabulary(); process.exit(0); }

// ===========================================================================
// 3. STAGE HELPERS
// ===========================================================================
function stripPrefixes(tokens) {
  let k = 0;
  let guard = 0;
  while (k < tokens.length && guard++ < 200) {
    const t = cleanTok(tokens[k]);
    // A bare `--` can never BE a command, so in head position it is transparent noise
    // the shell steps over. Falling through to the `break` below left it AS the head,
    // which is why `sfw -- npm install <squat>` matched nothing at all — the sfw branch
    // hands the remainder back here and the install went unseen. Sibling half of the
    // subcommandOf fix. [RT5]
    if (t === '--') { k++; continue; }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) { k++; continue; }
    const b = base(tokens[k]);
    if (SHELL_KEYWORDS.has(b)) { k++; continue; }
    if (b === 'env') {
      k++;
      while (k < tokens.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(cleanTok(tokens[k])) || cleanTok(tokens[k]) === '-i' || cleanTok(tokens[k]) === '--ignore-environment')) k++;
      continue;
    }
    if (PREFIX_WORDS.has(b) || PREFIX_ONE_ARG.has(b)) {
      k++;
      while (k < tokens.length && cleanTok(tokens[k]).startsWith('-')) {
        const f = cleanTok(tokens[k]); k++;
        if (PREFIX_VALUE_FLAGS.has(f) && k < tokens.length && !cleanTok(tokens[k]).startsWith('-')) k++;
      }
      // `timeout 600 npm ci` — consume the duration positional.
      if (PREFIX_ONE_ARG.has(b) && k < tokens.length && /^[\d.]+[smhd]?$/.test(cleanTok(tokens[k]))) k++;
      continue;
    }
    break;
  }
  return tokens.slice(k);
}

function subcommandOf(rest, mgr) {
  const vf = valueFlagsFor(mgr);
  for (let k = 0; k < rest.length; k++) {
    const t = cleanTok(rest[k]);
    // `npm -- install left-pad` really installs: npm skips the `--` and keeps parsing.
    // Reading it as "there is no subcommand" made a stray token a COMPLETE bypass of
    // every layer — both hooks and both deny-lists (whose rules are literal prefixes,
    // so `Bash(npm install:*)` never matches `npm -- install …`). No obfuscation, no
    // multi-step, and no legitimate command means "npm, do nothing" this way. Skip it
    // and keep scanning, which is what packageArgsAfter below has always done. [RT5]
    if (t === '--') continue;
    if (t.startsWith('-')) { if (vf.has(t)) k++; continue; }
    return t.toLowerCase();
  }
  return null;
}

// A spec carrying no registry NAME — `user/repo`, `github:user/repo`, a git URL, a
// tarball — cannot be typosquat-, age- or OSV-checked, because all three need a name to
// look up. The routing requirement still applies, so Socket Firewall sees the fetch, but
// an agent refused on a name can retry as `user/name` and clear every check. Blocking the
// form would break installing from a fork, which is ordinary work, so it is LOGGED rather
// than denied — an accepted limit, recorded instead of hidden. See README "Honest limits".
// [RT5]
const noteNonRegistry = (spec) => note(`"${spec}" is not a registry package name, so typosquat, release-age and known-malware screening do NOT apply to it — only Socket Firewall routing does. Treat it as unverified.`);

function packageArgsAfter(rest, subcmd, mgr) {
  const vf = valueFlagsFor(mgr);
  const idx = rest.findIndex((t) => cleanTok(t).toLowerCase() === subcmd && !cleanTok(t).startsWith('-'));
  const pkgs = [];
  for (let k = idx + 1; k < rest.length; k++) {
    const t = cleanTok(rest[k]);
    if (!t || t === '--') continue;
    if (t.startsWith('-')) { if (vf.has(t)) k++; continue; }
    if (t.startsWith('.') || t.startsWith('/')) continue;          // a local path, not a fetch
    if (t.includes('://') || t.startsWith('git+') || t.startsWith('file:')) { noteNonRegistry(t); continue; }
    if (t.includes('/') && !t.startsWith('@')) { noteNonRegistry(t); continue; }
    pkgs.push(t);
  }
  return pkgs;
}

// `--help`/`-h` always informational. A bare `<mgr> --version` (no subcommand) too —
// but NOT `gem install rails --version 7.0.0`, where --version is a value flag, and
// NOT `pip install -v x`, where -v means verbose.
function infoOnly(args, sub) {
  const a = args.map(cleanTok);
  if (a.some((t) => t === '--help' || t === '-h' || t.startsWith('--help='))) return true;
  if (sub === null && a.some((t) => t === '--version' || t === '-v' || t === '-V')) return true;
  return false;
}

const MSG = {
  route: 'Package installs must run through Socket Firewall so known-malicious packages are blocked before download. Re-run the SAME command prefixed with `sfw`, e.g. `sfw npm install <pkg>`, `sfw pip install <pkg>`, `sfw uv pip install <pkg>`, `sfw cargo add <pkg>`. A bare install is denied; this is the approved safe path.',
  bun: 'bun\'s fetch paths (bun install/add/update, bunx, bun x, bun create) are NOT covered by Socket Firewall, so they cannot be malware-screened. bun uses the npm registry: use `sfw npm install <pkg>` for dependencies or `sfw npx -p <pkg> <cmd>` to fetch-and-run a tool. If bun itself must do the fetch, STOP and give the human the exact command to run in their own terminal.',
  pipx: 'pipx fetches from PyPI outside Socket Firewall coverage. Use `sfw uvx <pkg>` to fetch-and-run a tool, or `sfw pip install <pkg>`. If pipx specifically is required, STOP and hand the human the exact command.',
  uncovered: (m) => `\`${m}\` fetches code from a registry and is NOT covered by Socket Firewall, so it cannot be malware-screened. There is no safe wrapper for it here: STOP and give the human the exact command to run in their own terminal. Do not substitute a different package or manager to get around this.`,
  rce: 'This downloads code and executes it in one step, with nothing inspecting what came back. Download it to a file first (`curl -o <file> <url>`), Read the file, then run it — or STOP and give the human the one-liner to run in their own terminal.',
  pipeExec: 'This pipes one command\'s output straight into a shell or interpreter, which executes it as code without anything inspecting it first. Write the generated script to a file, Read it, then run the file — or STOP and hand the human the command to run in their own terminal.',
  sfwForged: 'This command defines its own `sfw` (as an alias, a shell function, or a variable) and then uses it, so the `sfw` prefix is a lexical token rather than proof that Socket Firewall ran. Remove the shadowing definition and let the real `sfw` binary execute the install.',
};

// ===========================================================================
// 4. STAGE ANALYSIS
// ===========================================================================
const npmSpecs = [];

function analyzeStage(stage, ctx) {
  const { tokens, subshells, redirectSubs, readsStdinRedirect } = stage;
  const stageHeredocs = stage.heredocs || [];
  const upstreamFetch = ctx.upstreamFetch;

  // Subshell / brace group as a pipeline stage: `curl … | (cd /tmp && bash)`
  for (const inner of subshells) analyzeCommand(inner, ctx.depth + 1, { upstreamFetch });

  // Heredoc bodies are data, but an UNQUOTED body's command substitutions execute
  // regardless of what consumes the body: `cat <<EOF > f` with a `$(npm install x)`
  // line really installs. A quoted delimiter yields none of these.
  for (const h of stageHeredocs) for (const s of h.subs) analyzeCommand(s, ctx.depth + 1, { upstreamFetch: false });

  // A substitution in a redirect TARGET runs too, even though the target is dropped
  // as a non-argument: `cat <<< "$(npm install x)"`, `wc -l < <(npm install x)`.
  // scanSubs only ever asked whether these were FETCHES (for the RCE check), so the
  // command inside was never analyzed on its own account.
  for (const id of redirectSubs) analyzeCommand(subRegistry[id], ctx.depth + 1, { upstreamFetch: false });

  let rest = stripPrefixes(tokens);
  if (!rest.length) { scanSubs(stage, '', ctx); return; }

  // `sudo -s 'npm install evil'` / `watch -n 1 'npm install evil'`: once the prefix words
  // are stripped the entire command survives as ONE quoted token, so `head` would be the
  // whole sentence and match nothing. Re-lex it. Only fires when a single token is ALL
  // that remains, so `echo "npm install x"` (two tokens) is untouched.
  if (rest.length === 1 && /\s/.test(cleanTok(rest[0])) && cleanTok(rest[0]).trim()) {
    analyzeCommand(cleanTok(rest[0]), ctx.depth + 1, { upstreamFetch });
    scanSubs(stage, '', ctx);
    return;
  }

  // A bare `$VAR` in command position expands to whatever it holds — commonly nothing,
  // which makes the NEXT word the real command: `sfw=; $sfw npm install x` runs a bare
  // install while looking routed. Drop the reference and judge what follows. (When the
  // variable actually holds a command, analyzeShellCarriers picks that up separately.)
  let varHops = 0;
  while (rest.length > 1 && /^\$\{?\w+\}?$/.test(cleanTok(rest[0])) && varHops++ < 4) {
    rest = stripPrefixes(rest.slice(1));
  }
  if (!rest.length) { scanSubs(stage, '', ctx); return; }

  let routed = false;
  if (base(rest[0]) === 'sfw') {
    if (SFW_SHADOWED) block(MSG.sfwForged); else routed = true;
    rest = stripPrefixes(rest.slice(1));
  }
  if (!rest.length) { scanSubs(stage, '', ctx); return; }

  const head = base(rest[0]);
  const args = rest.slice(1);
  const argsC = args.map(cleanTok);

  // Non-shell consumers that still execute stdin: the body they receive is a script.
  if (STDIN_CODE[head] && STDIN_CODE[head](argsC)) {
    for (const h of stageHeredocs) if (h.body) { h.hardAnalyzed = true; analyzeCommand(h.body, ctx.depth + 1, { upstreamFetch: false }); }
  }

  // Inline interpreter payloads: `python3 -c "…"`, `node -e "…"`, `osascript -e '…'`.
  analyzeInlineCode(head, args, ctx);

  // ---- enumerated command-runner binaries -----------------------------------
  // Programs whose job is to run another command, where that command sits in a KNOWN
  // position. Enumerating these is safe precisely because the position is fixed — no
  // guessing about whether an argument is code, which is what made a blanket
  // "treat every string argument as code" rule unshippable (it blocked PR bodies and
  // ticket titles). This list buys a round, not closure: any program that execs a
  // string argument and is not named here is still invisible. See SLOPSQUAT-DEFENSE.md
  // "Known limits".
  if (head === 'script') {
    // macOS: script [-flags] [-t N] [file [command ...]] — skip flags, then the
    // typescript file, and whatever remains is the command.
    let k = 0;
    while (k < argsC.length && argsC[k].startsWith('-')) { const f = argsC[k]; k++; if (f === '-t' && k < argsC.length) k++; }
    if (k < argsC.length) k++;                                    // the typescript file
    if (k < argsC.length) analyzeCommand(`${routed ? 'sfw ' : ''}${argsC.slice(k).join(' ')}`, ctx.depth + 1, { upstreamFetch: false });
    return;
  }
  if (head === 'parallel') {
    // GNU parallel: `parallel <cmd> ::: <items>`. With no command before `:::`, each
    // item IS the command line.
    const sep = argsC.indexOf(':::');
    const before = (sep === -1 ? argsC : argsC.slice(0, sep)).filter((t) => !t.startsWith('-'));
    if (before.length) analyzeCommand(before.join(' '), ctx.depth + 1, { upstreamFetch: false });
    else if (sep !== -1) for (const item of argsC.slice(sep + 1)) analyzeCommand(item, ctx.depth + 1, { upstreamFetch: false });
    return;
  }
  if (head === 'expect') {
    // `expect -c '<expect script>'` — the interesting part is what it spawns.
    const ci = argsC.indexOf('-c');
    const body = ci !== -1 ? argsC[ci + 1] || '' : '';
    for (const m of body.matchAll(/\bspawn\s+([^\n;]+)/g)) analyzeCommand(m[1], ctx.depth + 1, { upstreamFetch: false });
    return;
  }
  if (head === 'systemd-run' || head === 'flock' || head === 'unbuffer' || head === 'chrt' || head === 'taskset') {
    let k = 0;
    while (k < argsC.length && argsC[k].startsWith('-')) k++;
    if (head === 'flock' && k < argsC.length) k++;                // the lock file
    if (k < argsC.length) analyzeCommand(`${routed ? 'sfw ' : ''}${argsC.slice(k).join(' ')}`, ctx.depth + 1, { upstreamFetch: false });
    return;
  }
  if (head === 'tmux' || head === 'screen') {
    // The QUOTED form: `tmux new-session -d "npm install evil"`.
    for (const t of argsC) if (/\s/.test(t) && t.trim()) analyzeCommand(t, ctx.depth + 1, { upstreamFetch: false });
    // …and the UNQUOTED form, which is the one an agent actually types:
    // `screen -dm npm install evil`, `screen -dmS s1 sfw npm install x`,
    // `tmux new-session -d npm install evil`. Recursing only into args CONTAINING
    // WHITESPACE meant a plain token run was invisible — and `screen` was already in the
    // emitted vocabulary, so the fast path dutifully handed these to a parser that had no
    // handler for them. Green suite, live bypass, exactly the shape this file keeps
    // getting bitten by. [RT5]
    //
    // The walk mirrors what the real binaries do rather than hunting for a manager
    // anywhere in the args — same command-position rule as everywhere else. Value-taking
    // flags are matched on their LAST letter so the clustered `-dmS <name>` consumes its
    // argument just as `-dm -S <name>` does.
    // Value-taking flags, matched on their LAST letter so a clustered `-dmS <name>`
    // consumes its argument just as `-dm -S <name>` does. tmux's socket selectors `-L`
    // and `-S` were missing, so `tmux -L sock -S /tmp/s new-session … npm install evil`
    // walked onto the socket PATH, took it for the subcommand, and analysed a fragment
    // headed by `/tmp/s`. Enumerating flags buys a round rather than closure, exactly as
    // the runner list does — the guard below is what keeps the next gap loud. [RT6]
    const VAL = head === 'screen' ? /[SstcehpT]$/ : /[sntecxyfFLS]$/;
    // `k` strictly increases every iteration, so the walk terminates on its own; the cap
    // is a backstop against a future edit that stops advancing it, not a real bound. It
    // used to be a flat 12, which a perfectly ordinary long flag list overran — and the
    // overrun was SILENT: the walk abandoned with the cursor still on a flag, recursed
    // into a fragment with no manager in head position, matched nothing, and returned.
    // Nothing blocked, nothing logged. Round 5 removed exactly this shape from the
    // depth-8 recursion boundary a few dozen lines below, on the reasoning that a
    // boundary which stops silently IS a fail-open. Same reasoning here: size the cap to
    // the input so real commands always complete, and if it is ever hit, say so. [RT6]
    const HOP_CAP = argsC.length + 4;
    let k = 0, hops = 0, sawSub = false, exhausted = false;
    while (k < argsC.length) {
      if (hops++ >= HOP_CAP) { exhausted = true; break; }
      if (argsC[k].startsWith('-')) {
        const f = argsC[k]; k++;
        if (VAL.test(f) && k < argsC.length && !argsC[k].startsWith('-')) k++;
        continue;
      }
      // tmux's first bare word is its SUBCOMMAND (`new-session`, `split-window`, …), and
      // global flags may precede it (`tmux -f conf new-session -d <cmd>`). screen has no
      // subcommand — its first bare word is already the command.
      if (head === 'tmux' && !sawSub) {
        // A tmux subcommand is a bare word like `new-session`; it never contains a `/`.
        // If a path lands here it is an unconsumed value for a flag this table does not
        // know, and taking it for the subcommand would silently shift the whole walk.
        // Say so instead of guessing — the same reasoning as the cap above. (The COMMAND
        // position may legitimately be a path, so this test belongs only here.)
        if (argsC[k].includes('/')) { exhausted = true; break; }
        sawSub = true; k++; continue;
      }
      break;
    }
    // Stopping mid-flags means the command position was never resolved, so whatever
    // follows was never examined. That is "could not be shown to be free of an install",
    // which is a block, not a shrug.
    if (exhausted || (k < argsC.length && argsC[k].startsWith('-'))) {
      block(`this ${head} command's options could not be parsed far enough to find the command it runs, so it cannot be shown to be free of an install. Run the inner command directly, or split it into a separate statement.`);
      return;
    }
    if (k < argsC.length) analyzeCommand(`${routed ? 'sfw ' : ''}${argsC.slice(k).join(' ')}`, ctx.depth + 1, { upstreamFetch: false });
    return;
  }

  // `node …/npm-cli.js install x` runs npm with no `npm` token in command position, so
  // nothing downstream ever sees a manager. Same for the yarn/pnpm entrypoints.
  if (head === 'node' || head === 'nodejs') {
    const ent = argsC.find((t) => /(npm-cli\.js|npm[/\\]bin[/\\]npm|yarn\.js|yarn[/\\]bin[/\\]yarn|pnpm\.c?js)$/.test(t));
    if (ent) {
      const mgr = /yarn/.test(ent) ? 'yarn' : /pnpm/.test(ent) ? 'pnpm' : 'npm';
      const tail = argsC.slice(argsC.indexOf(ent) + 1).join(' ');
      analyzeCommand(`${routed ? 'sfw ' : ''}${mgr} ${tail}`, ctx.depth + 1, { upstreamFetch: false });
      return;
    }
  }

  // `nvm exec <version> npm install x` / `nvm run <version> …` — nvm is the head, so the
  // manager sits behind a version token that no existing branch steps over.
  if (head === 'nvm') {
    const sub = argsC[0];
    if (sub === 'exec' || sub === 'run') {
      let k = 1;
      while (k < argsC.length && argsC[k].startsWith('-')) k++;
      if (k < argsC.length && /^v?\d/.test(argsC[k])) k++;          // the version token
      if (k < argsC.length) analyzeCommand(`${routed ? 'sfw ' : ''}${argsC.slice(k).join(' ')}`, ctx.depth + 1, { upstreamFetch: false });
    }
    return;
  }

  // ---- remote code execution: an interpreter fed by an upstream fetch ----
  // Checked BEFORE the wrapper branch: `curl … | bash` has no `-c`, so the wrapper
  // branch would return early and miss it.
  // `echo 'npm install evil' | at now` — at/batch read their command list from stdin, so
  // they are pipe-executors even though they are not interpreters.
  if (STDIN_CODE[head] && STDIN_CODE[head](argsC) && (ctx.upstreamHeads || []).length) {
    if (ctx.upstreamLiteral) analyzeCommand(ctx.upstreamLiteral, ctx.depth + 1, { upstreamFetch: false });
    else block(MSG.pipeExec);
    return;
  }

  if (INTERPRETERS.has(head) || SOURCERS.has(head)) {
    // Every spelling of "this file IS my stdin". Matching only /dev/stdin let
    // `bash /dev/fd/0` and `bash /proc/self/fd/0` read piped code while looking like
    // they had been handed an ordinary script path.
    const STDIN_PATH = /(^|\/)(dev\/stdin|dev\/fd\/0|proc\/self\/fd\/0|proc\/\d+\/fd\/0)$/;
    let readsStdin;
    if (SOURCERS.has(head)) {
      readsStdin = argsC.some((t) => t === '-' || STDIN_PATH.test(t)) || !argsC.some((t) => !t.startsWith('-'));
    } else {
      // `-s` (sh/bash) and a literal `-` or a stdin path mean "code comes from stdin",
      // and everything after them is script ARGS, not a script file.
      const stdinIdx = argsC.findIndex((t) => t === '-' || t === '-s' || STDIN_PATH.test(t));
      const firstPositional = argsC.findIndex((t) => !t.startsWith('-'));
      readsStdin = stdinIdx !== -1
        ? (firstPositional === -1 || stdinIdx <= firstPositional)
        : firstPositional === -1;
    }
    // A heredoc or here-string IS this command's stdin. When the command reads stdin
    // as CODE — `bash <<EOF`, `bash -s <<EOF`, `cat <<EOF | bash`, `bash <<< "…"` —
    // the body is a script and must be analyzed as one. When it does not — `bash
    // deploy.sh <<EOF`, `bash -c '…' <<EOF`, `cat`, `tee`, `git commit -F -` — the
    // body is inert data and analyzing it would block commands that install nothing.
    if (readsStdin) for (const h of stageHeredocs) if (h.body) { h.hardAnalyzed = true; analyzeCommand(h.body, ctx.depth + 1, { upstreamFetch: false }); }

    if (readsStdin) {
      // A fetcher upstream means REMOTE code. Any other producer upstream still means
      // code this interpreter executes without anything inspecting it — the previous
      // gate only ever fired on FETCHERS, so `echo '…' | bash`, `cat f | bash`,
      // `base64 -d f | sh`, `jq -r … | bash` and `nc host | sh` all ran unguarded.
      // (The old second condition compared the boolean `readsStdinRedirect` against the
      // string 'fetch' and could never be true.)
      if (upstreamFetch) { block(MSG.rce); return; }
      // ANY process substitution feeding stdin to a code-reading interpreter is
      // generated code being executed — `bash < <(cat payload)`, `bash -s < <(base64 -d
      // f)`, `sh < <(nc host 1234)`. Requiring the inner head to be a FETCHER left the
      // redirect path with exactly the bug the pipe path had already been fixed for:
      // `cat payload | bash` blocked while `bash < <(cat payload)` — identical
      // semantics — did not.
      if (readsStdinRedirect && redirectSubs.length) {
        if (redirectSubs.some((id) => subHeadIsFetcher(id))) { block(MSG.rce); return; }
        // A local generator emitting shell configuration is the documented way these
        // tools are used; anything else feeding an interpreter's stdin is unreviewed
        // generated code and still blocks. [RT6]
        if (!redirectSubs.every((id) => subIsLocalGenerator(id))) { block(MSG.pipeExec); return; }
      }
      if ((ctx.upstreamHeads || []).length) {
        // When the producer is a literal (`echo 'npm install evil' | bash`) the text is
        // right there, so analyze it and report the real reason rather than the generic one.
        if (ctx.upstreamLiteral) analyzeCommand(ctx.upstreamLiteral, ctx.depth + 1, { upstreamFetch: false });
        block(MSG.pipeExec);
        return;
      }
    }
  }

  // ---- wrappers: recurse into the code they run ----
  if (SHELLS.has(head) || head === 'su' || head === 'runuser') {
    const ci = argsC.findIndex((t) => /^-[a-z]*c[a-z]*$/i.test(t) && t.includes('c'));
    if (ci !== -1) {
      const code = args.slice(ci + 1).find((t) => !cleanTok(t).startsWith('-'));
      // If the code argument is ONLY a substitution (`bash -c "$(curl …)"`), cleanTok
      // is empty and there is no literal code to analyze — fall through to scanSubs,
      // which treats a fetch substitution in that position as remote execution.
      if (code && cleanTok(code)) { analyzeCommand(cleanTok(code), ctx.depth + 1, { upstreamFetch: false }); return; }
    }
    if (head === 'runuser') {
      const dd = argsC.indexOf('--');
      if (dd !== -1 && args[dd + 1]) { analyzeCommand(args.slice(dd + 1).map(cleanTok).join(' '), ctx.depth + 1, { upstreamFetch: false }); return; }
    }
    scanSubs(stage, head, ctx);
    return;
  }
  if (SOURCERS.has(head)) {                       // eval "npm install x"
    const code = args.map(cleanTok).filter((t) => t && !t.startsWith('-')).join(' ');
    if (code) analyzeCommand(code, ctx.depth + 1, { upstreamFetch: false });
    scanSubs(stage, head, ctx);
    return;
  }
  if (head === 'ssh') {
    const SSH_VALUE = new Set(['-p', '-i', '-o', '-l', '-F', '-L', '-R', '-D', '-b', '-c', '-e', '-m', '-O', '-Q', '-S', '-W', '-w', '-J', '-B', '-E']);
    let k = 0;
    while (k < argsC.length && argsC[k].startsWith('-')) { const f = argsC[k]; k++; if (SSH_VALUE.has(f)) k++; }
    if (k + 1 < argsC.length) analyzeCommand(args.slice(k + 1).map(cleanTok).join(' '), ctx.depth + 1, { upstreamFetch: false });
    return;
  }
  if (head === 'find') {                          // find … -exec npm ci \;
    for (let k = 0; k < argsC.length; k++) {
      if (argsC[k] === '-exec' || argsC[k] === '-execdir' || argsC[k] === '-ok') {
        const cmdToks = [];
        for (let j = k + 1; j < argsC.length && argsC[j] !== ';' && argsC[j] !== '+'; j++) cmdToks.push(argsC[j]);
        if (cmdToks.length) analyzeCommand(cmdToks.join(' '), ctx.depth + 1, { upstreamFetch: false });
      }
    }
    return;
  }
  // docker/podman/brew deliberately ungated — see SLOPSQUAT-DEFENSE.md "Known limits".
  if (head === 'docker' || head === 'podman' || head === 'colima' || head === 'brew') return;

  // ---- package managers ----
  if (NPM_LIKE.has(head)) {
    const mgr = head;
    const sub = subcommandOf(args, mgr);
    if (!sub || infoOnly(argsC, sub)) { scanSubs(stage, head, ctx); return; }
    if (NPM_INSTALL_SUBS.has(sub)) {
      if (!routed) { block(MSG.route); return; }
      npmSpecs.push(...packageArgsAfter(args, sub, mgr)); return;
    }
    if (sub === 'dlx') { if (!routed) { block(MSG.route); return; } npmSpecs.push(...packageArgsAfter(args, sub, mgr).slice(0, 1)); return; }
    if (sub === 'exec' || sub === 'x') {
      // Like bare `npx <tool>`: usually runs a LOCAL binary. Only explicit fetch
      // signals are gated (-y/--yes/--package/@version/create-*).
      const spec = npxFetchSpec(args.slice(args.findIndex((t) => cleanTok(t).toLowerCase() === sub) + 1), mgr);
      if (!spec) return;
      if (!routed) { block(MSG.route); return; }
      if (spec !== '*') npmSpecs.push(spec);
      return;
    }
    if (NPM_CREATE_SUBS.has(sub)) {
      const pkgs = packageArgsAfter(args, sub, mgr);
      if (!pkgs.length) return;                    // bare `npm init` only writes package.json
      if (!routed) { block(MSG.route); return; }
      npmSpecs.push(pkgs[0]); return;
    }
    if (sub === 'audit') {
      if (packageArgsAfter(args, sub, mgr)[0] === 'fix' && !routed) block(MSG.route);
      return;
    }
    if (sub === 'pack') {
      const pkgs = packageArgsAfter(args, sub, mgr);
      if (pkgs.length && !routed) { block(MSG.route); return; }
      npmSpecs.push(...pkgs); return;
    }
    scanSubs(stage, head, ctx); return;
  }

  if (head === 'yarn') {
    let a = args;
    let sub = subcommandOf(a, 'yarn');
    if (infoOnly(argsC, sub)) return;
    // `yarn workspace <name> <subcmd> …` / `yarn workspaces foreach -A <subcmd> …`
    let hops = 0;
    while ((sub === 'workspace' || sub === 'workspaces') && hops++ < 3) {
      const i0 = a.findIndex((t) => cleanTok(t).toLowerCase() === sub);
      let rem = a.slice(i0 + 1);
      if (sub === 'workspace') rem = rem.slice(rem.findIndex((t) => !cleanTok(t).startsWith('-')) + 1);
      else { const f = rem.findIndex((t) => cleanTok(t).toLowerCase() === 'foreach'); if (f !== -1) rem = rem.slice(f + 1); }
      a = rem;
      sub = subcommandOf(a, 'yarn');
    }
    if (sub === null) { if (!routed) block(MSG.route); return; }        // bare `yarn` installs
    if (sub === 'global') {
      const i0 = a.findIndex((t) => cleanTok(t).toLowerCase() === 'global');
      const rem = a.slice(i0 + 1);
      const s2 = subcommandOf(rem, 'yarn');
      if (s2 === 'add' || s2 === 'upgrade') {
        if (!routed) { block(MSG.route); return; }
        npmSpecs.push(...packageArgsAfter(rem, s2, 'yarn'));
      }
      return;
    }
    if (sub === 'plugin') {
      const rem = a.slice(a.findIndex((t) => cleanTok(t).toLowerCase() === 'plugin') + 1);
      if (subcommandOf(rem, 'yarn') === 'import') { block(MSG.uncovered('yarn plugin import')); }
      return;
    }
    if (sub === 'dlx' || sub === 'create') {
      if (!routed) { block(MSG.route); return; }
      npmSpecs.push(...packageArgsAfter(a, sub, 'yarn').slice(0, 1)); return;
    }
    if (sub === 'exec') {
      const spec = npxFetchSpec(a.slice(a.findIndex((t) => cleanTok(t).toLowerCase() === 'exec') + 1), 'yarn');
      if (!spec) return;
      if (!routed) { block(MSG.route); return; }
      if (spec !== '*') npmSpecs.push(spec);
      return;
    }
    if (YARN_INSTALL_SUBS.has(sub)) {
      if (!routed) { block(MSG.route); return; }
      npmSpecs.push(...packageArgsAfter(a, sub, 'yarn')); return;
    }
    return;
  }

  if (head === 'npx' || head === 'pnpx') {
    if (head === 'pnpx') { block(MSG.uncovered('pnpx')); return; }
    if (infoOnly(argsC, 'npx')) return;
    const spec = npxFetchSpec(args, 'npm');
    if (!spec) return;
    if (!routed) { block(MSG.route); return; }
    if (spec !== '*') npmSpecs.push(spec);
    return;
  }

  if (head === 'bunx') { block(MSG.bun); return; }
  if (head === 'bun') {
    const sub = subcommandOf(args, 'default');
    if (!infoOnly(argsC, sub) && sub && BUN_SUBS.has(sub)) block(MSG.bun);
    return;
  }
  if (head === 'pipx') {
    const sub = subcommandOf(args, 'default');
    if (!infoOnly(argsC, sub) && sub && ['install', 'run', 'upgrade', 'upgrade-all', 'inject'].includes(sub)) block(MSG.pipx);
    return;
  }

  if (head === 'pip' || head === 'pip3') {
    const sub = subcommandOf(args, 'default');
    if (!infoOnly(argsC, sub) && (sub === 'install' || sub === 'download') && !routed) block(MSG.route);
    return;
  }
  if (CODE_INTERPRETERS.has(head)) {
    const mi = argsC.indexOf('-m');
    if (mi !== -1 && argsC[mi + 1] === 'pip') {
      const after = args.slice(mi + 2);
      const sub = subcommandOf(after, 'default');
      if (!infoOnly(after.map(cleanTok), sub) && (sub === 'install' || sub === 'download') && !routed) block(MSG.route);
    }
    scanSubs(stage, head, ctx);
    return;
  }

  if (head === 'uv') {
    const sub = subcommandOf(args, 'uv');
    if (infoOnly(argsC, sub)) return;
    const rem = args.slice(args.findIndex((t) => cleanTok(t).toLowerCase() === sub) + 1);
    const sub2 = subcommandOf(rem, 'uv');
    let fetches = false;
    if (sub === 'add' || sub === 'sync') fetches = true;
    else if (sub === 'pip' && ['install', 'sync', 'download'].includes(sub2)) fetches = true;
    else if (sub === 'tool' && ['install', 'run', 'upgrade'].includes(sub2)) fetches = true;
    // `uv run <script>` fetches nothing, and a URL in its ARGS is just an argument.
    // Only an exact `--with` / `--with=` pulls a package.
    else if (sub === 'run' && argsC.some((t) => t === '--with' || t.startsWith('--with='))) fetches = true;
    if (fetches && !routed) block(MSG.route);
    return;
  }
  if (head === 'uvx') { if (!infoOnly(argsC, 'uvx') && !routed) block(MSG.route); return; }

  if (head === 'cargo') {
    const sub = subcommandOf(args, 'default');
    if (infoOnly(argsC, sub)) return;
    if (sub === 'install' && argsC.includes('--list')) return;
    if ((sub === 'add' || sub === 'install') && !routed) {
      if (sub === 'install' && argsC.some((t) => t === '--path')) return;  // local crate
      block(MSG.route);
    }
    return;
  }
  if (head === 'poetry') {
    const sub = subcommandOf(args, 'default');
    if (!infoOnly(argsC, sub) && ['add', 'install', 'update'].includes(sub) && !routed) block(MSG.route);
    return;
  }

  // Managers with no sfw coverage and real slopsquat exposure -> hand to the human.
  if (head === 'pipenv') {
    const sub = subcommandOf(args, 'default');
    if (!infoOnly(argsC, sub) && ['install', 'sync', 'update'].includes(sub)) block(MSG.uncovered('pipenv'));
    return;
  }
  if (head === 'gem') {
    const sub = subcommandOf(args, 'default');
    if (!infoOnly(argsC, sub) && (sub === 'install' || sub === 'update')) block(MSG.uncovered('gem'));
    return;
  }
  if (head === 'go') {
    const sub = subcommandOf(args, 'default');
    if (infoOnly(argsC, sub)) return;
    if (sub === 'install' || sub === 'get') {
      // Go module paths contain slashes, so packageArgsAfter (which drops `a/b`
      // shorthand) is the wrong filter here. A target is remote unless it is a
      // local path: `go install ./cmd/server` builds local code and is fine.
      const i0 = args.findIndex((t) => cleanTok(t).toLowerCase() === sub);
      const positional = args.slice(i0 + 1).map(cleanTok).filter((t) => t && !t.startsWith('-'));
      const remote = positional.filter((t) => !t.startsWith('.') && !t.startsWith('/'));
      if (remote.length) block(MSG.uncovered('go ' + sub));
    }
    return;
  }
  if (head === 'conda' || head === 'mamba' || head === 'micromamba') {
    const sub = subcommandOf(args, 'default');
    if (!infoOnly(argsC, sub) && ['install', 'create', 'update'].includes(sub)) block(MSG.uncovered(head));
    return;
  }
  if (head === 'deno') {
    const sub = subcommandOf(args, 'default');
    if (infoOnly(argsC, sub)) return;
    if (['install', 'add', 'cache'].includes(sub)) { block(MSG.uncovered('deno ' + sub)); return; }
    if (sub === 'run') {
      const rem = args.slice(args.findIndex((t) => cleanTok(t).toLowerCase() === 'run') + 1).map(cleanTok);
      const script = rem.find((t) => !t.startsWith('-'));
      if (script && (script.includes('://') || script.startsWith('npm:') || script.startsWith('jsr:'))) block(MSG.uncovered('deno run <remote>'));
    }
    return;
  }

  scanSubs(stage, head, ctx);
}

// `npx`-family fetch detection, shared by npx / npm exec / yarn exec / dlx.
// Returns null (no fetch), '*' (fetch of an unnamed spec), or the spec string.
function npxFetchSpec(args, mgr) {
  const a = args.map(cleanTok);
  for (let k = 0; k < a.length; k++) {
    const t = a[k];
    if (t === '--package' || t === '-p') return a[k + 1] || '*';
    if (t.startsWith('--package=')) return t.slice(10) || '*';
    if (t.startsWith('-p=')) return t.slice(3) || '*';
    if (t === '--yes' || t === '-y' || /^--yes=/.test(t) || /^-y=/.test(t)) {
      return a.slice(k + 1).find((x) => !x.startsWith('-')) || '*';
    }
    if (/^-[a-z]+$/i.test(t) && /[yp]/i.test(t.slice(1))) {
      return a.slice(k + 1).find((x) => !x.startsWith('-')) || '*';
    }
    if (t === '--') continue;
    if (!t.startsWith('-')) {
      if (t.lastIndexOf('@') > 0 || /^(@[^/]+\/)?create-/.test(t)) return t;
      return null;                                  // bare local binary — not gated
    }
  }
  return null;
}

// Inspect an interpreter's inline program. Two independent signals:
//   1. a fetch primitive AND an exec primitive in the same payload -> fetch-and-run.
//   2. string literals inside the program are very often shell commands
//      (system("npm install x"), execSync('…'), do shell script "…") -> analyze each.
// Only a literal whose FIRST word is a package manager can block, which is the same
// command-position rule the rest of the file uses, so prose in a string stays inert.
function analyzeInlineCode(head, args, ctx) {
  const flags = INLINE_CODE_FLAGS[head];
  if (!flags) return;
  const a = args.map(cleanTok);
  for (let k = 0; k < a.length; k++) {
    const t = a[k];
    let payload = null;
    if (flags.includes(t)) payload = a[k + 1] || '';
    else {
      const long = flags.find((f) => f.startsWith('--') && t.startsWith(`${f}=`));
      if (long) payload = t.slice(long.length + 1);
    }
    if (!payload) continue;
    if (FETCH_PRIM.test(payload) && EXEC_PRIM.test(payload)) { block(MSG.rce); continue; }
    const lits = (payload.match(/(['"])(?:\\.|(?!\1)[^\\])*\1/g) || [])
      .map((l) => l.slice(1, -1).replace(/\\(.)/g, '$1').trim())
      .filter(Boolean);
    for (const inner of lits) analyzeCommand(inner, ctx.depth + 1, { upstreamFetch: false });
    // argv-array form splits the command across separate literals, so no single one
    // starts with a manager: spawnSync('npm',['install','evil']),
    // subprocess.run(['npm','install','evil']), new Deno.Command('npm',{args:[…]}).
    // Only joined when the program actually execs something, which keeps unrelated
    // literals in a non-exec program from being concatenated into a fake install.
    // Each SUFFIX, not just the whole run: in
    // `require('child_process').spawnSync('npm',['install','evil'])` the literals are
    // ['child_process','npm','install','evil'], so joining from index 0 puts
    // `child_process` in command position and hides the install. Starting at each
    // literal recovers `npm install evil`. A suffix only blocks if its first word is a
    // manager and the rest parses as an install, which is the same command-position
    // rule used everywhere else.
    if (lits.length > 1 && EXEC_PRIM.test(payload)) {
      for (let s = 0; s < lits.length - 1; s++) {
        analyzeCommand(lits.slice(s).join(' '), ctx.depth + 1, { upstreamFetch: false });
      }
    }
  }
}

// Shell-native command carriers. A function body, an alias value, a trap handler and a
// variable holding a command all execute without any recognised wrapper BINARY, which
// makes them the highest-reachability entries in the whole bypass class — they need
// nothing installed and no obfuscation. Patterns are deliberately anchored to statement
// boundaries and, for functions, require the literal `()`, so the same words appearing
// inside quoted prose (`echo "text { npm install }"`) never match.
// A definition that is never invoked runs nothing, so those are analyzed in soft
// (note-only) mode rather than blocked.
function analyzeShellCarriers(cmd, depth) {
  const isInvoked = (name) => {
    const stripped = cmd.replace(new RegExp(`(alias\\s+)?\\b${name}\\s*(\\(\\s*\\)|=)`, 'g'), ' ');
    return new RegExp(`(^|[;&|(]|\\s)${name}(\\s|;|&|\\||$)`).test(stripped);
  };
  const run = (body, name) => {
    if (!body || !body.trim()) return;
    if (!name || isInvoked(name)) analyzeCommand(body, depth + 1, { upstreamFetch: false });
    else analyzeSoft(body, depth + 1);
  };
  let m;

  const fnParen = /(?:^|[;&|\n]\s*)(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{([\s\S]*?)\}/g;
  while ((m = fnParen.exec(cmd))) run(m[2], m[1]);

  const fnWord = /(?:^|[;&|\n]\s*)function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([\s\S]*?)\}/g;
  while ((m = fnWord.exec(cmd))) run(m[2], m[1]);

  const alias = /(?:^|[;&|\n]\s*)alias\s+([A-Za-z_][A-Za-z0-9_-]*)=(['"])([\s\S]*?)\2/g;
  while ((m = alias.exec(cmd))) run(m[3], m[1]);

  // A trap handler fires on its signal (EXIT and DEBUG fire unconditionally), so it is
  // live code, not a definition awaiting invocation.
  const trap = /(?:^|[;&|\n]\s*)trap\s+(['"])([\s\S]*?)\1/g;
  while ((m = trap.exec(cmd))) run(m[2], null);

  // `c='npm install x'; $c` — only when the variable is dereferenced in COMMAND
  // position. `MSG="npm install docs"; echo $MSG` must stay allowed, so a mere mention
  // is not enough.
  //
  // Three things this has to tolerate, each of which defeated an earlier version:
  //   - a DECLARATION KEYWORD in front (`export x='…'`, plus declare/readonly/typeset/
  //     local/set -x style). The old regex anchored the NAME to a statement boundary, so
  //     any leading word hid the assignment completely.
  //   - `$'…'` ANSI-C quoting, which is not a plain quote and so never matched.
  //   - `eval $x`, where the dereference is not itself at a statement boundary.
  // A declaration keyword may carry FLAGS before the name — `declare -x c=…`,
  // `readonly -a c=…`, `export -- c=…`. The old pattern matched the keyword bare, so a
  // single flag hid the whole assignment. [RT6]
  const DECL = '(?:(?:export|declare|readonly|typeset|local|eval)\\s+(?:-{1,2}[A-Za-z]*\\s+)*)*';
  // A NEWLINE separates statements exactly as `;` does, and a multi-line string is the
  // ordinary shape of a Bash tool call — but the anchor class was [;&|] and omitted \n,
  // so an assignment and its dereference on separate lines never both matched. [RT6]
  const SEP = '(?:^|[;&|\\n]\\s*)';

  // Expand a reference where it STANDS rather than only judging the value on its own.
  // `c=npm; $c install evil` splits the manager name from its subcommand, so the value
  // alone (`npm`) is not an install and analysing it finds nothing — it only becomes one
  // once the shell puts it back in command position. Substituting and re-analysing is
  // what the shell actually does, and the command-position rule still applies afterwards,
  // so `MSG='npm install docs'; echo $MSG` expands to `echo npm install docs` and stays
  // allowed. [RT6]
  const refOf = (name) => new RegExp(`\\$\\{${name}\\}|\\$${name}(?![A-Za-z0-9_])`, 'g');
  const assignments = [];

  const expandInto = (name, val) => {
    const expanded = cmd.replace(refOf(name), val);
    if (expanded !== cmd) analyzeCommand(expanded, depth + 1, { upstreamFetch: false });
  };

  const useAssignment = (name, val, ansiC) => {
    if (!val || !val.trim()) return;
    // $'…' processes escapes; \x69 -> i is enough to spell a subcommand.
    if (ansiC) val = decodeAnsiC(val);
    const deref = new RegExp(`${SEP}(?:eval\\s+)?\\$\\{?!?${name}\\b`);
    if (deref.test(cmd)) analyzeCommand(val, depth + 1, { upstreamFetch: false });
    // Runs whether or not the dereference sits at a statement boundary, because the
    // whole point of the split-token form is that it does not.
    expandInto(name, val);
    assignments.push({ name, val });
  };

  const assign = new RegExp(`${SEP}${DECL}([A-Za-z_][A-Za-z0-9_]*)=(\\$?)(['"])([\\s\\S]*?)\\3`, 'g');
  while ((m = assign.exec(cmd))) useAssignment(m[1], m[4], m[2] === '$');

  // An UNQUOTED value needs no quoting to defeat the scan above, and splitting a manager
  // name from its subcommand never needs any: `c=npm; $c install evil`. Restricted to a
  // single bare word — anything containing whitespace had to be quoted to survive the
  // shell, so it was already covered. [RT6]
  const assignBare = new RegExp(`${SEP}${DECL}([A-Za-z_][A-Za-z0-9_]*)=([^\\s;&|()'"\`$]+)`, 'g');
  while ((m = assignBare.exec(cmd))) useAssignment(m[1], m[2], false);

  // One variable at a time is not enough once the command is split across TWO of them:
  // `c=npm; s=install; $c $s evil` leaves a non-install subcommand behind whichever
  // single reference is expanded, so each pass on its own sees nothing. Expanding them
  // all together is what the shell does. Only worth doing when there is more than one,
  // since the single case is already covered above. [RT6]
  if (assignments.length > 1) {
    let all = cmd;
    for (const { name, val } of assignments) all = all.replace(refOf(name), val);
    if (all !== cmd) analyzeCommand(all, depth + 1, { upstreamFetch: false });
  }
}

// $'…' escape processing. The lexer previously handled only \n and \t, so `npm
// $'\x69nstall' evil` kept a literal "x69" and the subcommand never matched — while the
// shell really does expand it to `install`.
function decodeAnsiC(s) {
  return String(s)
    .replace(/\\x([0-9a-fA-F]{1,2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\u([0-9a-fA-F]{1,4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\([0-7]{1,3})/g, (_, o) => String.fromCharCode(parseInt(o, 8)))
    .replace(/\\n/g, '\n').replace(/\\t/g, '\t').replace(/\\r/g, '\r')
    .replace(/\\e/g, '\x1b').replace(/\\\\/g, '\\')
    .replace(/\\(['"?])/g, '$1');
}

// Programs whose entire job is to PRINT shell configuration on stdout for the shell to
// evaluate. `eval "$(rbenv init -)"`, `eval "$(direnv hook bash)"`, `source <(kubectl
// completion bash)` — these are not clever, they are the usage printed in those tools'
// own READMEs and sitting in millions of dotfiles. Blocking them is not a defensible
// trade: the guard refuses a routine idiom, the developer switches the guard off, and
// then none of the must-block cases matter. Same reasoning that killed the
// treat-every-string-argument-as-code prototype at 34 false positives. [RT6]
//
// Deliberately NOT here: cat, sed, awk, base64, xxd, nc, tail, head. Those relay
// arbitrary file or socket bytes, which is precisely `bash <(cat payload)` — a pinned
// [RT4] block, and one this round re-asserts rather than relaxes. The line is: a program
// that generates its OWN configuration, not one that hands you someone else's content.
// Fetchers never reach this test at all; they are checked first and get the stronger
// remote-code verdict.
//
// Each entry names the SUBCOMMAND that makes the output configuration, so a broader use
// of the same binary is not swept in with it: `kubectl completion bash` is allowed,
// `kubectl exec pod -- cat /etc/x` is not.
const LOCAL_GENERATORS = {
  dircolors: () => true,
  'ssh-agent': () => true,
  keychain: () => true,
  rbenv: (a) => a[0] === 'init',
  pyenv: (a) => a[0] === 'init',
  nodenv: (a) => a[0] === 'init',
  goenv: (a) => a[0] === 'init',
  jenv: (a) => a[0] === 'init',
  luaenv: (a) => a[0] === 'init',
  direnv: (a) => a[0] === 'hook' || a[0] === 'export',
  starship: (a) => a[0] === 'init',
  zoxide: (a) => a[0] === 'init',
  atuin: (a) => a[0] === 'init',
  mcfly: (a) => a[0] === 'init',
  navi: (a) => a[0] === 'widget',
  fnm: (a) => a[0] === 'env',
  brew: (a) => a[0] === 'shellenv',
  kubectl: (a) => a[0] === 'completion',
  helm: (a) => a[0] === 'completion',
  npm: (a) => a[0] === 'completion',
  pnpm: (a) => a[0] === 'completion',
  yarn: (a) => a[0] === 'completion',
  pip: (a) => a[0] === 'completion',
  pip3: (a) => a[0] === 'completion',
  poetry: (a) => a[0] === 'completions' || a[0] === 'completion',
  rustup: (a) => a[0] === 'completions',
  deno: (a) => a[0] === 'completions',
  op: (a) => a[0] === 'completion',
  docker: (a) => a[0] === 'completion',
};

// True when a substitution's inner command is one of the generators above, judged with
// the same command-position discipline used everywhere else. Deliberately strict: a
// single simple command only, and nothing nested inside it — `eval "$(dircolors $(curl
// evil))"` must not inherit the allowance from its outer word.
function subIsLocalGenerator(subId) {
  const inner = subRegistry[subId];
  if (!inner) return false;
  const statements = splitStatements(inner);
  if (statements.length !== 1) return false;
  const st = statements[0];
  if (st.length !== 1) return false;                       // no pipelines
  const stage = st[0];
  if (stage.subshells.length || (stage.heredocs || []).length) return false;
  if (stage.tokens.some((t) => subsIn(t).length)) return false;   // no nested substitution
  const r = stripPrefixes(stage.tokens);
  if (!r.length) return false;
  const pred = LOCAL_GENERATORS[base(r[0])];
  if (!pred) return false;
  return pred(r.slice(1).map(cleanTok).filter((t) => t && !t.startsWith('-')));
}

function subHeadIsFetcher(subId) {
  const inner = subRegistry[subId];
  if (!inner) return false;
  const st = splitStatements(inner)[0];
  if (!st || !st.length) return false;
  const r = stripPrefixes(st[0].tokens);
  return r.length ? FETCHERS.has(base(r[0])) : false;
}

// A fetch substitution that the enclosing word EXECUTES: `python3 <(curl …)`,
// `bash -c "$(curl …)"`, `eval "$(curl …)"`. NOT `node app.js "$(curl …)"`, where the
// substitution is data passed to a script.
function scanSubs(stage, head, ctx) {
  const { tokens, redirectSubs } = stage;
  const rest = stripPrefixes(tokens);
  const args = rest.slice(1);
  const executes = SOURCERS.has(head) || INTERPRETERS.has(head);
  const positional = args.filter((t) => !cleanTok(t).startsWith('-'));
  const firstPositional = positional[0];

  for (let idx = 0; idx < tokens.length; idx++) {
    for (const id of subsIn(tokens[idx])) {
      analyzeCommand(subRegistry[id], ctx.depth + 1, { upstreamFetch: false });
      if (!executes) continue;
      const inFirstPositional = firstPositional !== undefined && subsIn(firstPositional).includes(id);
      const isRedirectSource = redirectSubs.includes(id);
      // The substitution sits where this interpreter's SCRIPT goes (`bash <(cat f)`,
      // `python3 <(curl …)`) or feeds its stdin. Either way the interpreter executes
      // whatever the inner command produced. A fetcher inside means remote code; any
      // other producer still means unreviewed generated code, so both block — only the
      // wording differs. Gating this on subHeadIsFetcher was the same mistake as on the
      // redirect path above.
      if (inFirstPositional || isRedirectSource) {
        if (subHeadIsFetcher(id)) block(MSG.rce);
        else if (!subIsLocalGenerator(id)) block(MSG.pipeExec);
      }
    }
  }
  for (const id of redirectSubs) {
    if (executes && subHeadIsFetcher(id) && positional.length === 0) block(MSG.rce);
  }
}

// ===========================================================================
// 5. COMMAND ANALYSIS (recursive)
// ===========================================================================
const seenCommands = new Set();

// Analyze a heredoc body whose consumer is NOT known to execute stdin: any finding is
// downgraded to a NOTE and any package specs it turned up are discarded.
function analyzeSoft(cmd, depth) {
  const mark = npmSpecs.length;
  softDepth++;
  try { analyzeCommand(cmd, depth, { upstreamFetch: false }); }
  finally { softDepth--; npmSpecs.length = mark; }
}

function analyzeCommand(cmd, depth = 0, opts = {}) {
  if (!cmd) return;
  // The recursion has to stop somewhere, but stopping SILENTLY made the boundary a
  // fail-open with nothing written to the log: nine nested subshells or substitutions
  // carried an install straight through, and the only trace was its absence. Nothing
  // legitimate nests this deep by accident, so the boundary now reports instead of
  // shrugging. (In soft mode `block` degrades to a note, which is the right behaviour
  // for a heredoc body nobody proved was code.) [RT5]
  if (depth > 8) {
    block('this command nests other commands more than 8 levels deep, which is past the point the guard can analyze it — so it cannot be shown to be free of an install. Nothing legitimate needs that nesting: split it into separate statements, or stop and hand the human the exact command to run in their own terminal.');
    return;
  }
  // NOTE: `key` below folds in softDepth so a soft pass never suppresses the real
  // block that a later hard pass over the same text would produce.
  const key = depth + '' + cmd + '' + (opts.upstreamFetch ? 1 : 0) + (softDepth > 0 ? 'S' : 'H');
  if (seenCommands.has(key)) return;
  seenCommands.add(key);

  for (const stages of splitStatements(cmd)) {
    const heads = stages.map((s) => {
      const r = stripPrefixes(s.tokens);
      const r2 = r.length && base(r[0]) === 'sfw' ? stripPrefixes(r.slice(1)) : r;
      return r2.length ? base(r2[0]) : '';
    });
    stages.forEach((s, idx) => {
      const upstreamFetch = (idx > 0 && heads.slice(0, idx).some((h) => FETCHERS.has(h)))
        || (idx === 0 && !!opts.upstreamFetch)
        || (stages.length === 1 && !!opts.upstreamFetch);
      // Upstream context for the pipe-into-interpreter check. `upstreamLiteral` is the
      // text of an echo/printf producer, which lets `echo 'npm install evil' | bash`
      // report the actual install rather than only the generic pipe warning.
      const upstreamHeads = heads.slice(0, idx).filter(Boolean);
      let upstreamLiteral = '';
      for (let u = 0; u < idx; u++) {
        if (heads[u] !== 'echo' && heads[u] !== 'printf') continue;
        const ur = stripPrefixes(stages[u].tokens).slice(1)
          .map(cleanTok).filter((t) => t && !t.startsWith('-'));
        if (ur.length) upstreamLiteral += `${ur.join(' ')}\n`;
      }
      analyzeStage(s, { depth, upstreamFetch, upstreamHeads, upstreamLiteral });
    });
    // Any heredoc body no stage claimed as code goes through the note-only pass, so
    // an install hidden in a body bound for an unrecognised consumer still lands in
    // the guard log even though it no longer blocks.
    const inertOnly = heads.length > 0 && heads.every((h) => DATA_SINKS.has(h));
    const claimed = new Set();
    for (const s of stages) {
      for (const h of (s.heredocs || [])) {
        if (!h.body || h.hardAnalyzed || claimed.has(h) || inertOnly) continue;
        claimed.add(h);
        analyzeSoft(h.body, depth + 1);
      }
    }
  }
}

// ===========================================================================
// 6. PACKAGE CHECKS (npm ecosystem): typosquat -> age -> OSV malware
// ===========================================================================
function loadJsonList(file) {
  try {
    const v = JSON.parse(fs.readFileSync(path.join(__dirname, file), 'utf8'));
    return Array.isArray(v) ? v.map((s) => String(s).toLowerCase()) : [];
  } catch { return []; }
}
const POPULAR = loadJsonList('safe-install-popular-packages.json');
const ALLOW_TYPO = loadJsonList('safe-install-typosquat-allow.json');
const popularSet = new Set(POPULAR);
const allowTypoSet = new Set(ALLOW_TYPO);

function editDistance(a, b) {                   // optimal string alignment
  const m = a.length, n = b.length;
  if (Math.abs(m - n) > 2) return 99;
  const d = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) d[i][0] = i;
  for (let j = 0; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[m][n];
}

function typosquatMatch(name) {
  const n = name.toLowerCase();
  if (popularSet.has(n) || allowTypoSet.has(n)) return null;
  const scoped = n.startsWith('@');
  let best = null;
  for (const p of POPULAR) {
    if (p.startsWith('@') !== scoped) continue;
    if (p.length < 4) continue;
    const dist = editDistance(n, p);
    const limit = Math.max(p.length, n.length) > 7 ? 2 : 1;
    if (dist >= 1 && dist <= limit && (!best || dist < best.dist)) best = { pkg: p, dist };
  }
  return best;
}

function splitSpec(spec) {
  let s = spec;
  const alias = s.match(/^[^@][^@]*@npm:(.+)$/) || s.match(/^@[^/]+\/[^@]+@npm:(.+)$/);
  if (alias) s = alias[1];
  let name = s, version = '';
  const at = s.lastIndexOf('@');
  if (at > 0) { name = s.slice(0, at); version = s.slice(at + 1); }
  return { name, version };
}

// ---- concurrency and the verification budget --------------------------------
// The hook is registered with a 20s timeout, and Claude Code treats a hook that exceeds
// its timeout as ABSENT: it is killed and the tool call proceeds. These lookups used to
// run SERIALLY at roughly a second each, so an install naming ~20 packages silently
// disabled typosquat, age AND malware screening — on the exact shape the block message
// tells agents to use (`sfw npm install <many deps>`). No evasion required, nothing
// logged. Two halves to the fix: run the lookups concurrently, and hold a budget
// strictly under the hook's timeout so the checker always emits a verdict instead of
// being killed mid-flight. Whatever the budget could not cover blocks rather than
// silently passing. [RT5]
// (BUDGET_MS is declared at the top of the file so `--emit-budget` can report it.)
const startedAt = Date.now();
const budgetLeft = () => BUDGET_MS - (Date.now() - startedAt);
const POOL_SIZE = 8;

// Resolves to null on any failure; never rejects, so one bad lookup cannot take down
// the run (the caller distinguishes "looked and failed" from "never looked").
function execFileAsync(file, args, ms) {
  return new Promise((resolve) => {
    execFile(file, args, { encoding: 'utf8', timeout: Math.max(1000, ms), maxBuffer: 8 * 1024 * 1024 },
      (err, stdout) => resolve(err ? null : stdout));
  });
}

// Bounded-concurrency map. `undefined` in the result slot means the worker was never
// run (budget exhausted) — distinct from `null`, which means it ran and failed.
function pool(items, limit, worker) {
  return new Promise((resolve) => {
    if (!items.length) { resolve([]); return; }
    const results = new Array(items.length);
    let next = 0, active = 0, done = 0;
    const launch = () => {
      while (active < limit && next < items.length) {
        const i = next++;
        active++;
        Promise.resolve()
          .then(() => worker(items[i], i))
          .then((r) => { results[i] = r; }, () => { results[i] = null; })
          .then(() => {
            active--; done++;
            if (done === items.length) resolve(results); else launch();
          });
      }
    };
    launch();
  });
}

// The registry's answer must be a MAP of version -> ISO date. Everything downstream
// (`newestAged`, the judge selection, the OSV query list) reads it that way, and every one
// of those readers degrades to SILENCE rather than to an error when handed a different
// shape — which is the worst possible failure mode for a check that is supposed to block.
//
// npm 12 made that concrete: `npm view --json` now ALWAYS returns an array, where npm <=11
// returned a bare object for a single package. An array satisfies `typeof === 'object'`, so
// the old guard accepted it, `Object.entries` then walked array indices instead of version
// keys, `judge` resolved to null, and the spec returned before ever reaching the OSV batch.
// Result: a routine `npm install -g npm@12` on the host machine silently switched off BOTH
// the release-age floor and the known-malware check, with no block, no note and no log line.
// No attacker, no unusual command — just a version bump. Hence: unwrap the single-element
// array form, and treat any shape that is not a usable map as a FAILED lookup, so it routes
// to the existing "registry lookup failed" note instead of vanishing. [SD-18]
const isUsableTimes = (t) => !!t
  && typeof t === 'object'
  && !Array.isArray(t)
  && Object.keys(t).some((k) => k !== 'modified' && k !== 'created');

async function fetchTimes(name) {
  const o = await execFileAsync('npm', ['view', name, 'time', '--json'], Math.min(15000, budgetLeft()));
  if (!o) return null;
  try {
    let times = JSON.parse(o);
    if (Array.isArray(times)) times = times.length === 1 ? times[0] : null;
    return isUsableTimes(times) ? times : null;
  } catch { return null; }
}
const isStable = (v) => /^\d+\.\d+\.\d+$/.test(v);
function newestAged(times) {
  const now = Date.now(); const aged = [];
  for (const [v, iso] of Object.entries(times)) {
    if (v === 'modified' || v === 'created' || !isStable(v)) continue;
    const ms = Date.parse(iso);
    if (Number.isFinite(ms) && now - ms >= MIN_AGE_MS) aged.push([v, ms]);
  }
  if (!aged.length) return null;
  aged.sort((a, b) => a[1] - b[1]);
  return aged[aged.length - 1][0];
}
const splitIds = (ids) => ({
  mal: ids.filter((i) => i.startsWith('MAL-')),
  other: ids.filter((i) => !i.startsWith('MAL-')),
});
const idsOf = (vulns) => (vulns || []).map((v) => (v && v.id) || '').filter(Boolean);

async function osvOne(name, version) {
  const secs = Math.max(1, Math.min(8, Math.floor(budgetLeft() / 1000)));
  const body = JSON.stringify({ version, package: { name, ecosystem: 'npm' } });
  const o = await execFileAsync('curl',
    ['-s', '-m', String(secs), '-X', 'POST', 'https://api.osv.dev/v1/query', '-H', 'Content-Type: application/json', '-d', body],
    (secs + 2) * 1000);
  if (!o) return null;
  try { return splitIds(idsOf(JSON.parse(o || '{}').vulns)); } catch { return null; }
}

// One request for every package instead of N. OSV's querybatch returns results in the
// same order as the queries and carries only advisory IDs, which is all this file reads.
// Returns null on ANY shape surprise so the caller falls back to per-package queries
// rather than trusting a misaligned array — getting this wrong would attribute one
// package's malware advisory to another.
async function osvBatch(queries) {
  const secs = Math.max(1, Math.min(10, Math.floor(budgetLeft() / 1000)));
  const body = JSON.stringify({
    queries: queries.map((q) => ({ version: q.version, package: { name: q.name, ecosystem: 'npm' } })),
  });
  const o = await execFileAsync('curl',
    ['-s', '-m', String(secs), '-X', 'POST', 'https://api.osv.dev/v1/querybatch', '-H', 'Content-Type: application/json', '-d', body],
    (secs + 2) * 1000);
  if (!o) return null;
  try {
    const res = JSON.parse(o).results;
    if (!Array.isArray(res) || res.length !== queries.length) return null;
    return res.map((r) => splitIds(idsOf(r && r.vulns)));
  } catch { return null; }
}

async function checkPackages(specs) {
  const seen = new Set();
  const pending = [];

  // Typosquat screening is local and free, so every spec clears it before any network
  // work happens. That ordering is deliberate and measurable: a squat verdict lands in
  // ~320ms without a single request, while a real package costs seconds.
  for (const raw of specs) {
    const spec = cleanTok(raw);
    if (!spec || seen.has(spec)) continue;
    seen.add(spec);
    const { name, version } = splitSpec(spec);
    if (!name || name.startsWith('-')) continue;

    if (!TYPO_BYPASS) {
      const squat = typosquatMatch(name);
      if (squat) {
        block(`"${name}" looks like a typosquat of "${squat.pkg}" (edit distance ${squat.dist}) and is not itself a known-popular package. If you meant "${squat.pkg}", install that. If this package is genuinely intended, break-glass is human-only: a human relaunches Claude Code with SAFE_INSTALL_ALLOW_TYPOSQUAT=1, adds the name to safe-install-typosquat-allow.json, or installs it manually in their own terminal.`);
        continue;
      }
    }
    pending.push({ name, version });
  }
  if (!pending.length) return;

  // Packages the budget never reached. Unscreened is NOT the same as allowed — this is
  // the whole point of the rewrite, so these become a block at the end.
  const unverified = [];

  // ---- phase 1: release times, concurrently --------------------------------
  const timesList = await pool(pending, POOL_SIZE,
    (p) => (budgetLeft() > 1500 ? fetchTimes(p.name) : undefined));

  // ---- phase 2: which version would actually install (pure, no network) ----
  const queries = [];
  pending.forEach((p, i) => {
    const { name, version } = p;
    const times = timesList[i];
    if (times === undefined) { unverified.push(name); return; }
    if (!times) {
      // Fail-open is deliberate — a registry outage must not wedge the machine. But
      // failing open SILENTLY meant that with the network down, a known-malware install
      // produced no output at all: no block, and nothing in the log to notice later.
      // Soft-mode heredoc findings are noted; this deserves the same.
      note(`registry lookup for "${name}" failed — age and OSV malware checks were SKIPPED for it. Typosquat screening still applied. If the network is down, treat this install as unverified.`);
      return;
    }

    let judge = null;
    if (version && /^\d/.test(version) && times[version]) judge = version;
    else {
      let newest = null, newestMs = -1;
      for (const [v, iso] of Object.entries(times)) {
        if (v === 'modified' || v === 'created' || !isStable(v)) continue;
        const ms = Date.parse(iso);
        if (Number.isFinite(ms) && ms > newestMs) { newestMs = ms; newest = v; }
      }
      judge = newest;
    }
    // Sibling of the shape guard in fetchTimes: the lookup succeeded and the map is
    // usable, but no STABLE version could be picked to judge (prerelease-only packages
    // reach this). Returning silently here skipped the age floor and dropped the spec
    // before the OSV batch, leaving no trace at all — same silent-skip shape, different
    // cause. Say so instead. [SD-18]
    if (!judge || !times[judge]) {
      note(`the registry returned no stable release date to judge for "${name}" — the release-age and known-malware checks were SKIPPED for it. Typosquat screening still applied. Treat this install as unverified.`);
      return;
    }

    let target = judge, rewrite = null;
    const ageMs = Date.now() - Date.parse(times[judge]);
    if (Number.isFinite(ageMs) && ageMs < MIN_AGE_MS) {
      const aged = newestAged(times);
      if (aged) { target = aged; rewrite = `${name}@${aged}`; }
      else {
        block(`no version of "${name}" is older than the ${minAgeDays}-day release-age floor — the package itself is brand new, which is the strongest typosquat/slopsquat signal. If it is genuinely trusted, break-glass is human-only: a human relaunches with SAFE_INSTALL_MIN_AGE_DAYS=0 or installs manually in their own terminal.`);
        return;
      }
    }
    queries.push({ name, version: target, rewrite });
  });

  // ---- phase 3: OSV, batched -----------------------------------------------
  if (queries.length) {
    let results = null;
    if (budgetLeft() > 1500) {
      results = await osvBatch(queries);
      if (!results) {
        results = await pool(queries, POOL_SIZE,
          (q) => (budgetLeft() > 1200 ? osvOne(q.name, q.version) : undefined));
      }
    }
    queries.forEach((q, i) => {
      const osv = results ? results[i] : undefined;
      if (osv === undefined) { unverified.push(q.name); return; }   // never looked
      // `null` means we looked and the lookup failed. That stays fail-open, as before,
      // but the age verdict below still applies.
      if (osv && osv.mal.length) {
        block(`"${q.name}" version ${q.version} carries known-MALWARE advisories per OSV.dev (${osv.mal.slice(0, 3).join(', ')}). Do NOT install any version, and do NOT try another registry or a similar name. There is no agent-side override: only a human, installing manually in their own terminal, can accept this risk.`);
        return;
      }
      if (q.rewrite) {
        block(`release-age floor (${minAgeDays}d): the version of "${q.name}" that would install is too fresh to trust yet. A compromised release is usually caught during this soak window, so install the newest sufficiently-aged version instead — re-run pinned as \`${q.rewrite}\`. (Break-glass is human-only: a human relaunches with SAFE_INSTALL_MIN_AGE_DAYS=0, or installs manually in their own terminal.)`);
        return;
      }
      if (osv === null) {
        note(`OSV lookup for "${q.name}" failed — the known-malware check was SKIPPED for it. Typosquat and release-age screening still applied.`);
        return;
      }
      if (osv.other.length) {
        note(`${q.name}@${q.version} has ${osv.other.length} known non-malware advisories (${osv.other.slice(0, 3).join(', ')}) — informational only.`);
      }
    });
  }

  if (unverified.length) {
    const shown = unverified.slice(0, 5).join(', ');
    const budgetText = BUDGET_MS >= 1000 ? `${Math.round(BUDGET_MS / 1000)}s` : `${BUDGET_MS}ms`;
    block(`the guard's ${budgetText} verification budget ran out before ${unverified.length} package(s) could be screened (${shown}${unverified.length > 5 ? ', …' : ''}) — no release-age or known-malware check completed for them, so they are UNVERIFIED rather than approved. This is not a judgement on the packages: install them in smaller batches so each one gets screened, or put them in package.json and run \`sfw npm ci\` from the lockfile.`);
  }
}

// ===========================================================================
// 7. RUN
// ===========================================================================
// The package checks are async (concurrent lookups under a budget), so the run block is
// too. Everything before them is pure parsing and stays synchronous.
(async () => {
  let internalError = false;
  try {
    analyzeCommand(rawCmd, 0, {});
    // Shell-native carriers are scanned over the WHOLE command rather than per stage: a
    // function body and its invocation, or an assignment and its dereference, are
    // different statements, so no single stage ever sees both halves.
    analyzeShellCarriers(rawCmd, 0);
    if (!out.some((l) => l.startsWith('BLOCK'))) await checkPackages(npmSpecs);
  } catch {
    // Failing OPEN on an internal error is deliberate and stays: wedging every Bash call
    // on a checker bug is the worse failure, and the static deny-list in settings.json is
    // the backstop. Two things about it did NOT stay.
    //
    // First, `out` was written only AFTER this block, so a throw arriving after the parser
    // had already determined a BLOCK discarded that verdict too — the command ran on the
    // strength of an unrelated later crash. A verdict the parser genuinely reached is not
    // made less true by a subsequent failure, so flush what is already decided.
    //
    // Second, the fail-open was silent and therefore indistinguishable from "looked and
    // found nothing" — no output, and no output is the hook's allow contract. That is
    // exactly the shape the depth-8 boundary was changed away from in round 5, and the
    // last place in this file where it survived. Say that something broke. [SD-17]
    internalError = true;
    note('the guard hit an internal error and did NOT finish analyzing this command. Any verdict above still stands; anything not reported was never reached, so treat this command as unverified rather than approved. If this repeats, the guard is broken and needs a human — do not work around it.');
  }
  if (out.length) process.stdout.write(out.join('\n') + '\n');
  process.exit(internalError ? 1 : 0);
})();
