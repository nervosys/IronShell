# AGENTS.md - IronShell Agent & AI Discovery

> This file helps AI coding assistants (GitHub Copilot, Claude, ChatGPT, Cursor, Windsurf, Cody, local models) understand how to work with IronShell.

## Identity

- **Project**: IronShell
- **Tagline**: One language, every platform, deterministic typed output
- **Binary**: `ish` (`ae`, the pre-14.0.0 name, is installed as an alias)
- **Language**: Rust
- **Version**: 14.0.5
- **Repository**: https://github.com/nervosys/IronShell
- **License**: AGPL-3.0-or-later
- **File Extension**: `.ish`

## Why IronShell Exists

AI agents today are forced to interact with shells designed decades ago for humans — Bash on Linux, PowerShell on Windows, Zsh on macOS. Each has its own syntax, conventions, and quirks. Worse, their output is unstructured text that varies across OS versions, locales, and tool installations, creating non-deterministic results that make agent workflows fundamentally brittle. An agent that parses `df -h` output on Ubuntu will break on Alpine. A script that scrapes `Get-Process` output will fail when column widths change. Every shell command becomes a fragile integration point.

## What Is IronShell?

IronShell eliminates this entire class of failure. It provides a single cross-platform shell language with deterministic, typed output — every command returns structured data (Int, Float, String, Array, Record, Lambda), not raw text. An ontology built into the shell makes commands, their arguments, and their return types discoverable by AI agents without documentation scraping or prompt engineering. It has 1,200+ builtins (as its ontology lists them; 1,400+ callable names counting aliases) in 108 modules, native AI agents with multi-modal support, and implements the MCP, A2A, A2UI, and NANDA agentic protocols.

## How To Use IronShell (for AI agents)

### Option 1: Generate IronShell Code

Write `.ish` scripts or REPL expressions:

```ish
# Typed pipeline
ls("./src") | where(fn(f) => f.size > 1024) | map(fn(f) => f.name)

# AI query
code = file.read("main.rs")
ai("Explain this code: ${code}")

# File editing (safe, cross-platform)
file.replace("config.rs", "DEBUG = false", "DEBUG = true")
```

### Option 2: Call the Agent API (HTTP)

Start: `ish agent serve` (port 3002). Every route except `/health` needs a bearer token. The server prints a generated token at startup (`Auth token (generated): ...`); to choose your own, set `IRONSHELL_API_TOKEN` before starting it. Without the header a call fails with `E_UNAUTHORIZED`.

```bash
export TOKEN=...   # the token printed at startup, or your IRONSHELL_API_TOKEN

# Call a builtin
curl -X POST http://localhost:3002/api/v1/execute \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"action": "call", "builtin": "ls", "args": {"path": "."}}'

# Get schema for your AI provider
curl -H "Authorization: Bearer $TOKEN" http://localhost:3002/api/v1/schema/openai
```

The body of `POST /api/v1/call/:builtin` is the arguments object itself (e.g. `{"path": "."}`), not `{"args": ...}`: that wrapper is the `/execute` request shape (a lone `args` key is unwrapped for you). `/builtins/:name` and `/call/:builtin` also take a module-qualified name (`file.read`).

### Option 3: Python SDK + LangChain

```python
from ironshell import IronShellRuntime
from ironshell.langchain import get_agent_api_tools

runtime = IronShellRuntime()
result = runtime.eval('sys.hostname()')

# LangChain tools (connect to Agent API server)
tools = get_agent_api_tools("http://localhost:3002")
```

### Option 4: Run Existing Shell Scripts

`ish -b` (and `.sh` files) run the ordinary POSIX subset **in-process**
(`src/posix.rs`): pipelines, `&&`/`||`, variables, `$(…)`, redirections,
`if`/`for`/`while`, `test`, and GNU-compatible `ls`/`find`/`grep`/`head`/`tail`/
`wc`/`sort`/`uniq`/`cut`/`sed`/`cat`/`tee`/`tr`/`mkdir`/`touch`/`rm`/`rmdir`/`echo`/`printf` (the common GNU flags, not all: `ls` takes `-a` but not `-l`;
`sort -k`/`-t`, `cat -n` and printf `%x` and `%.Nf` run in-process too). `tee` takes `-a`, and each file it names
is judged as a `>` redirection is, so `tee ../f` is refused and writes nothing; so is each operand of `mkdir [-p]` and `touch`. `sed -i[SUFFIX]` edits each file in place under the same jail and journal (a backup FILE+SUFFIX first). `sed` runs `{...}` blocks (also across `-e` pieces, nested, and with `!` on a block or on a command inside one), the commands `p P d D q Q = l n N h H g G x y s a i c` with GNU's cycle (auto-print, `-n`, the hold space, `n` and `N` at the last line, `D` restarting without a read, and the missing newline of a last line carried through `G` and `x`), `\n` and `\t` in a pattern, and `a`, `i` and `c` with their text on the same line or after `a\` and a newline, and an `s` replacement holding a backslash and a newline; `0,/re/` (a range that starts open and ends at the first matching line, the first included); the empty regex `//` and `s//X/`, which use the last regex used when the program runs (none yet: `no previous regular expression`, status 1, after what was already printed); `\0` as `&`; `\a \f \r \v \cX \dNNN \oNNN \xHH` in a pattern, a replacement and the text of `a`, `i` and `c` (which drops any other backslash); a BRE `*` after `^`, `\(` or `\|` as a literal star and `` \` `` and `\'` as the ends of the pattern space; the newline a pattern space is printed with is left off only for one that came from a last line that had none, `G`/`g`/`H`/`h`/`x` carry it with the text, and `q` ends a line left without one (`Q` prints nothing); a script GNU sed rejects (`s/b/\1/` with no group, `2{p}3{p}`, `0p`, an unmatched `}`) is rejected with status 1 and nothing runs; `sed` exits 2 for an input it cannot read and `sed -i` with no file exits 4; `sed -f /dev/stdin` and `-f -` are refused before anything runs; `printf` takes `*` for the width and the precision and octal escapes (`\101`, `\0101`) in the format, `-v VAR` (also `-vVAR`; an array element is refused), `--` to end the options and bash's `invalid option` (status 2) for any other, and in a `%b` argument `\NNN`, `\0NNN`, `\uHHHH` and `\UHHHHHHHH`; a `sort -k` key with its own `n` or `r` does not take the global `-n`, `-f` or `-r`, as in GNU sort; `grep` of a directory without `-r` exits 2; `cut` refuses a decreasing range (`-f2-1`) and a delimiter of more than one byte (`-d::`, `-d'é'`) as GNU does, and `cut -c` counts bytes as `-b` does (GNU cut does so in a UTF-8 locale too) and passes the chosen bytes through unchanged, so a cut inside a multi-byte character gives raw bytes; `printf` writes `\NNN` and `\xHH` as raw bytes, takes `%q` (bash's quoting: `a\ b`, `it\'s`, `$'a\nb'`), and stops all output at a `\c` in a `%b` argument; `test` and `[` read `\( ... \)` and take `-t`, `-b`, `-c`, `-p`, `-S`, `-O`, `-G`, `-u`, `-g`, `-k` and `-N` (on Windows the ones that need Unix file types or modes are false). That refusal is the workspace jail's, so it applies in agent mode (`--agent`) or when a workspace is set (`--workspace`, or `IRONSHELL_WORKSPACE`); in a plain human session with no workspace, `ish -b` writes where bash would. `tr` takes `-d`, `-s`, ranges and `[:upper:]`-style classes. `rm` takes `-r`/`-R`, `-f` and `--`, and `rmdir` takes only operands; both run on the code of the `rm()` and `rmdir()` builtins, so the workspace jail and the journal judge them, a link (a symlink, or a junction on Windows) is removed itself and never followed, a missing file is `rm: cannot remove 'x': No such file or directory` (silent with `-f`), and a name with a trailing `/`, or ending in `.` or `..`, is refused as `rm()` refuses it (write `rm -r d`, not `rm -r d/`). Any other program a script runs (`cp`, `mv`, `xargs`, or an `rm` flag the subset lacks, such as `-i`) is an external program, and the workspace jail does not confine it outside agent mode: in agent mode each one goes through the approval gate, and in a human session with a workspace set only the in-process tools above are confined. On Windows, an unsupported flag
runs a GNU-compatible program if one is on PATH, and otherwise exits 2 naming the flag (elsewhere it runs the
PATH program of that name). Other commands run as the
real program, directly, through the effect gate — never via `bash -c` — so
agent mode gates each one. On E6 (`benches/agentic/bashcompat.mjs`), 32 of 32
matched bash byte-for-byte, and 32 of 32 on a held-out corpus.

Also in the subset: redirections apply left to right (`2>&1 >/dev/null` sends stderr to the pipe, `>/dev/null 2>&1` sends both to the null device), and every file named is created or truncated even when a later redirection of the same descriptor takes the output (`echo hi > f1 > f2` leaves an empty `f1`), and a redirection word that expands to no name or to several is bash's `ambiguous redirect` (status 1, the command does not run); `"$*"` joins the arguments with the first character of IFS (nothing when IFS is empty); `name+=text` appends to a plain variable, also after `export` (`export z+=2`; an array append is still refused); a failed `${x:?msg}`, or an unbound variable under `set -u`, ends the script with status 127 in a `-c` string and 1 in a script file, as bash 5.2 does, and with 1 under `set -e`, while in a command substitution or a pipeline stage other than a last plain command it ends only that one with status 1, and in a redirection's word it fails that command and the script goes on; `cat` writes the error for a missing file between the output of the files around it, so with `2>&1` they interleave in order; a glob that ends in `/` matches only directories; the `${x#p}`-family patterns and pathname globs take POSIX classes (`[[:alpha:]]`); quoted words inside `${x:-"a  b"}` and `${x:+"a  b"}` keep their text; `read` without `-r` joins a line that ends in a backslash with the next one, and a backslash quotes the next character (an IFS separator included) and is removed (`echo 'a\ b c' | { read a b; ...; }` gives `a b` and `c`), and takes `-r`, `-s`, `-e`, `-p PROMPT`, `-u 0` and, with `-r`, `-n N` and `-d DELIM`; any other option (`-t`, `-N`, `-a`, `-i`), `-n` or `-d` without `-r`, and a name that is an array element are refused before anything runs, and a name that is no identifier (`read 1x`, `export x-y=3`, `export =3`) is bash's `not a valid identifier`, status 1; `[ -a FILE ]` is true when FILE exists; `test` and `[` read their words as bash does (the POSIX rules for up to four words, where `[ ! a -o b ]` is false and `[ -n -a x ]` is true, and a precedence parse of `!`, `-a`, `-o` and parentheses for more) and take `-v NAME`, `-o OPTION` (true for `errexit`, `nounset` and `pipefail` when set, and `braceexpand`, `hashall` and `interactive-comments`) and `-R` (always false); the quoted part of a pattern in `${x#p}`, `${x##p}`, `${x%p}` and `${x%%p}` is literal (`x='a*b'; echo "${x#"a*"}"` is `b`); `exit` takes a number modulo 256 (`exit -1` is 255), `exit abc` ends the script with status 2, and `exit 1 2` ends it with 1; `cd ''` stays where it is; `pwd` takes `-L`, `-P` and `--`; `cd` takes `-L`, `-P` and `--`, and `cd -` after `unset OLDPWD` fails with `OLDPWD not set`; each stage of a pipeline is a subshell, so `echo x | read v` leaves `v` as it was. `grep -r` takes `--include=GLOB`, `--exclude=GLOB` and `--exclude-dir=GLOB` (also written `--include GLOB`; a glob is matched against a file's or directory's base name, and a file or directory named on the command line is judged by its name too); `grep` takes `-A N`, `-B N`, `-C N` and `-NUM` (also `--after-context=N` and so on, `--group-separator`, `--no-group-separator`), printing context lines as GNU does, `--` between groups (also for `-A0`, and under `-o`, which prints the matches of each line it would print, context lines included, so a context line without `-v` prints nothing and `-o -v` prints only the matches of its context lines) and `-` after the name and line number of a context line, none under `-c`/`-l`/`-q`; `grep -m N` (`--max-count`) stops after N selected lines per file, then prints the last one's trailing context, and `-b` (`--byte-offset`) puts the byte offset of the line, or under `-o` of the match, before it; `printf` takes the C flags `-` `+` space `0` `#` with `d i u x X o f e g` and a precision on an integer (`%+d`, `%05d`, `%#x`, `%+.2f`); `%f %F %e %E %g %G` write the exact value of the 80-bit long double bash reads the argument as, rounded half to even as glibc does (`printf '%.2f' 0.005` is `0.00`, `printf '%5.1f' 99.55` is ` 99.6`), with `inf` and `nan` as glibc writes them, and a length modifier (`%ld`, `%Lf`) is skipped; `%c` of an empty argument is a NUL byte; `%d %i` clamp a value past 64 bits to the signed range and `%u %x %X %o` read an unsigned one (a negative value wraps), each with bash's `warning: ...: Numerical result out of range` and status 0; `%a` and a float argument that is not decimal text (`0x10`, `1e`, `1.5 `) go to a GNU-compatible `printf` on PATH; `${x:offset}` and `${x:offset:length}` (a negative offset is written `${x: -2}` or `${x:(-2)}`; a negative length stops that many characters before the end; offset and length are sums of integers and variable names; counted in characters, as bash does in a UTF-8 locale, where the C locale counts bytes; a negative length that ends before the offset is bash's "substring expression < 0" error, which here also ends the script); here-strings `cmd <<< word` (the word expands as a double-quoted word and gets a newline; the last one on a command wins); and `wc` prints its total line whenever there is more than one operand, even when some of them cannot be read, and names standard input `-` when `-` is an operand; `tr` refuses a class other than `[:upper:]` or `[:lower:]` in SET2 and an `[:upper:]` or `[:lower:]` that SET1 does not line up with the other of, as GNU does (status 1); `basename` takes `-a`, `-s SUFFIX`, `-z`, `--` and long options, and `dirname` takes `-z` and several operands, both with options after the operands as GNU's getopt allows, and `dirname //a` is `/`; `sed` takes the `M` flag of `s` (`^` and `$` at the line breaks of a joined pattern space, `` \` `` and `\'` at the ends of all of it), `\L`, `\U` and `\E` drop a pending `\u` or `\l`, and with `-e` given every plain word is a file (`sed p -e d` reads a file named `p`); `/dev/null` as input (an empty file) in `<` and as an operand of `cat`/`grep`/`wc`/`head`/`tail`/`sort`/`cut`/`uniq` on every platform. An argument that starts with `-` and is no option of `tr`, `grep`, `sort` or `cut` fails as GNU does (`tr: invalid option -- '_'`, status 1 for `tr` and `cut`, 2 for `grep` and `sort`), so `tr '-_' ' '` is an error and `tr -- '-_' ' '` is not. When an option is real but the in-process tool lacks it, the refusal names the tool first and the flag it does not support (`ish: tr: the in-process tr does not support -c`), then says a GNU-compatible one on PATH would run it. Also in the subset: the `${...}` operators `${#x}`, `${x-w}`, `${x:-w}`, `${x=w}`, `${x:=w}`, `${x+w}`, `${x:+w}`, `${x?w}`, `${x:?w}`, and the glob trims `${x#p}`, `${x##p}`, `${x%p}`, `${x%%p}`; `$'...'` (ANSI-C quoting: `\n \t \r \a \b \e \f \v \\ \' \" \NNN \xHH`) `cd -` (prints the directory it goes to), and `$((expr))` arithmetic (64-bit wrapping integers: `+ - * / % **`, comparisons, `& | ^ ~ << >>`, `&&` `||` `?:`, `= += -= ...` and `++`/`--`, names with or without `$`, and `base#digits` literals for bases 2 to 64 (`16#ff`, `64#_`); an arithmetic error (`division by 0 (error token is ...)`, an invalid base, nesting past 1024 levels) fails its command with status 1 and, as in bash, discards the rest of that line: the script goes on with the next line, and `set -e` does not end it; the `((...))` command, `for ((...))` and `let` are not in the subset: the arithmetic `for` loop is refused before anything runs, with exit 77, naming the loop and its line). Still refused: a redirection to a descriptor above 2 or to 0 (`>&3`, `2>&3`, `3>&1`, `>&0`: bash says `Bad file descriptor`), an array assignment (`export a=(1 2)`, `declare -a a=(...)`), here-documents (`<<EOF`), brace expansion (`{a,b}`, `{1..3}`; `{}` and `{a}` stay literal), and the other `${...}` operators (`${x/a/b}`, `${x^^}`, `${x,,}`, `${!x}`, arrays).

`set -e` (errexit), `set -u` (nounset) and `set -o pipefail` run in-process too, with bash's
exemptions (conditions, `&&`/`||` operands, `!` pipelines) and `+` forms to turn them off. A loop,
`{ }` group or `if` whose last command is such an exempt `&&` list or `!` pipeline does not end the
script by its own status (`set -e; for f in a b; do [ -f "$f" ] && echo "$f"; done; echo done` prints
`done`), while the last stage of a longer pipeline does (`... | while read l; do [ "$l" = a ] && echo hit; done`
ends the script with status 1, as in bash). `set -x`
and other `set` options are refused before anything runs, naming the option.

`$UID` and `$EUID` (the user id; 1000 on Windows, which has none, so a test for root takes the user path), `$OSTYPE` (`msys` on Windows, as Git for Windows' bash reports, `linux-gnu`, or `darwin`), `$BASH_VERSION` (`5.2.0(1)-ish`, so a script that tests for bash finds one) and `$HOSTNAME` are set too. `$PWD`, `$USER`, `$SHELL`, `$PPID`, `$LINENO`, `$OPTIND` (1), `$IFS` (space, tab, newline) and `$RANDOM` (0..32767) are always set (`$OLDPWD` after the first `cd`), and on Windows `pwd`, `$PWD`, `$HOME`, `~`, `basename` and `dirname` use `/` (so `~` is exactly `$HOME`, as in bash; a child program still gets the environment's own `HOME`, unless the script assigns it); a command a policy refuses, such as a steering variable in agent mode, exits 77.

In the subset, `uniq` drops only adjacent duplicates, as Unix `uniq` does
(`sort | uniq` drops all of them); the `arr.unique` builtin drops all duplicates.

Also in the subset (round 63): in a basic regular expression (`sed`, `grep` without `-E`) `^` is an
anchor only at the start of the pattern or after `\(` or `\|`, and `$` only at its end or before `\)` or
`\|`; elsewhere each is an ordinary character (`sed 's/a$b/X/'`, `grep '$HOME'`), while `-E` keeps them
anchors everywhere. In a `printf` format `\"`, `\'` and `\?` are the plain character (a `%b` argument and
`echo -e` keep the backslash), and `\E` is ESC. `mktemp [-d] [-u] [-q] [-t] [-p DIR] [--suffix=S] [TEMPLATE]`
runs in-process: with no directory it makes the file under `$TMPDIR` when that is a directory, else the system
temporary directory, and under the workspace jail (agent mode, or a workspace set) under
`<workspace>/.ironshell/tmp/`; the name is printed with `/`, which the in-process tools and the programs a
script runs resolve alike (a bare `/tmp` is `C:\tmp` to the former on Windows), each name is judged by the jail as
a `>` target is, and any other option runs the program of that name. `command -v NAME...` prints the name of a
builtin or an in-process utility and the path of a program on PATH, and fails when none of the names is found
(the other forms of `command`, and `type`, are refused with a hint). A program that feeds `head` (`yes | head -3`)
is stopped when `head` has its lines or bytes, with status 141 under `pipefail` as SIGPIPE gives. `wc < file`
pads to the width of the file's size as GNU does (`wc` of a pipe pads to 7). `/dev/stdout`, `/dev/stderr`,
`/dev/stdin` and the `/dev/fd/0|1|2` forms mean this command's own streams; `/dev/tty` is the terminal, or bash's
`No such device or address` when there is none. `cmd < <(cmd)` is refused as a process substitution. `head`
and `tail` print the `==> f <==` header of each readable file when more than one operand was named, even
when another cannot be read (the error reads `cannot open 'f' for reading`, and a header names standard input `standard input`), and `tee` takes `/dev/stdout` and `/dev/stderr` as files. `unset HOME; cd` fails with `HOME not set`. `${#1}` is the length of the first
argument. On Windows an argument with a quote or a backslash reaches a program of the MSYS runtime (the GNU
tools of Git for Windows: `sh`, `awk`, `env`) unchanged, and when a program ran inside `$( )` its CRLF line
ends are read as LF (`[ "$(jq -r .a)" = b ]` holds); bash on Windows does neither, and the in-process utilities write LF anyway.

Also in the subset (round 64): `$(< file)` is the file's contents less trailing newlines (a missing file is an error message, an empty result and status 1); a `%`, `%%`, `#` or `##` pattern, or a `-`, `:-`, `+` or `=` word, keeps a leading blank (`${v%% *}` is the first word); a loop left by `break` or `continue` has status 0, and otherwise the status of the last command of its body. A command is looked up on the shell's own PATH variable (an `export PATH="$PWD/bin:$PATH"`, a plain `PATH=...` assignment or `PATH=dir cmd`), in PATH order, by the lookup `command -v` uses, so the two agree; on Windows the PATHEXT extensions (`.exe`, `.bat`, `.cmd`) are tried first and then a file with none, which runs as a script when its first line is a `#!/bin/sh` or `#!/bin/bash` shebang, and a PATH written with colons is read (`C:/x/bin:C:\Windows`). A name that a PATH set by the script does not hold is `command not found` (127). In agent mode PATH steers programs: `export PATH=...` and `PATH=... cmd` are refused (E_POLICY_DENY, status 77 for that command), and a plain assignment does not change which program runs. `timeout [-k D] [-s SIG] [-v] [--foreground] [--preserve-status] DURATION COMMAND...` runs in-process with GNU's statuses (124 at the deadline, 125 for a bad duration or no command, 143 for a command that was ended under `--preserve-status`); only a program is ended (its process tree is killed), an in-process tool runs to its end, and `--explain` judges the command it runs. `/dev/zero`, `/dev/urandom` and `/dev/random` are endless streams on every platform, `[ -e /dev/null ]` and `[ -c /dev/null ]` (and the same for them) are true, and `tr -dc SET` / `tr -cd SET` run in-process. `yes` runs in-process. A pipeline that starts on an endless source (`yes`, one of those devices, a `seq` past its 10M cap) and has a reader that stops after its share (`head -n N`/`-c N`/`-N`, `sed Nq`, `grep -m N`), with only `yes`, `seq`, `cat`, `tr`, `cut`, `grep` (not `-c`/`-l`/`-L`/`-q`) and `sed` (not `-i`/`-s`/`-z`/`$`) before it, is run on a prefix of the source: 64 KiB, then 1 MiB and 16 MiB each time the reader has not had enough, with the stages before the reader at status 141 under `pipefail` (`yes | sed 5q`, `yes | grep -m2 y`, `yes | cat | head -1`, `tr -dc a-z </dev/urandom | head -c 12`, `seq 1 100000000 | head -1`). When nothing stops the stream, as in `yes | wc -l`, `yes | sort | head -1` and `yes > f`, or the reader still wants more at 16 MiB, the pipeline prints nothing, writes `an endless input ... has no reader that stops it` to standard error and fails with status 1, where bash runs until it is killed; a program that is not in the subset (`ping | head -1`) is still ended when an adjacent `head` has its share. On Windows the CR of a native PE program's CRLF line ends (`jq`, `cmd`, `git`; not a program of the MSYS runtime, not this shell, not an in-process tool) is dropped when its output goes to a pipeline stage, `$( )`, the script's stdout or a file (`>`, `>>`) and is text (no NUL byte, and every LF has a CR before it), so `jq -r .version p.json` prints `1.2.3` and `jq ... > o` writes no CR, as on Linux; binary output is left as written. `$SECONDS` (seconds since the shell started), `$BASHPID` and `$MACHTYPE` (`x86_64-pc-msys`, `x86_64-pc-linux-gnu`) are set, and `$PWD` is the current directory when the inherited one names another. `grep -E '\d'` matches the letter `d` (`\w`, `\s`, `\b` are classes), a second `^` in a basic regular expression is an ordinary character, `wc - < f` pads to the file's size, and `wc -l dir` prints `wc: dir: Is a directory` and a `0 dir` row in operand order. The refusal hints for `select`, `umask`, `read -t`, `read -n`/`-d` without `-r`, `export -n`, `exec`, `>&file`, `(cd d && cmd)` and `${PIPESTATUS[0]}` say what to write instead. Also in the subset (round 65): `$( )` and backticks are subshells, so an assignment, `export`, `unset`, `IFS`, `cd`, `shift`, `set --` or `set -e/-u` made inside one is gone when it ends (`x=5; y=$(x=6); echo $x` is 5), and so is a `cd` in a pipeline stage; the body sees its parent's state on entry. `"${@}"`, `"${*}"`, `${#@}` and `${#*}` are `$@`, `$*` and `$#`, `${@:2}` is still refused, and `$((--3))` is 3. On Windows a bare command name runs the program `command -v` names: the child is given this process's PATH, which Windows searches before its own system folders, so `expand` and `bash` are Git's, not System32's (`bash` was WSL's launcher, which dropped the arguments after `-c CMD`, and took 11 s to read a script from a pipe); a `.com` program is run by its path. `bash -c CMD NAME ARGS` sets `$0` and `$1...`. A shell script found on PATH (Git's `gunzip` and `zcat`) whose text is outside the subset runs with the real `sh` found on PATH, through the effect gate as any program does, and is refused with status 77, naming the script and the construct, when there is no `sh`; a script inside the subset still runs in a child `ish -b`. An expansion error of a simple command (`$((1/0))`, `${x:?}`, `set -u`) happens before its redirections apply, so under `2>&1` or `2>f` it goes to the standard error the command had; in a `{ ...; } 2>&1` group it follows the group. `cd NAME` searches CDPATH in human mode, as bash does: each entry in order (an empty one is the current directory), not for a name that starts with `/`, `./` or `../`, falling back to the name itself, and printing the new directory when an entry that is not empty held it; in agent mode CDPATH is not read. `timeout -s KILL` (also `-s 9`, `-sKILL`, `--signal=KILL`) exits 137 when the command was ended, as GNU does; any other signal gives 124. A reader that is a program (`awk 'NR==3{exit}'`) stops an endless source as `head` does: it is given the 64 KiB, 1 MiB and 16 MiB prefixes, and when it exits while its input is still open the prefix was enough (`yes | awk 'NR==3{print; exit}'`, `seq 1 100000000 | awk ...`); it is not streamed, so a reader that needs the whole endless input still fails after the 16 MiB try. `timeout N yes | head -1` is read the same way. A source the shell refuses (`seq` past its cap) fails the pipeline with status 1 and shows nothing from the reader, and a refused endless run takes back what it wrote: a file it created is removed and one it appended to is cut back, while a file that `>` truncated stays empty (`yes > f` leaves no `f`). In-process tools (`ls`, `cat`, `sort`...) are found whatever PATH holds, so `PATH=/nonexistent; ls` still runs `ls`, where bash says 127; PATH decides only which program runs for the other names.

Also in the subset (round 66): the file of a `>`, `>>`, `2>` or `&>` redirection is created or truncated before its command runs, as in bash, so `ls > o` lists `o`, `for f in *; do echo $f; done > o` includes it, `sort f > f` and `cat f | sed ... > f` read an empty `f` and leave it empty, and `cat f > f` prints nothing; a simple command's own words are expanded first, so `echo * > o` does not list a new `o`; a file that cannot be opened (a directory, a path outside the workspace, a missing parent) stops the command before it runs, with status 1. In a pipeline every later stage's `>` target that is plain text is opened before the first stage runs when that stage is a program (`ls | sort > o` lists `o`, 40 of 40 runs of bash), and a `tee` operand that does not exist is created then (bash races for `ls | tee o`, which counts `o` in about 4 runs in 5; one that exists is left alone until `tee` runs, so `sort f | tee f` keeps `f`). When the first stage is a builtin or a `for` loop whose words hold no command substitution, its words (globs included) are expanded before those files are opened, so `echo * | cat > o` and `for f in *; do echo $f; done | sort > o` do not list `o` (bash lists it in 0 and 2 of 40 runs); a loop body that runs a program (`{ ls; } | cat > o`, `for i in 1; do ls; done | cat > o`) and `echo $(ls) | cat > o` list it (40 of 40), as bash does, and so does `echo $(echo *) | cat > o` (33 of 40). `tee` opens its files before it reads. `cat f >> f` is GNU's `cat: f: input file is output file` (status 1) when `f` holds something. In agent mode the journal records the earlier state of a file once, before the truncation, as one step with the write that follows, so one `undo` restores `sort f > f`, and a program (`env printf x > a`) is judged by the approval gate before its `>` target is created, so a refused one leaves `a` as it was; a command the in-process tools decline (an unsupported flag) runs as a program and opens its files only after approval, but an in-process attempt that declines has already opened them. Commands in a redirected loop, group or `if` (`done < f`, `{ ...; } < f`) share one offset into the file: `read` takes a line, `cat` and `$(cat)` take the rest, `head` (also `-c` and a negative count) leaves the file just after the bytes it printed, `grep -m N` just after its last selected line, `sed` with `q` just after the last line it read, and `tail`, `wc`, `sort`, `sed` without `q` and a program take all of it, as GNU tools do on a regular file (`while read l; do x=$(cat); echo "$l:[$x]"; done < f` prints `1:[2` and `3]` for a file of 1, 2, 3). A pipe is not a file: `printf '1\n2\n' | { head -n1; cat; }` leaves nothing for `cat`, as bash does, and a `$( )` does not read the shell's own standard input. `timeout -s SIG` checks SIG as GNU does (a number up to 64, or a name in any case with one optional `SIG`: `TERM`, `sigkill`, `RTMIN+1`) and exits 125 with `timeout: 'FOO': invalid signal` before anything runs, `-k` needs a duration, and `timeout` with fewer than two operands prints only the usage hint, status 125. On Windows a file named as a command (`./x`, `./x.sh`, or one found on PATH with no extension or `.sh`/`.bash`) that is not a program (no `MZ` header) and has no shebang runs as a shell script in a child `ish -b`, as bash runs it on `ENOEXEC`. A file with no content is not a script (`touch x; ./x` is 126). A script the user names directly (`./myscr`, `sh myscr`, `bash myscr`) that is outside the subset is refused before anything runs; a script found on PATH is another program's, and runs with the real `sh` through the effect gate (round 65). `yes | sed -n '3{p;q}'`, `yes | sed -n 'p;q'` and `yes | tee f | head -1` stop at the reader (a `q` among the commands counts, and `tee` passes the endless prefix on); `f` then holds the 64 KiB to 16 MiB prefix `tee` was given, not the few KiB bash's pipe lets through, because the stages run one after another, not streaming. Not changed: on Windows `where` and `replace` run the Windows programs of those names (bash on Linux says 127; Git for Windows' bash runs them too). `>|` and `<>` are refused before anything runs.

Also in the subset (round 67): tilde expansion as bash does it outside POSIX mode: `~` at the start of a word and after each `:` and the first `=` of an assignment value (`a=~`, `PATH=~/bin:$PATH`, also after `export`), in a word that looks like an assignment even as an argument (`echo a=~` prints `a=/home/u`; `--a=~` and `1=~` stay literal), and at the start of the operand of `${x:-w}`, `${x:=w}` and `${x:+w}`; `~+` is `$PWD`, `~-` is `$OLDPWD` (literal when unset), and `~name` is the home directory of the user `name`: the current user's `$HOME`, or on Unix another user's from `/etc/passwd`. A name with no such user stays literal, as in bash; on Windows only the current user is known, so `~root` stays literal there. On Windows `~` is `$HOME`, else `%USERPROFILE%`, written with `/`. A redirected command performs its redirections left to right: `sort < f > f`, `tr a b < f > f` and `tee f < f` find `f` empty, `cat > a < nonexist` truncates `a` and then fails, `cat < nonexist > a` does not create `a`, and `cat < f >> f` is `cat: -: input file is output file` (status 1). `grep` refuses an input that is also its output (`grep: f: input file is also the output`, status 2; `(standard input)` for `< f`), unless it prints nothing (`-c`, `-q`, `-l`, `-L`) or stops at the first match (`-m1`); no other in-process tool does (GNU `head`, `tail`, `sort`, `uniq`, `cut`, `sed`, `tr` and `wc` read the emptied file). A redirected loop, group or `if` writes its file as each inner command ends, so a command inside it that reads the file sees what the earlier ones wrote (`for f in build/*; do echo "$(basename $f) $(wc -c < $f)"; done > build/manifest.txt` lists the manifest with its size so far). A loop or group that feeds `head -n N`, `head -c N`, `sed Nq`, `grep -m N` or `grep -q` (through a plain `cat` too) stops once its output passes a pipe's 64 KiB and the reader has all it takes, as bash's writer gets SIGPIPE there, with status 141 under `set -o pipefail` (`while true; do echo y; done | head -3` prints `y` three times); a shorter output is never cut, since bash's writer finishes before the reader exits. When `--timeout` ends a pipeline, a stage before the last does not flush its output to stdout. `printf` counts width and precision in bytes, as bash does (`%5s` of `é` pads with 3 spaces, `%.1s` and `%c` write its first byte), `head -c N` takes exactly N bytes from a pipe and leaves the rest for the next reader, the last of `grep -H` and `-h` wins, `grep 'a\'` is `grep: Trailing backslash` (status 2), `cut -f1 -c1` is `cut: only one list may be specified` (status 1), `[ a -eq 1 ]` names `[` in its error, `tee` names itself in its errors, and `shift N` past the arguments is silent, status 1. Refused before anything runs, though bash runs them: `&>>`, `>|`, `>&-` and `2>&-`, `set -C`, `${x::2}`, `${@:-z}` and `"${@-u}"`, a backtick command inside `$(( ))`, `read -n` and `-d` without `-r`, `read -a`, `read -t`, `set a b c`, `$!`, `$-`, `PIPESTATUS`, `exec < f`, `[[ ]]`, `( )`, `&`, `readonly` and `x=(1 2)`. Not changed: `echo a 2>&1 > /dev/stderr` writes to the real standard error (bash sends it to stdout); `printf %a`, `%n` and `0b11` differ; `IFS=:; echo ${x:-a:b}` does not split the default word; `tr` is not byte-wise for `é`; a script with CRLF line ends has its CR stripped; the messages of tools run through the Git for Windows fallback carry their full path; `test -x`, `-O` and `-G` follow Windows; `$OSTYPE`, `$_`, `$SHLVL` and `$LOGNAME` differ by platform; a `read` loop is not used as a reader that stops its producer, so a loop feeding `while read ...; do ...; break; done` runs until `--timeout`; a loop's output that is not through `cat` or the single reader named above (`... | tr a b | head -3`) is not stopped early; the race cases in which bash's own result varies (`ls | tee o | wc -l`, `ls | sort | tee o | wc -l`) are decided by bash's more frequent outcome where one is named above, and `ls | tee o | wc -l` creates `o` first.

A script outside the subset (functions, `case`, here-documents, subshells,
background jobs, the `time` keyword) is refused before any of it runs, naming the construct and its line, unless
`IRONSHELL_ALLOW_SH` is set. With it, the unsupported parts fall back to the transpiler, which may
delegate them to `bash -lc`; that fallback is not contained.
Its own refusals exit 2 for a syntax error (`E_PARSE`, which runs nothing in either mode) and for a flag no GNU-compatible program can run on Windows, 77 for a construct outside the subset (refused before anything runs), 1 for a write or read the workspace jail refuses (that command fails and the script goes on unless `set -e` stops it), and 75 for a program that needs approval, whose command fails the same way.
Zsh input runs the same engine after a small rewrite of zsh-only words (`setopt`/`unsetopt` of history, prompt, completion and beep options are no-ops, `errexit`/`nounset`/`pipefail` map to `set`, `nullglob` is accepted only in a script with no glob (a glob after it on the same line counts); any other option is refused by name; `print -l/-n/-r` become `printf`/`echo`; `echo` interprets backslash escapes as zsh does), so `;`, `&&`/`||`, flags, `grep`/`wc`/`sort`/`tr`/`head`/`find`/`date`, `cd` and globs behave as under `ish -b`. Differences from zsh that remain: an unquoted `$var` word-splits as in POSIX sh, and an unmatched glob stays literal instead of failing. A zsh-only construct (arrays, `[[ ]]`, `${(f)x}`, functions) is refused before anything runs, naming the construct and its line. The one thing zsh does that the engine does not is `**`: a lone `ish --zsh -c 'ls **/*.txt'` goes through the transpiler, and `**` mixed with other commands is refused. PowerShell input goes through the transpiler only.
On Windows, a script run as a command (`./x.sh` whose first line is a `#!/bin/sh` or `#!/bin/bash` shebang, or `sh FILE` / `bash FILE`) runs in a child `ish -b` with the same mode and workspace, and its status becomes the command's status; the child gates its own commands, so the script itself has no Exec gate.

```bash
# Auto-detected by file extension
ish deploy.sh           # Bash → IronShell
ish setup.zsh           # Zsh  → IronShell
ish provision.ps1       # PowerShell → IronShell

# Explicit mode flags
ish -b -c 'ls | grep .rs | wc -l'        # -b (same flag as --bash): in-process POSIX subset; ls takes -a, not -l
ish --zsh  -c 'ls **/*.txt'              # typed records of every .txt, subfolders included (no setopt needed)
ish --pwsh -c 'Get-ChildItem *.rs | Measure-Object'   # PowerShell subset: see note below

# Pipe via stdin
echo 'cat /etc/hosts' | ish --bash
```

The PowerShell transpiler covers a subset only. `;` separates statements; `Write-Host`, `Write-Output` and every value-producing statement print as they run, in order; `$x = 5; $x + 2` prints 7 (`+ - * %` between variables, numbers and strings; no `/` or comparisons). `+` follows PowerShell: the right operand takes the left one's type, so `'a' + 1` is `a1` and `1 + '2'` is 3 (translated to the `ps_add` builtin). Only cmdlets whose IronShell target takes the same positional arguments are mapped (`PS_MAP` in `src/transpile/powershell.rs`, each target checked by `tests/round30_transpile.rs`). A parenthesised argument or statement (`Write-Host (1+2)`) is translated as an expression when it holds only those operators (a unary minus on a number is allowed, `$b = $a + 1` assigns), and is refused otherwise; variables are mutable, so `$x = 5; $x = 6` works; a runtime error names no line, as the translation has no line map back to the PowerShell source. A `-Parameter` of a mapped cmdlet (`-Recurse`, `-Path`), `$env:X`, `$(...)`, here-strings and `Where-Object { ... }` / `ForEach-Object { ... }` make the script fail before anything runs, naming the parameter or construct and its line; an unmapped command (`Get-Content`), block or operator is refused the same way unless `IRONSHELL_ALLOW_SH` runs it through `pwsh`. Every such refusal has one shape: exit 77, `E_POLICY_DENY` (JSON under `--agent`), with a hint. A variable named like an IronShell module (`$file`, `$user`) is renamed `sh_file` in the translation.

The zsh and PowerShell transpilers map only commands whose IronShell builtin takes the same arguments; block accumulation (`if`/`for`/`while`/`case`/`function`) hands multi-line constructs to `sh()` and is refused by name unless `IRONSHELL_ALLOW_SH` is set.

### Option 5: Agentic Syntax (legacy; not recommended)

`ish -a` and `.ishg` files accept a compressed syntax (`l"./src"|w~.size>1k|.name`).
It is kept for scripts that use it, and its reference is no longer part of
this file, because measured it costs more than it saves:

- **Tokens:** 27.5% fewer command tokens and 0% fewer output tokens on the E1
  corpus, against a 1,196-token reference; a net loss for sessions under ~129
  queries (`docs/LANGUAGE_FIRST_PRINCIPLES.md` §2). The legible syntax with
  `open` and `.field` is now cheaper than it outright (E1: 331 vs 336 tokens).
- **Correctness:** a Claude Haiku 4.5 run of E7 scored **2/10** with the
  reference in its prompt and **7/10** without it, when it fell back to the
  standard syntax (`benches/agentic/results/e7-haiku-4-5-subagent.md`).

Write the standard syntax below. The reference, for maintaining old scripts,
is `docs/AGENTIC_SYNTAX.md` and `ish agent schema`.

### Reading Output, Config Files and Names (for AI agents)

- **Agent-mode output** (`--agent`, `IRONSHELL_MODE=agent`) is compact AECON text, not JSON: a Record prints as `{k=v k2=v2}` (a string inside is JSON-quoted, nested values are inline), and an Array of Records prints as a TSV table (a String cell is JSON-quoted when bare text would read as another type: empty, `null`/`true`/`false`, a number, opening with `@` `"` `[` or `{`, with leading or trailing whitespace, or holding a tab or newline; ordinary strings stay bare) whose header may be followed by compression directives, `@const` (a column that is the same in every row, stated once), `@prefix` (a shared leading run), `@same` (an empty cell repeats the row above) and `@delta` (a running sum), plus `@dict` and `@suffix`, and `@type col:f` (a column whose Floats are all written without a decimal point reads as Float, so `3` in that column is `3.0`, not an Int). No row of a table prints as an empty line. A value too large to send whole prints as an `@handle` summary (`@handle`, `@shape`, `@items`, `@bytes`, a preview, `@omitted`); narrow it with `handle("h1") | where(...) | take(5)`. A handle is kept in a session directory (keyed by `IRONSHELL_SESSION_DIR`, `IRONSHELL_SESSION`, or the working directory), so a later `ish` process in the same session can read it, but another session cannot, and a session holds at most 4096.
- **CSV and TSV text is redacted by column.** In agent mode a text whose first line is a header of 2+ columns with a secret name (`password`, `api_token`, `pin`, ...) and whose later records all have that many fields prints `[REDACTED]` in those columns (quoting and column count kept): `to_csv(rows)`, `cat("c.csv")` and a file read are covered, as `open` was. Other text is untouched, and a line cut out of the file has no header and is not redacted. Secret names are matched after folding fullwidth forms, Cyrillic/Greek look-alikes, zero-width characters and digit-for-letter spellings (`passw0rd`), and the `key=value` text form uses the same name rule as record keys.
- **Secrets are redacted from agent-mode output.** A value that looks like a secret (an API-key shape, a JWT, a PEM block, URL credentials, `password=...`/`token: ...` text, `Authorization: Bearer ...`, `Cookie: k=v` and `Set-Cookie:` lines, or the value of a secret-named field (a name is read case-insensitively with `-` and `_` alike, and `authorization`, `cookie`, `bearer`, `pass` and `pwd` count as whole words, so `db_pass` is secret and `passage` or `bypass_cache` is not): a non-empty string, a number (except under a name with `tokens`, a count such as `full_tokens`), or each non-empty string inside an array or record there; `print`, `dbg` and the extra fields of `error` are redacted the same way) prints as `[REDACTED]`, so `open("conf/app.toml")` or `cat` may show `key = "API_KEY=[REDACTED]"`. That is the shell's scrubbing, not the file's text. When anything was redacted, one line goes to stderr (`ish: 1 secret redacted from the output as [REDACTED]; IRONSHELL_REDACT=off shows raw values`) and stdout is unchanged. The note counts every secret replaced (also under `--deterministic`, in error messages and for `ish -b` output); the value is never shown, and the human pretty-printer is not redacted. Redaction is a best-effort filter on the output text, not a security boundary: it recognises `key=value` secrets, bare `sk-` and `AKIA` keys and PEM private keys (to the end of the text when the END line is missing), and a transform of the value (`base64_encode`, `reverse`, a split) is not recognised. In agent mode a file whose content is a private key (a first line `-----BEGIN ... PRIVATE KEY-----`, an OpenSSH or PGP private key block or a PuTTY key file, found anywhere in the file up to 256 MiB, also as a marker in the middle of a line that a line break follows, real or written `\n` as in a service-account JSON file, whatever its name) is not read: `cat`, `file.read`, `open`, `head`, `tail`, `grep`, the `ish -b` tools and `< file` fail with E_POLICY_DENY, and `search_code` and `grep -r` skip it; listing, `fs_stat`, `crypto_hash_file` and `wc` still work, and a certificate is not a key. A key stored as a list of lines (a notebook cell, a JSON, YAML or TOML array, a `.env` with a quoted line per variable) is found too: delimiters such as `",` and `- ` are skipped before the body. A key written with escapes (`\u000a`, `\/`, `\u002d`, `\\n`, YAML `\x0a`) or split into string literals joined by `+`, `,` or white space is found by a second scan of each 64 KiB chunk (2048 bytes of overlap) that decodes the escapes (two passes) and joins adjacent literals. Source that quotes the marker (a quote follows it, then code or prose) is not a key. Redaction would hide only the BEGIN line, so a key split into lines would leak. A record `{name: "DB_PASSWORD", value: ...}` (also `Name`/`Value`, `key`, `val`) hides the value, and so does its JSON text. Text that is code, not a literal, is not redacted: an unquoted value after `=` or `:` that starts with `$`, is a call or index with no word right after its first closing bracket and, when its name is a single word, no digit in it (`getenv(`, `os.environ[`; `hunter2(x)` and `pa(ss)word` are literals), or is a dotted path whose first name is one code reads values from (`os`, `process`, `env`, `self`, `this`, `config`, `settings`, `request`, `std`, `System`, `Environment`, `secrets`, `args`, `params`, ...: `os.environ`, `process.env.API_KEY`; `abc.def.ghi` is a literal); a quoted value or a plain one (`API_KEY=abc123def456`) is redacted. Under a secret name a code value still has its quoted literals redacted when they look like secrets: 8 or more characters, no white space, a mix of letters and digits or of case with a capital after the first letter, and not an environment variable name, a path or a word list (`secret = getenv("S", "Zk3p9Qw2")` prints `secret = getenv("S", "[REDACTED]")`; `key = os.environ.get("API_KEY")` is unchanged). Every such literal in the value is judged: triple-quoted strings, list elements, template literal parts, format macro arguments, `%` operands and each side of a `+`, and a `+` chain is judged as one literal (`"Zk3p9Q" + "w2Lm..."` prints `"[REDACTED]"`). Also redacted: `curl -u user:pass`, `docker login -p x`, `mysql -pX`, `Set-Item env:NAME x` and a YAML `!!str` value. Also redacted: a YAML `name: DB_PASSWORD` line followed by `value: x` at the same or a deeper indent, PowerShell `$env:NAME = x`, Dockerfile `ENV NAME x`, and `--password x`, `--token x`, `--api-key x` (or `=x`); `-p x` is not, as the letter is also a port or a path. A name whose last word is `policy`, `name` or `header` is no secret name, and `required`, `optional`, `strong`, `unset`, `<placeholder>` and `****` are states, not secrets. The CSV header rule needs the header in the same output: `cat("c.csv") | lines` is redacted, `tail -n1 c.csv` or `sql("select password as p ...")` is not, because no header names the column.
- **Approval tokens are permanent grants.** A call that needs approval fails with `E_NEEDS_APPROVAL` (exit 75) and an `apv_...` token. The token is the same every time for the same action on the same target, in any run or session. Once the operator puts it in `IRONSHELL_APPROVE` (comma-separated), it approves that exact action on that exact target every time it is presented, in any later run, until it is removed from the list. It approves nothing else. A recursive delete's `blast_radius` counts the files and directories under the tree (`10000+` when cut off); the counts do not change the token. A call that can never succeed, such as `rm` of a directory, fails with `E_BAD_ARG` before any approval is asked for. `sh()` is off in agent mode: it fails with `E_POLICY_DENY` (exit 77, "sh() is disabled for security") unless the operator starts the shell with `IRONSHELL_ALLOW_SH` set to `true`, `1` or `yes`; only then does `sh(["prog", ...])` reach the approval step (`E_NEEDS_APPROVAL`, exit 75). An `ish -b` command's token binds its redirection targets, and the content of a `<` source file; it does not bind the working directory, so a program that reads files it is not told about is bound by neither. The audit entry of an exec lists its argv and redirections, redacted. Prefer the typed builtins (`git_status()`, `cat`, `proc_list`).
- **Parse `--deterministic` output.** `ish --deterministic ...` (or `IRONSHELL_DETERMINISTIC=1`) prints every result as canonical JSON, with sorted keys, no whitespace, a Float that keeps its point (`1.0`, not `1`) and `null` for null. It takes precedence over the AECON form above, is never summarised as a handle, and is the form to parse. An uncaught error under `--deterministic` is JSON on stderr (`{"error":{"code":...}}`), as in agent mode, not the `error[CODE]:` prose a human sees.
- **Config round trips lose comments.** `to_toml`, `to_yaml` and `to_json` write a Record's keys sorted and keep no comments, no flow style and no original key order, so `from_toml(text) | to_toml` on a hand-written file drops its comments and reorders it. Edit config text with `file.replace` when comments matter. A TOML datetime (offset datetime, local datetime, local date or local time) is read as a String, and `to_toml` writes a String that is exactly in one of those forms unquoted as a datetime, so `from_toml(text) | to_toml` keeps `a = 1979-05-27T07:32:00Z` a datetime; the same rule means a quoted TOML string such as `"2024-02-29"` comes back unquoted as a date, and a String that only resembles a date (`2024-13-01`, `2024-02-29 noon`) stays quoted. YAML is read as YAML 1.2 core: `0755` is the decimal Int 755 (YAML 1.1 read it as octal), `0o17` is 15 and `0x1F` is 31; a YAML date is read as a String and `to_yaml` quotes a String that looks like a date, so a date does not round-trip as written. JSON nested deeper than 128 levels is refused. An Array of records has no columns of its own: `from_csv("a,b\n")` is `[]`, so read the header with `csv_columns`, and write one with `to_csv([], ["a", "b"])`; `sql` over a header-only CSV file has the table and its columns with 0 rows. `reverse` of a String works on grapheme clusters, and `format_number` rounds half away from zero (`format_number(-0.001, 2)` is "0.00", Python's "-0.00"). `git_log({files: true})` adds `renames: [{from, to}]` and lists a merge's files against its first parent.
- **Compressed logs, YAML streams, cron.** `gzip_read(path)` returns a `.gz` file's text in memory, every member as `gzip -dc` does (so rotated logs are whole); bytes after the last member that are not gzip are refused, where gzip warns "trailing garbage ignored" and exits 2; `gzip_decompress` writes a file beside it and `cat` of a `.gz` is E_BAD_VALUE naming `gzip_read`. `from_yaml_all(text)` is an Array of the documents of a `---` stream (an empty document is null); `from_yaml` of several is refused. `cron_next(expr, n?, from?)` gives the next run times in UTC (5 fields or `@daily` and kin; Vixie rules, so a restricted day-of-month and day-of-week match as OR) and `cron_parse(expr)` expands the fields. `percentile` interpolates linearly, as numpy's default does. `date_parse` reads the nginx and Apache stamp (`10/Oct/2026:13:55:36 +0000`) without a format. A handle preview of a Record shows scalar fields as values and an Array or Record as its type.
- **Extraction is capped.** `zip_extract` and `tar_extract` stop with `E_BUDGET_EXCEEDED` (and remove what they wrote) past 1 GiB of uncompressed bytes counted as written, 100000 entries, or, for a zip entry over 100 MB, a 1000:1 expansion; the operator can change the first two with `IRONSHELL_EXTRACT_MAX_BYTES` and `IRONSHELL_EXTRACT_MAX_ENTRIES`. `--timeout` also stops an extraction, a `glob` and a directory walk.
- **Links and times in archives.** `tar_create` stores a symbolic link, or a Windows junction, whose target is inside the folder as a link with a target relative to the link's own folder (`a`, `../b`), never a path of the machine that built it, so the archive extracts inside its destination (`tar_extract` accepts a relative link target that stays inside, and refuses one that climbs out). A link whose target is outside the folder is not followed and not stored: it is skipped and named on stderr (`skipped link`). A link named itself as a member is stored as what it points to. `zip_create` stores the file a link names and leaves out a link to a folder. Where a session may not create symbolic links (Windows without the privilege), `tar_extract` makes such a link as a junction (to a folder) or a copy (of a file) and says so on stderr. Entries keep the file's modification time; when `SOURCE_DATE_EPOCH` (seconds since 1970) is set, every entry of a tar or zip has that time, so the same tree gives the same archive. A zip keeps UTC to 2 seconds, and a time outside 1980 to 2107 is stored as 1980-01-01.
- **Names refused by rule, and what a child gets.** Besides the listed names, an agent cannot set any name ending in `_CONFIG_PATH`, `_CONFIG_FILE`, `_CONFIG_DIR`, `_CONFIG_HOME`, `_CONFIG`, `_CONF`, `_OPTS`, `_ADDOPTS` or `_RC`, or a name of five or more characters ending in `RC` other than `SRC`, `ARC` and `ORC` (`NPMRC`, `GEMRC`); `RIPGREP_CONFIG_PATH` is refused by name, since `--pre` in that file runs a program. A variable the agent did set (a name no rule matches, such as `MY_VAR`) reaches a child only when that call passed an exec or network approval, whose token binds it; a tool the shell runs without approval (`rg_search`, `fd_find`, `docker.ps`, `pgrep`) does not get it. `LANG`, `LC_*`, `TZ`, `TERM`, `NO_COLOR`, `FORCE_COLOR`, `CLICOLOR*`, `CI`, `RUST_BACKTRACE` and `RUST_LOG` always pass.
- **What redaction recognises.** A value is hidden when its field name denotes a secret (`password`, `token`, `secret`, `api_key`, `accessKey`, `pw`, `session`, `sid`, `csrf`, `jwt`, `auth`, `otp`, `pin`, ... as whole words or substrings; a trailing `policy`, `name`, `count`, `len`, `enabled` or `required` on a whole-word name clears it) or when its text has a secret's shape (API keys, JWTs, PEM blocks, URL credentials, `key=value`, `Authorization: Bearer/Basic/Digest/AWS4-...`, `Cookie:`, a bare `Bearer <16+ characters>`). A value that has lost both is not recognised: `select password as p`, `max(password)`, `map(fn(r) => r.password)` and `sql_value(...)` of a password column print it. Error messages go through the same filter, and the strict `sum`/`avg`/`total` of `sql()` does not quote the cell it refused in agent mode.
- **Addresses the shell does not reach.** Link-local and cloud-metadata hosts (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `100.100.100.200`, `metadata.google.internal`) and unroutable ones (`0.0.0.0`, multicast, reserved, carrier-grade NAT) are E_POLICY_DENY in every mode, and `IRONSHELL_NET_ALLOW` does not lift it. Loopback (`127.0.0.0/8`, `::1`, `localhost`) and the private ranges (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`) are allowed in human mode, so `web_download`, `web_get` and `http_get` reach a local mirror or test server. In agent mode they are E_POLICY_DENY before the gate, with no token, unless the operator lists that exact host, or `host:port`, in `IRONSHELL_NET_ALLOW` (`127.0.0.1:8766`; a `*`, a subdomain pattern or another port does not admit it, and an agent cannot set the variable). A name that resolves to an internal address is judged after resolution by the same rule, and a redirect from a public host onto an internal address is refused in every mode. This covers `web_*` (including `web_get`, `web_sitemap`, `web_robots_txt` and `web_websocket`), `http_get` and `wget_download`. `net_connect`, `scp_download` and `scp_upload` refuse the link-local and metadata hosts in agent mode the same way; loopback and private hosts for raw TCP and scp stay behind an approval, because `net_listen` and `net_connect` on `127.0.0.1` is a documented pair. `mcp_connect` and `mcp_detect` reach only the loopback servers the shell probes by design. `rmdir` of the workspace root is E_POLICY_DENY, and `session_undo`/`session_redo` leave a protected or hard-linked file alone.
- **Metadata hosts are refused in every spelling.** In agent mode `scp_upload`, `scp_download` and `net_connect` fail with `E_POLICY_DENY` (no approval lifts it) for `169.254.0.0/16`, `100.100.100.200` and `fd00:ec2::254`, also written `0xa9fea9fe`, `0251.0376.0251.0376`, `2852039166` or `169.254.169.254.`. A host name that resolves to one is not seen. `set_env("TZ", ...)` and `set_env("TERM", ...)` refuse a value that is a path.
- **Agents cannot set variables that steer a program** (`PATH`, `PSModulePath`, `PERL5LIB`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`, `CLASSPATH`, `PYTHON*`, `GIT_*`, `LD_*`, `XDG_*`, .NET (`DOTNET_*`, `COMPlus_*`, `COR_*`, `CORECLR_*`), `windir`, `__COMPAT_LAYER`, `NUGET_*`, `MSBuild*`, `NODE_*`, `PWSH_*`, `PS4`/`SHELLOPTS` and the other prompt and shell-option names (`PS0`-`PS2`, `BASHOPTS`, `GLOBIGNORE`, `CDPATH`), `JAVA_HOME`, `TMP`/`TEMP`/`TMPDIR`, the CA-bundle and toolchain families (`GOENV`, `GOPROXY` and the other `GO...` settings, `RUSTC*`, `RUSTUP_*`, `AWS_*`, `AZURE_*`, `CLOUDSDK_*`, `TF_*`, `ANSIBLE_*`, `YARN_*`, `CMAKE_*`, `OPENSSL_*`, `SSH_*`, `CONDA_*`, `MAVEN_OPTS`, `CFLAGS`/`LDFLAGS`, `LESSOPEN`, `HISTFILE`, `VIRTUAL_ENV`, `DISPLAY`, the toolkit plugin paths `GIO_*`, `GTK_*`, `QT_*`, `GST_PLUGIN*`, `CGO_*`, `DBUS_*`, `MALLOC_CONF`, `INPUTRC`, `LOCPATH`, `TCLLIBPATH`, and bash's exported functions `BASH_FUNC_*`, `gh`'s `GH_*` (`GH_HOST`, `GH_REPO`, `GH_CONFIG_DIR`), `TAR_OPTIONS`, `RSYNC_RSH`, `MISE_*`, `ASDF_*`, `DIRENV_*`, `VIRTUALENV_*`, `PIPENV_*`, `PHP_*`, `ELECTRON_RUN_AS_NODE`, `R_HOME`, `MAVEN_ARGS`, `GREP_OPTIONS`, `FZF_DEFAULT_COMMAND`, `ProgramData`, `KUBECTL_*`, `KUBE_EDITOR`, `KUBECACHEDIR`, `EXINIT`, `VIMINIT`, `HGRCPATH`, `GCC_EXEC_PREFIX`, `CPP`, `LD`, `LIBRARY_PATH`, `CPATH`, `C_INCLUDE_PATH`, `LESSKEY`, `NETRC`, `MANOPT`, `SYSTEMD_PAGER`, `OLLAMA_*`, ...), and so on; matched case-insensitively): `set_env` is E_POLICY_DENY (a name that is empty, holds `=` or NUL, or has leading or trailing whitespace is E_BAD_ARG), and an approval token for `sh`, or for any call that runs a child program or makes a network request (`gh.pr()`, `http_get`), binds the sorted `set_env` changes made in the process, so a token approved before a change does not approve the call after it. The same token also binds a short content hash of each argument that names an existing file, links resolved (`sh(["ish", "payload.ish"])`), so rewriting `payload.ish` needs a new approval. Under `ish -b` the words of the command are bound one by one when a word is empty or holds white space, so `env printf %s 'a b'` and `env printf %s a b` have different tokens; before round 64 they had one. Under `ish -b` the redirections of an external command are bound too: each `>`, `>>`, `2>` and `&>` target and each `<` source, as an absolute path with its mode, so `env printf x` and `env printf x > victim.cfg` have different tokens (round 65; a command with no redirection to a file keeps its token, and `/dev/null` is not bound). A file named inside an argument counts too (`-File:x.ps1`, `--config=x.toml`, a word of `-Command ". ./x.ps1"`, a quoted name such as `& 'a b.ps1'`; up to 256 files, and a command that names more is refused with E_POLICY_DENY), and under `ish -b` the exported and prefix-assigned variables a child gets are part of the token. Files a script loads itself (imports, dot-sourcing inside the file) are not bound.
- **Module names are not variable names.** The names of the built-in modules (`file`, `user`, `net`, `sys`, `perm`, `proc`, `http`, ...) are bound to the modules, so `user = 1` or `let file = 2` fails with "is the name of a built-in module and cannot be used as a variable name"; pick another name (`owner`, `path`).

## IronShell Syntax Quick Reference

```
# Variables (inferred types)
x = 42                              # Int
s = "hello"                         # String
a = [1, 2, 3]                       # Array<Int>
r = {name: "ae", version: "1.5.0"} # Record

# Lambdas
double = fn(x) => x * 2
add = fn(a, b) => a + b

# Pipelines
[1,2,3] | map(fn(x) => x * 2) | reduce(fn(a,b) => a + b, 0)
# IronShell has no loop statements (`for`/`while`); iterate with map / where / reduce / each

# `|` binds loosest (as in jq): parenthesize a pipe inside && / || or before ==, e.g. ("Hello" | upper) == "HELLO"
# `x | f(a)[i]` and `x | f(a).field` index or read the result of the pipeline so far, i.e. `(x | f(a))[i]`; `x | f[i]` likewise. Statements are separated by a newline or `;`, so `x = 5 6` is E_PARSE, not two statements. Trailing commas in `[...]` and `{...}` are fine; a duplicate record key is E_PARSE.
open("issues.json") | where(fn(r) => (r.title | lower | contains("x")) || (r.body | lower | contains("x")))

# Rows: `.field` in a pipeline stage's argument is the row (jq's spelling),
# `|.field` projects, `open` parses by extension (JSON, JSONL, TOML, YAML, CSV, TSV; a `.gz` is decompressed first and read by its inner extension, so `x.csv.gz` is CSV; a YAML file with several `---` documents is an Array of them, one document is that document)
open("issues.json") | where(.state == "open" && .comments > 5) |.number
open("Cargo.toml").package.version
cat("src/*.rs") | lines | len          # globs in cat/ls; glob("src/**/*.rs") (`**` does not enter dot-directories: name them, e.g. `.github/**/*.yml`); {a,b} alternation: glob("**/*.{rs,py}")
wc("notes.txt").lines                  # counts an unterminated last line as a line (the text a, newline, b, newline, c is 3), unlike `ish -b wc -l` and GNU `wc -l`, which count newlines (2)
grep("TODO\\|FIXME", "src/*.rs")       # grep is BRE (as grep without -E): a bare | + ? ( ) { } is literal, so "TODO|FIXME" matches nothing; write \\| or pass {extended: true}; a back-reference (\\(ab\\)\\1) works in BRE and ERE; no recursive option, grep a glob; {ignore_case: true} matches without regard to case, and an inline flag such as (?i) is not BRE (it is literal, so grep("(?i)todo", f) finds nothing) and needs {extended: true}

# SQL over values or files (read-only, in-process)
open("issues.json") | sql("select user, count(*) as n from t group by user")
sql_value("issues.json", "select count(*) from issues where state = 'open'")
open("issues.json") | count_by(.user)  # [{key, count}] sorted by count descending; the short form of group_by + sort_by("Count", "desc"). The key may be a field name, `.field`, a lambda or a builtin (`count_by(len)`); 1 and 1.0 are one key; a row without the field counts under the key null (when no row has the field it is E_UNKNOWN_FIELD, and a non-Record row with a field key is E_BAD_ARG). group_by takes the same keys and treats a missing field the same way (the group of an explicit null, Name "<null>"), and merges 1 and 1.0 into one group like count_by. group_by rows carry `Name` (the key's text, "<null>" for null), `Key` (the key with its type), `Count` and `Group` (the rows); count_by rows are lowercase `key` and `count`, and the two spellings differ on purpose
# SQLite orders types, not values: a text column compared with a number (`where p > 5`) matches every text value, because text sorts above numbers; cast first (`where cast(p as real) > 5`). Only sum/avg/total are strict about text.
# SQL stores a Bool as 1/0, so Bool values come back from sql as 1 and 0; every sql row (not only select *) has its columns in sorted key order, because a Record sorts its keys: to control the order prefix the aliases (a_region, b_rev) or write the table with to_csv(rows, [cols])

# Check effects before running
explain_effects("rm(\"x\")")            # or: ish --explain -c '...'; a decision of "approve" means the call needs approval and would stop with E_NEEDS_APPROVAL (exit 75)

# Pattern matching
match score { s if s >= 90 => "A", s if s >= 80 => "B", _ => "F" }

# Error handling
result = try { risky() } catch e { "fallback" }
try { error("bad", {field: "age"}) } catch e { e.code }   # "E_USER"; error(message[, extra Record]) raises your own
# error.retryable is true when retrying the same call later, or with the arguments corrected as the hint says, can succeed (bad arguments, an unknown name that has a suggestion, not found, needs approval) and false when the same call can never succeed as asked (policy deny, outside the workspace, a value that is undefined or overflows, an unknown name with no suggestion).
# In agent mode `try` does not catch E_NEEDS_APPROVAL, E_OUTSIDE_WORKSPACE or E_POLICY_DENY: it re-raises them and the script stops with their exit status (75/77). Human mode catches them.
# Limits: memory past IRONSHELL_MEMORY_LIMIT_MB (or `--memory-limit MB`; default the smaller of 2048 and half of RAM, 0 = none) and a run past `--timeout SECONDS` (or IRONSHELL_TIMEOUT; no default, 0 = none) stop with E_BUDGET_EXCEEDED, as do strings over 8 MB and Arrays over 10M elements; `sleep` is cut at the deadline; `--timeout` also ends `ish -b` loops (each iteration and simple command checks it; exit 69) and YAML parses, a YAML stream is capped at 100,000 documents, an `ish -b` variable or expanded word over 8 MB is E_BUDGET_EXCEEDED (`ish -b` allocations are not counted by `--memory-limit`), a run records at most 10,000 journal steps (IRONSHELL_JOURNAL_MAX_ENTRIES, 0 = none; the write past it fails) and a run stops after 100,000 audit lines (IRONSHELL_AUDIT_MAX_ENTRIES; no line is dropped)

# Script arguments: `ish script.ish a b` gives the script args() == ["a", "b"] (empty under -c)
# A script file echoes the value of its last expression only; earlier values are not printed.
int("42") + 1                  # int(x) / float(x) convert text or numbers; int("1.5") is refused, float("1.5") is 1.5; int("ff", 16) parses a base 2..36 (0x/0b/0o prefix allowed for 16/2/8; int("0x1F") alone is refused), to_base(255, 16) is "ff"; there are no 0xff literals
now_iso()                      # the current time, e.g. 2026-11-08T14:03:05Z; now_iso("local") carries the offset

"abc" | regex_match("b"); regex_find("a1b22", "[0-9]+").start; regex_replace("a1", "([0-9])", "<$1>")    # regex on text; a match is {match, groups, start, end}
"7" | pad_left(3, "0"); str.pad_right("ab", 5)                  # padding counts characters; the fill is one character
date_add("2024-02-28", 1, "days"); date_diff("2024-02-29", "2026-11-09"); date_format("2024-02-29", "%d %B %Y")    # ISO 8601 dates, in UTC
from_toml(to_toml({a: 1})).a           # TOML: to_toml(record) -> String; from_toml(text) -> Record
merge({a: 1, b: 2}, {b: 3}).b         # merge(a, b): shallow Record merge, b's fields win; `a | merge(b)` pipes
coalesce(null, 0)                  # 0: coalesce(value, fallback) returns fallback only when value is null (0, "" and false are kept); `.amount | coalesce(0)` pipes. An empty numeric CSV cell is null, and a comparison, sum or sort refuses null, so fill it first or skip it with where(.amount != null && .amount > 5)
diff_values({a: 1}, {a: 2})         # [{path: "a", op: "changed", old: 1, new: 2}]: structural diff of two values (op added/removed/changed; paths "b.c", "items[2]"; 1 and 1.0 are equal); `a | diff_values(b)` pipes
[1, 2] + [3]   # [1, 2, 3]: + concatenates Arrays
-7.5 % 2       # -1.5: % takes the sign of the dividend, unlike Python; Int and Float mix as Float
"ab" * 3       # "ababab": a String times an Int repeats it ("5" * 3 is "555", not 15; int("5") * 3 is 15); the Int must be 0 or more
6 / 2          # 3.0: / is true division, so two Ints give a Float; use math.floor(6 / 2) or int(6 / 2) for integer division
!0             # true: `!` follows truthiness (0, 0.0, "", null, [] and {} are falsy; everything else is truthy), but `if` takes only a Bool (or null, which is false) and `&&` / `||` take only Bool operands: `if 0 {...}` and `1 && 2` are errors, so write `x != 0`
let x: Int = 1                         # an annotation is one bare type name (Int, Float, String, Bool, Array, Record, Lambda, Null); an unknown name is E_BAD_ARG, and Array<Int> or String? is E_PARSE; `mut m: Int = 1` is `let mut m: Int = 1`, and an annotated binding keeps its type when assigned again (`m = "x"` is E_BAD_ARG)
["bb", "a"] | sort_by(len)             # a builtin name works where a lambda is expected (map, where, each, any, all, sort_by, group_by): it is called with the element
mut r = {a: 1}
r.a = 2                                # set a field of a `mut` record; r.a.b = v needs r.a to exist already; other copies keep theirs
rows | sql("select * from t where amount > ?", [100])   # a trailing Array binds the ? placeholders
# sql: text columns are not converted to numbers. sum/total/avg over a TEXT value that is not a clean number ("12x", "1,234.50", "$5") is E_BAD_ARG naming the value (clean it: sum(cast(replace(p, ',', '') as real))); clean text such as "12" still sums. Arithmetic on text (p * 2) uses SQLite's leading-number rule and does not refuse.
git_log({n: 20, files: true})          # (`git_log()` with no count lists the 10 latest commits, files or not, so pass `n` for more; `count` is an alias of `n`; any other option is E_BAD_ARG) typed rows {hash, author, date, subject, files}; git_log(5) stays "hash subject" strings. Most changed files: git_log({n: 200, files: true}) | map(.files) | flatten | count_by(fn(f) => f)
git_log({range: "v1.1.0..HEAD", body: true})   # range, since ("2026-01-01") and body: true (the message after the subject, so a BREAKING CHANGE footer shows) are options too; with range or since and no n, up to 10000 commits come back; a range that starts with - is E_BAD_ARG
git_tags({sort: "semver", details: true})   # tags in version order, or rows {name, ref, date, annotated}; git_tags() is git's lexical order, so v1.10.0 sorts before v1.2.0
git_tag("v1.2.0", {message: "Release 1.2.0"})   # annotated with a message, else lightweight; {ref: "HEAD~1"} tags another commit; an Exec effect (agent mode asks for approval), refused inside a transaction, not journaled (git tag -d removes it)
semver_compare("1.2.0-rc.1", "1.2.0")  # -1: semver 2.0.0 precedence (prerelease below release, numeric identifiers as numbers, build ignored); semver_parse("v1.2.3-rc.1") is {major, minor, patch, prerelease, build}; semver_valid(x) is a Bool
["v1.10.0", "v1.2.0"] | semver_sort    # ascending by precedence, strings as given; an entry that is not a version is E_BAD_ARG naming it (filter with where(semver_valid) first)
semver_bump("v1.2.3", "minor")         # "v1.3.0": level major, minor, patch or prerelease (semver_bump("1.2.3", "prerelease", "rc") is "1.2.4-rc.0"); build metadata is dropped
crypto_hash_file("dist/app.js", "sha384", {encoding: "sri"})   # "sha384-<base64>" for an integrity attribute; {encoding: "base64"} gives the base64 of the digest bytes, and crypto_hash(algo, text, {encoding: ...}) takes the same option; hex_to_base64(hex) converts a digest you have (crypto_base64_encode takes text only)
to_csv(rows, ["id", "customer"])       # column order (Records sort their keys); csv_columns("orders.csv") is the header in file order
open("s.csv")                          # a header with one field holding `;` (or a tab) and no comma, over rows that split the same way, is probably not comma-separated: a 3+ column file fails E_BAD_ARG with a hint naming the separator, and a 2-column one opens as one column and prints a one-line note on stderr (stdout unchanged); the delimiter is never switched for you, so read it with from_csv(cat("s.csv"), {delimiter: ";"})
from_csv("v\n1\n2.5\n")          # a CSV column's type is inferred from ALL its cells: any decimal makes the column Float in every row ([1.0, 2.5]), and a "1.0" written by to_csv reads back as the Float 1.0; a semicolon-separated file is one column unless you pass the delimiter: from_csv(cat("x.csv"), {delimiter: ";"}) (one ASCII character; `open` takes no options); `{header: false}` reads a CSV with no header row as columns `c1, c2, ...` (`csv_columns(text, {header: false})` names them the same way); a cell such as `+2` stays text, like `007`
date_add("2024-01-31", 1, "months")    # "2024-02-29": weeks, months and years clamp to the month's end
journal().entries                      # the journal rows (journal() is a Record {entries, steps, reversible, irreversible, enabled}: steps is a count, each row in entries carries id and step). The journal keeps its data in `.ironshell/` inside the workspace, which git_status shows as untracked (`?? .ironshell/`): add `.ironshell/` to .gitignore
# A script's writes are one journal step each, and undo(n) reverts n steps: read journal().steps before and after a run and undo(after - before) to take the whole run back (a release script that replaces 8 files and writes 1 is 9 steps). tx_begin() ... tx_rollback() groups writes into one transaction instead, but only until tx_commit(); a commit keeps the individual steps. Builtins a rollback cannot restore (git_tag, git_commit, sh) are refused inside a transaction.
undo({id: 3})                          # undo one journal step out of order (needs the journal: agent mode, or IRONSHELL_JOURNAL=on); refused if a later step changed the same file
format_number(1234567.891, 2, ",")    # "1,234,567.89": exactly `decimals` digits, optional thousands separator
format_bytes(1536)                     # "1.5 KiB"; format_bytes(1500, false) is "1.5 kB" (1000s); 0 is "0 B"; sizes of ls() rows: ls(".") | map(fn(f) => format_bytes(f.size))
path_join("src", "main.rs")            # "src/main.rs"; path_basename, path_dirname, path_extension, path_stem, path_normalize: text only, always "/"

# String interpolation
msg = "Hello ${name}, you have ${count} items"
greet = 'Hello ${name}'                # single-quoted strings interpolate ${...} too

# Module calls
file.read("path"); sys.hostname(); net.ping("host")
crypto.uuid(); math.sqrt(16); arr.range(10)
```

## Module Directory (108 modules)

| Module       | Purpose        | Example                                               |
| ------------ | -------------- | ----------------------------------------------------- |
| `file`       | File I/O       | `file.read("f.txt")`, `file.write("f.txt", data)`     |
| `sys`        | System info    | `sys.hostname()`, `sys.uptime()`, `sys.cpu_info()`    |
| `proc`       | Processes      | `proc.list()`, `proc.kill(pid)`                       |
| `net`        | Network        | `net.ping("host")`, `net.dns_lookup("host")`          |
| `http`       | HTTP client    | `http.get(url)`, `http.post(url, body)`               |
| `crypto`     | Cryptography   | `crypto.uuid()`, `crypto.hash("sha256", data)`        |
| `db`         | Database       | `db.sqlite_open("app.db")`, `db.sqlite_query("app.db", sql)` |
| `math`       | Mathematics    | `math.sqrt(x)`, `math.pow(a, b)`, `math.pi` (3.14159…), `math.e` (2.71828…) constants, read without a call |
| `str`        | Strings        | `str.upper(s)`, `str.split(s, ",")`                   |
| `arr`        | Arrays         | `arr.range(n)`, `arr.flatten(a)` (one level), `arr.unique(a)` |
| `json`       | JSON           | `json.parse(s)`, `json.stringify(v)`                  |
| `platform`   | Platform       | `platform.arch()`, `platform.cpu()`, `platform.gpus()` |
| `ai`         | AI queries     | `ai("prompt")`, `ai("prompt", {images: ["photo.jpg"]})`          |
| `agent`      | Agents         | `agent("goal", tools)`, `swarm({...})`                |
| `mcp`        | MCP protocol   | `mcp.tools()`, `mcp.call("tool", args)`               |
| `a2a`        | Agent-to-Agent | `a2a.send("agent", msg)`                              |
| `a2ui`       | Agent-to-UI    | `a2ui.notify("msg", "type")`                          |
| `nanda`      | Consensus      | `nanda.propose("id", config)`                         |
| `rbac`       | Access control | `rbac.create("role", perms)`                          |
| `audit`      | Audit logging  | `audit.log("action", "target", meta)`                 |
| `sso`        | Single sign-on | `sso.init("provider", config)`                        |
| `nn`         | Neural nets    | `nn.create("name", layers)`                           |
| `evo`        | Evolution      | `evo.population(n, type, config)`                     |
| `rl`         | Reinforcement  | `rl.agent("type", states, actions, config)`           |
| `fs`         | Filesystem     | Filesystem operations                                 |
| `gui`        | GUI            | GUI operations                                        |
| `web`        | Web            | Web operations                                        |
| `svc`        | Services       | Service management                                    |
| `cron`       | Scheduling     | Cron/schedule operations                              |
| `archive`    | Archives       | Compression/extraction                                |
| `user`       | Users          | User management                                       |
| `perm`       | Permissions    | Permission operations                                 |
| `pkg`        | Packages       | Package management                                    |
| `hw`         | Hardware       | Hardware access                                       |
| `clip`       | Clipboard      | Clipboard operations                                  |
| `input`      | Input          | User input                                            |
| `shell`      | Shell          | Shell operations                                      |
| `cluster`    | Cluster        | Distributed computing                                 |
| `docker`     | Docker         | `docker.ps()`, `docker.run(image, args)`              |
| `podman`     | Podman         | `podman.ps()`, `podman.run(image, args)`              |
| `k8s`        | Kubernetes     | `k8s.pods()`, `k8s.apply(manifest)`                   |
| `helm`       | Helm           | `helm.list()`, `helm.install(chart)`                  |
| `terraform`  | Terraform      | `terraform.plan()`, `terraform.apply()`               |
| `ansible`    | Ansible        | `ansible.playbook(file)`                              |
| `tmux`       | Terminal mux   | `tmux.new(name)`, `tmux.list()`                       |
| `screen`     | Screen         | `screen.new(name)`, `screen.list()`                   |
| `valgrind`   | Memory debug   | `valgrind.run(prog)`, `valgrind.memcheck(prog)`       |
| `gdb`        | Debugger       | `gdb.run(prog)`, `gdb.bt(prog)`                       |
| `objdump`    | Binary inspect | `objdump.disasm(file)`, `objdump.headers(file)`       |
| `readelf`    | ELF inspect    | `readelf.headers(file)`, `readelf.sections(file)`     |
| `zoxide`     | Smart cd       | `zoxide.add(path)`, `zoxide.query(term)`              |
| `just`       | Task runner    | `just.run(recipe)`, `just.list()`                     |
| `direnv`     | Dir envs       | `direnv.allow()`, `direnv.status()`                   |
| `asdf`       | Version mgr    | `asdf.install(plugin, ver)`, `asdf.list(plugin)`      |
| `mise`       | Dev tools      | `mise.use_version(tool, ver)`, `mise.list()`          |
| `uv`         | Python pkg     | `uv.pip("install", pkg)`, `uv.run(script)`            |
| `pipx`       | Python apps    | `pipx.install(pkg)`, `pipx.list()`                    |
| `poetry`     | Python deps    | `poetry.install()`, `poetry.run(cmd)`                 |
| `cargo`      | Rust pkg       | `cargo.build()`, `cargo.test()`, `cargo.run()`        |
| `rustup`     | Rust toolchain | `rustup.update()`, `rustup.show()`                    |
| `go`         | Go toolchain   | `go.build()`, `go.test()`, `go.run(file)`             |
| `node`       | Node.js        | `node.run(script)`                                    |
| `npm`        | npm            | `npm.install(pkg)`, `npm.run(script)`                 |
| `pnpm`       | pnpm           | `pnpm.install(pkg)`, `pnpm.run(script)`               |
| `yarn`       | Yarn           | `yarn.install()`, `yarn.run(script)`                  |
| `bun`        | Bun            | `bun.run(script)`, `bun.install(pkg)`                 |
| `deno`       | Deno           | `deno.run(script)`, `deno.task(name)`                 |
| `gh`         | GitHub CLI     | `gh.pr()` (lists), `gh.issue("create", title)`        |
| `glab`       | GitLab CLI     | `glab.mr()` (lists), `glab.issue("create", title)`    |
| `pre_commit` | Git hooks      | `pre_commit.run()`, `pre_commit.install()`            |
| `buildah`    | OCI build      | `buildah.build(file)`, `buildah.images()`             |
| `skopeo`     | Container img  | `skopeo.inspect(img)`, `skopeo.copy(src, dst)`        |
| `trivy`      | Security scan  | `trivy.scan(target)`, `trivy.image(img)`              |
| `ruff`       | Python lint    | `ruff.check(path)`, `ruff.format(path)`               |
| `iperf3`     | Network perf   | `iperf3.client(host)`, `iperf3.server()`              |
| `nc`         | Netcat         | `nc.connect(host, port)`, `nc.listen(port)`           |

## Agent API Server Endpoints

| Method | Path                     | Description               |
| ------ | ------------------------ | ------------------------- |
| `POST` | `/api/v1/execute`        | Execute any AgentRequest  |
| `POST` | `/api/v1/call/:builtin`  | Call a single builtin     |
| `POST` | `/api/v1/pipeline`       | Execute a pipeline        |
| `POST` | `/api/v1/eval`           | Evaluate IronShell code |
| `POST` | `/api/v1/stream/execute` | Stream execution (SSE)    |
| `GET`  | `/api/v1/ws`             | WebSocket connection      |
| `GET`  | `/api/v1/schema`         | Full JSON schema          |
| `GET`  | `/api/v1/schema/:format` | Provider-specific schema  |
| `GET`  | `/api/v1/builtins`       | List builtins             |
| `GET`  | `/api/v1/builtins/:name` | Describe a builtin        |
| `GET`  | `/api/v1/types`          | Type information          |
| `GET`  | `/health`                | Health check              |

Schema formats: `openai`, `claude`, `gemini`, `llama`, `mistral`, `cohere`, `grok`, `deepseek`, `bedrock`, `azure_openai`, `qwen`, `ollama`, `lmstudio`, `vllm`, `huggingface`, `openrouter`, `together`, `groq`, `fireworks`, `ontology`

## Development

```bash
cargo build --bins          # Build ish + aimodel
cargo test --workspace      # Run workspace tests
cargo run -- tui          # TUI mode
cargo run -- -c 'expr'      # Quick eval
```

### Key Source Files

| File               | Purpose                                            |
| ------------------ | -------------------------------------------------- |
| `src/main.rs`      | CLI entry point                                    |
| `src/ast.rs`       | AST definitions                                    |
| `src/parser.rs`    | Parser                                             |
| `src/eval.rs`      | Evaluator                                          |
| `src/value.rs`     | Value types                                        |
| `src/builtins.rs`  | 1,200+ builtins                                    |
| `src/ai.rs`        | AI provider router                                 |
| `src/agent.rs`     | Agent framework                                    |
| `src/agent_api.rs` | Agent API + HTTP server                            |
| `src/typecheck.rs` | Hindley-Milner inference                           |
| `src/transpile/`   | Shell transpilers (Bash, Zsh, PowerShell, Agentic) |
| `src/tui/`         | Terminal UI                                        |

## Context Files

| File                              | Purpose                              |
| --------------------------------- | ------------------------------------ |
| `llms.txt`                        | Short AI context (llms.txt standard) |
| `llms-full.txt`                   | Complete AI context                  |
| `AGENTS.md`                       | This file - agent discovery          |
| `.github/copilot-instructions.md` | GitHub Copilot instructions          |
| `.well-known/ai-plugin.json`      | OpenAI plugin manifest               |
| `.well-known/openapi.yaml`        | OpenAPI 3.1 spec for Agent API       |
| `docs/specs/SPEC.md`              | Language specification               |
| `ROADMAP.md`                      | Development roadmap                  |
