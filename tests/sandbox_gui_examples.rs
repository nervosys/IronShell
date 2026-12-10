//! Run the worked examples of the desktop builtins (dialogs, mouse, screenshots,
//! notifications, the clipboard) inside Windows Sandbox.
//!
//! The ordinary declaration tests skip these examples (`uses_fixture` in
//! `tests/fixtures/optional_example_projects.rs` lists every builtin here),
//! because each one shows a dialog someone must answer, moves or clicks the
//! mouse, captures the screen or replaces the clipboard. The tests below are
//! `#[ignore]`d and call `require` first, so they run only through
//! `scripts/windows_sandbox_gui_tests.ps1`, which starts a sandbox with its
//! network and clipboard sharing off and runs this binary at logon. Each test
//! answers the dialogs its examples show as the comment of the example says a
//! person would (finding each by its title and pressing its own button through
//! Win32 messages), runs every worked example in this process and compares the
//! result with the one the example claims.

use ironshell::env::Env;
use ironshell::signature::signature_of;
use ironshell::value::Value;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// Every builtin whose worked examples run here, with the number of them.
const BUILTINS: &[(&str, usize)] = &[
    ("clipboard_set", 2),
    ("gui_dialog_file_open", 2),
    ("gui_dialog_file_save", 2),
    ("gui_dialog_folder", 2),
    ("gui_dialog_input", 3),
    ("gui_dialog_message", 2),
    ("gui_mouse_click", 2),
    ("gui_mouse_double_click", 2),
    ("gui_mouse_scroll", 2),
    ("gui_notify", 3),
    ("gui_screenshot", 2),
    ("gui_screenshot_window", 2),
];

/// The account every Windows Sandbox session logs on as.
const SANDBOX_USER: &str = "WDAGUtilityAccount";

/// The title of the window the mouse and window-capture examples work on.
const EXAMPLE_WINDOW: &str = "Example window";

fn worked_examples(builtin: &str) -> Vec<(&'static str, &'static str)> {
    signature_of(builtin)
        .unwrap_or_else(|| panic!("unknown builtin {builtin}"))
        .examples
        .iter()
        .copied()
        .filter(|(_, expected)| !expected.starts_with("E_"))
        .collect()
}

/// Whether a result is the one an example claims, as JSON or as bare text.
fn claimed(got: &Value, want: &str) -> bool {
    let expected: serde_json::Value =
        serde_json::from_str(want).unwrap_or_else(|_| serde_json::Value::from(want));
    got.to_json() == expected || matches!(got, Value::Str(text) if text == want)
}

/// Refuse to run anywhere but inside Windows Sandbox, started by the runner.
fn require() {
    assert!(
        std::env::var_os("IRONSHELL_SANDBOX").is_some()
            && std::env::var("USERNAME").is_ok_and(|u| u == SANDBOX_USER),
        "this test shows dialogs and drives the mouse and clipboard: run it \
         only through scripts/windows_sandbox_gui_tests.ps1"
    );
}

/// The working directory, and the shell's session state, in the sandbox.
fn work() -> PathBuf {
    let root = PathBuf::from(std::env::var("USERPROFILE").unwrap()).join("ironshell-gui");
    std::fs::create_dir_all(root.join("work")).unwrap();
    std::env::set_var("IRONSHELL_SESSION_DIR", root.join("session"));
    std::env::set_var("IRONSHELL_AUDIT_LOG", root.join("audit.jsonl"));
    std::env::set_current_dir(root.join("work")).unwrap();
    root.join("work")
}

/// Run one example in this process; the error, or the result it gives when that
/// is not the one it claims.
fn run_example(builtin: &str, code: &str, want: &str) -> Option<String> {
    let stmts =
        ironshell::parser::parse_program(code).unwrap_or_else(|e| panic!("{builtin}: {code}: {e}"));
    match ironshell::eval::eval_program(&stmts, &mut Env::new()) {
        Ok(got) if claimed(&got, want) => None,
        Ok(got) => Some(format!(
            "{builtin}: {code}\n    claims {want}, gives {}",
            got.to_json()
        )),
        Err(e) => Some(format!("{builtin}: {code}\n    failed: {e}")),
    }
}

/// The examples of `builtin`, checked against the count in `BUILTINS`.
fn listed_examples(builtin: &str) -> Vec<(&'static str, &'static str)> {
    let examples = worked_examples(builtin);
    let count = BUILTINS
        .iter()
        .find(|(name, _)| *name == builtin)
        .unwrap_or_else(|| panic!("{builtin} is not listed in BUILTINS"))
        .1;
    assert_eq!(examples.len(), count, "{builtin}: worked examples");
    examples
}

/// Run each example of `builtin` with a person's answer to its dialog: `answer`
/// gives, for the example's index, the title of the window to answer and the
/// text to type into it, if any, before its OK, Open or Save button is pressed.
fn check_answered(
    builtin: &str,
    answer: impl Fn(usize) -> (&'static str, Option<String>),
) -> Vec<String> {
    let mut wrong = Vec::new();
    for (index, (code, want)) in listed_examples(builtin).into_iter().enumerate() {
        let (title, text) = answer(index);
        eprintln!("[{builtin} {index}] answering {title:?}");
        let person = Person::answer(title, text.as_deref());
        let watchdog = Watchdog::start(format!("{builtin}-{index}"));
        wrong.extend(run_example(builtin, code, want));
        if watchdog.stop() {
            wrong.push(format!(
                "{builtin} example {index}: still waiting on its dialog after {}s; \
                 see stuck-{builtin}-{index}.png and .txt",
                Watchdog::AFTER.as_secs()
            ));
        }
        person.finish(&mut wrong, builtin, index);
        eprintln!("[{builtin} {index}] done");
    }
    wrong
}

/// Where the runner collects what the sandbox leaves behind.
fn results_dir() -> PathBuf {
    std::env::var_os("IRONSHELL_SANDBOX_RESULTS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ironshell\results"))
}

/// Notices an example still waiting on a dialog nobody answered: it saves a
/// screenshot and the titles of the windows on the desktop to the results
/// folder, then closes the dialog so the run goes on. Nobody can see the
/// sandbox's screen while the run is going.
struct Watchdog {
    done: std::sync::Arc<std::sync::atomic::AtomicBool>,
    fired: std::thread::JoinHandle<bool>,
}

impl Watchdog {
    const AFTER: Duration = Duration::from_secs(45);

    fn start(name: String) -> Self {
        use std::sync::atomic::Ordering;
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = done.clone();
        let fired = std::thread::spawn(move || {
            let until = std::time::Instant::now() + Self::AFTER;
            while std::time::Instant::now() < until {
                if seen.load(Ordering::SeqCst) {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            let base = results_dir().join(format!("stuck-{name}"));
            let png = base.with_extension("png").display().to_string();
            let txt = base.with_extension("txt").display().to_string();
            // The window list first: the screenshot fails when the sandbox
            // desktop is not being drawn.
            let script = format!(
                "{WIN32}\n\
                 $lines = foreach ($w in [Win]::TopLevel()) {{\n\
                   [Win]::Describe($w)\n\
                   foreach ($c in [Win]::Children($w)) {{ '    ' + [Win]::Describe($c) }}\n\
                 }}\n\
                 $lines += '--- foreground: ' + [Win]::Describe([Win]::GetForegroundWindow())\n\
                 $lines | Set-Content -Encoding utf8 '{txt}'\n\
                 Add-Type -AssemblyName System.Windows.Forms, System.Drawing\n\
                 $b = [System.Windows.Forms.SystemInformation]::VirtualScreen\n\
                 $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height\n\
                 $g = [System.Drawing.Graphics]::FromImage($bmp)\n\
                 $g.CopyFromScreen($b.Left, $b.Top, 0, 0, $bmp.Size)\n\
                 $bmp.Save('{png}', [System.Drawing.Imaging.ImageFormat]::Png)"
            );
            let seen = run_limited(powershell_command(&script), Duration::from_secs(30));
            eprintln!("[{name}] stuck: tried to save {png} and {txt}: {seen}");
            // Close the dialog, whatever the look above managed. The dialogs'
            // PowerShell runs a plain -Command naming its assembly; this
            // test's own PowerShell runs an encoded one.
            let close = "Get-CimInstance Win32_Process -Filter \"Name = 'powershell.exe'\" |\n\
                 Where-Object { $_.CommandLine -match 'Windows.Forms|VisualBasic' } |\n\
                 ForEach-Object { Stop-Process -Id $_.ProcessId -Force; 'closed ' + $_.ProcessId }";
            let closed = run_limited(powershell_command(close), Duration::from_secs(30));
            eprintln!("[{name}] {closed}");
            true
        });
        Self { done, fired }
    }

    /// Whether it had to step in.
    fn stop(self) -> bool {
        self.done.store(true, std::sync::atomic::Ordering::SeqCst);
        self.fired.join().unwrap_or(true)
    }
}

/// Run each example of `builtin` with nothing to answer, pausing between them
/// so two clicks never make a double click.
fn check_plain(builtin: &str) -> Vec<String> {
    let mut wrong = Vec::new();
    for (code, want) in listed_examples(builtin) {
        wrong.extend(run_example(builtin, code, want));
        std::thread::sleep(Duration::from_millis(800));
    }
    wrong
}

fn assert_none_wrong(wrong: Vec<String>) {
    assert!(
        wrong.is_empty(),
        "{} examples claim the wrong result:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
}

/// A PowerShell that runs `script`, passed as -EncodedCommand: Windows'
/// quoting of a -Command argument holding quotes and line breaks does not
/// reach Windows PowerShell 5.1 intact.
fn powershell_command(script: &str) -> Command {
    use base64::Engine;
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut cmd = Command::new("powershell.exe");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        &base64::engine::general_purpose::STANDARD.encode(utf16),
    ])
    .stdin(Stdio::null());
    cmd
}

/// Run `cmd` for at most `limit`, killing its process tree past it: UI
/// Automation can hang for good on a desktop the sandbox is not drawing. Its
/// status and output, or what stopped it, as one line for the log.
fn run_limited(mut cmd: Command, limit: Duration) -> String {
    let child = match cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(child) => child,
        Err(e) => return format!("did not start: {e}"),
    };
    let pid = child.id();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(limit) {
        Ok(Ok(out)) => format!(
            "{} {}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Ok(Err(e)) => format!("failed: {e}"),
        Err(_) => {
            let _ = Command::new("taskkill")
                .args(["/F", "/T", "/PID", &pid.to_string()])
                .output();
            format!("killed after {}s", limit.as_secs())
        }
    }
}

/// Run a PowerShell script; its output, or a panic naming its error.
fn powershell(script: &str) -> String {
    let out = powershell_command(script)
        .output()
        .expect("start powershell");
    assert!(
        out.status.success(),
        "powershell: {script}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Win32 calls the person and the watchdog use: finding a window by its title,
/// listing a window's controls, setting a control's text and pressing a button
/// by the dialog's own WM_COMMAND, none of which needs keyboard focus.
/// Keystrokes sent with SendKeys never reached a sandbox window, and UI
/// Automation found no controls in the message, input and folder dialogs and
/// could hang when the sandbox desktop was not being drawn.
const WIN32: &str = r##"
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class Win {
  public delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string t);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc f, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr p, EnumProc f, IntPtr l);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr h);
  [DllImport("user32.dll")] public static extern IntPtr GetParent(IntPtr h);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessage(IntPtr h, uint m, IntPtr w, string l);
  [DllImport("user32.dll")] static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
  public static string Class(IntPtr h) { var s = new StringBuilder(256); GetClassName(h, s, 256); return s.ToString(); }
  public static string Text(IntPtr h) { var s = new StringBuilder(512); GetWindowText(h, s, 512); return s.ToString(); }
  public static string Describe(IntPtr h) { return Class(h) + " #" + GetDlgCtrlID(h) + " '" + Text(h) + "'" + (IsWindowVisible(h) ? "" : " (hidden)"); }
  public static List<IntPtr> Children(IntPtr p) { var all = new List<IntPtr>(); EnumChildWindows(p, (h, l) => { all.Add(h); return true; }, IntPtr.Zero); return all; }
  public static List<IntPtr> TopLevel() { var all = new List<IntPtr>(); EnumWindows((h, l) => { if (IsWindowVisible(h)) all.Add(h); return true; }, IntPtr.Zero); return all; }
  public static void SetText(IntPtr h, string t) { SendMessage(h, 0x000C, IntPtr.Zero, t); }
  public static void Click(IntPtr b) { PostMessage(GetParent(b), 0x0111, (IntPtr)(GetDlgCtrlID(b) & 0xFFFF), b); }
}
'@
"##;

/// A person at the desktop, played by a PowerShell process: it waits for the
/// window titled `title`, sets `text` in its text box (the File name box of a
/// file dialog) when there is one to type, and presses its OK, Open or Save
/// button, as Enter would. What it did goes to the log.
struct Person(std::thread::JoinHandle<String>);

/// The PowerShell the person runs after `WIN32`; `__TITLE__` and `__TEXT__` are
/// filled in quoted, and `__TYPE__` is `$true` when there is text to type.
const PERSON: &str = r##"
function Say($line) { [Console]::Error.WriteLine("person: $line") }
function Controls($list) { ($list | ForEach-Object { [Win]::Describe($_) }) -join '; ' }
$title = '__TITLE__'
$text = '__TEXT__'
$typeIt = __TYPE__
$until = (Get-Date).AddSeconds(60)
$win = [IntPtr]::Zero
while ($win -eq [IntPtr]::Zero -and (Get-Date) -lt $until) {
  $win = [Win]::FindWindow([NullString]::Value, $title)
  if ($win -eq [IntPtr]::Zero) { Start-Sleep -Milliseconds 250 }
}
if ($win -eq [IntPtr]::Zero) { Say "no window titled '$title'"; exit 3 }
Start-Sleep -Milliseconds 800
$kids = @([Win]::Children($win))
if ($typeIt) {
  $edits = @($kids | Where-Object { [Win]::IsWindowVisible($_) -and ([Win]::Class($_) -match '^Edit$|\.EDIT\.') })
  $edit = $edits | Where-Object {
    $p = [Win]::GetParent($_)
    (1148 -eq [Win]::GetDlgCtrlID($_)) -or (1148 -eq [Win]::GetDlgCtrlID($p)) -or (1148 -eq [Win]::GetDlgCtrlID([Win]::GetParent($p)))
  } | Select-Object -First 1
  if (-not $edit) { $edit = $edits | Select-Object -First 1 }
  if (-not $edit) { Say "no text box in '$title': $(Controls $kids)"; exit 4 }
  [Win]::SetText($edit, $text)
  Say "set '$text' in $([Win]::Describe($edit)) of '$title'"
}
$buttons = @($kids | Where-Object { [Win]::Class($_) -match '^Button$|\.BUTTON\.' })
$ok = $buttons | Where-Object { [Win]::Class($_) -eq 'Button' -and 1 -eq [Win]::GetDlgCtrlID($_) } | Select-Object -First 1
if (-not $ok) { $ok = $buttons | Where-Object { ([Win]::Text($_) -replace '&', '') -in 'OK', 'Open', 'Save' } | Select-Object -First 1 }
if (-not $ok) { Say "no OK, Open or Save button in '$title': $(Controls $kids)"; exit 5 }
Say "pressing $([Win]::Describe($ok)) in '$title'"
[Win]::Click($ok)
"##;

impl Person {
    fn answer(title: &str, text: Option<&str>) -> Self {
        let quote = |s: &str| s.replace('\'', "''");
        let script = [WIN32, PERSON]
            .concat()
            .replace("__TITLE__", &quote(title))
            .replace("__TEXT__", &quote(text.unwrap_or("")))
            .replace("__TYPE__", if text.is_some() { "$true" } else { "$false" });
        // It looks for the window for 60 seconds; 90 bounds a call that never
        // returns.
        let command = powershell_command(&script);
        Self(std::thread::spawn(move || {
            run_limited(command, Duration::from_secs(90))
        }))
    }

    /// Wait for the answer, log what the person did, and note it when the
    /// dialog was not answered.
    fn finish(self, wrong: &mut Vec<String>, builtin: &str, index: usize) {
        let did = self.0.join().unwrap_or_else(|_| "panicked".to_string());
        eprintln!("[{builtin} {index}] person: {did}");
        if !did.starts_with("exit code: 0") {
            wrong.push(format!(
                "{builtin} example {index}: the dialog was not answered ({did})"
            ));
        }
    }
}

/// A window titled `EXAMPLE_WINDOW` that logs every mouse press and wheel turn
/// it receives to `events.log`, one line each: `Down <Button> <Clicks>` and
/// `Wheel <Delta>`. It stays on top, at 100,100, 600 by 400 pixels.
struct ExampleWindow {
    child: Child,
    log: PathBuf,
}

impl ExampleWindow {
    fn open(work: &std::path::Path) -> Self {
        let log = work.join("events.log");
        let _ = std::fs::remove_file(&log);
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms\n\
             $log = '{log}'\n\
             $form = New-Object System.Windows.Forms.Form\n\
             $form.Text = '{EXAMPLE_WINDOW}'\n\
             $form.StartPosition = 'Manual'\n\
             $form.Location = New-Object System.Drawing.Point(100, 100)\n\
             $form.Size = New-Object System.Drawing.Size(600, 400)\n\
             $form.TopMost = $true\n\
             $form.Add_MouseDown({{ Add-Content -Path $log -Value (\"Down \" + $_.Button + \" \" + $_.Clicks) }})\n\
             $form.Add_MouseWheel({{ Add-Content -Path $log -Value (\"Wheel \" + $_.Delta) }})\n\
             [System.Windows.Forms.Application]::Run($form)",
            log = log.display(),
        );
        let child = powershell_command(&script)
            .spawn()
            .expect("start the example window");
        // Wait until the window can be brought forward.
        let window = Self { child, log };
        window.bring_forward();
        window
    }

    /// Make the window the active one and put the pointer over it, as the
    /// examples' comments assume.
    fn bring_forward(&self) {
        let shown = powershell(&format!(
            "$shell = New-Object -ComObject WScript.Shell\n\
             $until = (Get-Date).AddSeconds(30)\n\
             while ((Get-Date) -lt $until) {{\n\
               if ($shell.AppActivate('{EXAMPLE_WINDOW}')) {{ 'shown'; exit 0 }}\n\
               Start-Sleep -Milliseconds 200\n\
             }}"
        ));
        assert!(shown.contains("shown"), "the example window is not shown");
        std::thread::sleep(Duration::from_millis(500));
        point_at_example_window();
    }

    /// The window that has the focus, for a message about events that went
    /// elsewhere.
    fn foreground() -> String {
        let script = format!("{WIN32}\n[Win]::Describe([Win]::GetForegroundWindow())");
        run_limited(powershell_command(&script), Duration::from_secs(30))
            .trim()
            .to_string()
    }

    /// The events logged since the last call, and forget them.
    fn take_events(&self) -> Vec<String> {
        std::thread::sleep(Duration::from_millis(500));
        let text = std::fs::read_to_string(&self.log).unwrap_or_default();
        let _ = std::fs::remove_file(&self.log);
        text.lines().map(str::to_string).collect()
    }
}

impl Drop for ExampleWindow {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Put the pointer over the example window.
fn point_at_example_window() {
    let stmts = ironshell::parser::parse_program("gui_mouse_move(400, 300)").unwrap();
    ironshell::eval::eval_program(&stmts, &mut Env::new()).expect("move the pointer");
}

#[test]
fn every_listed_builtin_is_skipped_by_the_ordinary_declaration_tests() {
    // The examples show dialogs and drive the desktop, so the ordinary suites
    // must not run them: `uses_fixture` names each builtin.
    let source = include_str!("fixtures/optional_example_projects.rs").replace("\r\n", "\n");
    let start = source.find("fn uses_fixture").expect("uses_fixture");
    let body = &source[start..start + source[start..].find("\n}\n").unwrap()];
    for (builtin, count) in BUILTINS {
        assert!(
            body.contains(&format!("\"{builtin}\"")),
            "{builtin} is not listed in uses_fixture"
        );
        assert_eq!(worked_examples(builtin).len(), *count, "{builtin}");
    }
}

#[test]
#[ignore = "Windows Sandbox only: scripts/windows_sandbox_gui_tests.ps1"]
fn dialog_examples() {
    require();
    let work = work();
    std::fs::write(work.join("report.csv"), "region,total\nwest,12\n").unwrap();
    let report = work.join("report.csv").display().to_string();
    let summary = work.join("summary.csv").display().to_string();
    let mut wrong = Vec::new();
    wrong.extend(check_answered("gui_dialog_file_open", |i| {
        let title = ["Open File", "Choose a report"][i];
        (title, Some(report.clone()))
    }));
    wrong.extend(check_answered("gui_dialog_file_save", |i| {
        let title = ["Save File", "Save the summary as"][i];
        (title, Some(summary.clone()))
    }));
    assert!(
        !work.join("summary.csv").exists(),
        "choosing a path in the save dialog wrote to it"
    );
    // The folder picker's caption is always Browse For Folder; the title the
    // call takes is the text shown above the folders.
    wrong.extend(check_answered("gui_dialog_folder", |_| {
        ("Browse For Folder", None)
    }));
    wrong.extend(check_answered("gui_dialog_input", |i| {
        let title = ["Input", "Input", "Release"][i];
        (title, Some("v1.4".to_string()))
    }));
    wrong.extend(check_answered("gui_dialog_message", |i| {
        let title = ["Message", "Backup"][i];
        (title, None)
    }));
    assert_none_wrong(wrong);
}

#[test]
#[ignore = "Windows Sandbox only: scripts/windows_sandbox_gui_tests.ps1"]
fn mouse_examples() {
    require();
    let work = work();
    let window = ExampleWindow::open(&work);
    let mut wrong = Vec::new();
    let mut expect = |builtin: &str, events: &[&str]| {
        window.bring_forward();
        wrong.extend(check_plain(builtin));
        let got = window.take_events();
        if got != events {
            wrong.push(format!(
                "{builtin}: the window received {got:?}, not {events:?} (the focus was on {})",
                ExampleWindow::foreground()
            ));
        }
    };
    expect("gui_mouse_click", &["Down Left 1", "Down Middle 1"]);
    expect(
        "gui_mouse_double_click",
        &["Down Left 1", "Down Left 2", "Down Right 1", "Down Right 2"],
    );
    expect("gui_mouse_scroll", &["Wheel 360", "Wheel -600"]);
    assert_none_wrong(wrong);
}

#[test]
#[ignore = "Windows Sandbox only: scripts/windows_sandbox_gui_tests.ps1"]
fn screen_examples() {
    require();
    let work = work();
    let _window = ExampleWindow::open(&work);
    let mut wrong = check_plain("gui_screenshot");
    wrong.extend(check_plain("gui_screenshot_window"));
    // Every capture is a PNG file in the working directory.
    let pngs: Vec<_> = std::fs::read_dir(&work)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "png"))
        .collect();
    for png in &pngs {
        let bytes = std::fs::read(png.path()).unwrap();
        if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            wrong.push(format!("{} is not a PNG", png.path().display()));
        }
    }
    if pngs.len() != 4 {
        wrong.push(format!("{} PNG files written, not 4", pngs.len()));
    }
    assert_none_wrong(wrong);
}

#[test]
#[ignore = "Windows Sandbox only: scripts/windows_sandbox_gui_tests.ps1"]
fn notification_examples() {
    require();
    let _work = work();
    assert_none_wrong(check_plain("gui_notify"));
}

#[test]
#[ignore = "Windows Sandbox only: scripts/windows_sandbox_gui_tests.ps1"]
fn clipboard_examples() {
    require();
    let _work = work();
    let mut wrong = check_plain("clipboard_set");
    // What another program reads from the clipboard is the last text set.
    let text = powershell("Get-Clipboard -Raw");
    if text.trim_end() != "release notes" {
        wrong.push(format!("Get-Clipboard reads {text:?}"));
    }
    assert_none_wrong(wrong);
}
