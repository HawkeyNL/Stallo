# Stallo UI helper for Windows: reports the desktop's windows and controls
# to the host.
#
# Runs in the logged-in user's session (started from the all-users Startup
# folder, with the user's own limited rights) and answers requests from
# Stallo over the virtio-serial port org.stallo.ui.0, one JSON object per
# line each way, read through UI Automation. It runs no commands and
# evaluates nothing: it only handles the ops below.
#
#   hello              -> {"v": 1, "platform": "uia"}
#   tree               -> {"tree": {...}}   windows and controls
#   probe  {"key": K}  -> {"bbox": [x, y, w, h] | null, "hit": bool, "screen": [w, h]}
#   focus  {"key": K}  -> {}
#   invoke {"key": K}  -> {}
#
# Windows PowerShell 5.1. Keep this file ASCII: it is read without a BOM.

$ErrorActionPreference = 'Stop'

$VERSION = 1
$PORT = '\\.\Global\org.stallo.ui.0'
$MAX_REQUEST = 64KB
$WALK_SECONDS = 2.0
$MAX_NODES = 5000
$MAX_WINDOWS = 64
$MAX_DEPTH = 64
$MAX_TEXT = 200
# The host's caps: one character more travels, so the host marks the cut.
$NAME_MAX = 80
$VALUE_MAX = 40
$APP_MAX = 40
# A reply over the host's 1 MiB line limit would fail whole: stop the walk
# (partial) before that.
$MAX_BYTES = 900000
$WRITE_MS = 5000
# Within the host's 2 s limit for invoke.
$ACT_MS = 1500
# A request that takes longer hangs (an app that never answers UI
# Automation): the process ends and the Startup launcher starts a new one.
$HANG_SECONDS = 30

$UIA = 'UIAutomationClient', 'UIAutomationTypes', 'WindowsBase'
Add-Type -AssemblyName $UIA
Add-Type -ReferencedAssemblies $UIA -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Automation;
using Microsoft.Win32.SafeHandles;

namespace StalloUi {
public static class Native {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFile(string name, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("shcore.dll")]
    public static extern int SetProcessDpiAwareness(int value);
    [DllImport("user32.dll")]
    static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")]
    static extern IntPtr GetAncestor(IntPtr hwnd, uint flags);
    [DllImport("user32.dll")]
    static extern int GetSystemMetrics(int index);
    [DllImport("user32.dll", SetLastError = true)]
    static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll")]
    static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetUserObjectInformation(IntPtr obj, int index, StringBuilder info,
        int length, out int needed);
    [DllImport("kernel32.dll")]
    static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("kernel32.dll")]
    static extern bool ProcessIdToSessionId(uint pid, out uint session);

    // Whether this helper runs in the session at the VM's screen: one in a
    // disconnected session (user switching) must leave the port to it.
    public static bool OnConsole() {
        uint session;
        return ProcessIdToSessionId((uint)System.Diagnostics.Process.GetCurrentProcess().Id, out session)
            && session == WTSGetActiveConsoleSessionId();
    }

    // Starts the control's action on another thread. False if it still
    // runs after `ms`: the action opened a modal dialog (Save As, a
    // message box) and the pattern call waits for it to close.
    public static bool Act(AutomationElement el, int ms) {
        object p;
        Action a = null;
        if (el.TryGetCurrentPattern(InvokePattern.Pattern, out p)) {
            InvokePattern invoke = (InvokePattern)p;
            a = () => invoke.Invoke();
        } else if (el.TryGetCurrentPattern(TogglePattern.Pattern, out p)) {
            TogglePattern toggle = (TogglePattern)p;
            a = () => toggle.Toggle();
        } else if (el.TryGetCurrentPattern(SelectionItemPattern.Pattern, out p)) {
            SelectionItemPattern item = (SelectionItemPattern)p;
            a = () => item.Select();
        } else if (el.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out p)) {
            ExpandCollapsePattern ec = (ExpandCollapsePattern)p;
            a = () => {
                if (ec.Current.ExpandCollapseState == ExpandCollapseState.Collapsed) {
                    ec.Expand();
                } else {
                    ec.Collapse();
                }
            };
        }
        if (a == null) {
            throw new InvalidOperationException("the control has no action");
        }
        Task t = Task.Run(a);
        try {
            return t.Wait(ms);
        } catch (AggregateException e) {
            throw e.InnerException;
        }
    }

    // The port for overlapped reads and writes (unbuffered), or null.
    public static FileStream Open(string path) {
        // GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING, FILE_FLAG_OVERLAPPED
        SafeFileHandle h = CreateFile(path, 0xC0000000, 0, IntPtr.Zero, 3, 0x40000000, IntPtr.Zero);
        if (h.IsInvalid) {
            h.Dispose();
            return null;
        }
        return new FileStream(h, FileAccess.ReadWrite, 1, true);
    }

    // The top-level window that has the keyboard.
    public static long Foreground() {
        return GetAncestor(GetForegroundWindow(), 2).ToInt64(); // GA_ROOT
    }

    // The desktop's size in pixels (all monitors).
    public static int[] Screen() {
        int w = GetSystemMetrics(78), h = GetSystemMetrics(79); // SM_C[XY]VIRTUALSCREEN
        return new int[] { Math.Min(Math.Max(w, 1), 16384), Math.Min(Math.Max(h, 1), 16384) };
    }

    // Whether input goes to another desktop than ours (UAC, the lock
    // screen): nothing there can be read.
    public static bool SecureDesktop() {
        IntPtr d = OpenInputDesktop(0, false, 1); // DESKTOP_READOBJECTS
        if (d == IntPtr.Zero) {
            return true;
        }
        try {
            StringBuilder name = new StringBuilder(64);
            int needed;
            return !GetUserObjectInformation(d, 2, name, name.Capacity * 2, out needed) // UOI_NAME
                || name.ToString() != "Default";
        } finally {
            CloseDesktop(d);
        }
    }

    // A JSON string.
    public static string Quote(string s) {
        StringBuilder b = new StringBuilder((s ?? "").Length + 2);
        b.Append('"');
        foreach (char c in s ?? "") {
            if (c == '"' || c == '\\') {
                b.Append('\\').Append(c);
            } else if (c < ' ') {
                b.Append("\\u").Append(((int)c).ToString("x4"));
            } else {
                b.Append(c);
            }
        }
        return b.Append('"').ToString();
    }

    static readonly Timer dog = new Timer(Hung);

    static void Hung(object state) {
        System.Diagnostics.Process.GetCurrentProcess().Kill();
    }

    // Ends this process unless Disarm comes within `seconds`.
    public static void Arm(int seconds) {
        dog.Change(seconds * 1000, Timeout.Infinite);
    }

    public static void Disarm() {
        dog.Change(Timeout.Infinite, Timeout.Infinite);
    }
}
}
'@

# Physical pixels, the same as the screen the host sees. Fails harmlessly
# when PowerShell already chose.
[void][StalloUi.Native]::SetProcessDpiAwareness(2)

$A = [System.Windows.Automation.AutomationElement]
$TOGGLE = [System.Windows.Automation.TogglePattern]
$SELECT = [System.Windows.Automation.SelectionItemPattern]
$EXPAND = [System.Windows.Automation.ExpandCollapsePattern]
$VALUE = [System.Windows.Automation.ValuePattern]
$TEXT = [System.Windows.Automation.TextPattern]
$WINDOW = [System.Windows.Automation.WindowPattern]
$CONTROLS = [System.Windows.Automation.Automation]::ControlViewCondition
$CHILDREN = [System.Windows.Automation.TreeScope]::Children

# What one cross-process call per parent brings along for each child.
$CACHE = New-Object System.Windows.Automation.CacheRequest
foreach ($p in @(
        $A::NameProperty, $A::ControlTypeProperty, $A::IsOffscreenProperty,
        $A::IsEnabledProperty, $A::HasKeyboardFocusProperty, $A::IsPasswordProperty,
        $A::BoundingRectangleProperty, $A::ProcessIdProperty, $A::NativeWindowHandleProperty,
        $A::IsInvokePatternAvailableProperty, $A::IsTogglePatternAvailableProperty,
        $A::IsSelectionItemPatternAvailableProperty, $A::IsExpandCollapsePatternAvailableProperty,
        $A::IsValuePatternAvailableProperty, $A::IsTextPatternAvailableProperty,
        $TOGGLE::ToggleStateProperty, $SELECT::IsSelectedProperty,
        $EXPAND::ExpandCollapseStateProperty, $VALUE::IsReadOnlyProperty,
        $A::IsWindowPatternAvailableProperty, $WINDOW::IsModalProperty)) {
    $CACHE.Add($p)
}

# UI Automation control types (ControlType.X) to the host's vocabulary.
$ROLES = @{
    Button = 'button'; SplitButton = 'button'; CheckBox = 'checkbox'
    RadioButton = 'radio'; ComboBox = 'combo'; Edit = 'textbox'
    Hyperlink = 'link'; MenuItem = 'menuitem'; Menu = 'menu'; MenuBar = 'menu'
    TabItem = 'tab'; Tab = 'group'; ListItem = 'item'; TreeItem = 'item'
    DataItem = 'item'; List = 'list'; Tree = 'tree'; Table = 'table'
    DataGrid = 'table'; Slider = 'slider'; Spinner = 'spin'; ScrollBar = 'scrollbar'
    Text = 'text'; Image = 'image'; Window = 'dialog'; ToolBar = 'toolbar'
    StatusBar = 'statusbar'; Document = 'document'; Group = 'group'; Pane = 'group'
    Header = 'group'; HeaderItem = 'heading'
}

# key -> @(element, its top-level window), from the last walk only.
$Elements = New-Object 'System.Collections.Generic.Dictionary[string,object]'

function Cut($s, $n) {
    if ($null -eq $s) { return '' }
    $s = [string]$s
    if ($s.Length -gt $n) { return $s.Substring(0, $n) }
    $s
}

function Q($s) { [StalloUi.Native]::Quote($s) }

function Cached($el, $prop) { $el.GetCachedPropertyValue($prop) }

# A host key: the runtime id, printable ASCII, at most 128 bytes.
function Key($el) {
    $raw = ($el.GetRuntimeId()) -join '.'
    if ($raw.Length -eq 0) { return $null }
    if ($raw.Length -le 120) { return $raw }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hash = $sha.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($raw))
    'h' + (-join ($hash[0..19] | ForEach-Object { $_.ToString('x2') }))
}

function Box($r) {
    if ($r.IsEmpty) { return $null }
    @([int]$r.X, [int]$r.Y, [int][Math]::Max(0, $r.Width), [int][Math]::Max(0, $r.Height))
}

function Kids($el) {
    try { $el.FindAll($CHILDREN, $CONTROLS) } catch { }
}

function RoleWord($el) {
    $type = (Cached $el $A::ControlTypeProperty).ProgrammaticName -replace '^ControlType\.', ''
    $role = $ROLES[$type]
    if (-not $role) { return 'other' }
    if ($role -eq 'textbox' -and (Cached $el $A::IsPasswordProperty)) { return 'password' }
    if ($role -eq 'textbox' -and (Cached $el $A::IsValuePatternAvailableProperty) -and
        (Cached $el $VALUE::IsReadOnlyProperty)) {
        return 'text'
    }
    if ($role -eq 'button' -and (Cached $el $A::IsTogglePatternAvailableProperty)) { return 'toggle' }
    $role
}

# The node for `el` as JSON, or $null for one that is offscreen (with its
# subtree) or has no runtime id.
function NodeJson($el, $win, $depth, $secret, $role) {
    $key = Key $el
    if (-not $key -or $Elements.ContainsKey($key)) { return $null }
    $states = New-Object 'System.Collections.Generic.List[string]'
    if (Cached $el $A::HasKeyboardFocusProperty) { $states.Add('focused') }
    if (-not (Cached $el $A::IsEnabledProperty)) { $states.Add('disabled') }
    if ((Cached $el $A::IsTogglePatternAvailableProperty) -and
        (Cached $el $TOGGLE::ToggleStateProperty) -eq [System.Windows.Automation.ToggleState]::On) {
        $states.Add('checked')
    }
    if ((Cached $el $A::IsSelectionItemPatternAvailableProperty) -and
        (Cached $el $SELECT::IsSelectedProperty)) {
        $states.Add('selected')
    }
    if (Cached $el $A::IsExpandCollapsePatternAvailableProperty) {
        $e = Cached $el $EXPAND::ExpandCollapseStateProperty
        if ($e -eq 'Expanded' -or $e -eq 'PartiallyExpanded') { $states.Add('expanded') }
        elseif ($e -eq 'Collapsed') { $states.Add('collapsed') }
    }
    $password = [bool](Cached $el $A::IsPasswordProperty)
    if ($password) { $states.Add('password') }
    $hasValue = Cached $el $A::IsValuePatternAvailableProperty
    $editable = $hasValue -and -not (Cached $el $VALUE::IsReadOnlyProperty)
    if ($editable) { $states.Add('editable') }
    if ((Cached $el $A::IsWindowPatternAvailableProperty) -and (Cached $el $WINDOW::IsModalProperty)) {
        $states.Add('modal')
    }

    $json = '{"key":' + (Q $key) + ',"win":' + $win + ',"depth":' + $depth +
        ',"role":"' + $role + '","name":' + (Q (Cut (Cached $el $A::NameProperty) ($NAME_MAX + 1))) +
        ',"states":[' + (($states | ForEach-Object { '"' + $_ + '"' }) -join ',') + ']'
    # Values are read live and only this far: a text field can hold a
    # whole file. Never for a password or anything inside one.
    if (-not $password -and -not $secret) {
        $value = $null
        try {
            if ((Cached $el $A::IsTextPatternAvailableProperty) -and
                ($editable -or $role -eq 'textbox' -or $role -eq 'document')) {
                $value = Cut ($el.GetCurrentPattern($TEXT::Pattern).DocumentRange.GetText($VALUE_MAX + 1)) ($VALUE_MAX + 1)
            } elseif ($hasValue) {
                $value = Cut ($el.GetCurrentPropertyValue($VALUE::ValueProperty)) ($VALUE_MAX + 1)
            }
        } catch { }
        if ($value) { $json += ',"value":' + (Q $value) }
    }
    $bbox = Box (Cached $el $A::BoundingRectangleProperty)
    if ($bbox) { $json += ',"bbox":[' + ($bbox -join ',') + ']' }
    if ((Cached $el $A::IsInvokePatternAvailableProperty) -or
        (Cached $el $A::IsTogglePatternAvailableProperty) -or
        (Cached $el $A::IsSelectionItemPatternAvailableProperty) -or
        (Cached $el $A::IsExpandCollapsePatternAvailableProperty)) {
        $json += ',"actions":["a"]'
    }
    @($key, ($json + '}'))
}

function Walk {
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $Elements.Clear()
    $windows = New-Object 'System.Collections.Generic.List[string]'
    $nodes = New-Object 'System.Collections.Generic.List[string]'
    $apps = @{}
    $partial = $false
    $size = 0
    $screen = [StalloUi.Native]::Screen()
    $activated = $CACHE.Activate()
    try {
        if (-not [StalloUi.Native]::SecureDesktop()) {
            $fg = [StalloUi.Native]::Foreground()
            # Top-level windows in z-order (the taskbar and Start too).
            foreach ($top in @(Kids ($A::RootElement))) {
                if ($windows.Count -ge $MAX_WINDOWS -or $clock.Elapsed.TotalSeconds -gt $WALK_SECONDS) {
                    $partial = $true
                    break
                }
                try {
                    if (Cached $top $A::IsOffscreenProperty) { continue }
                    $wkey = Key $top
                    if (-not $wkey -or $Elements.ContainsKey($wkey)) { continue }
                    $procId = Cached $top $A::ProcessIdProperty
                    if (-not $apps.ContainsKey($procId)) {
                        $apps[$procId] = ''
                        try {
                            $apps[$procId] = [System.Diagnostics.Process]::GetProcessById($procId).ProcessName
                        } catch { }
                    }
                    $active = if ((Cached $top $A::NativeWindowHandleProperty) -eq $fg -and $fg -ne 0) { 'true' } else { 'false' }
                    $wjson = '{"key":' + (Q $wkey) + ',"title":' +
                        (Q (Cut (Cached $top $A::NameProperty) ($NAME_MAX + 1))) +
                        ',"app":' + (Q (Cut $apps[$procId] ($APP_MAX + 1))) + ',"active":' + $active + '}'
                } catch { continue }
                $win = $windows.Count
                $windows.Add($wjson)
                $size += $wjson.Length + 1
                $Elements[$wkey] = @($top, $top)
                # Pre-order: pop a node, then push its children reversed.
                $stack = New-Object 'System.Collections.Generic.Stack[object]'
                $kids = @(Kids $top)
                for ($i = $kids.Count - 1; $i -ge 0; $i--) { $stack.Push(@($kids[$i], 0, $false)) }
                while ($stack.Count -gt 0) {
                    if ($nodes.Count -ge $MAX_NODES -or $size -gt $MAX_BYTES -or
                        $clock.Elapsed.TotalSeconds -gt $WALK_SECONDS) {
                        $partial = $true
                        break
                    }
                    $el, $depth, $secret = $stack.Pop()
                    try {
                        if (Cached $el $A::IsOffscreenProperty) { continue }
                        $role = RoleWord $el
                        $node = NodeJson $el $win $depth $secret $role
                    } catch { continue }
                    if (-not $node) { continue }
                    $nodes.Add($node[1])
                    $size += [System.Text.Encoding]::UTF8.GetByteCount($node[1]) + 1
                    $Elements[$node[0]] = @($el, $top)
                    $kids = @(Kids $el)
                    if ($depth + 1 -ge $MAX_DEPTH) {
                        if ($kids.Count -gt 0) { $partial = $true }
                        continue
                    }
                    # Bounded memory: never more than 2 * MAX_NODES queued.
                    $room = [Math]::Min($MAX_NODES - $nodes.Count, 2 * $MAX_NODES - $stack.Count)
                    if ($kids.Count -gt $room) { $partial = $true }
                    # Nothing below a password field shows its text.
                    $secret = $secret -or $role -eq 'password' -or [bool](Cached $el $A::IsPasswordProperty)
                    for ($i = [Math]::Min($kids.Count, $room) - 1; $i -ge 0; $i--) {
                        $stack.Push(@($kids[$i], ($depth + 1), $secret))
                    }
                }
            }
        }
    } finally {
        $activated.Dispose()
    }
    '{"screen":[' + $screen[0] + ',' + $screen[1] + '],"coords":"screen","partial":' +
        $(if ($partial) { 'true' } else { 'false' }) +
        ',"windows":[' + ($windows -join ',') + '],"nodes":[' + ($nodes -join ',') + ']}'
}

function NotSecure {
    if ([StalloUi.Native]::SecureDesktop()) {
        throw 'the secure desktop (UAC or lock screen) is showing; use screenshot'
    }
}

function Lookup($key) {
    $found = $null
    if (-not ($key -is [string]) -or -not $Elements.TryGetValue($key, [ref]$found)) {
        throw 'unknown element; call ui_tree'
    }
    $found
}

# Whether `at` (what a click at a point would hit) is `el` or inside it.
function Inside($at, $el) {
    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
    for ($i = 0; $i -lt 32 -and $null -ne $at; $i++) {
        if ([System.Windows.Automation.Automation]::Compare($at, $el)) { return $true }
        $at = $walker.GetParent($at)
    }
    $false
}

function Probe($key) {
    NotSecure
    $el, $top = Lookup $key
    $bbox = Box $el.Current.BoundingRectangle
    $hit = $false
    if ($bbox -and $bbox[2] -gt 0 -and $bbox[3] -gt 0) {
        # The host clicks at this pixel: x + w / 2, rounded down.
        $x = $bbox[0] + [Math]::Floor($bbox[2] / 2)
        $y = $bbox[1] + [Math]::Floor($bbox[3] / 2)
        $at = $A::FromPoint((New-Object System.Windows.Point($x, $y)))
        $hit = Inside $at $el
    }
    $screen = [StalloUi.Native]::Screen()
    '"bbox":' + $(if ($bbox) { '[' + ($bbox -join ',') + ']' } else { 'null' }) +
        ',"hit":' + $(if ($hit) { 'true' } else { 'false' }) +
        ',"screen":[' + $screen[0] + ',' + $screen[1] + ']'
}

# Focuses `key`, and checks keys would reach it.
function Focus($key) {
    NotSecure
    $el, $top = Lookup $key
    $el.SetFocus()
    if ([StalloUi.Native]::Foreground() -ne $top.Current.NativeWindowHandle) {
        throw 'its window is not active; click or invoke something in it first'
    }
    if (-not $el.Current.HasKeyboardFocus) {
        throw 'the control did not take focus'
    }
}

function Act($key) {
    NotSecure
    $el, $top = Lookup $key
    # Still running after the wait (a modal dialog it opened) counts as
    # done: the host looks at the result.
    [void][StalloUi.Native]::Act($el, $ACT_MS)
}

# A request object, or $null for junk.
function ParseRequest($line) {
    try { $req = $line | ConvertFrom-Json } catch { return $null }
    if ($req -isnot [System.Management.Automation.PSCustomObject]) { return $null }
    if (-not ($req.id -is [int] -or $req.id -is [long])) { return $null }
    if (-not ($req.op -is [string]) -or
        @('hello', 'tree', 'probe', 'focus', 'invoke') -cnotcontains $req.op) {
        return $null
    }
    if ($null -ne $req.key -and -not ($req.key -is [string])) { return $null }
    $req
}

function Answer($req) {
    $head = '{"id":' + [string]$req.id + ',"ok":'
    try {
        switch -CaseSensitive ($req.op) {
            'hello' { return $head + 'true,"v":' + $VERSION + ',"platform":"uia"}' }
            'tree' { return $head + 'true,"tree":' + (Walk) + '}' }
            'probe' { return $head + 'true,' + (Probe $req.key) + '}' }
            'focus' { Focus $req.key }
            'invoke' { Act $req.key }
        }
        $head + 'true}'
    } catch {
        # The .NET error itself, not PowerShell's "Exception calling ...".
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        $head + 'false,"error":' + (Q (Cut $e.Message $MAX_TEXT)) + '}'
    }
}

function Serve {
    $backoff = 1
    $buf = New-Object byte[] 65536
    while ($true) {
        $port = $null
        if ([StalloUi.Native]::OnConsole()) {
            try { $port = [StalloUi.Native]::Open($PORT) } catch { }
        }
        if (-not $port) {
            # No port yet (no driver, another session holds it), or not
            # the session at the screen.
            Start-Sleep -Seconds $backoff
            $backoff = [Math]::Min($backoff * 2, 10)
            continue
        }
        $backoff = 1
        $pending = New-Object 'System.Collections.Generic.List[byte]'
        $read = $null
        try {
            while ($true) {
                # Switched away from (another user, a disconnect): leave
                # the port to the session at the screen.
                if (-not [StalloUi.Native]::OnConsole()) { throw 'not the console session' }
                if ($null -eq $read) { $read = $port.ReadAsync($buf, 0, $buf.Length) }
                if (-not $read.Wait(1000)) { continue }
                $n = $read.Result
                $read = $null
                if ($n -eq 0) {
                    # No host side connected.
                    Start-Sleep -Milliseconds 500
                    continue
                }
                $chunk = New-Object byte[] $n
                [Array]::Copy($buf, $chunk, $n)
                $pending.AddRange($chunk)
                for ($i = $pending.IndexOf([byte]10); $i -ge 0; $i = $pending.IndexOf([byte]10)) {
                    $line = $pending.GetRange(0, $i).ToArray()
                    $pending.RemoveRange(0, $i + 1)
                    if ($line.Length -gt $MAX_REQUEST) { continue }
                    $req = ParseRequest ([System.Text.Encoding]::UTF8.GetString($line))
                    if ($null -eq $req) { continue }
                    [StalloUi.Native]::Arm($HANG_SECONDS)
                    try { $reply = Answer $req } finally { [StalloUi.Native]::Disarm() }
                    $out = [System.Text.Encoding]::UTF8.GetBytes($reply + "`n")
                    # With no host side reading, a write could wait forever.
                    if (-not $port.WriteAsync($out, 0, $out.Length).Wait($WRITE_MS)) {
                        throw 'the host stopped reading'
                    }
                }
                if ($pending.Count -gt $MAX_REQUEST) { $pending.Clear() }
            }
        } catch {
        } finally {
            $port.Dispose()
        }
        Start-Sleep -Seconds 1
    }
}

Serve
