# Stallo

Agent-first VM manager for Ubuntu, written in Rust on QEMU/KVM.

Stallo gives humans a simple way to run virtual machines and gives AI agents
full control of a VM over MCP: screen, keyboard, mouse, commands, files and
snapshots. Security and performance come first; guests are treated as
hostile.

> **Alpha.** Stallo is early alpha software: expect bugs and breaking
> changes, and do not use it for anything you cannot afford to lose.
> Ubuntu 26.04 LTS on x86_64 only.

## Install

You need Ubuntu 26.04 LTS on x86_64 with hardware virtualisation (KVM)
turned on in the firmware. Add the signed APT repository and install the
package:

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/stallo.asc https://hawkeynl.github.io/Stallo/stallo.asc
gpg --show-keys /etc/apt/keyrings/stallo.asc
```

Check that the fingerprint `gpg` prints is
`9C7434157F7D36A0E9B7A2000F3A4FCAC86F5A22`. If it differs, stop and
remove the file. Then:

```sh
sudo tee /etc/apt/sources.list.d/stallo.sources >/dev/null <<'EOF'
Types: deb
URIs: https://hawkeynl.github.io/Stallo/
Suites: edge
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/stallo.asc
EOF
sudo apt update && sudo apt install stallo
```

For the desktop app (an early preview), also install `stallo-gui`:

```sh
sudo apt install stallo-gui
```

- `edge` gets a new build on every change to `main`. There is no `stable`
  release yet.
- Update with `sudo apt update && sudo apt upgrade`. An upgrade restarts
  the daemon, and that **stops every running VM**.

The package creates the system user `stallo` and starts `stallod`. To use
the `stallo` command, add yourself to group `stallo` and log out and in
again. Every member of this group has full control over all VMs, so add
only trusted users.

```sh
sudo usermod -aG stallo "$USER"
```

Your first VM:

```sh
stallo images pull ubuntu-26.04
stallo new dev
stallo exec dev -- uname -a
stallo ls
```

Guest images (`stallo images` lists them):

| ID | Image | Notes |
|---|---|---|
| `ubuntu-26.04` (default) | Ubuntu 26.04 LTS server cloud image | |
| `ubuntu-24.04` | Ubuntu 24.04 LTS server cloud image | |
| `fedora-44` | Fedora 44 Cloud Base Generic (44-1.7) | The guest agent's SELinux domain is made permissive (see `catalog/fedora-44.toml`). Offline only for now. |
| `arch` | Arch Linux cloud image (arch-boxes) | No Secure Boot (its boot loader is not signed for it). Rolling: `latest/` moves every two weeks, and the first pull is kept. Offline only for now. |
| `debian-13` | Debian 13 generic cloud image (20261015-2632) | Pinned (upstream unsigned): Debian signs no checksums for its cloud images, so Stallo checks a SHA-512 built into it, and a newer build needs a Stallo release. So does a new Debian archive key: the archive keyring that checks the guest-agent package is vendored, and fetches fail until a release ships the new one. Offline only for now. |
| `ubuntu-26.04-desktop` | Ubuntu 26.04.1 LTS Desktop installer ISO (about 6 GB) | You install it on the VM's screen; no guest agent until you install one. Defaults: 2 vCPUs, 4 GiB, 32 GiB disk. Pinned to the point release: the next one needs a catalog bump. |
| `fedora-44-workstation` | Fedora 44 Workstation live installer ISO (44-1.7, about 2.7 GB) | You install it on the VM's screen; no guest agent until you install one (its SELinux domain then needs to be permissive). Defaults: 2 vCPUs, 4 GiB, 32 GiB disk. |

Use another one with `stallo new dev --image fedora-44` after pulling it.

The installer ISOs (`ubuntu-26.04-desktop`, `fedora-44-workstation`) give a
desktop that you install yourself on the VM's screen; see
[Install a desktop from an ISO](#install-a-desktop-from-an-iso).
Ubuntu images are checked with the host's Ubuntu keyrings; other
distributions' signing keys ship with Stallo in `catalog/keys/`. Ubuntu's
`current/` and Arch's `latest/` move to each new build, so their signatures
must be recent (Ubuntu's checksum list at most 90 days old, Arch's image at
most 45): a stale or replaying mirror cannot hold back an old build for
longer. Arch signs the image itself rather than a checksum list. Debian's image has no signature at all: its SHA-512 is pinned in the
catalog (`catalog/debian-13.toml`), while its guest-agent package comes
from the signed Debian archive. The `internet` profile is refused for
images it was not verified with (`internet` in the catalog entry): so far
the Ubuntu ones. VMs from an installer ISO (from the catalog or imported,
Windows too) take it: they have no seed, so their own OS takes its
address from passt's DHCP.

A pull starts only if the image's filesystem keeps the disk floor
(`disk_floor_gib`) free plus twice the image's largest size, or once for
an installer ISO, which is kept as downloaded (less what an interrupted
download already holds). A pulled image is kept as it is, and
`stallo images` shows the date of the signature it was verified with. To
get a newer build, or to free the space, delete it and pull again:

```sh
stallo images rm ubuntu-26.04   # refused while any VM was made from it
stallo images pull ubuntu-26.04
```

What the package installs, and how to remove it: [docs/production.md](docs/production.md).

To give a VM more (or fewer) CPUs or memory, stop it first; the new size is
checked against the host like `stallo new` and applies from the next start:

```sh
stallo stop dev
stallo set dev --cpus 4 --mem 4G
stallo start dev
```

A VM with RAM snapshots keeps its size until they are deleted (a RAM
snapshot only restores into a VM of the size it was taken at). Disks
cannot be grown yet.

## How it fits together

- `stallod` is the daemon. It is the only process that talks to QEMU (QMP),
  to the guest agent (QGA), to cgroups and to disk images. It never listens
  on TCP.
- `stallo` is the CLI. It sends newline-delimited JSON requests to the daemon
  over a Unix socket.
- Each VM runs as one `qemu-system-x86_64` process in its own cgroup
  (`vm-<name>`) with CPU, memory and process limits.

## Requirements

- Ubuntu 26.04 LTS on x86_64 with `/dev/kvm`; your user in group `kvm`.
- `qemu-system-x86`, `qemu-utils`, `ovmf`, `xorriso`, `curl`, `gpgv`,
  `ubuntu-cloudimage-keyring` and `ubuntu-keyring`.
- A Rust toolchain (pinned in `rust-toolchain.toml`).

## Development

Build and test:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

KVM integration tests boot real, offline VMs (one at a time, at most
2 vCPUs and 2 GiB each; the snapshot pause measurement also uses one 4 GiB
guest, only while the host keeps 6 GiB available besides) and are skipped
unless asked for. They need the
Ubuntu 26.04 image in the dev-mode cache (`stallo images pull ubuntu-26.04`)
and run the daemon as a transient `systemd-run --user` unit:

```sh
STALLO_IT=1 cargo test -- --ignored --test-threads=1
```

They use `ubuntu-26.04`; set `STALLO_IT_IMAGE_ID` (for example
`fedora-44`, pulled in dev mode first) to run them on another catalog image.

Add `--nocapture` to see the `MEASURE` lines (boot time, screenshot,
click and exec latency, daemon memory); `tests/kvm_perf.rs` collects them.

Run the daemon in dev mode (being built in milestone M0). Dev mode runs as
your own user under your systemd user manager, with cgroup delegation so it
can set per-VM limits. Data lives
in `~/.local/share/stallo-dev/`, runtime files in
`$XDG_RUNTIME_DIR/stallo-dev/`, and only the `offline` network profile is
available.

```sh
cargo build --release
systemd-run --user --unit=stallod-dev -p Delegate=yes -p CPUWeight=50 \
    "$PWD/target/release/stallod" --dev
```

`CPUWeight=50` makes VMs yield CPU to other services under contention.

Dev mode is not a security boundary against other processes of your own
user: they can reach the daemon socket just like `stallo` can.

## Network profiles

- `offline` (the default): no network device at all.
- `internet`: the guest reaches the internet and nothing else. It cannot
  reach the host's own addresses, private and shared ranges (the LAN,
  Tailscale), link-local or multicast.
  - A LAN with global IPv6 addresses, or a router that answers on its
    public address, needs the extra steps in the install notes.
  - passt gives the guest its network; an nftables table on the host
    (`packaging/stallo.nft`) drops every connection the `stallo` user
    opens to those ranges.
  - Guest DNS goes to a public resolver (`[net] dns` in `stallod.toml`,
    default `9.9.9.9`).
  - IPv4 only for now: guests get no IPv6, and port forwards bind IPv4
    addresses only. On a host without an IPv4 default route, `internet`
    VMs have no network (see "Known gaps" in
    [docs/network-verification.md](docs/network-verification.md)).
  - Optional TCP port forwards: host ports above 1024, on `127.0.0.1`
    unless `--bind` names one host address:

    ```sh
    stallo new web --net internet --forward 8080:80
    ```

The `internet` profile needs production mode (`stallod` without `--dev`,
as user `stallo`), passt and the table. Without them the daemon refuses it
(`isolation unavailable`), and dev mode always refuses it.
- The daemon checks the table before every start and every 0.5 s while
  such VMs run.
- If the table is gone, it kills their passt at once. The guests keep
  running without network until they restart. The lab results and the host install steps are
in [docs/network-verification.md](docs/network-verification.md).

## Production mode

`packaging/build-deb.sh` builds a `.deb`. It installs `stallod.service`
(user `stallo`, hardened: `systemd-analyze security` 2.3) and the network
table with its loader unit. `packaging/build-gui-deb.sh` builds
`stallo-gui`, the desktop app (an early preview). Members of group `stallo` use the API
socket `/run/stallo/api.sock`, which the CLI picks by default when it
exists.
Install steps, rollback and the lab gate are in
[docs/production.md](docs/production.md).

Every push to `main` (channel `edge`) and every release tag (channel
`stable`) is published as a signed APT repository at
`https://hawkeynl.github.io/Stallo/`. Setup and key handling are in
[docs/apt-repo.md](docs/apt-repo.md).

## Viewing a VM's screen

`stallo set <vm> --vnc on` gives the VM a VNC server from its next start
(`stallo new <vm> --vnc` from its first),
on a Unix socket only (never TCP): `<runtime>/vnc/<vm>/vnc.sock`, in
production `/run/stallo/vnc/<vm>/vnc.sock`, for members of group
`stallo`. From another machine, forward it over SSH. VNC has no password
here, so keep the forward private to you:

```sh
# Best, if your viewer takes a Unix socket: a socket only you can reach.
ssh -N -L "$XDG_RUNTIME_DIR/stallo-vnc.sock:/run/stallo/vnc/<vm>/vnc.sock" <host>
# Otherwise a loopback port; every local user of this machine can use it
# while the tunnel runs, so close it afterwards (never add -g).
ssh -N -L 127.0.0.1:5901:/run/stallo/vnc/<vm>/vnc.sock <host>
```

VNC input bypasses agent control and the audit log, so only humans can
turn it on. `stallo set <vm> --vnc off` removes it at the next start.

### Multiple screens

A VM made from an installer ISO can have 2 or 3 monitors, for example to
test an app that uses two screens:

```sh
stallo stop desk
stallo set desk --screens 2
stallo start desk
```

The guest sees one display adapter per screen (`virtio-gpu-pci`), so
every screen is on from boot and the desktop extends across them.
Stallo assumes the guest keeps its default layout: screens side by
side, left to right, screen 1 first (GNOME does this). If you rearrange
the monitors in the guest's settings, clicks on screens 2 and 3 land in
the wrong place. Each screen has its own VNC socket: `vnc.sock` for
screen 1, then `vnc-2.sock` and `vnc-3.sock` in the same directory.
The desktop app's Screen tab shows the screens side by side; its
pointer is exact to within a pixel or two there, and a drag can cross
from one screen to the next. Agents get
one image per screen from `screenshot`, and their pointer coordinates
run across the whole desktop: screen 2 starts at x = screen 1's width.
Every screen must be on in the guest (on Windows, install the driver
first), or clicks miss. A plain VNC viewer's mouse does not account for
the other screens (QEMU scales it to one screen), so use the desktop app
or the keyboard there.

Like a network change, it needs the VM stopped and no RAM snapshots
(they hold the display devices). A Windows guest needs the virtio-win
display driver (viogpudo) for screens 2 and 3. Each extra screen lets
the guest use up to 64 MiB of host memory for its buffers (enough for a
double-buffered 2560x1600 screen), which counts towards the VM's memory
limit.

## Install a desktop from an ISO

An installer ISO gives you a full desktop that you install yourself on
the VM's screen, as on a real PC. Stallo only boots the installer: there
is no seed, no cloud-init and no guest password. The VM is offline unless
you create it with `--net internet` (production mode).

1. Pull the ISO (humans only). Fedora's is about 2.7 GB, Ubuntu's about
   6 GB. A pull needs the disk floor (`disk_floor_gib`, 20 GiB by
   default) plus the ISO's largest size free: 4 GiB for Fedora, 8 GiB for
   Ubuntu:

   ```sh
   stallo images pull fedora-44-workstation
   ```

2. Create the VM. It gets a blank 32 GiB disk, 2 vCPUs, 4 GiB, the ISO in
   a read-only CD-ROM drive and VNC. Change the size with `--cpus`,
   `--mem` and `--disk`. `new` returns once QEMU runs; nothing waits for
   a guest agent:

   ```sh
   stallo new desk --image fedora-44-workstation
   ```

3. Open the screen: the **Screen** tab in the desktop app, or a VNC
   viewer on `/run/stallo/vnc/desk/vnc.sock` in production (see
   [Viewing a VM's screen](#viewing-a-vms-screen)).
4. Install as usual. The installer sees only the VM's blank disk, never
   the host's. The desktop has no 3D acceleration, so it is slower than
   on hardware.
5. Eject the installer, then restart. The disk boots first, so the
   installed system starts even with the ISO still in; ejecting it means
   QEMU no longer reads the ISO:

   ```sh
   stallo set desk --cdrom eject       # from the next start
   stallo stop desk && stallo start desk
   ```

   `stallo set desk --cdrom fedora-44-workstation` puts it back, for
   example to repair the installed system. Restoring a RAM snapshot after
   ejecting or swapping the installer can confuse the guest, which finds
   another disc than it had: eject only once the install is done, and take
   snapshots after that.

The screen, keyboard and mouse work without anything in the guest. File
copies (`stallo cp`) and commands (`stallo exec`) need the QEMU guest
agent in the guest, which Stallo does not install:

- Check `systemctl status qemu-guest-agent`; if it is missing, install
  it (Debian/Ubuntu: `sudo apt install qemu-guest-agent`, Fedora:
  `sudo dnf install qemu-guest-agent`), then
  `sudo systemctl enable --now qemu-guest-agent`. The GA column of
  `stallo ls` shows `up` once it runs and `none` while no agent has its
  port open (`-` when stopped). Without
  `--net internet` (production mode) the VM is offline: if neither the
  installed system nor its ISO holds the package, it cannot be installed.
- Without `--admin`, Stallo runs commands and file copies as the guest
  user `agent`. Name the account you made at install instead
  (`stallo set desk --guest-user alice`; its group must have the same
  name, the default on Ubuntu and Fedora), create `agent` with a locked
  password (`sudo useradd -m -s /bin/bash agent && sudo passwd -l
  agent`; it shows on the login screen, but nobody can log in to it), or
  use `--admin` (root) for every call. Agents act as that user too;
  `--guest-user agent` goes back to the default.
- To let an agent use sudo in a terminal, admin dialogs and the login
  screen without ever being given a password:
  `stallo set desk --passwordless on` (the VM running, with its guest
  agent). The guest user then needs no password for sudo (a sudoers
  drop-in, checked with `visudo`) or polkit, GDM logs it in at boot and
  again after a log out, and the screen neither locks nor blanks. No
  password is stored anywhere; `--passwordless off` asks for passwords
  again. Anyone at the VM's console is then root too. Agents with agent
  control can already run commands as root (`exec` with `admin`), so
  this adds no power inside the guest. GNOME's keyring may still ask for
  the password when an app uses it, and polkit before 0.106 (Ubuntu
  22.04 and older) ignores the rule. If the command stops half way, run
  it again.
- Fedora: SELinux confines the guest agent (`virt_qemu_ga_t`) and refuses
  what `exec` needs. Make only that domain permissive, as Stallo does for
  its Fedora cloud image:
  `sudo sh -c "echo '(typepermissive virt_qemu_ga_t)' > /root/qga.cil && semodule -i /root/qga.cil"`.
- Agents can read the desktop's windows and controls as text (`ui_tree`,
  `ui_act`, `ui_wait`) once the UI helper runs in the guest. VMs made from
  an ISO have the UI channel on. With the guest agent running, install
  the helper with `stallo ui desk --install`, then log out and in. It
  needs `python3-gi` and `gir1.2-atspi-2.0` (Debian/Ubuntu) or
  `python3-gobject` and `at-spi2-core` (Fedora).

Stallo does not wait for a guest agent in a VM made from an ISO: not at
`new`, `start` or snapshot restore, even after you install one. Agents
may not create such VMs or change their CD-ROM drive. With agent control
on (`stallo agent desk on`) they may use the screen, keyboard and mouse,
and also files and commands once the guest agent runs; on an `internet`
VM that means they can browse, sign in and download as you would.

Disk space: the cached ISO stays until you remove it
(`stallo images rm fedora-44-workstation`, refused while a VM has it in
its drive). The VM's disk grows as you install, up to its full size, and
each RAM snapshot of it takes up to its memory size.

### Importing your own ISO

For an ISO that is not in the catalog, download it yourself and import it
(humans only). `--os` says what it installs; Stallo does not look inside:

```sh
stallo images import ~/Downloads/Win11_25H2_English_x64.iso --os windows
stallo new win --image local-win11-25h2-english-x64
```

The id is `local-` plus the file name (choose one with `--id`, a label
with `--name`). The `stallo` command reads the file with your own rights
and sends it to stallod, which keeps a read-only copy of up to 12 GiB:
that needs the ISO's size above the disk floor. Nothing verifies an
imported ISO; `stallo images` shows its SHA-256 to compare with the one
its publisher lists. It then works like a pulled ISO: `stallo new`,
`stallo set --cdrom` and `stallo images rm`. A Linux ISO boots without
Secure Boot, a Windows ISO with it.

A VM from an installer ISO (catalog or imported) may use `--net internet`.
Humans can change its profile while it is stopped and has no RAM
snapshots: `stallo set <vm> --net internet` (or `offline`). A VM from a
cloud image keeps the profile it was created with. Windows gets an e1000e
network card, which it has a driver for. That emulated card is QEMU code the guest
can reach, a larger surface than virtio-net; QEMU's seccomp filter, Landlock
rules and AppArmor profile contain it. The isolation is the same as for
every `internet` VM and is enforced on the host only; the checks to run
inside Windows are in
[docs/network-verification.md](docs/network-verification.md#windows-guests).

### Install Windows 11

Stallo ships no Windows: download the Windows 11 ISO from Microsoft's
website and use your own licence.

1. Import it with `stallo images import … --os windows` (above), or
   **Use My Own ISO…** in the desktop app's new-VM dialog.
2. Create the VM. Windows VMs get Secure Boot, a TPM 2.0 (swtpm) and at
   least 2 vCPUs, 4 GiB and a 64 GiB disk. On a production install, add
   `--net internet` ([Network profiles](#network-profiles), and the
   [checks inside Windows](docs/network-verification.md#windows-guests));
   offline also works:

   ```sh
   stallo new win --image local-win11-25h2-english-x64 --net internet
   ```

   An offline install makes a local account easy (step 5). Afterwards,
   stop the VM and give it internet, for example to install a browser:
   `stallo set win --net internet` (production mode).

3. Open the screen. You need not catch "Press any key to boot from CD or
   DVD": while the ISO is in the drive, the daemon presses Enter for you
   in the first seconds after each start. If you miss the prompt and land
   in the firmware menu, stop and start the VM.
4. In Setup, choose the keyboard layout **US** (not US-International):
   the agents' `type_text` assumes it. Install on the unallocated space.
5. Setup asks for a Microsoft account. For a local account, press
   Shift+F10 for a command prompt and run `start ms-cxh:localonly`. If
   that does nothing, run
   `reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE /v BypassNRO /t REG_DWORD /d 1 /f`,
   then `shutdown /r /t 0`; after the restart Setup offers "I don't have
   internet". Microsoft keeps removing these bypasses. Stallo was tested
   up to Setup's first pages only (build 26100.1742, Enterprise
   Evaluation), not yet through a full install.
6. Eject the ISO when the install is done (`stallo set win --cdrom eject`),
   then stop and start the VM.

Take snapshots while the VM runs (`stallo snap win before-update`): a RAM
snapshot keeps the running Windows and its TPM state together.

Costs: the imported ISO copy (5 to 8 GB) until `stallo images rm`, a
sparse 64 GiB disk that grows as Windows installs and updates, 4 GiB of
RAM while it runs, and up to 4 GiB for each RAM snapshot. File copies
(`stallo cp`) and commands (`stallo exec`) are not available for Windows
yet; the screen, keyboard and mouse are, and the text UI below.

### Text UI for agents in Windows

Agents can read Windows' windows and controls as text (`ui_tree`,
`ui_act`, `ui_wait`) through a small PowerShell helper that uses UI
Automation. It needs virtio-win's serial driver and guest agent, which
you install by hand (Stallo does not ship them):

1. Download the virtio-win ISO from the virtio-win project and import
   it: `stallo images import virtio-win.iso --os windows --id local-virtio-win`.
2. With the VM stopped: `stallo set win --cdrom local-virtio-win`, then
   start it. VMs made from an ISO have the UI channel on; for an older
   one, `stallo set win --ui on` first (refused while RAM snapshots
   exist).
3. In Windows, run `virtio-win-guest-tools.exe` from the CD (drivers
   including the serial driver, and the QEMU guest agent), then
   `stallo set win --cdrom eject`.
4. `stallo ui win --install`, then restart Windows and log in.

The install runs as SYSTEM through the guest agent. It writes
`C:\Program Files\Stallo\stallo-ui.ps1` and the launcher `stallo-ui.cmd`
in the all-users Startup folder, and runs one fixed script that lets
interactive users open the UI port (virtio-win's driver allows only
SYSTEM and Administrators); that takes effect at the next boot. The
helper then runs in each desktop session with the user's own limited
rights, in a console without a window; only the session at the VM's
screen holds the port (not a disconnected or remote one).

To remove it, delete those two files. The port stays open to
interactive users until you undo that too. In an administrator
PowerShell, list virtio-win's serial ports that carry Stallo's setting,
check the list, and only then remove them; restart Windows afterwards
(Windows makes the ports again with the driver's default):

```powershell
$ports = Get-PnpDevice | Where-Object {
  $_.InstanceId -like '{6FDE7547-1B65-48AE-B628-80BE62016026}\VIOSerialPort\*' -and
  (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_SecuritySDS -ErrorAction SilentlyContinue).Data -eq 'D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)'
}
$ports | Format-Table InstanceId, FriendlyName
if ((Read-Host 'Remove these devices? (yes/no)') -eq 'yes') {
  $ports | ForEach-Object { pnputil /remove-device $_.InstanceId }
}
```

Untested: if the list is empty, Windows may store the setting in another
form; compare with
`Get-PnpDeviceProperty -KeyName DEVPKEY_Device_SecuritySDS` on the ports.

Limits: Setup, the out-of-box screens, UAC prompts and the lock screen
are on another desktop and stay screenshot-driven (`ui_tree` says "no
windows ... use screenshot"). Windows of elevated apps show few or no
controls to the limited helper. A machine policy that blocks PowerShell
scripts or `Add-Type` stops the helper.

## Agents (MCP)

`stallo mcp` is an MCP server on stdin/stdout. Register it with Claude Code
for your user:

```sh
stallo mcp install    # runs `claude mcp add --scope user stallo -- <stallo> mcp`
```

Without `claude` on `PATH` it prints the JSON for other MCP clients.
Agents may only control VMs where you turned agent control on:

```sh
stallo agent dev on
```

**Remote agents** (another machine on your tailnet) can use the same
tools over streamable HTTP. It runs as your user, never in the daemon:

```sh
mkdir -p ~/.config/stallo
(umask 077; head -c 32 /dev/urandom | base64 > ~/.config/stallo/mcp-token)
stallo mcp --http 100.101.102.103:8765 --token-file ~/.config/stallo/mcp-token
```

- Only loopback or a Tailscale address (`100.64.0.0/10`,
  `fd7a:115c:a1e0::/48`) is accepted; `0.0.0.0` and LAN addresses are
  refused, and so are peers from other networks. There is no TLS:
  Tailscale encrypts.
- Clients send `Authorization: Bearer <token>` and use the IP address in
  the URL: other `Host` names (MagicDNS too) and any browser `Origin` are
  refused. The token file must be yours and private (`0600`), at least 32
  characters.
- At most 20 authenticated requests per second, 5 failed ones, 8
  connections, 4 per peer. Each request is logged to stderr with the
  peer's address (never the token).
- Anyone who can reach the port can use up the connection slots, so let
  your Tailscale ACLs allow only the agent's machine.
- To keep it running: `systemd-run --user --unit=stallo-mcp-http stallo mcp --http ...`.

Tools: `vm_list`, `vm_info`, `vm_create` (only with `agents_can_create =
true` in `stallod.toml`), `vm_start`, `vm_stop`, `vm_reset`, `screenshot`,
`wait_for_screen`, `mouse_move`, `click`, `drag`, `scroll`, `type_text`,
`key`, `exec`, `file_read`, `file_write`, `image_list`,
`snapshot_create`, `snapshot_list`, `snapshot_restore`, `ui_tree`,
`ui_act`, `ui_wait`. There is no delete tool. Every call is logged in
`<data>/audit/`; see SECURITY.md.

## Licence

Proprietary, all rights reserved; see [LICENSE](LICENSE).
