# Security policy

Stallo runs untrusted guests next to other services, so security reports are
welcome.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability
reporting for this repository ("Security" tab, "Report a vulnerability").
You will get an answer within a week.

## Supported versions

Stallo is in early development. Only the latest commit on `main` is
supported.

## Scope

In scope: anything that lets a guest, an agent (over MCP) or another local
user reach further than the security model allows, for example the host, the
daemon's QMP/QGA sockets, other VMs, host files, or the host network.

Each QEMU process confines itself before it starts, without root
(`src/confine.rs`): a Landlock ruleset limits it to its own disk files, its
own runtime directory, the read-only base image and the system files and
devices QEMU needs, with no TCP; a seccomp filter blocks `connect`, every
socket other than a Unix stream socket, io_uring, changing file modes,
owners or extended attributes, resource limits and I/O priority of other
processes, the user's keyrings, and SysV IPC and POSIX message queues
shared with the other VMs. A guest that escapes
into QEMU therefore cannot open other VMs' disks or sockets, the daemon's
socket, cgroup files or the user's home. VMs do not start on kernels
without Landlock ABI 6 (Linux 6.12).

In production, QEMU also runs under the AppArmor profile `stallo-qemu`
(`packaging/apparmor/`): Stallo's own files only, no network, no
capabilities. The daemon checks QEMU's label before the guest's CPUs
start and every 10 s after, and kills a VM that is not confined by it.
The profile is shared by all VMs; keeping one VM's QEMU away from
another's stays the job of Landlock and seccomp.

A Windows VM's TPM runs in its own `swtpm` process, which handles TPM
commands from the guest. It gets the same seccomp filter, a Landlock
ruleset limited to its own TPM state directory, and in production the
AppArmor profile `stallo-swtpm`, checked like QEMU's
(see `docs/production.md`).

A guest may make QEMU, passt or swtpm write log lines, so no log can
fill the disk: `passt.log` and `swtpm.log` stop at 16 MiB
(`RLIMIT_FSIZE`), and the daemon empties a `qemu.log` larger than 16 MiB
every 10 s (QEMU writes its own disks, so it gets no size limit).

## Remote MCP

`stallo mcp --http <ip>:<port>` serves the agent tools over HTTP. It is a
client of the daemon like stdio `stallo mcp` (every call `via: mcp`, same
agent policy) and runs with the API access of the user who starts it; the
daemon still has no IP listener. Before any request body is read:

- the listening address was checked: loopback or Tailscale only, never a
  wildcard or a LAN address;
- the peer must be of the same kind as the listening address: Linux also
  delivers LAN packets that are addressed to the Tailscale IP, and those
  connections are closed unanswered;
- at most 8 connections, 4 per peer address, with a 3 s header timeout;
- the bearer token is compared as SHA-256 digests in constant time; the
  token file must be a private regular file of the user (no symlink);
- authenticated requests get 20 per second; failed ones have a separate
  budget of 5 per second, so junk cannot starve the agent and tokens
  cannot be guessed quickly.

rmcp refuses `Host` headers other than the listening address (DNS
rebinding) and every request with an `Origin` header (browsers). Sessions
are not kept (stateless), so there is no session table to fill. Each
request is logged to stderr with the peer's address. Anyone who can reach
the port can still use up the connection slots: Tailscale ACLs are the
real boundary. Anyone with the token can do what agents may do; keep the
file private and rotate it by restarting with a new one.

## Images

A cached image is a VM disk's read-only base, so `stallo images rm` (humans
only) is refused while any VM, stopped VMs and `stallo run` clones
included, names it in `vm.toml` or has a disk whose qcow2 header names it
as backing file, and while a VM directory's `vm.toml` cannot be read (it
might name the image); it never follows symlinks. A pull needs the disk
floor plus twice the image's largest size free (once for an installer
ISO, which is kept as downloaded), so a download cannot push the host
below the floor. Signatures on moving URLs are refused when too old:
over 90 days for Ubuntu's `current/` checksum lists, over 45 days for
Arch's `latest/` image.

Installer ISOs are verified like images (a signed checksum list, then the
SHA-256), but are otherwise untrusted guest input: the host never mounts or
parses them (no `qemu-img`); only QEMU reads them, as a raw (never
probed), read-only CD-ROM. Landlock grants that QEMU read access to the one
ISO in its drive, and the AppArmor profile allows `images/*.iso`
read-only. `images rm` is refused while a VM has the ISO in its drive,
including a running VM whose drive was ejected in its settings but not
yet restarted.
Such a guest is the user's own system: it gets none of the SMBIOS systemd
credentials that tune the boot of Stallo's cloud guests.

## Agent policy

Agents reach Stallo through `stallo mcp`, which marks its requests
`via: mcp`. The daemon then refuses every tool on a VM whose agent
control is off (the default; `stallo agent <vm> on` turns it on), refuses
VM creation unless `agents_can_create = true` in `stallod.toml`, and
never lets agents delete VMs, pull or delete images, resume VMs, change
agent control, turn VNC on (also not through `new`) or change a VM's CPUs
and memory: agent control of a small VM must not let an agent claim the
host's CPU and memory budget. Nor its disk: an agent's snapshot, run or new
VM is refused unless the data disk keeps its floor free with room for a
full rewrite of that VM's disk and for everything the agent's other VMs
may still write. Nor may agents create VMs from installer
ISOs (or from images the daemon does not know as cloud images) or change
what is in a VM's CD-ROM drive: those are installed by hand over VNC. Such
a guest has no guest agent until its user installs one: until then,
agent control of it covers the screen, input, power and snapshots, but
not files or commands. Agents create VMs only from images a human has already pulled
(`stallo images pull <id>`). Turning agent control off stops new agent
calls; calls already running (an `exec` can run up to an hour) finish
first.

The text UI (`ui_tree`, `ui_act`, `ui_wait`) reads a guest helper over
its own virtio-serial port, on only for VMs a human turned it on for.
Everything the helper sends is untrusted: the host caps every reply,
maps roles and states to a fixed vocabulary, strips control characters
and marks the text as data from the VM. Actions are a fixed list
(focus, invoke, and mouse and keyboard input the agent could send
anyway); the helper runs no commands. Only humans can install it
(`stallo ui <vm> --install`). In Windows the install runs as SYSTEM
through the guest agent: it writes two files under Program Files and the
all-users Startup folder, and runs one fixed script, built into Stallo,
that lets interactive users open the UI port. Any interactive user of
that Windows can then hold the port and answer for the helper, including
`probe`: such a process can steer where the agent's clicks and keys land,
also into another user's session on the VM's screen. Guest text and
answers are untrusted, so this is accepted: it reaches no further than
the input the agent could send to the guest anyway. Removing the helper
leaves the port open to interactive users until the port's device is
removed as the README describes.

`via` is declared by the client. This is policy for well-behaved agents,
not a boundary: any process that can reach the API socket (in dev mode,
every process of the developer's user) can send CLI requests or run
`stallo agent <vm> on` itself. The boundaries are the socket permissions
and, in production, the separate `stallo` user.

In production the API socket is `/run/stallo/api.sock`, mode `0660`, group
`stallo`, and the daemon also checks the peer's groups (`SO_PEERGROUPS`).
VNC (`stallo set <vm> --vnc on`) listens only on a Unix socket in
`/run/stallo/vnc/<vm>/` (`0660`, group `stallo`; dev mode `0600`), never
on TCP, and has no password: the socket permissions are the boundary.
Keyboard and mouse input over VNC is not audited and ignores agent
control, so agents cannot turn VNC on. Once it is on, though, any process
of any group member can connect to the socket, an agent with a shell
included: turn VNC on only while you use it. QEMU's Landlock ruleset gains only
that directory (create and remove sockets).

Every member of group `stallo` has the full API, the same as the owner:
add only trusted users, and agents only through `stallo mcp`.

Every API call is logged, one JSON line each, in
`<data>/audit/<vm>.jsonl` (or `_daemon.jsonl` for calls that name no
existing VM): time, peer UID and PID, `via`, operation, argument sizes,
`argv[0]` for exec, the image id for `pull` and `image_rm`, result size,
duration and ok/error. Never typed text, file data, file paths, exec
arguments after `argv[0]`, stdin or error messages. Logs rotate at 10 MiB (three kept) and outlive `stallo rm`. An
agent call that cannot be logged is refused.

Known limitation: in dev mode the daemon runs as the developer's own user, so
it is no boundary against other processes of that user. Production mode runs
the daemon as a dedicated `stallo` user.
