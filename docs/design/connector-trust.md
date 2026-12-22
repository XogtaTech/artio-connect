# Connector trust: signatures and a sandbox

Status: **implemented** in `trust/`, `cmd/artio-connect-sign/` and
`process/`. This note is the design; the README says what is enforced, and
on which OS.

## 1. The problem

A connector executable (`artio-connector-<name>` in the platform's
connectors directory) is run by the platform, as the platform's account,
with the source's credential on its standard input. Before this change
nothing tied the file to whoever wrote it, and nothing limited what it could
do once running: anyone who could write one file into the directory could
read every credential a connector is given, the platform's own environment
through `/proc`, and anything else the account can reach.

Two separate questions, answered separately:

1. **Is this the program I meant to run?** Signatures (section 2).
2. **If it is, and it is buggy or turns hostile, what can it reach?** A
   sandbox (section 3).

Both are small on purpose: Go's standard library (`crypto/ed25519`,
`crypto/sha256`) and `golang.org/x/sys/unix`. No cgo, no signing service, no
certificate chains.

## 2. Signatures

### What is signed

A **manifest**, a small JSON object:

```json
{"format":1,"name":"mongodb","version":"0.3.0",
 "sha256":"<hex SHA-256 of the executable>",
 "capabilities":{"network":"tcp-ports","tcp_ports":[27017]}}
```

- `name` is the executable's name without `artio-connector-` (and `.exe`).
- `sha256` binds the manifest to exactly one file.
- `capabilities` is what the publisher says the program needs.
  `network` is `"any"` (the default if absent), `"none"` (no network: no
  socket but a Unix-domain one), or `"tcp-ports"` with a list of TCP ports
  it may connect to (UDP stays open, for DNS). Hosts cannot be expressed: the
  Linux kernel mechanism used (Landlock) restricts TCP by port only, and a
  list of hosts the platform could not enforce would be a promise, not a
  control.
- Unknown fields are refused, so that a future manifest which restricts
  something new is never read by an older platform as if it did not.

The signature is Ed25519 over `"artio-connector-manifest-v1\x00"` followed by
the manifest's bytes exactly as they appear in the signature file. It sits
next to the executable as `artio-connector-<name>.sig`:

```json
{"format":"artio-connector-signature/1","key_id":"<16 hex>","manifest":{...},"signature":"<base64>"}
```

The `.sig` name has a dot in it, so the loader, which only considers
`artio-connector-[a-z0-9][a-z0-9_-]*`, never runs it.

### Keys

- Public key: one line, `artio-ed25519 <base64 of 32 bytes> [comment]`.
  The key id is the first 8 bytes of SHA-256 of the key, in hex.
- Secret key: `artio-ed25519-secret <base64 of the 32-byte seed>`, written
  mode 0600; the signing tool refuses one that group or others can read.
  On Windows there are no mode bits and that check is not made: keep the key
  in a directory only its owner can read, such as the user's profile.
- `ARTIO_CONNECTORS_TRUSTED_KEYS` names a file of public-key lines, or a
  directory whose `*.pub` files are read. Blank lines and `#` comments are
  allowed.

### Policy

| configuration | unsigned / bad signature | signed by a trusted key |
|---|---|---|
| `ARTIO_CONNECTORS_TRUSTED_KEYS` set | **refused**, nothing in the directory is loaded | runs, with its manifest's capabilities |
| not set | runs (as before), one warning per process | runs; the signature is not checked, and its capabilities are not used |

- *Refuse when trust is configured, warn otherwise.* An operator who set
  trusted keys has said what they trust; anything else is refused before it
  is executed, not even asked to `describe` itself. An existing install has
  configured nothing, so it keeps working, and is told once that signatures
  are not checked. Setting the variable to a file that does not exist, or
  holds no keys, is an error, never a quiet fallback to "no checking".
- Refusal is all-or-nothing for the directory, like the loader's other
  errors, so a platform never answers with a half-loaded list of kinds.
- The platform's existing `ARTIO_CONNECTORS_ALLOW` digest allow-list (in
  artio-extract) still works, before and independently of signatures. When
  it is set, the unsigned warning is not printed: the operator has pinned
  every digest.
- The digest is checked again each time the executable is run, not only at
  load, and what runs is exactly the bytes that were hashed, never whatever
  the path names a moment later:
  - **Programs on Linux** are hashed through an open descriptor, and that
    descriptor is executed: with `execveat` by the sandbox launcher, or as
    `/proc/self/fd/3` with the sandbox off. Replacing or renaming the file
    after the check changes nothing. The descriptor is the file itself, so
    its contents are only as safe as its own write permission. **Residual:**
    a process that can write the file (one running as the platform's
    account, if that account owns it) can rewrite it in place after the
    hash and before `execveat`; once the program runs, the kernel refuses
    writes to it (`ETXTBSY`), and a writer holding it open makes the exec
    fail. Copying every program into a sealed memfd would close the window,
    at the cost of a copy per run and of `/proc/self/exe` no longer naming
    the installed file; instead, install connectors read-only to the
    platform's account (owned by root, say), which closes it, or at the
    least writable only by that account.
  - **Programs on macOS, Windows and the BSDs**, which cannot execute an
    open file, are copied into the run's private directory (mode 0700,
    created by the platform and removed when the run ends), the copy is
    hashed, and the copy is executed. Neither replacing the file nor
    rewriting it in place reaches the run. **Residual:** the copy belongs to
    the platform's account, so a process of that account could rewrite it
    between its hash and its exec.
  - **`#!` scripts** (any OS but Windows): the verified bytes are the
    script, `#!` line included. That line is read from the bytes that were
    hashed and resolved once, at load: the interpreter must be an absolute
    path to an executable, and at most one argument follows it, as Linux
    reads the line. `#!/usr/bin/env NAME` is resolved to NAME's absolute
    path on the `PATH` connectors are given (relative entries skipped) and
    that program is run directly; an `env` line with options is left to
    `env`. Each run copies the script, checks the copy, and runs the pinned
    interpreter on the copy, as `<interpreter> [<argument>] <copy> <verb>`.
    On Linux the copy is a memfd sealed against every change
    (`F_SEAL_WRITE`, `_GROW`, `_SHRINK`, `_SEAL`) before it is hashed, handed
    to the interpreter as `/proc/self/fd/3`: no process, the platform's own
    account included, can change it. The copy holds at most
    `Options.MaxScriptBytes` (the platform's own setting, 16 MiB when
    0; a negative value is refused with `ErrNegativeLimit` at load): a script over it is refused with `ErrScriptTooLarge` at load,
    and a file grown past it since is refused by the copy, which stops
    reading at the limit. Elsewhere it is a file in the run's
    private directory as above, with that residual. A script is therefore
    one self-contained file: files beside it are not covered by its
    signature, and `$0` is the copy. The interpreter is the system's own program and
    is not signed; the log line names it. A signed script whose interpreter
    cannot be resolved is refused at load and never run.

### The signing tool

`go run github.com/xogtatech/artio-connect/cmd/artio-connect-sign`:

```sh
artio-connect-sign keygen -out ./release            # release.key (0600) + release.pub
artio-connect-sign sign -key release.key -version 0.3.0 \
    -network tcp-ports -tcp-port 27017 artio-connector-mongodb
artio-connect-sign verify -keys release.pub artio-connector-mongodb
```

It is called `artio-connect-sign`, not `artio-connector-sign`, so that it can
never be mistaken for a connector if it lands in a connectors directory.

### Who holds which key

Two ways to use this, both supported by the same files:

- **The operator signs.** An operator who builds connectors from source (the
  documented way to install one today) generates their own key, signs what
  they built and reviewed, and trusts only that key. Nothing from the
  publisher is needed. This works now.
- **The publisher signs.** Xogta would sign the binaries it publishes with a
  release key, and publish the public key in the repository and on the
  website so that operators can pin it. No such key exists yet and none is
  committed anywhere; tests generate throwaway keys. When one is made:
  - generate it offline (`artio-connect-sign keygen`) on a machine that is
    not used for anything else, keep the secret file and an encrypted backup
    offline (two people, two places);
  - put the secret in a GitHub Actions **environment** secret
    (`ARTIO_CONNECTOR_SIGNING_KEY`) on a `release` environment that only
    tag pushes can use and that requires a reviewer's approval;
  - the release job builds, signs (`artio-connect-sign sign -key <file from
    the secret>`), verifies against the committed public key, and attaches
    the executable and its `.sig`; the key file is written to the runner's
    temp directory and removed in the same step;
  - rotation: publish the new public key beside the old, sign with the new,
    drop the old after a release cycle. Revocation is the same: remove the
    key from the trusted file. There is no online revocation list.
  - artio-connector-mongodb's RELEASE.md carries the workflow steps,
    disabled until the secret exists.

## 3. The sandbox

### Where

Linux only. On macOS, Windows and the BSDs there is no sandbox: signatures
are checked, the environment is minimal and the credential travels on stdin,
as before, and that is all. `sandbox-exec` on macOS is deprecated and its
profile language undocumented; it is not used.

### How it is applied

Go cannot run code between `fork` and `exec`, so the restrictions are put
on by a launcher: the platform re-executes **itself** (`/proc/self/exe`)
with `argv[0] = artio-connect-sandbox`. The `process` package's `init`
recognises that, applies the plan it was handed in an environment variable
(which it removes), and `exec`s the connector. Landlock, seccomp and
`no_new_privs` are per-thread, so the launcher locks its OS thread and execs
from it; all three survive `execve` and are inherited by anything the
connector starts. Every platform that uses this package is therefore its own
launcher, without a separate binary to install.

What to apply is decided once per executable in the platform (the plan),
from what the kernel supports; the launcher applies exactly that plan and
fails the run if any part of it fails. So the log line the platform prints
when it loads a connector is what every run of it gets.

### What is applied

1. **`no_new_privs`.** A setuid program the connector runs gains nothing.
2. **rlimits.** `RLIMIT_CORE = 0`: a crash does not write the credential to
   a core file. No memory or CPU limits; those depend on the source and
   belong to the service manager (systemd, cgroups).
3. **A minimal environment** (unchanged: the fixed list and
   `ARTIO_CONNECTOR_*`), with `HOME` and `TMPDIR` pointed at the run's own
   empty directory, which is also its working directory.
4. **Landlock** (kernel 5.13+). The filesystem is denied except:
   - read and execute: the connector's own executable (the verified
     descriptor, or the path when nothing was verified; not the connectors
     directory, so it cannot read other connectors or their signatures), and
     the system program and library directories (`/usr`, `/lib*`, `/bin`,
     `/sbin`, and `/nix/store` where it exists). A file a connector ships
     beside itself is granted with `ARTIO_CONNECTORS_SANDBOX_READ`; reading
     is enough for a shared library, which the dynamic loader maps rather
     than executes;
   - read: the files a program needs to resolve names, find certificates and
     time zones (`/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`,
     `/etc/ssl`, `/etc/pki`, `/etc/passwd`, `/etc/localtime`, ...), its own
     `/proc/self`, `/proc/cpuinfo`, `/proc/meminfo`, the cgroup and CPU
     topology files under `/sys`, `/dev/urandom`; and any paths the operator
     lists in `ARTIO_CONNECTORS_SANDBOX_READ` (a TLS CA file, say);
   - read and write: its private temporary directory and `/dev/null`.
   - Not `/proc` in general: the platform's `/proc/<pid>/environ` holds the
     credentials the minimal environment withheld.
   - Network (ABI 4+, kernel 6.7+): when a signed manifest declares
     `"none"` or `"tcp-ports"`, TCP `connect` is limited to those ports (none
     for `"none"`) and TCP `bind` is denied. Landlock has no UDP rules, so
     for `"tcp-ports"` **UDP is not restricted** (DNS keeps working, and so
     would anything else over UDP), and **hosts are not**: port 443 allowed
     is port 443 anywhere. `"none"` is closed by seccomp instead (item 5).
     **An unsigned connector, or one whose manifest says `"any"`, has an
     unrestricted network**, by design: nothing signed says what it needs.
     The log line says `network NOT restricted (unsigned connector: ...)` or
     `(its signed manifest says any)`. Production trusts keys and runs
     strict.
   - Scopes (ABI 6+, kernel 6.12+): signals and abstract Unix sockets are
     limited to the connector's own processes.
   - Unix sockets by path (ABI 9+, kernel 7.1+, `RESOLVE_UNIX`): connecting
     to one outside the sandbox (a Docker socket the account can reach, say)
     is denied. On older kernels it is not, except in strict mode, which
     refuses every Unix socket with seccomp instead (item 5).
   Rights the kernel does not know are left unhandled (best effort), and the
   log line names the ABI and, for each right it lacks, what that leaves
   unrestricted. In full:

   | right | Landlock ABI | Linux | without it, a connector can |
   |---|---|---|---|
   | filesystem rules | 1 | 5.13 | read, write and run anything the account can |
   | `LANDLOCK_ACCESS_FS_TRUNCATE` | 3 | 6.2 | truncate any file the account can write (`truncate(2)`) |
   | `LANDLOCK_ACCESS_NET_CONNECT_TCP`, `_BIND_TCP` | 4 | 6.7 | ignore a `tcp-ports` manifest |
   | `LANDLOCK_ACCESS_FS_IOCTL_DEV` | 5 | 6.10 | use any `ioctl` on the device files it may open |
   | `LANDLOCK_SCOPE_SIGNAL` | 6 | 6.12 | signal any process of the account, the platform included |
   | `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` | 6 | 6.12 | connect to abstract Unix sockets outside the sandbox |
   | `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` | 9 | 7.1 | connect to any Unix socket the account can reach by path |

   ABI 2 (`REFER`) needs no entry: without it, moving a file between
   directories is always denied. ABIs 7 and 8 add logging and thread
   synchronisation, not rights; ABI 10's UDP rules are not used yet.
5. **seccomp-bpf**, a **deny-list**, on amd64 and arm64: `ptrace`,
   `process_vm_readv/writev`, `pidfd_getfd`, `kcmp`, `mount` and the new
   mount API, `umount2`, `pivot_root`, `chroot`, `setns`, `unshare`, `clone`
   with namespace flags, `kexec_*`, `init_module`/`finit_module`/
   `delete_module`, `bpf`, `perf_event_open`, `keyctl`/`add_key`/
   `request_key`, `userfaultfd`, `io_uring_*`, `open_by_handle_at`,
   `reboot`, `swapon/off`, `acct`, `quotactl`, clock and host-name setters,
   `syslog`, and on amd64 `iopl`, `ioperm`, `uselib`. They fail with
   `EPERM` (`clone3` with `ENOSYS`, so that C libraries fall back to `clone`,
   whose flags the filter can see). A syscall from another ABI (i386 or x32
   on amd64) kills the process. For a signed `"none"` manifest the filter
   also refuses `socket()` with `EPERM` for every address family but
   `AF_UNIX`: no TCP, UDP, raw, packet or netlink socket, which is what
   makes `"none"` mean no network (the platform hands the connector no
   socket either: its standard streams are pipes). In strict mode on a
   kernel whose Landlock lacks `RESOLVE_UNIX` (ABI 6 to 8), the filter also
   refuses `socket(AF_UNIX)` and `socketpair()` of datagram sockets with
   `EPERM`: no Unix socket by path or abstract name (see Modes). A
   deny-list is not a sandbox on its own:
   everything not listed is allowed, and the filter's job is to take away
   the calls that let one process reach into another or into the kernel.
6. **Not done:** user or mount namespaces. Ubuntu 24.04 restricts
   unprivileged user namespaces by default, so this would work on some
   hosts and not others; Landlock gives the filesystem restriction without
   it.

### Modes

`ARTIO_CONNECTORS_SANDBOX`:

- unset or `on` (default): apply what the kernel supports, and say what that
  was. A kernel without Landlock or seccomp gets what remains, and the log
  says what is missing.
- `strict`: refuse to run a connector unless every restriction the sandbox
  makes can be applied: seccomp, and Landlock ABI 6 or later (Linux
  6.12+), which has every right in the table above but `RESOLVE_UNIX`. The
  refusal names the kernel's ABI, the ABI needed, and each right that would
  be missing with what it leaves open. On ABI 6 to 8 strict closes Unix
  sockets with seccomp instead of `RESOLVE_UNIX`: `socket(AF_UNIX)` and
  datagram `socketpair()` fail with `EPERM` (a datagram socket can be sent
  to a named one; a connected stream pair reaches nothing), so a connector
  reaches no Unix socket, by path or abstract name, and the log line says
  `no Unix sockets`. Requiring ABI 9 instead would make strict refuse every
  kernel before 7.1, the enterprise distributions' included; the seccomp
  rule is the stronger of the two (it also takes the connector's own Unix
  sockets), and from ABI 9 Landlock's narrower rule is used. On a non-Linux
  OS strict refuses everything.
- `strict-degraded`: strict for a kernel below ABI 6, chosen by the
  operator by name and never selected automatically (an unknown or empty
  value is never it). It needs Landlock, seccomp and, for a `"tcp-ports"`
  manifest, ABI 4; it applies every Landlock right the kernel has, and
  seccomp stands in where a rule can: before ABI 3, `truncate(2)` fails
  (`ftruncate` and `O_TRUNC` need a writable descriptor, which Landlock
  confines to the private directory); before ABI 6, `kill`, `tgkill`,
  `rt_sigqueueinfo` and `rt_tgsigqueueinfo` reach only the connector's own
  pid (the launcher's, kept across `exec`) and `tkill` and
  `pidfd_send_signal` fail, which is narrower than Landlock's scope (no
  signal to its own children, and a child cannot signal itself), because
  seccomp cannot see the process tree; before ABI 9, no Unix socket, as in
  strict. Before ABI 5 device `ioctl`s are **not** enforced: seccomp
  cannot tell a device's descriptor from another. The platform logs one
  `WARNING:`, at the first load and not per connector, naming the kernel's
  ABI and only what that ABI leaves unenforced or to seccomp (on ABI 6 to 8
  `RESOLVE_UNIX` alone, as strict does; from ABI 9 nothing, and no
  warning), and `process.Connector.Sandbox` (`SandboxReport`) records
  the mode, the ABI and both lists, for the platform's run evidence. On ABI
  6 or later it is strict. On a non-Linux OS it refuses everything.
- `off`: run as before. For a connector that needs filesystem access the
  sandbox denies, prefer `ARTIO_CONNECTORS_SANDBOX_READ`.

## 4. What this does not do

- It does not make an untrusted connectors directory safe on its own. A
  verified run executes the bytes that were checked (section 2), but without
  trusted keys nothing is checked and the path is run, and on Linux the
  executed descriptor is the installed file, so the files must not be
  writable by anything but the platform's account, and are best not
  writable by it either (section 2).
- A signed connector is one somebody vouched for, not one that is correct.
  The sandbox is what limits a signed connector that is wrong.
- The sandbox does not hide the credential from the connector, which needs
  it, nor stop it sending its data or the credential to any host on an
  allowed port, or, under `"tcp-ports"`, anywhere over UDP.
- No resource limits beyond core dumps.
- No revocation beyond editing the trusted-keys file.
