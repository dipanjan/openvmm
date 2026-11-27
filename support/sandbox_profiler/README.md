# Sandbox Profiler

Without this tool, developers must identify a worker's resource requirements
and write its sandbox profile manually, which is tedious and error-prone.
`sandbox_profiler` translates recorded worker behavior into a candidate
profile by converting observed filesystem, network, and system call activity
into the corresponding sandbox policy.

Automatic profile generation has two steps. First, run OpenVMM with worker
tracing enabled. OpenVMM runs VM-related work in separate Mesh worker
processes, with each worker performing a specific function such as running a
VM or emulating a device. The tracer records the files, network endpoints, and
system calls used by the selected worker. Second, run
`sandbox_profiler` against the trace to generate the candidate Rust
sandbox profile.

## Build

Build the standalone profile-builder binary with:

```shell
cargo build -p sandbox_profiler
```

The executable is:

```text
target/debug/sandbox_profiler
```

## Collect worker traces

Worker tracing follows each separate Mesh worker with `ptrace`. It requires
separate worker processes and is not available in single-process mode, where
OpenVMM runs the control logic and all worker roles in one process.

Create a directory for the traces and pass it to OpenVMM:

```shell
mkdir -p <TRACE_DIR>

OPENVMM_SANDBOX_DISABLE=1 \
target/debug/openvmm \
    --worker-trace-dir <TRACE_DIR> \
    --processors 4 \
    --memory 2GB \
    --kernel /path/to/vmlinux \
    --initrd /path/to/initrd \
    --cmdline "console=ttyS0 single" \
    --com1 console
```

`OPENVMM_SANDBOX_DISABLE=1` disables sandbox application at runtime in debug
builds so tracing can observe the resources required by an unrestricted
worker. Release builds ignore this environment variable. Each worker writes
one `.jsonl` trace file named:

```text
worker-<worker-name>.<pid>.jsonl
```

The seccomp filter reports only profile-relevant filesystem, network, and
file-descriptor tracking system calls, plus the system calls in the platform
denylist, to `ptrace`. Other system calls execute normally without being
intercepted, which reduces the performance impact on the worker. OpenVMM
validates every configured denial before launching a traced worker and stops
with an error if tracing support for a configured name is missing.

## Generate a profile

Run the standalone profile-builder binary against the traces collected in the
previous step:

```shell
target/debug/sandbox_profiler \
    <TRACE_DIR> <WORKER> \
    [--profile-dir <PROFILE_DIR>]
```

`<TRACE_DIR>` is the directory created in the trace-collection step. The
profile builder searches this directory and its subdirectories for matching
trace files.

`<WORKER>` is the worker name from
`worker-<worker-name>.<pid>.jsonl`.

`--profile-dir <PROFILE_DIR>` is optional. Without it, the profile builder writes
the generated profile to `<TRACE_DIR>/<WORKER>_worker.rs` and a detailed report
to `<TRACE_DIR>/<WORKER>_worker.log`. With a profile directory, both files are
written there. The Rust file starts with a generated-profile comment, creates a
named deny-all builder, and adds permissions in commented sections. Each nonempty
filesystem permission category has one pathname array and one loop that grants
access only when the resolved path exists on the worker. Syscall and network
configuration follow these loops, and the function returns the builder.
The log contains the trace count, observed filesystem
and network accesses, observed syscalls, and observed policy denials.

The profile builder uses the platform denylist exposed by the `sandbox`
crate.

The generated profile is a starting point and must be reviewed before it is
integrated into the worker.

#### Filesystem policy

For accesses outside the worker's initial working directory, the profile builder
grants exact absolute pathnames using the operation's requested permissions,
including failed accesses and accesses without a recorded result. Paths beneath
the initial working directory become relative grants and ordinarily share one
read/execute directory grant, as described below.
For example, accessing `/etc/hosts` grants `/etc/hosts`, never its parent `/etc`.
Files, directories, symlinks, and unknown object types retain their observed paths,
without consulting the profiler host's filesystem. An independently observed
directory can still receive a directory grant; normalization removes descendants
already covered by that observed ancestor, without inventing ancestor grants.

Syscall results and errno remain in the trace and observation log.
A nonexistent pathname is still emitted as a
candidate entry in its permission array. The generated loop checks `Path::exists()`
when constructing the profile and skips missing sources, matching the built-in
worker profiles. Failed probes remain in the trace and report, and existing paths
are still granted regardless of the traced result. Entries are not widened to existing parents,
and exact file grants do not authorize creating, renaming, or deleting parent
directory entries.

Filesystem observations use `file_path, access mode, retval`, for example
`/usr/lib/libc.so.6, RO, SUCCESS` or `/denied/state, RW, EACCES`.
Successful results appear as `SUCCESS`. Error names come from the trace's errno
when available, otherwise from the negative syscall result. Unmapped error
numbers appear as `ERRNO_<number>`; missing outcomes appear as `UNKNOWN`.
Each resolved requested path is recorded. A differing inspected accessed path
is recorded separately with the same access mode and result.

For relative pathname operations, `path_base` records the directory used to
resolve `path`. For empty-path descriptor operations, the tracer preserves the
original `path: ""` and records the descriptor's object in `path_base` at syscall
entry from `/proc/<tid>/fd/<dirfd>`,
or `/proc/<tid>/cwd` for `AT_FDCWD`. This applies to `newfstatat`, `statx`, and
`faccessat2` with `AT_EMPTY_PATH`, and to `readlinkat` with an empty pathname.
The filesystem observation uses `path_base` directly when `path` is empty.
Non-path descriptor descriptions, such as `anon_inode:[eventpoll]`, and deleted-file
annotations are preserved. When `path_base` is unavailable, the
observation uses an explicit description such as
`<NO_PATH_BASE; statx; dirfd: 8>, RO, SUCCESS`. Valid absolute descriptor targets
follow the same requested/accessed path comparison and grant processing as
other paths. Non-path descriptions and deleted-file annotations remain
observations only.

Read access to a successfully inspected regular file produces `.read_exec(...)`
when its captured `is_exec` is true.
Otherwise it produces `.read(...)`. If several successful snapshots disagree,
any snapshot with execute bits keeps execution available, independent of event order.
The observation log still describes the syscall's requested RO/RW access.
Read access under `/sys` always produces `.read(...)`, which allows reads and
directory traversal but not execution. Directories, other object types, failed
accesses, and unavailable execution metadata retain the conservative
`.read_exec(...)` fallback outside restricted ancestors.
An observed read-only directory above a known non-executable file uses `.read(...)`;
explicit executable file descendants retain separate `.read_exec(...)` grants.
Write access produces non-executable `.read_write(...)` entries regardless of `is_exec`.
This is a mode-bit heuristic, not evidence of executable mappings: shared libraries
without execute bits can still need executable mappings, so review their grants.
Ordinary CWD accesses share a broad directory grant unless a requested/accessed
path pair needs precise permissions.
`/proc` and `/tmp` are provided by the sandbox. Accesses remain in the
observations without additional pathname grants. Root-wide grants are also
excluded.

The tracer handles `open` on x86/x86-64 and `openat` on all supported architectures.
`open` uses the pathname in argument 0 and flags in argument 1, with relative
paths resolved against the tracee's CWD. `openat` uses the directory descriptor
in argument 0, pathname in argument 1, and flags in argument 2.

All inspected filesystem syscalls use `populate_path_metadata()` to record one
`path_metadata` object containing `type`, `is_exec`, and `path`. The helper opens
an inspection handle with `O_PATH | O_CLOEXEC`, reads its metadata, derives
`is_exec` from execute-permission bits, and captures the handle's pathname.
It does not open the file or device for content I/O. Unavailable fields are null;
failed inspection records `{"type": "unknown", "is_exec": null, "path": null}`.
Failed syscalls emit null metadata. The profiler accepts only the new schema.

For successful `open`/`openat`, the source is the returned FD through
`/proc/<tid>/fd/<fd>`. For `statx`, `newfstatat`, and other pathname operations,
the source is resolved through the worker's root, CWD, or directory FD.
Supported empty-path accesses inspect the FD or CWD itself. The helper honors
the syscall's symlink semantics, including `AT_SYMLINK_NOFOLLOW` for stat calls.
`unlinkat` captures metadata before execution, saves it in `PendingSyscall`,
and emits it only on success. Other captures happen at syscall exit.

Confirmed character/block devices produce exact `.device(...)` grants
instead of ordinary filesystem grants, including metadata-only queries and
`O_PATH` opens. Classification uses captured metadata, including through symlinks.
Unknown paths beneath `/dev`, including failed lookups such as `/dev/sev`,
also produce device grants. Known regular files, directories, symlinks, FIFOs,
and sockets retain ordinary grants even beneath `/dev`. Classification never
inspects the profiler host's filesystem.

The profiler compares the resolved requested pathname with `path_metadata.path`.
When both are valid and different, it records grants for both using the same
syscall access and captured metadata. For example, read-only access through
`/work/config` to `/shared/config` generates
`.read(...)` grants for both paths. If the initial working directory is `/work`,
the requested grant becomes `cwd.join("config")` and the accessed grant stays
`/shared/config`. Filesystem resolution uses the trace's recorded `path_base`
and `path_metadata.path`; the profiler tracks only network FD scopes.
Equal paths are recorded once;
unavailable metadata retains the requested-path behavior. Root, `/proc`, and `/tmp`
exclusions apply to each path.

Device grants remain separate during grant normalization. Independently observed
directory accesses are preserved; read-only ancestors of write or device grants use
`.read(...)` so their mount restrictions compose with the device exception.
Review these ancestors if executable files are also needed beneath them.
The current `.device(...)` API permits read/write/ioctl access even if the
observed open was read-only. Filesystem logs retain `file_path, access mode, retval`.
Device paths anchored to the worker's CWD retain exact `.device(...)` exceptions
resolved against the runtime CWD, alongside the ordinary CWD grant.

The tracer records the worker's startup `cwd` in `trace_started`, before releasing
the child. Each decoded pathname contains `path_base` followed by the original
`path`. For `AT_FDCWD` the base is the calling thread's CWD; otherwise it is the
directory-FD target. Results, errno, syscall numbers, and process/thread IDs are
preserved. Trace events omit timestamps, durations, and the trace output pathname.

Every generated profile puts the runtime CWD first in the read/execute array,
independently of observed paths or alias relationships:

```rust
let cwd = std::env::current_dir().unwrap_or_default();
for path in [
    cwd.to_str().unwrap_or_default(), // Allow read/execute access to the worker's working directory.
    "/usr/lib/libc.so.6",
] {
    let path = std::path::Path::new(path);
    if path.exists() {
        profile = profile.read_exec(path);
    }
}
```

This blanket grant permits read/execute access throughout the worker's current
directory. It does not add write or device-I/O permissions. Observed CWD-relative
grants share `policy_filesystem` with absolute grants; each path's absolute or
relative form identifies its anchor. Normalization removes read/execute grants covered
by the blanket policy, including `"."`, and retains read-only, read-write, and device
paths. Executable exceptions beneath read-only grants remain explicit. Paths
containing `..` are retained because symlink traversal can resolve them outside CWD.
Resolve retained paths with `cwd.join(path)` at runtime, keeping external targets
absolute.
Writable descendants can overlap the blanket RX grant; the current sandbox's
write/execute-overlap validation rejects such profiles. Sandbox enforcement is
unchanged by this profiler policy.
Normalization minimizes the unified grant set while keeping absolute and relative
ancestor coverage separate. For example, a
read-only open through `/etc/alias` followed by a read-write open directly on
its target `/run/file` retains `.read("/etc/alias")` and
`.read_write("/run/file")`. Execute-bit observations accumulate per path;
previously recorded aliases are updated only when they appear in a new event.
Exact paths, lookup bases, and results remain in the trace, and resolved
paths and results remain in the observation log. The captured container directory
is not embedded in generated grants.
Requested and accessed paths use the same conversion: strip the recorded initial
working directory from each absolute path when it is a path-component prefix,
otherwise keep the path absolute. This also applies to explicitly absolute
syscall pathnames. For initial directory `/work`, `/work/config` becomes `config`,
`/work` becomes `.`, and `/worker/config` stays absolute.
Directory-FD lookups resolve against the recorded `path_base`, including through
duplicated descriptors. Relative and empty requested paths require a valid absolute
`path_base`; missing, null, or invalid bases leave the requested path unresolved.
An available inspected accessed path is still processed independently.
Resolved paths then use the same conversion without retaining a separate relative FD path.
Requested paths preserve `..` when combining the base and pathname and when
converting to relative grants: `/work/link/../config` becomes `link/../config`,
because collapsing `link/..` could change the target when `link` is a symlink.
The shared CWD grant does not authorize paths outside that directory. No
profiler-host filesystem lookup is used.

All generated functions return `Builder`, matching the built-in profiles.
Construct them inside worker initialization, before sandbox application or CWD
changes: `let profile = vm_worker().build();`. A failed runtime CWD lookup or
non-UTF-8 CWD produces an empty string, which the existence check skips; absolute
candidates are still processed by the same loop.
No fallback directory is granted. These remain candidate profiles.

Absolute grants are minimized without inventing parents or comparing them with
captured CWD-relative locations. The report's CWD policy contains one read/execute `"."`
grant and any exact relative device exceptions when CWD-anchored accesses were observed. A changed CWD
underneath the startup directory shares this directory grant. Lookups outside
that directory remain absolute, even when the syscall pathname was relative.
The initial working directory comes only from `trace_started`; lookup bases do
not replace it. Unresolvable lookup roots remain observations.

#### Network policy

The profile builder generates the narrowest network policy supported by the
sandbox that covers the successful IP activity in the trace. It generates
`Network::None` when no IP communication is observed, `Network::Loopback` when
all observed endpoints are loopback addresses, and `Network::Unrestricted`
when an external endpoint is observed or the destination cannot be determined.
Because unrestricted networking retains the caller's network namespace, review
that result before integrating the generated profile.

#### System call policy

The profile builder reads the platform system call denylist from the
configuration file selected by the `sandbox` crate. It removes entries
observed in the worker trace and writes the remaining denials to the generated
profile. It validates the configured names before reading the trace files and
stops with an error if tracing support for a configured name is missing.

The sandbox also applies its built-in mandatory syscall restrictions whenever
system call filtering is enabled. They are defined in
`support/sandbox/src/unix/seccomp.rs` and are maintained by the sandbox
implementation rather than duplicated here.
