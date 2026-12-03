//! PDF parsing in a short-lived, contained helper process.
//!
//! The PDF library decompresses streams with no limit (a 1.5 MB file can demand
//! gigabytes), and there is no reliable way to measure a PDF before the library
//! touches it. So the server never hands PDF bytes to the library: each
//! `pdf_info` / `pdf_extract` call runs `<this executable> --pdf-worker`, which
//! reads one request from stdin, runs the pure functions in
//! `tools::document`, writes one JSON reply to stdout and exits.
//!
//! - **Parent side** ([`run`]): the call has already opened the file once,
//!   reserved work memory and read the bytes. It starts the helper with an empty
//!   environment (only `SystemRoot`), no console window and stderr discarded;
//!   on Windows the helper is put in a Job Object (memory limit, one process,
//!   killed when the job closes, no crash dialog) BEFORE the request is written;
//!   it waits at most until the call's deadline, then kills the helper; it reads
//!   at most [`MAX_OUTPUT`] bytes of reply. If the helper cannot be started or
//!   contained, the call fails: there is no in-process fallback.
//! - **Child side** ([`worker_main`]): no configuration, logging, network or
//!   file system; the request carries the PDF's bytes, never a path. An
//!   allocation the memory limit refuses ends the helper with
//!   [`EXIT_OUT_OF_MEMORY`] (see [`WorkerAlloc`]).
//! - Other systems: the helper is still a separate process with the time limit
//!   and the reply cap, but its memory is not capped in this release.
//!
//! Wire format (stdin): `u32` LE header length, the header as JSON
//! ([`Request`]), `u64` LE PDF length, the PDF bytes. Reply (stdout): one JSON
//! document, [`Response`].

use crate::errors::{ErrorCode, SurgicalError, SurgicalResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant};

/// The hidden command-line flag that runs the helper.
pub const WORKER_FLAG: &str = "--pdf-worker";
/// The request format; a helper from another build refuses a mismatch.
pub const PROTOCOL_VERSION: u32 = 1;
/// The most the parent reads from the helper's stdout (a page range whose
/// text is larger must be asked for in smaller pieces).
pub const MAX_OUTPUT: u64 = 4 * 1024 * 1024;
/// What one call reserves for its reply: reading it (at most [`MAX_OUTPUT`])
/// and parsing it into JSON values, which can take several times its size for
/// a reply made of many small page objects.
pub const REPLY_RESERVE: u64 = 64 * 1024 * 1024;
/// The longest request header the helper accepts.
pub const MAX_HEADER: u32 = 4096;
/// The largest PDF the helper accepts (the largest `max_pdf_file_size`).
pub const MAX_PDF: u64 = 1024 * 1024 * 1024;

/// Helper exit codes. Windows keeps a full 32-bit exit code, so the codes there
/// are distinctive; elsewhere the parent sees only the low 8 bits, so they are
/// small numbers that no common failure uses (not 0-2, 101, or 126 and up).
pub const EXIT_OK: i32 = 0;
/// The request could not be read (empty, truncated, oversized, other version).
#[cfg(windows)]
pub const EXIT_PROTOCOL: i32 = 0x5346_0001;
/// The request could not be read (empty, truncated, oversized, other version).
#[cfg(not(windows))]
pub const EXIT_PROTOCOL: i32 = 81;
/// The reply could not be written.
#[cfg(windows)]
pub const EXIT_OUTPUT: i32 = 0x5346_0002;
/// The reply could not be written.
#[cfg(not(windows))]
pub const EXIT_OUTPUT: i32 = 82;
/// An allocation was refused (the memory limit).
#[cfg(windows)]
pub const EXIT_OUT_OF_MEMORY: i32 = 0x5346_0003;
/// An allocation was refused.
#[cfg(not(windows))]
pub const EXIT_OUT_OF_MEMORY: i32 = 83;
/// The parent killed the helper (deadline or reply cap). Windows only: elsewhere
/// the helper is killed by signal and has no exit code of ours.
#[cfg(windows)]
pub const EXIT_KILLED: i32 = 0x5346_0004;

const MIB: u64 = 1024 * 1024;

/// The helper's memory limit for a PDF of `file_size` bytes: room for the
/// bytes, the parsed document and a page's decoded content. Measured: ordinary
/// PDFs peak at up to about 3.7 times their size (a 38 MB uncompressed
/// 9 000-page text file: 142 MiB), so 8 times the size plus 128 MiB keeps them
/// under half their limit; 192 MiB at least, 768 MiB (the large work-memory
/// lane) at most.
pub fn memory_limit(file_size: u64) -> u64 {
    file_size
        .saturating_mul(8)
        .saturating_add(128 * MIB)
        .clamp(192 * MIB, 768 * MIB)
}

/// What one call reserves in the shared work memory for its whole duration:
/// the helper's limit, the file's bytes in the parent, and the reply read and
/// parsed. It must fit the 768 MiB large lane, so the largest PDF a call can
/// read is 64 MiB (8 x 64 + 128 + 64 + 64 = 768).
pub fn reservation(file_size: u64) -> u64 {
    memory_limit(file_size)
        .saturating_add(file_size)
        .saturating_add(REPLY_RESERVE)
}

/// One job for the helper.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Job {
    Info,
    Extract {
        start: Option<u32>,
        end: Option<u32>,
    },
}

/// The request header.
#[derive(Serialize, Deserialize, Debug)]
pub struct Request {
    pub v: u32,
    pub job: Job,
}

/// The helper's reply.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    /// The tool's JSON.
    Ok(Value),
    /// The PDF could not be read: the detail of a `PDF_PARSE_ERROR`.
    ParseError(String),
}

// ─── Where the helper program is ────────────────────────────────────────────

static WORKER_EXE: RwLock<Option<PathBuf>> = RwLock::new(None);

/// Record the helper program (the server's own executable, captured once at
/// start).
pub fn set_worker_exe(exe: Option<PathBuf>) {
    if let Ok(mut w) = WORKER_EXE.write() {
        *w = exe;
    }
}

/// Per-thread settings for tests: the helper program, the deadline and the
/// memory limit. A tool call runs synchronously on its caller's thread, so a
/// test can change them without touching other tests.
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct Overrides {
    pub exe: Option<PathBuf>,
    pub deadline: Option<Duration>,
    pub memory_limit: Option<u64>,
}

#[derive(Clone, Debug, Default)]
#[doc(hidden)]
#[allow(dead_code)] // used by the tests (tests/pdf_worker.rs) through the library
pub struct LastRun {
    pub pid: Option<u32>,
    pub peak_memory: Option<u64>,
    pub limit: u64,
}

std::thread_local! {
    static OVERRIDES: std::cell::RefCell<Overrides> = std::cell::RefCell::new(Overrides::default());
    static LAST_RUN: std::cell::RefCell<LastRun> = std::cell::RefCell::new(LastRun::default());
}

/// Run `f` with `o` in effect on this thread (tests).
#[doc(hidden)]
#[allow(dead_code)] // used by the tests (tests/pdf_worker.rs) through the library
pub fn with_overrides<T>(o: Overrides, f: impl FnOnce() -> T) -> T {
    let old = OVERRIDES.with(|c| c.replace(o));
    let r = f();
    OVERRIDES.with(|c| c.replace(old));
    r
}

/// The process id, peak memory and limit of the last helper this thread ran
/// (tests and measurements).
#[doc(hidden)]
#[allow(dead_code)] // used by the tests (tests/pdf_worker.rs) through the library
pub fn last_run() -> LastRun {
    LAST_RUN.with(|c| c.borrow().clone())
}

fn worker_exe() -> Option<PathBuf> {
    OVERRIDES
        .with(|c| c.borrow().exe.clone())
        .or_else(|| WORKER_EXE.read().ok().and_then(|w| w.clone()))
}

// ─── Parent side ────────────────────────────────────────────────────────────

fn unavailable(step: &str, detail: impl std::fmt::Display) -> SurgicalError {
    SurgicalError::new(
        ErrorCode::InternalError,
        format!("PDF reading is unavailable: could not {step} the PDF helper process ({detail})."),
        "This is a problem with the server, not with the file. The operator should check that the server's executable is present and can start processes.",
    )
}

fn out_of_memory(limit: u64) -> SurgicalError {
    SurgicalError::new(
        ErrorCode::ResourceLimit,
        format!(
            "This PDF needs more memory to read than this server allows ({} MiB).",
            limit.div_ceil(MIB)
        ),
        "Ask for a smaller page range. The file may be damaged, or built to exhaust memory.",
    )
}

fn too_slow(limit: Duration) -> SurgicalError {
    SurgicalError::new(
        ErrorCode::ResourceLimit,
        format!(
            "Reading this PDF took longer than {} seconds.",
            limit.as_secs().max(1)
        ),
        "Ask for a smaller page range. The file may be damaged, or built to take a long time.",
    )
}

fn bad_reply(detail: impl std::fmt::Display) -> SurgicalError {
    SurgicalError::new(
        ErrorCode::InternalError,
        format!("The PDF helper process failed: {detail}."),
        "Try again; if it keeps failing, the file may be damaged. If the server's executable was just replaced, restart the server.",
    )
}

/// What became of one helper run.
#[doc(hidden)]
#[derive(Debug)]
pub struct RawOutcome {
    /// The exit code (`None` if the system gave none).
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    /// The reply passed [`MAX_OUTPUT`] (the helper was stopped).
    pub overflow: bool,
    /// The deadline passed (the helper was killed).
    pub timed_out: bool,
    pub pid: u32,
    /// The helper's peak committed memory (Windows).
    pub peak_memory: Option<u64>,
}

/// Everything the helper's stdin gets before the PDF bytes.
fn frame_prefix(job: &Job, pdf_len: u64) -> Vec<u8> {
    let header = serde_json::to_vec(&Request {
        v: PROTOCOL_VERSION,
        job: job.clone(),
    })
    .unwrap_or_default();
    let mut out = Vec::with_capacity(4 + header.len() + 8);
    out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(&pdf_len.to_le_bytes());
    out
}

/// A whole framed request (tests).
#[doc(hidden)]
#[allow(dead_code)] // used by the tests (tests/pdf_worker.rs) through the library
pub fn frame(job: &Job, pdf: &[u8]) -> Vec<u8> {
    let mut out = frame_prefix(job, pdf.len() as u64);
    out.extend_from_slice(pdf);
    out
}

/// Run the helper `exe` on `input` (the pieces of a framed request, written in
/// order), contained: memory
/// `limit` (Windows), killed at `deadline`, at most [`MAX_OUTPUT`] bytes read.
#[doc(hidden)]
pub fn run_raw(
    exe: &Path,
    input: Vec<Vec<u8>>,
    limit: u64,
    deadline: Instant,
) -> SurgicalResult<RawOutcome> {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(exe);
    cmd.arg(WORKER_FLAG)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(root) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root);
    }
    if let Some(dir) = exe.parent().filter(|d| !d.as_os_str().is_empty()) {
        cmd.current_dir(dir);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    // The job first: if it cannot be made, nothing is started.
    #[cfg(windows)]
    let job = job::Job::new(limit).map_err(|e| unavailable("contain", e))?;
    #[cfg(not(windows))]
    let _ = limit;
    let mut child = cmd.spawn().map_err(|e| unavailable("start", e))?;
    let pid = child.id();
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        if let Err(e) = job.assign(child.as_raw_handle()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(unavailable("contain", e));
        }
    }
    // Only now does the helper get its request (it does nothing before).
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(unavailable("connect to", "no pipes"));
    };
    let writer = std::thread::spawn(move || {
        for piece in input {
            if stdin.write_all(&piece).is_err() {
                break;
            }
        }
        // Dropping stdin closes it.
    });
    let overflow = std::sync::Arc::new(AtomicBool::new(false));
    let reader = {
        let overflow = std::sync::Arc::clone(&overflow);
        std::thread::spawn(move || {
            let mut stdout = stdout;
            let mut out = Vec::new();
            let _ = (&mut stdout).take(MAX_OUTPUT).read_to_end(&mut out);
            // One byte more than the cap is a refusal (read separately, so the
            // buffer never grows past the cap).
            let mut one = [0u8; 1];
            if out.len() as u64 == MAX_OUTPUT && matches!(stdout.read(&mut one), Ok(1)) {
                overflow.store(true, Ordering::SeqCst);
                out = Vec::new();
            }
            out
            // Dropping stdout here makes the helper's further writes fail.
        })
    };
    // Wait for the exit, the deadline, or an oversized reply.
    let mut timed_out = false;
    let status = loop {
        let lost = match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => false,
            // Cannot tell whether it runs: stop it rather than wait blind.
            Err(_) => true,
        };
        let now = Instant::now();
        if lost || now >= deadline || overflow.load(Ordering::SeqCst) {
            timed_out = now >= deadline;
            #[cfg(windows)]
            job.terminate(EXIT_KILLED as u32);
            let _ = child.kill();
            break child.wait().ok();
        }
        let slice = (deadline - now).min(Duration::from_millis(25));
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            job::wait(child.as_raw_handle(), slice);
        }
        #[cfg(not(windows))]
        std::thread::sleep(slice.min(Duration::from_millis(5)));
    };
    #[cfg(windows)]
    let peak_memory = job.peak_memory();
    #[cfg(not(windows))]
    let peak_memory = None;
    // The helper is gone (or killed): both pipes are closed, so these end.
    let stdout = reader.join().unwrap_or_default();
    let _ = writer.join();
    Ok(RawOutcome {
        code: status.and_then(|s| s.code()),
        stdout,
        overflow: overflow.load(Ordering::SeqCst),
        timed_out,
        pid,
        peak_memory,
    })
}

/// Run `job` on `pdf` in a contained helper. `Ok(Ok(json))` is the tool's reply,
/// `Ok(Err(detail))` a PDF parse error; `Err` is a limit, or the helper failing.
pub fn run(job: &Job, pdf: Vec<u8>, started: Instant) -> SurgicalResult<Result<Value, String>> {
    let o = OVERRIDES.with(|c| c.borrow().clone());
    let exe = worker_exe().ok_or_else(|| unavailable("find", "no helper program is set"))?;
    let limit = o
        .memory_limit
        .unwrap_or_else(|| memory_limit(pdf.len() as u64));
    let allowed = o.deadline.unwrap_or(crate::tools::workguard::CALL_DEADLINE);
    let input = vec![frame_prefix(job, pdf.len() as u64), pdf];
    let raw = run_raw(&exe, input, limit, started + allowed)?;
    LAST_RUN.with(|c| {
        *c.borrow_mut() = LastRun {
            pid: Some(raw.pid),
            peak_memory: raw.peak_memory,
            limit,
        }
    });
    if raw.timed_out {
        return Err(too_slow(allowed));
    }
    if raw.overflow {
        return Err(SurgicalError::new(
            ErrorCode::ResourceLimit,
            format!(
                "The text of this PDF is larger than {} MiB for one call.",
                MAX_OUTPUT >> 20
            ),
            "Ask for a smaller page range.",
        ));
    }
    match raw.code {
        Some(EXIT_OK) => {}
        Some(EXIT_OUT_OF_MEMORY) => return Err(out_of_memory(limit)),
        Some(EXIT_PROTOCOL) => return Err(bad_reply("it did not accept the request")),
        Some(c) => return Err(bad_reply(format!("it stopped with exit code {c:#x}"))),
        None => return Err(bad_reply("it stopped without an exit code")),
    }
    let reply: Response =
        serde_json::from_slice(&raw.stdout).map_err(|_| bad_reply("its reply was unreadable"))?;
    match reply {
        Response::Ok(v) if expected_shape(job, &v) => Ok(Ok(v)),
        Response::Ok(_) => Err(bad_reply("its reply had an unexpected shape")),
        Response::ParseError(d) => Ok(Err(d)),
    }
}

/// The reply has the fields the tool returns.
fn expected_shape(job: &Job, v: &Value) -> bool {
    let Some(o) = v.as_object() else {
        return false;
    };
    match job {
        Job::Info => o.get("total_pages").is_some_and(Value::is_u64),
        Job::Extract { .. } => {
            o.get("pages").is_some_and(Value::is_array)
                && o.get("total_pages").is_some_and(Value::is_u64)
        }
    }
}

// ─── Child side ─────────────────────────────────────────────────────────────

static IN_WORKER: AtomicBool = AtomicBool::new(false);

/// The server executable's allocator: the system allocator, except that in
/// helper mode an allocation the system refuses (the job's memory limit) ends
/// the process at once with [`EXIT_OUT_OF_MEMORY`], so the parent can tell a
/// memory limit from a crash. Outside helper mode it changes nothing.
pub struct WorkerAlloc;

#[cold]
fn refused() {
    if IN_WORKER.load(Ordering::Relaxed) {
        #[cfg(windows)]
        job::terminate_self(EXIT_OUT_OF_MEMORY as u32);
        // `_exit` ends the process at once: no exit handlers, no allocation.
        #[cfg(unix)]
        {
            extern "C" {
                fn _exit(status: i32) -> !;
            }
            unsafe { _exit(EXIT_OUT_OF_MEMORY) }
        }
    }
}

unsafe impl std::alloc::GlobalAlloc for WorkerAlloc {
    unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
        let p = std::alloc::System.alloc(l);
        if p.is_null() {
            refused();
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: std::alloc::Layout) -> *mut u8 {
        let p = std::alloc::System.alloc_zeroed(l);
        if p.is_null() {
            refused();
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) {
        std::alloc::System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: std::alloc::Layout, new: usize) -> *mut u8 {
        let q = std::alloc::System.realloc(p, l, new);
        if q.is_null() {
            refused();
        }
        q
    }
}

/// Read one framed request. Lengths are checked against fixed caps before
/// anything is read, and the PDF is read as it arrives (a length prefix alone
/// allocates nothing).
fn read_request(input: &mut impl Read) -> Option<(Job, Vec<u8>)> {
    let mut n4 = [0u8; 4];
    input.read_exact(&mut n4).ok()?;
    let header_len = u32::from_le_bytes(n4);
    if header_len > MAX_HEADER {
        return None;
    }
    let mut header = vec![0u8; header_len as usize];
    input.read_exact(&mut header).ok()?;
    let req: Request = serde_json::from_slice(&header).ok()?;
    if req.v != PROTOCOL_VERSION {
        return None;
    }
    let mut n8 = [0u8; 8];
    input.read_exact(&mut n8).ok()?;
    let pdf_len = u64::from_le_bytes(n8);
    if pdf_len > MAX_PDF {
        return None;
    }
    let mut pdf = Vec::with_capacity(pdf_len.min(16 * MIB) as usize);
    input.take(pdf_len).read_to_end(&mut pdf).ok()?;
    if pdf.len() as u64 != pdf_len {
        return None;
    }
    Some((req.job, pdf))
}

/// Run one job on in-memory PDF bytes (what the helper does).
#[doc(hidden)]
pub fn run_job(job: &Job, pdf: &[u8]) -> Response {
    use crate::tools::document::{pdf_extract_bytes, pdf_info_bytes};
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match job {
        Job::Info => pdf_info_bytes(pdf),
        Job::Extract { start, end } => pdf_extract_bytes(pdf, *start, *end),
    }));
    match r {
        Ok(Ok(v)) => Response::Ok(v),
        Ok(Err(d)) => Response::ParseError(d),
        Err(p) => Response::ParseError(format!(
            "panic: {}",
            crate::tools::document::panic_message(&*p)
        )),
    }
}

/// The helper's `main`: one request from stdin, one reply on stdout. Returns
/// the exit code.
pub fn worker_main() -> i32 {
    IN_WORKER.store(true, Ordering::Relaxed);
    let Some((job, pdf)) = read_request(&mut std::io::stdin().lock()) else {
        return EXIT_PROTOCOL;
    };
    let reply = run_job(&job, &pdf);
    drop(pdf);
    let Ok(bytes) = serde_json::to_vec(&reply) else {
        return EXIT_OUTPUT;
    };
    let mut out = std::io::stdout().lock();
    if out.write_all(&bytes).and_then(|_| out.flush()).is_err() {
        return EXIT_OUTPUT;
    }
    EXIT_OK
}

/// Mark the standard handles this process inherited as not inheritable, so a
/// helper started later inherits only the three pipes it is given (every
/// handle this program creates itself is non-inheritable already).
pub fn seal_std_handles() {
    #[cfg(windows)]
    job::seal_std_handles();
}

// ─── Windows: the job object ────────────────────────────────────────────────

#[cfg(windows)]
#[doc(hidden)]
pub mod job {
    use std::ffi::c_void;
    use std::time::Duration;

    pub type Handle = *mut c_void;

    pub const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
    pub const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0000_0100;
    pub const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x0000_0400;
    pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    const HANDLE_FLAG_INHERIT: u32 = 0x1;
    const STD_HANDLES: [u32; 3] = [-10i32 as u32, -11i32 as u32, -12i32 as u32];

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub struct JobObjectBasicLimitInformation {
        pub per_process_user_time_limit: i64,
        pub per_job_user_time_limit: i64,
        pub limit_flags: u32,
        pub minimum_working_set_size: usize,
        pub maximum_working_set_size: usize,
        pub active_process_limit: u32,
        pub affinity: usize,
        pub priority_class: u32,
        pub scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub struct IoCounters {
        pub read_operation_count: u64,
        pub write_operation_count: u64,
        pub other_operation_count: u64,
        pub read_transfer_count: u64,
        pub write_transfer_count: u64,
        pub other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub struct JobObjectExtendedLimitInformation {
        pub basic_limit_information: JobObjectBasicLimitInformation,
        pub io_info: IoCounters,
        pub process_memory_limit: usize,
        pub job_memory_limit: usize,
        pub peak_process_memory_used: usize,
        pub peak_job_memory_used: usize,
    }

    extern "system" {
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: i32, info: *mut c_void, len: u32) -> i32;
        fn QueryInformationJobObject(
            job: Handle,
            class: i32,
            info: *mut c_void,
            len: u32,
            returned: *mut u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn TerminateJobObject(job: Handle, exit_code: u32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
        fn GetCurrentProcess() -> Handle;
        fn TerminateProcess(process: Handle, exit_code: u32) -> i32;
        fn GetStdHandle(which: u32) -> Handle;
        fn SetHandleInformation(handle: Handle, mask: u32, flags: u32) -> i32;
        #[allow(dead_code)] // used by the tests (tests/pdf_worker.rs) through the library
        fn GetHandleInformation(handle: Handle, flags: *mut u32) -> i32;
    }

    /// One job object; closing it kills whatever is still in it.
    pub struct Job(Handle);

    // The handle is a kernel object handle, usable from any thread.
    unsafe impl Send for Job {}
    unsafe impl Sync for Job {}

    impl Job {
        /// A job whose processes may commit at most `limit` bytes each, that
        /// holds at most one process, kills it when closed, and ends it on an
        /// unhandled exception (no crash dialog).
        pub fn new(limit: u64) -> std::io::Result<Job> {
            let h = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
            if h.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            let job = Job(h);
            let mut info = JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_PROCESS_MEMORY
                | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
            info.basic_limit_information.active_process_limit = 1;
            info.process_memory_limit = usize::try_from(limit).unwrap_or(usize::MAX);
            let ok = unsafe {
                SetInformationJobObject(
                    job.0,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&raw mut info).cast(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(job)
        }

        pub fn assign(&self, process: std::os::windows::io::RawHandle) -> std::io::Result<()> {
            if unsafe { AssignProcessToJobObject(self.0, process.cast()) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn terminate(&self, code: u32) {
            unsafe {
                TerminateJobObject(self.0, code);
            }
        }

        /// The limits as the system holds them.
        pub fn limits(&self) -> Option<JobObjectExtendedLimitInformation> {
            let mut info = JobObjectExtendedLimitInformation::default();
            let ok = unsafe {
                QueryInformationJobObject(
                    self.0,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&raw mut info).cast(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                    std::ptr::null_mut(),
                )
            };
            (ok != 0).then_some(info)
        }

        /// The most memory any process in the job has committed.
        pub fn peak_memory(&self) -> Option<u64> {
            self.limits().map(|i| i.peak_process_memory_used as u64)
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    /// Wait up to `d` for `process` to end.
    pub fn wait(process: std::os::windows::io::RawHandle, d: Duration) {
        let ms = u32::try_from(d.as_millis()).unwrap_or(u32::MAX).max(1);
        unsafe {
            WaitForSingleObject(process.cast(), ms);
        }
    }

    /// End this process at once with `code` (no unwinding, no allocation).
    pub fn terminate_self(code: u32) {
        unsafe {
            TerminateProcess(GetCurrentProcess(), code);
        }
    }

    pub fn seal_std_handles() {
        for which in STD_HANDLES {
            let h = unsafe { GetStdHandle(which) };
            if !h.is_null() && h as isize != -1 {
                unsafe {
                    SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
                }
            }
        }
    }

    /// Whether each standard handle is inheritable (`None`: no such handle).
    #[allow(dead_code)] // used by the tests (tests/pdf_worker.rs) through the library
    pub fn std_handles_inheritable() -> [Option<bool>; 3] {
        STD_HANDLES.map(|which| {
            let h = unsafe { GetStdHandle(which) };
            if h.is_null() || h as isize == -1 {
                return None;
            }
            let mut flags = 0u32;
            (unsafe { GetHandleInformation(h, &mut flags) } != 0)
                .then_some(flags & HANDLE_FLAG_INHERIT != 0)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_formula() {
        assert_eq!(memory_limit(0), 192 * MIB);
        assert_eq!(memory_limit(8 * MIB), 192 * MIB);
        assert_eq!(memory_limit(38 * MIB), 432 * MIB);
        assert_eq!(memory_limit(100 * MIB), 768 * MIB);
        assert_eq!(memory_limit(u64::MAX), 768 * MIB);
        assert_eq!(reservation(5 * MIB), 192 * MIB + 5 * MIB + 64 * MIB);
        // The largest PDF whose call fits the large work-memory lane.
        let lane = crate::tools::workguard::WORK_MEMORY_LARGE_LANE;
        assert_eq!(reservation(64 * MIB), lane);
        assert!(reservation(64 * MIB + 1) > lane);
    }

    #[test]
    fn requests_round_trip_and_bad_framing_is_refused() {
        let job = Job::Extract {
            start: Some(2),
            end: None,
        };
        let framed = frame(&job, b"%PDF-1.4 x");
        let (j, pdf) = read_request(&mut framed.as_slice()).unwrap();
        assert_eq!(j, job);
        assert_eq!(pdf, b"%PDF-1.4 x");
        // Empty, truncated, oversized header, oversized or lying PDF length,
        // another version.
        assert!(read_request(&mut [].as_slice()).is_none());
        assert!(read_request(&mut &framed[..framed.len() - 1]).is_none());
        let mut big = framed.clone();
        big[..4].copy_from_slice(&(MAX_HEADER + 1).to_le_bytes());
        assert!(read_request(&mut big.as_slice()).is_none());
        let hl = u32::from_le_bytes(framed[..4].try_into().unwrap()) as usize;
        let mut lie = framed.clone();
        lie[4 + hl..12 + hl].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(read_request(&mut lie.as_slice()).is_none());
        lie[4 + hl..12 + hl].copy_from_slice(&(MAX_PDF).to_le_bytes());
        assert!(read_request(&mut lie.as_slice()).is_none());
        let other = br#"{"v":2,"job":{"op":"info"}}"#;
        let mut v2 = (other.len() as u32).to_le_bytes().to_vec();
        v2.extend_from_slice(other);
        v2.extend_from_slice(&0u64.to_le_bytes());
        assert!(read_request(&mut v2.as_slice()).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn the_job_bindings_match_the_system_layout() {
        use job::*;
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<JobObjectBasicLimitInformation>(), 64);
            assert_eq!(std::mem::size_of::<IoCounters>(), 48);
            assert_eq!(
                std::mem::size_of::<JobObjectExtendedLimitInformation>(),
                144
            );
            assert_eq!(
                std::mem::offset_of!(JobObjectExtendedLimitInformation, process_memory_limit),
                112
            );
            assert_eq!(
                std::mem::offset_of!(JobObjectBasicLimitInformation, active_process_limit),
                40
            );
        }
        // The system accepts them and reads them back as set.
        let j = Job::new(200 * MIB).unwrap();
        let info = j.limits().unwrap();
        assert_eq!(info.process_memory_limit as u64, 200 * MIB);
        assert_eq!(info.basic_limit_information.active_process_limit, 1);
        assert_eq!(
            info.basic_limit_information.limit_flags,
            JOB_OBJECT_LIMIT_PROCESS_MEMORY
                | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        );
    }
}
