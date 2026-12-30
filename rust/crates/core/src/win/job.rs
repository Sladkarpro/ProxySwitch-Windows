use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::Mutex;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::core::PCWSTR;

/// Keeps the process-wide `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` handle open until OS teardown,
/// because dropping `Job` while the current process is assigned kills the current process too.
static PROCESS_JOB: Mutex<Option<Job>> = Mutex::new(None);

/// Enters the process-wide kill-on-close job idempotently.
pub fn enter_process() -> io::Result<()> {
    let mut guard = PROCESS_JOB
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.is_none() {
        *guard = Some(Job::enter()?);
    }
    Ok(())
}

/// Returns whether the process has entered its kill-on-close job.
pub fn is_entered() -> bool {
    let guard = PROCESS_JOB
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.is_some()
}

/// The only handle to a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` job holding this process. Every
/// process started afterwards joins it, and Windows ends them all once the handle closes: when
/// this value drops or the owner dies.
///
/// WARNING: Dropping `Job` while the current process is assigned to it closes the last job handle
/// and causes Windows to terminate the current process immediately. Use `enter_process()` in
/// production code so the handle lives until process exit.
#[derive(Debug)]
pub struct Job(OwnedHandle);

impl Job {
    /// Creates the job and assigns the current process to it.
    pub fn enter() -> io::Result<Self> {
        // SAFETY: no name and default security: a private handle that children do not inherit.
        let handle = unsafe { CreateJobObjectW(None, PCWSTR::null()) }?;
        // SAFETY: the handle is fresh and owned by nothing else.
        let job = Job(unsafe { OwnedHandle::from_raw_handle(handle.0) });
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `limits` is the structure the information class names and lives through the call.
        unsafe {
            SetInformationJobObject(
                job.handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast::<c_void>(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        }?;
        // SAFETY: the pseudo handle of the current process needs no closing.
        unsafe { AssignProcessToJobObject(job.handle(), GetCurrentProcess()) }?;
        Ok(job)
    }

    fn handle(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }
}

#[cfg(test)]
mod tests {
    use super::Job;
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };

    const HELPER: &str = "PROXYSWITCH_JOB_HELPER";

    /// The helper side, run by `children_die_with_the_job_owner` in a separate process, so the
    /// test runner itself never joins a job.
    #[test]
    #[ignore = "помощник теста children_die_with_the_job_owner"]
    #[allow(clippy::zombie_processes)]
    fn job_helper() {
        if std::env::var(HELPER).is_err() {
            return;
        }
        let _job = Job::enter().unwrap();
        let ping = Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        println!("\nping-pid={}", ping.id());
        std::thread::sleep(std::time::Duration::from_secs(60));
    }

    struct Process(HANDLE);

    impl Process {
        fn open(pid: u32) -> Self {
            // SAFETY: only the right to wait is requested; the handle is closed in `drop`.
            Self(unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }.unwrap())
        }

        fn exits_within(&self, ms: u32) -> bool {
            // SAFETY: the handle is open.
            let result = unsafe { WaitForSingleObject(self.0, ms) };
            assert!(
                result == WAIT_OBJECT_0 || result == WAIT_TIMEOUT,
                "{result:?}"
            );
            result == WAIT_OBJECT_0
        }
    }

    impl Drop for Process {
        fn drop(&mut self) {
            // SAFETY: the handle came from OpenProcess and is closed once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    #[test]
    fn children_die_with_the_job_owner() {
        let mut helper = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "win::job::tests::job_helper",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(HELPER, "1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = BufReader::new(helper.stdout.take().unwrap())
            .lines()
            .map_while(Result::ok)
            .find_map(|line| {
                line.strip_prefix("ping-pid=")
                    .and_then(|pid| pid.trim().parse().ok())
            })
            .expect("the helper reports the ping pid");
        let ping = Process::open(pid);
        assert!(!ping.exits_within(0), "ping runs while its job owner lives");
        helper.kill().unwrap(); // TerminateProcess
        helper.wait().unwrap();
        assert!(ping.exits_within(2000), "ping ends within 2 s of its owner");
    }
}
