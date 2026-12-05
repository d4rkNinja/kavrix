//! Native process runner: argv-only spawn, cleared environment, and Unix
//! process-group control.

use std::io::Read;
use std::process::{Child, Command, Stdio};

use crate::modules::execution::process::{
    ProcessExit, ProcessRunner, ProcessSpawn, ProcessSpawnFailure, RunningProcess, base_environment,
};

/// Native process runner used by the composition root.
#[derive(Debug, Default)]
pub struct LocalProcessRunner;

impl LocalProcessRunner {
    /// Constructs the stateless runner.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

fn exit_from(status: std::process::ExitStatus) -> ProcessExit {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        ProcessExit::new(status.code(), status.signal())
    }
    #[cfg(not(unix))]
    {
        ProcessExit::new(status.code(), None)
    }
}

impl ProcessRunner for LocalProcessRunner {
    fn spawn(
        &self,
        request: &ProcessSpawn,
    ) -> Result<Box<dyn RunningProcess>, ProcessSpawnFailure> {
        let invocation = request.invocation();
        if invocation.executable().is_empty() {
            return Err(ProcessSpawnFailure::Failed);
        }
        let mut command = Command::new(invocation.executable());
        command.args(invocation.args());
        if let Some(directory) = invocation.working_directory() {
            command.current_dir(directory);
        }
        command.stdin(Stdio::null());
        command.env_clear();
        for (key, value) in base_environment() {
            command.env(key, value);
        }
        for (name, value) in request.secret_environment().iter() {
            let value = std::str::from_utf8(value.expose_secret())
                .map_err(|_| ProcessSpawnFailure::Failed)?;
            command.env(name, value);
        }
        if request.capture_output() {
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
        } else {
            command.stdout(Stdio::inherit()).stderr(Stdio::inherit());
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            // A dedicated process group lets termination reach grandchildren
            // without signalling the Kavrix process itself.
            command.process_group(0);
        }
        let child = command.spawn().map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => ProcessSpawnFailure::NotFound,
            _ => ProcessSpawnFailure::Failed,
        })?;
        Ok(Box::new(LocalRunningProcess { child }))
    }
}

struct LocalRunningProcess {
    child: Child,
}

impl RunningProcess for LocalRunningProcess {
    fn id(&self) -> u32 {
        self.child.id()
    }

    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        self.child
            .stdout
            .take()
            .map(|reader| Box::new(reader) as Box<dyn Read + Send>)
    }

    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        self.child
            .stderr
            .take()
            .map(|reader| Box::new(reader) as Box<dyn Read + Send>)
    }

    fn try_wait(&mut self) -> Result<Option<ProcessExit>, std::io::Error> {
        self.child.try_wait().map(|status| status.map(exit_from))
    }

    fn terminate(&mut self) {
        #[cfg(unix)]
        {
            use rustix::process::Pid;
            let pid = Pid::from_child(&self.child);
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
            for _ in 0..8 {
                if matches!(self.child.try_wait(), Ok(Some(_))) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            if matches!(self.child.try_wait(), Ok(None)) {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = self.child.kill();
        }
    }

    fn wait(&mut self) -> Result<ProcessExit, std::io::Error> {
        self.child.wait().map(exit_from)
    }
}
