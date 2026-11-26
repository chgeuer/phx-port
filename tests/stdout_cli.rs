#![cfg(unix)]

use nix::unistd::pipe;
use std::fs;
use std::process::{Command, Stdio};
use tempfile::tempdir;

#[test]
fn cli_output_exits_cleanly_when_its_pipe_reader_closes() {
    let directory = tempdir().unwrap();
    let registry = directory.path().join("ports.toml");
    let original =
        "[ports.\"/tmp/project-one\"]\nmain = 4100\n\n[ports.\"/tmp/project-two\"]\nhttps = 4200\n";
    fs::write(&registry, original).unwrap();

    let commands: &[&[&str]] = &[
        &["list"],
        &["list", "--flat"],
        &["list", "--port-only"],
        &["--help"],
        &["--version"],
    ];
    for arguments in commands {
        for merged_stderr in [false, true] {
            let (reader, writer) = pipe().unwrap();
            // Close before spawning so EPIPE does not depend on scheduling or
            // on how much output fits into the pipe buffer.
            drop(reader);
            let stderr = if merged_stderr {
                Stdio::from(writer.try_clone().unwrap())
            } else {
                Stdio::piped()
            };
            let output = Command::new(env!("CARGO_BIN_EXE_phx-port"))
                .args(*arguments)
                .current_dir(directory.path())
                .env("PHX_PORT_CONFIG", &registry)
                .stdin(Stdio::null())
                .stdout(Stdio::from(writer))
                .stderr(stderr)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{arguments:?}, merged_stderr={merged_stderr}: {}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(output.stderr.is_empty(), "broken pipes must be silent");
            assert_eq!(fs::read_to_string(&registry).unwrap(), original);
        }
    }
}
