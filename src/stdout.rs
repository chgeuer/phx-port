use std::fmt;
use std::io::{self, Write};

pub(crate) fn write_line(arguments: fmt::Arguments<'_>) {
    // Release the stdout lock before exiting on a closed pipe.
    let result = writeln!(io::stdout().lock(), "{arguments}");
    if let Err(error) = result {
        if error.kind() == io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        panic!("failed printing to stdout: {error}");
    }
}
