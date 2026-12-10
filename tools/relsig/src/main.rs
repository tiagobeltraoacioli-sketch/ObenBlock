//! The `relsig` binary: see [`relsig::cli`] and docs/RELEASE-SIGNING.md.
#![forbid(unsafe_code)]

fn main() {
    let mut args = Vec::new();
    for arg in std::env::args_os().skip(1) {
        match arg.into_string() {
            Ok(arg) => args.push(arg),
            Err(_) => {
                eprintln!("relsig: refused [usage]: an argument is not UTF-8");
                std::process::exit(2);
            }
        }
    }
    std::process::exit(relsig::cli::run(&args));
}
