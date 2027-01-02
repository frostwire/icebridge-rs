//! Accepted arguments must all belong to distinct options.
#![no_main]

#[path = "../../src/bin/cli/mod.rs"]
mod cli;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    let args: Vec<_> = input.split_whitespace().map(String::from).collect();
    if let Ok(options) = cli::read(&args, &["--seed"], &["--no-dht"]) {
        assert!(options
            .keys()
            .all(|&name| matches!(name, "--seed" | "--no-dht")));
        assert_eq!(
            args.len(),
            options.len() + usize::from(options.contains_key("--seed"))
        );
        assert!(options.values().all(|value| !value.starts_with("--")));
    }
});
