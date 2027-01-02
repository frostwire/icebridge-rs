//! Shared command-line validation for the standalone binaries.

use std::collections::BTreeMap;

/// Supplied options. Switches have an empty value and are tested by presence.
pub(super) type Options<'a> = BTreeMap<&'a str, &'a str>;

/// Reject malformed arguments without including values or stray words in diagnostics.
pub(super) fn read<'a>(
    args: &'a [String],
    valued: &[&str],
    switches: &[&str],
) -> Result<Options<'a>, String> {
    let mut options = Options::new();
    let mut args = args.iter().map(String::as_str);
    while let Some(name) = args.next() {
        if options.contains_key(name) {
            return Err(format!("usage: repeated option {name}"));
        }
        let value = if valued.contains(&name) {
            args.next()
                .filter(|value| !value.starts_with("--"))
                .ok_or_else(|| format!("usage: {name} needs a value"))?
        } else if switches.contains(&name) {
            ""
        } else if name.starts_with('-') {
            let option = name.split_once('=').map_or(name, |(key, _)| key);
            return Err(format!("usage: unknown option {option}"));
        } else {
            return Err("usage: unexpected argument".into());
        };
        options.insert(name, value);
    }
    Ok(options)
}
