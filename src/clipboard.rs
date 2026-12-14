//! Copying a result out of the app: the recovered passphrase, a BSSID, the
//! hashcat line. The text goes on the tool's stdin, so it never shows up in
//! the process list and no temporary file is written. Wayland first, then the
//! two X11 tools, and the status bar says which one took it.

use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Clone, Copy, Debug)]
pub struct Method {
    pub program: &'static str,
    pub args: &'static [&'static str],
}

/// In the order they are tried: the session's own compositor first, then the
/// X11 clipboard, then xsel, which is the older of the two.
pub const METHODS: &[Method] = &[
    Method { program: "wl-copy", args: &[] },
    Method { program: "xclip", args: &["-selection", "clipboard"] },
    Method { program: "xsel", args: &["--clipboard", "--input"] },
];

fn copy_with(methods: &[Method], text: &str) -> Result<&'static str, String> {
    if text.trim().is_empty() {
        return Err("nothing to copy on this screen yet".to_string());
    }
    let mut tried: Vec<String> = Vec::new();
    for method in methods {
        let spawned = Command::new(method.program)
            .args(method.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        match spawned {
            Ok(mut child) => {
                if let Some(mut stdin) = child.stdin.take() {
                    // the tool may exit before reading; that is its business,
                    // the exit status below is what decides
                    let _ = stdin.write_all(text.as_bytes());
                }
                match child.wait() {
                    Ok(status) if status.success() => return Ok(method.program),
                    Ok(_) => tried.push(format!("{} failed", method.program)),
                    Err(e) => tried.push(format!("{}: {e}", method.program)),
                }
            }
            Err(_) => tried.push(format!("{} not installed", method.program)),
        }
    }
    Err(format!("no clipboard tool worked: {}", tried.join(", ")))
}

/// Copy `text` with the first tool that takes it, and name that tool.
pub fn copy(text: &str) -> Result<&'static str, String> {
    copy_with(METHODS, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wayland_is_tried_before_the_x11_tools() {
        let names: Vec<&str> = METHODS.iter().map(|m| m.program).collect();
        assert_eq!(names, vec!["wl-copy", "xclip", "xsel"]);
        assert_eq!(METHODS[1].args, &["-selection", "clipboard"]);
        assert_eq!(METHODS[2].args, &["--clipboard", "--input"]);
    }

    #[test]
    fn a_tool_that_is_not_installed_falls_through_to_the_next_one() {
        let methods = [
            Method { program: "shabaka-no-such-clipboard-tool", args: &[] },
            Method { program: "cat", args: &[] },
        ];
        assert_eq!(copy_with(&methods, "Ahmed2024"), Ok("cat"));
    }

    #[test]
    fn a_tool_that_exits_angry_falls_through_too() {
        let methods = [
            Method { program: "false", args: &[] },
            Method { program: "cat", args: &[] },
        ];
        assert_eq!(copy_with(&methods, "3F:9A:12:BE:77"), Ok("cat"));
    }

    #[test]
    fn with_no_working_tool_the_error_names_every_one_it_tried() {
        let methods = [Method { program: "shabaka-no-such-clipboard-tool", args: &[] }];
        let err = copy_with(&methods, "WPA*02*abc").unwrap_err();
        assert!(err.contains("shabaka-no-such-clipboard-tool"), "{err}");
        assert!(err.contains("not installed"), "{err}");
    }

    #[test]
    fn empty_text_is_refused_before_any_tool_runs() {
        let methods = [Method { program: "cat", args: &[] }];
        let err = copy_with(&methods, "   ").unwrap_err();
        assert!(err.contains("nothing to copy"), "{err}");
    }
}
