use super::{append_subcommand, check_verb, explicit_help_page, parse_invocation, PathBuf};
use std::{fs, path::Path};

const PAGES: [&str; 5] = [
    "docs/module/claustrum.md",
    "docs/operator-runbook.md",
    "docs/vault-sync-runbook.md",
    "README.md",
    "docs/wire-contract-v1.md",
];

fn files(dir: &Path) -> impl Iterator<Item = PathBuf> {
    fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("cannot scan {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for path in files(dir) {
        let name = path.file_stem().unwrap().to_str().unwrap();
        if name == "test_support" || name.ends_with("tests") || name.ends_with("_test") {
            continue;
        }
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn examples(text: &str, markdown: bool) -> Vec<(usize, &str)> {
    let (mut offset, mut fenced, mut tests) = (0, false, false);
    let mut found = Vec::new();
    for (line, raw) in text.split_inclusive('\n').enumerate() {
        let trimmed = raw.trim_start();
        let rest = &text[offset + raw.len() - trimmed.len()..];
        let start = offset;
        offset += raw.len();
        if !markdown && raw.trim_end() == "#[cfg(test)]" {
            tests = rest
                .lines()
                .nth(1)
                .is_some_and(|l| l.starts_with("mod ") && l.ends_with('{'));
        }
        if tests {
            tests = raw.trim_end() != "}";
            continue;
        }
        if markdown && trimmed.starts_with("```") {
            fenced = !fenced;
        } else if fenced {
            let command = rest.strip_prefix("$ ").unwrap_or(rest);
            if let Some(command) = command.strip_prefix("ck auth ") {
                let mut end = 0;
                for part in command.split_inclusive('\n') {
                    end += part.len();
                    if !part.trim_end().ends_with('\\') {
                        break;
                    }
                }
                found.push((line + 1, &command[..end]));
            }
        } else if markdown || !trimmed.starts_with("//") {
            for (at, prefix) in raw.match_indices("`ck auth ") {
                if let Some((command, _)) = text[start + at + prefix.len()..].split_once('`') {
                    found.push((line + 1, command));
                }
            }
        }
    }
    found
}

fn words(command: &str) -> Vec<String> {
    let command = command.replace("\\\n", " ");
    let mut rest = command.trim_start();
    let mut args = Vec::new();
    while let Some(first) = rest.chars().next() {
        if "|>&;)#".contains(first) || rest.starts_with("< ") || rest.starts_with("2>") {
            break;
        }
        let close = match first {
            '\'' | '"' => rest[1..].find(first).map(|i| i + 2),
            '<' => rest.find('>').map(|i| i + 1),
            '(' | '$' if first == '(' || rest.starts_with("$(") => rest.find(')').map(|i| i + 1),
            _ => None,
        };
        let end = close.unwrap_or_else(|| {
            rest.find(|c: char| c.is_whitespace() || "|&;)".contains(c))
                .unwrap_or(rest.len())
        });
        let word = &rest[..end];
        rest = rest[end..].trim_start();
        if !matches!(word, "]" | "..." | "[flags]" | "[args]") {
            let word = word.trim_matches(['\'', '"']).trim_end_matches("...");
            let mut word = word.to_owned();
            if word.starts_with("[--") {
                word.remove(0);
                word.truncate(word.trim_end_matches(']').len());
            }
            args.push(word);
        } else if word == "..." && args.last().is_some_and(|w: &String| w.starts_with("--")) {
            args.push(word.into());
        }
    }
    args
}

fn parses(mut args: Vec<String>) -> Result<(), String> {
    args.retain(|arg| !super::HELP_FLAGS.contains(&arg.as_str()));
    // Error messages interpolate the command path or part of it in their help hint.
    let tail = args.last().map(String::as_str);
    if matches!(tail, Some("{path}" | "{verb}"))
        || (args.first().is_some_and(|arg| arg == "help")
            && matches!(tail, Some("<verb>" | "<command>" | "<subcommand>")))
    {
        args.pop();
    }
    let Some(verb) = args.first() else {
        return Ok(());
    };
    if args.len() == 1 && matches!(verb.as_str(), "<verb>" | "..." | "…" | "--version" | "-V") {
        return Ok(());
    }
    let mut path = verb.clone();
    let named = args[1..]
        .iter()
        .all(|arg| append_subcommand(&mut path, arg));
    if named && verb != "help" && check_verb(verb).is_ok() {
        return Ok(());
    }
    // A few argument guards also check value syntax. Supply examples only for placeholders.
    for i in 1..args.len() {
        // A placeholder inside the value: the number stands for the copy to put back.
        if args[0] == "module-secret" && args[i] == "identity.before-<n>" {
            args[i] = "identity.before-1".into();
            continue;
        }
        if !args[i].starts_with(['<', '$', '{'])
            && !matches!(args[i].as_str(), "…" | "..." | "[user@]host[:port]")
        {
            continue;
        }
        args[i] = match (args[0].as_str(), args[i - 1].as_str()) {
            ("module-secret", "--expected-version") if args[i] == "<n>" => "1",
            ("ssh-key", "allow" | "deny") => "signing:example",
            ("ssh-key", "--target") => "example",
            ("secret", "--confirm-reader") => claustrum_outbound::switch_readers::READERS[0].0,
            ("sync", "--id") => "credential:opaque:example",
            ("sync", "--peer" | "--keep") => "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ("sync", "--candidates") => {
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1,bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:1"
            }
            _ => continue,
        }
        .into();
    }
    let invocation = parse_invocation(args).map_err(|error| error.to_string())?;
    if invocation.command == "help" {
        explicit_help_page(&invocation.args).map_err(|error| error.to_string())?;
    }
    for (flag, value) in invocation.options.values {
        if value.starts_with("--") && !(invocation.command == "put" && flag == "--payload-file") {
            return Err(format!("{flag} needs a value before {value}"));
        }
    }
    Ok(())
}

#[test]
fn printed_commands_parse_without_running_them() {
    let root = &Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let newest = files(&root.join(".cortexkit/release-notes"))
        .filter(|p| p.extension().is_some_and(|ext| ext == "md"))
        .max_by_key(|p| {
            let version = p.file_stem().unwrap().to_string_lossy();
            version[1..]
                .split('.')
                .map(|n| n.parse::<u32>().unwrap())
                .collect::<Vec<_>>()
        })
        .unwrap();
    let mut paths = PAGES.map(|p| root.join(p)).to_vec();
    paths.push(newest);
    for src in files(&root.join("crates")).map(|p| p.join("src")) {
        if src.is_dir() {
            sources(&src, &mut paths);
        }
    }
    paths.sort();
    let (mut failures, mut total) = (0, 0);
    for path in paths {
        let markdown = path.extension().is_some_and(|ext| ext == "md");
        let file = path.strip_prefix(root).unwrap().display();
        let source = fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
        // The vault's parser can't check commands that belong to the core. Keep the
        // known incomplete examples and the support-only rollback out of public pages.
        if markdown {
            for command in ["`ck status`", "`ck module status`", "ck upgrade --undo"] {
                assert!(!source.contains(command), "{file}: {command}");
            }
        }
        let found = examples(&source, markdown);
        if markdown || !found.is_empty() {
            eprintln!("{file}: {}", found.len());
        }
        for (line, example) in found {
            // These two steps must run on the old vault before upgrading to 0.7.0.
            if path.ends_with(".cortexkit/release-notes/v0.7.0.md")
                && matches!(example.trim(), "policy list" | "policy migrate start")
            {
                continue;
            }
            total += 1;
            if let Err(error) = parses(words(example)) {
                failures += 1;
                let message = error.lines().next().unwrap();
                eprintln!("{file}:{line}: `ck auth {}`: {message}", example.trim());
            }
        }
    }
    eprintln!("Total: {total}");
    assert!(total >= 550, "found only {total} vault commands");
    assert_eq!(failures, 0, "invalid printed commands");
}

#[test]
fn printed_commands_distinguish_examples_and_check_their_arguments() {
    let text = "Ignore ck auth prose. `ck auth secret switch`\n```sh\n$ ck auth remove --id $(read_id) | sort\nck auth status --typo\nck auth remove --id\nck auth not-a-verb\n```\n";
    let result: Vec<_> = examples(text, true)
        .into_iter()
        .map(|(line, example)| (line, parses(words(example)).is_ok()))
        .collect();
    assert_eq!(
        result,
        [(1, true), (3, true), (4, false), (5, false), (6, false)]
    );
}
