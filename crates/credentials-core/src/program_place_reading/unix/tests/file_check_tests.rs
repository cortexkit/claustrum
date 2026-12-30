use super::*;
use std::cell::Cell;

#[test]
fn expired_program_read_does_not_consume_the_next_chunk() {
    let root = TestTempDir::new("program-chunk-deadline");
    let path = fixture(&root, "entry", native_bytes());
    let mut opened = File::open(path).unwrap();
    let mut head = Vec::new();

    assert!(matches!(
        read_content(&mut opened, native_bytes().len() as u64, &mut head, &|| {
            true
        }),
        Err(InspectError::Refusal(ProgramRefusal::Unreadable))
    ));
    // The check after the syscall also reports a timeout, but only after reading bytes.
    assert_eq!(io::Seek::stream_position(&mut opened).unwrap(), 0);
}

#[test]
fn program_content_read_rejects_eof_before_the_observed_size() {
    let root = TestTempDir::new("program-chunk-eof");
    let path = fixture(&root, "entry", native_bytes());
    let mut opened = File::open(path).unwrap();
    let mut head = Vec::new();

    assert!(matches!(
        read_content(
            &mut opened,
            native_bytes().len() as u64 + 1,
            &mut head,
            &|| false
        ),
        Err(InspectError::Changed)
    ));
}

// For a fresh, one-chunk read, the seventh deadline probe precedes the second
// canonicalization. The ninth is after statting the path but before statting the fd.
const BEFORE_RECANONICALIZING: usize = 7;
const BEFORE_RESTATTING_FD: usize = 9;

fn change_at_probe(
    chosen: &Path,
    probe: usize,
    change: impl Fn(),
) -> Result<ProgramReading, ProgramReadError> {
    let probes = Cell::new(0);
    observe(chosen.to_str().unwrap(), None, || {
        probes.set(probes.get() + 1);
        if probes.get() == probe {
            change();
        }
        false
    })
}

#[test]
fn program_read_rejects_retargeting_the_chosen_symlink() {
    let root = TestTempDir::new("program-symlink-recheck");
    let first = fixture(&root, "first", native_bytes());
    let second = fixture(&root, "second", native_bytes());
    let chosen = root.join("chosen");
    symlink(&first, &chosen).unwrap();

    let result = change_at_probe(&chosen, BEFORE_RECANONICALIZING, || {
        // Leave the original target in place so both checks of that target still agree.
        fs::remove_file(&chosen).unwrap();
        symlink(&second, &chosen).unwrap();
    });
    assert_eq!(result, Err(ProgramReadError::ChangedDuringRead));
}

#[test]
fn program_read_rejects_a_change_to_the_open_file_after_sampling_path_metadata() {
    let root = TestTempDir::new("program-open-file-recheck");
    let path = fixture(&root, "entry", native_bytes());
    let writer = fs::OpenOptions::new().write(true).open(&path).unwrap();

    let result = change_at_probe(&path, BEFORE_RESTATTING_FD, || {
        writer.set_len(native_bytes().len() as u64 + 1).unwrap();
    });
    assert_eq!(result, Err(ProgramReadError::ChangedDuringRead));
}

#[test]
fn program_read_rejects_a_different_file_at_the_same_resolved_path() {
    let root = TestTempDir::new("program-named-file-recheck");
    let dir = root.join("current");
    let replacement = root.join("replacement");
    let parked = root.join("parked");
    fs::create_dir(&dir).unwrap();
    fs::create_dir(&replacement).unwrap();
    let path = fixture(&dir, "entry", native_bytes());
    fixture(&replacement, "entry", native_bytes());
    let resolved = fs::canonicalize(&path).unwrap();
    let original = identity(&fs::metadata(&path).unwrap());

    let result = change_at_probe(&path, BEFORE_RECANONICALIZING, || {
        // Rename the parent, not the file, so the open child's identity stays fixed.
        fs::rename(&dir, &parked).unwrap();
        fs::rename(&replacement, &dir).unwrap();
        assert_eq!(fs::canonicalize(&path).unwrap(), resolved);
        assert_eq!(
            identity(&fs::metadata(parked.join("entry")).unwrap()),
            original
        );
        assert_ne!(identity(&fs::metadata(&path).unwrap()), original);
    });
    assert_eq!(result, Err(ProgramReadError::ChangedDuringRead));
}

#[test]
fn program_read_reports_non_executable_and_privilege_raising_modes() {
    let root = TestTempDir::new("program-file-mode");
    let path = fixture(&root, "entry", native_bytes());

    for (mode, reason) in [
        (0o700, None),
        (0o600, Some(Refused::NotExecutable)),
        (0o4700, Some(Refused::RaisesRights)),
    ] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let reading = observe(path.to_str().unwrap(), None, || false).unwrap();
        assert_eq!(
            reading.refusal(),
            reason.map(ProgramRefusal::Rule),
            "{mode:o}"
        );
    }
}

#[test]
fn program_input_read_reports_stale_before_a_rule_refusal() {
    let root = TestTempDir::new("program-request-race");
    let file = fixture(&root, "entry", native_bytes())
        .canonicalize()
        .unwrap();
    let shell = file.with_file_name("bash");
    symlink(&file, &shell).unwrap();
    let paths = RequestPaths {
        program: file.to_str().unwrap().into(),
        written: shell.to_str().unwrap().into(),
        places: vec![(
            shell.to_str().unwrap().into(),
            file.to_str().unwrap().into(),
        )],
        cached: None,
    };
    let without_race = observe_request(&paths, || false);
    assert_eq!(
        without_race.written,
        Err(RequestReadError::Refused(ProgramRefusal::Rule(
            Refused::Shell
        )))
    );

    let writer = fs::OpenOptions::new().write(true).open(&file).unwrap();
    let probes = Cell::new(0);
    let with_race = observe_request(&paths, || {
        probes.set(probes.get() + 1);
        if probes.get() == BEFORE_RECANONICALIZING {
            writer.set_len(native_bytes().len() as u64 + 1).unwrap();
        }
        false
    });
    assert_eq!(with_race.written, Err(RequestReadError::Stale));
    assert_eq!(with_race.places, vec![None]);
}
