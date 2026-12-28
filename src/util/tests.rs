use super::*;

#[cfg(all(feature = "client", not(target_os = "macos")))]
thread_local! {
    pub static UTILITY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether this thread has called `utility_thread`.
#[cfg(feature = "client")]
pub fn is_utility() -> bool {
    #[cfg(target_os = "macos")]
    {
        let (mut class, mut priority) = (0_u32, 0);
        // SAFETY: the call writes a C enum, which has 32 bits, and an int.
        let failed =
            unsafe { libc::pthread_get_qos_class_np(libc::pthread_self(), (&raw mut class).cast(), &raw mut priority) };
        assert_eq!((failed, priority), (0, 0));
        class == libc::qos_class_t::QOS_CLASS_UTILITY as u32
    }
    #[cfg(not(target_os = "macos"))]
    UTILITY.get()
}

#[cfg(feature = "client")]
#[test]
fn a_utility_thread_is_one_and_the_threads_it_starts_are_not() {
    std::thread::spawn(|| {
        assert!(!is_utility());
        utility_thread();
        assert!(is_utility());
        assert!(!std::thread::spawn(is_utility).join().unwrap());
    })
    .join()
    .unwrap();
}

#[test]
fn a_log_line_and_its_end_are_one_write() {
    struct Writes(Vec<Vec<u8>>);
    impl std::io::Write for Writes {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.push(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut out = Writes(Vec::new());
    write_line(&mut out, format_args!("info session user={}", "a"));
    assert_eq!(out.0, [b"info session user=a\n"]);
}

#[cfg(target_env = "gnu")]
#[test]
fn trim_tracks_net_drains_instead_of_session_turnover() {
    let mut peak = 0;
    for live in [0, 511, 0, 1024, 900, 1024, 800, 513, 16384, 15000, 10000] {
        assert!(!significant_drain(&mut peak, live));
    }
    assert!(significant_drain(&mut peak, 8192));
    assert!(!significant_drain(&mut peak, 8192));
    assert!(significant_drain(&mut peak, 0));
    assert!(!significant_drain(&mut peak, 0));
    assert!(!significant_drain(&mut peak, 512));
    assert!(significant_drain(&mut peak, 0));
}

#[cfg(target_env = "gnu")]
#[tokio::test]
async fn freed_buffers_leave_the_process_after_a_trim() {
    // SAFETY: sysconf takes a constant and has no pointer arguments.
    let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
    let resident = |buf: &[u8]| {
        // Count only complete pages inside this allocation.
        let base = buf.as_ptr() as usize;
        let start = base.next_multiple_of(page);
        let end = base + buf.len();
        (start, end / page * page - start)
    };
    let in_core = |(start, len): (usize, usize)| {
        let mut pages = vec![0_u8; len / page];
        // SAFETY: only queries the range. The result has one byte per page.
        let r = unsafe { libc::mincore(start as *mut _, len, pages.as_mut_ptr()) };
        if r == 0 {
            return pages.iter().filter(|p| **p & 1 == 1).count();
        }
        // A freed allocation may have been unmapped altogether.
        let error = std::io::Error::last_os_error();
        assert_eq!(error.raw_os_error(), Some(libc::ENOMEM), "mincore: {error}");
        0
    };
    // Leave every other block in place to keep the arena open. Allow for
    // 16 or 64 KiB pages, even if the allocations are not page-aligned.
    let size = (100 * 1024).max(3 * page);
    let mut bufs: Vec<_> = (0..64).map(|_| vec![1_u8; size]).collect();
    let ranges: Vec<_> = bufs.iter().step_by(2).map(|b| resident(b)).collect();
    let count = || ranges.iter().map(|r| in_core(*r)).sum::<usize>();
    let before = count();
    assert!(before > 0, "no resident pages to measure");
    for buf in bufs.iter_mut().step_by(2) {
        *buf = Vec::new();
    }
    // A trim that another test asked for may end with that test's runtime.
    let mut after = before;
    for _ in 0..4 {
        tokio::time::pause();
        trim_heap_soon();
        tokio::time::sleep(TRIM_DELAY).await;
        tokio::time::resume();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        after = count();
        if after < before / 2 {
            return;
        }
    }
    panic!("{after} of {before} pages still resident");
}

#[test]
fn hex_round_trips_all_bytes_and_rejects_every_non_hex_digit() {
    let bytes: Vec<u8> = (0..=255).collect();
    let encoded = hex(&bytes);
    let expected = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(encoded, expected);
    assert_eq!(unhex(&encoded.to_uppercase()).unwrap(), bytes);
    for b in (0..=255).filter(|b: &u8| !b.is_ascii_hexdigit()) {
        assert!(decode_hex([b, b'0'].into_iter(), &mut [0]).is_none());
        assert!(decode_hex([b'0', b].into_iter(), &mut [0]).is_none());
    }
    assert_eq!(unhex(""), Some(vec![]));
    for invalid in ["a", "000", "é", "abbc1"] {
        assert_eq!(unhex(invalid), None);
    }
}

#[test]
fn unhex_takes_hex_digits_only() {
    assert_eq!(unhex("0aFf"), Some(vec![0x0a, 0xff]));
    assert_eq!(unhex("+8"), None);
    assert_eq!(unhex("-8"), None);
    assert_eq!(unhex("0g"), None);
    assert!(parse_uuid("+831381d-6324-4d53-ad4f-8cda48b30811").is_none());
}

fn test_sink(path: &std::path::Path, max_bytes: u64, keep: u16) -> Sink {
    Sink::open(&LogFile {
        path: path.to_owned(),
        max_bytes,
        keep,
        inputs: Vec::new(),
    })
    .unwrap()
}

#[test]
fn replacing_the_log_with_a_link_to_an_input_cannot_change_that_input() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_dir();
    let path = dir.path().join("log");
    let input = dir.path().join("key");
    std::fs::write(&input, "secret").unwrap();
    std::fs::set_permissions(&input, std::fs::Permissions::from_mode(0o640)).unwrap();
    let mut sink = test_sink(&path, 4, 1);
    sink.cfg.inputs.push(("key", input.clone()));
    sink.write("old\n").unwrap();
    let old = dir.path().join("moved");
    std::fs::rename(&path, &old).unwrap();
    std::os::unix::fs::symlink(&input, &path).unwrap();
    assert!(Sink::open(&sink.cfg).is_err());
    sink.write("next\n").unwrap();
    assert_eq!(std::fs::read(&old).unwrap(), b"old\nnext\n");
    assert_eq!(std::fs::read(&input).unwrap(), b"secret");
    assert_eq!(input.metadata().unwrap().permissions().mode() & 0o777, 0o640);
}

/// A failed rotation should leave the active log and its neighbors alone.
#[test]
fn a_failed_rotation_is_not_retried_per_line() {
    let temp = crate::test_dir();
    let dir = temp.path();
    let path = dir.join("log");
    let mut sink = test_sink(&path, 10, 2);
    sink.write("0123456789\n").unwrap();
    std::fs::create_dir_all(dir.join("log.1/x")).unwrap();
    std::fs::write(dir.join("log.2"), "older").unwrap();
    sink.write("again\n").unwrap();
    assert_eq!(sink.size, 6, "counted from the failed rotation, not retried");
    assert!(dir.join("log.1/x").is_dir());
    assert_eq!(std::fs::read_to_string(dir.join("log.2")).unwrap(), "older");
}

#[test]
fn rotation_reopens_an_externally_replaced_log_without_shifting_backups() {
    let dir = crate::test_dir();
    let path = dir.path().join("log");
    let backup = dir.path().join("log.1");
    let old = dir.path().join("old");
    let mut sink = test_sink(&path, 4, 1);
    sink.write("old\n").unwrap();
    std::fs::rename(&path, &old).unwrap();
    std::fs::write(&path, "new\n").unwrap();
    std::fs::write(&backup, "backup\n").unwrap();
    sink.write("next\n").unwrap();
    assert_eq!(std::fs::read_to_string(&old).unwrap(), "old\n");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "new\nnext\n");
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), "backup\n");
}

#[test]
fn a_log_pipe_stays_a_pipe_after_the_rotation_threshold() {
    use std::io::Read;
    use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
    let dir = crate::test_dir();
    let path = dir.path().join("log");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let mut reader = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&path)
        .unwrap();
    let mut sink = test_sink(&path, 4, 1);
    sink.write("one\n").unwrap();
    sink.write("two\n").unwrap();
    assert!(path.metadata().unwrap().file_type().is_fifo());
    // Not up to the end of the pipe: a process that another test starts holds
    // a copy of the write end until it runs its program, and there is no end
    // before that.
    let mut held = [0; 64];
    let n = reader.read(&mut held).unwrap();
    assert_eq!(&held[..n], b"one\ntwo\n");
    assert!(!dir.path().join("log.1").exists());
}

#[test]
fn a_deleted_log_is_recreated_at_the_next_rotation() {
    let temp = crate::test_dir();
    let dir = temp.path();
    let path = dir.join("log");
    let mut sink = test_sink(&path, 10, 3);
    sink.write("0123456789\n").unwrap();
    std::fs::remove_file(&path).unwrap();
    sink.write("after\n").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "after\n");
    assert!(!dir.join("log.1").exists(), "nothing to shift");
}

#[test]
fn base64_round_trip() {
    for len in 0..40 {
        let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        assert_eq!(base64_decode(&base64url_encode(&data)).unwrap(), data);
    }
    assert_eq!(base64url_encode(&[0xfb, 0xff]), "-_8");
    assert_eq!(base64_decode("-_8=").unwrap(), vec![0xfb, 0xff]);
    assert!(base64_decode("A").is_none(), "len % 4 == 1");
    assert!(base64_decode("====").is_none(), "padding only");
    assert!(base64_decode("AB").is_none(), "non-zero trailing bits");
    assert!(base64_decode("AA===").is_none(), "excess padding");
}

#[test]
fn dates_convert_both_ways() {
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    assert_eq!(civil_from_days(11_017), (2000, 3, 1));
    assert_eq!(days_from_civil(2038, 1, 19), 24_855);
    for z in (-800_000..800_000).step_by(997) {
        let (y, m, d) = civil_from_days(z);
        assert_eq!(days_from_civil(y, m, d), z);
    }
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_795_278_762_225);
    assert_eq!(rfc3339(t), "2026-11-21T16:32:42.225Z");
}

#[test]
fn the_log_file_rotates_and_keeps_its_limit() {
    let temp = crate::test_dir();
    let dir = temp.path().join("nested/more");
    let path = dir.join("server.log");
    let mut sink = test_sink(&path, 100, 2);
    for i in 0..10 {
        sink.write(&format!("{i:0>39}\n")).unwrap(); // 40 bytes a line
    }
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let read = |p: &std::path::Path| std::fs::read_to_string(p).unwrap();
    // 2 lines per file: 8,9 live; 6,7 in .1; 4,5 in .2; nothing older.
    assert!(read(&path).ends_with("9\n") && read(&path).lines().count() == 2);
    assert!(read(&dir.join("server.log.1")).starts_with(&format!("{:0>39}", 6)));
    assert!(read(&dir.join("server.log.2")).starts_with(&format!("{:0>39}", 4)));
    assert!(!dir.join("server.log.3").exists());
    // An existing file others can read is made private when opened.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    drop(open_log(&sink.cfg).unwrap());
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
}

#[cfg(target_os = "macos")]
#[test]
fn the_open_file_limit_leaves_room_for_the_default_connections() {
    raise_open_file_limit();
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one rlimit.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) }, 0);
    // Two descriptors for each of 1024 connections.
    assert!(limit.rlim_cur >= limit.rlim_max.min(4096), "{}", limit.rlim_cur);
}

#[test]
fn uuid_round_trip() {
    let s = "b831381d-6324-4d53-ad4f-8cda48b30811";
    assert_eq!(format_uuid(&parse_uuid(s).unwrap()), s);
    let compact = s.replace('-', "").to_ascii_uppercase();
    assert_eq!(parse_uuid(&compact), parse_uuid(s));
    assert_eq!(format_uuid(&parse_uuid(&compact).unwrap()), s);
    assert!(parse_uuid("xyz").is_none());
    assert!(parse_uuid(&compact[..31]).is_none());
    assert!(parse_uuid(&format!("{compact}0")).is_none());
    assert!(parse_uuid(&format!("é{}", &compact[2..])).is_none());
}
