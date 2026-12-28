use super::*;

const UUID: [u8; 16] = [0x42; 16];

fn record(ct: u8, body: &[u8]) -> Vec<u8> {
    let mut r = vec![ct, 3, 3, (body.len() >> 8) as u8, body.len() as u8];
    r.extend_from_slice(body);
    r
}

fn server_hello(suite: u16, tls13: bool) -> Vec<u8> {
    let mut body = vec![2, 0, 0, 0, 3, 3];
    body.extend_from_slice(&[0x11; 32]);
    body.push(32);
    body.extend_from_slice(&[0x22; 32]);
    body.extend_from_slice(&suite.to_be_bytes());
    body.push(0);
    let ext: &[u8] = if tls13 { &[0, 0x2b, 0, 2, 3, 4] } else { &[] };
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(ext);
    let hl = (body.len() - 4) as u32;
    body[1..4].copy_from_slice(&hl.to_be_bytes()[1..]);
    record(0x16, &body)
}

fn app_data(n: usize) -> Vec<u8> {
    record(0x17, &vec![0x55; n])
}

fn frame(first: bool, cmd: u8, content: &[u8], pad: usize) -> Vec<u8> {
    let mut v = Vec::new();
    if first {
        v.extend_from_slice(&UUID);
    }
    v.push(cmd);
    v.extend_from_slice(&(content.len() as u16).to_be_bytes());
    v.extend_from_slice(&(pad as u16).to_be_bytes());
    v.extend_from_slice(content);
    v.resize(v.len() + pad, 0);
    v
}

// ---- decoder ----

#[test]
fn decode_fragmented_at_every_byte() {
    let mut wire = frame(true, 0, b"hello", 7);
    wire.extend_from_slice(&frame(false, 0, b"", 0));
    wire.extend_from_slice(&frame(false, CMD_END, b"world", 3));
    wire.extend_from_slice(b"RAW");
    let mut dec = VisionDecoder::new(UUID);
    let mut out = Vec::new();
    let mut last = Mode::Framed;
    for b in &wire {
        last = dec.decode(std::slice::from_ref(b), &mut out).unwrap();
    }
    assert_eq!(last, Mode::Plain);
    assert_eq!(out, b"helloworldRAW");
}

#[test]
fn decode_multiple_frames_in_one_input_and_direct() {
    let mut wire = frame(true, 0, b"a", 2);
    wire.extend_from_slice(&frame(false, CMD_DIRECT, b"b", 0));
    wire.extend_from_slice(b"tail");
    let mut dec = VisionDecoder::new(UUID);
    let mut out = Vec::new();
    assert_eq!(dec.decode(&wire, &mut out).unwrap(), Mode::Direct);
    assert_eq!(out, b"abtail");
    dec.decode(b"more", &mut out).unwrap();
    assert_eq!(out, b"abtailmore");
    assert_eq!(dec.mode(), Mode::Direct);
}

#[test]
fn decode_mode_switches_when_frame_ends_exactly_at_input_end() {
    let wire = frame(true, CMD_END, b"x", 0);
    let mut dec = VisionDecoder::new(UUID);
    let mut out = Vec::new();
    assert_eq!(dec.decode(&wire, &mut out).unwrap(), Mode::Plain);
    assert_eq!(out, b"x");
}

#[test]
fn decode_errors_are_terminal() {
    let mut dec = VisionDecoder::new(UUID);
    let mut out = Vec::new();
    let mut wire = frame(true, 0, b"a", 0);
    wire[0] ^= 1;
    assert_eq!(dec.decode(&wire, &mut out), Err(VisionError::UserMismatch));
    assert_eq!(
        dec.decode(&frame(true, 0, b"a", 0), &mut out),
        Err(VisionError::UserMismatch)
    );

    let mut dec = VisionDecoder::new(UUID);
    assert_eq!(
        dec.decode(&frame(true, 9, b"a", 0), &mut out),
        Err(VisionError::UnknownCommand(9))
    );

    let mut dec = VisionDecoder::new(UUID);
    let mut wire = UUID.to_vec();
    wire.extend_from_slice(&[0, 0x20, 0, 0, 0]); // content 8192 + 21 > 8192
    assert_eq!(dec.decode(&wire, &mut out), Err(VisionError::FrameTooLarge));
    let mut dec = VisionDecoder::new(UUID);
    let mut wire = UUID.to_vec();
    wire.extend_from_slice(&[0, 0x1f, 0xeb, 0, 0]); // 8171 + 21 = 8192: ok
    assert!(dec.decode(&wire, &mut out).is_ok());
}

// ---- traffic state ----

#[test]
fn fresh_state() {
    let t = TrafficState::new();
    assert!(!t.is_tls && !t.tls12_or_above && !t.enable_xtls);
    assert_eq!(t.filter_remaining(), 8);
}

#[test]
fn client_hello_marks_tls() {
    let mut t = TrafficState::new();
    let mut h = vec![0x16, 3, 1, 0, 0x10, 1];
    h.extend_from_slice(&[0; 15]);
    t.observe(&h);
    assert!(t.is_tls && !t.tls12_or_above && !t.enable_xtls);
    assert_eq!(t.filter_remaining(), 7);
}

#[test]
fn tls13_server_hello_enables_xtls() {
    for suite in [0x1301u16, 0x1302, 0x1303, 0x1304] {
        let mut t = TrafficState::new();
        t.observe(&server_hello(suite, true));
        assert!(t.is_tls && t.tls12_or_above && t.enable_xtls, "{suite:#x}");
        assert_eq!(t.filter_remaining(), 0);
    }
    for suite in [0x1305u16, 0xc02f, 0] {
        let mut t = TrafficState::new();
        t.observe(&server_hello(suite, true));
        assert!(t.tls12_or_above && !t.enable_xtls, "{suite:#x}");
    }
}

#[test]
fn tls12_server_hello_and_spent_filter() {
    let mut t = TrafficState::new();
    t.observe(&server_hello(0xc02f, false));
    assert!(t.tls12_or_above && !t.enable_xtls);
    assert_eq!(t.filter_remaining(), 0);

    let mut t = TrafficState::new();
    for _ in 0..8 {
        t.observe(b"plain http bytes");
    }
    assert_eq!(t.filter_remaining(), 0);
    t.observe(&server_hello(0x1301, true));
    assert!(!t.enable_xtls);
}

#[test]
fn complete_record_sets() {
    let one = app_data(5);
    assert!(is_complete_record_set(&one));
    let mut two = one.clone();
    two.extend_from_slice(&app_data(9));
    assert!(is_complete_record_set(&two));
    assert!(!is_complete_record_set(&one[..one.len() - 1]));
    assert!(!is_complete_record_set(&record(0x16, b"hs")));
    assert!(!is_complete_record_set(b"GET / HTTP/1.1"));
    assert!(is_complete_record_set(&[]));
}

#[test]
fn reshape_rules() {
    let c = vec![0x17; 100];
    assert_eq!(reshape(&c), (&c[..], None));

    let mut c = vec![0u8; 8192];
    c[8092..8095].copy_from_slice(&APP_DATA_START);
    let (a, b) = reshape(&c);
    assert_eq!((a.len(), b.unwrap().len()), (8092, 100));

    let c = vec![0u8; 8192];
    let (a, b) = reshape(&c);
    assert_eq!((a.len(), b.unwrap().len()), (4096, 4096));

    let mut c = vec![0u8; 8192];
    c[..3].copy_from_slice(&APP_DATA_START);
    let (a, _) = reshape(&c);
    assert_eq!(a.len(), 4096);
}

// ---- encoder ----

/// Decodes all records of an encode call back; checks cap and prefix.
fn run(enc: &mut VisionEncoder, t: &mut TrafficState, chunk: &[u8], prefix: Option<&[u8]>) -> (Vec<Vec<u8>>, Mode) {
    let before = enc.records_sent;
    let (recs, mode) = enc.encode_chunk(chunk, t, prefix).unwrap();
    for (i, r) in recs.iter().enumerate() {
        assert!(r.len() <= record_cap(before + i), "record {} too large", before + i);
        assert!(!r.is_empty());
    }
    (recs, mode)
}

fn command_of(first_frame: bool, wire: &[u8]) -> u8 {
    wire[if first_frame { 16 } else { 0 }]
}

#[test]
fn tls13_server_hello_then_app_data_is_direct() {
    let mut enc = VisionEncoder::new(UUID);
    let mut t = TrafficState::new();
    let (r1, m1) = run(&mut enc, &mut t, &server_hello(0x1301, true), Some(&[0, 0]));
    assert_eq!(m1, Mode::Framed);
    assert!(r1.len() <= 2 && r1[0].len() >= 2 + 21 + 90);
    assert_eq!(&r1[0][..2], &[0, 0], "response header leads the first record");
    assert_eq!(&r1[0][2..18], &UUID);
    assert_eq!(command_of(true, &r1[0][2..]), CMD_CONTINUE);

    let (r2, m2) = run(&mut enc, &mut t, &app_data(300), None);
    assert_eq!(m2, Mode::Direct);
    assert_eq!(command_of(false, &r2[0]), CMD_DIRECT);
    assert_eq!(enc.mode(), Mode::Direct);
}

#[test]
fn round_trip_through_decoder() {
    let mut enc = VisionEncoder::new(UUID);
    let mut t = TrafficState::new();
    let sh = server_hello(0x1301, true);
    let ad = app_data(2000);
    let mut wire = Vec::new();
    let (r, _) = run(&mut enc, &mut t, &sh, None);
    r.iter().for_each(|x| wire.extend_from_slice(x));
    let (r, m) = run(&mut enc, &mut t, &ad, None);
    r.iter().for_each(|x| wire.extend_from_slice(x));
    assert_eq!(m, Mode::Direct);
    let mut dec = VisionDecoder::new(UUID);
    let mut out = Vec::new();
    assert_eq!(dec.decode(&wire, &mut out).unwrap(), Mode::Direct);
    let mut expect = sh;
    expect.extend_from_slice(&ad);
    assert_eq!(out, expect);
}

#[test]
fn plain_http_ends_one_packet_early_and_rest_is_unpadded() {
    let mut enc = VisionEncoder::new(UUID);
    let mut t = TrafficState::new();
    let mut wire = Vec::new();
    let mut modes = Vec::new();
    let mut expect = Vec::new();
    for i in 0..8u8 {
        let chunk = vec![b'a' + i; 50];
        expect.extend_from_slice(&chunk);
        let (r, m) = run(&mut enc, &mut t, &chunk, None);
        r.iter().for_each(|x| wire.extend_from_slice(x));
        modes.push(m);
        if m != Mode::Framed {
            break;
        }
    }
    // observe #7 leaves filter_remaining == 1 -> End on the 7th chunk.
    assert_eq!(modes.len(), 7);
    assert_eq!(modes[6], Mode::Plain);
    assert!(modes[..6].iter().all(|m| *m == Mode::Framed));
    let mut dec = VisionDecoder::new(UUID);
    let mut out = Vec::new();
    assert_eq!(dec.decode(&wire, &mut out).unwrap(), Mode::Plain);
    assert_eq!(out, expect);
}

#[test]
fn end_early_tail_is_unpadded_raw() {
    // Pre-spend the filter to 1 remaining, then a big chunk that reshapes.
    let mut enc = VisionEncoder::new(UUID);
    let mut t = TrafficState::new();
    for _ in 0..6 {
        run(&mut enc, &mut t, b"xx", None);
    }
    let chunk = vec![b'z'; 8192];
    let (recs, m) = run(&mut enc, &mut t, &chunk, None);
    assert_eq!(m, Mode::Plain);
    let total: usize = recs.iter().map(Vec::len).sum();
    // first half framed (5 header + 4096 + padding), second half raw 4096.
    let framed_first = 5 + 4096;
    assert!(total >= framed_first + 4096);
    let tail: Vec<u8> = recs.concat();
    assert_eq!(&tail[tail.len() - 4096..], &chunk[4096..]);
    assert_eq!(tail[0], CMD_END);
}

#[test]
fn tls12_ends_after_first_app_data() {
    let mut enc = VisionEncoder::new(UUID);
    let mut t = TrafficState::new();
    let (_, m) = run(&mut enc, &mut t, &server_hello(0xc02f, false), Some(&[0, 0]));
    assert_eq!(m, Mode::Framed);
    let (r, m) = run(&mut enc, &mut t, &app_data(100), None);
    assert_eq!(m, Mode::Plain);
    assert_eq!(command_of(false, &r[0]), CMD_END);
}

#[test]
fn tls12_ends_after_large_record_spanning_reads() {
    let mut enc = VisionEncoder::new(UUID);
    let mut t = TrafficState::new();
    let (_, m) = run(&mut enc, &mut t, &server_hello(0xc02f, false), Some(&[0, 0]));
    assert_eq!(m, Mode::Framed);
    let big = app_data(16 * 1024);
    let (_, m1) = run(&mut enc, &mut t, &big[..8192], None);
    assert_eq!(m1, Mode::Framed);
    let (_, m2) = run(&mut enc, &mut t, &big[8192..16384], None);
    assert_eq!(m2, Mode::Framed);
    let (_, m3) = run(&mut enc, &mut t, &big[16384..], None);
    assert_eq!(m3, Mode::Plain);
}

#[test]
fn tls13_without_complete_records_continues() {
    // Partial app-data record is not "complete": stays framed.
    let mut enc = VisionEncoder::new(UUID);
    let mut t = TrafficState::new();
    run(&mut enc, &mut t, &server_hello(0x1301, true), None);
    let mut partial = app_data(100);
    partial.truncate(60);
    let (r, m) = run(&mut enc, &mut t, &partial, None);
    assert_eq!(m, Mode::Framed);
    assert_eq!(command_of(false, &r[0]), CMD_CONTINUE);
}

#[test]
fn tls13_switches_after_a_record_spanning_vision_reads() {
    let mut enc = VisionEncoder::new(UUID);
    let mut traffic = TrafficState::new();
    let mut decoder = VisionDecoder::new(UUID);
    let mut output = Vec::new();
    let hello = server_hello(0x1301, true);
    let record = app_data(MAX_PLAINTEXT + 17);
    // The following record need not end at the same TCP read boundary.
    let next = app_data(100);
    let tail = [&record[16387..], &next[..15]].concat();
    let chunks = [
        (hello.as_slice(), Mode::Framed),
        (&record[..3], Mode::Framed),
        (&record[3..8195], Mode::Framed),
        (&record[8195..16387], Mode::Framed),
        (tail.as_slice(), Mode::Direct),
    ];
    for (chunk, expected) in chunks {
        let (records, mode) = run(&mut enc, &mut traffic, chunk, None);
        assert_eq!(mode, expected);
        for wire in records {
            decoder.decode(&wire, &mut output).unwrap();
        }
        assert_eq!(decoder.mode(), expected);
    }
    decoder.decode(&next[15..], &mut output).unwrap();
    assert_eq!(output, [hello, record, next].concat());
}

#[test]
fn long_padding_while_tls_short_after_app_data() {
    // ClientHello seen on the uplink marks the connection as TLS.
    let mut h = vec![0x16, 3, 1, 0, 0x10, 1];
    h.extend_from_slice(&[0; 15]);
    for _ in 0..20 {
        let mut e = VisionEncoder::new(UUID);
        let mut t2 = TrafficState::new();
        t2.observe(&h);
        let (r, _) = e.encode_chunk(&[0x16; 10], &mut t2, None).unwrap();
        let wire: usize = r.iter().map(Vec::len).sum();
        // 16 uuid + 5 header + 10 content + padding(900..1400 - 10)
        assert!((21 + 900..21 + 1400).contains(&wire), "{wire}");
    }
}

#[test]
fn short_padding_for_non_tls() {
    for _ in 0..20 {
        let mut e = VisionEncoder::new(UUID);
        let mut t = TrafficState::new();
        let (r, _) = e.encode_chunk(b"hello", &mut t, None).unwrap();
        let wire: usize = r.iter().map(Vec::len).sum();
        assert!((21 + 5..21 + 5 + 256).contains(&wire), "{wire}");
    }
}

#[test]
fn records_follow_slow_start_cap() {
    let mut enc = VisionEncoder::new(UUID);
    let mut t = TrafficState::new();
    // Non-TLS 8000-byte read: one frame of ~8021+padding, split by cap.
    let chunk = vec![b'q'; 8000];
    let (recs, m) = run(&mut enc, &mut t, &chunk, Some(&[0, 0]));
    assert_eq!(m, Mode::Framed);
    assert_eq!(recs[0].len(), 1186);
    assert_eq!(recs[1].len(), 2372);
    assert_eq!(recs[2].len(), 3558);
    let mut wire = Vec::new();
    recs.iter().for_each(|r| wire.extend_from_slice(r));
    assert_eq!(&wire[..2], &[0, 0]);
    let mut dec = VisionDecoder::new(UUID);
    let mut out = Vec::new();
    dec.decode(&wire[2..], &mut out).unwrap();
    assert_eq!(out, chunk);
    assert_eq!(enc.records_sent, recs.len());
}

#[test]
fn oversized_chunk_is_rejected() {
    let mut enc = VisionEncoder::new(UUID);
    let mut t = TrafficState::new();
    let r = enc.encode_chunk(&vec![0u8; 16384], &mut t, None);
    assert_eq!(r.err(), Some(VisionError::FrameTooLarge));
}

#[test]
fn large_app_data_reshapes_and_both_pieces_decode() {
    let mut enc = VisionEncoder::new(UUID);
    let mut t = TrafficState::new();
    run(&mut enc, &mut t, &server_hello(0x1301, true), None);
    // Two complete records totalling 8192 bytes; split at last 17 03 03.
    let mut chunk = app_data(4000);
    chunk.extend_from_slice(&app_data(8192 - 4005 - 5));
    assert_eq!(chunk.len(), 8192);
    let (recs, m) = run(&mut enc, &mut t, &chunk, None);
    assert_eq!(m, Mode::Direct);
    let wire = recs.concat();
    // Decode non-first frames directly: two frames, last is Direct.
    let mut i = 0;
    let mut cmds = Vec::new();
    let mut content = Vec::new();
    while i < wire.len() {
        cmds.push(wire[i]);
        let c = usize::from(u16::from_be_bytes([wire[i + 1], wire[i + 2]]));
        let p = usize::from(u16::from_be_bytes([wire[i + 3], wire[i + 4]]));
        content.extend_from_slice(&wire[i + 5..i + 5 + c]);
        i += 5 + c + p;
    }
    assert_eq!(cmds, vec![CMD_CONTINUE, CMD_DIRECT]);
    assert_eq!(content, chunk);
}
