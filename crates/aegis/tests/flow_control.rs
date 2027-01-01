use std::time::Instant;

use aegis_proto::session::{ChannelContext, SendCheck, StreamInner};
use bytes::Bytes;

const PEER_MAX_FRAME: usize = 16_384;

fn machine(window: u32) -> StreamInner {
    StreamInner::new(
        1,
        "test".into(),
        window,
        window as usize,
        ChannelContext {
            open_body: Bytes::new(),
            open_payload: Bytes::new(),
            open_token: Bytes::new(),
            open_pop: Bytes::new(),
        },
        Instant::now(),
    )
}

#[test]
fn fresh_stream_accepts_full_window_chunk() {
    let m = machine(1024);
    let check = m.check_send(1024, false, PEER_MAX_FRAME).unwrap();
    assert!(matches!(check, SendCheck::Ready { .. }));
}

#[test]
fn send_blocks_when_window_exhausted() {
    let mut m = machine(1024);
    let seq = match m.check_send(1024, false, PEER_MAX_FRAME).unwrap() {
        SendCheck::Ready { seq } => seq,
        other => panic!("expected Ready, got {other:?}"),
    };
    m.commit_send(seq, 1024, false, Instant::now()).unwrap();
    assert_eq!(
        m.check_send(1, false, PEER_MAX_FRAME).unwrap(),
        SendCheck::Blocked
    );
}

#[test]
fn credit_reopens_window() {
    let mut m = machine(1024);
    let seq = match m.check_send(1024, false, PEER_MAX_FRAME).unwrap() {
        SendCheck::Ready { seq } => seq,
        _ => unreachable!(),
    };
    m.commit_send(seq, 1024, false, Instant::now()).unwrap();
    m.apply_credit(512, Instant::now()).unwrap();
    assert!(matches!(
        m.check_send(512, false, PEER_MAX_FRAME).unwrap(),
        SendCheck::Ready { .. }
    ));
    assert_eq!(
        m.check_send(513, false, PEER_MAX_FRAME).unwrap(),
        SendCheck::Blocked
    );
}

#[test]
fn credit_overrun_is_rejected() {
    let mut m = machine(1024);
    let seq = match m.check_send(100, false, PEER_MAX_FRAME).unwrap() {
        SendCheck::Ready { seq } => seq,
        _ => unreachable!(),
    };
    m.commit_send(seq, 100, false, Instant::now()).unwrap();
    // 101 credits for 100 sent bytes must fail...
    assert!(m.apply_credit(101, Instant::now()).is_err());
    // ...but exactly 100 is legal.
    assert!(m.apply_credit(100, Instant::now()).is_ok());
}

#[test]
fn commit_with_stale_sequence_is_rejected() {
    let mut m = machine(1024);
    m.commit_send(0, 10, false, Instant::now()).unwrap();
    assert!(m.commit_send(0, 10, false, Instant::now()).is_err()); // seq 0 already used
    assert_eq!(
        m.check_send(1, false, PEER_MAX_FRAME).unwrap(),
        SendCheck::Ready { seq: 1 }
    );
}
