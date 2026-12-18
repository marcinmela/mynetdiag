//! `dig` against loopback servers.

use std::net::Ipv4Addr;

use hickory_proto::op::{OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, MX};
use hickory_proto::rr::{Name, RData, RecordData};
use tokio::net::TcpListener;

use super::*;

const ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 80);
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// An answer to `data` (a query) with one A and one MX record.
fn answer_to(data: &[u8]) -> Vec<u8> {
    let query = Message::from_vec(data).unwrap();
    let q = query.queries[0].clone();
    let mut message = Message::response(query.metadata.id, OpCode::Query);
    message.metadata.recursion_available = true;
    message.metadata.response_code = ResponseCode::NoError;
    message.add_query(q.clone());
    message.answers.push(Record::from_rdata(
        q.name.clone(),
        300,
        A(ADDR).into_rdata(),
    ));
    let exchange = Name::from_ascii("mail.example.com.").unwrap();
    message.answers.push(Record::from_rdata(
        q.name.clone(),
        300,
        RData::MX(MX::new(10, exchange)),
    ));
    message.to_vec().unwrap()
}

fn quick(server: IpAddr, port: u16, transport: Transport) -> DigQuery {
    DigQuery {
        port,
        transport,
        timeout: Duration::from_secs(2),
        ..DigQuery::new(server, "example.com", DnsRecordType::Mx)
    }
}

#[tokio::test]
async fn udp_answers_keep_every_record_and_skip_stale_datagrams() {
    let server = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, from) = server.recv_from(&mut buf).await.unwrap();
        // A reply to an earlier query (other id) first.
        let mut stale = answer_to(&buf[..n]);
        stale[0] ^= 0xff;
        server.send_to(&stale, from).await.unwrap();
        server.send_to(&answer_to(&buf[..n]), from).await.unwrap();
    });
    let result = query(
        &Prober::default(),
        &quick(LOOPBACK, port, Transport::Udp),
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(result.status, ProbeStatus::Ok, "{result:?}");
    assert_eq!(result.rcode, Some(0));
    assert_eq!(result.rcode_name.as_deref(), Some("No Error"));
    assert_eq!(result.stale, 1);
    assert!(result.flags.recursion_available);
    assert_eq!(result.answers.len(), 2);
    assert_eq!(result.answers[0].data, "192.0.2.80");
    assert_eq!(result.answers[1].record_type, "MX");
    assert_eq!(result.answers[1].data, "10 mail.example.com.");
    assert_eq!(result.answers[1].name, "example.com.");
    assert!(result.rtt.is_some());
}

#[tokio::test]
async fn tcp_answers_are_length_prefixed() {
    let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await.unwrap();
        let mut data = vec![0u8; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut data).await.unwrap();
        let answer = answer_to(&data);
        let mut framed = (answer.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&answer);
        stream.write_all(&framed).await.unwrap();
    });
    let result = query(
        &Prober::default(),
        &quick(LOOPBACK, port, Transport::Tcp),
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(result.status, ProbeStatus::Ok, "{result:?}");
    assert_eq!(result.transport, Transport::Tcp);
    assert_eq!(result.answers.len(), 2);
    assert!(result.connect.is_some());
}

#[tokio::test]
async fn a_refused_tcp_connect_is_an_error() {
    // Bind and drop: nothing listens on the port.
    let port = TcpListener::bind((LOOPBACK, 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    // Windows reports a refused loopback connect only after its SYN retries (1–2 s).
    let mut q = quick(LOOPBACK, port, Transport::Tcp);
    q.timeout = Duration::from_secs(10);
    let result = query(&Prober::default(), &q, &CancellationToken::new()).await;
    assert_eq!(
        result.status,
        ProbeStatus::Error(ErrorCode::ConnectionRefused)
    );
}

#[tokio::test]
async fn a_silent_server_times_out_and_a_cancel_stops_at_once() {
    let server = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    let port = server.local_addr().unwrap().port();
    let mut q = quick(LOOPBACK, port, Transport::Udp);
    q.timeout = Duration::from_millis(200);
    let result = query(&Prober::default(), &q, &CancellationToken::new()).await;
    assert_eq!(result.status, ProbeStatus::Timeout);

    q.timeout = Duration::from_secs(30);
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        stop.cancel();
    });
    let begun = std::time::Instant::now();
    let result = query(&Prober::default(), &q, &cancel).await;
    assert_eq!(result.status, ProbeStatus::Skipped(SkipReason::Cancelled));
    assert!(begun.elapsed() < Duration::from_secs(5));
    drop(server);
}

#[test]
fn invalid_queries_are_refused_before_sending() {
    let mut q = DigQuery::new(LOOPBACK, "bad name..example", DnsRecordType::A);
    assert_eq!(q.validate(), Err(SpecError::DnsName));
    q.name = "example.com".into();
    q.timeout = Duration::ZERO;
    assert_eq!(q.validate(), Err(SpecError::Timeout));
    q.timeout = Duration::from_secs(1);
    q.port = 0;
    assert_eq!(q.validate(), Err(SpecError::Port));
}
