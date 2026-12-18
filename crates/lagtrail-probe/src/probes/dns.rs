//! DNS over UDP, built and parsed with `hickory-proto` (DESIGN §4.3): our own socket gives a
//! fixed source port, our own timing, and a clear line between a timeout, a late answer and an
//! answer to an earlier query (another id on the same flow).

use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use hickory_proto::op::{Message, MessageType, Query};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};

use super::udp::{Match, exchange};
use super::{Ctx, Outcome};
use crate::result::{DnsAnswer, ErrorCode, ProbeStatus, Reply};
use crate::spec::{DnsClass, DnsRecordType};

pub(crate) async fn probe(
    ctx: &Ctx<'_>,
    port: u16,
    name: &str,
    record_type: DnsRecordType,
    class: DnsClass,
) -> Outcome {
    let id = next_id();
    let Ok((query, wire)) = query_message(id, name, record_type, class) else {
        return Outcome::failed(ProbeStatus::Error(ErrorCode::InvalidSpec(
            crate::spec::SpecError::DnsName,
        )));
    };
    exchange(ctx, port, &wire, |data| classify(id, &query, data)).await
}

fn record_type(record_type: DnsRecordType) -> RecordType {
    match record_type {
        DnsRecordType::A => RecordType::A,
        DnsRecordType::Aaaa => RecordType::AAAA,
        DnsRecordType::Cname => RecordType::CNAME,
        DnsRecordType::Mx => RecordType::MX,
        DnsRecordType::Ns => RecordType::NS,
        DnsRecordType::Ptr => RecordType::PTR,
        DnsRecordType::Soa => RecordType::SOA,
        DnsRecordType::Txt => RecordType::TXT,
        DnsRecordType::Dnskey => RecordType::DNSKEY,
    }
}

/// A recursive query for `name`/`record_type` in `class` with id `id`: the question and the
/// wire bytes.
pub(crate) fn query_message(
    id: u16,
    name: &str,
    record: DnsRecordType,
    class: DnsClass,
) -> Result<(Query, Vec<u8>), hickory_proto::ProtoError> {
    query_message_with(id, name, record, class, None)
}

/// [`query_message`] with an EDNS(0) record (RFC 6891) when `edns` is set: the UDP size the
/// client accepts and the DNSSEC OK bit (RFC 3225).
pub(crate) fn query_message_with(
    id: u16,
    name: &str,
    record: DnsRecordType,
    class: DnsClass,
    edns: Option<crate::dig::Edns>,
) -> Result<(Query, Vec<u8>), hickory_proto::ProtoError> {
    // Names in a decoded response are fully qualified; ask with the same form.
    let mut fqdn = Name::from_ascii(name)?;
    fqdn.set_fqdn(true);
    let mut query = Query::query(fqdn, record_type(record));
    query.set_query_class(match class {
        DnsClass::In => DNSClass::IN,
        DnsClass::Ch => DNSClass::CH,
    });
    let mut message = Message::query();
    message.metadata.id = id;
    message.metadata.recursion_desired = true;
    message.add_query(query.clone());
    if let Some(e) = edns {
        let mut opt = hickory_proto::op::Edns::new();
        opt.set_max_payload(e.udp_size.max(512));
        opt.set_dnssec_ok(e.dnssec_ok);
        message.edns = Some(opt);
    }
    Ok((query, message.to_vec()?))
}

/// Matches a datagram from the server against the query with `id` and question `query`.
fn classify(id: u16, query: &Query, data: &[u8]) -> Match {
    if data.len() < 2 || data[..2] != id.to_be_bytes() {
        return Match::Stale;
    }
    let Ok(message) = Message::from_vec(data) else {
        return Match::Malformed;
    };
    if message.metadata.message_type != MessageType::Response {
        return Match::Stale;
    }
    // Same id but another question: an answer to an older query that reused the id.
    if !message.queries.is_empty() && message.queries.first() != Some(query) {
        return Match::Stale;
    }
    Match::Answer(Reply::Dns(answer_from_message(&message, data.len())))
}

/// The parts of a response a diagnosis needs.
pub(crate) fn answer_from_message(message: &Message, bytes: usize) -> DnsAnswer {
    let addresses = message
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
            _ => None,
        })
        .collect();
    // Each TXT record's character-strings joined, as `dig +short` shows them without quotes.
    let txt = message
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::TXT(txt) => Some(
                txt.txt_data
                    .iter()
                    .map(|part| String::from_utf8_lossy(part))
                    .collect::<String>(),
            ),
            _ => None,
        })
        .collect();
    DnsAnswer {
        rcode: u16::from(message.metadata.response_code),
        authoritative: message.metadata.authoritative,
        truncated: message.metadata.truncation,
        recursion_available: message.metadata.recursion_available,
        answer_count: u16::try_from(message.answers.len()).unwrap_or(u16::MAX),
        addresses,
        txt,
        bytes,
    }
}

/// A query id that is hard to guess (seeded from the process's random hasher keys) and does
/// not repeat soon (a counter goes through the hash).
fn next_id() -> u16 {
    static SEED: OnceLock<RandomState> = OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    SEED.get_or_init(RandomState::new).hash_one(n) as u16
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_proto::op::{OpCode, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Record, RecordData};

    use super::*;

    const ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 80);

    fn response(id: u16, query: &Query, rcode: ResponseCode) -> Vec<u8> {
        let mut message = Message::response(id, OpCode::Query);
        message.metadata.recursion_available = true;
        message.metadata.response_code = rcode;
        message.add_query(query.clone());
        if rcode == ResponseCode::NoError {
            message.answers.push(Record::from_rdata(
                query.name.clone(),
                300,
                A(ADDR).into_rdata(),
            ));
        }
        message.to_vec().unwrap()
    }

    #[test]
    fn query_is_recursive_with_one_question() {
        let (query, wire) =
            query_message(0x1234, "example.com", DnsRecordType::A, DnsClass::In).unwrap();
        let parsed = Message::from_vec(&wire).unwrap();
        assert_eq!(parsed.metadata.id, 0x1234);
        assert!(parsed.metadata.recursion_desired);
        assert_eq!(parsed.metadata.message_type, MessageType::Query);
        assert_eq!(parsed.queries, [query]);
    }

    #[test]
    fn answer_is_matched_by_id_and_question() {
        let (query, _) = query_message(7, "example.com", DnsRecordType::A, DnsClass::In).unwrap();
        let ok = response(7, &query, ResponseCode::NoError);
        let Match::Answer(Reply::Dns(answer)) = classify(7, &query, &ok) else {
            panic!("expected an answer");
        };
        assert_eq!(answer.rcode, 0);
        assert_eq!(answer.answer_count, 1);
        assert_eq!(answer.addresses, [IpAddr::V4(ADDR)]);
        assert!(answer.recursion_available);
        assert_eq!(answer.bytes, ok.len());
    }

    #[test]
    fn nxdomain_is_an_answer_with_its_rcode() {
        let (query, _) =
            query_message(9, "nonexistent.example", DnsRecordType::Aaaa, DnsClass::In).unwrap();
        let nx = response(9, &query, ResponseCode::NXDomain);
        let Match::Answer(Reply::Dns(answer)) = classify(9, &query, &nx) else {
            panic!("expected an answer");
        };
        assert_eq!(answer.rcode, 3);
        assert!(answer.addresses.is_empty());
    }

    #[test]
    fn answers_to_earlier_queries_are_stale() {
        let (query, _) = query_message(8, "example.com", DnsRecordType::A, DnsClass::In).unwrap();
        let (other, _) = query_message(8, "example.org", DnsRecordType::A, DnsClass::In).unwrap();
        // Another id: a late reply to the previous probe on the same source port.
        let earlier = response(7, &query, ResponseCode::NoError);
        assert!(matches!(classify(8, &query, &earlier), Match::Stale));
        // Same id, other question.
        let reused = response(8, &other, ResponseCode::NoError);
        assert!(matches!(classify(8, &query, &reused), Match::Stale));
        // Too short to carry an id.
        assert!(matches!(classify(8, &query, &[0]), Match::Stale));
    }

    #[test]
    fn txt_answers_are_kept_and_the_class_is_part_of_the_question() {
        use hickory_proto::rr::rdata::TXT;
        let (query, wire) =
            query_message(11, "whoami.example", DnsRecordType::Txt, DnsClass::Ch).unwrap();
        assert_eq!(
            Message::from_vec(&wire).unwrap().queries[0].query_class(),
            DNSClass::CH
        );
        let mut message = Message::response(11, OpCode::Query);
        message.add_query(query.clone());
        let txt = TXT::try_new(
            ["64496 | 203.0.113.0/24 ", "| ZZ"]
                .iter()
                .map(|s| s.as_bytes()),
        )
        .unwrap();
        message
            .answers
            .push(Record::from_rdata(query.name.clone(), 60, RData::TXT(txt)));
        let data = message.to_vec().unwrap();
        let Match::Answer(Reply::Dns(answer)) = classify(11, &query, &data) else {
            panic!("expected an answer");
        };
        assert_eq!(answer.txt, ["64496 | 203.0.113.0/24 | ZZ"]);
        assert!(answer.addresses.is_empty());
        // The same question in class IN is another question.
        let (internet, _) =
            query_message(11, "whoami.example", DnsRecordType::Txt, DnsClass::In).unwrap();
        assert!(matches!(classify(11, &internet, &data), Match::Stale));
    }

    #[test]
    fn garbage_with_our_id_is_malformed() {
        let (query, _) =
            query_message(0xbeef, "example.com", DnsRecordType::A, DnsClass::In).unwrap();
        assert!(matches!(
            classify(0xbeef, &query, &[0xbe, 0xef, 0x81]),
            Match::Malformed
        ));
    }

    #[test]
    fn ids_vary() {
        let ids: std::collections::HashSet<u16> = (0..64).map(|_| next_id()).collect();
        assert!(ids.len() > 60);
    }
}
