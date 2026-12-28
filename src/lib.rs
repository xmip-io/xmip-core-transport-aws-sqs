#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    warn(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "reads bytes a Party sent: a length or offset that does not fit is refused, \
                  never a panic; a test indexes what it checked, and its panic is its failure"
    )
)]

//! Streams that arrive as messages on an SQS queue. One message is one
//! Stream, its id kept beside it.
//!
//! SQS is the queue of every organization that lives in AWS, and its Query
//! API is three calls on a queue URL: send a message, receive up to ten
//! with long polling, delete one by its receipt handle — and a fourth, make
//! one visible again. A Receive Location receives and hands each body on as
//! a Stream, leaving it in flight; it deletes it once the runtime accepts
//! it after the whole receive cycle, makes it visible again at once where
//! the cycle failed, and only after a wait where the cycle refused it — SQS
//! has no rejection of one message, so the queue's redrive policy sets it
//! aside where it has one, and where it has none each receive waits twice
//! the one before ([`refused_for`]). A Send Location sends a Stream as one
//! message. Both are Signature Version 4 over plain HTTP/1.1 on a socket —
//! `https://` with the `tls` feature, which is the http technology's TLS
//! (ADR-0033).
//!
//! ```text
//! client.rs    Xmip's side: send, receive, delete
//! session.rs   the far end a test or the System Tests run on loopback
//! loopback.rs  both ends of one exchange on this machine (ADR-0051)
//! ```
//!
//! The endpoint and HTTP itself come from the http
//! technology; what Signature Version 4 asks of a request and the Query
//! API — the form, the answer, the error, the text rule — from the AWS
//! crate, the flat XML scan from the capability (ADR-0044). Each request is
//! signed by the presenter of the identity the Location is handed —
//! xmip-core-authenticate-aws-sigv4's, handed in by the build — and a far
//! end admits through the admission it is handed (`http::signed`; ADR-0068,
//! amendment 2026-12-04): nothing here computes a signature. The signer
//! and the Query API lived here until 2026-09-14, the signer importing the
//! aws-s3 technology and aws-sns importing this one, and in the http
//! technology until the owner's ruling of 2026-09-22: what AWS speaks is
//! shared through the AWS crate, never sideways. Until 2026-12-04 the
//! signer was `aws::sigv4`, both sides.
//!
//! A payload is bytes (ADR-0038, amendment 2026-09-26), and SQS carries a
//! message as text — one byte to 1 MiB of the characters XML permits,
//! UTF-8.
//! Only the wire is text: the transport takes bytes and hands bytes up, and
//! turns them into text where the request is formed. What is not that text
//! is refused there with the reason, never replaced and called delivered.
//! [`ceiling`] and [`aws::query::refusal`] say both rules.
//!
//! A queue is not an artifact anyone claims: a received message is in
//! flight until it is deleted, which is the queue's own claim, so
//! [`Transport::claims`] answers `None`. The origin URI is the queue URL
//! with the message id as its fragment. A send target is a queue URL, or
//! empty for this transport's own queue.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`].

#[cfg(feature = "default")]
pub mod client;
#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
pub mod loopback;
#[cfg(feature = "default")]
pub mod session;

#[cfg(feature = "default")]
use std::sync::Arc;
#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
pub use client::{Client, Message};
#[cfg(feature = "default")]
use context::property::{BROKER, BROKER_VERIFIED, SQS_SENDER_ID, TLS_HANDSHAKE_VERIFIED};
#[cfg(feature = "default")]
use http::endpoint::Connections;
#[cfg(feature = "default")]
use net::ceiling;
#[cfg(feature = "default")]
pub use session::{Event, Session};
#[cfg(feature = "default")]
use transport::admit::Admit;
#[cfg(feature = "default")]
use transport::error::Result;
#[cfg(feature = "default")]
use transport::{Acknowledgement, Arrived, Configured, Directions, Transport, Verdict};
#[cfg(feature = "default")]
use xcore::settings::{Read, Settings};

/// How long a message refused is kept from the next receive, `received` how
/// often it was received by then: 30 seconds, twice that each time after,
/// and an hour at most. Until 2026-12-27 it was visible again at once, so a
/// queue without a redrive policy handed it back, refused and audited, with
/// no pause until its retention ended (open problem 702). In a FIFO queue
/// the messages of its group behind it wait as long, as they do behind any
/// message in flight.
#[cfg(feature = "default")]
#[must_use]
pub fn refused_for(received: u32) -> Duration {
    let doubled = 1_u64
        .checked_shl(received.saturating_sub(1))
        .unwrap_or(u64::MAX);
    Duration::from_secs(30_u64.saturating_mul(doubled).min(3_600))
}

/// The largest message SQS carries: 1 MiB.
///
/// 1,048,576 bytes, standard and FIFO queues alike, since August 2025: AWS,
/// *Amazon SQS increases maximum message payload size to 1 MiB*,
/// <https://aws.amazon.com/about-aws/whats-new/2025/08/amazon-sqs-max-payload-size-1mib/>,
/// and the `SendMessage` reference says the same. It was 256 KiB before,
/// and here until 2026-12-09; SNS still carries 256 KiB.
#[cfg(feature = "default")]
#[must_use]
pub const fn ceiling() -> usize {
    1024 * 1024
}

/// A queue, as a Location sends to it and receives from it.
#[cfg(feature = "default")]
pub struct SqsTransport {
    queue_url: String,
    region: String,
    access_key: String,
    wait: u8,
    timeout: Option<Duration>,
    /// The connections kept to the service, shared by every client this
    /// makes.
    connections: Connections,
    /// The identity its requests are signed by, the secret read at each
    /// request (ADR-0019, amendments 2026-10-29 and 2026-12-04; ADR-0015,
    /// amendment 2026-11-25); unsigned where it is handed none.
    presenting: Option<transport::Presenting>,
    /// What the far end it stands admits each request through.
    admit: Option<Arc<dyn Admit>>,
}

#[cfg(feature = "default")]
impl std::fmt::Debug for SqsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqsTransport")
            .field("queue_url", &self.queue_url)
            .field("region", &self.region)
            .field("access_key", &self.access_key)
            .field("wait", &self.wait)
            .field("timeout", &self.timeout)
            .field("presenting", &self.presenting)
            .field("admitting", &self.admit.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "default")]
impl SqsTransport {
    /// Speak to the queue at `queue_url` — `https://sqs.<region>.amazonaws.com/
    /// <account>/<queue>` at AWS, `http://host:port/<account>/<queue>`
    /// for a stand-in — in `region`.
    #[must_use]
    pub fn new(queue_url: impl Into<String>, region: &str) -> Self {
        Self {
            queue_url: queue_url.into(),
            region: region.to_string(),
            access_key: String::new(),
            wait: 0,
            timeout: None,
            connections: Connections::new(),
            presenting: None,
            admit: None,
        }
    }

    /// Sign as this access key ID, the one its own secret is the secret
    /// access key of.
    #[must_use]
    pub fn with_access_key(mut self, access_key: &str) -> Self {
        self.access_key = access_key.to_string();
        self
    }

    /// The far end it stands ([`SqsTransport::session`]) admits each
    /// request through `admit`; one handed none takes every request, as an
    /// open queue does.
    #[must_use]
    pub fn admitting(mut self, admit: Arc<dyn Admit>) -> Self {
        self.admit = Some(admit);
        self
    }

    /// Long-poll: wait up to `seconds` — twenty at most — for a message
    /// where the queue is empty, rather than answering at once.
    #[must_use]
    pub const fn waiting(mut self, seconds: u8) -> Self {
        self.wait = if seconds > 20 { 20 } else { seconds };
        self
    }

    /// The client this transport speaks through, each request signed by the
    /// identity it is handed, its secret read as the request is signed: a
    /// request's signing fails as it is made, in words
    /// (`http::signed::Signer::sign`).
    #[must_use]
    pub fn client(&self) -> Client {
        Client::new(&self.region, &self.access_key, self.presenting.clone())
            .sharing(self.connections.clone())
            .timing_out_after(self.timeout)
    }

    /// A far end in this transport's region, admitting through what it is
    /// handed ([`SqsTransport::admitting`]), for a test or the System Tests
    /// to run on loopback.
    #[must_use]
    pub fn session(&self) -> Session {
        Session::new(&self.region, self.admit.clone()).timing_out_after(self.timeout)
    }

    /// The broker this transport receives from, by its host, and the
    /// transport's word that its connection proved it (ADR-0019, amendment
    /// 2026-10-31): only for an `https://` queue, reached over TLS that
    /// verified the service's certificate for that host, and signed with
    /// the Location's secret, which the service accepted or the receive
    /// would have failed. SQS writes `SenderId` itself, so a sender cannot
    /// name another; over `http://` nothing proved who answered.
    fn broker(&self) -> Vec<(String, String)> {
        let Ok(endpoint) = net::Endpoint::parse(&self.queue_url) else {
            return Vec::new();
        };
        let mut broker = vec![(BROKER.to_string(), endpoint.host().to_string())];
        if endpoint.secure() && !self.access_key.is_empty() && self.presenting.is_some() {
            broker.push((
                BROKER_VERIFIED.to_string(),
                TLS_HANDSHAKE_VERIFIED.to_string(),
            ));
        }
        broker
    }

    /// The queue a target names, or this transport's own where it names
    /// none (`transport::destination::named`).
    fn resolve<'a>(&'a self, target: &'a str) -> &'a str {
        transport::destination::named(target).unwrap_or(&self.queue_url)
    }
}

#[cfg(feature = "default")]
impl Transport for SqsTransport {
    fn name(&self) -> &'static str {
        "aws-sqs"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::Arrivals::Unordered(
            "a message received stays invisible to the next receive until it is told",
        )
    }

    fn waiting(&self) -> transport::Waiting {
        if self.wait > 0 {
            transport::Waiting::Waits("a long poll waits up to wait_seconds for a message")
        } else {
            transport::Waiting::Polled("a receive with no wait_seconds returns at once")
        }
    }

    /// Every message one receive hands back, whole, each left in flight:
    /// the receive deletes nothing. Its acknowledgement deletes the message
    /// by its receipt handle only on acceptance. A failed receive releases
    /// the original for redelivery at once, a refused one after a wait
    /// ([`refused_for`]), and either counts toward the broker's redrive.
    fn receive_up_to(&self, most: usize) -> Result<Vec<Arrived>> {
        let client = self.client();
        let messages = client.receive_message(&self.queue_url, self.wait, most)?;
        let broker = self.broker();
        // One client and one queue URL, shared by every acknowledgement of
        // the batch rather than copied for each message.
        let client = Arc::new(client);
        let queue_url: Arc<str> = Arc::from(self.queue_url.as_str());
        Ok(messages
            .into_iter()
            .map(|message| {
                let client = Arc::clone(&client);
                let queue = Arc::clone(&queue_url);
                let (handle, received) = (message.receipt_handle, message.received);
                let acknowledgement = Acknowledgement::deferred(move |verdict| match verdict {
                    Verdict::Accepted => client.delete_message(&queue, &handle),
                    Verdict::Failed => client.release_message(&queue, &handle, Duration::ZERO),
                    Verdict::Refused(_) => {
                        client.release_message(&queue, &handle, refused_for(received))
                    }
                });
                let sender = message.sender_id.map(|id| (SQS_SENDER_ID.to_string(), id));
                Arrived::whole(
                    session::origin(&self.queue_url, &message.id),
                    message.body,
                    acknowledgement,
                )
                .detected()
                .with_record(&["sqs", &self.queue_url, &message.id])
                .observing_all(sender)
                .observing_all(broker.clone())
            })
            .collect())
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Gathered(
            "one SQS message carries the whole body, signed with its digest",
        )
    }

    fn taking(&self) -> transport::Taking {
        transport::Taking::Whole("a ReceiveMessage answers each message whole inside its JSON")
    }

    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        ceiling::within(outgoing.len(), ceiling(), "one SQS message carries")?;
        let bytes: &[u8] = &outgoing.gather()?;
        self.client()
            .send_message(self.resolve(target), bytes)
            .map(|_| ())
    }
}

#[cfg(feature = "default")]
impl Configured for SqsTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    /// Signature Version 4 goes in `Authorization`.
    const FRAMES: &'static [transport::Frame] = aws::signing::FRAMES;

    /// The Location's own secret is a secret access key, signing each
    /// request by Signature Version 4.
    const OWN: &'static [transport::Form] = aws::signing::OWN;

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    fn configured(address: &str, settings: &Read) -> Result<Self> {
        // The secret access key comes through the Location's secret.
        let mut transport = Self::new(address, settings.text("region"));
        transport.access_key = aws::access_key::configured(settings);
        if let Some(seconds) = settings.optional_integer("wait_seconds") {
            // The declaration holds it to 0..=20; waiting caps it again.
            transport = transport.waiting(u8::try_from(seconds).unwrap_or(u8::MAX));
        }
        Ok(transport)
    }

    /// The secret access key the Location's secret holds, signed with at
    /// each request as its `access_key_id`; refused where it names none.
    fn presenting(mut self, presenting: transport::Presenting) -> Result<Self> {
        let presenting = aws::access_key::signing_as(&self.access_key, presenting)?;
        self.presenting = Some(presenting);
        Ok(self)
    }

    /// The connections its clients share, an HTTP/2 one's frames in a span
    /// counted on `clock`, its node's (ADR-0068, amendment 2026-11-16).
    fn timed_by(mut self, clock: &Arc<dyn xcore::Clock>) -> Self {
        self.connections = self.connections.timed_by(clock);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::fixture;
    use std::assert_matches;
    use transport::Taken;
    use transport::loopback::Loopback;
    use transport::secured::Kept;
    use transport::socket;
    use xcore::settings::Applies;

    /// Both ends of one queue, the near end presenting `secret` by the
    /// capability's stand-in and the far end admitting what it presents
    /// (ADR-0068).
    fn node(queue_url: &str, secret: &str) -> SqsTransport {
        let kept = Arc::new(Kept::default());
        kept.set("partner-x.sqs", xcore::SecretKind::Password, secret);
        let gate = fixture::admitting(aws::signing::OWN[0], "AKID", secret);
        SqsTransport::new(queue_url, "eu-north-1")
            .with_access_key("AKID")
            .admitting(gate)
            .waiting(1)
            .timing_out_after(Duration::from_secs(2))
            .presenting(kept.presenting_in("partner-x.sqs", aws::signing::OWN))
            .expect("presents its secret")
    }

    #[test]
    fn sqs_declares_its_settings_and_reads_through_them() {
        use xcore::settings::{Given, given};
        SqsTransport::SETTINGS.assert_sound();
        let queue_url = "https://sqs.eu-north-1.amazonaws.com/123456789012/orders";
        let given = [
            given("region", "eu-north-1"),
            ("wait_seconds".to_string(), Given::Integer(20)),
            given("timeout", "30s"),
        ];
        let received = SqsTransport::open(queue_url, Applies::Receive, &given).expect("built");
        assert_eq!(received.queue_url, queue_url);
        assert_eq!(
            (received.region.as_str(), received.wait),
            ("eu-north-1", 20)
        );
        assert_eq!(received.timeout, Some(Duration::from_secs(30)));
        let Err(refused) = SqsTransport::open(queue_url, Applies::Send, &given) else {
            panic!("a Send Location does not long-poll");
        };
        assert!(refused.message.contains("\"wait_seconds\""), "{refused}");
    }

    #[test]
    fn a_message_refused_again_and_again_waits_twice_as_long_each_time_to_an_hour() {
        let waits = [0, 1, 2, 3, 7, 8, 9, 64, 65, u32::MAX].map(|n| refused_for(n).as_secs());
        assert_eq!(
            waits,
            [30, 30, 60, 120, 1_920, 3_600, 3_600, 3_600, 3_600, 3_600]
        );
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let queue = format!("http://{address}/123456789012/orders");
        let near = node(&queue, "secret");
        let far_end = fixture::serving(near.session(), listener, 5, Session::serve_one);
        near.send("", b"UNA").expect("sent");
        let failed = near.receive().expect("received").remove(0);
        failed.failed().expect("released");
        let refused = near.receive().expect("received again").remove(0);
        let origin = refused.origin_uri.clone();
        refused
            .refused(transport::Refusal::Unacceptable)
            .expect("deferred");
        let (_, events) = far_end.join().expect("thread");
        assert_eq!(events[4], Event::Deferred(origin, 60), "its second receive");
    }

    #[test]
    fn only_an_accepted_message_is_deleted_and_a_failed_one_is_received_again() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let queue = format!("http://{address}/123456789012/orders");
        let near = node(&queue, "secret");
        let far_end = fixture::serving(near.session(), listener, 9, Session::serve_one);
        near.send("", b"UNA:+.? '").expect("its own queue");
        near.send(&queue, "r\u{e4}k\r\n".as_bytes())
            .expect("a queue URL");
        near.send("", b"C3").expect("its own queue");
        let mut arrived = near.receive().expect("received");
        assert_eq!(arrived.len(), 3);
        assert!(arrived.iter().all(Arrived::defers));
        let third = arrived.pop().expect("third");
        let third_origin = third.origin_uri.clone();
        let second = arrived.pop().expect("second");
        let first = arrived.pop().expect("first").taken().expect("accepted");
        assert_eq!(first.bytes, b"UNA:+.? '");
        assert!(first.origin_uri.starts_with(&format!("{queue}#")));
        let failed_origin = second.origin_uri.clone();
        let source = second.source_record().expect("stable source");
        second.failed().expect("released");
        third
            .refused(transport::Refusal::Unacceptable)
            .expect("deferred");
        let mut retried = near.receive().expect("received again").into_iter();
        assert_eq!(retried.as_slice()[0].source_record(), Some(source));
        let again = retried.next().expect("failed").taken().expect("ok");
        assert!(retried.next().is_none(), "the refused one waits");
        assert_eq!(
            (again.origin_uri, again.bytes),
            (failed_origin.clone(), "r\u{e4}k\r\n".as_bytes().to_vec())
        );
        let (session, events) = far_end.join().expect("thread");
        let left: Vec<String> = session.messages().into_keys().collect();
        assert_eq!(
            left,
            std::slice::from_ref(&third_origin),
            "the refused one, never deleted"
        );
        assert_eq!(
            events[0],
            Event::Sent(Taken::new(first.origin_uri.clone(), b"UNA:+.? '".to_vec()))
        );
        assert_matches!(
            events[3],
            Event::Received {
                count: 3,
                wait: 1,
                ..
            }
        );
        assert_eq!(events[4], Event::Deleted(first.origin_uri));
        assert_eq!(events[5], Event::Released(failed_origin.clone()));
        assert_eq!(events[6], Event::Deferred(third_origin, 30));
        assert_matches!(events[7], Event::Received { count: 1, .. });
        assert_eq!(events[8], Event::Deleted(failed_origin));
    }

    #[test]
    fn a_receive_deletes_nothing_until_its_verdict() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let queue = format!("http://{address}/123456789012/orders");
        let near = node(&queue, "secret");
        let far_end = fixture::serving(near.session(), listener, 2, Session::serve_one);
        near.send("", b"UNA").expect("sent");
        let arrived = near.receive().expect("received");
        let observed = arrived[0].observed();
        assert!(observed.contains(&(
            SQS_SENDER_ID.to_string(),
            session::LOOPBACK_SENDER.to_string()
        )));
        // Over http:// nothing proved who answered: the broker is named
        // and not vouched for.
        assert!(observed.contains(&(BROKER.to_string(), "127.0.0.1".to_string())));
        assert!(!observed.iter().any(|(name, _)| name == BROKER_VERIFIED));
        drop(arrived);
        let (session, _) = far_end.join().expect("thread");
        assert_eq!(session.messages().len(), 1, "in flight, not deleted");
    }

    #[test]
    fn only_an_https_queue_signed_with_the_locations_secret_says_its_broker_was_proven() {
        let queue = "https://sqs.eu-north-1.amazonaws.com/123456789012/orders";
        let proven = node(queue, "s");
        assert!(proven.broker().contains(&(
            BROKER_VERIFIED.to_string(),
            TLS_HANDSHAKE_VERIFIED.to_string()
        )));
        assert!(proven.broker().contains(&(
            BROKER.to_string(),
            "sqs.eu-north-1.amazonaws.com".to_string()
        )));

        let unsigned = SqsTransport::new(queue, "eu-north-1");
        assert!(
            !unsigned
                .broker()
                .iter()
                .any(|(name, _)| name == BROKER_VERIFIED)
        );
        let clear = node("http://127.0.0.1:9324/1/orders", "s");
        assert!(
            !clear
                .broker()
                .iter()
                .any(|(name, _)| name == BROKER_VERIFIED)
        );
    }

    #[test]
    fn a_message_rounds_through_the_loopback_session() {
        let loopback = SqsTransport::loopback();
        let arrived = loopback.round(b"UNA:+.? '").expect("round");
        assert_eq!(arrived.bytes, b"UNA:+.? '");
        assert!(
            arrived.origin_uri.starts_with("http://127.0.0.1:"),
            "{}",
            arrived.origin_uri
        );
        assert!(arrived.origin_uri.contains("/123456789012/orders#"));
        assert_eq!(loopback.ceiling(), Some(ceiling()));
        assert_eq!(loopback.refuses(b"text"), None);
        assert_matches!(loopback.refuses(&[0xff]), Some(_));
    }

    #[test]
    fn the_loopback_returns_the_edges_whole_and_refuses_what_is_not_text() {
        let loopback = SqsTransport::loopback();
        // The capability's edge payloads (`transport::payload`), one at the
        // brim and one over it.
        let mut edges = transport::payload::edge_payloads();
        edges.push(("brim", vec![b'x'; ceiling()]));
        edges.push(("over", vec![b'x'; ceiling() + 1]));
        for (name, payload) in edges {
            let refused = loopback.refuses(&payload).is_some() || payload.len() > ceiling();
            match loopback.round(&payload) {
                Ok(arrived) => {
                    assert!(!refused, "{name} should have been refused");
                    assert_eq!(arrived.bytes, payload, "{name}");
                }
                Err(error) => {
                    assert!(refused, "{name}: {error}");
                    assert!(error.message.starts_with("send failed:"), "{name}: {error}");
                }
            }
        }
    }

    /// SQS has carried 1 MiB since August 2025 (AWS, *Amazon SQS increases
    /// maximum message payload size to 1 MiB*): a message of 1,048,576
    /// bytes, four times the 256 KiB held here before, is sent and arrives
    /// whole, and one byte more is refused.
    #[test]
    fn a_message_of_one_mib_is_carried_and_one_byte_more_is_refused() {
        assert_eq!(ceiling(), 1_048_576);
        let loopback = SqsTransport::loopback();
        let at = vec![b'x'; 1_048_576];
        assert_eq!(loopback.round(&at).expect("at the limit").bytes, at);
        let over = vec![b'x'; 1_048_577];
        let refused = loopback.round(&over).expect_err("one byte over");
        assert!(refused.message.contains("1048576"), "{refused}");
    }

    #[test]
    fn a_wrong_secret_is_refused_with_sqss_own_status_and_code() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let session = node("http://x/q", "secret").session();
        let far_end = fixture::serving(session, listener, 1, Session::serve_one);
        let failure = node(&format!("http://{address}/123456789012/orders"), "wrong")
            .send("", b"x")
            .expect_err("refused");
        assert!(
            failure.message.contains("403 SignatureDoesNotMatch"),
            "{failure}"
        );
        assert!(!failure.retryable);
        let (_, events) = far_end.join().expect("thread");
        assert_eq!(
            events,
            vec![Event::Refused("SignatureDoesNotMatch".to_string())]
        );
    }

    #[test]
    fn a_queue_is_not_claimed_and_an_unreachable_endpoint_is_retryable() {
        let near = node("http://127.0.0.1:1/123456789012/orders", "secret");
        assert!(near.claims().is_none());
        assert_eq!(near.name(), "aws-sqs");
        assert!(near.directions().receives() && near.directions().sends());
        assert!(near.receive().expect_err("nothing listening").retryable);
        assert!(
            !node("orders.local", "s")
                .send("", b"x")
                .expect_err("no scheme")
                .retryable
        );
        assert_eq!(node("http://x/q", "s").waiting(90).wait, 20);
    }

    #[test]
    fn what_sqs_does_not_carry_is_refused_before_the_wire_with_the_reason() {
        let near = node("http://127.0.0.1:1/123456789012/orders", "secret");
        let over = vec![b'x'; ceiling() + 1];
        let failure = near.send("", &over).expect_err("over the ceiling");
        assert!(!failure.retryable);
        assert!(failure.message.contains("1048576"), "{failure}");
        let failure = near.send("", b"").expect_err("empty");
        assert!(!failure.retryable);
        assert!(failure.message.contains("at least one"), "{failure}");
        let failure = near.send("", &[b'r', 0xe4, b'k']).expect_err("Latin-1");
        assert!(!failure.retryable, "{failure}");
        assert!(
            failure
                .message
                .contains("SQS carries a message body as text")
                && failure.message.contains("UTF-8"),
            "{failure}"
        );
        assert_matches!(aws::query::refusal(&[0xff]), Some(_));
        assert_eq!(aws::query::refusal(b"text"), None);
    }

    /// A Location signs as its `access_key_id` with the secret access key
    /// the secret it names holds, read at each request (ADR-0015, amendment
    /// 2026-11-25).
    #[test]
    fn a_location_signs_with_the_secret_it_names_as_its_access_key_id() {
        use xcore::settings::given;
        let drawn = Kept::drawn();
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let queue = format!("http://{address}/123456789012/orders");
        let given = [
            given("region", "eu-north-1"),
            given("access_key_id", "AKIDPROBE"),
        ];
        let kept = Arc::new(Kept::default());
        let near = SqsTransport::open(&queue, Applies::Send, &given)
            .expect("built")
            .timing_out_after(Duration::from_secs(2))
            .presenting(kept.presenting_in("partner-x.sqs", SqsTransport::OWN))
            .expect("presents its secret");
        let unset = near.send("", b"UNA").expect_err("not set");
        assert!(
            unset.retryable && unset.message.contains("is not set"),
            "{unset}"
        );

        kept.set("partner-x.sqs", xcore::SecretKind::Password, &drawn);
        let gate = fixture::admitting(aws::signing::OWN[0], "AKIDPROBE", &drawn);
        let far =
            Session::new("eu-north-1", Some(gate)).timing_out_after(Some(Duration::from_secs(2)));
        let far_end = fixture::serving(far, listener, 1, Session::serve_one);
        near.send("", b"UNA").expect("signed with the secret");
        let (_, events) = far_end.join().expect("thread");
        assert_matches!(&events[0], Event::Sent(taken) if taken.bytes == b"UNA");
        let proven = SqsTransport::open("https://sqs.example/1/orders", Applies::Send, &given)
            .expect("built")
            .presenting(kept.presenting_in("partner-x.sqs", SqsTransport::OWN))
            .expect("presents its secret");
        assert!(
            proven
                .broker()
                .iter()
                .any(|(name, _)| name == BROKER_VERIFIED),
            "signed with the secret it names"
        );

        let unnamed = SqsTransport::open(&queue, Applies::Send, &given[..1]).expect("built");
        let Err(refused) = unnamed.presenting(kept.presenting("partner-x.sqs")) else {
            panic!("no access key ID to sign as");
        };
        assert!(!refused.retryable);
        assert!(refused.message.contains("\"access_key_id\""), "{refused}");
    }
}
